//! An answerable option in phase 2: its revalidation at the platform's clock, and its
//! presentation through the host's prover.

use siros_explain::Explain;
use siros_mdoc::stored::StoredMdoc;
use siros_mdoc::{Handover, SessionTranscript};
use siros_openid4vp::cbor::Item;
use siros_openid4vp::detail;
use siros_openid4vp::host::{
    self, AnsweredOption, Awaiting, FormatAsk, HolderKey, PresentError, Presentation, Presented,
    SignAsk, SigningAlgorithm, Timestamp, Unsigned, Usable,
};
use siros_openid4vp::ids::{CredentialId, FormatId};
use siros_openid4vp::plugins::{Fault, FindingData, Members, OptionIndex};
use siros_openid4vp::request::Query;
use siros_openid4vp::session::Session;
use siros_openid4vp::wallet::DerCertificate;
use siros_trust::{AdmittedIssuer, IssuerChain, TrustStore, Unadmitted};

use super::query::{stored, Answering};
use super::text::Unproved;
use super::{caused, fault, NymHost, NymSecrets};
use crate::date::DateTime;
use crate::outcome::{CredentialCode, ZkpError};
use crate::presenter::{self, ProveError};
use crate::registry::{self, Shape};
use crate::signature::{Signature, SignatureAlgorithm};
use crate::wire::ProofAnswer;

/// What phase 2 finds of a credential and an option at the platform's clock, which phase 1 could
/// not check: the option's finding (`Finding::Format`).
#[derive(Debug, thiserror::Error, Explain)]
pub enum Unprepared {
    /// The query's `trusted_authorities` admit the credential's Document Signer by no value (N3).
    #[error("the query's trusted authorities admit the credential's issuer by no value")]
    #[explain(id = "finding.unadmitted")]
    Unadmitted(#[source] Unadmitted),
    /// The rulebook's native chain refuses at the proof time (system rulebooks, Section 7, step 1).
    /// The credential's tests, the pair, the seed's opening or an assertion fails.
    #[error("the native chain refuses: {}", .0.code())]
    #[explain(id = "finding.refused")]
    Refused(#[source] registry::Refusal),
}

/// An answerable option of a nym_auth query, with its credential.
pub(super) struct NymOption<'a> {
    answering: &'a Answering<'a>,
    credential: Usable<'a>,
    option: OptionIndex,
}

impl<'a> NymOption<'a> {
    /// The option `option` of `answering` for `credential`.
    pub(super) const fn new(
        answering: &'a Answering<'a>,
        credential: Usable<'a>,
        option: OptionIndex,
    ) -> Self {
        Self {
            answering,
            credential,
            option,
        }
    }

    /// The native chain's presentation of the option in `session`, prepared at the platform's
    /// clock (system rulebooks, Section 7, step 1). Its steps, in order:
    /// 1. the system the credential's layout selects;
    /// 2. the admission of its Document Signer for the query (N3);
    /// 3. the seed from [`NymSecrets`], the session's transcript and `verifier_id`;
    /// 4. the chain: the credential's tests, the pair, the seed's opening, the assertions.
    ///
    /// `Err` holds the first step that fails.
    ///
    /// # Errors
    ///
    /// The credential no longer reads, or a module or the core's session broke its contract.
    fn prepared<H: NymHost>(
        &self,
        session: &Session<'_>,
        host: &H,
    ) -> Result<Result<registry::Prepared, Unprepared>, Fault> {
        use siros_openid4vp::host::Host;
        let credential = self.credential.credential();
        let read = self.answering.read();
        let mdoc = stored(credential)?;
        let system = read.system(&mdoc).map_err(|unpaired| {
            caused(
                detail!(
                    "{id}: no system pairs with a credential phase 1 matched",
                    id = credential.id.to_string()
                ),
                unpaired,
            )
        })?;
        let now = proof_time(host.get::<dyn host::Platform>().now())?;
        let issuer = match admitted(read.query(), &mdoc, now)? {
            Ok(issuer) => issuer,
            Err(unadmitted) => return Ok(Err(Unprepared::Unadmitted(unadmitted))),
        };
        let seed = host.get::<dyn NymSecrets>().secret_seed(&credential.id)?;
        let transcript = SessionTranscript::of(&Handover::of(session)?)
            .map_err(|e| caused(detail!("the session's SessionTranscript"), e))?;
        let session = presenter::Session {
            transcript,
            verifier_id: self.answering.verifier_id().clone(),
        };
        Ok(registry::prepare(
            Shape::Native,
            system,
            self.option.position(),
            read.nym().query(),
            read.formats(),
            &mdoc,
            &issuer,
            &seed,
            &session,
            now,
        )
        .map_err(Unprepared::Refused))
    }

    /// The first step of [`AnsweredOption::present`]: the statement in the session, which holds
    /// the data the device key signs (system rulebooks, Section 7). The steps are those
    /// `revalidate` passed. A nym_auth presentation goes sealed to the Verifier alone (nym_auth
    /// rulebook, "Response confidentiality"). It carries no transaction member.
    ///
    /// # Errors
    ///
    /// A fault: the core gave members or a route in the clear, or a step `revalidate` passed
    /// fails.
    fn statement<H: NymHost>(
        &self,
        members: &Members,
        session: &Session<'_>,
        host: &H,
    ) -> Result<registry::Prepared, PresentError> {
        let id = || self.credential.credential().id.to_string();
        if let Some(member) = members.names().next() {
            return Err(fault(detail!(
                "{id}: a ZkpPresentation carries no member, and the core gave {member}",
                id = id(),
                member = member.clone()
            ))
            .into());
        }
        if session.encrypted_to().is_none() {
            return Err(fault(detail!(
                "{id}: nym_auth answers on a sealed route alone, and the core routes this answer in the clear",
                id = id()
            ))
            .into());
        }
        self.prepared(session, host)?.map_err(|unprepared| {
            caused(
                detail!(
                    "{id}: the presentation does not prepare after revalidation passed",
                    id = id()
                ),
                unprepared,
            )
            .into()
        })
    }
}

/// The proof time T: the platform's clock in whole seconds (system rulebooks, Section 3).
fn proof_time(now: Timestamp) -> Result<DateTime, Fault> {
    i64::try_from(now.0)
        .ok()
        .and_then(DateTime::from_unix)
        .ok_or_else(|| {
            fault(detail!(
                "the platform's clock {seconds} is no proof time",
                seconds = now.0
            ))
        })
}

/// The admission of the credential's Document Signer for the query (N3). The query's
/// `trusted_authorities` read the facts of the credential's `x5chain` at `now`. The trust store
/// is empty, as `main`'s presenter has it. An `aki` authority admits by the chain alone. A store
/// authority admits nothing here.
///
/// # Errors
///
/// The `x5chain` is no issuer chain, or the time precedes 1970.
fn admitted(
    query: &Query<'_>,
    mdoc: &StoredMdoc,
    now: DateTime,
) -> Result<Result<AdmittedIssuer, Unadmitted>, Fault> {
    let x5chain = mdoc.issuer_auth().x5chain();
    let chain = IssuerChain::parse(
        x5chain.first().as_bytes(),
        x5chain.certificates().skip(1).map(DerCertificate::as_bytes),
    )
    .map_err(|e| caused(detail!("the credential's x5chain"), e))?;
    let store = TrustStore::parse("[]").map_err(|e| caused(detail!("the empty trust store"), e))?;
    let time = u64::try_from(now.unix())
        .map(Timestamp)
        .map_err(|e| caused(detail!("a proof time before 1970"), e))?;
    Ok(AdmittedIssuer::resolve(query, Some(&chain), &store, time))
}

/// The step of [`AnsweredOption::present`] that the keystore's signature resumes (design
/// decision D2): the prover's job from the device signature, asked of the host's prover as the
/// format's ask. Its input is the job on the wire ([`crate::wire`]). The device key is on P-256,
/// and signs ES256 (nym_auth rulebook, "Binding").
fn signed(
    prepared: registry::Prepared,
    format: &FormatId<'_>,
    credential: &CredentialId<'_>,
    signature: host::Signature,
) -> Result<Presented, PresentError> {
    let signature = Signature::parse(SignatureAlgorithm::Es256, &signature.into_bytes())
        .map_err(|e| caused(detail!("the keystore's device signature"), e))?;
    let job = prepared.job(&signature).map_err(unproved)?;
    let input = job
        .encode()
        .map_err(|e| caused(detail!("the prover's job on the wire"), e))?;
    let ask = FormatAsk::new(format, credential, input);
    Ok(Presented::Awaiting(Awaiting::new(ask, move |answer| {
        proved(&prepared, &answer).map(Presented::Ready)
    })))
}

/// The last step of [`AnsweredOption::present`], which the host's prover resumes: its answer on
/// the wire, and the `ZkpPresentation` of its proof (`zkp_req`, Section 6.1), as a CBOR
/// presentation: JSON carries the base64url, without padding, of its encoding, and
/// `direct_post.cwt` the map itself.
fn proved(prepared: &registry::Prepared, answer: &[u8]) -> Result<Presentation, PresentError> {
    let output = match ProofAnswer::decode(answer)
        .map_err(|e| caused(detail!("the host prover's answer"), e))?
    {
        ProofAnswer::Proved(output) => output,
        ProofAnswer::Refused(failure) => return Err(unproved(ProveError::from(failure))),
    };
    let presentation = prepared.assemble(&output).map_err(unproved)?;
    let bytes = presentation
        .encode()
        .map_err(|e| caused(detail!("the ZkpPresentation"), e))?;
    let item = Item::parse(bytes).map_err(|e| caused(detail!("the ZkpPresentation's CBOR"), e))?;
    Ok(Presentation::cbor(item))
}

/// The error of a failed proof. A prover that made no proof or refused the credential gives
/// `access_denied` (`zkp_req`, Section 5). A module or the chain that broke its contract gives a
/// fault.
fn unproved(error: ProveError) -> PresentError {
    let device_binding = ZkpError::Credential(CredentialCode::DeviceBinding);
    match error {
        ProveError::Rejected(ref errors) if errors.contains(&device_binding) => caused(
            detail!("the keystore's signature does not verify under the credential's device key"),
            error,
        )
        .into(),
        ProveError::Prover(_) | ProveError::Rejected(_) => PresentError::Failed {
            reason: Box::new(Unproved(error)),
        },
        ProveError::OtherQuery
        | ProveError::ProofDate
        | ProveError::NotUsable(_)
        | ProveError::PseudonymMismatch
        | ProveError::ZkProofLength
        | ProveError::Encoding => caused(
            detail!("the prover or the prepared statement broke its contract"),
            error,
        )
        .into(),
    }
}

impl<H: NymHost> AnsweredOption<H> for NymOption<'_> {
    fn option(&self) -> OptionIndex {
        self.option
    }

    /// Phase 1 read neither the clock nor the seed. At the platform's clock, the credential's
    /// tests, its issuer's admission, the pair, the opening and the assertions run again. The
    /// first that fails is the finding ([`Unprepared`]).
    fn revalidate(
        &self,
        session: &Session<'_>,
        host: &H,
    ) -> Result<Option<Box<dyn FindingData>>, Fault> {
        Ok(self
            .prepared(session, host)?
            .err()
            .map(|unprepared| Box::new(unprepared) as Box<dyn FindingData>))
    }

    /// [`NymOption::statement`] prepares the data to sign. The presentation then waits on the
    /// device key's ES256 signature over it (nym_auth rulebook, "Binding"). Once the keystore
    /// signs, [`signed`] asks the host's prover for the proof, and [`proved`] assembles its
    /// answer (design decision D2).
    fn present(
        &self,
        members: &Members,
        session: &Session<'_>,
        host: &H,
    ) -> Result<Presented, PresentError> {
        let prepared = self.statement(members, session, host)?;
        let es256 = SignatureAlgorithm::Es256.jose_name();
        let algorithm = SigningAlgorithm::parse(es256)
            .ok_or_else(|| fault(detail!("{es256} is no signing algorithm", es256 = es256)))?;
        let key = HolderKey::Cose(
            stored(self.credential.credential())?
                .mso()
                .device_key()
                .encoded()
                .to_vec(),
        );
        let credential = self.credential.credential().id.clone().into_owned();
        let format = self.answering.read().query().format().clone().into_owned();
        let ask = SignAsk::new(
            &format,
            &credential,
            algorithm,
            prepared.data_to_sign().as_bytes().to_vec(),
            key,
        );
        Ok(Presented::Unsigned(Unsigned::then(ask, move |signature| {
            signed(prepared, &format, &credential, signature)
        })))
    }
}
