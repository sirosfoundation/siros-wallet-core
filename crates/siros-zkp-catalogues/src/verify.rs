//! The Verifier's side (`zkp_req`, Section 4.1, and system rulebooks, Sections 4 and 9): it
//! builds the statement from its own request, session, clock and trust configuration, takes
//! only `req_set`, `results` and the prover-supplied values from the presentation, and hands
//! the proof to a system's verifier.
//!
//! One half of the **native plugin** of the rulebook [`registry`](crate::registry) — the
//! `native nym_auth` entry's verify path; [`crate::pattern::verify`] is the config-driven
//! chain's (#198). The registry does not dispatch the verifier side: a verifier names its
//! chain, as the verifier builds and the e2e differential drives both.

use crate::date::DateTime;
use serde_json::value::RawValue;
use serde_json::Value;
use siros_explain::Explain;
use siros_mdoc::stored::{device_signing_input, DeviceNameSpaces, DocType};
use siros_openid4vp::cbor::Value as Cbor;
use siros_openid4vp::host::Timestamp;
use siros_openid4vp::request::{DcqlRule, Query};
use siros_trust::{Certificate, IssuerChain, PathRefusal};
use siros_zkp_req::{
    answered_option, EncodingError, InputName, ProofBackend, ProofEnvelope, QueryOption,
    ReqSetIndex, ResultKey, ReturnHandle, StructureRejection, ZkProof, ZkpFormats, ZkpPresentation,
    ZkpReqQuery,
};

use crate::age::{Bounds, Unencodable};
use crate::attestation::{DocumentSigner, DocumentSignerError};
use crate::catalogue::{has_result, NymAuthQuery};
use crate::outcome::InvalidRequest;
use crate::presenter::Session;
use crate::prover::{ProofFailure, ProofVerifier, Statement, ISSUER_KEY_SET, PROOF_TIME};
use crate::system::{NymAuthSystem, Unsupported};
use crate::verifier_id::{verifier_input, LengthError, PseudonymValue, VerifierInput};

/// How far `proof_time` may lie from the Verifier's clock, in whole seconds each way.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Tolerance {
    future: u32,
    past: u32,
}

/// What the Verifier holds.
#[derive(Debug, Clone, Copy)]
pub struct VerifyInput<'a> {
    /// Its Credential Query.
    pub query: &'a Value,
    /// Its `client_metadata`.
    pub client_metadata: &'a Value,
    /// Its session: the `Handover` of the request it sent, and its `verifier_id`.
    pub session: &'a Session,
    /// The presentation, CBOR.
    pub presentation: &'a [u8],
    /// Its clock.
    pub now: DateTime,
    /// Its tolerance for `proof_time`.
    pub tolerance: Tolerance,
    /// Its trust configuration: the certificates it trusts for this query.
    pub trust_anchors: &'a [Certificate],
}

/// What an accepted presentation establishes, over the rulebook's system tag — the
/// reference chain's verdict is `Verified<NymAuthSystem>`; the standard pattern's
/// (`crate::pattern`) is `Verified<R::System>` for the rulebook `R` it verified for.
#[derive(Debug, Clone, PartialEq)]
pub struct Verified<S> {
    /// The system.
    pub system: S,
    /// The proof backend.
    pub proof_backend: ProofBackend,
    /// The answered option's index in `_req_sets`.
    pub req_set: Option<ReqSetIndex>,
    /// `results`.
    pub results: Vec<(ResultKey, Cbor)>,
    /// The Document Signer the proof was made against.
    pub issuer: DocumentSigner,
    /// The proof time.
    pub proof_time: DateTime,
}

/// Why the Verifier's own query is unusable: `request`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, thiserror::Error)]
pub enum OwnQueryFault {
    /// The core's DCQL reader refuses it (OpenID4VP 1.0, Section 6), with the rule's message.
    #[error("DCQL refuses it (OpenID4VP 1.0, Section 6): {0}")]
    Dcql(&'static str),
    /// It breaks a rule of `zkp_req` or of the catalogue.
    #[error("it breaks a rule of `zkp_req` or of the catalogue")]
    Invalid(#[source] InvalidRequest),
    /// It asks for another credential type than the nym_auth attestation.
    #[error("it asks for another credential type than the nym_auth attestation")]
    OtherType,
}

/// Why `proof` or its `inputs` break the proof backend's format or Section 3:
/// `proof_encoding`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ProofEncodingFault {
    /// `proof` is no `Proof`.
    #[error("`proof` is no `Proof`")]
    Envelope(#[source] EncodingError),
    /// `zk_proof` has a length the system's proof backend does not read.
    #[error("`zk_proof` has a length the system's proof backend does not read")]
    ZkProofLength,
    /// `inputs` holds other members than `issuer_key_set` and `proof_time`.
    #[error("`inputs` holds other members than `issuer_key_set` and `proof_time`")]
    Inputs,
    /// `inputs` lacks this member.
    #[error("`inputs` lacks the member `{0}`")]
    InputMissing(InputName),
    /// `issuer_key_set` is no array of byte strings.
    #[error("`issuer_key_set` is no array of byte strings")]
    IssuerKeySet,
    /// `proof_time` is no `tdate`: text under tag 0.
    #[error("`proof_time` is no `tdate`: text under tag 0")]
    ProofTime,
}

/// Why the pseudonym of `results` is refused: `results`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
pub enum ResultsFault {
    /// `results` has no value under the `pseudonym` item's handle.
    #[error("`results` has no value under the `pseudonym` item's handle")]
    Absent,
    /// The value is not a byte string.
    #[error("the value is not a byte string")]
    NotBytes,
    /// The byte string is no 32-byte pseudonym.
    #[error("the byte string is no 32-byte pseudonym")]
    Length(#[source] LengthError),
}

/// Why `issuer_key_set` is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum IssuerKeySetError {
    /// It holds this many certificates, where the systems take one.
    #[error("`issuer_key_set` holds {0} certificates, where the systems take one")]
    Count(usize),
    /// The certificate is not one of the systems' form.
    #[error("the certificate is not one of the systems' form")]
    Certificate(#[source] DocumentSignerError),
    /// The certificate has no path to the Verifier's `trust_anchors` at its clock (TR3).
    #[error("the certificate has no path to the Verifier's `trust_anchors` at its clock (TR3)")]
    Untrusted(#[source] PathRefusal),
    /// The issuer differs from the certificate approved by the verifier's trust policy.
    #[error("the issuer is not the approved document signer")]
    Unapproved,
}

/// Why `proof_time` is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
pub enum ProofTimeError {
    /// It is not exactly `YYYY-MM-DDThh:mm:ssZ`, a real UTC second.
    #[error("`proof_time` is not exactly `YYYY-MM-DDThh:mm:ssZ`, a real UTC second")]
    Malformed,
    /// It lies beyond the tolerance of the Verifier's clock.
    #[error("`proof_time` lies beyond the tolerance of the Verifier's clock")]
    Tolerance,
}

/// Why a presentation is rejected.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{}: {:?}", self.code(), self)]
pub enum Rejection {
    /// The Verifier's own query is unusable.
    Request(#[source] OwnQueryFault),
    /// The Verifier's own option lies outside the system's Section 2: `request`.
    Unsupported(#[source] Unsupported),
    /// The presentation is not a `ZkpPresentation`.
    Presentation(#[source] EncodingError),
    /// Steps 1 to 5 of `zkp_req`, Section 4.1.
    Structure(#[source] StructureRejection),
    /// `proof` breaks the proof backend's format, or `inputs` breaks Section 3.
    ProofEncoding(#[source] ProofEncodingFault),
    /// `issuer_key_set`.
    IssuerKeySet(#[source] IssuerKeySetError),
    /// `proof_time`.
    ProofTime(#[source] ProofTimeError),
    /// The pseudonym of `results`.
    Results(#[source] ResultsFault),
    /// The system's verifier refused the proof.
    Proof(#[source] ProofFailure),
    /// The Verifier's clock lies before 1970.
    Clock,
    /// The session's SessionTranscript does not encode as CBOR.
    Transcript,
}

impl Rejection {
    /// The code of the system rulebooks' Section 9 table, or the step of `zkp_req`,
    /// Section 4.1.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::Request(_) | Self::Unsupported(_) => "request",
            Self::Presentation(_) => "presentation",
            Self::Structure(_) => "structure",
            Self::ProofEncoding(_) | Self::Proof(ProofFailure::Encoding) => "proof_encoding",
            Self::IssuerKeySet(_) => "issuer_key_set",
            Self::ProofTime(_) => "proof_time",
            Self::Results(_) => "results",
            Self::Proof(ProofFailure::Invalid) => "proof_invalid",
            Self::Proof(ProofFailure::PublicInput) => "public_input",
            Self::Proof(ProofFailure::Internal) | Self::Clock | Self::Transcript => {
                "verifier_internal"
            }
        }
    }
}

/// A presentation that follows the draft's structure for the Verifier's own request: steps 1
/// to 5 of `zkp_req`, Section 4.1, `Proof` and its `inputs` (system rulebooks, Section 3), the
/// option's support (Section 2) and the types of `results`. Neither the Verifier's clock, nor
/// its trust configuration, nor the proof has judged it yet.
#[derive(Debug, Clone)]
pub struct CheckedPresentation {
    query: NymAuthQuery,
    option: QueryOption,
    proof: CheckedProof<NymAuthSystem>,
    bounds: Bounds,
    pseudonym: Option<PseudonymValue>,
}

impl CheckedPresentation {
    /// The complete document signer certificate to evaluate under the verifier's issuer policy.
    /// The certificate and all other fields remain unverified at this stage.
    #[must_use]
    pub fn issuer_der(&self) -> &[u8] {
        self.proof.signer.certificate().der()
    }

    /// The circuit selected from the verifier's offer.
    #[must_use]
    pub fn system(&self) -> NymAuthSystem {
        self.proof.system
    }

    /// The backend paired with the offered system by `zkp_req`, Section 4.1.
    /// The proof has yet to be verified.
    #[must_use]
    pub fn proof_backend(&self) -> &ProofBackend {
        &self.proof.proof_backend
    }

    /// The request set named by the checked option (zkp_req §2.1).
    #[must_use]
    pub fn req_set(&self) -> Option<ReqSetIndex> {
        self.option.req_set()
    }

    /// Whether the selected option contains an age assertion. As with all
    /// presented claims, act on it only after successful proof verification.
    #[must_use]
    pub fn asserts_age(&self) -> bool {
        self.query
            .option_items(&self.option)
            .any(|(_, item)| item.age_check().is_some())
    }

    /// The presented clock value, prior to tolerance and proof checks.
    #[must_use]
    pub fn proof_time(&self) -> DateTime {
        self.proof.proof_time
    }
}

/// Checks the structure of a presentation for the Verifier's own query.
///
/// # Errors
///
/// [`Rejection`]: the first check that fails.
pub fn check_presentation(
    query: &Value,
    client_metadata: &Value,
    presentation: &[u8],
) -> Result<CheckedPresentation, Rejection> {
    let (query, formats) = read_offer(query, client_metadata)?;
    let query = NymAuthQuery::from_query(query)
        .map_err(|e| Rejection::Request(OwnQueryFault::Invalid(e.into())))?
        .nym_auth()
        .ok_or(Rejection::Request(OwnQueryFault::OtherType))?;
    let presentation = ZkpPresentation::decode(presentation).map_err(Rejection::Presentation)?;
    let (option, system) = answered_option(
        query.query(),
        &formats,
        &presentation,
        NymAuthSystem::from_id,
        |item| has_result(item.fn_id()),
    )
    .map_err(Rejection::Structure)?;
    if !siros_zkp_req::System::proves_over(&system, query.query().credential_type()) {
        return Err(Rejection::Request(OwnQueryFault::OtherType));
    }
    let option = option.clone();
    let proof = CheckedProof::read(system, presentation, &ISSUER_KEY_SET, &PROOF_TIME, |zk| {
        system.admits_zk_proof(zk)
    })?;
    let bounds = own_bounds(&query, &option, system, proof.proof_time)?;
    // own_bounds checks system support for exactly this option. Only the
    // dedicated age-only systems admit a missing pseudonym.
    let pseudonym = query
        .option_pseudonym(&option)
        .map(|item| proof.pseudonym(item.ret))
        .transpose()?;
    Ok(CheckedPresentation {
        query,
        option,
        proof,
        bounds,
        pseudonym,
    })
}

/// Verifies a presentation for one query.
///
/// # Errors
///
/// [`Rejection`]: the first check that fails.
pub fn verify(
    input: &VerifyInput<'_>,
    verifier: &dyn ProofVerifier<NymAuthSystem>,
) -> Result<Verified<NymAuthSystem>, Rejection> {
    check_presentation(input.query, input.client_metadata, input.presentation)?.verify(
        input.session,
        input.now,
        input.tolerance,
        input.trust_anchors,
        verifier,
    )
}

/// Verifies against one externally approved Document Signer certificate.
///
/// The verifier must have independently authorized `approved_der` for the
/// requested credential, including certificate validity and trust policy.
/// This mode compares the full DER leaf instead of using `input.trust_anchors`.
/// Never pass through untrusted bytes from [`CheckedPresentation::issuer_der`]
/// without evaluating them first.
///
/// # Errors
///
/// [`Rejection`]: wrong certificate or any failed presentation or proof check.
pub fn verify_for_issuer(
    input: &VerifyInput<'_>,
    verifier: &dyn ProofVerifier<NymAuthSystem>,
    approved_der: &[u8],
) -> Result<Verified<NymAuthSystem>, Rejection> {
    let checked = check_presentation(input.query, input.client_metadata, input.presentation)?;
    checked.verify_with(
        input.session,
        input.now,
        input.tolerance,
        verifier,
        |signer| {
            if signer.certificate().der() != approved_der {
                return Err(Rejection::IssuerKeySet(IssuerKeySetError::Unapproved));
            }
            Ok(())
        },
    )
}

impl CheckedPresentation {
    /// Finish Section 4.1 on the exact bytes checked earlier. Verify freshness, issuer trust
    /// and the proof against the verifier's original session.
    ///
    /// # Errors
    ///
    /// [`Rejection`] if the timestamp, issuer or proof fails.
    pub fn verify(
        self,
        session: &Session,
        now: DateTime,
        tolerance: Tolerance,
        trust_anchors: &[Certificate],
        verifier: &dyn ProofVerifier<NymAuthSystem>,
    ) -> Result<Verified<NymAuthSystem>, Rejection> {
        self.verify_with(session, now, tolerance, verifier, |signer| {
            admit_signer(signer, now, trust_anchors)
        })
    }

    fn verify_with(
        self,
        session: &Session,
        now: DateTime,
        tolerance: Tolerance,
        verifier: &dyn ProofVerifier<NymAuthSystem>,
        approve: impl FnOnce(&DocumentSigner) -> Result<(), Rejection>,
    ) -> Result<Verified<NymAuthSystem>, Rejection> {
        self.proof.admit(now, tolerance, approve)?;
        let doc_type = self
            .query
            .doc_type()
            .ok_or(Rejection::Request(OwnQueryFault::OtherType))?;
        let nym = match (
            self.system().age_only(),
            self.query.option_pseudonym(&self.option),
            self.pseudonym,
        ) {
            (true, None, None) => None,
            (false, Some(item), Some(value)) => Some((
                verifier_input(item.pseudonym.config(), &session.verifier_id),
                value,
            )),
            _ => return Err(Rejection::Proof(ProofFailure::PublicInput)),
        };
        self.proof.verify(
            session,
            doc_type,
            self.bounds,
            self.option.req_set(),
            nym,
            verifier,
        )
    }
}

/// Common Section 3 inputs and verifier checks across native and configured mdoc
/// rulebooks. The caller supplies the rulebook-specific system, bounds and derivation.
#[derive(Debug, Clone)]
pub(crate) struct CheckedProof<S> {
    system: S,
    proof_backend: ProofBackend,
    results: Vec<(ResultKey, Cbor)>,
    signer: DocumentSigner,
    pub(crate) proof_time: DateTime,
    zk_proof: ZkProof,
}

impl<S: Copy> CheckedProof<S> {
    pub(crate) fn read(
        system: S,
        presentation: ZkpPresentation,
        issuer_input: &InputName,
        time_input: &InputName,
        admits: impl FnOnce(&ZkProof) -> bool,
    ) -> Result<Self, Rejection> {
        let envelope = ProofEnvelope::decode(&presentation.proof)
            .map_err(|e| encoding(ProofEncodingFault::Envelope(e)))?;
        if !admits(&envelope.zk_proof) {
            return Err(encoding(ProofEncodingFault::ZkProofLength));
        }
        if envelope.inputs.len() != 2 {
            return Err(encoding(ProofEncodingFault::Inputs));
        }
        Ok(Self {
            system,
            proof_backend: presentation.proof_backend,
            results: presentation.results,
            signer: issuer_certificate(input_of(&envelope, issuer_input)?)?,
            proof_time: proof_time(input_of(&envelope, time_input)?)?,
            zk_proof: envelope.zk_proof,
        })
    }

    /// The pseudonym of `results` is a 32-byte byte string under the item's handle.
    pub(crate) fn pseudonym(&self, handle: &ReturnHandle) -> Result<PseudonymValue, Rejection> {
        let value = self
            .results
            .iter()
            .find(|(k, _)| k.as_str() == handle.as_str())
            .map(|(_, v)| v)
            .ok_or(Rejection::Results(ResultsFault::Absent))?;
        let Cbor::Bytes(bytes) = value else {
            return Err(Rejection::Results(ResultsFault::NotBytes));
        };
        PseudonymValue::try_from(bytes.as_slice())
            .map_err(|e| Rejection::Results(ResultsFault::Length(e)))
    }

    pub(crate) fn admit(
        &self,
        now: DateTime,
        tolerance: Tolerance,
        approve: impl FnOnce(&DocumentSigner) -> Result<(), Rejection>,
    ) -> Result<(), Rejection> {
        if !tolerance.admits(now, self.proof_time) {
            return Err(Rejection::ProofTime(ProofTimeError::Tolerance));
        }
        approve(&self.signer)
    }

    pub(crate) fn verify(
        self,
        session: &Session,
        doc_type: DocType,
        bounds: Bounds,
        req_set: Option<ReqSetIndex>,
        pseudonym: Option<(VerifierInput, PseudonymValue)>,
        verifier: &dyn ProofVerifier<S>,
    ) -> Result<Verified<S>, Rejection> {
        let (earliest, cutoff) = bounds
            .dates()
            .map_err(|Unencodable| Rejection::Unsupported(Unsupported::AgeBounds))?;
        let challenge_digest =
            device_signing_input(&session.transcript, &doc_type, &DeviceNameSpaces::empty())
                .map_err(|_| Rejection::Transcript)?
                .digest();
        let (verifier_input, value) = pseudonym.unzip();
        let statement = Statement {
            system: self.system,
            proof_backend: self.proof_backend,
            issuer: self.signer,
            proof_time: self.proof_time,
            earliest,
            cutoff,
            verifier_input,
            session_transcript: session.transcript.clone(),
            challenge_digest,
        };
        match value {
            Some(pseudonym) => verifier.verify(&statement, &pseudonym, &self.zk_proof),
            None => verifier.verify_age(&statement, &self.zk_proof),
        }
        .map_err(Rejection::Proof)?;
        Ok(Verified {
            system: self.system,
            proof_backend: statement.proof_backend,
            req_set,
            results: self.results,
            issuer: statement.issuer,
            proof_time: self.proof_time,
        })
    }
}

/// Trust the document signer against the verifier's roots at its own clock (TR3).
pub(crate) fn admit_signer(
    signer: &DocumentSigner,
    now: DateTime,
    trust_anchors: &[Certificate],
) -> Result<(), Rejection> {
    let chain = IssuerChain::new(signer.certificate().clone(), Vec::new());
    let now = u64::try_from(now.unix())
        .map(Timestamp)
        .map_err(|_| Rejection::Clock)?;
    chain
        .validate_path(trust_anchors, now)
        .map(drop)
        .map_err(|refusal| Rejection::IssuerKeySet(IssuerKeySetError::Untrusted(refusal)))
}

impl Tolerance {
    /// `future` seconds ahead of the clock and `past` seconds behind it.
    #[must_use]
    pub fn seconds(future: u32, past: u32) -> Self {
        Self { future, past }
    }

    /// Whether `proof_time` lies within this tolerance of `now`, both ends included.
    #[must_use]
    pub fn admits(&self, now: DateTime, proof_time: DateTime) -> bool {
        let earliest = now.unix() - i64::from(self.past);
        let latest = now.unix() + i64::from(self.future);
        (earliest..=latest).contains(&proof_time.unix())
    }
}

fn encoding(fault: ProofEncodingFault) -> Rejection {
    Rejection::ProofEncoding(fault)
}

pub(crate) fn read_offer(
    query: &Value,
    client_metadata: &Value,
) -> Result<(ZkpReqQuery, ZkpFormats), Rejection> {
    let invalid = |rule: InvalidRequest| Rejection::Request(OwnQueryFault::Invalid(rule));
    let refused = |id| Rejection::Request(OwnQueryFault::Dcql(id));
    let dcql = RawValue::from_string(serde_json::json!({ "credentials": [query] }).to_string())
        .map_err(|e| refused(DcqlRule::QueryNotObject(e.into()).id()))?;
    let queries = Query::read_all(&dcql).map_err(|refusal| refused(refusal.rule().id()))?;
    let query = queries
        .first()
        .ok_or_else(|| refused(DcqlRule::Credentials.id()))?;
    let parsed = ZkpReqQuery::parse(query).map_err(|r| invalid(r.into()))?;
    let formats =
        ZkpFormats::from_client_metadata(client_metadata).map_err(|r| invalid(r.into()))?;
    Ok((parsed, formats))
}

/// The input `name` of `Proof.inputs`.
fn input_of<'e>(envelope: &'e ProofEnvelope, name: &InputName) -> Result<&'e Cbor, Rejection> {
    envelope
        .inputs
        .iter()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v)
        .ok_or_else(|| encoding(ProofEncodingFault::InputMissing(name.clone())))
}

/// `issuer_key_set`: `[ bstr ]`, exactly one DER certificate with a P-256 key.
fn issuer_certificate(value: &Cbor) -> Result<DocumentSigner, Rejection> {
    let Cbor::Array(set) = value else {
        return Err(encoding(ProofEncodingFault::IssuerKeySet));
    };
    let ders = set
        .iter()
        .map(|c| match c {
            Cbor::Bytes(der) => Ok(der),
            _ => Err(encoding(ProofEncodingFault::IssuerKeySet)),
        })
        .collect::<Result<Vec<_>, _>>()?;
    let [der] = ders.as_slice() else {
        return Err(Rejection::IssuerKeySet(IssuerKeySetError::Count(
            ders.len(),
        )));
    };
    DocumentSigner::parse(der)
        .map_err(|e| Rejection::IssuerKeySet(IssuerKeySetError::Certificate(e)))
}

/// `proof_time`: `tdate`, exactly 20 characters `YYYY-MM-DDThh:mm:ssZ`.
fn proof_time(value: &Cbor) -> Result<DateTime, Rejection> {
    let Cbor::Tag(0, text) = value else {
        return Err(encoding(ProofEncodingFault::ProofTime));
    };
    let Cbor::Text(text) = text.as_ref() else {
        return Err(encoding(ProofEncodingFault::ProofTime));
    };
    DateTime::parse(text).ok_or(Rejection::ProofTime(ProofTimeError::Malformed))
}

/// E and C of the Verifier's own option at the proof date, which the system must support.
fn own_bounds(
    query: &NymAuthQuery,
    option: &QueryOption,
    system: NymAuthSystem,
    proof_time: DateTime,
) -> Result<Bounds, Rejection> {
    let bounds = query.option_bounds(option, proof_time.date());
    system
        .supports(query.option_items(option).map(|(_, i)| i), &bounds)
        .map_err(Rejection::Unsupported)?;
    Ok(bounds)
}
