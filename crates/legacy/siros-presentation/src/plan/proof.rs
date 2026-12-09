//! The wallet's tests of a nym_auth candidate (A2; N3, N4): a usable attestation at the proof
//! time, the `secret_seed` its issuer delivered, and an option it answers. The respond
//! flow's composition (phase 2) runs through the rulebook registry (#198): the selection
//! on [`crate::PlanInput`] picks the chain — config or native — that composes the answer
//! and its statement.

use itertools::Itertools;
use siros_codec::date::DateTime;
use siros_credential::{Parsed, UsableCredential};
use siros_mdoc::Mdoc;
use siros_trust::AdmittedIssuer;
use siros_zkp_catalogues::attestation::{
    OtherIssuer, SecretSeed, TestedAttestation, Unreadable, Unusable, UsableAttestation,
};
use siros_zkp_catalogues::outcome::CredentialCode;
use siros_zkp_catalogues::presenter::{Answer as NymAnswer, Unanswerable};
use siros_zkp_catalogues::registry::{self, Refusal, Shape};
use siros_zkp_catalogues::request::NymAuthRequest;

use super::seed::{self, NoSeed};
use crate::error::PresentationError;
use crate::ids::OptionIndex;
use crate::inconsistency::Inconsistency;
use crate::matching::{ChoiceError, ProofChoice, ZkpQuery};

/// Why a nym_auth candidate answers no option of its query.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{}", self.code())]
pub enum Unproven {
    /// The credential is no mdoc.
    NotAnMdoc,
    /// The mdoc is of another `docType`.
    OtherDocType,
    /// The credential cannot be read in the nym_auth form: `credential_form`.
    Unreadable(#[source] Unreadable),
    /// The admission of the credential's issuer is for another certificate or query.
    Issuer(#[from] OtherIssuer),
    /// The credential fails these tests at the proof time.
    Fails(Vec<CredentialCode>),
    /// The issuer delivered no usable `secret_seed`.
    Seed(#[from] NoSeed),
    /// Each option with a usable pair refuses the credential, in the Verifier's order.
    Options(Vec<OptionRefusal>),
}

/// Why an option of a nym_auth query refuses a credential.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum OptionRefusal {
    /// The option's pair is not usable again.
    #[error("the option's pair is not usable again")]
    Choice(#[source] ChoiceError),
    /// An item of the option fails for the credential.
    #[error("an item of the option fails for the credential")]
    Unanswerable(#[source] Unanswerable),
}

impl Unproven {
    /// A stable identifier: the code of the test that failed, `credential` for several, or
    /// `no_option_answered`.
    pub fn code(&self) -> &'static str {
        match self {
            Self::NotAnMdoc => "not_an_mdoc",
            Self::OtherDocType => "other_doc_type",
            Self::Unreadable(_) => CredentialCode::CredentialForm.code(),
            Self::Issuer(e) => e.code(),
            Self::Fails(_) => "credential",
            Self::Seed(e) => e.code(),
            Self::Options(_) => "no_option_answered",
        }
    }
}

impl From<Unusable> for Unproven {
    fn from(unusable: Unusable) -> Self {
        match unusable {
            Unusable::OtherDocType => Self::OtherDocType,
            Unusable::Unreadable(unreadable) => Self::Unreadable(unreadable),
            Unusable::Fails(failures) => Self::Fails(failures.codes().to_vec()),
        }
    }
}

/// The first of `zkp`'s choices `credential`, whose issuer `issuer` admits, answers at `now`, in
/// the Verifier's order.
///
/// # Errors
///
/// [`Unproven`]: the credential's failed tests, its seed, or the refusal of every option.
pub(super) fn first_answered(
    credential: &UsableCredential<'_>,
    issuer: &AdmittedIssuer,
    zkp: &ZkpQuery,
    now: DateTime,
) -> Result<ProofChoice, Unproven> {
    let (attestation, seed) = tested(credential, issuer, zkp, now)?;
    let (answered, refusals): (Vec<ProofChoice>, Vec<OptionRefusal>) = zkp
        .choices()
        .iter()
        .map(|choice| {
            let pair = zkp.pair(choice).map_err(OptionRefusal::Choice)?;
            NymAnswer::new(pair, attestation.clone(), &seed)
                .map(|_answer| choice.clone())
                .map_err(OptionRefusal::Unanswerable)
        })
        .partition_result();
    answered
        .into_iter()
        .next()
        .ok_or(Unproven::Options(refusals))
}

/// The nym_auth presentation of `choice` by `credential`, whose issuer `issuer` admits, at
/// `now` — the respond flow's composition **through the rulebook registry** (#198): the
/// `rulebook` selection picks the chain that composes the attestation, the pair of the
/// choice's option and system (the systems the host supplied, looked up in the spec table
/// for the config shape — the matching policy #203 deferred to this port), the answer and
/// the statement in the request's session. The default selection is the config-composed
/// chain; the native plugin (`native nym_auth`) is the selectable example — both shapes
/// give byte-identical presentations.
///
/// # Errors
///
/// [`PresentationError`]: the credential is no mdoc, its failed tests, its seed, a choice
/// that gives no usable pair, an item of the option that fails, or a statement the session
/// refuses.
pub(crate) fn nym_answer(
    credential: &UsableCredential<'_>,
    issuer: &AdmittedIssuer,
    zkp: &ZkpQuery,
    choice: &ProofChoice,
    rulebook: Shape,
    request: &NymAuthRequest<'_>,
    now: DateTime,
) -> Result<registry::Prepared, PresentationError> {
    let mdoc = mdoc(credential)?;
    let seed = seed::delivered(credential.credential()).map_err(Unproven::Seed)?;
    let prepared = registry::prepare(
        rulebook,
        choice.system(),
        choice.option().value(),
        zkp.query().query(),
        zkp.formats(),
        mdoc,
        issuer,
        &seed,
        request.session(),
        now,
    )
    .map_err(|refusal| refused(choice.option(), refusal))?;
    Ok(prepared)
}

/// The mdoc of `credential`, the form a nym_auth attestation takes.
///
/// # Errors
///
/// [`Unproven::NotAnMdoc`] for a credential of another form.
fn mdoc<'c>(credential: &'c UsableCredential<'_>) -> Result<&'c Mdoc, Unproven> {
    let Parsed::Mdoc(mdoc) = credential.credential().parsed() else {
        return Err(Unproven::NotAnMdoc);
    };
    Ok(mdoc)
}

/// The registry's refusal of the respond composition, as the wallet reports it. The pair,
/// the tests, the admission, the answer and the statement have the wallet's own refusals
/// (the choice's, the credential's, the prove error's); the query-level refusals — the
/// system, the read, the type — cannot happen here: the matching layer read the same query
/// and chose the same system, so their refusal contradicts the plan, the core's own bug.
fn refused(option: OptionIndex, refusal: Refusal) -> PresentationError {
    match refusal {
        Refusal::Pair(pair) => PresentationError::Choice(ChoiceError::Pair(pair)),
        Refusal::OptionUnknown => PresentationError::Choice(ChoiceError::OptionUnknown(option)),
        Refusal::Unusable(unusable) => PresentationError::Unproven(unproven(unusable)),
        Refusal::Issuer(issuer) => PresentationError::Unproven(Unproven::Issuer(issuer)),
        Refusal::Unanswerable(unanswerable) => PresentationError::Unanswerable(unanswerable),
        Refusal::Prove(prove) => PresentationError::Prove(prove),
        Refusal::UnknownSystem | Refusal::OtherType | Refusal::Rule(_) | Refusal::NoUsablePair => {
            PresentationError::Inconsistent(Inconsistency::Rulebook)
        }
    }
}

/// The registry's credential-test refusal, as the wallet reports it.
fn unproven(unusable: registry::Unusable) -> Unproven {
    match unusable {
        registry::Unusable::OtherDocType => Unproven::OtherDocType,
        registry::Unusable::Unreadable(unreadable) => Unproven::Unreadable(unreadable),
        registry::Unusable::Fails(codes) => Unproven::Fails(codes),
    }
}

/// The attestation of `credential`'s mdoc tested at `now`, usable for `zkp` because `issuer`
/// admits its Document Signer, and the `secret_seed` its issuer delivered.
fn tested(
    credential: &UsableCredential<'_>,
    issuer: &AdmittedIssuer,
    zkp: &ZkpQuery,
    now: DateTime,
) -> Result<(UsableAttestation, SecretSeed), Unproven> {
    let Parsed::Mdoc(mdoc) = credential.credential().parsed() else {
        return Err(Unproven::NotAnMdoc);
    };
    let tested = TestedAttestation::of(mdoc, now)?;
    let attestation = UsableAttestation::new(tested, issuer.clone(), zkp.query())?;
    let seed = seed::delivered(credential.credential())?;
    Ok((attestation, seed))
}
