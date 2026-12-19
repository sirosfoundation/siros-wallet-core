//! The Verifier's spine (`zkp_req`, Section 4.1, and system rulebooks, Sections 4 and 9):
//! it builds the statement from its own request, session, clock and trust configuration,
//! takes only `req_set`, `results` and the prover-supplied values from the presentation,
//! and hands the proof to a system's verifier — the last phase of the standard pattern
//! (verify).
//!
//! The pattern owns the checks; the rulebook owns the assertions — which function has a
//! result, the names of the proof inputs, the systems table and the derivations the
//! statement rebuild runs. The vocabulary — [`Rejection`], [`Verified`], [`Tolerance`](crate::verify::Tolerance),
//! the fault types — is the reference's, so both paths refuse with the same values.

use crate::date::DateTime;
use serde_json::Value;
use siros_mdoc::stored::DocType;
use siros_zkp_req::{answered_option, QueryOption, ZkpPresentation};

use crate::age::Bounds;
use crate::prover::ProofVerifier;
use crate::system::Unsupported;
use crate::verifier_id::PseudonymValue;
use crate::verify::{
    admit_signer, read_offer, CheckedProof, OwnQueryFault, Rejection, Verified, VerifyInput,
};

use super::features::Feature;
use super::grammar::{Query, Read};
use super::systems::{supports, SystemRef, SystemSpec};
use super::Rulebook;

/// A presentation that follows the draft's structure for the Verifier's own request: steps
/// 1 to 5 of `zkp_req`, Section 4.1, `Proof` and its `inputs`, the option's support and
/// the types of `results`. Neither the Verifier's clock, nor its trust configuration, nor
/// the proof has judged it yet.
pub struct Checked<R: Rulebook + ?Sized> {
    pub(crate) query: Query<R>,
    pub(crate) option: QueryOption,
    pub(crate) spec: &'static SystemSpec<R::System>,
    proof: CheckedProof<R::System>,
    pub(crate) bounds: Bounds,
    pub(crate) pseudonym: PseudonymValue,
}

impl<R: Rulebook + ?Sized> core::fmt::Debug for Checked<R> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Checked")
            .field("query", &self.query)
            .field("option", &self.option)
            .field("spec", &self.spec)
            .field("proof_time", &self.proof.proof_time)
            .field("bounds", &self.bounds)
            .finish_non_exhaustive()
    }
}

/// Checks the structure of a presentation for the Verifier's own query.
///
/// # Errors
///
/// [`Rejection`]: the first check that fails.
pub fn check_presentation<R: Rulebook + ?Sized>(
    query: &Value,
    client_metadata: &Value,
    presentation: &[u8],
) -> Result<Checked<R>, Rejection> {
    let (query, formats) = read_offer(query, client_metadata)?;
    let query = match Query::<R>::read(query)
        .map_err(|e| Rejection::Request(OwnQueryFault::Invalid(e.into())))?
    {
        Read::Query(query) => *query,
        Read::OtherType => return Err(Rejection::Request(OwnQueryFault::OtherType)),
    };
    let presentation = ZkpPresentation::decode(presentation).map_err(Rejection::Presentation)?;
    let (option, system) = answered_option(
        query.query(),
        &formats,
        &presentation,
        |id| SystemSpec::<R::System>::find::<R>(id).map(|spec| SystemRef::<R>::of(spec)),
        |item| Feature::has_result(R::FEATURES, item.fn_id().as_str()),
    )
    .map_err(Rejection::Structure)?;
    if !siros_zkp_req::System::proves_over(&system, query.query().credential_type()) {
        return Err(Rejection::Request(OwnQueryFault::OtherType));
    }
    let option = option.clone();
    let spec = system.spec();
    let proof = CheckedProof::read(
        spec.tag,
        presentation,
        &R::issuer_key_set(),
        &R::proof_time_input(),
        |zk| spec.admits_zk_proof(zk),
    )?;
    let bounds = own_bounds::<R>(&query, &option, spec, proof.proof_time)?;
    let pseudonym_item = query
        .option_pseudonym(&option)
        .ok_or(Rejection::Unsupported(Unsupported::NoPseudonym))?;
    let pseudonym = proof.pseudonym(pseudonym_item.ret)?;
    Ok(Checked {
        query,
        option,
        spec,
        proof,
        bounds,
        pseudonym,
    })
}

/// Verifies a presentation for one query, for any rulebook: the statement the rebuild
/// constructs carries the rulebook's own system tag, and the verifier the phase hands the
/// proof to is the one for that tag — the generic interface's instantiation
/// (`ProofVerifier<R::System>`; nym_auth's is `ProofVerifier<NymAuthSystem>`).
///
/// # Errors
///
/// [`Rejection`]: the first check that fails.
pub fn verify<R: Rulebook + ?Sized>(
    input: &VerifyInput<'_>,
    verifier: &dyn ProofVerifier<R::System>,
) -> Result<Verified<R::System>, Rejection> {
    let checked = check_presentation::<R>(input.query, input.client_metadata, input.presentation)?;
    checked.proof.admit(input.now, input.tolerance, |signer| {
        admit_signer(signer, input.now, input.trust_anchors)
    })?;
    let item = checked
        .query
        .option_pseudonym(&checked.option)
        .ok_or(Rejection::Unsupported(Unsupported::NoPseudonym))?;
    let binding = R::verifier_input(item.pseudonym, &input.session.verifier_id);
    checked.proof.verify(
        input.session,
        DocType::new(R::DOCTYPE),
        checked.bounds,
        checked.option.req_set(),
        Some((binding, checked.pseudonym)),
        verifier,
    )
}

/// E and C of the Verifier's own option at the proof date, which the system must support.
fn own_bounds<R: Rulebook + ?Sized>(
    query: &Query<R>,
    option: &QueryOption,
    spec: &SystemSpec<R::System>,
    proof_time: DateTime,
) -> Result<Bounds, Rejection> {
    let bounds = query.option_bounds(option, proof_time.date());
    supports::<R>(
        spec,
        query.option_pseudonym(option).map(|item| item.pseudonym),
        &bounds,
    )
    .map_err(Rejection::Unsupported)?;
    Ok(bounds)
}
