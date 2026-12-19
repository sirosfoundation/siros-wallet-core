//! Verification for a configured rulebook (`zkp_req`, Section 4.1).
//!
//! The rulebook supplies the request grammar, supported systems and verifier input.
//! [The shared verifier](crate::verify) reads the proof and enforces the clock, trust
//! and proof checks in the same order as native nym_auth.

use serde_json::Value;
use siros_mdoc::stored::DocType;
use siros_zkp_req::{answered_option, QueryOption, ZkpPresentation};

use crate::age::Bounds;
use crate::date::DateTime;
use crate::prover::ProofVerifier;
use crate::system::Unsupported;
use crate::verify::{parse_query, CheckedProof, OwnQueryFault, Rejection, Verified, VerifyInput};

use super::features::Feature;
use super::grammar::{Query, Read};
use super::systems::{supports, SystemRef, SystemSpec};
use super::Rulebook;

/// A presentation that follows the draft's structure for the Verifier's own request: steps
/// 1 to 5 of `zkp_req`, Section 4.1, `Proof` and its `inputs`, the option's support and
/// the types of `results`. Neither the Verifier's clock, nor its trust configuration, nor
/// the proof has judged it yet.
pub struct Checked<R: Rulebook + ?Sized> {
    query: Query<R>,
    option: QueryOption,
    spec: &'static SystemSpec<R::System>,
    proof: CheckedProof,
}

impl<R: Rulebook + ?Sized> core::fmt::Debug for Checked<R> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Checked")
            .field("query", &self.query)
            .field("option", &self.option)
            .field("spec", &self.spec)
            .field("signer", &self.proof.signer)
            .field("proof_time", &self.proof.proof_time)
            .field("bounds", &self.proof.bounds)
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
    let (parsed, formats) = parse_query(query, client_metadata)?;
    let query = match Query::<R>::read(parsed)
        .map_err(|r| Rejection::Request(OwnQueryFault::Invalid(r.into())))?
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
    let option = option.clone();
    let spec = system.spec();
    let proof = CheckedProof::read(
        presentation,
        (R::issuer_key_set(), R::proof_time_input()),
        spec.zk_proof_len,
        query.option_pseudonym(&option).map(|p| p.ret),
        |time| own_bounds::<R>(&query, &option, spec, time),
    )?;
    Ok(Checked {
        query,
        option,
        spec,
        proof,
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
    checked.proof.verify(
        input,
        verifier,
        super::super::verify::IssuerApproval::Anchors,
        checked.spec.tag,
        checked.option.req_set(),
        || {
            let item = checked
                .query
                .option_pseudonym(&checked.option)
                .ok_or(Rejection::Unsupported(Unsupported::NoPseudonym))?;
            Ok((
                DocType::new(R::DOCTYPE),
                Some(R::verifier_input(
                    item.pseudonym,
                    &input.session.verifier_id,
                )),
            ))
        },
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
