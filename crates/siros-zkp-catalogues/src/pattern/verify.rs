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
use serde_json::value::RawValue;
use serde_json::Value;
use siros_explain::Explain;
use siros_mdoc::stored::{device_signing_input, DeviceNameSpaces, DocType};
use siros_openid4vp::cbor::Value as Cbor;
use siros_openid4vp::host::Timestamp;
use siros_openid4vp::request::{DcqlRule, Query as CredentialQuery};
use siros_trust::IssuerChain;
use siros_zkp_req::{
    answered_option, InputName, ProofEnvelope, QueryOption, ZkProof, ZkpFormats, ZkpPresentation,
    ZkpReqQuery,
};

use crate::age::{Bounds, Unencodable};
use crate::attestation::DocumentSigner;
use crate::outcome::InvalidRequest;
use crate::prover::{ProofVerifier, Statement};
use crate::system::Unsupported;
use crate::verifier_id::PseudonymValue;
use crate::verify::{
    IssuerKeySetError, OwnQueryFault, ProofEncodingFault, ProofTimeError, Rejection, ResultsFault,
    Verified, VerifyInput,
};

use super::features::Feature;
use super::grammar::{PseudonymItem, Query, Read};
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
    pub(crate) presentation: ZkpPresentation,
    pub(crate) signer: DocumentSigner,
    pub(crate) proof_time: DateTime,
    pub(crate) bounds: Bounds,
    pub(crate) pseudonym: PseudonymValue,
    pub(crate) zk_proof: ZkProof,
}

impl<R: Rulebook + ?Sized> core::fmt::Debug for Checked<R> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Checked")
            .field("query", &self.query)
            .field("option", &self.option)
            .field("spec", &self.spec)
            .field("signer", &self.signer)
            .field("proof_time", &self.proof_time)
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
    let (query, formats) = own_query::<R>(query, client_metadata)?;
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
    let envelope = ProofEnvelope::decode(&presentation.proof)
        .map_err(|e| encoding(ProofEncodingFault::Envelope(e)))?;
    if !spec.admits_zk_proof(&envelope.zk_proof) {
        return Err(encoding(ProofEncodingFault::ZkProofLength));
    }
    if envelope.inputs.len() != 2 {
        return Err(encoding(ProofEncodingFault::Inputs));
    }
    let signer = issuer_certificate(input_of(&envelope, &R::issuer_key_set())?)?;
    let proof_time = proof_time(input_of(&envelope, &R::proof_time_input())?)?;
    let bounds = own_bounds::<R>(&query, &option, spec, proof_time)?;
    let pseudonym_item = query
        .option_pseudonym(&option)
        .ok_or(Rejection::Unsupported(Unsupported::NoPseudonym))?;
    let pseudonym = pseudonym_result(pseudonym_item, &presentation)?;
    Ok(Checked {
        query,
        option,
        spec,
        presentation,
        signer,
        proof_time,
        bounds,
        pseudonym,
        zk_proof: envelope.zk_proof,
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
    if !input.tolerance.admits(input.now, checked.proof_time) {
        return Err(Rejection::ProofTime(ProofTimeError::Tolerance));
    }
    let chain = IssuerChain::new(checked.signer.certificate().clone(), Vec::new());
    let now = u64::try_from(input.now.unix())
        .map(Timestamp)
        .map_err(|_| Rejection::Clock)?;
    chain
        .validate_path(input.trust_anchors, now)
        .map(drop)
        .map_err(|refusal| Rejection::IssuerKeySet(IssuerKeySetError::Untrusted(refusal)))?;
    let (earliest, cutoff) = checked
        .bounds
        .dates()
        .map_err(|Unencodable| Rejection::Unsupported(Unsupported::AgeBounds))?;
    let pseudonym_item = checked
        .query
        .option_pseudonym(&checked.option)
        .ok_or(Rejection::Unsupported(Unsupported::NoPseudonym))?;
    let session_transcript = input.session.transcript.clone();
    let challenge_digest = device_signing_input(
        &session_transcript,
        &DocType::new(R::DOCTYPE),
        &DeviceNameSpaces::empty(),
    )
    .map_err(|_| Rejection::Transcript)?
    .digest();
    let statement = Statement {
        system: checked.spec.tag,
        proof_backend: checked.presentation.proof_backend.clone(),
        issuer: checked.signer.clone(),
        proof_time: checked.proof_time,
        earliest,
        cutoff,
        verifier_input: R::verifier_input(pseudonym_item.pseudonym, &input.session.verifier_id),
        session_transcript,
        challenge_digest,
    };
    verifier
        .verify(&statement, &checked.pseudonym, &checked.zk_proof)
        .map_err(Rejection::Proof)?;
    Ok(Verified {
        system: checked.spec.tag,
        proof_backend: checked.presentation.proof_backend,
        req_set: checked.option.req_set(),
        results: checked.presentation.results,
        issuer: checked.signer,
        proof_time: checked.proof_time,
    })
}

fn encoding(fault: ProofEncodingFault) -> Rejection {
    Rejection::ProofEncoding(fault)
}

/// The Verifier's own query and the formats it offered.
fn own_query<R: Rulebook + ?Sized>(
    query: &Value,
    client_metadata: &Value,
) -> Result<(Query<R>, ZkpFormats), Rejection> {
    let invalid = |rule: InvalidRequest| Rejection::Request(OwnQueryFault::Invalid(rule));
    let refused = |id| Rejection::Request(OwnQueryFault::Dcql(id));
    let dcql = RawValue::from_string(serde_json::json!({ "credentials": [query] }).to_string())
        .map_err(|e| refused(DcqlRule::QueryNotObject(e.into()).id()))?;
    let queries =
        CredentialQuery::read_all(&dcql).map_err(|refusal| refused(refusal.rule().id()))?;
    let query = queries
        .first()
        .ok_or_else(|| refused(DcqlRule::Credentials.id()))?;
    let parsed = ZkpReqQuery::parse(query).map_err(|r| invalid(r.into()))?;
    let formats =
        ZkpFormats::from_client_metadata(client_metadata).map_err(|r| invalid(r.into()))?;
    let query = match Query::<R>::read(parsed).map_err(|r| invalid(r.into()))? {
        Read::Query(query) => *query,
        Read::OtherType => return Err(Rejection::Request(OwnQueryFault::OtherType)),
    };
    Ok((query, formats))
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

/// The pseudonym of `results`: a 32-byte `bstr` under the `pseudonym` item's handle.
fn pseudonym_result(
    item: PseudonymItem<'_>,
    presentation: &ZkpPresentation,
) -> Result<PseudonymValue, Rejection> {
    let value = presentation
        .results
        .iter()
        .find(|(k, _)| k.as_str() == item.ret.as_str())
        .map(|(_, v)| v)
        .ok_or(Rejection::Results(ResultsFault::Absent))?;
    let Cbor::Bytes(bytes) = value else {
        return Err(Rejection::Results(ResultsFault::NotBytes));
    };
    PseudonymValue::try_from(bytes.as_slice())
        .map_err(|e| Rejection::Results(ResultsFault::Length(e)))
}
