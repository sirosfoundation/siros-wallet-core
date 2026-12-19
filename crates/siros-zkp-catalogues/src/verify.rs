//! The Verifier's side (`zkp_req`, Section 4.1, and system rulebooks, Sections 4 and 9): it
//! builds the statement from its own request, session, clock and trust configuration, takes
//! only `req_set`, `results` and the prover-supplied values from the presentation, and hands
//! the proof to a system's verifier.
//!
//! Native nym_auth and [configured rulebooks](crate::pattern::verify) select their own
//! option, system, bounds and derivation. They share the envelope checks, clock and trust
//! policy and the final proof check. Each Verifier chooses the entry point directly.

use crate::date::DateTime;
use serde_json::value::RawValue;
use serde_json::Value;
use siros_explain::Explain;
use siros_mdoc::stored::DocType;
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
use crate::system::{admits_length, NymAuthSystem, Unsupported};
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
    statement: Statement<S>,
    req_set: Option<ReqSetIndex>,
    results: Vec<(ResultKey, Cbor)>,
}

impl<S> Verified<S> {
    /// The statement actually accepted by the proof backend.
    pub fn statement(&self) -> &Statement<S> {
        &self.statement
    }

    /// Index of the answered option when the request uses `_req_sets`.
    pub fn req_set(&self) -> Option<ReqSetIndex> {
        self.req_set
    }

    /// Results for exactly the selected option's return handles.
    pub fn results(&self) -> &[(ResultKey, Cbor)] {
        &self.results
    }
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
    /// The leaf differs from the certificate approved by the verifier.
    #[error("unapproved document signer")]
    Unapproved,
    /// The certificate is not one of the systems' form.
    #[error("the certificate is not one of the systems' form")]
    Certificate(#[source] DocumentSignerError),
    /// The certificate has no path to the Verifier's `trust_anchors` at its clock (TR3).
    #[error("the certificate has no path to the Verifier's `trust_anchors` at its clock (TR3)")]
    Untrusted(#[source] PathRefusal),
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
    system: NymAuthSystem,
    proof: CheckedProof,
}

/// The mdoc proof shared by the native and rulebook verifiers. Keep the decoded
/// proof once, dropping the encoded envelope after checking its inputs.
#[derive(Debug, Clone)]
pub(crate) struct CheckedProof {
    proof_backend: ProofBackend,
    results: Vec<(ResultKey, Cbor)>,
    pub(crate) signer: DocumentSigner,
    pub(crate) proof_time: DateTime,
    pub(crate) bounds: Bounds,
    pseudonym: Option<PseudonymValue>,
    zk_proof: ZkProof,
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
        self.system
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
    let (parsed, formats) = parse_query(query, client_metadata)?;
    let query = NymAuthQuery::from_query(parsed)
        .map_err(|r| Rejection::Request(OwnQueryFault::Invalid(r.into())))?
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
    let option = option.clone();
    let proof = CheckedProof::read(
        presentation,
        (ISSUER_KEY_SET, PROOF_TIME),
        system.zk_proof_len(),
        query.option_pseudonym(&option).map(|p| p.ret),
        |time| own_bounds(&query, &option, system, time),
    )?;
    Ok(CheckedPresentation {
        query,
        option,
        system,
        proof,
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
    verify_with(input, verifier, IssuerApproval::Anchors)
}

pub(crate) enum IssuerApproval<'a> {
    Anchors,
    ApprovedLeaf(&'a [u8]),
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
    verify_with(input, verifier, IssuerApproval::ApprovedLeaf(approved_der))
}

fn verify_with(
    input: &VerifyInput<'_>,
    verifier: &dyn ProofVerifier<NymAuthSystem>,
    approval: IssuerApproval<'_>,
) -> Result<Verified<NymAuthSystem>, Rejection> {
    let checked = check_presentation(input.query, input.client_metadata, input.presentation)?;
    checked.proof.verify(
        input,
        verifier,
        approval,
        checked.system,
        checked.option.req_set(),
        || {
            let item = checked.query.option_pseudonym(&checked.option);
            let doc_type = checked
                .query
                .doc_type()
                .ok_or(Rejection::Request(OwnQueryFault::OtherType))?;
            Ok((
                doc_type,
                item.map(|item| {
                    verifier_input(item.pseudonym.config(), &input.session.verifier_id)
                }),
            ))
        },
    )
}

impl CheckedProof {
    /// Read the prover-supplied values. Each profile checks its own option and
    /// derives the age bounds for the claimed proof date before reading results.
    pub(crate) fn read(
        presentation: ZkpPresentation,
        names: (InputName, InputName),
        exact_len: Option<usize>,
        handle: Option<&ReturnHandle>,
        own_bounds: impl FnOnce(DateTime) -> Result<Bounds, Rejection>,
    ) -> Result<Self, Rejection> {
        let envelope = ProofEnvelope::decode(&presentation.proof)
            .map_err(|e| encoding(ProofEncodingFault::Envelope(e)))?;
        if !admits_length(exact_len, &envelope.zk_proof) {
            return Err(encoding(ProofEncodingFault::ZkProofLength));
        }
        if envelope.inputs.len() != 2 {
            return Err(encoding(ProofEncodingFault::Inputs));
        }
        let (issuer_name, time_name) = names;
        let signer = issuer_certificate(input_of(&envelope, &issuer_name)?)?;
        let proof_time = proof_time(input_of(&envelope, &time_name)?)?;
        let bounds = own_bounds(proof_time)?;
        let pseudonym = handle
            .map(|h| pseudonym_result(h, &presentation))
            .transpose()?;
        Ok(Self {
            proof_backend: presentation.proof_backend,
            results: presentation.results,
            signer,
            proof_time,
            bounds,
            pseudonym,
            zk_proof: envelope.zk_proof,
        })
    }

    /// Check freshness and trust before rebuilding the statement from the
    /// Verifier's own option and session, in Section 4 order.
    pub(crate) fn verify<S: Copy>(
        self,
        input: &VerifyInput<'_>,
        verifier: &dyn ProofVerifier<S>,
        approval: IssuerApproval<'_>,
        system: S,
        req_set: Option<ReqSetIndex>,
        binding: impl FnOnce() -> Result<(DocType, Option<VerifierInput>), Rejection>,
    ) -> Result<Verified<S>, Rejection> {
        if !input.tolerance.admits(input.now, self.proof_time) {
            return Err(Rejection::ProofTime(ProofTimeError::Tolerance));
        }
        match approval {
            IssuerApproval::Anchors => {
                let chain = IssuerChain::new(self.signer.certificate().clone(), Vec::new());
                let now = u64::try_from(input.now.unix())
                    .map(Timestamp)
                    .map_err(|_| Rejection::Clock)?;
                chain
                    .validate_path(input.trust_anchors, now)
                    .map(drop)
                    .map_err(|refusal| {
                        Rejection::IssuerKeySet(IssuerKeySetError::Untrusted(refusal))
                    })?;
            }
            IssuerApproval::ApprovedLeaf(der) if self.signer.certificate().der() == der => {}
            IssuerApproval::ApprovedLeaf(_) => {
                return Err(Rejection::IssuerKeySet(IssuerKeySetError::Unapproved))
            }
        }
        let dates = self
            .bounds
            .dates()
            .map_err(|Unencodable| Rejection::Unsupported(Unsupported::AgeBounds))?;
        let (doc_type, verifier_input) = binding()?;
        let (statement, _) = Statement::for_mdoc(
            (system, self.proof_backend),
            self.signer,
            self.proof_time,
            dates,
            verifier_input,
            input.session.transcript.clone(),
            &doc_type,
        )
        .map_err(|_| Rejection::Transcript)?;
        match self.pseudonym {
            Some(pseudonym) => verifier.verify(&statement, &pseudonym, &self.zk_proof),
            None => verifier.verify_age(&statement, &self.zk_proof),
        }
        .map_err(Rejection::Proof)?;
        Ok(Verified {
            statement,
            req_set,
            results: self.results,
        })
    }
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

pub(crate) fn parse_query(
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
    let [Cbor::Bytes(der)] = set.as_slice() else {
        if !set.iter().all(|c| matches!(c, Cbor::Bytes(_))) {
            return Err(encoding(ProofEncodingFault::IssuerKeySet));
        }
        return Err(Rejection::IssuerKeySet(IssuerKeySetError::Count(set.len())));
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

/// The pseudonym of `results`: a 32-byte `bstr` under the `pseudonym` item's handle.
fn pseudonym_result(
    handle: &ReturnHandle,
    presentation: &ZkpPresentation,
) -> Result<PseudonymValue, Rejection> {
    let value = presentation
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
