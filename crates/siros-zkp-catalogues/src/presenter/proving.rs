//! The statement of an answer, the device signature, the prover's job and the presentation
//! (system rulebooks, Section 7; `zkp_req`, Section 4).

use std::fmt;

use crate::signature::{verifies, Signature};
use siros_mdoc::stored::{device_signing_input, DeviceNameSpaces, SigStructure};
use siros_openid4vp::cbor::Value as Cbor;
use siros_zkp_req::{
    PairRefusal, ProofEnvelope, QueryOption, ReqSetIndex, ResultKey, ZkpPresentation,
};

use super::answer::{Answer, Unanswerable};
use super::Session;
use crate::age::Unencodable;
use crate::attestation::{OpenedSeed, UsableAttestation};
use crate::catalogue::{Item, NymAuthQuery};
use crate::catalogue::{Prf, Pseudonym};
use crate::outcome::{CredentialCode, ZkpError};
use crate::prover::{
    ProofJob, ProofOutput, Prover, ProverFailure, Statement, ISSUER_KEY_SET, PROOF_TIME,
};
use crate::request::NymAuthRequest;
use crate::rulebook::NymAuthRulebook;
use crate::system::{pair_code, NymAuthSystem, Unsupported};
use crate::verifier_id::{
    aes_block, pseudonym_aes128, pseudonym_sha256, verifier_input, ProverInput, PseudonymValue,
    VerifierInput,
};

/// Why no presentation was made.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{}", self.code())]
pub enum ProveError {
    /// The attestation is usable for another query than the answer's.
    OtherQuery,
    /// The attestation was tested at another date than the pair's proof date.
    ProofDate,
    /// The pair is no longer usable for its option.
    NotUsable(#[source] PairRefusal<Unsupported>),
    /// The credential fails for the option.
    Rejected(Vec<ZkpError>),
    /// The prover made no proof.
    Prover(#[source] ProverFailure),
    /// The prover's pseudonym differs from the catalogue's.
    PseudonymMismatch,
    /// The prover's `zk_proof` breaks the proof backend's length rules.
    ZkProofLength,
    /// The SessionTranscript or `Proof` does not encode as CBOR.
    Encoding,
}

impl ProveError {
    /// The error code for the Verifier (`zkp_req`, Section 5): `access_denied`.
    #[must_use]
    pub fn error_code(&self) -> siros_zkp_req::ErrorCode {
        siros_zkp_req::ErrorCode::AccessDenied
    }

    /// A stable identifier: the code of the pair refusal or the prover; `credential` for a
    /// credential that fails, with its codes in the variant.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::OtherQuery => "other_query",
            Self::ProofDate => "proof_date",
            Self::NotUsable(refusal) => pair_code(refusal),
            Self::Rejected(_) => "credential",
            Self::Prover(e) => e.code(),
            Self::PseudonymMismatch => "pseudonym_mismatch",
            Self::ZkProofLength => "zk_proof_length",
            Self::Encoding => "presentation_unencodable",
        }
    }
}

/// A prover's refusal: `credential_form` rejects the credential (system rulebooks, Section 9),
/// and every other refusal is the prover's.
impl From<ProverFailure> for ProveError {
    fn from(failure: ProverFailure) -> Self {
        match failure {
            ProverFailure::CredentialForm => {
                Self::Rejected(vec![ZkpError::Credential(CredentialCode::CredentialForm)])
            }
            ProverFailure::Cancelled | ProverFailure::Unavailable | ProverFailure::Failed => {
                Self::Prover(failure)
            }
        }
    }
}

impl From<Unanswerable> for ProveError {
    fn from(e: Unanswerable) -> Self {
        match e {
            Unanswerable::OtherQuery => Self::OtherQuery,
            Unanswerable::ProofDate => Self::ProofDate,
            Unanswerable::Layout => {
                Self::Rejected(vec![ZkpError::Credential(CredentialCode::CredentialForm)])
            }
            Unanswerable::Failed(errors) => Self::Rejected(errors),
        }
    }
}

/// A presentation ready for the device signature, then for the prover.
pub struct Prepared {
    statement: Statement<NymAuthSystem>,
    attestation: UsableAttestation,
    seed: OpenedSeed,
    data_to_sign: SigStructure,
    req_set: Option<ReqSetIndex>,
    results: Vec<(ResultKey, Cbor)>,
    pseudonym: PseudonymValue,
}

impl fmt::Debug for Prepared {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Prepared")
            .field("statement", &self.statement)
            .field("req_set", &self.req_set)
            .finish_non_exhaustive()
    }
}

impl Prepared {
    /// The statement of `answer` in the session of `request` (system rulebooks, Section 7).
    ///
    /// # Errors
    ///
    /// [`ProveError::NotUsable`] for an `age_check` bound the system does not encode.
    pub fn new(answer: Answer<'_>, request: &NymAuthRequest<'_>) -> Result<Self, ProveError> {
        build(answer, request.session())
    }

    /// The statement of `answer` in `session`: the `Prepared` of a host that holds the
    /// session's verified facts (its SessionTranscript and `verifier_id`) in place of the
    /// authenticated request, such as the wasm presenter (#45). The host's request validation
    /// stays the authority; this constructor validates nothing.
    ///
    /// # Errors
    ///
    /// [`ProveError::NotUsable`] for an `age_check` bound the system does not encode.
    pub fn in_session(answer: Answer<'_>, session: &Session) -> Result<Self, ProveError> {
        build(answer, session)
    }
}

/// The statement of `answer` in `session`, and the data the device key signs.
fn build(answer: Answer<'_>, session: &Session) -> Result<Prepared, ProveError> {
    let (pair, attestation, seed) = answer.into_parts();
    let pseudonym_item = pair.pseudonym().pseudonym;
    let session_transcript = session.transcript.clone();
    let data_to_sign = device_signing_input(
        &session_transcript,
        &pair
            .option()
            .query()
            .doc_type()
            .ok_or(ProveError::NotUsable(PairRefusal::CredentialType))?,
        &DeviceNameSpaces::empty(),
    )
    .map_err(|_| ProveError::Encoding)?;
    let (earliest, cutoff) = pair.bounds().dates().map_err(|Unencodable| {
        ProveError::NotUsable(PairRefusal::Unsupported(Unsupported::AgeBounds))
    })?;
    let statement = Statement {
        system: pair.system(),
        proof_backend: pair.backend().clone(),
        issuer: attestation.credential().signer().clone(),
        proof_time: attestation.proof_time(),
        earliest,
        cutoff,
        verifier_input: verifier_input(pseudonym_item.config(), &session.verifier_id),
        session_transcript,
        challenge_digest: data_to_sign.digest(),
    };
    let pseudonym = pseudonym_value(
        pseudonym_item,
        seed.secret_seed(),
        &statement.verifier_input,
    )
    .ok_or(ProveError::NotUsable(PairRefusal::Unsupported(
        Unsupported::Prf,
    )))?;
    let option = pair.option();
    let results = results(option.query(), option.option(), &pseudonym);
    Ok(Prepared {
        statement,
        attestation,
        seed,
        data_to_sign,
        req_set: option.option().req_set(),
        results,
        pseudonym,
    })
}

/// The pseudonym of `pseudonym` over the seed and `verifier_input`, by its PRF: `sha-256`
/// (rulebook 0.5) or `aes-128` (nym_auth 0.7), each with the `prover_input` of the `ssc`
/// configurations. `None` for `hashdh-bls12381g1`, which no mdoc system computes.
pub(crate) fn pseudonym_value(
    pseudonym: &Pseudonym,
    seed: &[u8; 16],
    verifier_input: &VerifierInput,
) -> Option<PseudonymValue> {
    match pseudonym.prf() {
        Prf::Sha256 => Some(pseudonym_sha256(
            pseudonym.config(),
            seed,
            &ProverInput::ZEROS,
            verifier_input,
        )),
        Prf::Aes128 => Some(pseudonym_aes128(
            seed,
            &aes_block(pseudonym.config(), &ProverInput::ZEROS, verifier_input),
        )),
        Prf::HashdhBls12381G1 => None,
    }
}

/// `results`: the pseudonym under its handle, `true` under the handle of a function without a
/// result (`zkp_req`, Section 3).
fn results(
    query: &NymAuthQuery,
    option: &QueryOption,
    pseudonym: &PseudonymValue,
) -> Vec<(ResultKey, Cbor)> {
    query
        .option_items(option)
        .filter_map(|(_, item)| {
            let value = match item {
                Item::Pseudonym { .. } => Cbor::Bytes(pseudonym.as_bytes().to_vec()),
                Item::AgeCheck { .. } => Cbor::Bool(true),
            };
            item.ret().map(|handle| (ResultKey::from(handle), value))
        })
        .collect()
}

impl Prepared {
    /// The data the device key signs with ES256: the COSE `Sig_structure` of Section 5.
    #[must_use]
    pub fn data_to_sign(&self) -> &SigStructure {
        &self.data_to_sign
    }

    /// The statement the proof establishes.
    #[must_use]
    pub fn statement(&self) -> &Statement<NymAuthSystem> {
        &self.statement
    }

    /// The pseudonym the catalogue's derivation gives for the session.
    #[must_use]
    pub fn pseudonym(&self) -> &PseudonymValue {
        &self.pseudonym
    }

    /// The prover's job, once the device signature verifies under the MSO's device key.
    ///
    /// # Errors
    ///
    /// `device_binding` for a signature that does not verify.
    pub fn job(
        &self,
        device_signature: &Signature,
    ) -> Result<ProofJob<NymAuthRulebook>, ProveError> {
        let device_key = self.attestation.credential().attested().device_key();
        if !verifies(device_key, self.data_to_sign.as_bytes(), device_signature) {
            return Err(ProveError::Rejected(vec![ZkpError::Credential(
                CredentialCode::DeviceBinding,
            )]));
        }
        Ok(ProofJob::new(
            self.statement.clone(),
            self.attestation.credential().attested().clone(),
            self.seed.clone(),
            device_signature.clone(),
        ))
    }

    /// The presentation of the prover's output (`zkp_req`, Section 4, and the proof backends'
    /// `Proof`).
    ///
    /// # Errors
    ///
    /// [`ProveError::PseudonymMismatch`] when the prover's pseudonym is not the catalogue's,
    /// and [`ProveError::ZkProofLength`] for a `zk_proof` the backend would refuse.
    pub fn assemble(&self, output: &ProofOutput) -> Result<ZkpPresentation, ProveError> {
        if output.pseudonym != self.pseudonym {
            return Err(ProveError::PseudonymMismatch);
        }
        if !self.statement.system.admits_zk_proof(&output.zk_proof) {
            return Err(ProveError::ZkProofLength);
        }
        let envelope = ProofEnvelope {
            inputs: vec![
                (
                    ISSUER_KEY_SET,
                    Cbor::Array(vec![Cbor::Bytes(
                        self.statement.issuer.certificate().der().to_vec(),
                    )]),
                ),
                (
                    PROOF_TIME,
                    Cbor::Tag(
                        0,
                        Box::new(Cbor::Text(self.statement.proof_time.to_string())),
                    ),
                ),
            ],
            zk_proof: output.zk_proof.clone(),
        };
        Ok(ZkpPresentation {
            system_id: self.statement.system.id(),
            proof_backend: self.statement.proof_backend.clone(),
            req_set: self.req_set,
            proof: envelope.encode().map_err(|_| ProveError::Encoding)?,
            results: self.results.clone(),
        })
    }
}

impl Prepared {
    /// The job, the prover and `assemble`, for a host that links a prover.
    ///
    /// # Errors
    ///
    /// [`ProveError`]: the device signature, the prover's failure, or its output.
    pub fn prove(
        &self,
        device_signature: &Signature,
        prover: &dyn Prover<NymAuthRulebook>,
    ) -> Result<ZkpPresentation, ProveError> {
        let job = self.job(device_signature)?;
        let output = prover.prove(&job)?;
        self.assemble(&output)
    }
}
