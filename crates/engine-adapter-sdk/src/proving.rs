//! The wire of an app's `zkp_req` prover (siros-zkp-catalogues' `wire`): the job the engine asks
//! `ProofHost::request_proof` to prove, and the answer the app gives back. An app's prover runs
//! outside the SDK: [`decode_proof_job`] reads and checks the job, and [`encode_proof_answer`]
//! writes its answer. Both forms are deterministic CBOR (RFC 8949, Section 4.2.1); the ask and
//! the answer carry them in base64url.

use std::fmt;

use siros_zkp_catalogues::attestation::Opening;
use siros_zkp_catalogues::prover::{ProofOutput, ProverFailure};
use siros_zkp_catalogues::rulebook::NymAuthRulebook;
use siros_zkp_catalogues::verifier_id::PseudonymValue;
use siros_zkp_catalogues::wire;
use siros_zkp_req::ZkProof;

/// A prover's job, each value rebuilt and checked as the wallet's chain builds it (system
/// rulebooks, Section 7, step 1): the credential holds at `proof_time`, the seed opens its
/// commitment, and the device signature verifies under the MSO's device key. Its `Debug` writes
/// `<redacted>` for the `secret_seed` and for the `birth_date`, the proof's private inputs.
#[derive(uniffi::Record, Clone, PartialEq, Eq)]
pub struct ProofJob {
    /// The system's identifier (zkp_req, Section 4.3): the circuits the proof proves.
    pub system_id: String,
    /// The proof backend the system runs on.
    pub proof_backend: String,
    /// `inputs.issuer_key_set[0]`: the Document Signer certificate, DER, with the issuer key.
    pub issuer_certificate: Vec<u8>,
    /// T, `YYYY-MM-DDThh:mm:ssZ` (system rulebooks, Section 3).
    pub proof_time: String,
    /// E, the earliest birth date, `YYYY-MM-DD`; absent for the system's widest value.
    pub earliest: Option<String>,
    /// C, the latest birth date, `YYYY-MM-DD`; absent for the system's widest value.
    pub cutoff: Option<String>,
    /// `verifier_input` of the `pseudonym` item, 32 bytes. Empty for an SSC age-only proof.
    pub verifier_input: Vec<u8>,
    /// The SessionTranscript's CBOR (ISO/IEC 18013-5, 9.1.5.1).
    pub session_transcript: Vec<u8>,
    /// e2: the SHA-256 of the message the device key signed, 32 bytes.
    pub challenge_digest: Vec<u8>,
    /// The credential's IssuerSigned, as issued.
    pub issuer_signed: Vec<u8>,
    /// The 16-byte `secret_seed` that opens the credential's commitment.
    pub secret_seed: Vec<u8>,
    /// The 10 ASCII bytes `YYYY-MM-DD` of the `birth_date` that nym_auth 0.7's `bsc` commits to, a
    /// private input of its hash circuit; absent for the v1 items' `ssc`.
    pub birth_date: Option<Vec<u8>>,
    /// The device key's ES256 signature on the data to sign, `r ‖ s`.
    pub device_signature: Vec<u8>,
}

impl fmt::Debug for ProofJob {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProofJob")
            .field("system_id", &self.system_id)
            .field("proof_backend", &self.proof_backend)
            .field("issuer_certificate", &self.issuer_certificate)
            .field("proof_time", &self.proof_time)
            .field("earliest", &self.earliest)
            .field("cutoff", &self.cutoff)
            .field("verifier_input", &self.verifier_input)
            .field("session_transcript", &self.session_transcript)
            .field("challenge_digest", &self.challenge_digest)
            .field("issuer_signed", &self.issuer_signed)
            .field("secret_seed", &engine_ports::Redacted)
            .field(
                "birth_date",
                &self.birth_date.as_ref().map(|_| engine_ports::Redacted),
            )
            .field("device_signature", &self.device_signature)
            .finish()
    }
}

/// Why a prover made no proof: the codes of `zkp_req`, Section 5, and of the system rulebooks'
/// Section 9.
#[derive(uniffi::Enum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProverRefusal {
    /// `credential_form`: the credential lies outside the form the system reads.
    CredentialForm,
    /// `prover_cancelled`: the End-User or the app cancelled.
    Cancelled,
    /// `prover_unavailable`: the system's artifacts or prover are not available.
    Unavailable,
    /// `prover_failed`: proving failed.
    Failed,
}

impl From<ProverFailure> for ProverRefusal {
    fn from(failure: ProverFailure) -> Self {
        match failure {
            ProverFailure::CredentialForm => Self::CredentialForm,
            ProverFailure::Cancelled => Self::Cancelled,
            ProverFailure::Unavailable => Self::Unavailable,
            ProverFailure::Failed => Self::Failed,
        }
    }
}

impl From<ProverRefusal> for ProverFailure {
    fn from(refusal: ProverRefusal) -> Self {
        match refusal {
            ProverRefusal::CredentialForm => Self::CredentialForm,
            ProverRefusal::Cancelled => Self::Cancelled,
            ProverRefusal::Unavailable => Self::Unavailable,
            ProverRefusal::Failed => Self::Failed,
        }
    }
}

/// A prover's answer to a job.
#[derive(uniffi::Enum, Clone, Debug, PartialEq, Eq)]
pub enum ProofAnswer {
    /// The proof, as its backend's specification defines `zk_proof`, and the 32-byte pseudonym it
    /// establishes.
    Proved {
        /// `zk_proof`.
        zk_proof: Vec<u8>,
        /// The pseudonym.
        pseudonym: Vec<u8>,
    },
    /// The prover's refusal.
    Refused {
        /// Why.
        refusal: ProverRefusal,
    },
    /// The SSC age-only proof, without a pseudonym.
    ProvedAge {
        /// `zk_proof`.
        zk_proof: Vec<u8>,
    },
}

/// Why the wire gave no job or took no answer.
#[derive(uniffi::Error, Clone, Debug, PartialEq, Eq)]
pub enum ProofWireError {
    /// The bytes hold no job, or a check of the job fails. The app's prover answers `refusal`.
    JobUnread {
        /// The first member that does not read, or the first check that fails.
        reason: String,
        /// The refusal a prover answers for this job.
        refusal: ProverRefusal,
    },
    /// The answer's pseudonym holds this many bytes, where a pseudonym holds 32.
    PseudonymLength {
        /// The length.
        length: u64,
    },
    /// The CBOR encoder refused the answer.
    Encoding {
        /// The encoder's reason.
        reason: String,
    },
}

impl fmt::Display for ProofWireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::JobUnread { reason, refusal } => {
                write!(f, "the job does not read ({reason}); answer {refusal:?}")
            }
            Self::PseudonymLength { length } => {
                write!(
                    f,
                    "the pseudonym holds {length} bytes, where a pseudonym holds 32"
                )
            }
            Self::Encoding { reason } => write!(f, "the answer does not encode: {reason}"),
        }
    }
}

/// The job that `job` holds on siros-zkp-catalogues' wire: the bytes of `ProofParams::job`,
/// base64url-decoded.
///
/// # Errors
///
/// [`ProofWireError::JobUnread`]: the first member that does not read or the first check that
/// fails, and the refusal the app's prover answers with [`encode_proof_answer`].
#[uniffi::export]
pub fn decode_proof_job(job: Vec<u8>) -> Result<ProofJob, ProofWireError> {
    let decoded = siros_zkp_catalogues::prover::ProofJob::<NymAuthRulebook>::decode(&job).map_err(
        |unread| ProofWireError::JobUnread {
            reason: unread.to_string(),
            refusal: unread.failure().into(),
        },
    )?;
    let statement = decoded.statement();
    let birth_date = match decoded.opening() {
        Opening::Ssc => None,
        Opening::Bsc(birth_date) => Some(birth_date.as_bytes().to_vec()),
    };
    Ok(ProofJob {
        system_id: statement.system.id().as_str().to_owned(),
        proof_backend: statement.proof_backend.as_str().to_owned(),
        issuer_certificate: statement.issuer.certificate().der().to_vec(),
        proof_time: statement.proof_time.to_string(),
        earliest: statement.earliest.map(|date| date.to_string()),
        cutoff: statement.cutoff.map(|date| date.to_string()),
        verifier_input: statement
            .verifier_input
            .map(|input| input.as_bytes().to_vec())
            .unwrap_or_default(),
        session_transcript: statement.session_transcript.as_bytes().to_vec(),
        challenge_digest: statement.challenge_digest.as_bytes().to_vec(),
        issuer_signed: decoded.issuer_signed().to_vec(),
        secret_seed: decoded.secret_seed().to_vec(),
        birth_date,
        device_signature: decoded.device_signature().as_bytes().to_vec(),
    })
}

/// `answer` on siros-zkp-catalogues' wire: the bytes of `ProofResult::answer`, before their
/// base64url.
///
/// # Errors
///
/// [`ProofWireError::PseudonymLength`] for a pseudonym of another length than 32 bytes, and
/// [`ProofWireError::Encoding`] when the CBOR encoder refuses.
#[uniffi::export]
pub fn encode_proof_answer(answer: ProofAnswer) -> Result<Vec<u8>, ProofWireError> {
    let answer = match answer {
        ProofAnswer::Proved {
            zk_proof,
            pseudonym,
        } => {
            let length = pseudonym.len() as u64;
            let pseudonym = <[u8; 32]>::try_from(pseudonym)
                .map_err(|_| ProofWireError::PseudonymLength { length })?;
            wire::ProofAnswer::Proved(ProofOutput {
                zk_proof: ZkProof::new(zk_proof),
                pseudonym: Some(PseudonymValue::new(pseudonym)),
            })
        }
        ProofAnswer::ProvedAge { zk_proof } => wire::ProofAnswer::Proved(ProofOutput {
            zk_proof: ZkProof::new(zk_proof),
            pseudonym: None,
        }),
        ProofAnswer::Refused { refusal } => wire::ProofAnswer::Refused(refusal.into()),
    };
    answer.encode().map_err(|e| ProofWireError::Encoding {
        reason: e.to_string(),
    })
}
