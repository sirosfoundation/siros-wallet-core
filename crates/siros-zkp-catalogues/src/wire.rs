//! The wire form of a prover's job and of its answer: what a host's prover receives when it runs
//! outside the process that prepared the presentation, such as a browser's proving module or a
//! mobile app's prover. Each form is one CBOR map with text keys, in the deterministic encoding
//! (RFC 8949, Section 4.2.1).
//!
//! A job on the wire:
//!
//! ```text
//! ProofJob = {
//!   "system_id": tstr,                 ; the system (zkp_req, Section 4.3)
//!   "proof_backend": tstr,             ; a backend the system runs on
//!   "issuer_signed": bstr,             ; the credential's IssuerSigned, as issued
//!   "secret_seed": bstr .size 16,      ; the seed that opens its commitment
//!   "proof_time": tstr,                ; T, YYYY-MM-DDThh:mm:ssZ (system rulebooks, Section 3)
//!   ? "earliest": tstr,                ; E, YYYY-MM-DD; absent for the system's widest value
//!   ? "cutoff": tstr,                  ; C, YYYY-MM-DD; absent for the system's widest value
//!   ? "verifier_input": bstr .size 32, ; present exactly for pseudonym proofs
//!   "session_transcript": bstr,        ; the SessionTranscript's CBOR (ISO/IEC 18013-5, 9.1.5.1)
//!   "device_signature": bstr .size 64, ; the device key's ES256 signature, r ‖ s
//! }
//! ```
//!
//! [`ProofJob::decode`] rebuilds every value a job holds from these members. It tests the
//! credential at T, opens its commitment with the seed, and checks the device signature over the
//! `DeviceAuthentication` of the credential's `docType` in the session (system rulebooks,
//! Sections 5 and 7). So a decoded job holds what the wallet's chain established.
//!
//! An answer on the wire, a proof or the prover's refusal:
//!
//! ```text
//! ProofAnswer = { "zk_proof": bstr, ? "pseudonym": bstr .size 32 } / { "refused": tstr }
//! ```
//!
//! Age-only assertion jobs and answers omit `verifier_input` and `pseudonym`.
//! `refused` is a [`ProverFailure`] code: `credential_form`, `prover_cancelled`,
//! `prover_unavailable` or `prover_failed`.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use siros_mdoc::stored::{device_signing_input, DeviceNameSpaces, StoredMdoc};
use siros_mdoc::SessionTranscript;
use siros_openid4vp::cbor::{self, CborError, Value};
use siros_zkp_req::{ProofBackend, SystemId, ZkProof};
use zeroize::Zeroizing;

use crate::attestation::{OpenedSeed, SecretSeed, TestedAttestation, Unusable};
use crate::date::{Date, DateTime};
use crate::prover::{ProofJob, ProofOutput, Prover, ProverFailure, Statement};
use crate::rulebook::NymAuthRulebook;
use crate::signature::{verifies, Signature, SignatureAlgorithm};
use crate::system::NymAuthSystem;
use crate::verifier_id::{PseudonymValue, VerifierInput};

/// The members of a job on the wire, in the deterministic encoding's order of their keys.
const SYSTEM_ID: &str = "system_id";
const PROOF_BACKEND: &str = "proof_backend";
const ISSUER_SIGNED: &str = "issuer_signed";
const SECRET_SEED: &str = "secret_seed";
const PROOF_TIME: &str = "proof_time";
const EARLIEST: &str = "earliest";
const CUTOFF: &str = "cutoff";
const VERIFIER_INPUT: &str = "verifier_input";
const SESSION_TRANSCRIPT: &str = "session_transcript";
const DEVICE_SIGNATURE: &str = "device_signature";
/// The members of an answer.
const ZK_PROOF: &str = "zk_proof";
const PSEUDONYM: &str = "pseudonym";
const REFUSED: &str = "refused";

/// Why bytes are no job of a nym_auth system.
#[derive(Debug, thiserror::Error)]
pub enum JobUnread {
    /// The bytes are no single CBOR data item.
    #[error("no CBOR data item")]
    Cbor(#[from] CborError),
    /// The item is no map with text keys, each key once.
    #[error("no map with text keys, each once")]
    NotMap,
    /// A member is absent, of another type, of another length, or unknown.
    #[error("the member {0} is absent, of another type or length, or unknown")]
    Member(&'static str),
    /// `system_id` names no nym_auth system, or `proof_backend` no backend it runs on.
    #[error("the system or its backend is unknown")]
    System,
    /// `proof_time`, `earliest` or `cutoff` is no time of its form.
    #[error("a time or a date breaks its form")]
    Time,
    /// `session_transcript` is no SessionTranscript.
    #[error("the session transcript does not read")]
    Transcript,
    /// `issuer_signed` is no IssuerSigned of ISO/IEC 18013-5.
    #[error("the credential does not read as an mdoc")]
    Mdoc,
    /// The credential is no nym_auth attestation, or fails its tests at T.
    #[error("the credential is unusable: {0}")]
    Credential(#[source] Unusable),
    /// The credential's layout is no layout the system reads.
    #[error("the system reads no credential of this layout")]
    Layout,
    /// The seed opens no commitment of the credential.
    #[error("the seed opens no commitment")]
    Seed,
    /// The device signature does not verify under the MSO's device key.
    #[error("the device signature does not verify")]
    DeviceBinding,
}

impl JobUnread {
    /// The refusal a prover answers for an unreadable job: `credential_form` for a credential
    /// outside the system's form, `prover_failed` otherwise.
    #[must_use]
    pub fn failure(&self) -> ProverFailure {
        match self {
            Self::Mdoc
            | Self::Credential(Unusable::Unreadable(_) | Unusable::OtherDocType)
            | Self::Layout => ProverFailure::CredentialForm,
            Self::Cbor(_)
            | Self::NotMap
            | Self::Member(_)
            | Self::System
            | Self::Time
            | Self::Transcript
            | Self::Credential(Unusable::Fails(_))
            | Self::Seed
            | Self::DeviceBinding => ProverFailure::Failed,
        }
    }
}

/// The text-keyed members of a CBOR map, each key once.
fn members(item: &Value) -> Result<Vec<(&str, &Value)>, JobUnread> {
    let Value::Map(entries) = item else {
        return Err(JobUnread::NotMap);
    };
    let mut read: Vec<(&str, &Value)> = Vec::with_capacity(entries.len());
    for (key, value) in entries {
        let key = key.as_text().ok_or(JobUnread::NotMap)?;
        if read.iter().any(|(seen, _)| *seen == key) {
            return Err(JobUnread::NotMap);
        }
        read.push((key, value));
    }
    Ok(read)
}

/// The members of a map, taken by name once each; a member left over is unknown.
struct Taken<'v>(Vec<Option<(&'v str, &'v Value)>>);

impl<'v> Taken<'v> {
    fn of(members: Vec<(&'v str, &'v Value)>) -> Self {
        Self(members.into_iter().map(Some).collect())
    }

    fn optional(&mut self, name: &'static str) -> Option<&'v Value> {
        self.0
            .iter_mut()
            .find(|member| member.is_some_and(|(key, _)| key == name))
            .and_then(Option::take)
            .map(|(_, value)| value)
    }

    fn required(&mut self, name: &'static str) -> Result<&'v Value, JobUnread> {
        self.optional(name).ok_or(JobUnread::Member(name))
    }

    fn text(&mut self, name: &'static str) -> Result<&'v str, JobUnread> {
        self.required(name)?
            .as_text()
            .ok_or(JobUnread::Member(name))
    }

    fn optional_text(&mut self, name: &'static str) -> Result<Option<&'v str>, JobUnread> {
        self.optional(name)
            .map(|value| value.as_text().ok_or(JobUnread::Member(name)))
            .transpose()
    }

    fn bytes(&mut self, name: &'static str) -> Result<&'v [u8], JobUnread> {
        self.required(name)?
            .as_bytes()
            .map(Vec::as_slice)
            .ok_or(JobUnread::Member(name))
    }

    fn array<const N: usize>(&mut self, name: &'static str) -> Result<[u8; N], JobUnread> {
        self.bytes(name)?
            .try_into()
            .map_err(|_| JobUnread::Member(name))
    }

    /// Every member was taken.
    fn finish(self) -> Result<(), JobUnread> {
        if self.0.iter().any(Option::is_some) {
            Err(JobUnread::Member("an unknown member"))
        } else {
            Ok(())
        }
    }
}

/// A date of `YYYY-MM-DD`, when the member is present.
fn date(text: Option<&str>) -> Result<Option<Date>, JobUnread> {
    text.map(|text| Date::parse(text).ok_or(JobUnread::Time))
        .transpose()
}

impl ProofJob<NymAuthRulebook> {
    /// The job on the wire (module documentation). The encoding holds the secret seed.
    ///
    /// # Errors
    ///
    /// ciborium cannot write a member.
    pub fn encode(&self) -> Result<Vec<u8>, CborError> {
        let statement = self.statement();
        let text = |value: &str| Value::Text(value.to_owned());
        let bytes = |value: &[u8]| Value::Bytes(value.to_vec());
        let mut entries = vec![
            (text(SYSTEM_ID), text(statement.system.id().as_str())),
            (text(PROOF_BACKEND), text(statement.proof_backend.as_str())),
            (text(ISSUER_SIGNED), bytes(self.issuer_signed())),
            (text(SECRET_SEED), bytes(self.secret_seed())),
            (text(PROOF_TIME), text(&statement.proof_time.to_string())),
            (
                text(SESSION_TRANSCRIPT),
                bytes(statement.session_transcript.as_bytes()),
            ),
            (
                text(DEVICE_SIGNATURE),
                bytes(self.device_signature().as_bytes()),
            ),
        ];
        if let Some(input) = &statement.verifier_input {
            entries.push((text(VERIFIER_INPUT), bytes(input.as_bytes())));
        }
        if let Some(earliest) = statement.earliest {
            entries.push((text(EARLIEST), text(&earliest.to_string())));
        }
        if let Some(cutoff) = statement.cutoff {
            entries.push((text(CUTOFF), text(&cutoff.to_string())));
        }
        cbor::encode_deterministic(&Value::Map(entries))
    }

    /// The job that `bytes` hold on the wire (module documentation), its values rebuilt and
    /// checked as the wallet's chain builds them (system rulebooks, Section 7, step 1).
    ///
    /// # Errors
    ///
    /// [`JobUnread`]: the first member that does not read, or the first check that fails.
    pub fn decode(bytes: &[u8]) -> Result<Self, JobUnread> {
        let item = cbor::decode_definite(bytes, cbor::MAX_DEPTH)?;
        let mut taken = Taken::of(members(&item)?);
        let system = NymAuthSystem::from_id(&SystemId::new(taken.text(SYSTEM_ID)?))
            .ok_or(JobUnread::System)?;
        let proof_backend = ProofBackend::new(taken.text(PROOF_BACKEND)?);
        if !system.runs_on(&proof_backend) {
            return Err(JobUnread::System);
        }
        let issuer_signed = taken.bytes(ISSUER_SIGNED)?;
        let secret_seed = SecretSeed::new(Zeroizing::new(taken.array::<16>(SECRET_SEED)?));
        let proof_time = DateTime::parse(taken.text(PROOF_TIME)?).ok_or(JobUnread::Time)?;
        let earliest = date(taken.optional_text(EARLIEST)?)?;
        let cutoff = date(taken.optional_text(CUTOFF)?)?;
        let verifier_input = if system.age_only() {
            // A supplied verifier_input is then an unknown member, rejected by finish.
            None
        } else {
            Some(VerifierInput::new(taken.array::<32>(VERIFIER_INPUT)?))
        };
        let session_transcript =
            SessionTranscript::decode(taken.bytes(SESSION_TRANSCRIPT)?.to_vec())
                .map_err(|_| JobUnread::Transcript)?;
        let device_signature =
            Signature::parse(SignatureAlgorithm::Es256, taken.bytes(DEVICE_SIGNATURE)?)
                .map_err(|_| JobUnread::Member(DEVICE_SIGNATURE))?;
        taken.finish()?;

        let mdoc = StoredMdoc::parse(&URL_SAFE_NO_PAD.encode(issuer_signed))
            .map_err(|_| JobUnread::Mdoc)?;
        let tested = TestedAttestation::of(&mdoc, proof_time).map_err(JobUnread::Credential)?;
        let credential = tested.credential();
        if !credential.attested().supports(system) {
            return Err(JobUnread::Layout);
        }
        let (seed, _) = OpenedSeed::open(credential, &secret_seed).map_err(|_| JobUnread::Seed)?;
        let data_to_sign = device_signing_input(
            &session_transcript,
            mdoc.doc_type(),
            &DeviceNameSpaces::empty(),
        )
        .map_err(|_| JobUnread::Transcript)?;
        if !verifies(
            credential.attested().device_key(),
            data_to_sign.as_bytes(),
            &device_signature,
        ) {
            return Err(JobUnread::DeviceBinding);
        }
        let statement = Statement {
            system,
            proof_backend,
            issuer: credential.signer().clone(),
            proof_time,
            earliest,
            cutoff,
            verifier_input,
            session_transcript,
            challenge_digest: data_to_sign.digest(),
        };
        Ok(Self::new(
            statement,
            credential.attested().clone(),
            seed,
            device_signature,
        ))
    }
}

/// A prover's answer to a job: the proof, or why it made none.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProofAnswer {
    /// The proof and the pseudonym it establishes.
    Proved(ProofOutput),
    /// The prover's refusal.
    Refused(ProverFailure),
}

/// Why bytes are no answer of a prover.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AnswerUnread {
    /// The bytes are no single CBOR map with text keys, each once.
    #[error("no CBOR map with text keys, each once")]
    NotMap,
    /// The map holds neither a proof nor a refusal, or holds a member of another type or
    /// length.
    #[error("neither a proof nor a refusal")]
    Form,
    /// `refused` is no refusal code.
    #[error("the refusal {0} is no prover refusal")]
    Code(String),
}

impl ProofAnswer {
    /// What `prover` answers to the job that `job` holds on the wire: its proof, or its refusal.
    /// A job that does not decode gets the refusal [`JobUnread::failure`] names.
    #[must_use]
    pub fn of(job: &[u8], prover: &dyn Prover<NymAuthRulebook>) -> Self {
        match ProofJob::decode(job) {
            Ok(job) => match prover.prove(&job) {
                Ok(output) => Self::Proved(output),
                Err(failure) => Self::Refused(failure),
            },
            Err(unread) => Self::Refused(unread.failure()),
        }
    }

    /// The answer on the wire (module documentation).
    ///
    /// # Errors
    ///
    /// ciborium cannot write a member.
    pub fn encode(&self) -> Result<Vec<u8>, CborError> {
        let text = |value: &str| Value::Text(value.to_owned());
        let entries = match self {
            Self::Proved(output) => {
                let mut entries = vec![(
                    text(ZK_PROOF),
                    Value::Bytes(output.zk_proof.as_bytes().to_vec()),
                )];
                if let Some(pseudonym) = &output.pseudonym {
                    entries.push((text(PSEUDONYM), Value::Bytes(pseudonym.as_bytes().to_vec())));
                }
                entries
            }
            Self::Refused(failure) => vec![(text(REFUSED), text(failure.code()))],
        };
        cbor::encode_deterministic(&Value::Map(entries))
    }

    /// The answer that `bytes` hold on the wire.
    ///
    /// # Errors
    ///
    /// [`AnswerUnread`]: the bytes are no answer, or the refusal no code of [`ProverFailure`].
    pub fn decode(bytes: &[u8]) -> Result<Self, AnswerUnread> {
        let item =
            cbor::decode_definite(bytes, cbor::MAX_DEPTH).map_err(|_| AnswerUnread::NotMap)?;
        let mut taken = Taken::of(members(&item).map_err(|_| AnswerUnread::NotMap)?);
        let answer = if let Some(code) = taken.optional(REFUSED) {
            let code = code.as_text().ok_or(AnswerUnread::Form)?;
            Self::Refused(
                ProverFailure::of_code(code).ok_or_else(|| AnswerUnread::Code(code.to_owned()))?,
            )
        } else {
            let zk_proof = taken.bytes(ZK_PROOF).map_err(|_| AnswerUnread::Form)?;
            let pseudonym = taken
                .optional(PSEUDONYM)
                .map(|value| {
                    let bytes = value.as_bytes().ok_or(AnswerUnread::Form)?;
                    PseudonymValue::try_from(bytes.as_slice()).map_err(|_| AnswerUnread::Form)
                })
                .transpose()?;
            Self::Proved(ProofOutput {
                zk_proof: ZkProof::new(zk_proof.to_vec()),
                pseudonym,
            })
        };
        taken.finish().map_err(|_| AnswerUnread::Form)?;
        Ok(answer)
    }
}
