//! The interface to the provers, generic over the rulebook (G4, the algorithm-agility core,
//! #198): a host implements it with a system's prover and verifier, such as those of
//! zk-cred-longfellow and zk-cred-vega; this crate holds no prover. The trait and its types
//! carry the rulebook's system tag ([`Rulebook::System`](crate::pattern::Rulebook)) and its
//! typed attestation ([`Rulebook::Attestation`](crate::pattern::Rulebook)), not nym_auth's; a
//! new circuit family reaches this seam as a new rulebook's host library, without touching the
//! core. nym_auth is the instantiation — `Prover<NymAuthRulebook>` and
//! `ProofVerifier<NymAuthSystem>` — which the backends of `proving/` and the wasm presenter
//! implement.
//!
//! Both sides build the same [`Statement`] (system rulebooks, Section 4): the Wallet from the
//! credential and the session, the Verifier from its own request, session, clock and trust
//! configuration and from the prover-supplied values of the presentation.

use crate::date::{Date, DateTime};
use crate::signature::Signature;
use siros_mdoc::stored::{
    device_signing_input, DeviceNameSpaces, DocType, MessageDigest, SigStructure,
};
use siros_mdoc::SessionTranscript;
use siros_openid4vp::cbor::CborError;
#[cfg(feature = "request")]
use siros_openid4vp::cbor::Value as Cbor;
use siros_zkp_req::{InputName, ProofBackend, ZkProof};
#[cfg(feature = "request")]
use siros_zkp_req::{ProofEnvelope, ReqSetIndex, ResultKey, SystemId, ZkpPresentation};

use crate::attestation::{DocumentSigner, OpenedSeed, Opening};
use crate::pattern::Rulebook;
use crate::verifier_id::{PseudonymValue, VerifierInput};

/// `Proof.inputs.issuer_key_set`: the Document Signer certificate (system rulebooks, Section 3).
pub(crate) const ISSUER_KEY_SET: InputName = InputName::from_static("issuer_key_set");
/// `Proof.inputs.proof_time`: T (system rulebooks, Section 3).
pub(crate) const PROOF_TIME: InputName = InputName::from_static("proof_time");

/// The public values of a proof, over the rulebook's [`System`](Rulebook::System) tag. The
/// statement carries no rulebook-owned data beyond the tag: its members are the class's
/// (pseudonymous mdoc rulebooks, the review's §9) — the attestation form's Document Signer,
/// the verifier-scoped derivation's input — and the protocol's (the backend, T, E and C, the
/// session transcript, e2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Statement<S> {
    /// The rulebook's system — the circuits the proof proves.
    pub system: S,
    /// The proof backend.
    pub proof_backend: ProofBackend,
    /// `inputs.issuer_key_set[0]`: the Document Signer certificate, with the issuer key Q.
    pub issuer: DocumentSigner,
    /// T: `inputs.proof_time`.
    pub proof_time: DateTime,
    /// E, the earliest birth date; `None` for the system's widest value.
    pub earliest: Option<Date>,
    /// C, the latest birth date; `None` for the system's widest value.
    pub cutoff: Option<Date>,
    /// `verifier_input` of the `pseudonym` item.
    pub verifier_input: VerifierInput,
    /// The `SessionTranscript`, which seeds Longfellow's transcript.
    pub session_transcript: SessionTranscript,
    /// e2: the SHA-256 of the message the device key signed.
    pub challenge_digest: MessageDigest,
}

impl<S> Statement<S> {
    /// System rulebooks, Sections 4–5. Derive e2 from the exact COSE input for this
    /// transcript and docType. The wallet and verifier each supply their own session,
    /// selected system, admitted signer, bounds and verifier-scoped derivation.
    pub(crate) fn for_mdoc(
        pair: (S, ProofBackend),
        issuer: DocumentSigner,
        proof_time: DateTime,
        dates: (Option<Date>, Option<Date>),
        verifier_input: VerifierInput,
        session_transcript: SessionTranscript,
        doc_type: &DocType,
    ) -> Result<(Self, SigStructure), CborError> {
        let data_to_sign =
            device_signing_input(&session_transcript, doc_type, &DeviceNameSpaces::empty())?;
        let (system, proof_backend) = pair;
        let (earliest, cutoff) = dates;
        let statement = Self {
            system,
            proof_backend,
            issuer,
            proof_time,
            earliest,
            cutoff,
            verifier_input,
            session_transcript,
            challenge_digest: data_to_sign.digest(),
        };
        Ok((statement, data_to_sign))
    }

    /// The two mdoc proof inputs (system rulebooks, Section 3) and the response
    /// (`zkp_req`, Section 4) once the system has accepted the prover output.
    #[cfg(feature = "request")]
    pub(crate) fn presentation(
        &self,
        system_id: SystemId,
        names: (InputName, InputName),
        req_set: Option<ReqSetIndex>,
        results: &[(ResultKey, Cbor)],
        zk_proof: &ZkProof,
    ) -> Result<ZkpPresentation, CborError> {
        let (issuer_key_set, proof_time) = names;
        let envelope = ProofEnvelope {
            inputs: vec![
                (
                    issuer_key_set,
                    Cbor::Array(vec![Cbor::Bytes(self.issuer.certificate().der().to_vec())]),
                ),
                (
                    proof_time,
                    Cbor::Tag(0, Box::new(Cbor::Text(self.proof_time.to_string()))),
                ),
            ],
            zk_proof: zk_proof.clone(),
        };
        Ok(ZkpPresentation {
            system_id,
            proof_backend: self.proof_backend.clone(),
            req_set,
            proof: envelope.encode()?,
            results: results.to_vec(),
        })
    }
}

/// What a prover needs to prove a [`Statement`] (system rulebooks, Section 7), over the
/// rulebook `R`: the statement, the rulebook's typed attestation — the witness half,
/// [`Rulebook::issuer_signed`] of which the prover reads — the seed that opens its
/// commitment, and the device signature.
pub struct ProofJob<R: Rulebook + ?Sized> {
    statement: Statement<R::System>,
    attestation: R::Attestation,
    seed: OpenedSeed,
    device_signature: Signature,
}

impl<R: Rulebook + ?Sized> ProofJob<R> {
    /// The job for `statement`. `device_signature` verifies under the MSO's device key.
    #[cfg(feature = "request")]
    pub(crate) fn new(
        statement: Statement<R::System>,
        attestation: R::Attestation,
        seed: OpenedSeed,
        device_signature: Signature,
    ) -> Self {
        Self {
            statement,
            attestation,
            seed,
            device_signature,
        }
    }

    /// The public values.
    #[must_use]
    pub fn statement(&self) -> &Statement<R::System> {
        &self.statement
    }

    /// The credential's `IssuerSigned`, as issued — the rulebook's [`Rulebook::issuer_signed`]
    /// of the attestation the job carries.
    #[must_use]
    pub fn issuer_signed(&self) -> &[u8] {
        R::issuer_signed(&self.attestation)
    }

    /// The rulebook's typed attestation.
    #[must_use]
    pub fn attestation(&self) -> &R::Attestation {
        &self.attestation
    }

    /// What the seed opened: `ssc` of the v1 items, or `bsc` with its `birth_date`, a private
    /// input of nym_auth 0.7's hash circuit (`systems/longfellow-nym_auth-0.7.md`, Section 7).
    #[must_use]
    pub fn opening(&self) -> &Opening {
        self.seed.opening()
    }

    /// The 16-byte `secret_seed`. It is zeroed when the job is dropped.
    #[must_use]
    pub fn secret_seed(&self) -> &[u8; 16] {
        self.seed.secret_seed()
    }

    /// The device key's ES256 signature on the data to sign.
    #[must_use]
    pub fn device_signature(&self) -> &Signature {
        &self.device_signature
    }
}

impl<R: Rulebook + ?Sized> std::fmt::Debug for ProofJob<R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProofJob")
            .field("statement", &self.statement)
            .finish_non_exhaustive()
    }
}

/// What a prover returns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProofOutput {
    /// `zk_proof`, as the proof backend specification defines it.
    pub zk_proof: ZkProof,
    /// The pseudonym the proof establishes. It must equal the catalogue's value.
    pub pseudonym: PseudonymValue,
}

/// Why a prover made no proof. The protocol's vocabulary (`zkp_req`, Section 5, and the
/// system rulebooks' Section 9 codes) — every rulebook's prover answers it, so it carries
/// no rulebook type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
#[error("{}", self.code())]
pub enum ProverFailure {
    /// The credential lies outside the form the system reads (Section 2): `credential_form`.
    CredentialForm,
    /// The User or the host cancelled.
    Cancelled,
    /// The system's artifacts or prover are not available here.
    Unavailable,
    /// Proving failed.
    Failed,
}

impl ProverFailure {
    /// A stable identifier: `credential_form` is the code of the system rulebooks' Section 9.
    pub fn code(self) -> &'static str {
        match self {
            Self::CredentialForm => "credential_form",
            Self::Cancelled => "prover_cancelled",
            Self::Unavailable => "prover_unavailable",
            Self::Failed => "prover_failed",
        }
    }

    /// The failure whose [`ProverFailure::code`] is `code`.
    #[must_use]
    pub fn of_code(code: &str) -> Option<Self> {
        [
            Self::CredentialForm,
            Self::Cancelled,
            Self::Unavailable,
            Self::Failed,
        ]
        .into_iter()
        .find(|failure| failure.code() == code)
    }
}

/// A rulebook's prover: the host seam, generic over the rulebook (G4). A host library
/// implements it for the rulebook its circuits prove — `Prover<NymAuthRulebook>` for the
/// nym_auth backends; a second rulebook's for its own.
pub trait Prover<R: Rulebook + ?Sized> {
    /// Proves the statement of `job`.
    ///
    /// # Errors
    ///
    /// [`ProverFailure`]: why no proof was made.
    fn prove(&self, job: &ProofJob<R>) -> Result<ProofOutput, ProverFailure>;
}

/// Why a verifier refused a proof (system rulebooks, Section 9). The protocol's vocabulary
/// — every rulebook's verifier answers it, so it carries no rulebook type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
pub enum ProofFailure {
    /// `zk_proof` breaks the format of the proof backend: `proof_encoding`.
    #[error("`zk_proof` breaks the format of the proof backend")]
    Encoding,
    /// A circuit's proof fails: `proof_invalid`.
    #[error("a circuit's proof fails")]
    Invalid,
    /// The proof's public values differ from the statement: `public_input`.
    #[error("the proof's public values differ from the statement")]
    PublicInput,
    /// The verifier failed on its own inputs, artifacts or code, and judged nothing.
    #[error("the verifier failed on its own inputs, artifacts or code, and judged nothing")]
    Internal,
}

/// A system's verifier, over the rulebook's [`System`](Rulebook::System) tag (G4): the
/// statement is all it reads, so the rulebook itself never enters the signature —
/// `ProofVerifier<NymAuthSystem>` for the nym_auth backends.
pub trait ProofVerifier<S> {
    /// Verifies `zk_proof` against `statement` and the pseudonym of `results`.
    ///
    /// # Errors
    ///
    /// [`ProofFailure`]: why the proof is refused.
    fn verify(
        &self,
        statement: &Statement<S>,
        pseudonym: &PseudonymValue,
        zk_proof: &ZkProof,
    ) -> Result<(), ProofFailure>;
}
