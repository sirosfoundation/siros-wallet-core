//! Longfellow backends for nym_auth.
//!
//! [`v07`] exposes the published v1 systems for fixed and item-layout credentials.
//! The optional `v2` module exposes the experimental Longfellow v2 profiles.
//! Each layout has a separate age-only system. All loaders accept a checked [`Pinned`]
//! archive, whether distributed with the application or retrieved on demand.
//!
//! `urn:circuits:longfellow:nym_auth:v1` on `longfellow-libzk-v1`: zk-cred-longfellow behind the
//! system rulebook's artifact pins (Section 8) and its statement encoding (Section 4).
//!
//! The host obtains `circuits.zst` as a [`Pinned`] file. [`LongfellowProver::load`] and
//! [`LongfellowVerifier::load`] check its content against the content's pin before they parse it.

#![deny(missing_docs)]
#![deny(unsafe_code)]
// Nothing panics outside the tests. scripts/check_panic_sites.py refuses an
// allow of these lints there and finds the panics they cannot see.
#![cfg_attr(
    not(test),
    deny(
        clippy::panic,
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::unreachable,
        clippy::todo,
        clippy::unimplemented,
        clippy::indexing_slicing,
        clippy::disallowed_methods
    )
)]

use siros_zkp_catalogues::artifact::{ArtifactPin, Pinned, Unobtained};
pub mod lfa2;
pub mod v07;
#[cfg(feature = "v2")]
pub mod v2;
pub mod witness;

use siros_zkp_catalogues::date::Date;
use siros_zkp_catalogues::prover::{
    ProofFailure, ProofJob, ProofOutput, ProofVerifier, Prover, ProverFailure, Statement,
};
use siros_zkp_catalogues::providers::Provider;
use siros_zkp_catalogues::rulebook::NymAuthRulebook;
use siros_zkp_catalogues::system::NymAuthSystem;
use siros_zkp_catalogues::verifier_id::PseudonymValue;
use siros_zkp_req::ZkProof;
use zk_cred_longfellow::nymauth::{
    NymAuthCircuitParams, NymAuthError, NymAuthProver as ZkProver, NymAuthRequest,
    NymAuthVerifier as Verifier, NymAuthWitnessInput,
};

const SYSTEM: NymAuthSystem = NymAuthSystem::LongfellowV1;

/// `params.tsv` of Section 8: the Ligero `block_enc` and the ids of both circuits.
fn params() -> NymAuthCircuitParams {
    NymAuthCircuitParams {
        block_enc_hash: 6983,
        block_enc_sig: 4679,
        hash_circuit_id: "5f8c75ae5c3893ef6ab6a079628cb385ba85e95a85437d58570c455289d75729".into(),
        sig_circuit_id: "00513797c75b2eab1a9db75004977c15317d4e40c0db1d00674523431baa75cb".into(),
    }
}

/// Why `circuits.zst` was not loaded.
#[derive(Debug, thiserror::Error)]
pub enum ArtifactError {
    /// The bytes match another pin than this system's file.
    #[error("not the pinned {} ({} bytes)", .0.name, .0.len)]
    Pin(ArtifactPin),
    /// The pinned file does not decompress within its content's length.
    #[error("the circuits do not decompress")]
    Decompress(#[source] std::io::Error),
    /// The decompressed circuits are not the pinned content.
    #[error("the decompressed circuits are not the pinned content")]
    Content(#[source] Unobtained),
    /// zk-cred-longfellow refused the circuits.
    #[error("zk-cred-longfellow refused the circuits")]
    Circuits(#[source] NymAuthError),
}

/// The decompressed circuits of the pinned `circuits.zst`, checked against the content's pin.
fn circuits(circuits_zst: &Pinned) -> Result<Vec<u8>, ArtifactError> {
    let artifact = SYSTEM.circuit_artifact();
    if *circuits_zst.pin() != artifact.compressed {
        return Err(ArtifactError::Pin(artifact.compressed));
    }
    let circuits = zstd::bulk::decompress(circuits_zst.bytes(), artifact.content.len)
        .map_err(ArtifactError::Decompress)?;
    artifact
        .content
        .check(&circuits)
        .map_err(ArtifactError::Content)?;
    Ok(circuits)
}

/// The prover of the system.
pub struct LongfellowProver(ZkProver);

impl LongfellowProver {
    /// Loads the prover from the pinned `circuits.zst`.
    ///
    /// # Errors
    ///
    /// [`ArtifactError`]: the file is another pin's, or its content is not the pinned one.
    pub fn load(circuits_zst: &Pinned) -> Result<Self, ArtifactError> {
        let circuits = circuits(circuits_zst)?;
        ZkProver::new(&circuits, &params())
            .map(Self)
            .map_err(ArtifactError::Circuits)
    }
}

/// The verifier of the system.
pub struct LongfellowVerifier(Verifier);

impl LongfellowVerifier {
    /// Loads the verifier from the pinned `circuits.zst`.
    ///
    /// # Errors
    ///
    /// [`ArtifactError`]: the file is another pin's, or its content is not the pinned one.
    pub fn load(circuits_zst: &Pinned) -> Result<Self, ArtifactError> {
        let circuits = circuits(circuits_zst)?;
        Verifier::new(&circuits, &params())
            .map(Self)
            .map_err(ArtifactError::Circuits)
    }
}

/// Whether the statement is one of this system on this backend.
fn serves(statement: &Statement<NymAuthSystem>) -> bool {
    statement.system == SYSTEM && SYSTEM.runs_on(&statement.proof_backend)
}

/// The text values of the hash circuit (Section 4): T, and E and C with their values for no
/// bound.
struct Dates {
    time: String,
    earliest: String,
    cutoff: String,
}

impl Dates {
    /// `None` for a date past the 10 characters of `YYYY-MM-DD`.
    fn of(statement: &Statement<NymAuthSystem>) -> Option<Self> {
        let bound = |date: Option<Date>, none: &str| match date {
            Some(d) => Date::to_full_date(d),
            None => Some(none.to_owned()),
        };
        Some(Self {
            time: statement.proof_time.to_string(),
            earliest: bound(statement.earliest, "0000-00-00")?,
            cutoff: bound(statement.cutoff, "9999-12-31")?,
        })
    }

    fn request<'a>(
        &'a self,
        statement: &'a Statement<NymAuthSystem>,
    ) -> Option<NymAuthRequest<'a>> {
        Some(NymAuthRequest {
            issuer_key_x: statement.issuer.key().x(),
            issuer_key_y: statement.issuer.key().y(),
            time: &self.time,
            earliest: &self.earliest,
            cutoff: &self.cutoff,
            challenge_digest: statement.challenge_digest.as_bytes(),
            verifier_input: statement.verifier_input.as_ref()?.as_bytes(),
            transcript_seed: statement.session_transcript.as_bytes(),
        })
    }
}

/// The prover of the system at the nym_auth rulebook: the generic prover interface (G4, #198)
/// instantiated at `NymAuthRulebook` — zk-cred-longfellow proves nym_auth circuits.
impl Prover<NymAuthRulebook> for LongfellowProver {
    fn prove(&self, job: &ProofJob<NymAuthRulebook>) -> Result<ProofOutput, ProverFailure> {
        let statement = job.statement();
        if !serves(statement) {
            return Err(ProverFailure::Unavailable);
        }
        let dates = Dates::of(statement).ok_or(ProverFailure::Failed)?;
        let public = dates.request(statement).ok_or(ProverFailure::Failed)?;
        let witness = NymAuthWitnessInput {
            issuer_signed: job.issuer_signed(),
            secret_seed: job.secret_seed(),
            device_signature: job.device_signature().as_bytes(),
        };
        let proved = self.0.prove(&public, &witness).map_err(|e| match e {
            NymAuthError::Credential(_) => ProverFailure::CredentialForm,
            NymAuthError::InvalidInput(_)
            | NymAuthError::Circuit(_)
            | NymAuthError::UnsupportedCircuit(_)
            | NymAuthError::Unsatisfied(_)
            | NymAuthError::Prover(_)
            | NymAuthError::ProofEncoding(_)
            | NymAuthError::Verification(_) => ProverFailure::Failed,
        })?;
        Ok(ProofOutput {
            zk_proof: ZkProof::new(proved.proof),
            pseudonym: Some(PseudonymValue::new(proved.pseudonym)),
        })
    }
}

impl ProofVerifier<NymAuthSystem> for LongfellowVerifier {
    fn verify(
        &self,
        statement: &Statement<NymAuthSystem>,
        pseudonym: &PseudonymValue,
        zk_proof: &ZkProof,
    ) -> Result<(), ProofFailure> {
        if !serves(statement) {
            return Err(ProofFailure::Internal);
        }
        let dates = Dates::of(statement).ok_or(ProofFailure::Internal)?;
        let public = dates.request(statement).ok_or(ProofFailure::Internal)?;
        self.0
            .verify(&public, pseudonym.as_bytes(), zk_proof.as_bytes())
            .map_err(|e| match e {
                NymAuthError::ProofEncoding(_) => ProofFailure::Encoding,
                NymAuthError::Verification(_) => ProofFailure::Invalid,
                NymAuthError::InvalidInput(_)
                | NymAuthError::Circuit(_)
                | NymAuthError::UnsupportedCircuit(_)
                | NymAuthError::Credential(_)
                | NymAuthError::Unsatisfied(_)
                | NymAuthError::Prover(_) => ProofFailure::Internal,
            })
    }
}

impl ArtifactError {
    fn code(self) -> &'static str {
        match self {
            Self::Pin(_) => "artifact_pin",
            Self::Decompress(_) => "artifact_decompress",
            Self::Content(_) => "artifact_content",
            Self::Circuits(_) => "artifact_refused",
        }
    }
}

impl v07::ArtifactError {
    fn code(self) -> &'static str {
        match self {
            Self::Pin(_) => "artifact_pin",
            Self::Decompress(_) => "artifact_decompress",
            Self::Content(_) => "artifact_content",
            Self::Archive(_) => "artifact_archive",
            Self::Table(_) => "artifact_table",
            Self::Circuit { .. } => "artifact_refused",
        }
    }
}

/// Longfellow readers in catalogue order. The host supplies the pinned files on demand.
pub fn providers() -> impl Iterator<Item = Provider<NymAuthRulebook>> {
    macro_rules! provider {
        ($tag:ident, $prover:ty, $verifier:ty) => {{
            let system = NymAuthSystem::$tag;
            Provider {
                system,
                backends: system.backends(),
                pin: &system.circuit_artifact().compressed,
                prover: |file| Ok(Box::new(<$prover>::load(file).map_err(|e| e.code())?)),
                verifier: |file| Ok(Box::new(<$verifier>::load(file).map_err(|e| e.code())?)),
            }
        }};
    }
    [
        provider!(LongfellowV1, LongfellowProver, LongfellowVerifier),
        provider!(LongfellowV07, v07::V07Prover, v07::V07Verifier),
        provider!(LongfellowV07Item, v07::V07ItemProver, v07::V07ItemVerifier),
        #[cfg(feature = "v2")]
        provider!(LongfellowV2, v2::V07Prover, v2::V07Verifier),
        #[cfg(feature = "v2")]
        provider!(LongfellowV2Item, v2::V07ItemProver, v2::V07ItemVerifier),
        #[cfg(feature = "v2")]
        provider!(LongfellowV2Age, v2::V07AgeProver, v2::V07AgeVerifier),
        #[cfg(feature = "v2")]
        provider!(
            LongfellowV2ItemAge,
            v2::V07ItemAgeProver,
            v2::V07ItemAgeVerifier
        ),
    ]
    .into_iter()
}
