//! `urn:circuits:vega:nym_auth:v1` on `vega-v1`: zk-cred-vega behind the system rulebook's artifact
//! pins (Section 8) and its statement (Section 4).
//!
//! The host fetches `shapes.zst`; [`VegaNymAuth::load`] checks it against the pin before it
//! decompresses it, then derives the prover and verifier keys from the shapes.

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
use siros_zkp_catalogues::date::Date;
use siros_zkp_catalogues::prover::{
    ProofFailure, ProofJob, ProofOutput, ProofVerifier, Prover, ProverFailure, Statement,
};
use siros_zkp_catalogues::providers::Provider;
use siros_zkp_catalogues::rulebook::NymAuthRulebook;
use siros_zkp_catalogues::system::NymAuthSystem;
use siros_zkp_catalogues::verifier_id::PseudonymValue;
use siros_zkp_req::ZkProof;
use zk_cred_vega::nymauth_vega::engine::statement::{
    self as vega, Error, Holder, Keys, Statement as VegaStatement,
};

const SYSTEM: NymAuthSystem = NymAuthSystem::VegaV1;

/// Why `shapes.zst` was not loaded.
#[derive(Debug, thiserror::Error)]
pub enum ArtifactError {
    /// The bytes match another pin than this system's file.
    #[error("not the pinned {} ({} bytes)", .0.name, .0.len)]
    Pin(ArtifactPin),
    /// The pinned file does not decompress within its content's length.
    #[error("the shapes do not decompress")]
    Decompress(#[source] std::io::Error),
    /// The decompressed shapes are not the pinned content.
    #[error("the decompressed shapes are not the pinned content")]
    Content(#[source] Unobtained),
    /// zk-cred-vega refused the shapes.
    #[error("zk-cred-vega refused the shapes")]
    Shapes(#[source] Error),
}

/// The prover and verifier keys of the system.
pub struct VegaNymAuth(Keys);

impl VegaNymAuth {
    /// Loads the keys from the pinned `shapes.zst`.
    ///
    /// # Errors
    ///
    /// [`ArtifactError`]: the file is another pin's, or its content is not the pinned one.
    pub fn load(shapes_zst: &Pinned) -> Result<Self, ArtifactError> {
        let artifact = SYSTEM.circuit_artifact();
        if *shapes_zst.pin() != artifact.compressed {
            return Err(ArtifactError::Pin(artifact.compressed));
        }
        let shapes = zstd::bulk::decompress(shapes_zst.bytes(), artifact.content.len)
            .map_err(ArtifactError::Decompress)?;
        artifact
            .content
            .check(&shapes)
            .map_err(ArtifactError::Content)?;
        Keys::from_shapes(&shapes)
            .map(Self)
            .map_err(ArtifactError::Shapes)
    }
}

/// Whether the statement is one of this system on this backend.
fn serves(statement: &Statement<NymAuthSystem>) -> bool {
    statement.system == SYSTEM && SYSTEM.runs_on(&statement.proof_backend)
}

/// The text values zk-cred-vega reads: T, and E and C with its values for no bound.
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

    fn statement<'a>(
        &'a self,
        statement: &'a Statement<NymAuthSystem>,
    ) -> Option<VegaStatement<'a>> {
        Some(VegaStatement {
            issuer_key_x: statement.issuer.key().x(),
            issuer_key_y: statement.issuer.key().y(),
            time: &self.time,
            earliest: &self.earliest,
            cutoff: &self.cutoff,
            challenge_digest: statement.challenge_digest.as_bytes(),
            verifier_input: statement.verifier_input.as_ref()?.as_bytes(),
        })
    }
}

/// The prover of the system at the nym_auth rulebook: the generic prover interface (G4, #198)
/// instantiated at `NymAuthRulebook` — zk-cred-vega proves nym_auth circuits.
impl Prover<NymAuthRulebook> for VegaNymAuth {
    fn prove(&self, job: &ProofJob<NymAuthRulebook>) -> Result<ProofOutput, ProverFailure> {
        let statement = job.statement();
        if !serves(statement) {
            return Err(ProverFailure::Unavailable);
        }
        let dates = Dates::of(statement).ok_or(ProverFailure::Failed)?;
        let public = dates.statement(statement).ok_or(ProverFailure::Failed)?;
        let holder = Holder {
            issuer_signed: job.issuer_signed(),
            secret_seed: job.secret_seed(),
            device_signature: job.device_signature().as_bytes(),
        };
        // `Input` and `Refused(Credential)` hold a credential outside the system's form together
        // with other causes, so neither is `credential_form`.
        let proved = vega::prove(&self.0, &public, &holder).map_err(|e| match e {
            Error::Input(_)
            | Error::Shapes(_)
            | Error::UnknownCircuit(_)
            | Error::Refused(_)
            | Error::Prover(_)
            | Error::ProofEncoding(_)
            | Error::ProofInvalid(_)
            | Error::Mismatch(_)
            | Error::Internal(_) => ProverFailure::Failed,
        })?;
        Ok(ProofOutput {
            zk_proof: ZkProof::new(proved.proof),
            pseudonym: Some(PseudonymValue::new(proved.pseudonym)),
        })
    }
}

impl ProofVerifier<NymAuthSystem> for VegaNymAuth {
    /// Tests 1 to 3 of Section 4. The pseudonym is a public value of the core: one that differs
    /// from `results` fails test 3.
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
        let public = dates.statement(statement).ok_or(ProofFailure::Internal)?;
        let reported =
            vega::verify(&self.0, &public, zk_proof.as_bytes()).map_err(|e| match e {
                Error::ProofEncoding(_) => ProofFailure::Encoding,
                Error::ProofInvalid(_) => ProofFailure::Invalid,
                Error::Mismatch(_) => ProofFailure::PublicInput,
                Error::Input(_)
                | Error::Shapes(_)
                | Error::UnknownCircuit(_)
                | Error::Refused(_)
                | Error::Prover(_)
                | Error::Internal(_) => ProofFailure::Internal,
            })?;
        if reported == *pseudonym.as_bytes() {
            Ok(())
        } else {
            Err(ProofFailure::PublicInput)
        }
    }
}

impl ArtifactError {
    fn code(self) -> &'static str {
        match self {
            Self::Pin(_) => "artifact_pin",
            Self::Decompress(_) => "artifact_decompress",
            Self::Content(_) => "artifact_content",
            Self::Shapes(_) => "artifact_refused",
        }
    }
}

/// Vega readers in catalogue order. The host supplies the pinned shapes on demand.
pub fn providers() -> impl Iterator<Item = Provider<NymAuthRulebook>> {
    std::iter::once(Provider {
        system: SYSTEM,
        backends: SYSTEM.backends(),
        pin: &SYSTEM.circuit_artifact().compressed,
        prover: |file| {
            Ok(Box::new(
                VegaNymAuth::load(file).map_err(ArtifactError::code)?,
            ))
        },
        verifier: |file| {
            Ok(Box::new(
                VegaNymAuth::load(file).map_err(ArtifactError::code)?,
            ))
        },
    })
}
