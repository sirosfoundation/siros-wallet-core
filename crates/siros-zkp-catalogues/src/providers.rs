//! Runtime dispatch after zkp_req §1.3 has selected a system and proof backend.
//! The program supplies the implementations. A circuit source supplies only bytes.
//! Proving and verifying share the same checked archive, with independent lazy readers.

use std::cell::OnceCell;

use siros_zkp_req::{ProofBackend, ZkProof};

use crate::artifact::{ArtifactPin, Pinned, Unobtained};
use crate::pattern::Rulebook;
use crate::prover::{
    ProofFailure, ProofJob, ProofOutput, ProofVerifier, Prover, ProverFailure, Statement,
};
use crate::verifier_id::PseudonymValue;

/// A backend's reader returns a stable loader error code on failure.
pub type Reader<T> = fn(&Pinned) -> Result<Box<T>, &'static str>;

/// A compiled implementation of a rulebook's system. Its circuit is data (zkp_req §4.3).
pub struct Provider<R: Rulebook> {
    /// The rulebook's tag.
    pub system: R::System,
    /// The proof backends served by these readers.
    pub backends: &'static [ProofBackend],
    /// The compressed file expected by both readers.
    pub pin: &'static ArtifactPin,
    /// Prover constructor.
    pub prover: Reader<dyn Prover<R>>,
    /// Verifier constructor.
    pub verifier: Reader<dyn ProofVerifier<R::System>>,
}

// Reader pointers, static metadata and a Copy system tag. Deriving would
// unnecessarily require the rulebook itself to be Copy.
impl<R: Rulebook> Copy for Provider<R> {}

impl<R: Rulebook> Clone for Provider<R> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<R: Rulebook> Provider<R> {
    /// Load a file from a bundle, host callback or local storage.
    ///
    /// # Errors
    /// The file does not match the system's size or digest.
    pub fn load(self, bytes: Vec<u8>) -> Result<Loaded<R>, Unobtained> {
        let pinned = Pinned::check(self.pin, bytes)?;
        self.open(pinned)
    }

    /// Reuse a file already checked by an artifact source.
    ///
    /// # Errors
    /// The source checked another system's pin.
    pub fn open(self, file: Pinned) -> Result<Loaded<R>, Unobtained> {
        if self.pin != file.pin() {
            return Err(Unobtained::Pin);
        }
        Ok(Loaded {
            provider: self,
            file,
            prover: OnceCell::new(),
            verifier: OnceCell::new(),
        })
    }
}

type Cached<T> = OnceCell<Result<Box<T>, &'static str>>;

/// A registered implementation with the exact archive its readers require.
pub struct Loaded<R: Rulebook> {
    provider: Provider<R>,
    file: Pinned,
    prover: Cached<dyn Prover<R>>,
    verifier: Cached<dyn ProofVerifier<R::System>>,
}

impl<R: Rulebook> Loaded<R> {
    /// The selected rulebook tag.
    pub fn system(&self) -> R::System {
        self.provider.system
    }

    /// Read the prover on first use.
    ///
    /// # Errors
    /// The backend could not read the pinned file.
    pub fn prover(&self) -> Result<&dyn Prover<R>, &'static str> {
        self.prover
            .get_or_init(|| (self.provider.prover)(&self.file))
            .as_deref()
            .map_err(|e| *e)
    }

    /// Read the verifier on first use.
    ///
    /// # Errors
    /// The backend could not read the pinned file.
    pub fn verifier(&self) -> Result<&dyn ProofVerifier<R::System>, &'static str> {
        self.verifier
            .get_or_init(|| (self.provider.verifier)(&self.file))
            .as_deref()
            .map_err(|e| *e)
    }
}

/// A host's installed circuits. No fallback to another system or backend.
pub struct Providers<R: Rulebook>(Vec<Loaded<R>>);

impl<R: Rulebook> Default for Providers<R> {
    fn default() -> Self {
        Self(Vec::new())
    }
}

impl<R: Rulebook> Providers<R>
where
    R::System: Eq,
{
    /// Install a checked implementation, replacing any previous one for this system.
    pub fn install(&mut self, loaded: Loaded<R>) {
        self.0.retain(|entry| entry.system() != loaded.system());
        self.0.push(loaded);
    }

    /// Whether this system's artifact is available.
    pub fn contains(&self, system: R::System) -> bool {
        self.0.iter().any(|entry| entry.system() == system)
    }

    fn selected(&self, statement: &Statement<R::System>) -> Option<&Loaded<R>> {
        self.0.iter().find(|entry| {
            entry.system() == statement.system
                && entry.provider.backends.contains(&statement.proof_backend)
        })
    }

    fn checker(
        &self,
        statement: &Statement<R::System>,
    ) -> Result<&dyn ProofVerifier<R::System>, ProofFailure> {
        self.selected(statement)
            .ok_or(ProofFailure::PublicInput)?
            .verifier()
            .map_err(|_| ProofFailure::Internal)
    }
}

impl<R: Rulebook> Prover<R> for Providers<R>
where
    R::System: Eq,
{
    fn prove(&self, job: &ProofJob<R>) -> Result<ProofOutput, ProverFailure> {
        self.selected(job.statement())
            .ok_or(ProverFailure::Unavailable)?
            .prover()
            .map_err(|_| ProverFailure::Failed)?
            .prove(job)
    }
}

impl<R: Rulebook> ProofVerifier<R::System> for Providers<R>
where
    R::System: Eq,
{
    fn verify(
        &self,
        statement: &Statement<R::System>,
        pseudonym: &PseudonymValue,
        proof: &ZkProof,
    ) -> Result<(), ProofFailure> {
        self.checker(statement)?.verify(statement, pseudonym, proof)
    }

    fn verify_age(
        &self,
        statement: &Statement<R::System>,
        proof: &ZkProof,
    ) -> Result<(), ProofFailure> {
        self.checker(statement)?.verify_age(statement, proof)
    }
}
