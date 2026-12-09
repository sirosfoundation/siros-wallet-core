//! The systems flow: the rulebook's systems as a data table the pattern's pair and verify
//! phases read — the identity, the proof backends, the pinned circuit artifact and the limits
//! each system's rulebook states. The reference's closed enum stays the statement's tag
//! (systems are code, versioned with the binary — N5, R-G8); the table is the same systems,
//! expressed as the rulebook's config.

use std::marker::PhantomData;

use crate::date::Date;
use siros_zkp_req::{CredentialType, PairRefusal, ProofBackend, System, SystemId, ZkProof};

use crate::age::Bounds;
use crate::artifact::CircuitArtifact;
use crate::curve::CircuitCurves;
use crate::system::{Unsupported, MAX_ZK_PROOF};

use super::grammar::Pseudonym;
use super::Rulebook;

/// One system of the rulebook: its identity, the proof backends it runs on, its pinned
/// circuit artifact and the limits its rulebook states. The config declares the rows; the
/// pattern's flows read them.
#[derive(Debug)]
pub struct SystemSpec<S> {
    /// The rulebook's system instance — the tag the statement carries.
    pub tag: S,
    /// The system identifier.
    pub id: SystemId,
    /// The proof backends the system runs on (its rulebook, Section 1).
    pub backends: &'static [ProofBackend],
    /// The circuit artifact the rulebook pins (its Section 8).
    pub artifact: CircuitArtifact,
    /// The issuer and device curves the circuit is built for, as the circuit catalog records
    /// them.
    pub curves: CircuitCurves,
    /// The exact `zk_proof` length the rulebook states, if it states one.
    pub zk_proof_len: Option<usize>,
    /// The dates E and C may take (its Section 2).
    pub window: (Date, Date),
}

impl<S: Copy> SystemSpec<S> {
    /// Whether the system runs on `backend`.
    #[must_use]
    pub fn runs_on(&self, backend: &ProofBackend) -> bool {
        self.backends.contains(backend)
    }

    /// Whether `zk_proof` has a length the system's proof backend reads: at most
    /// [`MAX_ZK_PROOF`], and the rulebook's exact length where it states one.
    #[must_use]
    pub fn admits_zk_proof(&self, zk_proof: &ZkProof) -> bool {
        let length = zk_proof.as_bytes().len();
        length <= MAX_ZK_PROOF && self.zk_proof_len.is_none_or(|n| n == length)
    }

    /// The row of the rulebook's system with the identifier `id`.
    #[must_use]
    pub fn find<R: Rulebook<System = S> + ?Sized>(id: &SystemId) -> Option<&'static Self> {
        R::systems().iter().find(|spec| spec.id == *id)
    }
}

/// Whether a system of the rulebook `R` has a circuit for `curves`: a credential whose issuer
/// and device keys are on no listed pair is not ZK-eligible.
#[must_use]
pub fn has_circuit<R: Rulebook + ?Sized>(curves: CircuitCurves) -> bool {
    R::systems().iter().any(|spec| spec.curves == curves)
}

/// The [`SystemSpec`] as `zkp_req`'s Section 1.3 judges it: the table's row behind the
/// trait the protocol's pair selection reads.
pub struct SystemRef<R: Rulebook + ?Sized> {
    spec: &'static SystemSpec<R::System>,
    marker: PhantomData<fn() -> R>,
}

impl<R: Rulebook + ?Sized> SystemRef<R> {
    /// The row `spec`, as the protocol judges it.
    #[must_use]
    pub fn of(spec: &'static SystemSpec<R::System>) -> Self {
        Self {
            spec,
            marker: PhantomData,
        }
    }

    /// The row.
    #[must_use]
    pub fn spec(&self) -> &'static SystemSpec<R::System> {
        self.spec
    }
}

impl<R: Rulebook + ?Sized> System for SystemRef<R> {
    fn id(&self) -> SystemId {
        self.spec.id.clone()
    }

    fn runs_on(&self, backend: &ProofBackend) -> bool {
        self.spec.runs_on(backend)
    }

    fn proves_over(&self, credential_type: &CredentialType) -> bool {
        matches!(
            credential_type,
            CredentialType::MsoMdoc { doctype } if doctype.as_str() == R::DOCTYPE
        )
    }
}

/// The option's support by a system (its rulebook, Section 2): a `pseudonym` item the
/// rulebook's configuration admits, and E and C within the dates the system encodes.
///
/// # Errors
///
/// [`Unsupported`]: the first rule the option breaks.
pub fn supports<R: Rulebook + ?Sized>(
    spec: &SystemSpec<R::System>,
    pseudonym: Option<&Pseudonym>,
    bounds: &Bounds,
) -> Result<(), Unsupported> {
    let pseudonym = pseudonym.ok_or(Unsupported::NoPseudonym)?;
    R::admits(pseudonym)?;
    let (min, max) = spec.window;
    if !bounds.within(min, max) {
        return Err(Unsupported::AgeBounds);
    }
    Ok(())
}

/// The stable identifier of a pair refusal (`zkp_req`, Section 1.3) for a rulebook system.
#[must_use]
pub fn pair_code(refusal: &PairRefusal<Unsupported>) -> &'static str {
    match refusal {
        PairRefusal::SystemNotListed => "system_not_listed",
        PairRefusal::NoListedBackend => "no_listed_backend",
        PairRefusal::CredentialType => "credential_type",
        PairRefusal::Unsupported(u) => u.code(),
    }
}
