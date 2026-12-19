//! What a wallet can advertise without linking a proof backend (zkp_req §1.2).
use siros_zkp_req::{ProofBackend, SystemId};

use crate::system::NymAuthSystem;

/// One supported system and the proof backends available for it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Capability {
    /// Identifier used in the offer, job and presentation.
    pub system: SystemId,
    /// Backends that implement this system.
    pub backends: &'static [ProofBackend],
}

impl From<NymAuthSystem> for Capability {
    fn from(system: NymAuthSystem) -> Self {
        Self {
            system: system.id(),
            backends: system.backends(),
        }
    }
}
