//! The `zkp_req` entry of `vp_formats_supported` (`zkp_req`, Section 1.2).

use crate::member::MemberFault;
use serde_json::Value;

use crate::ids::{ProofBackend, SystemId};
use crate::json::{non_empty_strings, Json};
use crate::outcome::RequestRule;

/// What the Verifier says it can verify.
///
/// Both lists are non-empty. They may name identifiers this Wallet does not know: Section 1.2
/// tells Wallets to ignore those, so they never match.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZkpFormats {
    proof_backends: Vec<ProofBackend>,
    systems: Vec<SystemId>,
}

impl ZkpFormats {
    /// Keep the verifier's order over the systems available to this wallet.
    #[must_use]
    pub fn restrict_systems(mut self, available: impl FnMut(&SystemId) -> bool) -> Self {
        self.systems.retain(available);
        self
    }

    /// Reads `vp_formats_supported.zkp_req` from a request's `client_metadata`.
    ///
    /// # Errors
    ///
    /// [`RequestRule::FormatsMissing`] when the entry is absent or not an object: Section 1.2
    /// says the Verifier MUST send both lists. The list rules otherwise.
    pub fn from_client_metadata(client_metadata: &Value) -> Result<Self, RequestRule> {
        Self::of_entry(Self::entry_of(client_metadata))
    }

    /// The `zkp_req` member of the `vp_formats_supported` of `client_metadata`, when it holds one.
    pub(crate) fn entry_of(client_metadata: &Value) -> Option<&Value> {
        client_metadata
            .member("vp_formats_supported")
            .and_then(|formats| formats.member("zkp_req"))
    }

    /// Reads the `zkp_req` member of the Verifier's `vp_formats_supported`: the value the core
    /// hands the format, or the one [`ZkpFormats::entry_of`] finds. Each list is a non-empty array
    /// of strings.
    ///
    /// # Errors
    ///
    /// The rules of [`ZkpFormats::from_client_metadata`].
    pub(crate) fn of_entry<J: Json>(entry: Option<&J>) -> Result<Self, RequestRule> {
        let entry = match entry {
            None => return Err(RequestRule::FormatsMissing(MemberFault::Absent)),
            Some(entry) if entry.is_object() => entry,
            Some(_) => return Err(RequestRule::FormatsMissing(MemberFault::WrongType)),
        };
        // The deployed verifier's config schema names the member
        // proof_system_values (the draft-era spelling); the rulebook
        // (docs/zkp_req_request.md §1.2) says proof_backend_values.
        // Accept both — the spec spelling wins when both are present.
        // (wallet-core #124: the verifier-core maps its config to the
        // advertised metadata verbatim, so the draft spelling rides the
        // wire until the verifier-core aligns.)
        Ok(Self {
            proof_backends: non_empty_strings(
                entry
                    .member("proof_backend_values")
                    .or_else(|| entry.member("proof_system_values")),
                ProofBackend::new,
            )
            .map_err(RequestRule::ProofBackendValuesInvalid)?,
            systems: non_empty_strings(entry.member("system_id_values"), SystemId::new)
                .map_err(RequestRule::SystemIdValuesInvalid)?,
        })
    }

    /// `proof_backend_values`, in the Verifier's order.
    #[must_use]
    pub fn proof_backends(&self) -> &[ProofBackend] {
        &self.proof_backends
    }

    /// `system_id_values`, in the Verifier's order.
    #[must_use]
    pub fn systems(&self) -> &[SystemId] {
        &self.systems
    }

    /// Whether the Verifier lists `system`.
    #[must_use]
    pub fn lists_system(&self, system: &SystemId) -> bool {
        self.systems.contains(system)
    }

    /// Whether the Verifier lists `backend`.
    #[must_use]
    pub fn lists_backend(&self, backend: &ProofBackend) -> bool {
        self.proof_backends.contains(backend)
    }
}
