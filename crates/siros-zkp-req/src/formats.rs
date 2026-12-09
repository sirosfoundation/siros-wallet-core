//! The `zkp_req` entry of `vp_formats_supported` (`zkp_req`, Section 1.2).

use crate::member::MemberFault;
use serde_json::Value;
use siros_openid4vp::json::Node;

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
    /// Reads `vp_formats_supported.zkp_req` from a request's `client_metadata`.
    ///
    /// # Errors
    ///
    /// [`RequestRule::FormatsMissing`] when the entry is absent or not an object: Section 1.2
    /// says the Verifier MUST send both lists. The list rules otherwise.
    pub fn from_client_metadata(client_metadata: &Value) -> Result<Self, RequestRule> {
        let entry = match client_metadata
            .get("vp_formats_supported")
            .and_then(|f| f.get("zkp_req"))
        {
            None => return Err(RequestRule::FormatsMissing(MemberFault::Absent)),
            Some(Value::Object(entry)) => entry,
            Some(_) => return Err(RequestRule::FormatsMissing(MemberFault::WrongType)),
        };
        // The deployed verifier's config schema names the member
        // proof_system_values (the draft-era spelling); the rulebook
        // (docs/zkp_req_request.md §1.2) says proof_backend_values.
        // Accept both — the spec spelling wins when both are present.
        // (wallet-core #124: the verifier-core maps its config to the
        // advertised metadata verbatim, so the draft spelling rides the
        // wire until the verifier-core aligns.)
        Self::of(
            entry
                .get("proof_backend_values")
                .or_else(|| entry.get("proof_system_values")),
            entry.get("system_id_values"),
        )
    }

    /// Reads the `zkp_req` member of the Verifier's `vp_formats_supported` as the core reads it:
    /// the format's value of `QueryContext::supported`, `None` when the Verifier states none. It
    /// takes `proof_system_values` beside `proof_backend_values`, as
    /// [`ZkpFormats::from_client_metadata`] does.
    ///
    /// # Errors
    ///
    /// The rules of [`ZkpFormats::from_client_metadata`].
    pub fn from_member(member: Option<&Node<'_>>) -> Result<Self, RequestRule> {
        let entry = match member {
            None => return Err(RequestRule::FormatsMissing(MemberFault::Absent)),
            Some(Node::Object(entry)) => entry,
            Some(_) => return Err(RequestRule::FormatsMissing(MemberFault::WrongType)),
        };
        Self::of(
            entry
                .get("proof_backend_values")
                .or_else(|| entry.get("proof_system_values")),
            entry.get("system_id_values"),
        )
    }

    /// The lists of `proof_backends` and `systems`, each a non-empty array of strings.
    fn of<J: Json>(proof_backends: Option<&J>, systems: Option<&J>) -> Result<Self, RequestRule> {
        Ok(Self {
            proof_backends: non_empty_strings(proof_backends, ProofBackend::new)
                .map_err(RequestRule::ProofBackendValuesInvalid)?,
            systems: non_empty_strings(systems, SystemId::new)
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
