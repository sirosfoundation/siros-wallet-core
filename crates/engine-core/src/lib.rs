//! The flow runtime and the OpenID4 flow family on top of it — the
//! engine's brain.
//!
//! The core is a library that depends only on the `engine-ports` traits
//! and `wmp-core`. It never opens a socket, reads a clock, samples
//! randomness, or touches a database: every environmental effect goes
//! through a port trait, supplied by the adapter (the server, the SDK, or
//! the WASM module).
//!
//! The flow seam: a flow family is a handler plus a spec, registered by
//! flow type through the [`runtime::FlowHandler`] trait. The runtime registers
//! handlers by flow type, gates them on negotiated capabilities, routes
//! sub-flow requests to the host through the flow context, and supplies
//! the ports. A family never reaches into the runtime's internals.
//! Adding a family (QERDS, agentic, MCP) takes its parameter and result
//! schemas, a handler module, and new ports only if the family needs
//! effects the existing ports do not cover — no change to this crate.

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

pub mod authzen;
pub mod claims_path;
pub mod memory;
pub mod oid4vci;
pub mod runtime;
pub mod setting;

/// The engine's configuration, supplied by the adapter — a struct, never
/// read from the environment inside the core. Mirrors the Go engine's
/// `http_client.*` and trust settings where they apply.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct EngineConfig {
    /// The `metadata_type` policy: `prefer-signed` (default),
    /// `require-signed`, `prefer-unsigned`, `require-unsigned`, `any`.
    pub metadata_type: String,
    /// Whether plain `http` fetches are allowed (never in production).
    pub allow_plaintext: bool,
    /// The session TTL in seconds when a `wmp.session.create` carries no
    /// `ttl`.
    pub default_session_ttl_secs: i64,
}

impl Default for EngineConfig {
    fn default() -> Self {
        Self {
            metadata_type: "prefer-signed".to_owned(),
            allow_plaintext: false,
            default_session_ttl_secs: 3600,
        }
    }
}

/// The ports the engine core runs on: everything environmental, in one
/// struct, supplied by the adapter at construction. The core holds this
/// and reaches through it. It copies it only to give a flow the host of
/// the flow's session.
#[derive(Clone)]
pub struct Ports {
    /// The HTTP client the engine's fetches go through.
    pub http: std::sync::Arc<dyn engine_ports::HttpClient>,
    /// The clock the engine reads.
    pub clock: std::sync::Arc<dyn engine_ports::Clock>,
    /// The randomness the engine samples.
    pub rng: std::sync::Arc<dyn engine_ports::Rng>,
    /// The wallet host the engine asks for sign, consent and selection.
    pub host: std::sync::Arc<dyn engine_ports::Host>,
    /// The PDP the engine evaluates trust through.
    pub pdp: std::sync::Arc<dyn engine_ports::Pdp>,
    /// The optional persistence (default: in-memory).
    pub kv: std::sync::Arc<dyn engine_ports::KeyValue>,
    /// The telemetry the engine reports to (default: no-op).
    pub telemetry: std::sync::Arc<dyn engine_ports::Telemetry>,
    /// The presentation consent policy (the Go
    /// `presentation.dcql_consent_check`): how a match answer that
    /// does not fit the DCQL query it was sent is treated. Deployment
    /// policy — the adapter parses its configured value; the default
    /// is warn.
    pub consent_check: engine_ports::ConsentCheckMode,
    /// The verifier registration policy (issue #194): how a verifier
    /// request that goes beyond its registration certificate (the
    /// WRPRC) — or carries none — is treated. `notify` (the default)
    /// records a typed finding on the verifier info and the
    /// `trust_evaluated` progress, `enforce` refuses before the user
    /// is asked, `off` compares nothing. Deployment policy, parsed
    /// like `consent_check`: the adapter parses its configured value
    /// (the operator's or the app build's); the backend may supply a
    /// tenant value in the PDP's response context
    /// (`registration_policy`), which can only tighten — the stricter
    /// of the two wins. No WMP message, user setting or verifier input
    /// changes it.
    pub registration_policy: engine_ports::RegistrationPolicyMode,
    /// Whether the RFC 9207 `iss` is REQUIRED on every authorization
    /// response (the Go `security.require_authorization_response_issuer`
    /// / `WALLET_SECURITY_REQUIRE_AUTHORIZATION_RESPONSE_ISSUER`): FAPI
    /// enforcement even when the AS metadata does not advertise
    /// `authorization_response_iss_parameter_supported`. Advertised
    /// support always requires `iss`, regardless of this knob.
    pub require_authorization_response_issuer: bool,
    /// The `metadata_type` policy (the Go `http_client.metadata_type`): which form of the issuer
    /// metadata the engine asks for and admits. Deployment policy; the default is
    /// prefer-signed.
    pub metadata_type: crate::oid4vci::types::MetadataType,
    /// When the engine encrypts a Credential Request that the issuer does not require encrypted
    /// (the Go `features.disable_opportunistic_request_encryption`). Deployment policy; the
    /// default is opportunistic.
    pub request_encryption: crate::oid4vci::encryption::RequestEncryptionPolicy,
    /// Who selects the configurations of a multi-configuration offer when the flow start names
    /// no `issuance_selection_policy` (the Go `server.engine_issuance_selection_policy`).
    /// Deployment policy; the default is issue_all.
    pub issuance_selection: crate::oid4vci::selection::SelectionPolicy,
    /// The notification context registry (#527/#528): the ephemeral,
    /// in-process store the OID4VCI completions register their
    /// issuance contexts in and the `credential_notification` flows
    /// forward from. Never persisted (the Go engine's rule): the
    /// default is in-memory, and a store-backed adapter would breach
    /// the design before it helped — the context carries the
    /// issuance access token.
    pub notifications: std::sync::Arc<crate::oid4vci::notification::NotificationContexts>,
}
