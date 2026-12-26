//! The engine server's configuration — a struct passed to the constructor,
//! never read from the environment inside the core. Mirrors the Go
//! engine's `--mode=engine` configuration shape where the names overlap.

use std::sync::Arc;

use engine_ports::HttpClient;
use serde::{Deserialize, Serialize};

/// Runtime dependencies stay separate from the settings read from disk or the environment.
/// Passing settings alone selects the native HTTPS client.
#[derive(Clone)]
pub struct RuntimeConfig<S = Config> {
    /// Deployment settings.
    pub settings: S,
    /// The issuer and verifier transport. The host enforces the request's network policy.
    pub http: Option<Arc<dyn HttpClient>>,
}

impl<S> From<S> for RuntimeConfig<S> {
    fn from(settings: S) -> Self {
        Self {
            settings,
            http: None,
        }
    }
}

/// The default per-principal invitation mint cap per 60-second window
/// (#283): ten — a principal bootstrapping sessions mints a handful;
/// a script minting without bound is the flood the cap exists for.
pub const DEFAULT_INVITATION_MINT_LIMIT: usize = 10;

/// The engine server's configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    /// The address the HTTP server listens on (`ENGINE_ADDR`, default
    /// `0.0.0.0:8780`).
    pub listen_addr: String,
    /// Exact browser wallet origins for WMP HTTP and SSE. Empty keeps same-origin only.
    #[serde(default)]
    pub wallet_origins: Vec<String>,
    /// The maximum incoming WMP message size in bytes (default 1 MiB, the
    /// transport spec's minimum is 64 KiB).
    pub max_message_size: usize,
    /// The session TTL in seconds when a `wmp.session.create` carries no
    /// `ttl` (default 3600, the core's default).
    pub default_session_ttl_secs: i64,
    /// The AS's external URL, whose JWKS the standalone engine validates
    /// tokens against — the `as.external_url` the Go engine requires.
    /// Drives the derived JWKS URL and issuer (the defaults) when they
    /// are not named.
    pub as_external_url: String,
    /// The AS's JWKS URL, when it is not the derived
    /// `{as_external_url}/.well-known/jwks.json` — the Go backend's own AS
    /// publishes it at `{as_external_url}/auth/.well-known/jwks.json`.
    /// Empty means the derived form.
    pub as_jwks_url: String,
    /// The `iss` claim the tokens carry, when it is not the
    /// `as_external_url` (the Go AS's `iss` is its configured issuer,
    /// `WALLET_AS_ISSUER`, which can differ from its external URL).
    /// Empty means the `as_external_url`.
    pub as_issuer: String,
    /// The accepted `aud` claims. Empty accepts every audience (the
    /// go-tokenauth behaviour the backend's AS relies on); the default
    /// is `wallet-engine` (the engine's own audience).
    pub as_audiences: Vec<String>,
    /// The PDP URL the engine evaluates trust through. Empty means the
    /// backend's proxy (the legacy fallback); a URL means the engine calls
    /// the PDP directly.
    pub pdp_url: String,
    /// The bearer token the backend's proxy routes validate (the
    /// `/v1/evaluate` and `/v1/resolve` TAC gate: an AS-issued token
    /// with `tac` covering `r` and an audience the deployment accepts —
    /// `wallet-backend` or `wallet-registry` on the default rules).
    /// The deployment mints it: the dev stack's
    /// `scripts/mint_engine_pdp_token.py`, Fly's deploy from the AS
    /// signing key. Empty means no token: the proxy's routes 401 and
    /// the engine's trust evaluation fails closed.
    pub pdp_token: String,
    /// Whether plain `http` fetches are allowed (never in production; the
    /// Go engine's `http_client.allow_plaintext`).
    pub allow_plaintext: bool,
    /// The `metadata_type` policy (`ENGINE_METADATA_TYPE`): `prefer-signed`
    /// (default), `require-signed`, `prefer-unsigned`, `require-unsigned`,
    /// `any`. Another name refuses the start.
    pub metadata_type: engine_core::oid4vci::types::MetadataType,
    /// Whether the RFC 9207 `iss` is REQUIRED on every authorization
    /// response (`ENGINE_REQUIRE_AUTHORIZATION_RESPONSE_ISSUER`, the Go
    /// `WALLET_SECURITY_REQUIRE_AUTHORIZATION_RESPONSE_ISSUER`): FAPI
    /// enforcement even when the AS metadata does not advertise
    /// `authorization_response_iss_parameter_supported`. Advertised
    /// support always requires `iss`, regardless of this knob. Default
    /// false preserves non-FAPI issuers without RFC 9207 support
    /// (go-wallet-backend#551's rule).
    pub require_authorization_response_issuer: bool,
    /// The maximum concurrent flows a session may run (the flows
    /// capability the session create advertises, core §10.3; default 16,
    /// the wasm dispatcher's bound).
    pub max_concurrent_flows: i64,
    /// How the deployment keys session ownership
    /// (`ENGINE_PRINCIPAL_MODE`, engine-parity.md §8): `user` — the
    /// historic shape, sessions owned by `tenant/subject` — or
    /// `tenant` — W10's tenant-bound remote principal, where the token's
    /// `sub` is a rotating pseudonym and the tenant owns the session.
    /// Default `user`.
    pub principal_mode: wmp_core::principal::PrincipalMode,
    /// The provider's own public base URL (`ENGINE_PUBLIC_URL`,
    /// issue #77): the invitation's `provider` field — the domain the
    /// counterparty's discovery resolves against. Empty disables the
    /// invitation endpoint (the create route answers `-32601`).
    pub public_url: String,
    /// The participant's own identifier (`ENGINE_PARTICIPANT_ID`,
    /// issue #100): the `x509:san:dns:…` form the well-known document
    /// carries (CS-15 §7.2) — who this endpoint is, beside where it
    /// is. Empty omits the field.
    #[serde(default)]
    pub participant_id: String,
    /// The participant's certificate chain, PEM
    /// (`ENGINE_PARTICIPANT_CERT_PEM`, issue #100): the leaf first,
    /// then the intermediates — the `x5c` the well-known's signed form
    /// carries (CS-15 §7.2: the configuration as attestation,
    /// `application/jwt` on request). Empty serves the plain JSON
    /// only.
    #[serde(default)]
    pub participant_cert_pem: String,
    /// The participant certificate's private key, PEM
    /// (`ENGINE_PARTICIPANT_KEY_PEM`, issue #100) — signs the
    /// well-known's `application/jwt` form, the software home. Empty
    /// disables the signed form (the route answers `406`); when the
    /// PKCS#11 knobs below name a token, the key lives there instead
    /// and this field is ignored.
    #[serde(default)]
    pub participant_key_pem: String,
    /// The PKCS#11 module path (`ENGINE_PKCS11_MODULE`, issue #100):
    /// when set, the participant signing key lives on a PKCS#11 token
    /// — CS-15 §8.4's WSCA/QSCD, the key MUST NOT leave it — and the
    /// PEM key field is ignored. The certificate chain still comes
    /// from `ENGINE_PARTICIPANT_CERT_PEM` (the `x5c` is public
    /// material).
    #[serde(default)]
    pub pkcs11_module: String,
    /// The PKCS#11 slot id (`ENGINE_PKCS11_SLOT`): unset picks the
    /// first slot with a token.
    #[serde(default)]
    pub pkcs11_slot_id: Option<u64>,
    /// The PKCS#11 login PIN (`ENGINE_PKCS11_PIN`).
    #[serde(default)]
    pub pkcs11_pin: String,
    /// The private key object's label on the token
    /// (`ENGINE_PKCS11_KEY_LABEL`).
    #[serde(default)]
    pub pkcs11_key_label: String,
    /// The startup cross-check on the token key's algorithm
    /// (`ENGINE_PKCS11_ALG`, issue #100): the algorithm comes from the
    /// KEY — derived at startup from the token's `CKA_KEY_TYPE` and
    /// `CKA_EC_PARAMS` (#399), the same way the software home derives it
    /// from the PEM key's shape — so a non-empty value here that
    /// DIFFERS from the key's own algorithm refuses the credential at
    /// startup, never a silent sign under a wrong name. Empty (the
    /// default) skips the check: the derivation stands alone.
    #[serde(default)]
    pub pkcs11_alg: String,
    /// The invitation TTL in seconds when a create carries none
    /// (`ENGINE_INVITATION_TTL_SECS`, issue #77). Default 900.
    pub invitation_ttl_secs: i64,
    /// The per-principal cap on invitation mints per 60-second window
    /// (`ENGINE_INVITATION_MINT_LIMIT`, #283): `POST /wmp/invitation`
    /// refuses past the cap with `-31007` Rate limited (wmp-core §3.8)
    /// over HTTP `429` — §8.6's "Implementations SHOULD enforce rate
    /// limits per participant". Default 10; zero or less keeps the
    /// default (a misconfigured scaler's pod mints, it does not brick).
    pub invitation_mint_limit: usize,
    /// The persistence path (`ENGINE_PERSISTENCE_PATH`): when non-empty,
    /// the session and invitation stores persist as JSON files under this
    /// directory (`sessions.json` and `invitations.json`), surviving
    /// restarts (#109). Empty (the default) keeps the in-memory stores.
    pub persistence_path: String,
    /// Whether the engine answers MCP tools (issue #76):
    /// `tools/list`/`tools/call` behind the `mcp` capability
    /// (`ENGINE_MCP_TOOLS`). Default true — the capability gate (a
    /// session that did not offer `mcp` never negotiates it) is the
    /// deployment's control, not the env.
    pub mcp_tools: bool,
    /// The relay-only deployment (issue #77's wmp-mcp backend): no
    /// issuance flows register — the flow families' `wmp.flow.start`
    /// answers `-31005` (capability not supported, core §10.3: nobody
    /// registered the family). The relay surface stays whole: sessions,
    /// invitations, the mailbox, the SSE outbox, the well-known, MCP
    /// tools. `ENGINE_RELAY_MODE`.
    pub relay_mode: bool,
    /// The explicit no-AS dev mode (#281, the review's S8): when no
    /// authorization server is configured (`as_external_url` empty), a
    /// raw bearer string is accepted as the subject verbatim, so
    /// distinct bearers are distinct principals. This is the test and
    /// dev posture ONLY — it must never be reached by a silent default
    /// (#281: a missing or corrupt `ENGINE_CONFIG` is a startup error;
    /// the validator without an AS refuses every bearer otherwise).
    /// `ENGINE_DEV_NO_AS_TRUST_RAW_BEARER`.
    #[serde(default)]
    pub dev_no_as_trust_raw_bearer: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            listen_addr: "0.0.0.0:8780".to_owned(),
            wallet_origins: Vec::new(),
            max_message_size: 1 << 20,
            default_session_ttl_secs: 3600,
            as_external_url: String::new(),
            as_jwks_url: String::new(),
            as_issuer: String::new(),
            as_audiences: vec!["wallet-engine".to_owned()],
            pdp_url: String::new(),
            pdp_token: String::new(),
            allow_plaintext: false,
            metadata_type: engine_core::oid4vci::types::MetadataType::PreferSigned,
            require_authorization_response_issuer: false,
            max_concurrent_flows: 16,
            principal_mode: wmp_core::principal::PrincipalMode::User,
            public_url: String::new(),
            participant_id: String::new(),
            participant_cert_pem: String::new(),
            participant_key_pem: String::new(),
            pkcs11_module: String::new(),
            pkcs11_slot_id: None,
            pkcs11_pin: String::new(),
            pkcs11_key_label: String::new(),
            // Empty: the cross-check is off; the algorithm comes from the key.
            pkcs11_alg: String::new(),
            invitation_ttl_secs: 900,
            invitation_mint_limit: DEFAULT_INVITATION_MINT_LIMIT,
            persistence_path: String::new(),
            mcp_tools: true,
            relay_mode: false,
            dev_no_as_trust_raw_bearer: false,
        }
    }
}

impl Config {
    /// Route wallet requests through this client, including status and metadata lookups.
    /// The client owns TLS, address checks, redirects, timeouts and size limits.
    #[must_use]
    pub fn with_http(self, http: Arc<dyn HttpClient>) -> RuntimeConfig {
        RuntimeConfig {
            settings: self,
            http: Some(http),
        }
    }

    /// The configuration from the environment (`ENGINE_*`), over the
    /// defaults — the container's form. An unset variable is the default,
    /// and so is an empty one (the container's `ENV ENGINE_LISTEN_ADDR=`
    /// form).
    ///
    /// The engine's own settings refuse a value they do not define, as the
    /// Go engine refuses an unknown policy value at startup, and name the
    /// accepted values:
    /// - `ENGINE_METADATA_TYPE`: a misspelt name would run a weaker issuer
    ///   metadata policy;
    /// - `ENGINE_REQUIRE_AUTHORIZATION_RESPONSE_ISSUER` and
    ///   `ENGINE_ALLOW_PLAINTEXT`: `true`, `yes`, `on`, `1`, `false`, `no`,
    ///   `off` or `0`, in any case. A misspelt `true` would run without the
    ///   RFC 9207 check, or a misspelt `false` would fetch over plain http.
    ///
    /// Each of the three reads its value without the surrounding whitespace.
    ///
    /// The WMP variables keep `main`'s rule, an unparseable value being the
    /// default, so a misconfigured scaler's pod still starts and serves its
    /// probes: `ENGINE_MAX_MESSAGE_SIZE`, `ENGINE_DEFAULT_SESSION_TTL_SECS`,
    /// `ENGINE_MAX_CONCURRENT_FLOWS`, `ENGINE_PRINCIPAL_MODE`,
    /// `ENGINE_PKCS11_SLOT`, `ENGINE_INVITATION_TTL_SECS`,
    /// `ENGINE_INVITATION_MINT_LIMIT`, `ENGINE_RELAY_MODE`,
    /// `ENGINE_DEV_NO_AS_TRUST_RAW_BEARER` and `ENGINE_MCP_TOOLS`. The
    /// other variables are texts, which every value parses as.
    ///
    /// # Errors
    ///
    /// [`engine_core::setting::UnknownSetting`] for a value of an engine
    /// setting that names none of its values.
    ///
    /// A `ENGINE_CONFIG`-named JSON file remains the full-fidelity
    /// form (`main_entry` reads it); the variables are the container
    /// platform's deployment shape.
    pub fn from_env() -> Result<Self, engine_core::setting::UnknownSetting> {
        let mut config = Self::default();
        let text = |name: &str| {
            std::env::var(name)
                .ok()
                .filter(|value| !value.trim().is_empty())
        };
        if let Some(value) = text("ENGINE_LISTEN_ADDR").or_else(|| text("ENGINE_ADDR")) {
            config.listen_addr = value;
        }
        if let Some(value) = text("ENGINE_WALLET_ORIGINS") {
            config.wallet_origins = value.split(',').map(|s| s.trim().to_owned()).collect();
        }
        if let Some(value) = text("ENGINE_MAX_MESSAGE_SIZE") {
            if let Ok(parsed) = value.trim().parse() {
                config.max_message_size = parsed;
            }
        }
        if let Some(value) = text("ENGINE_DEFAULT_SESSION_TTL_SECS") {
            if let Ok(parsed) = value.trim().parse() {
                config.default_session_ttl_secs = parsed;
            }
        }
        if let Some(value) = text("ENGINE_AS_EXTERNAL_URL") {
            config.as_external_url = value;
        }
        if let Some(value) = text("ENGINE_AS_JWKS_URL") {
            config.as_jwks_url = value;
        }
        if let Some(value) = text("ENGINE_AS_ISSUER") {
            config.as_issuer = value;
        }
        // The audiences, comma-separated: `ENGINE_AS_AUDIENCES=wallet-engine,
        //wallet-backend`. The var is read set-but-empty too (unlike the
        // others): an empty list accepts every audience, the go-tokenauth
        // behaviour the backend's AS relies on, so `ENGINE_AS_AUDIENCES=`
        // is the operator's way to say exactly that.
        if let Ok(value) = std::env::var("ENGINE_AS_AUDIENCES") {
            config.as_audiences = value
                .split(',')
                .map(str::trim)
                .filter(|audience| !audience.is_empty())
                .map(str::to_owned)
                .collect();
        }
        if let Some(value) = text("ENGINE_REQUIRE_AUTHORIZATION_RESPONSE_ISSUER") {
            config.require_authorization_response_issuer =
                engine_core::setting::UnknownSetting::flag(
                    "ENGINE_REQUIRE_AUTHORIZATION_RESPONSE_ISSUER",
                    &value,
                )?;
        }
        if let Some(value) = text("ENGINE_PDP_URL") {
            config.pdp_url = value;
        }
        if let Some(value) = text("ENGINE_PUBLIC_URL") {
            config.public_url = value;
        }
        // The participant identity and the well-known's signing material
        // (issue #100, CS-15 §7.2): the identifier the document
        // carries, and the certificate chain + key that sign its
        // `application/jwt` form. PEM in the environment is the
        // multi-line secret form the container platforms accept; the
        // ENGINE_CONFIG JSON file carries them as string fields.
        if let Some(value) = text("ENGINE_PARTICIPANT_ID") {
            config.participant_id = value;
        }
        if let Some(value) = text("ENGINE_PARTICIPANT_CERT_PEM") {
            config.participant_cert_pem = value;
        }
        if let Some(value) = text("ENGINE_PARTICIPANT_KEY_PEM") {
            config.participant_key_pem = value;
        }
        // The PKCS#11 home (issue #100, CS-15 §8.4): the token the
        // subscriber key lives on — the qualified deployments' shape.
        if let Some(value) = text("ENGINE_PKCS11_MODULE") {
            config.pkcs11_module = value;
        }
        if let Some(value) = text("ENGINE_PKCS11_SLOT") {
            if let Ok(parsed) = value.trim().parse() {
                config.pkcs11_slot_id = Some(parsed);
            }
        }
        if let Some(value) = text("ENGINE_PKCS11_PIN") {
            config.pkcs11_pin = value;
        }
        if let Some(value) = text("ENGINE_PKCS11_KEY_LABEL") {
            config.pkcs11_key_label = value;
        }
        if let Some(value) = text("ENGINE_PKCS11_ALG") {
            config.pkcs11_alg = value;
        }
        if let Some(value) = text("ENGINE_INVITATION_TTL_SECS") {
            if let Ok(parsed) = value.trim().parse() {
                config.invitation_ttl_secs = parsed;
            }
        }
        if let Some(value) = text("ENGINE_INVITATION_MINT_LIMIT") {
            if let Ok(parsed) = value.trim().parse::<i64>() {
                // Zero or negative keeps the default — the cap is a
                // limit, never an off switch.
                config.invitation_mint_limit = usize::try_from(parsed)
                    .ok()
                    .filter(|limit| *limit > 0)
                    .unwrap_or(DEFAULT_INVITATION_MINT_LIMIT);
            }
        }
        if let Some(value) = text("ENGINE_PERSISTENCE_PATH") {
            config.persistence_path = value;
        }
        if let Some(value) = text("ENGINE_RELAY_MODE") {
            config.relay_mode = matches!(
                value.trim().to_ascii_lowercase().as_str(),
                "true" | "1" | "yes" | "on"
            );
        }
        // The explicit no-AS dev mode (#281): an opt-in, never a default —
        // the same truthy forms the other booleans read.
        if let Some(value) = text("ENGINE_DEV_NO_AS_TRUST_RAW_BEARER") {
            config.dev_no_as_trust_raw_bearer = matches!(
                value.trim().to_ascii_lowercase().as_str(),
                "true" | "1" | "yes" | "on"
            );
        }
        if let Some(value) = text("ENGINE_MCP_TOOLS") {
            // The truthy forms a compose file or a chart writes (issue #76).
            config.mcp_tools = matches!(
                value.trim().to_ascii_lowercase().as_str(),
                "true" | "1" | "yes" | "on"
            );
        }
        if let Some(value) = text("ENGINE_PDP_TOKEN") {
            config.pdp_token = value;
        }
        if let Some(value) = text("ENGINE_ALLOW_PLAINTEXT") {
            config.allow_plaintext =
                engine_core::setting::UnknownSetting::flag("ENGINE_ALLOW_PLAINTEXT", &value)?;
        }
        if let Some(value) = text("ENGINE_METADATA_TYPE") {
            let named = engine_core::oid4vci::types::MetadataType::parse(value.trim());
            config.metadata_type =
                named.map_err(|unknown| engine_core::setting::UnknownSetting {
                    setting: "ENGINE_METADATA_TYPE",
                    value: value.clone(),
                    ..unknown
                })?;
        }
        if let Some(value) = text("ENGINE_MAX_CONCURRENT_FLOWS") {
            if let Ok(parsed) = value.trim().parse() {
                config.max_concurrent_flows = parsed;
            }
        }
        if let Some(value) = text("ENGINE_PRINCIPAL_MODE") {
            // `user` (the default, the historic shape) or `tenant` (W10's
            // tenant-bound remote principal, engine-parity.md §8). An
            // unrecognised value is the default, like the rest of the
            // container's variables: a misconfigured scaler's pod still
            // starts, on the safe historic mode.
            config.principal_mode = match value.trim().to_ascii_lowercase().as_str() {
                "tenant" => wmp_core::principal::PrincipalMode::Tenant,
                _ => wmp_core::principal::PrincipalMode::User,
            };
        }
        Ok(config)
    }
}
