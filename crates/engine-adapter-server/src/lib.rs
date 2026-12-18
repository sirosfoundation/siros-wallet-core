//! The standalone container host of the Rust WMP engine — the drop-in
//! replacement for `go-wallet-backend --mode=engine`.
//!
//! Serves the WMP HTTPS binding (wmp-transport.md §4): `POST /wmp` for
//! JSON-RPC requests and responses, `GET /wmp/events` for the SSE stream
//! the engine's notifications flow on. Sessions live in the store the
//! config names; the flow families (the engine core's S0–S3 work) register
//! on the runtime the [`handler::EngineHandler`] delegates flow methods to.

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
// The clippy disallowed-types rule (std HashMap/HashSet, the WASI
// random_get seed) is matcher.wasm's: this server crate never links into
// it (a native tokio process, WASI-capable), and jose-rs's Claims.extra
// is a std HashMap - the tests' token mint fills one. Allowed here.
#![allow(clippy::disallowed_types)]

pub mod circuits;
pub mod config;
pub mod dev_mode;
pub mod dpop;
pub mod events_ticket;
pub mod groups;
pub mod handler;
pub mod host_bridge;
pub mod invitation;
pub mod mailbox;
pub mod mcp_tools;
pub mod outbox;
pub mod participant;
pub mod ports;
mod presentation;
pub mod ratelimit;
pub mod retention;
pub mod shared_outbox;
pub mod token;
pub mod transport;
#[cfg(feature = "valkey")]
pub mod valkey_outbox;
#[cfg(feature = "valkey")]
pub mod valkey_stores;
pub mod well_known;

use std::sync::Arc;

use crate::outbox::Outbox;
use wmp_core::peer::Peer;

/// A `std::sync` lock is poisoned: a holder panicked mid-mutation and the
/// guarded state may be half-written. The engine never reads through a
/// poison (issue #237's rule, as the session service treats a poisoned
/// store): a request answers `-32603`, a notification names the drop in
/// the log — the half-written state is never served as if it were
/// consistent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the lock is poisoned; a holder died mid-mutation")]
pub struct PoisonedLock;

/// The running engine server: everything the routes need.
pub struct EngineServer {
    /// The WMP peer the POST handler dispatches through.
    pub peer: Arc<Peer>,
    /// The session store the engine and the health probe share.
    pub store: Arc<dyn wmp_core::session::SessionStore>,
    /// The token validator both transport paths authenticate through.
    pub validator: Arc<token::TokenValidator>,
    /// The flow runtime the handler delegates flow methods to — where the
    /// flow families (S0–S3) register.
    pub runtime: Arc<engine_core::runtime::FlowRuntime>,
    /// The engine's outbound event log: the peer's notifications land in
    /// it (the [`outbox::OutboxTransport`]), the SSE route replays and streams
    /// from it, and `wmp.session.resume` counts its missed messages from
    /// it.
    pub outbox: Arc<Outbox>,
    /// The DPoP proof verifier (#274): the per-request proof's
    /// cryptographic checks plus the shared `jti` replay cache. One
    /// instance for the process — the cache is what makes a replayed
    /// proof refusable by the NEXT route that sees it.
    pub dpop: dpop::DpopVerifier,
    /// The engine's per-token revocation list (engine-parity.md §8 G2):
    /// `revoke` a `jti` and every later bearer of that token is refused.
    pub revocation: Arc<token::JtiBlacklist>,
    /// The event-stream tickets (wmp-transport §4.3.1): single-use,
    /// at most 60 seconds, bound to one session, one principal and
    /// the cursor they were issued for. Minted by the authenticated
    /// `POST /wmp/events/ticket`, redeemed by the stream GET.
    pub tickets: Arc<events_ticket::TicketBox>,
    /// The invitation store (issue #77): the issued nonces, consumed
    /// single-use at the `wmp.session.create` that answers them.
    pub invitations: Arc<dyn wmp_core::invitation::InvitationStore>,
    /// The engine's invitation key (issue #77): the provider-delegate
    /// ES256 pair the create endpoint signs with and the consume path
    /// verifies. None when `public_url` is unset (the endpoint refuses).
    pub invitation_key: Option<Arc<crate::invitation::InvitationKey>>,
    /// The session service the session methods run on (#283): the
    /// lifecycle sweep's target — `SessionService::sweep` removes the
    /// expired sessions and runs the expire hooks, each one the
    /// [`retention`](Self::retention)'s release.
    pub session_service: Arc<wmp_core::sessionservice::SessionService>,
    /// The engine's retention (#282): the per-session release paths —
    /// the mailbox, the outbox's session logs, the group registry —
    /// driven by the expire hooks, the close path, and the lifecycle
    /// sweep's orphan pass.
    pub retention: Arc<crate::retention::Retention>,
    /// The invitation mint limiter (#283): the per-principal cap on
    /// `POST /wmp/invitation` (wmp-core §8.6's "Implementations SHOULD
    /// enforce rate limits per participant"), refusing with `-31007`
    /// (§3.8's code set) past the cap.
    pub mint_limiter: Arc<crate::ratelimit::MintLimiter>,
    /// The participant's signing credential (issue #100): the
    /// certificate chain + signer the well-known's signed form rides —
    /// the PEM pair from the config, or a PKCS#11 token (CS-15 §8.4's
    /// WSCA/QSCD) when the deployment carries one. `None` when
    /// unconfigured (the signed form answers `406`).
    pub participant_credential: Option<Arc<dyn crate::participant::ParticipantCredential>>,
    /// The engine's configuration.
    pub config: config::Config,
}

impl EngineServer {
    /// The invitation signing keys as a JWKS (RFC 7517): `{"keys":[…]}`
    /// with each JWK carrying its `kid` — the key fragment of the
    /// invitation JWS's §2.3 kid (`<sender>#<fragment>`; the thumbprint),
    /// the match key for a verifier walking this JWKS. `None` when the
    /// invitation endpoint is not configured (no key, nothing to serve).
    ///
    /// Served at `GET /wmp/jwks` and embedded in the well-known
    /// (`invitation_jwks`) — the kid-resolution path the invitation
    /// verification requires (wmp-core §12.2; found live in the
    /// Cleverbase interop: the key signed but nothing published it).
    pub fn invitation_jwks(&self) -> Option<serde_json::Value> {
        let key = self.invitation_key.as_ref()?;
        let mut jwk: serde_json::Value = serde_json::from_str(&key.public_jwk_json().ok()?).ok()?;
        let kid = key.thumbprint().ok()?;
        if let serde_json::Value::Object(map) = &mut jwk {
            map.insert("kid".to_owned(), serde_json::json!(kid));
            map.insert("use".to_owned(), serde_json::json!("sig"));
        }
        Some(serde_json::json!({ "keys": [jwk] }))
    }

    /// Builds the server from `config`: the token validator, the flow
    /// runtime, the session-backed handler over both, and the peer.
    ///
    /// The flow families register on `runtime` after construction; a flow
    /// type nobody registered answers `-31005` (core §10.3).
    /// Builds the server from `config`, choosing the store by
    /// `persistence_path` (the standalone engine's convenience: memory by
    /// default, file-backed when a path is named).
    pub fn new(config: config::Config) -> Self {
        let (store, invitations) = stores_from_config(&config);
        Self::with_stores(config, store, invitations)
    }

    /// Builds the server over caller-provided stores — the pluggable
    /// injection point for deployments that bring their own persistence
    /// (the Android SDK's Room-backed store, the iOS SDK's Core Data, the
    /// Go backend's database). The [`SessionStore`](wmp_core::session::SessionStore) and
    /// [`InvitationStore`](wmp_core::invitation::InvitationStore) traits are the boundary; this constructor
    /// accepts any implementation.
    pub fn with_stores(
        config: config::Config,
        store: Arc<dyn wmp_core::session::SessionStore>,
        invitations: Arc<dyn wmp_core::invitation::InvitationStore>,
    ) -> Self {
        let http = Arc::new(crate::ports::ServerHttpClient::new(&config));
        Self::with_stores_and_http(config, store, invitations, http)
    }

    /// Build a remote orchestrator over custom persistence and outbound HTTP ports.
    pub fn with_stores_and_http(
        config: config::Config,
        store: Arc<dyn wmp_core::session::SessionStore>,
        invitations: Arc<dyn wmp_core::invitation::InvitationStore>,
        http: Arc<dyn engine_ports::HttpClient>,
    ) -> Self {
        // The per-token revocation list (engine-parity.md §8 G2): the
        // tenant-bound deployment's cheap per-token revocation, consulted
        // on every bearer validation. Exposed for the deployment's
        // revocation path; in-memory in the standalone engine.
        let revocation = Arc::new(token::JtiBlacklist::default());
        let validator = Arc::new(
            token::TokenValidator::from_config(&config).with_revocation(revocation.clone()),
        );
        let outbox = Arc::new(Outbox::new());
        // The flow→session notes: each flow's start records its session,
        // and the host bridge starts the flow's asks under it.
        let flows = crate::host_bridge::FlowSessions::new();

        // The ports the engine core runs on. The server adapter supplies:
        // the HTTP client (the flow families' fetches; reqwest with rustls
        // on the server, or the TEE's client), the system clock, the OS
        // RNG, the remote wallet (the WMP client) as the Host — its asks
        // ride child flows through the host bridge — the PDP client, the
        // in-memory KV store, and a no-op telemetry.
        let remote_host = Arc::new(crate::ports::RemoteHost::new(flows.clone()));
        let ports = Arc::new(engine_core::Ports {
            http,
            clock: Arc::new(crate::ports::SystemClock),
            rng: Arc::new(crate::ports::OsRng),
            host: remote_host.clone(),
            pdp: Arc::new(crate::ports::BackendProxyPdp::new(&config)),
            kv: Arc::new(crate::ports::InMemoryKv::default()),
            telemetry: Arc::new(crate::ports::NoopTelemetry),
            consent_check: engine_ports::ConsentCheckMode::Warn,
            registration_policy: engine_ports::RegistrationPolicyMode::Notify,
            // The FAPI `iss` knob (ENGINE_REQUIRE_AUTHORIZATION_RESPONSE_ISSUER,
            // go-wallet-backend#551's WALLET_SECURITY_* twin): off by default.
            require_authorization_response_issuer: config.require_authorization_response_issuer,
            // ENGINE_METADATA_TYPE, parsed where the configuration loads.
            metadata_type: config.metadata_type,
            request_encryption: engine_core::oid4vci::encryption::RequestEncryptionPolicy::default(
            ),
            issuance_selection: engine_core::oid4vci::selection::SelectionPolicy::default(),
            notifications: std::sync::Arc::new(
                engine_core::oid4vci::notification::NotificationContexts::default(),
            ),
        });

        // Build the peer and the runtime together (the FlowRuntime
        // sends through the peer; the peer's handler dispatches to the
        // runtime). The peer carries the outbox transport: every
        // outbound notification lands in the log, so the SSE route
        // serves what the flows send.
        let peer_store = store.clone();
        let peer_config = config.clone();
        let _peer_validator = validator.clone();
        let peer_outbox = outbox.clone();
        // The invitation service (issue #77): the caller-provided store,
        // the key when the provider's public URL is configured.
        let invitation_key = (!config.public_url.is_empty())
            .then(|| {
                crate::invitation::InvitationKey::generate()
                    .map(Arc::new)
                    .map_err(|err| {
                        eprintln!("engine-server: {err}");
                        err
                    })
                    .ok()
            })
            .flatten();
        let (peer, runtime, session_service, retention) = build_peer(
            &peer_config,
            &peer_store,
            ports.clone(),
            peer_outbox,
            flows.clone(),
            invitations.clone(),
            invitation_key.as_ref(),
        );

        // The host bridge: the engine's asks as child flows over the peer,
        // their completions routed back through the same registry the
        // dispatch uses. The remote host carries it from here on.
        let bridge = crate::host_bridge::WmpHostBridge::new(peer.clone(), store.clone());
        remote_host.set_bridge(bridge.clone());

        // The flow families register on THE runtime the handler
        // dispatches to (the drop-in server: a flow type nobody
        // registered answers -31005, core §10.3). The
        // credential_notification family rides the same notification
        // context store its Ports carry.
        //
        // Relay mode (issue #77's wmp-mcp backend): NO family registers -
        // the relay surface only (sessions, invitations, the mailbox, the
        // SSE outbox, the well-known, MCP tools). A `wmp.flow.start`
        // answers -31005 (nobody registered the family) instead of
        // starting an issuance or presentation.
        if !config.relay_mode {
            if let Err(err) = runtime.register(Arc::new(engine_core::oid4vci::Oid4vciFlow)) {
                eprintln!("engine-server: register the oid4vci family: {err}");
                std::process::exit(1);
            }
            if let Err(err) = runtime.register(Arc::new(presentation::Presentation::new(
                bridge,
                Arc::downgrade(&runtime),
                flows,
            ))) {
                eprintln!("engine-server: register the oid4vp family: {err}");
                std::process::exit(1);
            }
            if let Err(err) = runtime.register(Arc::new(
                engine_core::oid4vci::notification::CredentialNotificationFlow,
            )) {
                eprintln!("engine-server: register the credential_notification family: {err}");
                std::process::exit(1);
            }
        }

        Self {
            peer,
            store,
            validator,
            runtime,
            outbox,
            dpop: dpop::DpopVerifier::new(),
            tickets: Arc::new(events_ticket::TicketBox::new()),
            revocation,
            invitations,
            invitation_key,
            session_service,
            retention,
            mint_limiter: Arc::new(crate::ratelimit::MintLimiter::new(
                config.invitation_mint_limit,
            )),
            participant_credential: crate::participant::from_config(&config),
            config,
        }
    }

    /// Builds the server over caller-provided stores AND a caller-provided
    /// Host — the headless holder's injection point (the design's "policy
    /// and an HSM in place of a screen"): the same peer, runtime, outbox
    /// and invitation machinery as [`Self::with_stores`], but the engine's
    /// asks (match, consent, the vp construction) answer IN-PROCESS through
    /// the given host instead of riding child flows to a remote wallet
    /// client. The host bridge is skipped — it exists to carry a
    /// [`crate::ports::RemoteHost`]'s asks over the peer, which a local
    /// host never needs.
    pub fn with_stores_and_host(
        config: config::Config,
        store: Arc<dyn wmp_core::session::SessionStore>,
        invitations: Arc<dyn wmp_core::invitation::InvitationStore>,
        host: Arc<dyn engine_ports::Host>,
    ) -> Self {
        let revocation = Arc::new(token::JtiBlacklist::default());
        let validator = Arc::new(
            token::TokenValidator::from_config(&config).with_revocation(revocation.clone()),
        );
        let outbox = Arc::new(Outbox::new());
        let flows = crate::host_bridge::FlowSessions::new();
        let ports = Arc::new(engine_core::Ports {
            http: Arc::new(crate::ports::ServerHttpClient::new(&config)),
            clock: Arc::new(crate::ports::SystemClock),
            rng: Arc::new(crate::ports::OsRng),
            host: host.clone(),
            pdp: Arc::new(crate::ports::BackendProxyPdp::new(&config)),
            kv: Arc::new(crate::ports::InMemoryKv::default()),
            telemetry: Arc::new(crate::ports::NoopTelemetry),
            consent_check: engine_ports::ConsentCheckMode::Warn,
            registration_policy: engine_ports::RegistrationPolicyMode::Notify,
            require_authorization_response_issuer: config.require_authorization_response_issuer,
            // ENGINE_METADATA_TYPE, parsed where the configuration loads.
            metadata_type: config.metadata_type,
            request_encryption: engine_core::oid4vci::encryption::RequestEncryptionPolicy::default(
            ),
            issuance_selection: engine_core::oid4vci::selection::SelectionPolicy::default(),
            notifications: std::sync::Arc::new(
                engine_core::oid4vci::notification::NotificationContexts::default(),
            ),
        });
        let peer_store = store.clone();
        let peer_config = config.clone();
        let peer_outbox = outbox.clone();
        let invitation_key = (!config.public_url.is_empty())
            .then(|| {
                crate::invitation::InvitationKey::generate()
                    .map(Arc::new)
                    .map_err(|err| {
                        eprintln!("engine-server: {err}");
                        err
                    })
                    .ok()
            })
            .flatten();
        let (peer, runtime, session_service, retention) = build_peer(
            &peer_config,
            &peer_store,
            ports.clone(),
            peer_outbox,
            flows,
            invitations.clone(),
            invitation_key.as_ref(),
        );
        if !config.relay_mode {
            if let Err(err) = runtime.register(Arc::new(engine_core::oid4vci::Oid4vciFlow)) {
                eprintln!("engine-server: register the oid4vci family: {err}");
                std::process::exit(1);
            }
            if let Err(err) = runtime.register(Arc::new(engine_oid4vp::Oid4vpFlow::new(Some(
                Arc::new(engine_oid4vp::PdpTrust),
            )))) {
                eprintln!("engine-server: register the oid4vp family: {err}");
                std::process::exit(1);
            }
            if let Err(err) = runtime.register(Arc::new(
                engine_core::oid4vci::notification::CredentialNotificationFlow,
            )) {
                eprintln!("engine-server: register the credential_notification family: {err}");
                std::process::exit(1);
            }
        }
        Self {
            peer,
            store,
            validator,
            runtime,
            outbox,
            dpop: dpop::DpopVerifier::new(),
            tickets: Arc::new(events_ticket::TicketBox::new()),
            revocation,
            invitations,
            invitation_key,
            session_service,
            retention,
            mint_limiter: Arc::new(crate::ratelimit::MintLimiter::new(
                config.invitation_mint_limit,
            )),
            participant_credential: crate::participant::from_config(&config),
            config,
        }
    }

    /// Configures the trust anchors for certificate-backed DPoP identities.
    /// With no anchors (the default), that authentication mode refuses every
    /// proof; bearer tokens and token-bound JWK proofs are unaffected.
    #[must_use]
    pub fn with_dpop_anchors(mut self, anchors: Vec<wmp_core::anchor::Anchor>) -> Self {
        self.dpop = self.dpop.with_anchors(anchors);
        self
    }

    /// Sets the participant's signing credential (issue #100): the
    /// injection point for deployments that assemble their own — a
    /// PKCS#11 token this build's feature set does not name, a KMS, a
    /// keystore — behind the [`ParticipantCredential`](crate::participant::ParticipantCredential)
    /// trait. The config's PEM/PKCS#11 knobs build one at construction;
    /// this replaces it.
    #[must_use]
    pub fn with_participant_credential(
        mut self,
        credential: Option<Arc<dyn crate::participant::ParticipantCredential>>,
    ) -> Self {
        self.participant_credential = credential;
        self
    }

    /// Revokes the token identified by `jti` (engine-parity.md §8 G2):
    /// every later bearer validation of that token refuses it. The
    /// tenant-bound deployment's per-token revocation, paired with its
    /// short-TTL tokens.
    pub fn revoke_jti(&self, jti: &str) {
        self.revocation.revoke(jti);
    }
}

/// The store choice for the standalone engine (`EngineServer::new`):
/// the file-backed stores when `ENGINE_PERSISTENCE_PATH` names a
/// directory, the memory stores otherwise (the default). A deployment
/// bringing its own persistence calls [`EngineServer::with_stores`]
/// directly and never runs this.
///
/// A directory that cannot be created, or a session store file that does
/// not load, stops the start: the engine would otherwise overwrite the
/// file at its first write (#231).
fn stores_from_config(
    config: &config::Config,
) -> (
    Arc<dyn wmp_core::session::SessionStore>,
    Arc<dyn wmp_core::invitation::InvitationStore>,
) {
    if config.persistence_path.is_empty() {
        (
            Arc::new(wmp_core::session::MemorySessionStore::new()),
            Arc::new(wmp_core::invitation::MemoryInvitationStore::new()),
        )
    } else {
        let dir = std::path::PathBuf::from(&config.persistence_path);
        if let Err(err) = std::fs::create_dir_all(&dir) {
            eprintln!(
                "engine-server: create the persistence directory {}: {err}",
                dir.display()
            );
            std::process::exit(1);
        }
        let sessions = wmp_core::session::FileSessionStore::open(dir.join("sessions.json"))
            .unwrap_or_else(|err| {
                eprintln!("engine-server: open the session store: {err}");
                std::process::exit(1);
            });
        (
            Arc::new(sessions),
            Arc::new(wmp_core::invitation::FileInvitationStore::open(
                dir.join("invitations.json").to_str().unwrap_or_default(),
            )),
        )
    }
}

fn build_peer(
    config: &config::Config,
    store: &Arc<dyn wmp_core::session::SessionStore>,
    ports: Arc<engine_core::Ports>,
    outbox: Arc<Outbox>,
    flows: Arc<crate::host_bridge::FlowSessions>,
    invitations: Arc<dyn wmp_core::invitation::InvitationStore>,
    invitation_key: Option<&Arc<crate::invitation::InvitationKey>>,
) -> (
    Arc<Peer>,
    Arc<engine_core::runtime::FlowRuntime>,
    Arc<wmp_core::sessionservice::SessionService>,
    Arc<crate::retention::Retention>,
) {
    // The peer needs a handler; the handler needs the runtime; the runtime
    // needs the peer. Break the cycle: build the runtime over a
    // placeholder peer first, then the real handler, then the real peer,
    // then swap it into the runtime — no flow can start before the swap
    // (the real peer is not reachable until it exists), so the flows
    // always send through it, and the SSE outbox sees every notification.
    let placeholder_peer = wmp_core::peer::PeerBuilder::new(Arc::new(PlaceholderHandler))
        .session_store(store.clone())
        .max_message_size(config.max_message_size)
        .build();
    let runtime = Arc::new(engine_core::runtime::FlowRuntime::new(
        ports,
        placeholder_peer,
    ));
    let handler = handler::EngineHandler::new_with_invitations(
        config,
        store,
        &outbox,
        &flows,
        &runtime,
        invitations,
        invitation_key,
    );
    // #283/#282: the sweep's targets leave the handler with the server —
    // the session service the lifecycle sweep drives, and the retention
    // whose release paths the sweep and the expire hooks run. The peer
    // keeps the handler; these two live on the server so the periodic
    // task and the routes address the same instances.
    let session_service = handler.session_service().clone();
    let retention = handler.retention().clone();
    let peer = wmp_core::peer::PeerBuilder::new(handler)
        .session_store(store.clone())
        .transport(Arc::new(crate::outbox::OutboxTransport::new(
            outbox.clone(),
        )))
        .max_message_size(config.max_message_size)
        // #48: the flow-start capability gate's session-expiry check —
        // a start naming an expired session answers -31001 instead of
        // running against a dead record.
        .clock(handler::system_clock())
        // #76: the MCP tool surface — `tools/list`/`tools/call` behind the
        // negotiated `mcp` capability, on the registry's custom-method
        // dispatch. A registration collision would be a programming error
        // (no other profile claims the method names); refuse to start.
        // #104: the gate carries the peer's clock — the expired-session
        // pre-check answers -31001, the same one time source every
        // session-bound gate reads.
        // #236: the debug tools read the live state — the store, the
        // outbox, the config this builder holds.
        .profile(Arc::new(
            crate::mcp_tools::McpToolProfile::new(config.mcp_tools)
                .with_clock(handler::system_clock())
                .with_state(crate::mcp_tools::DebugState {
                    store: store.clone(),
                    outbox: outbox.clone(),
                    config: config.clone(),
                }),
        ))
        .unwrap_or_else(|err| {
            eprintln!("engine-server: register the mcp tool surface: {err}");
            std::process::exit(1);
        });
    // The MLS group encryption (the wmp-mls spec, RFC 9420): the
    // OpenMLS-backed provider + the handler bridge, the MlsProfile
    // registered the same way. The engine's own member identity: the
    // deployment (the groups key the member that runs them).
    #[cfg(feature = "mls")]
    let peer = {
        let identity = "engine";
        let provider = match wmp_mls::OpenMlsProvider::for_identity(identity) {
            Ok(provider) => provider,
            Err(err) => {
                eprintln!("engine-server: the MLS provider cannot start: {err:?}");
                std::process::exit(1);
            }
        };
        let handler = Arc::new(wmp_mls::EngineMlsHandler::new(provider));
        // The §3.8.0 directory (spec #80/#83): the engine answers its
        // sessions' groups and members, so the profile refuses a
        // group-acting method itself when the session holds no group,
        // when the request names one it does not hold, or when the
        // sender is not a member.
        match peer.profile(wmp_core::mls::MlsProfile::new_with_directory(
            handler.clone(),
            handler.clone(),
        )) {
            Ok(peer) => peer,
            Err(err) => {
                eprintln!("engine-server: register the mls profile: {err}");
                std::process::exit(1);
            }
        }
    };
    // The no-authorization-server development mode's own constraints
    // (wmp-core 8.2.1): the start warning, and the gate that refuses the
    // mls security modes and the authentication-resting capabilities,
    // warning per session. The mode itself (the raw-bearer acceptance)
    // is the token validator's — this is everything the mode must not
    // serve, registered so it cannot.
    let peer = if config.dev_no_as_trust_raw_bearer {
        dev_mode::warn_start();
        match peer.profile(Arc::new(dev_mode::DevModeGate)) {
            Ok(peer) => peer,
            Err(err) => {
                eprintln!("engine-server: register the dev-mode gate: {err}");
                std::process::exit(1);
            }
        }
    } else {
        peer
    };
    let peer = peer.build();
    runtime.set_peer(peer.clone());
    (peer, runtime, session_service, retention)
}

/// A placeholder handler that answers every request with `-32601`,
/// used only to break the peer ↔ runtime construction cycle.
struct PlaceholderHandler;

impl wmp_core::handler::Handler for PlaceholderHandler {}

/// The binary's entry point, on the library root so the panic-lint
/// discipline covers it. Reads the config from `ENGINE_CONFIG` (a JSON
/// file path) or the defaults, binds, serves, and shuts down gracefully.
pub fn main_entry() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|err| {
            eprintln!("engine-server: cannot start the tokio runtime: {err}");
            std::process::exit(1);
        });

    runtime.block_on(async_main());
}

/// The lifecycle sweep period (#283): sixty seconds — the design-line
/// port's own sweep period, the established shape the review's fix
/// direction names.
pub const SWEEP_PERIOD_SECS: u64 = 60;

/// What one pass of the lifecycle sweeps did (#283). Each count is
/// `None` when that step's store errored — the pass logs it loudly and
/// the next tick retries; expired state persists only until the store
/// answers again.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct SweepReport {
    /// The expired sessions the session sweep removed (whose expire
    /// hooks released each one's mailbox box, outbox log and group
    /// memberships — the retention, #282).
    pub expired_sessions: Option<usize>,
    /// The expired invitation nonces the cleanup removed.
    pub cleaned_nonces: Option<usize>,
    /// The session ids whose per-session state the orphan pass released
    /// (#282): ids the store no longer counts live — the state a
    /// deliver minted for an id that never was a session, and the state
    /// a store without expire hooks leaves behind.
    pub released_orphans: Option<usize>,
}

/// One pass of the lifecycle sweeps (#283, #282): the expired sessions
/// ([`SessionService::sweep`](wmp_core::sessionservice::SessionService::sweep)
/// — whose expire hooks release each ended session's state), the expired
/// invitation nonces
/// ([`InvitationStore::cleanup`](wmp_core::invitation::InvitationStore::cleanup)),
/// and the per-session state whose session the store no longer holds
/// (the retention's orphan release).
///
/// Failing loud: a step whose store errors is printed to stderr — a
/// stuck sweep means expired state persists, and the operator must see
/// it every tick until the store answers. The pass never aborts the
/// server; the next tick retries.
pub fn run_lifecycle_sweeps(now: i64, server: &EngineServer) -> SweepReport {
    let mut report = SweepReport::default();
    match server.session_service.sweep(now) {
        Ok(count) => report.expired_sessions = Some(count),
        Err(err) => eprintln!(
            "engine-server: the session sweep failed ({err}); expired sessions persist until the store answers"
        ),
    }
    match server.invitations.cleanup(now) {
        Ok(count) => report.cleaned_nonces = Some(count),
        Err(err) => eprintln!(
            "engine-server: the invitation nonce cleanup failed ({err}); expired nonces persist until the store answers"
        ),
    }
    match server.retention.release_orphans(now) {
        Ok(count) => report.released_orphans = Some(count),
        Err(err) => eprintln!(
            "engine-server: the retention orphan release failed ({err}); ended sessions' state persists until the store answers"
        ),
    }
    report
}

/// Spawns the lifecycle sweeps on the runtime (#283): a task that runs
/// [`run_lifecycle_sweeps`] every [`SWEEP_PERIOD_SECS`] ticks, reading
/// the time from `clock` (the standalone server passes the system
/// clock; an embedder may inject its own). The first tick fires
/// immediately — a restart sweeps the state the previous process left.
pub fn spawn_lifecycle_sweeps(
    server: Arc<EngineServer>,
    clock: wmp_core::sessionservice::Clock,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(SWEEP_PERIOD_SECS));
        loop {
            tick.tick().await;
            run_lifecycle_sweeps((clock)(), &server);
        }
    })
}

async fn async_main() {
    // The full-fidelity form first: `ENGINE_CONFIG` names a JSON file.
    // Then the container's form: the `ENGINE_*` variables over the
    // defaults. A MISSING or CORRUPT `ENGINE_CONFIG` is a startup
    // error (#281, the review's S8): the old `.ok()` chain fell back
    // to the environment defaults — whose empty `as_external_url`
    // trusted every bearer — so an operator whose config path was
    // wrong booted a permissive server without one word in the log.
    // The failure is loud now: the process names the file and the
    // reason, and refuses to start.
    let config: config::Config = match std::env::var("ENGINE_CONFIG") {
        Ok(path) if !path.trim().is_empty() => {
            let text = match std::fs::read_to_string(&path) {
                Ok(text) => text,
                Err(err) => {
                    eprintln!("engine-server: cannot read ENGINE_CONFIG {path}: {err}");
                    std::process::exit(1);
                }
            };
            match serde_json::from_str(&text) {
                Ok(config) => config,
                Err(err) => {
                    eprintln!("engine-server: ENGINE_CONFIG {path} is not valid JSON: {err}");
                    std::process::exit(1);
                }
            }
        }
        _ => match config::Config::from_env() {
            Ok(config) => config,
            Err(unknown) => {
                eprintln!("engine-server: {unknown}");
                std::process::exit(1);
            }
        },
    };

    let server = Arc::new(EngineServer::new(config.clone()));

    // #283: the lifecycle sweeps on the server's runtime — the periodic
    // task that runs the session sweep, the invitation-nonce cleanup and
    // the retention's orphan release every tick, so expired state ends
    // with its session instead of outliving the process.
    spawn_lifecycle_sweeps(server.clone(), crate::handler::system_clock());

    let app = transport::router(server);

    let listener = tokio::net::TcpListener::bind(&config.listen_addr)
        .await
        .unwrap_or_else(|err| {
            eprintln!("engine-server: cannot bind {}: {err}", config.listen_addr);
            std::process::exit(1);
        });

    println!(
        "engine-server: listening on {} (mode=engine replacement, WMP over HTTPS)",
        config.listen_addr
    );

    let shutdown = async {
        let ctrl_c = tokio::signal::ctrl_c();
        #[cfg(unix)]
        {
            let mut term =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                    .unwrap_or_else(|_| std::process::exit(1));
            tokio::select! {
                _ = ctrl_c => {},
                _ = term.recv() => {},
            }
        }
        #[cfg(not(unix))]
        {
            ctrl_c.await.ok();
        }
    };

    if let Err(err) = axum::serve(listener, app)
        .with_graceful_shutdown(shutdown)
        .await
    {
        eprintln!("engine-server: {err}");
        std::process::exit(1);
    }
}
