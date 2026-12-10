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

pub mod circuits;
pub mod config;
mod dpop;
pub mod groups;
pub mod handler;
pub mod host_bridge;
pub mod invitation;
pub mod mailbox;
pub mod mcp_tools;
pub mod outbox;
pub mod participant;
pub mod ports;
pub mod shared_outbox;
pub mod token;
pub mod transport;
#[cfg(feature = "valkey")]
mod valkey;
#[cfg(feature = "valkey")]
pub mod valkey_outbox;
#[cfg(feature = "valkey")]
pub mod valkey_stores;
pub mod well_known;

use std::sync::Arc;

use crate::outbox::Outbox;
use wmp_core::peer::Peer;

/// The running engine server: everything the routes need.
pub struct EngineServer {
    /// The WMP peer the POST handler dispatches through.
    pub peer: Arc<Peer>,
    /// The peer's handler. [`EngineServer::sweep`] sweeps its stores.
    handler: Arc<handler::EngineHandler>,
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
    /// The engine's per-token revocation list (engine-parity.md §8 G2):
    /// `revoke` a `jti` and every later bearer of that token is refused.
    pub revocation: Arc<token::JtiBlacklist>,
    /// The invitation store (issue #77): the issued nonces, consumed
    /// single-use at the `wmp.session.create` that answers them.
    pub invitations: Arc<dyn wmp_core::invitation::InvitationStore>,
    /// The engine's invitation key (issue #77): the provider-delegate
    /// ES256 pair the create endpoint signs with and the consume path
    /// verifies. None when `public_url` is unset (the endpoint refuses).
    pub invitation_key: Option<Arc<crate::invitation::InvitationKey>>,
    /// The participant's signing credential (issue #100): the
    /// certificate chain + signer the well-known's signed form rides —
    /// the PEM pair from the config, or a PKCS#11 token (CS-15 §8.4's
    /// WSCA/QSCD) when the deployment carries one. `None` when
    /// unconfigured (the signed form answers `406`).
    pub participant_credential: Option<Arc<dyn crate::participant::ParticipantCredential>>,
    /// The verifier of DPoP per-request proofs (wmp-core §4.4.8).
    pub(crate) dpop: dpop::DpopVerifier,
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
        // The entry's kid is the thumbprint, the same string as each
        // invitation header's `kid`. A verifier matches it exactly.
        let key = self.invitation_key.as_ref()?;
        Some(serde_json::json!({ "keys": [key.jwk()] }))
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
        // The per-token revocation list (engine-parity.md §8 G2): the
        // tenant-bound deployment's cheap per-token revocation, consulted
        // on every bearer validation. Exposed for the deployment's
        // revocation path; in-memory in the standalone engine.
        let revocation = Arc::new(token::JtiBlacklist::default());
        let validator = Arc::new(
            token::TokenValidator::from_config(&config).with_revocation(revocation.clone()),
        );
        let outbox = Arc::new(Outbox::new());

        // The ports the engine core runs on. The server adapter supplies:
        // the HTTP client (the flow families' fetches; reqwest with rustls
        // on the server, or the TEE's client), the system clock, the OS
        // RNG, the remote wallet (the WMP client) as the Host — its asks
        // ride child flows through the host bridge — the PDP client, the
        // in-memory KV store, and a no-op telemetry.
        let remote_host = Arc::new(crate::ports::RemoteHost::new());
        let ports = Arc::new(engine_core::Ports {
            http: Arc::new(crate::ports::ServerHttpClient::new(&config)),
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
            // ENGINE_METADATA_TYPE. An unrecognised name is the default, like the rest of the
            // container's variables (`Config::from_env`).
            metadata_type: engine_core::oid4vci::types::MetadataType::parse(&config.metadata_type)
                .unwrap_or_default(),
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
        // the key when the provider's public URL is configured. A key that
        // does not generate stops the start, as a family that does not
        // register does below.
        let invitation_key = (!config.public_url.is_empty()).then(|| {
            crate::invitation::InvitationKey::generate()
                .map(Arc::new)
                .unwrap_or_else(|err| {
                    eprintln!("engine-server: {err}");
                    std::process::exit(1);
                })
        });
        let (peer, runtime, handler) = build_peer(
            &peer_config,
            &peer_store,
            ports.clone(),
            peer_outbox,
            invitations.clone(),
            invitation_key.as_ref(),
        );

        // The host bridge: the engine's asks as child flows over the peer,
        // their completions routed back through the same registry the
        // dispatch uses. The remote host carries it from here on.
        let bridge = crate::host_bridge::WmpHostBridge::new(peer.clone());
        remote_host.set_bridge(bridge);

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
            // The server runs main's OpenID4VP flow until WMP defines the replay of the core's
            // arrival and authentication on the wallet client (design §10.4, decision O1).
            if let Err(err) = runtime.register(Arc::new(engine_oid4vp_legacy::Oid4vpFlow)) {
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
            handler,
            store,
            validator,
            runtime,
            outbox,
            revocation,
            invitations,
            invitation_key,
            participant_credential: crate::participant::from_config(&config),
            dpop: dpop::DpopVerifier::from_config(&config),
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
            // ENGINE_METADATA_TYPE. An unrecognised name is the default, like the rest of the
            // container's variables (`Config::from_env`).
            metadata_type: engine_core::oid4vci::types::MetadataType::parse(&config.metadata_type)
                .unwrap_or_default(),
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
        let (peer, runtime, handler) = build_peer(
            &peer_config,
            &peer_store,
            ports.clone(),
            peer_outbox,
            invitations.clone(),
            invitation_key.as_ref(),
        );
        if !config.relay_mode {
            if let Err(err) = runtime.register(Arc::new(engine_core::oid4vci::Oid4vciFlow)) {
                eprintln!("engine-server: register the oid4vci family: {err}");
                std::process::exit(1);
            }
            // The server runs main's OpenID4VP flow until WMP defines the replay of the core's
            // arrival and authentication on the wallet client (design §10.4, decision O1).
            if let Err(err) = runtime.register(Arc::new(engine_oid4vp_legacy::Oid4vpFlow)) {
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
            handler,
            store,
            validator,
            runtime,
            outbox,
            revocation,
            invitations,
            invitation_key,
            participant_credential: crate::participant::from_config(&config),
            dpop: dpop::DpopVerifier::from_config(&config),
            config,
        }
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

    /// Removes the sessions and the nonces that expired by the system
    /// clock. Each call blocks on the stores.
    ///
    /// # Errors
    ///
    /// An unreadable clock, or each store that failed.
    pub fn sweep(&self) -> Result<handler::Swept, handler::SweepError> {
        self.handler.sweep(wmp_core::sessionservice::system_now()?)
    }

    /// Runs [`EngineServer::sweep`] every `config.sweep_interval_secs` on
    /// the current Tokio runtime, until the task is aborted. A failed sweep
    /// is logged. The next tick retries it, and `/readyz` reports a store
    /// that stays down. A deployment that builds the server through
    /// [`EngineServer::with_stores`] calls this once.
    #[must_use = "dropping the handle detaches the sweeper; abort it to stop the sweeps"]
    pub fn spawn_sweeper(self: &Arc<Self>) -> tokio::task::JoinHandle<()> {
        let server = Arc::clone(self);
        let period = std::time::Duration::from_secs(self.config.sweep_interval_secs.get());
        tokio::spawn(async move {
            let mut ticks = tokio::time::interval(period);
            ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                ticks.tick().await;
                let sweeper = Arc::clone(&server);
                match tokio::task::spawn_blocking(move || sweeper.sweep()).await {
                    Ok(Ok(_swept)) => {}
                    Ok(Err(err)) => eprintln!("engine-server: sweep: {err}"),
                    Err(err) => eprintln!("engine-server: the sweep task failed: {err}"),
                }
            }
        })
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
/// A directory that cannot be created, or a store file that does not
/// load, stops the start: the engine would otherwise overwrite the file
/// at its first write.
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
        let invitations =
            wmp_core::invitation::FileInvitationStore::open(dir.join("invitations.json"))
                .unwrap_or_else(|err| {
                    eprintln!("engine-server: open the invitation store: {err}");
                    std::process::exit(1);
                });
        (Arc::new(sessions), Arc::new(invitations))
    }
}

fn build_peer(
    config: &config::Config,
    store: &Arc<dyn wmp_core::session::SessionStore>,
    ports: Arc<engine_core::Ports>,
    outbox: Arc<Outbox>,
    invitations: Arc<dyn wmp_core::invitation::InvitationStore>,
    invitation_key: Option<&Arc<crate::invitation::InvitationKey>>,
) -> (
    Arc<Peer>,
    Arc<engine_core::runtime::FlowRuntime>,
    Arc<handler::EngineHandler>,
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
        &runtime,
        invitations,
        invitation_key,
    );
    let peer = wmp_core::peer::PeerBuilder::new(handler.clone())
        .session_store(store.clone())
        .transport(Arc::new(crate::outbox::OutboxTransport::new(
            outbox.clone(),
        )))
        .max_message_size(config.max_message_size)
        // #48: the flow-start capability gate's session-expiry check —
        // a start naming an expired session answers -31001 instead of
        // running against a dead record.
        .clock(wmp_core::sessionservice::system_clock())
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
                .with_clock(wmp_core::sessionservice::system_clock())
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
        let handler = wmp_mls::EngineMlsHandler::new(provider);
        match peer.profile(wmp_core::mls::MlsProfile::new(Arc::new(handler))) {
            Ok(peer) => peer,
            Err(err) => {
                eprintln!("engine-server: register the mls profile: {err}");
                std::process::exit(1);
            }
        }
    };
    let peer = peer.build();
    runtime.set_peer(peer.clone());
    (peer, runtime, handler)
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

async fn async_main() {
    // The full-fidelity form first: `ENGINE_CONFIG` names a JSON file.
    // Then the container's form: the `ENGINE_*` variables over the
    // defaults. Both empty: the defaults (the dev engine).
    let config: config::Config = std::env::var("ENGINE_CONFIG")
        .ok()
        .and_then(|path| std::fs::read_to_string(path).ok())
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or_else(config::Config::from_env);

    let server = Arc::new(EngineServer::new(config.clone()));
    let sweeper = server.spawn_sweeper();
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

    let served = axum::serve(listener, app)
        .with_graceful_shutdown(shutdown)
        .await;
    sweeper.abort();
    if let Err(err) = served {
        eprintln!("engine-server: {err}");
        std::process::exit(1);
    }
}
