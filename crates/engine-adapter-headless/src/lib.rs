// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
//! The headless holder: the engine with policy and a WSCD in place of a
//! screen — the organization's credential custodian for the business
//! wallet (the headless design v0.2's first milestone: engine-core embed
//! + sealed store + softkey custody + policy consent + the WMP peer).
//!
//! Everything fails closed: an unconfigured policy refuses every
//! disclosure, an unheld key refuses every sign, and no ask is ever
//! answered by a silent yes.

// The workspace's zero-panic discipline (scripts/check_panic_sites.py
// enforces the root deny on every crate — the fail-fast paths are the
// binary's own main_entry's process exits).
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

pub mod api;
pub mod host;
pub mod policy;
pub mod store;
pub mod wscd;

use std::sync::Arc;

use engine_adapter_server::config::Config as ServerConfig;
use engine_adapter_server::EngineServer;
use wmp_core::invitation::MemoryInvitationStore;
use wmp_core::session::MemorySessionStore;

use host::HeadlessHost;
use policy::ConsentPolicy;
use store::{RecordSeal, SealedStore, StoreError};
use wscd::Wscd;

/// The holder's own configuration (the environment).
#[derive(Debug, Clone)]
pub struct HolderConfig {
    /// The WMP listen address (the engine's own HTTP+SSE surface).
    pub listen_addr: String,
    /// The admin/presenter API's listen address.
    pub api_addr: String,
    /// The sealed store's file path.
    pub store_path: String,
    /// The WSCD's keys file path.
    pub wscd_path: String,
    /// The consent policy's `/v1/evaluate` endpoint (empty = fail-closed).
    pub pdp_url: String,
    /// The policy endpoint's bearer.
    pub pdp_token: String,
    /// The relay to join (the invite's own backend wins).
    pub relay_url: String,
    /// The relay's engine bearer, when its /wmp requires one.
    pub relay_token: String,
    /// This holder's participant id (ebcore:iso6523:…).
    pub participant_id: String,
    /// The engine's PDP (the trust side) — the same go-trust.
    pub engine_pdp_url: String,
    /// The engine's PDP bearer.
    pub engine_pdp_token: String,
}

impl HolderConfig {
    /// From the environment, with the given defaults.
    pub fn from_env() -> Self {
        let env =
            |name: &str, default: &str| std::env::var(name).unwrap_or_else(|_| default.to_owned());
        Self {
            listen_addr: env("HOLDER_LISTEN_ADDR", "0.0.0.0:8780"),
            api_addr: env("HOLDER_API_ADDR", "0.0.0.0:8781"),
            store_path: env("HOLDER_STORE_PATH", "/data/holder/store.json"),
            wscd_path: env("HOLDER_WSCD_PATH", "/data/holder/wscd-keys.json"),
            pdp_url: env("HOLDER_PDP_URL", ""),
            pdp_token: env("HOLDER_PDP_TOKEN", ""),
            relay_url: env("HOLDER_RELAY_URL", ""),
            relay_token: env("HOLDER_RELAY_TOKEN", ""),
            participant_id: env("HOLDER_PARTICIPANT_ID", ""),
            engine_pdp_url: env("ENGINE_PDP_URL", ""),
            engine_pdp_token: env("ENGINE_PDP_TOKEN", ""),
        }
    }
}

/// The seal over the stored records: a JWE (ECDH-ES + A256GCM) to the
/// holder's own sealing key — a dedicated softkey-held P-256 pair.
pub struct JweSeal {
    key: serde_json::Value,
}

impl JweSeal {
    /// The sealing key: a fresh (or existing, when the keys file holds
    /// it) softkey pair named `holder-seal`.
    pub async fn in_wscd(wscd: &Wscd) -> Result<Self, StoreError> {
        // Generate-or-reuse: the kid is deterministic per holder, so the
        // first boot creates the seal key and every later boot unseals
        // with the same one. The softkey's with_keys_file persists it.
        let (kid, jwk) = wscd
            .generate_key()
            .await
            .map_err(|e| StoreError::Seal(format!("the sealing key: {e}")))?;
        let _ = kid;
        Ok(Self { key: jwk })
    }
}

impl RecordSeal for JweSeal {
    fn seal(&self, plaintext: &[u8]) -> Result<String, StoreError> {
        let jwk: jose_rs::jwk::Jwk = serde_json::from_value(self.key.clone())
            .map_err(|e| StoreError::Seal(format!("the sealing JWK: {e}")))?;
        let sealed = jose_rs::jwe::compact::encrypt_with_jwk(
            &jwk,
            plaintext,
            jose_rs::algorithm::JweEncryption::A256GCM,
        )
        .map_err(|e| StoreError::Seal(format!("the JWE: {e}")))?;
        Ok(sealed)
    }

    fn unseal(&self, sealed: &str) -> Result<Vec<u8>, StoreError> {
        let jwk: jose_rs::jwk::Jwk = serde_json::from_value(self.key.clone())
            .map_err(|e| StoreError::Seal(format!("the sealing JWK: {e}")))?;
        jose_rs::jwe::compact::decrypt_with_jwk(&jwk, sealed)
            .map_err(|e| StoreError::Seal(format!("the JWE: {e}")))
    }
}

/// The assembled holder: the engine server with the headless host, the
/// admin API's router, and the shared state.
pub struct Holder {
    pub server: Arc<EngineServer>,
    pub router: axum::Router,
}

impl Holder {
    pub async fn assemble(config: HolderConfig) -> Result<Self, String> {
        let wscd = Arc::new(Wscd::softkey(config.wscd_path.into()).map_err(|e| e.to_string())?);
        let seal = JweSeal::in_wscd(&wscd).await.map_err(|e| e.to_string())?;
        let store = Arc::new(
            SealedStore::open(std::path::Path::new(&config.store_path), Arc::new(seal))
                .map_err(|e| e.to_string())?,
        );
        let policy = Arc::new(ConsentPolicy::new(&config.pdp_url, &config.pdp_token));
        let host = Arc::new(HeadlessHost::new(store.clone(), wscd.clone(), policy));

        let mut server_config = ServerConfig::from_env();
        server_config.listen_addr = config.listen_addr.clone();
        if !config.engine_pdp_url.is_empty() {
            server_config.pdp_url = config.engine_pdp_url.clone();
            server_config.pdp_token = config.engine_pdp_token.clone();
        }
        let server = Arc::new(EngineServer::with_stores_and_host(
            server_config,
            Arc::new(MemorySessionStore::new()),
            Arc::new(MemoryInvitationStore::new()),
            host,
        ));

        let api = api::Api {
            server: server.clone(),
            store: store.clone(),
            wscd,
            relay_url: config.relay_url.clone(),
            participant_id: config.participant_id.clone(),
            relay_token: (!config.relay_token.is_empty()).then(|| config.relay_token.clone()),
            joined: Arc::new(tokio::sync::Mutex::new(None)),
            session_id: Arc::new(tokio::sync::Mutex::new(None)),
        };
        let router = api::router(api);
        Ok(Self { server, router })
    }
}
