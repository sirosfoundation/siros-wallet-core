// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
//! The admin API test support: assemble a holder over temp paths and
//! serve its router on an ephemeral port.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use engine_adapter_headless::{admin_auth::DEFAULT_ADMIN_AUDIENCE, Holder, HolderConfig};

const ADMIN_KEY: [u8; 32] = [0x42; 32];

/// A correctly signed, audience-bound, five-minute token for one test scope.
pub fn admin_token(scope: &str) -> String {
    admin_token_for_audience(DEFAULT_ADMIN_AUDIENCE, scope)
}

/// A token with an explicit audience, for negative audience-binding tests.
pub fn admin_token_for_audience(audience: &str, scope: &str) -> String {
    let key = serde_json::json!({
        "kty": "oct",
        "k": URL_SAFE_NO_PAD.encode(ADMIN_KEY),
        "alg": "HS256",
        "kid": "headless-holder-admin",
    })
    .to_string();
    let key = jose_rs::jwk::Jwk::from_json(&key).expect("admin test key");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("current time")
        .as_secs();
    let claims = serde_json::json!({
        "aud": audience,
        "exp": now + 300,
        "scope": scope,
    });
    let header = jose_rs::header::JoseHeader::new("HS256");
    jose_rs::jws::compact::sign_with_jwk(&key, claims.to_string().as_bytes(), &header)
        .expect("admin token signs")
}

/// Assembles a holder and serves its admin API on an ephemeral port,
/// answering the base URL to drive. The config is the empty-trust shape
/// (no PDP, no relay): the routes under test need none of them.
#[allow(dead_code)]
pub async fn serve_admin_api() -> String {
    serve_admin_api_with_relay("", "").await
}

/// Serves an admin API with a configured relay and audience-bound token.
pub async fn serve_admin_api_with_relay(relay_url: &str, relay_token: &str) -> String {
    serve_configured(holder_config(relay_url, relay_token)).await
}

pub fn holder_config(relay_url: &str, relay_token: &str) -> HolderConfig {
    let dir = tempfile::tempdir().expect("a temp dir");
    let (store_path, wscd_path, seal_path) = {
        let base = dir.keep();
        (
            base.join("store.json").to_string_lossy().into_owned(),
            base.join("wscd-keys.json").to_string_lossy().into_owned(),
            base.join("store.seal").to_string_lossy().into_owned(),
        )
    };
    HolderConfig {
        listen_addr: "127.0.0.1:0".to_owned(),
        api_addr: "127.0.0.1:0".to_owned(),
        admin_auth_key: URL_SAFE_NO_PAD.encode(ADMIN_KEY),
        admin_audience: DEFAULT_ADMIN_AUDIENCE.to_owned(),
        store_path,
        wscd_path,
        pdp_url: String::new(),
        pdp_token: String::new(),
        relay_url: relay_url.to_owned(),
        relay_token: relay_token.to_owned(),
        participant_id: "ebcore:iso6523:0007:5595421925".to_owned(),
        engine_pdp_url: String::new(),
        engine_pdp_token: String::new(),
        seal_path,
        amr_factors: String::new(),
        wording: engine_ports::Wording {
            locales: vec!["en".into()],
            sources: siros_testkit::render::Language::English
                .sources()
                .into_iter()
                .map(str::to_owned)
                .collect(),
        },
    }
}

pub async fn serve_configured(
    config: impl Into<engine_adapter_server::config::RuntimeConfig<HolderConfig>>,
) -> String {
    let holder = Holder::assemble(config)
        .await
        .expect("the holder assembles");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("an ephemeral port");
    let addr = listener.local_addr().expect("the ephemeral address");
    tokio::spawn(async move {
        if let Err(err) = axum::serve(listener, holder.router).await {
            eprintln!("the admin API ended: {err}");
        }
    });
    format!("http://{addr}")
}
