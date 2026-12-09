// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
//! The admin API test support: assemble a holder over temp paths and
//! serve its router on an ephemeral port.

use engine_adapter_headless::{Holder, HolderConfig};

/// Assembles a holder and serves its admin API on an ephemeral port,
/// answering the base URL to drive. The config is the empty-trust shape
/// (no PDP, no relay): the routes under test need none of them.
pub async fn serve_admin_api() -> String {
    let dir = tempfile::tempdir().expect("a temp dir");
    let (store_path, wscd_path, seal_path) = {
        let base = dir.keep();
        (
            base.join("store.json").to_string_lossy().into_owned(),
            base.join("wscd-keys.json").to_string_lossy().into_owned(),
            base.join("store.seal").to_string_lossy().into_owned(),
        )
    };
    let config = HolderConfig {
        listen_addr: "127.0.0.1:0".to_owned(),
        api_addr: "127.0.0.1:0".to_owned(),
        store_path,
        wscd_path,
        pdp_url: String::new(),
        pdp_token: String::new(),
        relay_url: String::new(),
        relay_token: String::new(),
        participant_id: "ebcore:iso6523:0007:5595421925".to_owned(),
        engine_pdp_url: String::new(),
        engine_pdp_token: String::new(),
        seal_path,
        amr_factors: String::new(),
    };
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
