// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
//! The admin API's present path, wired the way the acceptance round drives
//! it: the internal engine session carries the negotiated `flows` (WMP
//! core §10.3 — a start naming no session has nothing negotiated and fails
//! closed with `-31005`), and the flow's events land in the engine's
//! outbox under that session, retrievable per flow through the events route
//! (the retrieval leg OpenID4VP §14.2's `response_code` rides — the
//! payload's construction is engine-core's tested guarantee, the outbox's
//! replay the server's; this file guards the holder's wiring between
//! them).

use engine_adapter_headless::{Holder, HolderConfig};
use serde_json::Value;

/// Assembles a holder over temp paths and serves its admin API on an
/// ephemeral port, answering the base URL to drive.
async fn serve_admin_api() -> String {
    let dir = tempfile::tempdir().expect("a temp dir");
    let (store_path, wscd_path) = {
        let base = dir.keep();
        (
            base.join("store.json").to_string_lossy().into_owned(),
            base.join("wscd-keys.json").to_string_lossy().into_owned(),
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

/// The `flow <id>` the present's error text names (the orchestrator's
/// events-route pointer).
fn flow_id_from(text: &str) -> String {
    let start = text.find("(flow ").unwrap_or_default() + "(flow ".len();
    let end = text[start..].find(')').map(|i| start + i).unwrap_or(start);
    text[start..end].trim().to_owned()
}

#[tokio::test]
async fn the_present_passes_the_capability_gate_and_its_events_replay() {
    let base = serve_admin_api().await;
    let client = reqwest::Client::new();

    // A request URI nothing serves: the flow must get PAST the §10.3
    // capability gate (the internal session's negotiated `flows`) and
    // fail at the fetch with the flow error (-31006) — not the closed
    // gate (-31005) the sessionless shape answered.
    let refused = client
        .post(format!("{base}/present"))
        .json(&serde_json::json!({ "request_uri": "http://127.0.0.1:1/absent" }))
        .send()
        .await
        .expect("the present answers");
    assert!(refused.status().is_server_error());
    let body = refused.text().await.expect("the refusal text");
    assert!(
        !body.contains("-31005"),
        "the start reached the capability refusal (the sessionless shape): {body}"
    );
    assert!(
        body.contains("-31006"),
        "the start should fail at the request fetch, past the gate: {body}"
    );
    let flow_id = flow_id_from(&body);
    assert!(
        flow_id.starts_with("headless-"),
        "the refusal names the flow for the events route: {body}"
    );

    // The internal session exists (the store answered the create) and
    // /status surfaces it.
    let status: Value = client
        .get(format!("{base}/status"))
        .send()
        .await
        .expect("the status answers")
        .json()
        .await
        .expect("the status is JSON");
    let session_id = status["session_id"].as_str().unwrap_or_default().to_owned();
    assert!(
        !session_id.is_empty(),
        "the present created the internal engine session: {status}"
    );

    // The flow's events replay through the events route: the fetch
    // refusal came AFTER the `parsing_request` progress, so the outbox
    // holds at least that step for this flow under this session.
    let events: Value = client
        .get(format!("{base}/flows/{flow_id}/events"))
        .send()
        .await
        .expect("the events route answers")
        .json()
        .await
        .expect("the events are JSON");
    assert_eq!(
        events["session_id"].as_str().unwrap_or_default(),
        session_id,
        "the events replay under the internal session: {events}"
    );
    let list = events["events"].as_array().cloned().unwrap_or_default();
    assert!(
        list.iter()
            .any(|event| { event["params"]["step"] == "parsing_request" }),
        "the flow's parsing_request progress is retrievable: {events}"
    );
}
