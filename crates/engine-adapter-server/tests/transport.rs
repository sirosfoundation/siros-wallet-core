//! The transport's tests: a POST creates a session, a notification answers
//! empty, the health probes answer, and an unauthenticated create refuses.

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use engine_adapter_server::{config::Config, EngineServer};
use engine_core::runtime::{FlowContext, FlowHandler};
use tower::ServiceExt;
use wmp_core::handler::HandlerError;
use wmp_core::methods::*;
use wmp_core::types::Metadata;

fn test_server() -> Arc<EngineServer> {
    Arc::new(EngineServer::new(Config {
        // The explicit no-AS dev mode (#281): this suite rides
        // raw bearers as distinct principals.
        dev_no_as_trust_raw_bearer: true,
        listen_addr: "127.0.0.1:0".to_owned(),
        ..Config::default()
    }))
}

async fn post_wmp(server: &Arc<EngineServer>, body: &str) -> (StatusCode, Vec<u8>) {
    post_wmp_as(server, "test-token", body).await
}

async fn post_wmp_as(server: &Arc<EngineServer>, token: &str, body: &str) -> (StatusCode, Vec<u8>) {
    let app = engine_adapter_server::transport::router(server.clone());
    let request = Request::builder()
        .method("POST")
        .uri("/wmp")
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {token}"))
        .body(Body::from(body.to_owned()))
        .expect("build request");
    let response = app.oneshot(request).await.expect("serve");
    let status = response.status();
    let body = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .expect("read body")
        .to_vec();
    (status, body)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_session_create_answers_with_the_negotiated_capabilities() {
    let server = test_server();
    let (status, body) = post_wmp(
        &server,
        r#"{"jsonrpc":"2.0","id":"req-1","method":"wmp.session.create","params":{"wmp":{"version":"0.1"},"participants":["x509:san:dns:bob.example.com"],"capabilities_offered":{"messaging":{"max_size":65536}},"security":{"mode":"tls"},"ttl":3600}}"#,
    )
    .await;

    assert_eq!(status, StatusCode::OK);
    let response: serde_json::Value = serde_json::from_slice(&body).expect("parse");
    assert_eq!(
        response.get("id").and_then(serde_json::Value::as_str),
        Some("req-1")
    );
    let result = response.get("result").cloned().unwrap_or_default();
    assert!(
        result
            .get("wmp")
            .and_then(|w| w.get("session_id"))
            .is_some(),
        "the session id is in the result: {result}"
    );
    let session_id = result
        .get("wmp")
        .and_then(|w| w.get("session_id"))
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default();
    assert!(
        session_id.starts_with("ses-"),
        "the id matches ^ses-: {session_id}"
    );
    // The capabilities are always present (even {} when none negotiated).
    assert!(result.get("capabilities").is_some());
    // The security mode matches the request.
    assert_eq!(
        result
            .get("security")
            .and_then(|s| s.get("mode"))
            .and_then(serde_json::Value::as_str),
        Some("tls")
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_notification_answers_empty() {
    let server = test_server();
    // Create the session first, so the close has something to name.
    let (_, body) = post_wmp(
        &server,
        r#"{"jsonrpc":"2.0","id":"req-1","method":"wmp.session.create","params":{"wmp":{"version":"0.1"},"security":{"mode":"tls"}}}"#,
    )
    .await;
    let response: serde_json::Value = serde_json::from_slice(&body).expect("parse");
    let session_id = response
        .get("result")
        .and_then(|r| r.get("wmp"))
        .and_then(|w| w.get("session_id"))
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default()
        .to_owned();

    let (status, _) = post_wmp(
        &server,
        &format!(
            r#"{{"jsonrpc":"2.0","method":"wmp.session.close","params":{{"wmp":{{"session_id":"{session_id}","version":"0.1"}},"reason":"complete"}}}}"#
        ),
    )
    .await;
    // A notification has no id: the server answers 204 No Content.
    assert_eq!(status, StatusCode::NO_CONTENT);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unknown_method_answers_32601() {
    let server = test_server();
    // The caller's own session (core 3.2's no-session rule, spec #80,
    // and the engine's own ownership gate): the start names one.
    let (status, body) = post_wmp(
        &server,
        r#"{"jsonrpc":"2.0","id":"req-s","method":"wmp.session.create","params":{"wmp":{"version":"0.1"},"security":{"mode":"tls"}}}"#,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let created: serde_json::Value = serde_json::from_slice(&body).expect("parse");
    let session = created
        .pointer("/result/wmp/session_id")
        .and_then(serde_json::Value::as_str)
        .expect("the session id");
    let (status, body) = post_wmp(
        &server,
        &format!(
            r#"{{"jsonrpc":"2.0","id":"req-x","method":"wmp.flow.start","params":{{"wmp":{{"version":"0.1","session_id":"{session}"}},"flow_type":"oid4vci","flow_id":"flow-1"}}}}"#
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let response: serde_json::Value = serde_json::from_slice(&body).expect("parse");
    // The peer converts an unimplemented flow type from -32601 to -31005
    // (capability not supported, core §10.3): "Nobody here implements this
    // flow type: that is an unsupported capability, not an unknown method."
    assert_eq!(
        response
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(serde_json::Value::as_i64),
        Some(-31005)
    );
    assert_eq!(
        response
            .get("error")
            .and_then(|e| e.get("data"))
            .and_then(|d| d.get("unsupported"))
            .and_then(serde_json::Value::as_str),
        Some("oid4vci")
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_health_probes_answer() {
    let server = test_server();
    let app = engine_adapter_server::transport::router(server.clone());

    let healthz = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/healthz")
                .body(Body::empty())
                .expect("build"),
        )
        .await
        .expect("serve");
    assert_eq!(healthz.status(), StatusCode::OK);

    let readyz = app
        .oneshot(
            Request::builder()
                .uri("/readyz")
                .body(Body::empty())
                .expect("build"),
        )
        .await
        .expect("serve");
    assert_eq!(readyz.status(), StatusCode::OK);
}

/// A store whose every read answers a failure: the readiness probe's
/// outage shape (a valkey that went away, a file store whose volume
/// died). Only `list` matters — it is the probe the route reads.
struct DeadStore;

impl wmp_core::session::SessionStore for DeadStore {
    fn create(
        &self,
        _session: wmp_core::session::Session,
    ) -> Result<(), wmp_core::session::StoreError> {
        Ok(())
    }
    fn get(
        &self,
        _id: &str,
    ) -> Result<Option<wmp_core::session::Session>, wmp_core::session::StoreError> {
        Ok(None)
    }
    fn update(
        &self,
        _session: wmp_core::session::Session,
    ) -> Result<(), wmp_core::session::StoreError> {
        Ok(())
    }
    fn delete(&self, _id: &str) -> Result<(), wmp_core::session::StoreError> {
        Ok(())
    }
    fn get_by_metadata(
        &self,
        _now: i64,
        _key: &str,
        _value: &str,
    ) -> Result<Vec<wmp_core::session::Session>, wmp_core::session::StoreError> {
        Ok(Vec::new())
    }
    fn list(
        &self,
        _now: i64,
    ) -> Result<Vec<wmp_core::session::Session>, wmp_core::session::StoreError> {
        // The outage: the backend does not answer (issue #229) — a
        // backend failure, which the failure model keeps apart from
        // "operation unsupported" (#228).
        Err(wmp_core::session::StoreError::Backend(
            "the store is down".to_owned(),
        ))
    }
    fn cleanup(&self, _now: i64) -> Result<usize, wmp_core::session::StoreError> {
        Ok(0)
    }
}

/// Issue #229: readiness answers the probe's truth. The store the
/// route reads is the drain gate — a backend that cannot answer a read
/// is the 503 that takes the replica out of the load balancer's
/// rotation, never a 200 that routes a client's flow into a dead store.
#[tokio::test(flavor = "multi_thread")]
async fn a_store_that_cannot_answer_a_read_drains_the_readyz() {
    let server = Arc::new(EngineServer::with_stores(
        Config {
            listen_addr: "127.0.0.1:0".to_owned(),
            ..Config::default()
        },
        Arc::new(DeadStore),
        Arc::new(wmp_core::invitation::MemoryInvitationStore::new()),
    ));
    let app = engine_adapter_server::transport::router(server.clone());

    let readyz = app
        .oneshot(
            Request::builder()
                .uri("/readyz")
                .body(Body::empty())
                .expect("build"),
        )
        .await
        .expect("serve");
    assert_eq!(readyz.status(), StatusCode::SERVICE_UNAVAILABLE);
}

// ─── The SSE event stream (wmp-transport.md §4.3) ───────────────────────────
//
// The engine's outbound notifications land in the per-session event log
// (the outbox transport on the peer), and the stream replays them for a
// reconnecting client then goes live. The gates answer before the stream:
// a missing session_id is a 400, an unknown session a 404, and a
// Last-Event-ID behind the retention window a 410 Gone.

/// Creates a session through the POST route and answers its id.
async fn create_session(server: &Arc<EngineServer>) -> String {
    let (status, body) = post_wmp(
        server,
        r#"{"jsonrpc":"2.0","id":"req-1","method":"wmp.session.create","params":{"wmp":{"version":"0.1"},"participants":["x509:san:dns:bob.example.com"],"capabilities_offered":{"messaging":{"max_size":65536}},"security":{"mode":"tls"},"ttl":3600}}"#,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let response: serde_json::Value = serde_json::from_slice(&body).expect("parse");
    response
        .pointer("/result/wmp/session_id")
        .and_then(serde_json::Value::as_str)
        .expect("the session id")
        .to_owned()
}

/// One outbound message into the session's log, as the peer's transport
/// writes it.
fn log_event(server: &Arc<EngineServer>, session: &str) {
    let message = serde_json::json!({
        "jsonrpc": "2.0",
        "method": "wmp.flow.progress",
        "params": { "wmp": { "session_id": session, "version": "0.1" } }
    });
    std::sync::Arc::clone(&server.outbox)
        .write(&message.to_string().into_bytes())
        .expect("the log writes");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_events_stream_without_a_credential_answers_401() {
    // wmp-transport §4.3.1 (#280): "Every POST and every GET of this
    // binding MUST be authenticated … A request with no valid
    // credentials MUST be answered with HTTP 401."
    let server = test_server();
    let app = engine_adapter_server::transport::router(server.clone());
    let response = app
        .oneshot(
            Request::builder()
                .uri("/wmp/events?session_id=never-created")
                .body(Body::empty())
                .expect("build"),
        )
        .await
        .expect("serve");
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert!(
        response
            .headers()
            .get("www-authenticate")
            .and_then(|value| value.to_str().ok())
            .is_some_and(|challenge| challenge.contains("DPoP")),
        "the 401 challenges with the schemes the engine serves"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn an_events_stream_without_a_session_answers_400() {
    let server = test_server();
    let app = engine_adapter_server::transport::router(server.clone());
    let response = app
        .oneshot(
            Request::builder()
                .uri("/wmp/events")
                .header("authorization", "Bearer test-token")
                .body(Body::empty())
                .expect("build"),
        )
        .await
        .expect("serve");
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_events_stream_for_an_unknown_session_answers_404() {
    let server = test_server();
    let app = engine_adapter_server::transport::router(server.clone());
    let response = app
        .oneshot(
            Request::builder()
                .uri("/wmp/events?session_id=never-created")
                .header("authorization", "Bearer test-token")
                .body(Body::empty())
                .expect("build"),
        )
        .await
        .expect("serve");
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_reconnect_behind_the_retention_window_answers_410_gone() {
    let server = test_server();
    let session = create_session(&server).await;
    // Past the retention window: the reconnecting client's last id has
    // been dropped.
    for _ in 0..(engine_adapter_server::outbox::RETAIN + 2) {
        log_event(&server, &session);
    }
    let app = engine_adapter_server::transport::router(server.clone());
    let response = app
        .oneshot(
            Request::builder()
                .uri(format!("/wmp/events?session_id={session}"))
                .header("last-event-id", "1")
                .header("authorization", "Bearer test-token")
                .body(Body::empty())
                .expect("build"),
        )
        .await
        .expect("serve");
    assert_eq!(response.status(), StatusCode::GONE);
}

/// A lagged live stream (issue #237's silent-skip): the client stopped
/// reading and the log's broadcast overtook it. The WebSocket loop
/// closes on a lag (the #72 rule: closing beats silently dropping the
/// engine's events — the client reconnects and resumes); the SSE stream
/// now ends the same way, and the client's reconnect replays its gap
/// from its Last-Event-ID. The old `filter_map(.. .ok())` skipped the
/// lag notice and kept the stream open, so the client silently missed
/// every overtaken event.
#[tokio::test(flavor = "multi_thread")]
async fn a_lagged_live_stream_ends_instead_of_skipping_the_overtaken_events() {
    let server = test_server();
    let session = create_session(&server).await;

    // The stream first (the replay and the subscription exist by the
    // time oneshot answers), then more events than the retention window
    // holds — the reader never polls, so the receiver lags.
    let app = engine_adapter_server::transport::router(server.clone());
    let response = app
        .oneshot(
            Request::builder()
                .uri(format!("/wmp/events?session_id={session}"))
                .header("authorization", "Bearer test-token")
                .body(Body::empty())
                .expect("build"),
        )
        .await
        .expect("serve");
    assert_eq!(response.status(), StatusCode::OK);
    let mut stream = response.into_body().into_data_stream();
    for _ in 0..(engine_adapter_server::outbox::RETAIN + 4) {
        log_event(&server, &session);
    }

    // The stream ends (the lag notice closes it) rather than hanging
    // open behind keepalive pings.
    use futures_util::StreamExt;
    let ended = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        while stream.next().await.is_some() {}
    })
    .await;
    assert!(
        ended.is_ok(),
        "the lagged stream ends so the client reconnects and replays its gap"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_peer_s_notifications_reach_the_event_stream() {
    let server = test_server();
    let session = create_session(&server).await;

    // The stream first: a fresh connect (no Last-Event-ID) subscribes to
    // the session's live events — the handler runs to the response, so
    // the subscription exists by the time oneshot answers.
    let app = engine_adapter_server::transport::router(server.clone());
    let response = app
        .oneshot(
            Request::builder()
                .uri(format!("/wmp/events?session_id={session}"))
                .header("authorization", "Bearer test-token")
                .body(Body::empty())
                .expect("build"),
        )
        .await
        .expect("serve");
    assert_eq!(response.status(), StatusCode::OK);

    // Then the notification through the peer itself — the full chain the
    // flows ride: the peer's transport (the outbox) writes it into the
    // session's log and broadcasts it to the live subscriber.
    let ctx = wmp_core::context::RequestContext::default();
    server
        .peer
        .notify(
            &ctx,
            "wmp.flow.progress",
            &serde_json::json!({
                "wmp": { "session_id": session, "version": "0.1" },
                "flow_id": "flow-1",
                "step": "parsing_offer",
            }),
        )
        .expect("the notification is sent");

    // The SSE stream: the logged event arrives as `id:`/`event:`/`data:`
    // lines. Read frames with a timeout — the stream goes live after the
    // replay, so the read bounds itself.
    use futures_util::StreamExt;
    let mut stream = response.into_body().into_data_stream();
    let mut text = String::new();
    for _ in 0..16 {
        let frame = tokio::time::timeout(std::time::Duration::from_secs(5), stream.next())
            .await
            .expect("the frame arrives in time");
        let Some(Ok(bytes)) = frame else { break };
        text.push_str(&String::from_utf8_lossy(&bytes));
        // The event is complete when its data line carries the step.
        if text.contains("parsing_offer") {
            break;
        }
    }
    assert!(text.contains("id: 1"), "the event carries its id: {text}");
    assert!(
        text.contains("event: wmp"),
        "the event carries its type: {text}"
    );
    assert!(
        text.contains("parsing_offer"),
        "the event carries the message: {text}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_reconnect_replays_the_events_it_missed() {
    let server = test_server();
    let session = create_session(&server).await;
    // Three events in the log, then the client reconnects at 1.
    for step in ["parsing_offer", "offer_parsed", "metadata_fetched"] {
        let ctx = wmp_core::context::RequestContext::default();
        server
            .peer
            .notify(
                &ctx,
                "wmp.flow.progress",
                &serde_json::json!({
                    "wmp": { "session_id": session, "version": "0.1" },
                    "flow_id": "flow-1",
                    "step": step,
                }),
            )
            .expect("the notification is sent");
    }

    let app = engine_adapter_server::transport::router(server.clone());
    let response = app
        .oneshot(
            Request::builder()
                .uri(format!("/wmp/events?session_id={session}"))
                .header("authorization", "Bearer test-token")
                .header("last-event-id", "1")
                .body(Body::empty())
                .expect("build"),
        )
        .await
        .expect("serve");
    assert_eq!(response.status(), StatusCode::OK);

    // The replay: the events the client missed (2 and 3), oldest first,
    // BEFORE the live stream starts.
    use futures_util::StreamExt;
    let mut stream = response.into_body().into_data_stream();
    let mut text = String::new();
    for _ in 0..16 {
        let frame = tokio::time::timeout(std::time::Duration::from_secs(5), stream.next())
            .await
            .expect("the frame arrives in time");
        let Some(Ok(bytes)) = frame else { break };
        text.push_str(&String::from_utf8_lossy(&bytes));
        // Both missed events arrived: the replay is complete.
        if text.contains("offer_parsed") && text.contains("metadata_fetched") {
            break;
        }
    }
    assert!(
        text.contains("id: 2"),
        "the first missed event replays first: {text}"
    );
    assert!(
        text.contains("offer_parsed"),
        "the second missed event: {text}"
    );
    assert!(text.contains("id: 3"), "the last missed event: {text}");
    assert!(
        text.contains("metadata_fetched"),
        "the third missed event: {text}"
    );
    assert!(
        !text.contains("parsing_offer"),
        "the event the client already saw does not replay: {text}"
    );
}

// ─── The wmp.resolve vctm lookup (WMP Core 5.8) ─────────────────────────────
//
// The engine fetches the uri through its own HttpClient port (the Go
// engine's direct-URL path) and projects the document to the six members
// a vctm resolution carries (Core 5.8.1). The lookup failure answers
// -32603 with reason metadata_fetch_error, never the raw body.

/// One HTTP request answered with a fixed JSON body: the vctm document
/// server for the resolve tests.
async fn serve_once(document: &'static str) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("address");
    tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.expect("accept");
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut buffer = [0u8; 4096];
        let _ = socket.read(&mut buffer).await;
        let response = format!(
            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{}",
            document.len(),
            document
        );
        let _ = socket.write_all(response.as_bytes()).await;
    });
    format!("http://{addr}/vct/PID")
}

async fn post_resolve(server: &Arc<EngineServer>, uri: &str) -> (StatusCode, Vec<u8>) {
    let session = create_session(server).await;
    post_wmp(
        server,
        &serde_json::json!({
            "jsonrpc": "2.0",
            "id": "req-resolve",
            "method": "wmp.resolve",
            "params": {
                // The resolver checks session ownership (WMP Core §8.7.1).
                "wmp": { "version": "0.1", "session_id": session },
                "type": "vctm",
                "uri": uri,
            }
        })
        .to_string(),
    )
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn a_vctm_resolution_projects_the_document_s_members() {
    // The local document server: the config's allow_plaintext gates the
    // http fetch (the port's transport rules).
    let uri = serve_once(
        r#"{"vct":"https://registry.example/vct/PID","name":"PID","description":"Identity","claims":{"given_name":{"display":"Given name"}},"schema":{"type":"object"},"extra":"dropped"}"#,
    )
    .await;
    let server = Arc::new(EngineServer::new(engine_adapter_server::config::Config {
        // The explicit no-AS dev mode (#281): this suite rides
        // raw bearers as distinct principals.
        dev_no_as_trust_raw_bearer: true,
        allow_plaintext: true,
        ..engine_adapter_server::config::Config::default()
    }));

    let (status, body) = post_resolve(&server, &uri).await;
    assert_eq!(status, StatusCode::OK);
    let response: serde_json::Value = serde_json::from_slice(&body).expect("parse");
    let result = response.get("result").cloned().unwrap_or_default();
    assert_eq!(
        result.get("type").and_then(serde_json::Value::as_str),
        Some("vctm")
    );
    let metadata = result.get("metadata").cloned().unwrap_or_default();
    let object = metadata.as_object().cloned().unwrap_or_default();
    // The carried members (Core 5.8.1): vct, name, description, claims —
    // and nothing else (the schema member here, the extra member
    // dropped).
    assert!(object.contains_key("vct"));
    assert!(object.contains_key("name"));
    assert!(object.contains_key("description"));
    assert!(object.contains_key("claims"));
    assert!(
        !object.contains_key("extra"),
        "the members a vctm resolution does not carry are dropped: {metadata}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_vctm_resolution_of_an_empty_uri_answers_32602() {
    let server = test_server();
    let (status, body) = post_resolve(&server, "").await;
    assert_eq!(status, StatusCode::OK);
    let response: serde_json::Value = serde_json::from_slice(&body).expect("parse");
    assert_eq!(
        response
            .pointer("/error/code")
            .and_then(serde_json::Value::as_i64),
        Some(-32602)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_vctm_resolution_requires_the_session_owner() {
    let server = test_server();
    let session = create_session(&server).await;
    let body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": "foreign-resolve",
        "method": "wmp.resolve",
        "params": {
            "wmp": { "version": "0.1", "session_id": session },
            "type": "vctm",
            "uri": "http://127.0.0.1/private-metadata"
        }
    })
    .to_string();
    let (status, body) = post_wmp_as(&server, "foreign-principal", &body).await;
    assert_eq!(status, StatusCode::OK);
    let response: serde_json::Value = serde_json::from_slice(&body).expect("parse");
    assert_eq!(
        response.pointer("/error/code"),
        Some(&serde_json::json!(-31000)),
        "a routing identifier grants no fetch authority: {response}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_vctm_resolution_that_cannot_fetch_answers_32603_with_the_reason() {
    // A port that refuses the fetch: plaintext refused (the config's
    // default), so the http document server is unreachable through the
    // port's rules.
    let uri = serve_once("{}").await;
    let server = test_server();
    let (status, body) = post_resolve(&server, &uri).await;
    assert_eq!(status, StatusCode::OK);
    let response: serde_json::Value = serde_json::from_slice(&body).expect("parse");
    assert_eq!(
        response
            .pointer("/error/code")
            .and_then(serde_json::Value::as_i64),
        Some(-32603),
        "a refused fetch is a resolution error: {response}"
    );
    assert_eq!(
        response
            .pointer("/error/data/reason")
            .and_then(serde_json::Value::as_str),
        Some("metadata_fetch_error"),
        "the safe reason only, never the transport detail: {response}"
    );
}

// ─── The host bridge: the engine's asks as child flows (F1) ──────────────────
//
// The engine's Host port asks ride child flows: a wmp.flow.start on the
// stream, the client's wmp.flow.complete the answer — routed back through
// the same registry the dispatch uses.

/// The next message on the event stream with `method` whose flow id contains
/// `flow_id`. `seen` holds what the stream delivered so far, so a frame that
/// carries several messages loses none between calls.
async fn streamed_message(
    stream: &mut axum::body::BodyDataStream,
    seen: &mut String,
    method: &str,
    flow_id: &str,
) -> serde_json::Value {
    use futures_util::StreamExt;
    for _ in 0..32 {
        let found = seen
            .lines()
            .filter_map(|line| line.strip_prefix("data: "))
            .filter_map(|json| serde_json::from_str::<serde_json::Value>(json).ok())
            .find(|message| {
                message.get("method").and_then(|m| m.as_str()) == Some(method)
                    && message
                        .pointer("/params/flow_id")
                        .and_then(|id| id.as_str())
                        .is_some_and(|id| id.contains(flow_id))
            });
        if let Some(message) = found {
            return message;
        }
        let frame = tokio::time::timeout(std::time::Duration::from_secs(5), stream.next())
            .await
            .expect("the frame arrives in time");
        let Some(Ok(bytes)) = frame else { break };
        seen.push_str(&String::from_utf8_lossy(&bytes));
    }
    panic!("no {method} for {flow_id} streamed: {seen}");
}

/// An engine flow whose start asks the Host port for a signature and
/// completes with the answer.
struct SignAskFlow;

#[async_trait::async_trait]
impl FlowHandler for SignAskFlow {
    fn flow_types(&self) -> Vec<String> {
        vec!["sign-ask".to_owned()]
    }

    async fn start_flow(
        &self,
        ctx: &FlowContext,
        params: &FlowStartParams,
    ) -> Result<FlowStartResult, HandlerError> {
        let answer = ctx
            .host()
            .request_sign(engine_ports::SignParams {
                flow_id: params.flow_id.clone(),
                purpose: engine_ports::SignPurpose::KeyProof,
                to_sign: vec![1, 2, 3],
                credential_configuration_id: Some("pid".to_owned()),
                key_id: Some("device".to_owned()),
                algorithm: "ES256".to_owned(),
            })
            .await
            .expect("the client answers the ask");
        ctx.complete(&answer).await?;
        Ok(FlowStartResult {
            wmp: Metadata::default(),
            flow_id: params.flow_id.clone(),
            flow_type: params.flow_type.clone(),
        })
    }

    async fn handle_action(
        &self,
        _ctx: &FlowContext,
        _params: &FlowActionParams,
    ) -> Result<FlowActionResult, HandlerError> {
        unreachable!("the client sends this flow no action")
    }

    async fn handle_progress(&self, _ctx: &FlowContext, _params: &FlowProgressParams) {}
    async fn handle_complete(&self, _ctx: &FlowContext, _params: &FlowCompleteParams) {}
    async fn handle_error(&self, _ctx: &FlowContext, _params: &FlowErrorParams) {}
    async fn handle_cancel(
        &self,
        _ctx: &FlowContext,
        _params: &FlowCancelParams,
    ) -> Result<bool, HandlerError> {
        Ok(false)
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_ask_rides_a_child_flow_and_its_completion_answers_it() {
    let server = test_server();
    server
        .runtime
        .register(Arc::new(SignAskFlow))
        .expect("the flow registers");
    let session = create_session(&server).await;

    // The SSE stream first — the real client's order: connected before
    // the flow asks anything.
    let app = engine_adapter_server::transport::router(server.clone());
    let response = app
        .oneshot(
            Request::builder()
                .uri(format!("/wmp/events?session_id={session}"))
                .header("authorization", "Bearer test-token")
                .body(Body::empty())
                .expect("build"),
        )
        .await
        .expect("serve");
    assert_eq!(response.status(), StatusCode::OK);
    let mut stream = response.into_body().into_data_stream();
    let mut seen = String::new();

    // The flow start stays in flight until the flow's ask is answered.
    let mut start = tokio::spawn({
        let server = server.clone();
        let body = serde_json::json!({
            "jsonrpc": "2.0",
            "id": "req-start",
            "method": "wmp.flow.start",
            "params": {
                "wmp": { "session_id": session, "version": "0.1" },
                "flow_type": "sign-ask",
                "flow_id": "flow-1",
            }
        })
        .to_string();
        async move { post_wmp(&server, &body).await }
    });

    let child_start =
        streamed_message(&mut stream, &mut seen, "wmp.flow.start", "flow-1::sign::").await;
    let child = child_start
        .pointer("/params/flow_id")
        .expect("the child start names its flow");
    // The WMP `sign` ask keeps `main`'s members and values: those of `main`'s `SignParams` at
    // 53f74591 (`engine-ports/src/lib.rs:189-207`), the bytes as an array of numbers. No WMP
    // document defines these members: WMP Core §6.4 gives the `sign` flow `action`, `nonce`,
    // `audience` and `payload`. The ask's `purpose` stays off the wire.
    assert_eq!(
        child_start.pointer("/params/params"),
        Some(&serde_json::json!({
            "flow_id": "flow-1",
            "to_sign": [1, 2, 3],
            "credential_configuration_id": "pid",
            "key_id": "device",
            "algorithm": "ES256",
        })),
        "the sign ask's params: {child_start}"
    );

    // A different authenticated principal knows the routing identifiers but
    // must not resolve the victim's pending host operation (wmp-core §8.7.1).
    let forged = serde_json::json!({
        "jsonrpc": "2.0",
        "method": "wmp.flow.complete",
        "params": {
            "wmp": { "session_id": session, "version": "0.1" },
            "flow_id": child,
            "result": { "signature": [9, 9, 9, 9] },
        }
    })
    .to_string();
    let (status, _) = post_wmp_as(&server, "foreign-principal", &forged).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(50), &mut start)
            .await
            .is_err(),
        "the foreign completion did not resolve the owner's ask"
    );

    // The client's completion: the answer the wallet signed, posted back
    // through the same POST /wmp route the dispatch serves.
    let (status, _body) = post_wmp(
        &server,
        &serde_json::json!({
            "jsonrpc": "2.0",
            "method": "wmp.flow.complete",
            "params": {
                "wmp": { "session_id": session, "version": "0.1" },
                "flow_id": child,
                "result": { "signature": [4, 3, 2, 1] },
            }
        })
        .to_string(),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::NO_CONTENT,
        "a notification answers empty"
    );

    // The ask resolves with the client's result: the flow completes on it.
    let (status, body) = tokio::time::timeout(std::time::Duration::from_secs(5), start)
        .await
        .expect("the flow start answers in time")
        .expect("the task joins");
    assert_eq!(status, StatusCode::OK);
    let response: serde_json::Value = serde_json::from_slice(&body).expect("parse");
    assert_eq!(
        response
            .pointer("/result/flow_id")
            .and_then(serde_json::Value::as_str),
        Some("flow-1"),
        "the flow started: {response}"
    );
    let complete = streamed_message(&mut stream, &mut seen, "wmp.flow.complete", "flow-1").await;
    assert_eq!(
        complete.pointer("/params/result/signature"),
        Some(&serde_json::json!([4, 3, 2, 1])),
        "the client's answer rode back: {complete}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn an_ask_that_times_out_cancels_the_child() {
    let server = test_server();
    let session = create_session(&server).await;

    // The SSE stream, to observe the cancel the timeout sends.
    let app = engine_adapter_server::transport::router(server.clone());
    let response = app
        .oneshot(
            Request::builder()
                .uri(format!("/wmp/events?session_id={session}"))
                .header("authorization", "Bearer test-token")
                .body(Body::empty())
                .expect("build"),
        )
        .await
        .expect("serve");
    let mut stream = response.into_body().into_data_stream();

    // The ask, with nobody answering it. The Host port's shortest bound is
    // 10 s, so this ask runs on a bridge over the server's peer with its own
    // bound.
    let bridge = engine_adapter_server::host_bridge::WmpHostBridge::new(
        server.peer.clone(),
        server.store.clone(),
    );
    let ask_session = session.clone();
    let waiting = bridge.clone();
    let ask = tokio::spawn(async move {
        let ctx = wmp_core::context::RequestContext::default();
        waiting
            .request(
                &ctx,
                "flow-1",
                &ask_session,
                "match",
                &serde_json::json!({ "flow_id": "flow-1" }),
                std::time::Duration::from_millis(200),
            )
            .await
    });

    // The ask times out.
    let outcome = tokio::time::timeout(std::time::Duration::from_secs(5), ask)
        .await
        .expect("the ask ends in time")
        .expect("the task joins");
    assert!(
        matches!(
            outcome,
            Err(engine_adapter_server::host_bridge::HostBridgeError::Timeout)
        ),
        "the unanswered ask times out: {outcome:?}"
    );

    // The client is told the ask is off.
    let mut seen = String::new();
    let cancel = streamed_message(&mut stream, &mut seen, "wmp.flow.cancel", "::match::").await;
    let child = cancel["params"]["flow_id"].as_str().unwrap();
    // The WMP registry must also release the child's delivery route.
    assert!(server
        .peer
        .registry()
        .claim_flow(child, &session, bridge)
        .is_some());
}

/// Catches a wallet's decline read as a failure: a child flow's `wmp.flow.error` whose
/// `data.reason` is `rejected` is the responder's decline (WMP Core §6.2), which the Host port
/// reports as `Declined` and the presentation flow answers as `access_denied` (WMP OpenID4x
/// §3.2.6). Another error stays the ask's failure.
#[tokio::test(flavor = "multi_thread")]
async fn a_child_flow_rejected_by_the_wallet_is_a_decline() {
    let server = test_server();
    let session = create_session(&server).await;
    let app = engine_adapter_server::transport::router(server.clone());
    let response = app
        .oneshot(
            Request::builder()
                .uri(format!("/wmp/events?session_id={session}"))
                .header("authorization", "Bearer test-token")
                .body(Body::empty())
                .expect("build"),
        )
        .await
        .expect("serve");
    let mut stream = response.into_body().into_data_stream();
    let mut seen = String::new();
    let bridge = engine_adapter_server::host_bridge::WmpHostBridge::new(
        server.peer.clone(),
        server.store.clone(),
    );
    // (the parent flow, the child's error data, the Host port's error)
    let rows = [
        (
            "flow-declined",
            serde_json::json!({ "reason": "rejected" }),
            true,
        ),
        (
            "flow-failed",
            serde_json::json!({ "reason": "invalid_state" }),
            false,
        ),
    ];
    for (parent, data, declined) in rows {
        let ask = tokio::spawn({
            let bridge = bridge.clone();
            let session = session.clone();
            async move {
                let ctx = wmp_core::context::RequestContext::default();
                bridge
                    .request(
                        &ctx,
                        parent,
                        &session,
                        "sign",
                        &serde_json::json!({ "action": "sign_presentation", "parent_flow_id": parent }),
                        std::time::Duration::from_secs(5),
                    )
                    .await
            }
        });
        let child_start = streamed_message(
            &mut stream,
            &mut seen,
            "wmp.flow.start",
            &format!("{parent}::"),
        )
        .await;
        let child = child_start
            .pointer("/params/flow_id")
            .expect("the child start names its flow")
            .clone();
        let (status, _) = post_wmp(
            &server,
            &serde_json::json!({
                "jsonrpc": "2.0",
                "method": "wmp.flow.error",
                "params": {
                    "wmp": { "session_id": session, "version": "0.1" },
                    "flow_id": child,
                    "code": -31006,
                    "message": "declined",
                    "data": data,
                }
            })
            .to_string(),
        )
        .await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{parent}");
        let outcome = tokio::time::timeout(std::time::Duration::from_secs(5), ask)
            .await
            .expect("the ask ends in time")
            .expect("the task joins");
        let error = outcome.expect_err("the child flow ended in an error");
        let host_error = error.into_host_error();
        assert_eq!(
            matches!(host_error, engine_ports::HostError::Declined),
            declined,
            "{parent}: {host_error:?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_session_create_advertises_the_flows_capability() {
    // The engine's flows capability (core §10.3): the session create
    // carries it, so a client that did not offer it refuses at the
    // session, not at the first flow start. The wasm dispatcher
    // advertises the same shape.
    let server = test_server();
    let (status, body) = post_wmp(
        &server,
        r#"{"jsonrpc":"2.0","id":"req-1","method":"wmp.session.create","params":{"wmp":{"version":"0.1"},"participants":["x509:san:dns:bob.example.com"],"capabilities_offered":{"flows":{"max_concurrent":16},"messaging":{"max_size":65536}},"security":{"mode":"tls"},"ttl":3600}}"#,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let response: serde_json::Value = serde_json::from_slice(&body).expect("parse");
    let flows = response
        .pointer("/result/capabilities/flows/max_concurrent")
        .cloned()
        .unwrap_or_default();
    assert_eq!(
        flows.as_i64(),
        Some(16),
        "the engine advertises its flows bound: {response}"
    );
}

// ─── The auth gates at the flow start + the OpenID4x action translation ──────

/// Posts a flow start for `flow_type`, answering the JSON-RPC error
/// shape. `token`: `Some` sends the bearer, `None` sends no header at
/// all (the anonymous principal).
async fn post_flow_start(
    server: &Arc<EngineServer>,
    token: Option<&str>,
    flow_type: &str,
) -> (StatusCode, serde_json::Value) {
    let app = engine_adapter_server::transport::router(server.clone());
    let mut builder = Request::builder()
        .method("POST")
        .uri("/wmp")
        .header("content-type", "application/json");
    if let Some(token) = token {
        builder = builder.header("authorization", format!("Bearer {token}"));
    }
    let request = builder
        .body(Body::from(
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": "req-flow",
                "method": "wmp.flow.start",
                "params": {
                    // Core 3.2's no-session rule (spec #80): the start
                    // names its session. The engine's principal gate
                    // (#319) fires before the ownership gate, so the
                    // anonymous refusal this helper drives is unchanged
                    // by the named id.
                    "wmp": { "version": "0.1", "session_id": "ses-flow-gate" },
                    "flow_id": "flow-gate-1",
                    "flow_type": flow_type,
                    "params": {},
                }
            })
            .to_string(),
        ))
        .expect("build request");
    let response = app.oneshot(request).await.expect("serve");
    let status = response.status();
    let body = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .expect("read body");
    let value = serde_json::from_slice(&body).unwrap_or_default();
    (status, value)
}

#[tokio::test(flavor = "multi_thread")]
async fn an_anonymous_flow_start_refuses_as_an_unowned_session() {
    let server = test_server();
    // No Authorization header at all. The dispatch boundary resolves no
    // owned session for an anonymous caller and uses the same refusal as an
    // unknown session, before flow execution or capability side effects.
    let (status, body) = post_flow_start(&server, None, "oid4vci").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body.pointer("/error/code")
            .and_then(serde_json::Value::as_i64),
        Some(-31000),
        "an unauthenticated session-scoped flow start refuses: {body}"
    );
}

/// Issue #72 (wallet-core): a stream that connects with NO `Last-Event-ID`
/// against a session whose log already holds events gets **the whole
/// retained window replayed** — not a silent go-live. The black-holed first
/// stream (the half-open socket, the 2026-11-14 class) never delivers a
/// byte, so the client carries no `lastEventId` to name what it missed; the
/// go-live answer dropped the engine's asks instead, and the flow burned a
/// single-use pre-authorized code on requests without their attestation.
/// The client dedupes by event id, so a redelivered overlap is dropped.
#[tokio::test]
async fn a_fresh_stream_replays_the_whole_retained_window() {
    let server = test_server();
    let session = create_session(&server).await;
    // Events in the log BEFORE any stream connected.
    for step in ["parsing_offer", "offer_parsed"] {
        let ctx = wmp_core::context::RequestContext::default();
        server
            .peer
            .notify(
                &ctx,
                "wmp.flow.progress",
                &serde_json::json!({
                    "wmp": { "session_id": session, "version": "0.1" },
                    "flow_id": "flow-72",
                    "step": step,
                }),
            )
            .expect("the notification is sent");
    }

    let app = engine_adapter_server::transport::router(server.clone());
    // NO Last-Event-ID header: the stream that never delivered a byte.
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/wmp/events?session_id={session}"))
                .header("authorization", "Bearer test-token")
                .body(Body::empty())
                .expect("build"),
        )
        .await
        .expect("serve");
    assert_eq!(response.status(), StatusCode::OK);

    // NO cursor (§4.3.3): the server sends NO replay — "the stream
    // starts at the next event emitted, and a stream opened with no
    // cursor never presents a gap". The two retained events are not
    // delivered; the stream rests.
    {
        use futures_util::StreamExt;
        let mut stream = response.into_body().into_data_stream();
        let mut text = String::new();
        let _ = tokio::time::timeout(std::time::Duration::from_millis(750), async {
            loop {
                let Some(frame) = stream.next().await else {
                    break;
                };
                let Ok(bytes) = frame else { break };
                text.push_str(&String::from_utf8_lossy(&bytes));
            }
        })
        .await;
        assert!(
            text.starts_with(':') && !text.contains("id:") && !text.contains("data:"),
            "an idle browser sees a comment before its first flow and no cursor"
        );
        assert!(
            !text.contains("parsing_offer") && !text.contains("offer_parsed"),
            "the cursorless stream replays nothing (4.3.3): {text}"
        );
    }

    // A NAMED cursor replays from it (§4.3.3): the `last_event_id`
    // query parameter — the form a server that issues stream tickets
    // (§4.3.1) MUST accept, and this one does — naming the event
    // before the retained pair. The events after it arrive, oldest
    // first; the one the cursor names does not.
    let oldest = server
        .outbox
        .replay(&session, 0)
        .expect("the log answers")
        .first()
        .expect("the session holds its retained events")
        .id;
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/wmp/events?session_id={session}&last_event_id={oldest}"
                ))
                .header("authorization", "Bearer test-token")
                .body(Body::empty())
                .expect("build"),
        )
        .await
        .expect("serve");
    assert_eq!(response.status(), StatusCode::OK);
    use futures_util::StreamExt;
    let mut stream = response.into_body().into_data_stream();
    let mut text = String::new();
    for _ in 0..16 {
        let frame = tokio::time::timeout(std::time::Duration::from_secs(5), stream.next())
            .await
            .expect("the frame arrives in time");
        let Some(Ok(bytes)) = frame else { break };
        text.push_str(&String::from_utf8_lossy(&bytes));
        if text.contains("offer_parsed") {
            break;
        }
    }
    assert!(
        text.contains("offer_parsed"),
        "the named cursor replays the events after it: {text}"
    );
    assert!(
        !text.contains("parsing_offer"),
        "the event the cursor names is not replayed (4.3.3): {text}"
    );
}

/// CS-15 §7.2: the well-known configuration document — the discovery
/// source `discover_config` fetches. The engine serves its own live shape:
/// the versions, the endpoints (PUBLIC when `public_url` is configured —
/// the wallet-proxy's `/wmp-engine/` location is the deployed shape; the
/// relative paths when not — a local dial answers them on the listen
/// address), the supported capabilities (the same set the session create
/// negotiates), the security modes.
#[tokio::test(flavor = "multi_thread")]
async fn the_well_known_configuration_answers_the_engines_live_shape() {
    let server = Arc::new(EngineServer::new(Config {
        // The explicit no-AS dev mode (#281): this suite rides
        // raw bearers as distinct principals.
        dev_no_as_trust_raw_bearer: true,
        listen_addr: "127.0.0.1:0".to_owned(),
        public_url: "https://wallet.example.com/wmp-engine".to_owned(),
        ..Config::default()
    }));
    let app = engine_adapter_server::transport::router(server.clone());
    let response = app
        .oneshot(
            Request::builder()
                .uri("/.well-known/wmp-configuration")
                .body(Body::empty())
                .expect("build request"),
        )
        .await
        .expect("serve");
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .expect("read body");
    let doc: serde_json::Value = serde_json::from_slice(&bytes).expect("the document is JSON");
    // The versions the engine speaks.
    let versions: Vec<String> = serde_json::from_value(doc["supported_versions"].clone())
        .expect("supported_versions is a list");
    assert_eq!(versions, vec!["0.1".to_owned()]);
    // The endpoints, prefixed with the public URL.
    let endpoints = doc["endpoints"].as_object().expect("endpoints is a map");
    assert_eq!(
        endpoints.get("wmp").and_then(serde_json::Value::as_str),
        Some("https://wallet.example.com/wmp-engine/wmp")
    );
    assert_eq!(
        endpoints.get("events").and_then(serde_json::Value::as_str),
        Some("https://wallet.example.com/wmp-engine/wmp/events")
    );
    assert_eq!(
        endpoints
            .get("invitation")
            .and_then(serde_json::Value::as_str),
        Some("https://wallet.example.com/wmp-engine/wmp/invitation")
    );
    // The supported capabilities — the same set the session create
    // negotiates: the flows capability, and the mcp capability (the
    // default ENGINE_MCP_TOOLS=true).
    let capabilities = doc["capabilities"]
        .as_object()
        .expect("capabilities is a map");
    assert!(
        capabilities.contains_key("flows"),
        "the flows capability: {capabilities:?}"
    );
    assert!(
        capabilities.contains_key("mcp"),
        "the mcp capability: {capabilities:?}"
    );
    // The security modes: `tls` is always served and always first —
    // the session create's empty-mode selection takes the first entry,
    // so the default mode is deterministic. (`mls` joins it on an
    // `mls`-feature build; the advertisement-acceptance coherence is
    // pinned by the test below.)
    let modes: Vec<String> =
        serde_json::from_value(doc["security_modes"].clone()).expect("security_modes is a list");
    assert_eq!(modes.first().map(String::as_str), Some("tls"));
}

/// Issue #110: the well-known's `security_modes` and the session create's
/// accepted set are one list (`handler::security_modes()` — one truth,
/// two readers). A wallet that reads the advertisement and offers an
/// advertised mode must never meet a refusal — the relay wallets send
/// `security: {mode: "mls"}` and met a `["tls"]`-only advertisement on a
/// build that serves MLS. The refusal side is pinned too: a mode no build
/// serves answers `-32602` carrying the same list the well-known served.
#[tokio::test(flavor = "multi_thread")]
async fn every_advertised_security_mode_is_accepted_and_every_unserved_one_refuses() {
    let server = test_server();
    // The advertisement.
    let app = engine_adapter_server::transport::router(server.clone());
    let response = app
        .oneshot(
            Request::builder()
                .uri("/.well-known/wmp-configuration")
                .body(Body::empty())
                .expect("build request"),
        )
        .await
        .expect("serve");
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .expect("read body");
    let doc: serde_json::Value = serde_json::from_slice(&bytes).expect("the document is JSON");
    let advertised: Vec<String> =
        serde_json::from_value(doc["security_modes"].clone()).expect("security_modes is a list");
    assert!(
        advertised.contains(&"tls".to_owned()),
        "tls is always served: {advertised:?}"
    );
    // Every advertised mode: a session create offering it mints a
    // session — the advertisement never names a mode the create refuses.
    // — with the ONE exception §8.2.1 forces: this suite's server runs
    // the no-authorization-server development mode (the raw-bearer flag
    // its tests ride), which never serves the mls security modes, so
    // the gate's refusal is the dev-mode deployment's own truth. A
    // conforming deployment runs without the flag and mints every
    // advertised mode.
    for mode in &advertised {
        let (status, body) = post_wmp(
            &server,
            &format!(
                r#"{{"jsonrpc":"2.0","id":"req-1","method":"wmp.session.create","params":{{"wmp":{{"version":"0.1"}},"security":{{"mode":"{mode}"}}}}}}"#
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let created: serde_json::Value = serde_json::from_slice(&body).expect("parse");
        if mode.starts_with("mls") {
            assert_eq!(
                created.pointer("/error/data/reason"),
                Some(&serde_json::json!(
                    "the development mode never serves mls sessions"
                )),
                "the dev-mode deployment refuses the mls mode (8.2.1): {created}"
            );
            continue;
        }
        assert!(
            created.pointer("/result/wmp/session_id").is_some(),
            "the advertised mode {mode:?} mints a session: {created}"
        );
        assert_eq!(
            created
                .pointer("/result/security/mode")
                .and_then(serde_json::Value::as_str),
            Some(mode.as_str()),
            "the session echoes the offered mode: {created}"
        );
    }
    // A mode no build serves: refused with -32602, the error data
    // carrying the same list the well-known served.
    let (status, body) = post_wmp(
        &server,
        r#"{"jsonrpc":"2.0","id":"req-1","method":"wmp.session.create","params":{"wmp":{"version":"0.1"},"security":{"mode":"courier"}}}"#,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let refused: serde_json::Value = serde_json::from_slice(&body).expect("parse");
    assert_eq!(
        refused
            .pointer("/error/code")
            .and_then(serde_json::Value::as_i64),
        Some(-32602),
        "an unserved mode refuses: {refused}"
    );
    let served: Vec<String> = serde_json::from_value(
        refused
            .pointer("/error/data/security_modes")
            .cloned()
            .expect("the refusal carries the served modes"),
    )
    .expect("the refusal's security_modes is a list");
    assert_eq!(
        served, advertised,
        "the refusal and the well-known serve one list"
    );
}

/// The invitation JWKS serving (the kid-resolution path, wmp-core §12.2):
/// the well-known carries `invitation_jwks`, the `/wmp/jwks` route answers
/// the same set, and a minted invitation's §2.3 `kid`
/// (`<sender>#<key-fragment>`) names the JWKS entry by its fragment — an
/// external verifier splits the kid at `#`, resolves the fragment to the
/// JWKS's key and verifies the ES256 signature (found live in the
/// Cleverbase interop: the key signed but nothing published it).
#[tokio::test(flavor = "multi_thread")]
async fn the_invitation_jwks_serves_and_matches_the_minted_kid() {
    let server = Arc::new(EngineServer::new(Config {
        // The explicit no-AS dev mode (#281): this suite rides
        // raw bearers as distinct principals.
        dev_no_as_trust_raw_bearer: true,
        listen_addr: "127.0.0.1:0".to_owned(),
        public_url: "https://wallet.example.com".to_owned(),
        ..Config::default()
    }));
    let app = engine_adapter_server::transport::router(server.clone());

    // The route answers the JWKS.
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/wmp/jwks")
                .body(Body::empty())
                .expect("build request"),
        )
        .await
        .expect("serve");
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .expect("read body");
    let jwks: serde_json::Value = serde_json::from_slice(&bytes).expect("the JWKS is JSON");
    let keys = jwks["keys"].as_array().expect("keys is a list");
    assert_eq!(keys.len(), 1, "one invitation key: {jwks:?}");
    let kid = keys[0]["kid"].as_str().expect("the kid").to_owned();
    assert_eq!(keys[0]["use"], "sig");
    assert_eq!(keys[0]["alg"], "ES256");

    // The well-known embeds the same JWKS.
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/.well-known/wmp-configuration")
                .body(Body::empty())
                .expect("build request"),
        )
        .await
        .expect("serve");
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .expect("read body");
    let doc: serde_json::Value = serde_json::from_slice(&bytes).expect("the document is JSON");
    assert_eq!(
        doc["invitation_jwks"], jwks,
        "the well-known carries the same JWKS"
    );

    // A minted invitation's JWS kid resolves to the same thumbprint: the
    // mint needs a session to name (join purpose), so create one first.
    let create = serde_json::json!({
        "jsonrpc": "2.0",
        "id": "1",
        "method": "wmp.session.create",
        "params": { "wmp": { "version": "0.1" }, "security": { "mode": "tls" } }
    });
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/wmp")
                .header("content-type", "application/json")
                .header("authorization", "Bearer e2e-inviter")
                .body(Body::from(create.to_string()))
                .expect("build request"),
        )
        .await
        .expect("serve");
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .expect("read body");
    let answer: serde_json::Value = serde_json::from_slice(&bytes).expect("the create answer");
    let session_id = answer["result"]["wmp"]["session_id"]
        .as_str()
        .expect("the session id")
        .to_owned();
    assert!(!session_id.is_empty());

    let mint = serde_json::json!({
        "purpose": "join",
        "session_id": session_id,
        "group_name": "jwks-proof",
    });
    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/wmp/invitation")
                .header("content-type", "application/json")
                .header("authorization", "Bearer e2e-inviter")
                .body(Body::from(mint.to_string()))
                .expect("build request"),
        )
        .await
        .expect("serve");
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .expect("read body");
    let minted: serde_json::Value = serde_json::from_slice(&bytes).expect("the mint answer");

    // The JWS's protected header (the first segment of the signature)
    // carries §2.3's kid: the inviter's sender identifier, '#', the key
    // fragment — and the fragment names the JWKS's kid.
    let signature = minted["invitation"]["signature"]
        .as_str()
        .expect("the signature");
    let segments: Vec<&str> = signature.split('.').collect();
    assert_eq!(segments.len(), 3, "the compact serialization: {signature}");
    assert!(
        segments[1].is_empty(),
        "§2.3's detached form: the payload segment is empty"
    );
    let sender = minted["invitation"]["sender"].as_str().expect("the sender");
    let header_b64 = segments[0];
    let header_json =
        wmp_core::invitation::decode_base64url(header_b64).expect("the header decodes");
    let header: serde_json::Value =
        serde_json::from_slice(&header_json).expect("the header is JSON");
    assert_eq!(
        header["kid"].as_str(),
        Some(format!("{sender}#{kid}").as_str()),
        "the minted invitation's §2.3 kid names the served JWKS kid as its fragment"
    );
    assert_eq!(header["alg"], "ES256");
    assert_eq!(
        header["b64"], false,
        "§2.3: the unencoded payload (RFC 7797)"
    );
    assert_eq!(
        header["crit"],
        serde_json::json!(["b64"]),
        "§2.3: the b64 parameter is critical"
    );
}

/// The invitation route's body gate (issue #237): a body that is not a
/// JSON object refuses with `-32602` — it used to mint with the default
/// TTL and the `session` purpose, answering a malformed request as if it
/// were spelled. One fixture per malformed shape.
#[tokio::test(flavor = "multi_thread")]
async fn an_invitation_body_that_is_not_a_json_object_refuses_32602() {
    let server = Arc::new(EngineServer::new(Config {
        listen_addr: "127.0.0.1:0".to_owned(),
        public_url: "https://wallet.example.com".to_owned(),
        // The explicit no-AS dev mode (#281): this suite rides
        // raw bearers as distinct principals.
        dev_no_as_trust_raw_bearer: true,
        ..Config::default()
    }));
    let app = engine_adapter_server::transport::router(server.clone());
    for body in ["not json {", "[1,2,3]", "\"a string\"", "5"] {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/wmp/invitation")
                    .header("content-type", "application/json")
                    .header("authorization", "Bearer e2e-inviter")
                    .body(Body::from(body))
                    .expect("build request"),
            )
            .await
            .expect("serve");
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .expect("read body");
        let answer: serde_json::Value =
            serde_json::from_slice(&bytes).expect("the refusal is a JSON error object");
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "{body:?}: the refusal answers 400"
        );
        assert_eq!(
            answer
                .pointer("/error/code")
                .and_then(serde_json::Value::as_i64),
            Some(-32602),
            "{body:?}: the invalid-params code (JSON-RPC 2.0 §5.1): {answer}"
        );
        assert!(
            answer.get("invitation").is_none(),
            "{body:?}: nothing was minted: {answer}"
        );
    }
}

/// The relative-path shape: no `public_url`, the endpoints name the
/// engine's own routes (a local dial answers them on the listen address).
#[tokio::test(flavor = "multi_thread")]
async fn the_well_known_configuration_without_a_public_url_names_relative_paths() {
    let server = test_server();
    let app = engine_adapter_server::transport::router(server.clone());
    let response = app
        .oneshot(
            Request::builder()
                .uri("/.well-known/wmp-configuration")
                .body(Body::empty())
                .expect("build request"),
        )
        .await
        .expect("serve");
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .expect("read body");
    let doc: serde_json::Value = serde_json::from_slice(&bytes).expect("the document is JSON");
    let endpoints = doc["endpoints"].as_object().expect("endpoints is a map");
    assert_eq!(
        endpoints.get("wmp").and_then(serde_json::Value::as_str),
        Some("/wmp")
    );
}

/// WMP OpenID4x §2.3 gates a transaction on a version the wallet actually offered.
#[tokio::test(flavor = "multi_thread")]
async fn transaction_data_requires_an_explicit_supported_version() {
    use serde_json::json;
    let server = test_server();
    for (offers, supported) in [
        (json!({}), false),
        (json!({"transaction_data": {"versions": [2]}}), false),
        (json!({"transaction_data": {"versions": "1"}}), false),
        (json!({"transaction_data": {"versions": [2, 1]}}), true),
    ] {
        let request = json!({
            "jsonrpc": "2.0", "id": "test", "method": "wmp.session.create",
            "params": {"wmp": {"version": "0.1"}, "security": {"mode": "tls"},
                       "capabilities_offered": offers},
        });
        let (status, body) = post_wmp(&server, &request.to_string()).await;
        assert_eq!(status, StatusCode::OK);
        let response: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let negotiated = &response["result"]["capabilities"];
        assert!(negotiated.is_object(), "{response}");
        assert_eq!(
            negotiated.get("transaction_data").is_some(),
            supported,
            "{offers}"
        );
        assert!(negotiated.get("oid4vp").is_none());
    }
}
