//! The WebSocket transport's tests: a session create over the WebSocket
//! binding answers with the negotiated capabilities, a notification
//! produces no reply frame, the engine's outbox notifications reach the
//! client on the connection itself, and the HTTPS probes still answer
//! alongside.

use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use engine_adapter_server::{config::Config, EngineServer};
use tower::ServiceExt;

fn test_server() -> Arc<EngineServer> {
    Arc::new(EngineServer::new(Config {
        // The explicit no-AS dev mode (#281): this suite rides
        // raw bearers as distinct principals.
        dev_no_as_trust_raw_bearer: true,
        listen_addr: "127.0.0.1:0".to_owned(),
        ..Config::default()
    }))
}

/// A full WebSocket round trip: start the server on a random port, connect
/// with a raw TCP stream doing the upgrade, send messages, read replies.
async fn ws_round_trip(server: Arc<EngineServer>, messages: Vec<&str>) -> Vec<Option<String>> {
    let app = engine_adapter_server::transport::router(server);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    // Do the WebSocket upgrade over a raw TCP stream, with the bearer
    // token the §3.4 HTTP-level authentication allows. Build the upgrade
    // request from the URL (which fills the WebSocket handshake headers),
    // then add the auth headers.
    let stream = tokio::net::TcpStream::connect(addr).await.expect("connect");
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    let mut request = format!("ws://{addr}/wmp")
        .into_client_request()
        .expect("build upgrade request");
    request.headers_mut().insert(
        "authorization",
        "Bearer ws-test-token".parse().expect("auth header"),
    );
    request.headers_mut().insert(
        "sec-websocket-protocol",
        "wmp.v1".parse().expect("proto header"),
    );
    let (mut ws, _response) = tokio_tungstenite::client_async(request, stream)
        .await
        .expect("upgrade");

    let mut replies = Vec::new();
    for message in messages {
        use futures_util::SinkExt;
        ws.send(tokio_tungstenite::tungstenite::Message::Text(
            message.to_owned(),
        ))
        .await
        .expect("send");

        use futures_util::StreamExt;
        match tokio::time::timeout(std::time::Duration::from_secs(5), ws.next()).await {
            Ok(Some(Ok(tokio_tungstenite::tungstenite::Message::Text(reply)))) => {
                replies.push(Some(reply.to_string()));
            }
            _ => replies.push(None),
        }
    }

    replies
}

#[tokio::test(flavor = "multi_thread")]
async fn a_session_create_over_websocket_answers_with_capabilities() {
    let server = test_server();
    let replies = ws_round_trip(
        server,
        vec![r#"{"jsonrpc":"2.0","id":"ws-1","method":"wmp.session.create","params":{"wmp":{"version":"0.1"},"security":{"mode":"tls"}}}"#],
    )
    .await;

    assert_eq!(replies.len(), 1);
    let reply = replies[0].as_deref().expect("a reply frame");
    let response: serde_json::Value = serde_json::from_str(reply).expect("parse");
    assert_eq!(
        response.get("id").and_then(serde_json::Value::as_str),
        Some("ws-1")
    );
    let result = response.get("result").cloned().unwrap_or_default();
    assert!(
        result
            .get("wmp")
            .and_then(|w| w.get("session_id"))
            .is_some(),
        "session_id in the result: {result}"
    );
    assert!(result.get("capabilities").is_some());
    assert!(result.get("security").is_some());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_notification_over_websocket_answers_no_frame() {
    let server = test_server();
    // Create a session first so the close has something to name, then send
    // a notification (no id) — which never produces a reply frame.
    let replies = ws_round_trip(
        server,
        vec![
            r#"{"jsonrpc":"2.0","id":"ws-1","method":"wmp.session.create","params":{"wmp":{"version":"0.1"},"security":{"mode":"tls"}}}"#,
            r#"{"jsonrpc":"2.0","method":"wmp.session.close","params":{"wmp":{"session_id":"ses-any","version":"0.1"},"reason":"complete"}}"#,
        ],
    )
    .await;

    // The create answered a frame.
    assert!(replies[0].is_some(), "the create answered a frame");
    // The close is a notification: no reply frame arrives within 5 s.
    assert!(
        replies[1].is_none(),
        "the notification produced no frame: got {:?}",
        replies[1]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_https_probes_still_answer_alongside_websocket() {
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

/// The bidirectional binding is authenticated before upgrade: without this
/// gate an anonymous frame could install an outbox subscription even when
/// its JSON-RPC dispatch was subsequently refused.
#[tokio::test(flavor = "multi_thread")]
async fn an_anonymous_websocket_upgrade_is_refused() {
    let server = test_server();
    let app = engine_adapter_server::transport::router(server.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let stream = tokio::net::TcpStream::connect(addr).await.expect("connect");
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    let request = format!("ws://{addr}/wmp")
        .into_client_request()
        .expect("build upgrade request");
    let outcome = tokio_tungstenite::client_async(request, stream).await;
    match outcome {
        Err(tokio_tungstenite::tungstenite::Error::Http(response)) => {
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        }
        other => panic!("anonymous upgrade must be refused, got {other:?}"),
    }
    assert_eq!(
        server.outbox.backlog().expect("outbox reads").session_logs,
        0,
        "the refused upgrade created no event log"
    );
}

// ─── The outbox notifications on the connection (wmp-transport.md §1) ───────
//
// §1: "All transports carry the same JSON-RPC 2.0 messages" — the
// WebSocket binding is the persistent bidirectional channel, so the
// engine's notifications reach the client on the connection itself, not
// only through `GET /wmp/events`. A session becomes one the connection
// carries when a frame names it (§3.6's session_id routing; §7.2's
// transport migration) or when a create reply mints it.

/// A WebSocket client connected to the server: the random-port serve and
/// the raw-TCP upgrade the round-trip helper uses, with the stream left
/// open for the test's own reads and writes.
async fn ws_connect(
    server: Arc<EngineServer>,
) -> tokio_tungstenite::WebSocketStream<tokio::net::TcpStream> {
    ws_connect_as(server, "ws-test-token").await
}

async fn ws_connect_as(
    server: Arc<EngineServer>,
    token: &str,
) -> tokio_tungstenite::WebSocketStream<tokio::net::TcpStream> {
    let app = engine_adapter_server::transport::router(server);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let stream = tokio::net::TcpStream::connect(addr).await.expect("connect");
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    let mut request = format!("ws://{addr}/wmp")
        .into_client_request()
        .expect("build upgrade request");
    request.headers_mut().insert(
        "authorization",
        format!("Bearer {token}").parse().expect("auth header"),
    );
    request.headers_mut().insert(
        "sec-websocket-protocol",
        "wmp.v1".parse().expect("proto header"),
    );
    let (ws, _response) = tokio_tungstenite::client_async(request, stream)
        .await
        .expect("upgrade");
    ws
}

/// The next text frame on the stream, within the 5 s bound the tests read
/// with.
async fn next_text(ws: &mut tokio_tungstenite::WebSocketStream<tokio::net::TcpStream>) -> String {
    use futures_util::StreamExt;
    let frame = tokio::time::timeout(Duration::from_secs(5), ws.next())
        .await
        .expect("the frame arrives in time")
        .expect("the stream is open")
        .expect("the frame reads");
    match frame {
        tokio_tungstenite::tungstenite::Message::Text(text) => text.to_string(),
        other => panic!("a text frame, got {other:?}"),
    }
}

/// A `POST /wmp` round trip on the server's HTTPS binding — the transport
/// a session may start on before the WebSocket migration test moves it.
async fn post_wmp(server: &Arc<EngineServer>, body: &str) -> Vec<u8> {
    let app = engine_adapter_server::transport::router(server.clone());
    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/wmp")
                .header("content-type", "application/json")
                .header("authorization", "Bearer ws-test-token")
                .body(Body::from(body.to_owned()))
                .expect("build request"),
        )
        .await
        .expect("serve");
    axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .expect("read body")
        .to_vec()
}

#[tokio::test(flavor = "multi_thread")]
async fn the_engines_notifications_reach_the_websocket_client() {
    let server = test_server();
    let mut ws = ws_connect(server.clone()).await;

    // The session, created over the WebSocket itself: the create reply
    // mints it, and the connection carries it from there.
    use futures_util::SinkExt;
    ws.send(tokio_tungstenite::tungstenite::Message::Text(
        r#"{"jsonrpc":"2.0","id":"ws-1","method":"wmp.session.create","params":{"wmp":{"version":"0.1"},"security":{"mode":"tls"}}}"#
            .to_owned(),
    ))
    .await
    .expect("send");
    let reply: serde_json::Value =
        serde_json::from_str(&next_text(&mut ws).await).expect("parse the create reply");
    let session = reply
        .pointer("/result/wmp/session_id")
        .and_then(serde_json::Value::as_str)
        .expect("the create minted a session")
        .to_owned();

    // The engine's notification through the peer itself — the full chain
    // the flows ride: the outbox transport logs it and broadcasts it to
    // the live subscribers, this connection among them.
    server
        .peer
        .notify(
            &wmp_core::context::RequestContext::default(),
            "wmp.flow.progress",
            &serde_json::json!({
                "wmp": { "session_id": session, "version": "0.1" },
                "flow_id": "flow-1",
                "step": "parsing_offer",
            }),
        )
        .expect("the notification is sent");

    // The notification arrives on the SAME connection, as its own text
    // frame (§3.2: one JSON-RPC message per frame) — the client opened no
    // `GET /wmp/events` stream to receive it.
    let notification: serde_json::Value =
        serde_json::from_str(&next_text(&mut ws).await).expect("parse the notification");
    assert_eq!(
        notification
            .get("method")
            .and_then(serde_json::Value::as_str),
        Some("wmp.flow.progress"),
        "the engine's notification, not a reply: {notification}"
    );
    assert_eq!(
        notification.pointer("/params/wmp/session_id"),
        Some(&serde_json::json!(session)),
        "the notification names the session: {notification}"
    );
    assert_eq!(
        notification.pointer("/params/step"),
        Some(&serde_json::json!("parsing_offer")),
        "the notification carries the flow's step: {notification}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_session_started_on_the_https_binding_is_carried_once_the_socket_names_it() {
    let server = test_server();

    // The session, created over the HTTPS binding (§7.2: a session
    // started on one transport MAY be migrated to another).
    let body = post_wmp(
        &server,
        r#"{"jsonrpc":"2.0","id":"req-1","method":"wmp.session.create","params":{"wmp":{"version":"0.1"},"security":{"mode":"tls"}}}"#,
    )
    .await;
    let create: serde_json::Value = serde_json::from_slice(&body).expect("parse the create reply");
    let session = create
        .pointer("/result/wmp/session_id")
        .and_then(serde_json::Value::as_str)
        .expect("the create minted a session")
        .to_owned();

    // The client connects over WebSocket and names the migrated session —
    // the frame that names it is what the connection carries it from.
    let mut ws = ws_connect(server.clone()).await;
    use futures_util::SinkExt;
    ws.send(tokio_tungstenite::tungstenite::Message::Text(
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": "ws-poll",
            "method": "wmp.message.poll",
            "params": {
                "wmp": { "session_id": session, "version": "0.1" },
                "since": "",
                "limit": 50,
            }
        })
        .to_string(),
    ))
    .await
    .expect("send");
    let poll: serde_json::Value =
        serde_json::from_str(&next_text(&mut ws).await).expect("parse the poll reply");
    assert_eq!(
        poll.get("id").and_then(serde_json::Value::as_str),
        Some("ws-poll"),
        "the poll answered a frame: {poll}"
    );

    // The engine's notification for the named session arrives on the
    // socket.
    server
        .peer
        .notify(
            &wmp_core::context::RequestContext::default(),
            "wmp.flow.progress",
            &serde_json::json!({
                "wmp": { "session_id": session, "version": "0.1" },
                "flow_id": "flow-1",
                "step": "offer_parsed",
            }),
        )
        .expect("the notification is sent");
    let notification: serde_json::Value =
        serde_json::from_str(&next_text(&mut ws).await).expect("parse the notification");
    assert_eq!(
        notification
            .get("method")
            .and_then(serde_json::Value::as_str),
        Some("wmp.flow.progress"),
        "the migrated session's notification reached the socket: {notification}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_foreign_principal_cannot_migrate_or_subscribe_to_a_session() {
    let server = test_server();
    let body = post_wmp(
        &server,
        r#"{"jsonrpc":"2.0","id":"req-owner","method":"wmp.session.create","params":{"wmp":{"version":"0.1"},"security":{"mode":"tls"}}}"#,
    )
    .await;
    let create: serde_json::Value = serde_json::from_slice(&body).expect("parse the create reply");
    let session = create
        .pointer("/result/wmp/session_id")
        .and_then(serde_json::Value::as_str)
        .expect("the create minted a session")
        .to_owned();

    let mut ws = ws_connect_as(server.clone(), "another-principal").await;
    use futures_util::SinkExt;
    ws.send(tokio_tungstenite::tungstenite::Message::Text(
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": "foreign-poll",
            "method": "wmp.message.poll",
            "params": {
                "wmp": { "session_id": session, "version": "0.1" },
                "since": "",
                "limit": 50,
            }
        })
        .to_string(),
    ))
    .await
    .expect("send");
    let refusal: serde_json::Value =
        serde_json::from_str(&next_text(&mut ws).await).expect("parse refusal");
    assert_eq!(
        refusal.pointer("/error/code"),
        Some(&serde_json::json!(-31000)),
        "foreign and unknown sessions are indistinguishable: {refusal}"
    );
    assert_eq!(
        server
            .outbox
            .subscriber_count(&session)
            .expect("subscriber count"),
        0,
        "the refused frame installed no subscription before dispatch"
    );

    server
        .peer
        .notify(
            &wmp_core::context::RequestContext::default(),
            "wmp.flow.progress",
            &serde_json::json!({
                "wmp": { "session_id": session, "version": "0.1" },
                "flow_id": "flow-secret",
                "step": "offer_parsed",
            }),
        )
        .expect("the notification is sent");
    use futures_util::StreamExt;
    assert!(
        tokio::time::timeout(Duration::from_millis(100), ws.next())
            .await
            .is_err(),
        "the foreign socket received no session event"
    );
}
