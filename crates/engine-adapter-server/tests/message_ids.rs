//! The delivery message id's two arms (issue #232): the params' own id
//! is honoured when carried, and the derived id cannot collide — RFC
//! 4122 §4.4's v4 shape, where the millisecond clock it used to be
//! handed two same-millisecond deliveries the same id (one mailbox
//! entry, one SSE push id, one ack for two messages).
//!
//! The id is observed where every consumer reads it: `wmp_message_id`,
//! the member both the SSE push and the mailbox entry carry.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use engine_adapter_server::{config::Config, EngineServer};
use tower::ServiceExt;

fn test_server() -> std::sync::Arc<EngineServer> {
    std::sync::Arc::new(EngineServer::new(Config {
        // The explicit no-AS dev mode (#281): this suite rides
        // raw bearers as distinct principals.
        dev_no_as_trust_raw_bearer: true,
        listen_addr: "127.0.0.1:0".to_owned(),
        ..Config::default()
    }))
}

async fn post_wmp(server: &std::sync::Arc<EngineServer>, body: String) -> (StatusCode, Vec<u8>) {
    let app = engine_adapter_server::transport::router(server.clone());
    let request = Request::builder()
        .method("POST")
        .uri("/wmp")
        .header("content-type", "application/json")
        .header("authorization", "Bearer test-token")
        .body(Body::from(body))
        .expect("build request");
    let response = app.oneshot(request).await.expect("serve");
    let status = response.status();
    let body = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .expect("read body")
        .to_vec();
    (status, body)
}

/// Creates a session and answers its id.
async fn create_session(server: &std::sync::Arc<EngineServer>) -> String {
    let (status, body) = post_wmp(
        server,
        r#"{"jsonrpc":"2.0","id":"req-1","method":"wmp.session.create","params":{"wmp":{"version":"0.1"},"capabilities_offered":{"messaging":{}},"security":{"mode":"tls"}}}"#.to_owned(),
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

/// Delivers one message to the session, answering the HTTP status.
async fn deliver(
    server: &std::sync::Arc<EngineServer>,
    session: &str,
    message_id: Option<&str>,
) -> StatusCode {
    let mut params = serde_json::json!({
        "wmp": { "version": "0.1", "session_id": session },
        "to": [session],
        "content_type": "text/plain",
        "body": { "text": "hello" }
    });
    if let Some(id) = message_id {
        params["message_id"] = serde_json::Value::String(id.to_owned());
    }
    let (status, _) = post_wmp(
        server,
        serde_json::json!({
            "jsonrpc": "2.0",
            "method": "wmp.message.deliver",
            "params": params,
        })
        .to_string(),
    )
    .await;
    status
}

/// The `wmp_message_id`s the session's mailbox holds, oldest first.
async fn polled_ids(server: &std::sync::Arc<EngineServer>, session: &str) -> Vec<String> {
    let (status, body) = post_wmp(
        server,
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": "req-poll",
            "method": "wmp.message.poll",
            "params": { "wmp": { "version": "0.1", "session_id": session } }
        })
        .to_string(),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "the poll answers: {}",
        String::from_utf8_lossy(&body)
    );
    let response: serde_json::Value = serde_json::from_slice(&body).expect("parse");
    response
        .pointer("/result/messages")
        .and_then(serde_json::Value::as_array)
        .expect("the poll answers messages")
        .iter()
        .map(|message| {
            message
                .get("wmp_message_id")
                .and_then(serde_json::Value::as_str)
                .expect("each envelope carries its id")
                .to_owned()
        })
        .collect()
}

/// The params' own id is honoured verbatim (issue #232's doc-vs-code
/// arm): the deliver's `message_id` is the sender's dedupe key — the
/// mailbox entry, the SSE push and the ack all answer it, never a
/// derivation over it.
#[tokio::test(flavor = "multi_thread")]
async fn a_deliver_honours_the_params_own_message_id() {
    let server = test_server();
    let session = create_session(&server).await;

    let status = deliver(&server, &session, Some("sender-id-1")).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "the deliver notification");

    let ids = polled_ids(&server, &session).await;
    assert_eq!(
        ids,
        vec!["sender-id-1".to_owned()],
        "the carried id rides the delivery, not a derivation"
    );
}

/// The derived id is collision-free (issue #232's clock arm): two
/// deliveries the millisecond clock could not tell apart answer two
/// distinct ids, and each is a v4 — RFC 4122 §4.4's shape: version
/// nibble 4, variant bits 10 — never the bare clock reading the old
/// derivation answered.
#[tokio::test(flavor = "multi_thread")]
async fn derived_message_ids_do_not_collide() {
    let server = test_server();
    let session = create_session(&server).await;

    // One with the member absent, one carrying it EMPTY — both are
    // "no id carried", and both derive.
    let status = deliver(&server, &session, None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let status = deliver(&server, &session, Some("")).await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    let ids = polled_ids(&server, &session).await;
    assert_eq!(ids.len(), 2, "two deliveries, two entries");
    assert_ne!(
        ids[0], ids[1],
        "same-millisecond deliveries must not share an id"
    );
    for id in &ids {
        let rest = id
            .strip_prefix("msg-")
            .unwrap_or_else(|| panic!("the derived id keeps the msg- family: {id}"));
        let groups: Vec<&str> = rest.split('-').collect();
        assert_eq!(
            groups.len(),
            5,
            "the derived id is a uuid v4's group shape (RFC 4122 §4.4): {id}"
        );
        assert_eq!(groups[0].len(), 8, "RFC 4122 §4.4's fields: {id}");
        assert_eq!(groups[1].len(), 4, "RFC 4122 §4.4's fields: {id}");
        assert_eq!(groups[2].len(), 4, "RFC 4122 §4.4's fields: {id}");
        assert_eq!(groups[3].len(), 4, "RFC 4122 §4.4's fields: {id}");
        assert_eq!(groups[4].len(), 12, "RFC 4122 §4.4's fields: {id}");
        // RFC 4122's layout: `xxxxxxxx-xxxx-Mxxx-Nxxx-xxxxxxxxxxxx` —
        // M is the version nibble, N the variant.
        let version = groups[2]
            .chars()
            .next()
            .and_then(|c| c.to_digit(16))
            .unwrap_or_else(|| panic!("the version nibble: {id}"));
        assert_eq!(version, 4, "the v4 version nibble (RFC 4122 §4.4): {id}");
        let variant = groups[3]
            .chars()
            .next()
            .and_then(|c| c.to_digit(16))
            .unwrap_or_else(|| panic!("the variant nibble: {id}"));
        assert!(
            (8..=0xb).contains(&variant),
            "the variant bits are 10 (RFC 4122 §4.4): {id}"
        );
    }
}
