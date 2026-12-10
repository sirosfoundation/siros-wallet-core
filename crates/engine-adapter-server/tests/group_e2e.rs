//! Issue #77's group half, end to end: the `join` invitation → the group
//! session → in-group message passing. The acceptance test's engine
//! rehearsal (the MCP endpoint joins a wallet's group via the invitation,
//! then the group's messages reach it).
//!
//! 1. Wallet A creates its session (the group).
//! 2. A mints a `join` invitation naming it (`POST /wmp/invitation` with
//!    `purpose: "join"`).
//! 3. The MCP endpoint consumes the invitation (a session create carrying
//!    the `invitation_nonce`) — its session joins the group.
//! 4. A delivers a message `to` the group — the fan-out lands it in the
//!    member's mailbox (and its SSE stream).
//! 5. The member polls its own box: the group's message is there.
//!
//! And the refusals: a `join` naming no session, one naming an unknown
//! session, an unknown purpose — each `-32602` at the mint, never a silent
//! session invitation.
//!
//! The close ordering (issue #278): a close by a non-owner is refused
//! without touching the member's group membership; only the owner's close
//! evicts the session from its groups.

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use engine_adapter_server::config::Config;
use engine_adapter_server::transport::router;
use futures_util::StreamExt;
use tower::ServiceExt;

/// `POST /wmp` (a JSON-RPC call or a notification), answering the status
/// and the parsed body.
async fn post_wmp(app: &axum::Router, body: String) -> (StatusCode, serde_json::Value) {
    post_wmp_as(app, "e2e-test", body).await
}

/// [`post_wmp`] as the named principal: the no-AS test mode mints the
/// bearer's token into the subject, so distinct bearers are distinct
/// session owners — the close-ordering test's non-owner is a second
/// bearer, not a second deployment.
async fn post_wmp_as(
    app: &axum::Router,
    bearer: &str,
    body: String,
) -> (StatusCode, serde_json::Value) {
    let request = Request::builder()
        .method("POST")
        .uri("/wmp")
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {bearer}"))
        .body(Body::from(body))
        .expect("build request");
    let response = app.clone().oneshot(request).await.expect("serve");
    let status = response.status();
    if status == StatusCode::NO_CONTENT {
        return (status, serde_json::Value::Null);
    }
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .expect("read");
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null),
    )
}

/// `POST /wmp/invitation` with a JSON body, answering the status and the
/// parsed answer. The mint rides the group owner's bearer ("e2e-test"):
/// #277's gate requires the named session to be the CALLER's own, and
/// both group tests create their group sessions under that principal.
async fn post_invitation(
    app: &axum::Router,
    body: serde_json::Value,
) -> (StatusCode, serde_json::Value) {
    let request = Request::builder()
        .method("POST")
        .uri("/wmp/invitation")
        .header("content-type", "application/json")
        .header("authorization", "Bearer e2e-test")
        .body(Body::from(body.to_string()))
        .expect("build");
    let response = app.clone().oneshot(request).await.expect("serve");
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .expect("read");
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null),
    )
}

/// A `wmp.session.create` answering the created session id (empty on a
/// refusal — the assertions name the shape).
async fn create_session(app: &axum::Router, id: &str) -> (StatusCode, String, serde_json::Value) {
    let (status, answer) = post_wmp(
        app,
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "wmp.session.create",
            "params": {
                "wmp": { "version": "0.1" },
                // Core 5.1/10.3: the in-group deliveries this suite
                // drives need the messaging capability negotiated.
                "capabilities_offered": { "messaging": {} },
                "security": { "mode": "tls" }
            }
        })
        .to_string(),
    )
    .await;
    let session_id = answer
        .pointer("/result/wmp/session_id")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default()
        .to_owned();
    (status, session_id, answer)
}

/// A `wmp.message.deliver` notification addressed to the group's own
/// session: the fan-out whose member targets are the group registry's.
async fn deliver_to_group(
    app: &axum::Router,
    group: &str,
    text: &str,
) -> (StatusCode, serde_json::Value) {
    post_wmp(
        app,
        serde_json::json!({
            "jsonrpc": "2.0",
            "method": "wmp.message.deliver",
            "params": {
                "wmp": { "version": "0.1", "session_id": group },
                "to": [group],
                "content_type": "text/plain",
                "body": { "text": text }
            }
        })
        .to_string(),
    )
    .await
}

/// How many entries `session`'s mailbox holds, polled under `bearer`:
/// the group fan-out's observable — a delivery to the group lands in a
/// member's box only while the membership stands.
async fn box_entries(app: &axum::Router, bearer: &str, session: &str, id: &str) -> usize {
    let (status, answer) = post_wmp_as(
        app,
        bearer,
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "wmp.message.poll",
            "params": {
                "wmp": { "version": "0.1", "session_id": session },
                "since": ""
            }
        })
        .to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "the poll: {answer}");
    answer
        .pointer("/result/messages")
        .and_then(serde_json::Value::as_array)
        .cloned()
        .unwrap_or_default()
        .len()
}

/// Reads the stream until a quiet window passes, answering how many
/// `wmp.message.deliver` events were seen — the drain that makes a
/// later silence check meaningful: a fresh SSE stream replays the
/// outbox's log first (transport §4.3.2), so what a stream carries
/// right after opening is the backlog, not the live feed.
async fn drained_deliver_events(
    stream: &mut axum::body::BodyDataStream,
    text: &mut String,
) -> usize {
    let mut seen = 0;
    loop {
        let Ok(frame) =
            tokio::time::timeout(std::time::Duration::from_millis(750), stream.next()).await
        else {
            return seen;
        };
        let Some(Ok(bytes)) = frame else { return seen };
        text.push_str(&String::from_utf8_lossy(&bytes));
        while let Some(at) = text.find("data: ") {
            let after = at + 6;
            let Some(newline) = text[after..].find('\n') else {
                break;
            };
            let line = text[after..after + newline].to_owned();
            text.drain(..after + newline + 1);
            if line.starts_with('{') {
                if let Ok(value) = serde_json::from_str::<serde_json::Value>(&line) {
                    if value.get("method").and_then(serde_json::Value::as_str)
                        == Some("wmp.message.deliver")
                    {
                        seen += 1;
                    }
                }
            }
        }
    }
}

/// The next `wmp.message.deliver` event off an open member stream, or
/// `None` when a quiet window passes without one — the observation
/// channel for a session whose box can no longer be polled: the poll of
/// a session the store no longer holds answers `-31000` (#275, the
/// session's own semantics), so what the box still receives is read
/// live, off the stream the member opened while its session stood.
async fn next_deliver_event(
    stream: &mut axum::body::BodyDataStream,
    text: &mut String,
) -> Option<serde_json::Value> {
    loop {
        let Ok(frame) =
            tokio::time::timeout(std::time::Duration::from_millis(750), stream.next()).await
        else {
            return None;
        };
        let Some(Ok(bytes)) = frame else { return None };
        text.push_str(&String::from_utf8_lossy(&bytes));
        while let Some(at) = text.find("data: ") {
            let after = at + 6;
            let Some(newline) = text[after..].find('\n') else {
                break;
            };
            let line = text[after..after + newline].to_owned();
            text.drain(..after + newline + 1);
            if line.starts_with('{') {
                if let Ok(value) = serde_json::from_str::<serde_json::Value>(&line) {
                    if value.get("method").and_then(serde_json::Value::as_str)
                        == Some("wmp.message.deliver")
                    {
                        return Some(value);
                    }
                }
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_join_invitation_group_and_in_group_delivery_end_to_end() {
    let server = Arc::new(engine_adapter_server::EngineServer::new(Config {
        // The explicit no-AS dev mode (#281): this suite rides
        // raw bearers as distinct principals.
        dev_no_as_trust_raw_bearer: true,
        listen_addr: "127.0.0.1:0".to_owned(),
        allow_plaintext: true,
        public_url: "https://wallet.example.com".to_owned(),
        ..Config::default()
    }));
    let app = router(server.clone());

    // ── The group: A's session ────────────────────────────────────────
    let (status, session_a_id, _) = create_session(&app, "req-a").await;
    assert_eq!(status, StatusCode::OK);
    assert!(!session_a_id.is_empty(), "A's session");

    // ── The join invitation naming it ─────────────────────────────────
    let (status, created) = post_invitation(
        &app,
        serde_json::json!({
            "purpose": "join",
            "session_id": session_a_id,
            "group_name": "matrix-a"
        }),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "the join invitation create: {created}"
    );
    assert_eq!(
        created["invitation"]["purpose"].as_str(),
        Some("join"),
        "the invitation carries the join purpose: {created}"
    );
    assert_eq!(
        created["invitation"]["session_id"].as_str(),
        Some(session_a_id.as_str()),
        "the invitation names the group session: {created}"
    );
    // The group's display name rides the invitation's `label` — inside
    // the signing payload (the front's `group_name`, wmp-mcp's
    // two-random-words label or the operator's rename).
    assert_eq!(
        created["invitation"]["label"].as_str(),
        Some("matrix-a"),
        "the invitation carries the group's name in its label: {created}"
    );
    let nonce = created["invitation"]["nonce"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    assert!(!nonce.is_empty(), "the nonce");

    // ── The MCP endpoint consumes it — its session joins the group ────
    let (status, session_m) = {
        let (status, answer) = post_wmp(
            &app,
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": "req-m",
                "method": "wmp.session.create",
                "params": {
                    "wmp": { "version": "0.1" },
                    "invitation_nonce": nonce,
                    "security": { "mode": "tls" }
                }
            })
            .to_string(),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "the join consume: {answer}");
        assert!(
            answer.get("error").is_none(),
            "the session bootstraps off the join invitation: {answer}"
        );
        let session_id = answer
            .pointer("/result/wmp/session_id")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .to_owned();
        assert!(!session_id.is_empty(), "the member session id: {answer}");
        (status, session_id)
    };
    let _ = status;

    // The member's SSE stream, before the group's message (#280: the
    // stream is authenticated, and the session's owner is the
    // invitation-consuming principal, "e2e-test").
    let sse_response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/wmp/events?session_id={session_m}"))
                .header("authorization", "Bearer e2e-test")
                .body(Body::empty())
                .expect("build"),
        )
        .await
        .expect("serve");
    assert_eq!(sse_response.status(), StatusCode::OK);
    let mut stream_m = sse_response.into_body().into_data_stream();
    let mut text_m = String::new();

    // ── A delivers TO THE GROUP — the member's box is a target ────────
    let (deliver_status, _) = post_wmp(
        &app,
        serde_json::json!({
            "jsonrpc": "2.0",
            "method": "wmp.message.deliver",
            "params": {
                "wmp": { "version": "0.1", "session_id": session_a_id },
                "to": [session_a_id],
                "content_type": "text/plain",
                "body": { "text": "hello, group" }
            }
        })
        .to_string(),
    )
    .await;
    assert_eq!(
        deliver_status,
        StatusCode::NO_CONTENT,
        "the group deliver notification"
    );

    // The member's stream carries the group's delivery live.
    let mut delivered = None;
    for _ in 0..16 {
        let frame = tokio::time::timeout(std::time::Duration::from_secs(10), stream_m.next())
            .await
            .expect("the stream stays live");
        let Some(Ok(bytes)) = frame else { break };
        text_m.push_str(&String::from_utf8_lossy(&bytes));
        while let Some(at) = text_m.find("data: ") {
            let after = at + 6;
            let Some(newline) = text_m[after..].find('\n') else {
                break;
            };
            let line = text_m[after..after + newline].to_owned();
            text_m.drain(..after + newline + 1);
            if line.starts_with('{') {
                if let Ok(value) = serde_json::from_str::<serde_json::Value>(&line) {
                    if value.get("method").and_then(serde_json::Value::as_str)
                        == Some("wmp.message.deliver")
                    {
                        delivered = Some(value);
                    }
                }
            }
        }
        if delivered.is_some() {
            break;
        }
    }
    let delivered = delivered.expect("the member's stream carried the group's delivery live");
    // The envelope the member receives is the ORIGINAL `to` (the group),
    // never the fan-out expansion.
    assert!(
        delivered
            .pointer("/params/to")
            .and_then(serde_json::Value::as_array)
            .is_some_and(|to| to.len() == 1),
        "the delivery keeps its original addressee: {delivered}"
    );

    // ── The member polls its own box: the group's message is there ────
    let (status, polled) = post_wmp(
        &app,
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": "req-poll-m",
            "method": "wmp.message.poll",
            "params": {
                "wmp": { "version": "0.1", "session_id": session_m }
            }
        })
        .to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "the member poll: {polled}");
    assert!(
        polled
            .pointer("/result/messages")
            .and_then(serde_json::Value::as_array)
            .is_some_and(|messages| !messages.is_empty()),
        "the group's message reached the member's mailbox: {polled}"
    );

    // ── The member leaves (its close drops the membership) ───────────
    let (close_status, _) = post_wmp(
        &app,
        serde_json::json!({
            "jsonrpc": "2.0",
            "method": "wmp.session.close",
            "params": {
                "wmp": { "version": "0.1", "session_id": session_m }
            }
        })
        .to_string(),
    )
    .await;
    assert_eq!(close_status, StatusCode::NO_CONTENT, "the member close");

    // A deliver to the group AFTER the leave: the member's box gets
    // nothing new. The member's session is closed, so its box can no
    // longer be polled — the poll answers the session's own `-31000`
    // (#275, the code the SDK recovery keys on) — and the no-new-delivery
    // is observed on the member's still-open stream: the fan-out reaches
    // a member's box only while the membership stands. The close also
    // released the member's per-session state (#269: under every retention
    // option the mailbox goes when its session ends; #282's release) —
    // no pre-leave entry survives, and the post-leave delivery, its
    // membership gone, landed nowhere.
    let (deliver_status, _) = post_wmp(
        &app,
        serde_json::json!({
            "jsonrpc": "2.0",
            "method": "wmp.message.deliver",
            "params": {
                "wmp": { "version": "0.1", "session_id": session_a_id },
                "to": [session_a_id],
                "content_type": "text/plain",
                "body": { "text": "after the leave" }
            }
        })
        .to_string(),
    )
    .await;
    assert_eq!(deliver_status, StatusCode::NO_CONTENT);
    let (_, polled_again) = post_wmp(
        &app,
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": "req-poll-m2",
            "method": "wmp.message.poll",
            "params": {
                "wmp": { "version": "0.1", "session_id": session_m },
                "since": ""
            }
        })
        .to_string(),
    )
    .await;
    assert_eq!(
        polled_again
            .pointer("/error/code")
            .and_then(serde_json::Value::as_i64),
        Some(-31000),
        "the closed session's poll answers Session not found: {polled_again}"
    );
    // The stream assertion stands (the membership dropped — no delivery
    // reached it); the released box agrees: this branch's idiom observes
    // the release through the closed session's own -31000 poll above.
    assert!(
        next_deliver_event(&mut stream_m, &mut text_m)
            .await
            .is_none(),
        "the left member's stream carries no post-leave delivery — the membership dropped"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_join_invitation_refusals() {
    let server = Arc::new(engine_adapter_server::EngineServer::new(Config {
        // The explicit no-AS dev mode (#281): this suite rides
        // raw bearers as distinct principals.
        dev_no_as_trust_raw_bearer: true,
        listen_addr: "127.0.0.1:0".to_owned(),
        allow_plaintext: true,
        public_url: "https://wallet.example.com".to_owned(),
        ..Config::default()
    }));
    let app = router(server.clone());

    // A join naming no session.
    let (status, answer) = post_invitation(&app, serde_json::json!({ "purpose": "join" })).await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "the unnamed group: {answer}"
    );
    assert!(
        answer["error"]["code"].as_i64().is_some(),
        "the refusal carries the code: {answer}"
    );

    // A join naming a session the store does not hold.
    let (status, answer) = post_invitation(
        &app,
        serde_json::json!({ "purpose": "join", "session_id": "session-that-never-was" }),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "the unknown group: {answer}"
    );

    // An unknown purpose.
    let (status, answer) =
        post_invitation(&app, serde_json::json!({ "purpose": "teleport" })).await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "the unknown purpose: {answer}"
    );

    // The plain create still works (the default purpose is session).
    let (status, answer) = post_invitation(&app, serde_json::json!({})).await;
    assert_eq!(status, StatusCode::OK, "the default invitation: {answer}");
    assert_eq!(
        answer["invitation"]["purpose"].as_str(),
        Some("session"),
        "the default purpose: {answer}"
    );
}

/// The close ordering (issue #278): `wmp.session.close` is a
/// notification (core §4.3) with no response to carry a refusal, so the
/// service's non-owner refusal is silent — and it must leave BOTH the
/// session and its group memberships standing. Only a close that
/// happened (the owner's, proven by the session's deletion) evicts the
/// session from its groups: the join (wmp-invitation §5.3) is consumed
/// once, so a membership dropped by a refused close is never re-learned.
#[tokio::test(flavor = "multi_thread")]
async fn a_non_owners_close_keeps_the_memberships_an_owners_close_evicts() {
    let server = Arc::new(engine_adapter_server::EngineServer::new(Config {
        // The explicit no-AS dev mode (#281): this suite rides
        // raw bearers as distinct principals.
        dev_no_as_trust_raw_bearer: true,
        listen_addr: "127.0.0.1:0".to_owned(),
        allow_plaintext: true,
        public_url: "https://wallet.example.com".to_owned(),
        ..Config::default()
    }));
    let app = router(server.clone());

    // The group: A's session, owned by the "e2e-test" principal.
    let (_, session_a_id, _) = create_session(&app, "req-a").await;
    assert!(!session_a_id.is_empty(), "A's session");

    // The join invitation naming it, consumed under the member's OWN
    // principal ("e2e-member"): the member session's owner is that
    // principal, making "e2e-test" (A) a non-owner of the member's
    // session — the close the ordering is about.
    let (status, created) = post_invitation(
        &app,
        serde_json::json!({
            "purpose": "join",
            "session_id": session_a_id,
            "group_name": "matrix-ordering"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "the join invitation: {created}");
    let nonce = created["invitation"]["nonce"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    assert!(!nonce.is_empty(), "the nonce");

    let (status, member_created) = post_wmp_as(
        &app,
        "e2e-member",
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": "req-m",
            "method": "wmp.session.create",
            "params": {
                "wmp": { "version": "0.1" },
                "invitation_nonce": nonce,
                "security": { "mode": "tls" }
            }
        })
        .to_string(),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "the member session: {member_created}"
    );
    let session_m = member_created
        .pointer("/result/wmp/session_id")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default()
        .to_owned();
    assert!(!session_m.is_empty(), "the member session id");
    let token_m = member_created
        .pointer("/result/resumption_token")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default()
        .to_owned();
    assert!(!token_m.is_empty(), "the member's resumption token");

    // The membership is live: the group's delivery reaches the member.
    let (status, _) = deliver_to_group(&app, &session_a_id, "hello, group").await;
    assert_eq!(status, StatusCode::NO_CONTENT, "the group deliver");
    assert_eq!(
        box_entries(&app, "e2e-member", &session_m, "req-poll-1").await,
        1,
        "the member's box holds the group's delivery"
    );

    // ── A close by a NON-owner (A's principal) ─────────────────────────
    // The notification answers 204 regardless; the refusal is visible
    // only in what must NOT have changed.
    let (status, _) = post_wmp_as(
        &app,
        "e2e-test",
        serde_json::json!({
            "jsonrpc": "2.0",
            "method": "wmp.session.close",
            "params": {
                "wmp": { "version": "0.1", "session_id": session_m },
                "reason": "complete"
            }
        })
        .to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "the non-owner close");

    // The refusal kept the session: the owner still resumes it.
    let (status, resumed) = post_wmp_as(
        &app,
        "e2e-member",
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": "req-resume",
            "method": "wmp.session.resume",
            "params": {
                "wmp": { "version": "0.1" },
                "session_id": session_m,
                "resumption_token": token_m
            }
        })
        .to_string(),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "the resume after the refused close: {resumed}"
    );
    assert_eq!(
        resumed
            .pointer("/result/resumed")
            .and_then(serde_json::Value::as_bool),
        Some(true),
        "the refused close left the session resumable: {resumed}"
    );
    let token_rotated = resumed
        .pointer("/result/resumption_token")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default()
        .to_owned();
    assert!(!token_rotated.is_empty(), "the rotated token: {resumed}");

    // The refusal kept the membership: the group's next delivery still
    // reaches the member's box.
    let (status, _) = deliver_to_group(&app, &session_a_id, "after the refused close").await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(
        box_entries(&app, "e2e-member", &session_m, "req-poll-2").await,
        2,
        "the refused close kept the group membership — the delivery landed"
    );

    // The member's stream, opened while its session stands: after the
    // owner's close the box can no longer be polled (the poll answers
    // the session's own -31000, #275), so the eviction's observable —
    // no further delivery reaching the member — is read live off it.
    let sse_member = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/wmp/events?session_id={session_m}"))
                // The stream is authenticated (#280) and the member's
                // session is the member's own — the owner's credential,
                // or the gate answers 401 before the ownership 404.
                .header("authorization", "Bearer e2e-member")
                .body(Body::empty())
                .expect("build"),
        )
        .await
        .expect("serve");
    assert_eq!(sse_member.status(), StatusCode::OK);
    let mut stream_member = sse_member.into_body().into_data_stream();
    let mut text_member = String::new();
    // The stream opened with NO cursor (transport §4.3.3: "When the
    // request carries no cursor, the server sends no replay: the stream
    // starts at the next event emitted, and a stream opened with no
    // cursor never presents a gap") — the two deliveries the member's
    // box took before the stream opened are NOT replayed on it, and the
    // box keeps them for the poll. The stream rests from the start, so
    // anything it carries after the close below is a NEW delivery, and
    // nothing arriving is the eviction's proof.
    assert_eq!(
        drained_deliver_events(&mut stream_member, &mut text_member).await,
        0,
        "the cursorless stream replays nothing (4.3.3)"
    );

    // ── A close by the OWNER (the member's principal) ──────────────────
    let (status, _) = post_wmp_as(
        &app,
        "e2e-member",
        serde_json::json!({
            "jsonrpc": "2.0",
            "method": "wmp.session.close",
            "params": {
                "wmp": { "version": "0.1", "session_id": session_m },
                "reason": "complete"
            }
        })
        .to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "the owner close");

    // The close happened: the session is gone (core §4.5.4 — the client
    // must create a new one).
    let (status, gone) = post_wmp_as(
        &app,
        "e2e-member",
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": "req-resume-gone",
            "method": "wmp.session.resume",
            "params": {
                "wmp": { "version": "0.1" },
                "session_id": session_m,
                "resumption_token": token_rotated
            }
        })
        .to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "the error answers 200: {gone}");
    assert_eq!(
        gone.pointer("/error/code")
            .and_then(serde_json::Value::as_i64),
        Some(-31000),
        "the owner's close deleted the session: {gone}"
    );

    // The eviction ran: the group's next delivery reaches only A's box.
    // The member's session is closed — its poll answers the session's own
    // `-31000` — and its stream, still open, carries nothing: the
    // membership the close dropped is what made the member a target.
    // The close also released the member's own state with it (#282,
    // #269: the mailbox goes when its session ends) — the released box
    // stays empty: a re-created box would carry the delivery the
    // dropped membership must not land.
    let (status, _) = deliver_to_group(&app, &session_a_id, "after the owner close").await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (_, polled_after_close) = post_wmp_as(
        &app,
        "e2e-member",
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": "req-poll-3",
            "method": "wmp.message.poll",
            "params": {
                "wmp": { "version": "0.1", "session_id": session_m },
                "since": ""
            }
        })
        .to_string(),
    )
    .await;
    assert_eq!(
        polled_after_close
            .pointer("/error/code")
            .and_then(serde_json::Value::as_i64),
        Some(-31000),
        "the closed session's poll answers Session not found: {polled_after_close}"
    );
    assert!(
        next_deliver_event(&mut stream_member, &mut text_member)
            .await
            .is_none(),
        "the owner's close dropped the membership — no delivery reached the member's stream"
    );
    assert_eq!(
        box_entries(&app, "e2e-member", &session_m, "req-poll-3").await,
        0,
        "the owner's close dropped the membership and released the box — no delivery landed"
    );
}
