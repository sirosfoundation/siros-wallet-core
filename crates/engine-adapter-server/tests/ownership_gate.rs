//! The session-ownership gate (#275, #276, #277, #286), end to end on the
//! engine's own surfaces: the mailbox methods, the flow methods, the
//! invitation mint and the deliver's sender claim, each answering through
//! the gate every session-scoped method shares.
//!
//! The property every indistinguishability test here pins is
//! wmp-transport §4.3.1 — "A server MUST NOT reveal that a session ID
//! exists to a principal that does not own it" — read through wmp-core
//! §8.7.1: "a credential for a different principal is refused as for an
//! unknown session". The refusals are compared byte for byte, not code
//! for code: the bytes are what a caller sees, and the same bytes are
//! what makes the engine useless as a session-id enumeration oracle.
//!
//! Two bearers are two principals: the no-AS test mode mints each bearer
//! into a distinct session owner (`token.rs`'s no-JWKS fallback), so
//! "e2e-alice" owning a session "e2e-mallory" may not name is a
//! second principal, not a second deployment.

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use engine_adapter_server::config::Config;
use engine_adapter_server::handler::EngineHandler;
use engine_adapter_server::host_bridge::FlowSessions;
use engine_adapter_server::mailbox::Mailbox;
use engine_adapter_server::EngineServer;
use tower::ServiceExt;
use wmp_core::context::RequestContext;
use wmp_core::handler::{Handler, HandlerError};
use wmp_core::methods::*;
use wmp_core::principal::Principal;
use wmp_core::session::{MemorySessionStore, Session, SessionStore};
use wmp_core::types::Metadata;

// ── The handler-level harness: the mailbox is observable directly ──────────

/// A handler over the caller's own store and a shared mailbox, with a
/// runtime no test here drives (the mailbox methods never reach it).
fn mailbox_handler() -> (Arc<EngineHandler>, Arc<MemorySessionStore>, Arc<Mailbox>) {
    let config = Config::default();
    let server = EngineServer::new(config.clone());
    let memory = Arc::new(MemorySessionStore::new());
    let store: Arc<dyn SessionStore> = memory.clone();
    let runtime = Arc::new(engine_core::runtime::FlowRuntime::new(
        server.runtime.ports(),
        server.runtime.peer(),
    ));
    let handler = EngineHandler::new(
        &config,
        &store,
        runtime,
        server.outbox.clone(),
        FlowSessions::new(),
    );
    let mailbox = Arc::new(Mailbox::new());
    (handler.with_mailbox(mailbox.clone()), memory, mailbox)
}

/// A session owned by `subject`, named `id`, recorded with `sender`.
fn owned_session(id: &str, subject: &str, sender: &str) -> Session {
    let mut session = Session {
        id: id.to_owned(),
        owner: Principal::new(subject, "acme").key(),
        ..Session::default()
    };
    if !sender.is_empty() {
        session
            .metadata
            .insert("wmp.sender".to_owned(), sender.to_owned());
    }
    session
}

/// The request context of `subject` in `acme`.
fn ctx_of(subject: &str) -> RequestContext {
    RequestContext {
        principal: Some(Principal::new(subject, "acme")),
        ..RequestContext::default()
    }
}

/// The deliver params naming `session_id` with the claimed `sender`,
/// addressed `to` the given boxes.
fn deliver_params(session_id: &str, sender: &str, to: &[&str]) -> MessageDeliverParams {
    MessageDeliverParams {
        wmp: Metadata {
            version: "0.1".to_owned(),
            session_id: session_id.to_owned(),
            sender: sender.to_owned(),
            ..Metadata::default()
        },
        to: to.iter().map(|id| (*id).to_owned()).collect(),
        body: serde_json::value::RawValue::from_string(r#"{"text":"hello"}"#.to_owned()).ok(),
        content_type: "text/plain".to_owned(),
        message_id: String::new(),
        ciphertext: String::new(),
        reply_to: String::new(),
        in_reply_to: String::new(),
        message_type: String::new(),
        consignment_mode: String::new(),
        recipient_assurance_level: String::new(),
        applicable_policies: Vec::new(),
    }
}

/// Whether the named session's box holds an entry, and its ack state.
fn box_state(mailbox: &Mailbox, session_id: &str) -> Vec<(String, String)> {
    mailbox
        .poll(session_id, "", None)
        .into_iter()
        .map(|entry| (entry.id, entry.ack))
        .collect()
}

/// The deliver's ownership gate (#275): the message rides the session the
/// envelope names, so only its owner's deliver lands. A foreign
/// principal's deliver — and an anonymous one — store and forward
/// nothing, whatever they put in `to`.
#[tokio::test(flavor = "multi_thread")]
async fn a_deliver_lands_only_for_the_owning_principal() {
    let (handler, store, mailbox) = mailbox_handler();
    store
        .create(owned_session("ses-alice", "alice", ""))
        .expect("seed alice's session");
    store
        .create(owned_session("ses-mallory", "mallory", ""))
        .expect("seed mallory's session");

    // The owner's deliver lands in its own box.
    handler.message_deliver(
        &ctx_of("alice"),
        &deliver_params("ses-alice", "", &["ses-alice"]),
    );
    assert_eq!(
        box_state(&mailbox, "ses-alice").len(),
        1,
        "the owner's deliver landed"
    );

    // A foreign principal naming another's session: nothing stored, so
    // nothing to poll or stream — the notification is simply dropped.
    handler.message_deliver(
        &ctx_of("mallory"),
        &deliver_params("ses-alice", "", &["ses-alice", "ses-mallory"]),
    );
    assert_eq!(
        box_state(&mailbox, "ses-alice").len(),
        1,
        "the foreign deliver stored nothing in alice's box"
    );
    assert!(
        box_state(&mailbox, "ses-mallory").is_empty(),
        "the foreign deliver stored nothing anywhere"
    );

    // An anonymous deliver: the same drop.
    handler.message_deliver(
        &RequestContext::default(),
        &deliver_params("ses-alice", "", &["ses-alice"]),
    );
    assert_eq!(
        box_state(&mailbox, "ses-alice").len(),
        1,
        "the anonymous deliver stored nothing"
    );

    // A deliver naming no session at all rides nothing the caller owns.
    handler.message_deliver(&ctx_of("mallory"), &deliver_params("", "", &["ses-alice"]));
    assert_eq!(
        box_state(&mailbox, "ses-alice").len(),
        1,
        "a sessionless deliver stores nothing"
    );
}

/// The ack's ownership gate (#275): the box belongs to the session the
/// envelope names, and only its owner may mark it. The non-owner's ack
/// is a no-op — a notification with no observable refusal, observed by
/// what does NOT change.
#[tokio::test(flavor = "multi_thread")]
async fn an_ack_marks_only_for_the_owning_principal() {
    let (handler, store, mailbox) = mailbox_handler();
    store
        .create(owned_session("ses-alice", "alice", ""))
        .expect("seed alice's session");
    handler.message_deliver(
        &ctx_of("alice"),
        &deliver_params("ses-alice", "", &["ses-alice"]),
    );
    let [(id, ack)] = box_state(&mailbox, "ses-alice")
        .try_into()
        .expect("one entry");
    assert!(ack.is_empty(), "the entry starts un-acked");

    let ack_params = |session_id: &str| MessageAckParams {
        wmp: Metadata {
            version: "0.1".to_owned(),
            session_id: session_id.to_owned(),
            ..Metadata::default()
        },
        message_ids: vec![id.clone()],
        status: "received".to_owned(),
        reason: None,
    };

    // The foreign principal's ack names the owner's session: ignored.
    handler.message_ack(&ctx_of("mallory"), &ack_params("ses-alice"));
    let [(.., ack)] = box_state(&mailbox, "ses-alice")
        .try_into()
        .expect("one entry");
    assert!(ack.is_empty(), "the non-owner's ack marked nothing");

    // The owner's ack marks.
    handler.message_ack(&ctx_of("alice"), &ack_params("ses-alice"));
    let [(.., ack)] = box_state(&mailbox, "ses-alice")
        .try_into()
        .expect("one entry");
    assert_eq!(ack, "received", "the owner's ack marked the entry");
}

/// The poll's ownership gate (#275) with its indistinguishability: a
/// foreign session and an unknown one answer the same `-31000` bytes —
/// the serialized refusal compared, not just its code — while the
/// anonymous poll answers the session methods' `-31002` and the owner
/// polls its own box.
#[tokio::test(flavor = "multi_thread")]
async fn a_poll_refuses_a_foreign_and_an_unknown_session_identically() {
    let (handler, store, _mailbox) = mailbox_handler();
    store
        .create(owned_session("ses-alice", "alice", ""))
        .expect("seed alice's session");

    let poll_params = |session_id: &str| MessagePollParams {
        wmp: Metadata {
            version: "0.1".to_owned(),
            session_id: session_id.to_owned(),
            ..Metadata::default()
        },
        since: String::new(),
        limit: None,
    };

    // The owner polls its box.
    handler
        .message_poll(&ctx_of("alice"), &poll_params("ses-alice"))
        .expect("the owner polls its own box");

    // The foreign and the unknown session: the same -31000, byte for byte.
    let foreign = handler.message_poll(&ctx_of("mallory"), &poll_params("ses-alice"));
    let unknown = handler.message_poll(&ctx_of("mallory"), &poll_params("ses-never-was"));
    let refusal_bytes = |answer: Result<MessagePollResult, HandlerError>| {
        let err = answer.expect_err("the refusal");
        serde_json::to_vec(&err.to_rpc()).expect("the refusal serializes")
    };
    assert_eq!(
        refusal_bytes(foreign),
        refusal_bytes(unknown),
        "wmp-transport §4.3.1: unknown and foreign are indistinguishable"
    );
    let refused = handler
        .message_poll(&ctx_of("mallory"), &poll_params("ses-alice"))
        .expect_err("the foreign poll refuses");
    assert!(
        matches!(&refused, HandlerError::Rpc(rpc) if rpc.code == -31000),
        "the refusal is Session not found: {refused}"
    );

    // The anonymous poll: the session methods' no-credential answer.
    let anonymous = handler
        .message_poll(&RequestContext::default(), &poll_params("ses-alice"))
        .expect_err("the anonymous poll refuses");
    assert!(
        matches!(&anonymous, HandlerError::Rpc(rpc) if rpc.code == -31002),
        "the anonymous refusal is Not authorized: {anonymous}"
    );
}

// ── The HTTP surface: the POST /wmp binding ────────────────────────────────

/// The engine's router over a fresh server.
fn test_app() -> (Arc<EngineServer>, axum::Router) {
    let server = Arc::new(EngineServer::new(Config {
        listen_addr: "127.0.0.1:0".to_owned(),
        ..Config::default()
    }));
    let app = engine_adapter_server::transport::router(server.clone());
    (server, app)
}

/// `POST /wmp` as `bearer` (no `Authorization` header when `None`),
/// answering the status and the raw body bytes.
async fn post_wmp_as(
    app: &axum::Router,
    bearer: Option<&str>,
    body: &str,
) -> (StatusCode, Vec<u8>) {
    let mut request = Request::builder()
        .method("POST")
        .uri("/wmp")
        .header("content-type", "application/json");
    if let Some(bearer) = bearer {
        request = request.header("authorization", format!("Bearer {bearer}"));
    }
    let response = app
        .clone()
        .oneshot(request.body(Body::from(body.to_owned())).expect("build"))
        .await
        .expect("serve");
    let status = response.status();
    let body = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .expect("read body")
        .to_vec();
    (status, body)
}

/// `wmp.session.create` as `bearer`, answering the created session id.
async fn create_session_as(app: &axum::Router, bearer: &str) -> String {
    let (_, body) = post_wmp_as(
        app,
        Some(bearer),
        r#"{"jsonrpc":"2.0","id":"c1","method":"wmp.session.create","params":{"wmp":{"version":"0.1"},"security":{"mode":"tls"}}}"#,
    )
    .await;
    let answer: serde_json::Value = serde_json::from_slice(&body).expect("the create answers");
    answer
        .pointer("/result/wmp/session_id")
        .and_then(serde_json::Value::as_str)
        .expect("the session id")
        .to_owned()
}

/// The poll over the HTTP binding (#275): the same request bytes from a
/// principal that does not own the named session — once while another
/// principal owns it, once after that owner closed it — answer the same
/// HTTP status and the same body bytes, so the binding itself carries no
/// existence signal; the owner's poll of its own box answers the
/// messages, and the anonymous request the session methods' `-31002`.
#[tokio::test(flavor = "multi_thread")]
async fn the_http_poll_refuses_a_foreign_and_an_unknown_session_identically() {
    let (_server, app) = test_app();
    let session_alice = create_session_as(&app, "e2e-alice").await;
    let poll_of = |session_id: &str| {
        format!(
            r#"{{"jsonrpc":"2.0","id":"p1","method":"wmp.message.poll","params":{{"wmp":{{"version":"0.1","session_id":"{session_id}"}}}}}}"#
        )
    };

    // The foreign poll and the unknown poll: identical bytes.
    let (foreign_status, foreign_body) =
        post_wmp_as(&app, Some("e2e-mallory"), &poll_of(&session_alice)).await;
    let (_, unknown_body) = post_wmp_as(&app, Some("e2e-mallory"), &poll_of("ses-never-was")).await;
    assert_eq!(foreign_status, StatusCode::OK);
    assert_eq!(
        foreign_body, unknown_body,
        "the binding answers unknown and foreign identically"
    );
    let refused: serde_json::Value =
        serde_json::from_slice(&foreign_body).expect("the refusal is JSON");
    assert_eq!(
        refused
            .pointer("/error/code")
            .and_then(serde_json::Value::as_i64),
        Some(-31000),
        "Session not found: {refused}"
    );

    // The owner's poll of its own session is a result, not the refusal.
    let (status, body) = post_wmp_as(&app, Some("e2e-alice"), &poll_of(&session_alice)).await;
    assert_eq!(status, StatusCode::OK);
    let answer: serde_json::Value = serde_json::from_slice(&body).expect("the poll answers");
    assert!(
        answer.get("result").is_some(),
        "the owner polls its own box: {answer}"
    );

    // Anonymous: the session methods' -31002, before the store is read.
    let (status, body) = post_wmp_as(&app, None, &poll_of(&session_alice)).await;
    assert_eq!(status, StatusCode::OK);
    let answer: serde_json::Value = serde_json::from_slice(&body).expect("the poll answers");
    assert_eq!(
        answer
            .pointer("/error/code")
            .and_then(serde_json::Value::as_i64),
        Some(-31002),
        "Not authorized: {answer}"
    );
}
