//! The retention release paths (#282, #269): the state a session holds —
//! the mailbox box, the outbound log's session log, the group
//! memberships — releases when the session ends, whichever end it takes:
//! the expire hook the session service runs for an expired record (core
//! §4.5's `-31001` is the only answer a dead session gives), or the
//! close (core §4.3) that deleted it. The acknowledged-entry release
//! (#269's composed path — the spec's retention question is open, so
//! the engine's default keeps entries until the session ends) drops an
//! entry only at its own ack time. The no-session outbox log never
//! releases.

use std::sync::Arc;

use engine_adapter_server::config::Config;
use engine_adapter_server::handler::EngineHandler;
use engine_adapter_server::host_bridge::FlowSessions;
use engine_adapter_server::outbox::Outbox;
use engine_adapter_server::EngineServer;
use engine_core::runtime::FlowRuntime;
use wmp_core::context::RequestContext;
use wmp_core::handler::{Handler, HandlerError};
use wmp_core::methods::{
    MessageDeliverParams, SessionCloseParams, SessionCreateParams, SessionResumeParams,
    ACK_RECEIVED,
};
use wmp_core::principal::Principal;
use wmp_core::types::{Metadata, SecurityMode};

/// An engine handler on the server's own runtime and store, as the
/// server's constructor builds one (the `Handler` the peer dispatches
/// through) — with its outbox handed back for the assertions.
fn engine() -> (Arc<Outbox>, Arc<EngineHandler>) {
    let config = Config::default();
    let server = EngineServer::new(config.clone());
    let runtime = Arc::new(FlowRuntime::new(
        server.runtime.ports(),
        server.runtime.peer(),
    ));
    let outbox = Arc::new(Outbox::new());
    let handler = EngineHandler::new(
        &config,
        &server.store,
        runtime,
        outbox.clone(),
        FlowSessions::new(),
    );
    (outbox, handler)
}

/// The request context of an authenticated principal.
fn ctx(subject: &str) -> RequestContext {
    RequestContext {
        principal: Some(Principal::new(subject, "acme")),
        ..RequestContext::default()
    }
}

/// A create request for a session living `ttl` seconds.
fn create_params(ttl: i64) -> SessionCreateParams {
    SessionCreateParams {
        wmp: Metadata {
            version: "0.1".to_owned(),
            ..Metadata::default()
        },
        security: SecurityMode {
            mode: "tls".to_owned(),
            ..SecurityMode::default()
        },
        ttl: Some(ttl),
        ..SessionCreateParams::default()
    }
}

/// One mailbox entry delivered to `session` (the box the release empties).
fn deliver(handler: &EngineHandler, session: &str, message_id: &str) {
    let params = MessageDeliverParams {
        wmp: Metadata {
            version: "0.1".to_owned(),
            session_id: session.to_owned(),
            ..Metadata::default()
        },
        to: vec![session.to_owned()],
        message_id: message_id.to_owned(),
        content_type: "text/plain".to_owned(),
        body: None,
        ciphertext: String::new(),
        reply_to: String::new(),
        in_reply_to: String::new(),
        message_type: String::new(),
        consignment_mode: String::new(),
        recipient_assurance_level: String::new(),
        applicable_policies: Vec::new(),
    };
    handler
        .retention()
        .mailbox()
        .deliver(&params, message_id, b"{}", 1000)
        .unwrap();
}

/// An outbound event envelope for `session` (the outbox's per-session
/// log, keyed on `/params/wmp/session_id`).
fn outbox_message(session: &str) -> Vec<u8> {
    serde_json::json!({
        "jsonrpc": "2.0",
        "method": "wmp.flow.progress",
        "params": { "wmp": { "session_id": session, "version": "0.1" } }
    })
    .to_string()
    .into_bytes()
}

/// The resume request of `session` under `token`.
fn resume_params(session: &str, token: &str) -> SessionResumeParams {
    SessionResumeParams {
        wmp: Metadata {
            version: "0.1".to_owned(),
            ..Metadata::default()
        },
        session_id: session.to_owned(),
        resumption_token: token.to_owned(),
        last_received_id: String::new(),
    }
}

/// The entries of `session`'s mailbox box.
fn polled(handler: &EngineHandler, session: &str) -> usize {
    handler
        .retention()
        .mailbox()
        .poll(session, "", None)
        .unwrap()
        .len()
}

#[tokio::test(flavor = "multi_thread")]
async fn the_expire_hook_releases_the_ended_sessions_state() {
    let (outbox, handler) = engine();
    let ctx = ctx("alice");
    let service = handler.session_service().clone();

    // A session that lives one second (created at unix-second 1000).
    let created = service
        .session_create(1000, &ctx, &create_params(1))
        .expect("the session creates");
    let session = created.wmp.session_id.clone();

    // The three stores an unauthenticated deliver grows (#282): a
    // mailbox box, an outbox log, a group membership.
    deliver(&handler, &session, "msg-1");
    outbox.write(&outbox_message(&session)).unwrap();
    handler
        .retention()
        .groups()
        .join("ses-group", &session)
        .unwrap();
    assert_eq!(polled(&handler, &session), 1);
    assert_eq!(outbox.backlog().unwrap().session_logs, 1);

    // The no-session log (a message outside any session): never
    // released — no session's end can name it.
    outbox.write(&outbox_message("")).unwrap();

    // The resume after the expiry (core §4.5): `-31001`, and the expire
    // hook — the retention the service registered — released the
    // session's state with the record.
    let error = match service.session_resume(
        2000,
        &ctx,
        &resume_params(&session, &created.resumption_token),
    ) {
        Err(HandlerError::Rpc(error)) => error,
        other => panic!("the expired resume refuses: {other:?}"),
    };
    assert_eq!(
        error.code,
        wmp_core::error::ERR_SESSION_EXPIRED,
        "the expired session answers -31001"
    );

    assert_eq!(
        polled(&handler, &session),
        0,
        "the ended session's mailbox box released"
    );
    assert!(
        handler
            .retention()
            .groups()
            .members("ses-group")
            .unwrap()
            .is_empty(),
        "the ended session's membership released"
    );
    assert_eq!(
        outbox.backlog().unwrap().session_logs,
        1,
        "the ended session's log released; only the no-session log remains"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_close_releases_only_the_owners_session_state() {
    let (outbox, handler) = engine();
    let owner = ctx("alice");
    let service = handler.session_service().clone();

    let created = service
        .session_create(1000, &owner, &create_params(3600))
        .expect("the session creates");
    let session = created.wmp.session_id.clone();
    deliver(&handler, &session, "msg-1");
    outbox.write(&outbox_message(&session)).unwrap();
    handler
        .retention()
        .groups()
        .join("ses-group", &session)
        .unwrap();

    let close = |caller: &RequestContext| {
        handler.session_close(
            caller,
            &SessionCloseParams {
                wmp: Metadata {
                    version: "0.1".to_owned(),
                    session_id: session.clone(),
                    ..Metadata::default()
                },
                reason: "complete".to_owned(),
            },
        );
    };

    // The refused close (core §4.3: a caller that does not own the
    // session): the session stands, so nothing releases — #278's rule
    // carried onto the whole per-session state, not only the groups.
    close(&ctx("mallory"));
    assert_eq!(
        polled(&handler, &session),
        1,
        "a refused close keeps the box"
    );
    assert_eq!(
        outbox.backlog().unwrap().session_logs,
        1,
        "a refused close keeps the log"
    );
    assert_eq!(
        handler
            .retention()
            .groups()
            .members("ses-group")
            .unwrap()
            .len(),
        1,
        "a refused close keeps the membership"
    );

    // The owner's close: the deletion happened, the state goes with it.
    close(&owner);
    assert_eq!(polled(&handler, &session), 0, "the close released the box");
    assert!(
        handler
            .retention()
            .groups()
            .members("ses-group")
            .unwrap()
            .is_empty(),
        "the close released the membership"
    );
    assert_eq!(
        outbox.backlog().unwrap().session_logs,
        0,
        "the close released the log"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_acknowledged_release_drops_entries_at_their_ack_time() {
    let (_, handler) = engine();
    let session = "ses-under-retention";
    deliver(&handler, session, "msg-1");
    deliver(&handler, session, "msg-2");
    deliver(&handler, session, "msg-3");
    let mailbox = handler.retention().mailbox();
    let _ = mailbox.ack(
        100,
        session,
        &["msg-1".to_owned(), "msg-2".to_owned()],
        ACK_RECEIVED,
    );
    // wmp-core §5.3.1: the two acknowledged entries are never
    // redelivered — the poll (the redelivery surface) answers the
    // unacknowledged one alone, their payloads freed at the ack.
    assert_eq!(mailbox.poll(session, "", None).unwrap().len(), 1);

    // #269: an acknowledged entry releases at its own ack time — the
    // retention clock starts at the first ack, and `before` bounds it.
    // Before the ack: nothing releases.
    assert_eq!(handler.retention().release_acknowledged(session, 99), 0);
    assert_eq!(mailbox.poll(session, "", None).unwrap().len(), 1);
    // At the ack: the two acknowledged entries release; the
    // unacknowledged third stays.
    assert_eq!(handler.retention().release_acknowledged(session, 100), 2);
    let left = mailbox.poll(session, "", None).unwrap();
    assert_eq!(
        left.len(),
        1,
        "only the unacknowledged entry stays: {left:?}"
    );
    assert_eq!(left[0].id, "msg-3");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_swapped_mailbox_is_the_one_the_release_empties() {
    let (_, handler) = engine();
    let swapped = Arc::new(engine_adapter_server::mailbox::Mailbox::new());
    let handler = EngineHandler::with_mailbox(handler, swapped.clone());

    let ctx = ctx("alice");
    let service = handler.session_service().clone();
    let created = service
        .session_create(1000, &ctx, &create_params(1))
        .expect("the session creates");
    let session = created.wmp.session_id.clone();
    deliver(&handler, &session, "msg-1");
    assert_eq!(swapped.poll(&session, "", None).unwrap().len(), 1);

    // The expire: the hook must release the SWAPPED box — a retention
    // still pointing at the constructor's default would re-grow the
    // leak the release exists to close.
    let _ = service.session_resume(
        2000,
        &ctx,
        &resume_params(&session, &created.resumption_token),
    );
    assert_eq!(
        swapped.poll(&session, "", None).unwrap().len(),
        0,
        "the release emptied the swapped box"
    );
}
