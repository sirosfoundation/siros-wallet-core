//! The session-ownership gate (#275, #276, #277, #286), end to end on the
//! engine's own surfaces: the mailbox methods, the flow methods, the
//! invitation mint and the deliver's sender claim, each answering through
//! the gate every session-scoped method shares.
//!
//! The property every indistinguishability test here pins is
//! wmp-transport §4.3.1 — "A server MUST NOT reveal that a session ID
//! exists to a principal that does not own it" — read through wmp-core
//! §8.7.1: "a credential for a different principal is refused as for an
//! unknown session". The refusals are compared byte for byte where their
//! inputs are otherwise identical. Where the recovery contract echoes the
//! request's own session id (#104/#48), the tests compare everything else
//! and assert that echo: an output computed from attacker-supplied input in
//! both cases cannot make the engine a session-id enumeration oracle.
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
        session.metadata.insert(
            wmp_core::sessionservice::METADATA_KEY_SENDER.to_owned(),
            sender.to_owned(),
        );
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
        .unwrap()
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

    // The owner's ack marks — and under wmp-core §5.3.1 the mark is the
    // entry leaving the poll (the redelivery surface): an entry
    // acknowledged `received` is never redelivered, its payload freed at
    // the ack. Only the owner's ack can do that — the non-owner's, proven
    // above, left the entry polling.
    handler.message_ack(&ctx_of("alice"), &ack_params("ses-alice"));
    assert!(
        box_state(&mailbox, "ses-alice").is_empty(),
        "the owner's ack ends the entry's redelivery (§5.3.1)"
    );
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

// ── The flow binding (#276) ─────────────────────────────────────────────────

/// A flow family that requires nothing, accepts every start and echoes
/// every action: the reachability oracle for the flow gates — whatever
/// reaches it answers, so what does NOT reach it is what the gate
/// refused.
struct EchoFlow;

#[async_trait::async_trait]
impl engine_core::runtime::FlowHandler for EchoFlow {
    fn flow_types(&self) -> Vec<String> {
        vec!["echo".to_owned()]
    }

    async fn start_flow(
        &self,
        _ctx: &engine_core::runtime::FlowContext,
        params: &FlowStartParams,
    ) -> Result<FlowStartResult, HandlerError> {
        Ok(FlowStartResult {
            wmp: Metadata::default(),
            flow_id: params.flow_id.clone(),
            flow_type: params.flow_type.clone(),
        })
    }

    async fn handle_action(
        &self,
        _ctx: &engine_core::runtime::FlowContext,
        params: &FlowActionParams,
    ) -> Result<FlowActionResult, HandlerError> {
        Ok(FlowActionResult {
            wmp: Metadata::default(),
            flow_id: params.flow_id.clone(),
            action: params.action.clone(),
            status: "accepted".to_owned(),
        })
    }

    async fn handle_progress(
        &self,
        _ctx: &engine_core::runtime::FlowContext,
        _params: &FlowProgressParams,
    ) {
    }

    async fn handle_complete(
        &self,
        _ctx: &engine_core::runtime::FlowContext,
        _params: &FlowCompleteParams,
    ) {
    }

    async fn handle_error(
        &self,
        _ctx: &engine_core::runtime::FlowContext,
        _params: &FlowErrorParams,
    ) {
    }

    async fn handle_cancel(
        &self,
        _ctx: &engine_core::runtime::FlowContext,
        _params: &FlowCancelParams,
    ) -> Result<bool, HandlerError> {
        Ok(true)
    }
}

/// A handler over the caller's own store with the echo family
/// registered, answering the note table the gates read.
fn flow_handler() -> (
    Arc<EngineHandler>,
    Arc<MemorySessionStore>,
    Arc<FlowSessions>,
) {
    let config = Config::default();
    let server = EngineServer::new(config.clone());
    let memory = Arc::new(MemorySessionStore::new());
    let store: Arc<dyn SessionStore> = memory.clone();
    let runtime = Arc::new(engine_core::runtime::FlowRuntime::new(
        server.runtime.ports(),
        server.runtime.peer(),
    ));
    runtime
        .register(Arc::new(EchoFlow))
        .expect("the echo family registers");
    let flows = FlowSessions::new();
    let handler = EngineHandler::new(
        &config,
        &store,
        runtime,
        server.outbox.clone(),
        flows.clone(),
    );
    (handler, memory, flows)
}

/// The start params of `flow_type` naming `session_id`.
fn start_params(flow_type: &str, flow_id: &str, session_id: &str) -> FlowStartParams {
    FlowStartParams {
        wmp: Metadata {
            version: "0.1".to_owned(),
            session_id: session_id.to_owned(),
            ..Metadata::default()
        },
        flow_type: flow_type.to_owned(),
        flow_id: flow_id.to_owned(),
        params: None,
        timeout: None,
    }
}

/// The refusal a HandlerError carries, serialized — the bytes a caller
/// would see on the wire.
fn refusal_bytes(err: &HandlerError) -> Vec<u8> {
    serde_json::to_vec(&err.to_rpc()).expect("the refusal serializes")
}

/// The start's ownership gate (#276): a start naming a session runs in
/// it, so only its owner's start passes — the foreign and the unknown
/// session answer the same `-31000` bytes — and a start that does not
/// pass (or that the runtime refuses) writes no flow→session note: the
/// note exists only after a start the session owns and the runtime
/// accepted, so nothing can note its way into another session's asks.
#[tokio::test(flavor = "multi_thread")]
async fn a_start_names_a_session_only_its_owner_may_start_in() {
    let (handler, store, flows) = flow_handler();
    store
        .create(owned_session("ses-alice", "alice", ""))
        .expect("seed alice's session");
    store
        .create(owned_session("ses-mallory", "mallory", ""))
        .expect("seed mallory's session");

    // The foreign session and the unknown one: the same -31000 bytes.
    let foreign = handler
        .flow_start(
            &ctx_of("mallory"),
            &start_params("echo", "flow-m", "ses-alice"),
        )
        .expect_err("the foreign start refuses");
    let unknown = handler
        .flow_start(
            &ctx_of("mallory"),
            &start_params("echo", "flow-m", "ses-never-was"),
        )
        .expect_err("the unknown start refuses");
    assert_eq!(
        refusal_bytes(&foreign),
        refusal_bytes(&unknown),
        "unknown and foreign answer identically"
    );
    assert!(
        matches!(&foreign, HandlerError::Rpc(rpc) if rpc.code == -31000),
        "Session not found: {foreign}"
    );

    // Neither refused start wrote a note.
    assert!(
        flows.session_of("flow-m").unwrap().is_none(),
        "a refused start notes no session"
    );

    // A start the runtime itself refuses (nobody registered the type)
    // leaves no note either: the note is the acceptance's side effect.
    handler
        .flow_start(
            &ctx_of("alice"),
            &start_params("nonesuch", "flow-x", "ses-alice"),
        )
        .expect_err("the unregistered family refuses");
    assert!(
        flows.session_of("flow-x").unwrap().is_none(),
        "a start the runtime refused notes no session"
    );

    // The owner's start passes and writes the note.
    handler
        .flow_start(
            &ctx_of("alice"),
            &start_params("echo", "flow-a", "ses-alice"),
        )
        .expect("the owner's start passes the gate");
    assert_eq!(
        flows.session_of("flow-a").unwrap().as_deref(),
        Some("ses-alice"),
        "the accepted start notes its session"
    );
}

/// The action and the cancel bind to the flow's session (#276): a flow
/// started in alice's session is mallory's non-event — answered, byte
/// for byte and for the SAME flow id, exactly as a flow that does not
/// exist (the runtime's own refusal after the flow is really gone, so
/// the comparison crosses the gate's construction and the runtime's) —
/// and a refused cancel unbinds nothing (the #278 ordering, at the flow
/// scope): the note the asks route under survives every refusal and
/// dies only with a cancel that ran.
#[tokio::test(flavor = "multi_thread")]
async fn an_action_or_cancel_reaches_only_the_flow_s_session_owner() {
    let (handler, store, flows) = flow_handler();
    store
        .create(owned_session("ses-alice", "alice", ""))
        .expect("seed alice's session");
    handler
        .flow_start(
            &ctx_of("alice"),
            &start_params("echo", "flow-a", "ses-alice"),
        )
        .expect("alice starts the flow");

    let action_params = |flow_id: &str| FlowActionParams {
        wmp: Metadata {
            version: "0.1".to_owned(),
            session_id: "ses-alice".to_owned(),
            ..Metadata::default()
        },
        flow_id: flow_id.to_owned(),
        action: "go".to_owned(),
        params: None,
    };
    let cancel_params = |flow_id: &str| FlowCancelParams {
        wmp: Metadata {
            version: "0.1".to_owned(),
            session_id: "ses-alice".to_owned(),
            ..Metadata::default()
        },
        flow_id: flow_id.to_owned(),
        reason: "done".to_owned(),
    };

    // Mallory's action on alice's flow, and mallory's cancel of it: both
    // refused while the flow is live and alice's.
    let foreign_action = handler
        .flow_action(&ctx_of("mallory"), &action_params("flow-a"))
        .expect_err("the foreign action refuses");
    let foreign_cancel = handler
        .flow_cancel(&ctx_of("mallory"), &cancel_params("flow-a"))
        .expect_err("the foreign cancel refuses");

    // The refused cancel unbound nothing: the flow's session note
    // stands and the owner's action still reaches the family.
    assert_eq!(
        flows.session_of("flow-a").unwrap().as_deref(),
        Some("ses-alice"),
        "the refused cancel left the flow's session note standing"
    );
    let echoed = handler
        .flow_action(&ctx_of("alice"), &action_params("flow-a"))
        .expect("the owner's action reaches the flow");
    assert_eq!(echoed.status, "accepted", "the flow still runs");

    // The owner's cancel runs, and only now does the note go: the same
    // flow id answers from the runtime itself — nobody's flow at all.
    handler
        .flow_cancel(&ctx_of("alice"), &cancel_params("flow-a"))
        .expect("the owner's cancel runs");
    assert!(
        flows.session_of("flow-a").unwrap().is_none(),
        "the cancel that ran forgets the note"
    );
    let gone_action = handler
        .flow_action(&ctx_of("mallory"), &action_params("flow-a"))
        .expect_err("the gone flow refuses");
    let gone_cancel = handler
        .flow_cancel(&ctx_of("mallory"), &cancel_params("flow-a"))
        .expect_err("the gone flow refuses");

    // The indistinguishability, for the same flow id: the refusal while
    // the flow was another principal's and the refusal now that it is
    // truly gone are the same bytes — the gate's construction and the
    // runtime's answer cannot be told apart.
    assert_eq!(
        refusal_bytes(&foreign_action),
        refusal_bytes(&gone_action),
        "a foreign flow answers as no flow at all"
    );
    assert_eq!(
        refusal_bytes(&foreign_cancel),
        refusal_bytes(&gone_cancel),
        "a foreign flow's cancel answers as no flow at all"
    );
    assert!(
        matches!(&foreign_action, HandlerError::Rpc(rpc) if rpc.code == -31006),
        "Flow error, the runtime's own unknown-flow refusal: {foreign_action}"
    );
}

/// The flow-start gate over the HTTP binding (#276): the same request
/// from a principal that does not own the named session — once while
/// another principal owns it, once after that owner closed it — answers
/// the same status and body bytes, while the start naming the caller's
/// OWN session passes the gate and meets the capability refusal the
/// deployment test has always asserted.
#[tokio::test(flavor = "multi_thread")]
async fn the_http_flow_start_refuses_a_foreign_and_an_unknown_session_identically() {
    let (_server, app) = test_app();
    let session_alice = create_session_as(&app, "e2e-alice").await;
    let session_mallory = create_session_as(&app, "e2e-mallory").await;
    let start_of = |session_id: &str| {
        format!(
            r#"{{"jsonrpc":"2.0","id":"f1","method":"wmp.flow.start","params":{{"wmp":{{"version":"0.1","session_id":"{session_id}"}},"flow_type":"oid4vci","flow_id":"flow-http"}}}}"#
        )
    };

    // Mallory naming alice's live session, and the same start after
    // alice closed it: identical bytes.
    let (foreign_status, foreign_body) =
        post_wmp_as(&app, Some("e2e-mallory"), &start_of(&session_alice)).await;
    let (close_status, _) = post_wmp_as(
        &app,
        Some("e2e-alice"),
        &format!(
            r#"{{"jsonrpc":"2.0","method":"wmp.session.close","params":{{"wmp":{{"version":"0.1","session_id":"{session_alice}"}},"reason":"complete"}}}}"#
        ),
    )
    .await;
    assert_eq!(
        close_status,
        StatusCode::NO_CONTENT,
        "alice closes her session"
    );
    let (_, unknown_body) = post_wmp_as(&app, Some("e2e-mallory"), &start_of(&session_alice)).await;
    assert_eq!(foreign_status, StatusCode::OK);
    assert_eq!(
        foreign_body, unknown_body,
        "the binding answers a foreign and a closed session identically"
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

    // Mallory naming its own session: the gate passes, and the runtime's
    // own capability refusal answers — not the ownership gate's -31000.
    let (status, body) = post_wmp_as(&app, Some("e2e-mallory"), &start_of(&session_mallory)).await;
    assert_eq!(status, StatusCode::OK);
    let answer: serde_json::Value = serde_json::from_slice(&body).expect("the start answers");
    assert_eq!(
        answer
            .pointer("/error/code")
            .and_then(serde_json::Value::as_i64),
        Some(-31005),
        "the caller's own session passes the gate and meets the capability refusal: {answer}"
    );
}

// ── The invitation mint's gate (#277) ───────────────────────────────────────

/// `POST /wmp/invitation` as `bearer` with a JSON body, answering the
/// status and the raw body bytes.
async fn post_invitation_as(app: &axum::Router, bearer: &str, body: &str) -> (StatusCode, Vec<u8>) {
    let request = Request::builder()
        .method("POST")
        .uri("/wmp/invitation")
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {bearer}"))
        .body(Body::from(body.to_owned()))
        .expect("build request");
    let response = app.clone().oneshot(request).await.expect("serve");
    let status = response.status();
    let body = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .expect("read body")
        .to_vec();
    (status, body)
}

/// The join mint's ownership gate (#277): the join invitation speaks for
/// the group's owner — its `sender` is the minter's identity, the wallet
/// that consumes it joins the named session on that authority — so the
/// named session must be the caller's own. The refusal is ONE arm for the
/// session the store does not hold and the session another principal
/// owns, the same bytes for both, so the mint is not a session-id
/// enumeration oracle (wmp-transport §4.3.1); the owner's mint answers.
#[tokio::test(flavor = "multi_thread")]
async fn the_join_mint_names_only_a_session_its_caller_owns() {
    let _server = Arc::new(EngineServer::new(Config {
        // The explicit no-AS dev mode (#281): the gate's principals are
        // raw bearers ("e2e-alice", "e2e-mallory" — #349's auth stack).
        dev_no_as_trust_raw_bearer: true,
        listen_addr: "127.0.0.1:0".to_owned(),
        public_url: "https://wallet.example.com".to_owned(),
        ..Config::default()
    }));
    let app = engine_adapter_server::transport::router(_server.clone());
    let session_alice = create_session_as(&app, "e2e-alice").await;
    let mint_of = |session_id: &str| {
        format!(r#"{{"purpose":"join","session_id":"{session_id}","group_name":"matrix-gate"}}"#)
    };

    // The non-owner's mint while alice's session stands, and the same
    // mint once alice closed it: identical bytes — the mint answers
    // "unknown session" for a live foreign session exactly as for a
    // gone one (wmp-core §8.7.1: refused as for an unknown session),
    // never admitting the distinction.
    let (foreign_status, foreign_body) =
        post_invitation_as(&app, "e2e-mallory", &mint_of(&session_alice)).await;
    let (close_status, _) = post_wmp_as(
        &app,
        Some("e2e-alice"),
        &format!(
            r#"{{"jsonrpc":"2.0","method":"wmp.session.close","params":{{"wmp":{{"version":"0.1","session_id":"{session_alice}"}},"reason":"complete"}}}}"#
        ),
    )
    .await;
    assert_eq!(
        close_status,
        StatusCode::NO_CONTENT,
        "alice closes her session"
    );
    let (_, unknown_body) = post_invitation_as(&app, "e2e-mallory", &mint_of(&session_alice)).await;
    assert_eq!(foreign_status, StatusCode::BAD_REQUEST);
    assert_eq!(
        foreign_body, unknown_body,
        "the mint's refusal carries no existence signal"
    );

    // The owner's mint of its own live session answers the invitation.
    let session_live = create_session_as(&app, "e2e-alice").await;
    let (status, body) = post_invitation_as(&app, "e2e-alice", &mint_of(&session_live)).await;
    assert_eq!(status, StatusCode::OK, "the owner's mint: {body:?}");
    let answer: serde_json::Value = serde_json::from_slice(&body).expect("the mint answers");
    assert_eq!(
        answer
            .pointer("/invitation/purpose")
            .and_then(serde_json::Value::as_str),
        Some("join"),
        "the owner's mint names the group: {answer}"
    );
}

/// The deliver's sender claim (#286): the stored and forwarded envelope
/// is honest — the claimed `wmp.sender` must be the identity the session
/// recorded at its create, the owner's own declaration (wmp-core §8.7.1:
/// "A message on session S is accepted only if it arrives on a transport
/// connection authenticated as the sender identity recorded for that
/// session"). A deliver claiming no sender rides the transport binding
/// alone (§8.10.1); a claim the session never recorded — another
/// identity, or any at all on a session that recorded none — backs
/// nothing and stores nothing.
#[tokio::test(flavor = "multi_thread")]
async fn a_deliver_claims_only_the_sender_its_session_recorded() {
    let (handler, store, mailbox) = mailbox_handler();
    store
        .create(owned_session(
            "ses-alice",
            "alice",
            "x509:san:dns:alice.example.com",
        ))
        .expect("seed alice's session");
    store
        .create(owned_session("ses-bare", "alice", ""))
        .expect("seed the bare session");

    // No claim: the recipient infers the sender from the transport
    // binding (§8.10.1). The claim the session recorded: passes.
    handler.message_deliver(
        &ctx_of("alice"),
        &deliver_params("ses-alice", "", &["ses-alice"]),
    );
    handler.message_deliver(
        &ctx_of("alice"),
        &deliver_params(
            "ses-alice",
            "x509:san:dns:alice.example.com",
            &["ses-alice"],
        ),
    );
    assert_eq!(
        box_state(&mailbox, "ses-alice").len(),
        2,
        "the unclaimed and the recorded-claim delivers landed"
    );

    // Another identity: refused, whatever the `to` — the mailbox carries
    // no attribution the owner never made.
    handler.message_deliver(
        &ctx_of("alice"),
        &deliver_params(
            "ses-alice",
            "x509:san:dns:mallory.example.com",
            &["ses-alice"],
        ),
    );
    assert_eq!(
        box_state(&mailbox, "ses-alice").len(),
        2,
        "the forged sender claim stored nothing"
    );

    // A claim on a session that recorded no identity: unverifiable, so
    // refused — fail closed.
    handler.message_deliver(
        &ctx_of("alice"),
        &deliver_params("ses-bare", "x509:san:dns:alice.example.com", &["ses-bare"]),
    );
    assert!(
        box_state(&mailbox, "ses-bare").is_empty(),
        "the unbacked sender claim stored nothing"
    );
}

// ── The HTTP surface: the POST /wmp binding ────────────────────────────────

/// The engine's router over a fresh server.
fn test_app() -> (Arc<EngineServer>, axum::Router) {
    let server = Arc::new(EngineServer::new(Config {
        // The explicit no-AS dev mode (#281): the HTTP tests ride raw
        // bearers as distinct principals (#349's auth stack), and the
        // anonymous arm stays anonymous — its ownership refusal is asserted.
        dev_no_as_trust_raw_bearer: true,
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
/// principal that does not own the named session — once for a live foreign
/// id, once for an unknown id — answer the same HTTP status, code, message
/// and capability. Their only body difference is the echo of each request's
/// own id, so the binding itself carries no existence signal; the owner's
/// poll answers the messages, and the anonymous request takes the peer
/// gate's same `-31000` path.
#[tokio::test(flavor = "multi_thread")]
async fn the_http_poll_refuses_a_foreign_and_an_unknown_session_identically() {
    let (_server, app) = test_app();
    let session_alice = create_session_as(&app, "e2e-alice").await;
    let poll_of = |session_id: &str| {
        format!(
            r#"{{"jsonrpc":"2.0","id":"p1","method":"wmp.message.poll","params":{{"wmp":{{"version":"0.1","session_id":"{session_id}"}}}}}}"#
        )
    };

    // Foreign and unknown sessions have the same refusal semantics. The
    // recovery data echoes each request's own session id, which the caller
    // already knows and which therefore cannot reveal whether it exists.
    let (foreign_status, foreign_body) =
        post_wmp_as(&app, Some("e2e-mallory"), &poll_of(&session_alice)).await;
    let (unknown_status, unknown_body) =
        post_wmp_as(&app, Some("e2e-mallory"), &poll_of("ses-never-was")).await;
    assert_eq!(foreign_status, StatusCode::OK);
    assert_eq!(foreign_status, unknown_status);
    let refused: serde_json::Value =
        serde_json::from_slice(&foreign_body).expect("the refusal is JSON");
    let unknown: serde_json::Value =
        serde_json::from_slice(&unknown_body).expect("the refusal is JSON");
    assert_eq!(refused["error"]["code"], unknown["error"]["code"]);
    assert_eq!(refused["error"]["message"], unknown["error"]["message"]);
    assert_eq!(
        refused["error"]["data"]["capability"],
        unknown["error"]["data"]["capability"]
    );
    assert_eq!(refused["error"]["data"]["session_id"], session_alice);
    assert_eq!(unknown["error"]["data"]["session_id"], "ses-never-was");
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

    // Anonymous: the peer's central ownership gate refuses it exactly as a
    // foreign or unknown session, before the store is read.
    let (status, body) = post_wmp_as(&app, None, &poll_of(&session_alice)).await;
    assert_eq!(status, StatusCode::OK);
    let answer: serde_json::Value = serde_json::from_slice(&body).expect("the poll answers");
    assert_eq!(
        answer
            .pointer("/error/code")
            .and_then(serde_json::Value::as_i64),
        Some(-31000),
        "Session not found: {answer}"
    );
    assert_eq!(answer["error"]["message"], "Session not found");
    assert_eq!(answer["error"]["data"]["session_id"], session_alice);
}
