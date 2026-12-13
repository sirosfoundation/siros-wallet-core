//! The orchestrator deliver refusal's split (WMP Core §5.1, spec #29):
//! a `wmp.message.deliver` request to a responder that only orchestrates
//! flows is answered by the session's negotiated capabilities —
//! `-31005` with `data` `{"unsupported": "messaging"}` when the session
//! did not negotiate `messaging` (§3.8.1, §10.3), `-31008` when it did
//! and has no recipient. A session the store has no record of, and a
//! peer with no store at all, negotiated nothing.

use std::sync::Arc;

use serde_json::Value;
use wmp_core::context::{RequestContext, SessionAccess};
use wmp_core::error::{ERR_CAPABILITY_NOT_SUPPORTED, ERR_PARTICIPANT_NOT_FOUND};
use wmp_core::handler::Handler;
use wmp_core::methods::{MessageDeliverParams, METHOD_MESSAGE_DELIVER};
use wmp_core::peer::{OrchestratorMessageOptions, Peer, PeerBuilder};
use wmp_core::session::{MemorySessionStore, Session, SessionStore};

fn trusted_context() -> RequestContext {
    RequestContext {
        session_access: SessionAccess::TrustedInProcess,
        ..RequestContext::default()
    }
}

/// A handler that fails the test the moment a deliver reaches it: the
/// orchestrator never routes the message to the flow engine (§5.1).
struct RefuseDeliverHandler {
    delivers: std::sync::atomic::AtomicUsize,
}

impl Handler for RefuseDeliverHandler {
    fn message_deliver(&self, _ctx: &RequestContext, _params: &MessageDeliverParams) {
        self.delivers
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }
}

/// A store holding one session with the given negotiated capabilities.
fn store_with(id: &str, capabilities: Value) -> Arc<MemorySessionStore> {
    let store = Arc::new(MemorySessionStore::new());
    store
        .create(Session {
            id: id.to_owned(),
            capabilities: serde_json::from_value(capabilities).expect("the capability parses"),
            ..Session::default()
        })
        .expect("the session seeds");
    store
}

/// One deliver request to `session_id`, answered synchronously.
fn deliver(peer: &Arc<Peer>, session_id: &str) -> (i32, Option<Value>) {
    let request = serde_json::json!({
        "jsonrpc": "2.0",
        "id": "1",
        "method": METHOD_MESSAGE_DELIVER,
        "params": {
            "wmp": {"version": "0.1", "session_id": session_id, "sender": "x509:san:dns:alice.example.com"},
            "to": ["x509:san:dns:bob.example.com"],
            "content_type": "text/plain",
            "body": "Hello",
        },
    });
    let data = serde_json::to_vec(&request).expect("serialize the request");
    let response = peer
        .handle_request_sync(&trusted_context(), &data)
        .expect("the peer answers")
        .expect("a deliver request gets a response");
    let value: Value = serde_json::from_slice(&response).expect("the response is JSON");
    let error = value.get("error").expect("the deliver is refused").clone();
    let code = error.get("code").and_then(Value::as_i64).expect("the code");
    (
        i32::try_from(code).expect("the code fits"),
        error.get("data").cloned(),
    )
}

/// The refusal follows the session's negotiated capabilities (Core §5.1,
/// spec #29): `-31005` `{"unsupported": "messaging"}` without
/// `messaging`, `-31008` with it; a session record that is not there —
/// or no store at all — negotiated nothing.
#[test]
fn the_deliver_refusal_follows_the_negotiated_capabilities() {
    struct Case {
        name: &'static str,
        capabilities: Value,
        code: i32,
        data: Option<Value>,
        store: bool,
    }
    let cases = [
        Case {
            name: "negotiated messaging",
            capabilities: serde_json::json!({"messaging": {"max_size": 1024}}),
            code: ERR_PARTICIPANT_NOT_FOUND,
            data: None,
            store: true,
        },
        Case {
            name: "no messaging, flows and sign",
            capabilities: serde_json::json!({"flows": {}, "sign": {}}),
            code: ERR_CAPABILITY_NOT_SUPPORTED,
            data: Some(serde_json::json!({"unsupported": "messaging"})),
            store: true,
        },
        Case {
            name: "no session record at all",
            capabilities: serde_json::json!({}),
            code: ERR_CAPABILITY_NOT_SUPPORTED,
            data: Some(serde_json::json!({"unsupported": "messaging"})),
            store: true,
        },
        Case {
            name: "no session store",
            capabilities: serde_json::json!({"messaging": {"max_size": 1024}}),
            code: ERR_CAPABILITY_NOT_SUPPORTED,
            data: Some(serde_json::json!({"unsupported": "messaging"})),
            store: false,
        },
    ];
    for case in cases {
        let handler = Arc::new(RefuseDeliverHandler {
            delivers: std::sync::atomic::AtomicUsize::new(0),
        });
        let mut builder = PeerBuilder::new(handler.clone())
            .orchestrator_messages(OrchestratorMessageOptions::default());
        if case.store {
            builder = builder.session_store(store_with("ses-1", case.capabilities.clone()));
        }
        let peer = builder.build();
        let (code, data) = deliver(&peer, "ses-1");
        assert_eq!(code, case.code, "{}: the refusal code", case.name);
        assert_eq!(data, case.data, "{}: the refusal data", case.name);
        assert_eq!(
            handler.delivers.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "{}: the message must not reach the flow engine",
            case.name
        );
    }
}

/// The refusal is for the REQUEST only (Core §5.1): a deliver
/// notification has no response and is never routed to the handler —
/// and neither are `wmp.message.ack` and `wmp.message.status`.
#[test]
fn notifications_are_never_routed_to_the_handler() {
    let handler = Arc::new(RefuseDeliverHandler {
        delivers: std::sync::atomic::AtomicUsize::new(0),
    });
    let peer = PeerBuilder::new(handler.clone())
        .session_store(store_with(
            "ses-1",
            serde_json::json!({"messaging": {"max_size": 1024}}),
        ))
        .orchestrator_messages(OrchestratorMessageOptions::default())
        .build();
    let notification = serde_json::json!({
        "jsonrpc": "2.0",
        "method": METHOD_MESSAGE_DELIVER,
        "params": {
            "wmp": {"version": "0.1", "session_id": "ses-1", "sender": "x509:san:dns:alice.example.com"},
            "to": ["x509:san:dns:bob.example.com"],
            "content_type": "text/plain",
            "body": "Hello",
        },
    });
    let data = serde_json::to_vec(&notification).expect("serialize the notification");
    let response = peer
        .handle_request_sync(&trusted_context(), &data)
        .expect("the peer answers");
    assert!(
        response.is_none(),
        "a deliver notification gets no response (§5.1)"
    );
    assert_eq!(
        handler.delivers.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "the notification must not reach the flow engine"
    );
}

/// Without the orchestrator option the peer is peer-to-peer (Core §5.1):
/// the deliver reaches the handler.
#[test]
fn without_the_option_the_deliver_reaches_the_handler() {
    let handler = Arc::new(RefuseDeliverHandler {
        delivers: std::sync::atomic::AtomicUsize::new(0),
    });
    let peer = PeerBuilder::new(handler.clone())
        .session_store(store_with(
            "ses-1",
            serde_json::json!({"messaging": {"max_size": 1024}}),
        ))
        .build();
    let request = serde_json::json!({
        "jsonrpc": "2.0",
        "id": "1",
        "method": METHOD_MESSAGE_DELIVER,
        "params": {
            "wmp": {"version": "0.1", "session_id": "ses-1", "sender": "x509:san:dns:alice.example.com"},
            "to": ["x509:san:dns:bob.example.com"],
            "content_type": "text/plain",
            "body": "Hello",
        },
    });
    let data = serde_json::to_vec(&request).expect("serialize the request");
    let _ = peer
        .handle_request_sync(&trusted_context(), &data)
        .expect("the peer answers");
    assert_eq!(
        handler.delivers.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "a peer-to-peer peer routes the deliver to the handler"
    );
}

/// The refusal's `data` is exactly §3.8.1's shape (spec #29): an
/// object whose `unsupported` member names the capability — one
/// member, nothing else.
#[test]
fn the_refusal_data_names_the_capability() {
    let peer = PeerBuilder::new(Arc::new(RefuseDeliverHandler {
        delivers: std::sync::atomic::AtomicUsize::new(0),
    }))
    .orchestrator_messages(OrchestratorMessageOptions::default())
    .build();
    let (code, data) = deliver(&peer, "ses-none");
    assert_eq!(code, ERR_CAPABILITY_NOT_SUPPORTED);
    let data = data.expect("the -31005 carries data");
    assert_eq!(
        data.get("unsupported"),
        Some(&serde_json::json!("messaging"))
    );
    assert_eq!(
        data.as_object().map(|m| m.len()),
        Some(1),
        "the data carries the one member"
    );
}
