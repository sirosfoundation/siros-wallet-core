//! The peer's owner gate (wmp-core §8.7.1, wmp-transport §4.3.1). A request
//! that names another principal's session reaches no handler, and its
//! answer equals the answer for a session that does not exist.
//!
//! One row per method class: deliver, ack, poll and flow start.

use std::sync::{Arc, Mutex};

use serde_json::{json, Value};

use wmp_core::context::RequestContext;
use wmp_core::handler::{Handler, HandlerError};
use wmp_core::methods::{
    FlowStartParams, FlowStartResult, MessageAckParams, MessageDeliverParams, MessagePollParams,
    MessagePollResult, SessionCreateParams, SessionCreateResult,
};
use wmp_core::peer::{Peer, PeerBuilder};
use wmp_core::principal::Principal;
use wmp_core::session::{MemorySessionStore, SessionStore};
use wmp_core::sessionservice::{SessionHandler, SessionService, SessionServiceConfig};
use wmp_core::version::Version;

/// A session handler that records each message and flow method that
/// reaches it.
struct Recording {
    session: SessionHandler,
    reached: Mutex<Vec<&'static str>>,
}

impl Recording {
    fn reach(&self, method: &'static str) {
        self.reached.lock().expect("the record lock").push(method);
    }

    fn take(&self) -> Vec<&'static str> {
        std::mem::take(&mut *self.reached.lock().expect("the record lock"))
    }
}

impl Handler for Recording {
    fn session_store(&self) -> Option<Arc<dyn SessionStore>> {
        self.session.session_store()
    }

    fn supported_versions(&self) -> &[Version] {
        self.session.supported_versions()
    }

    fn session_create(
        &self,
        ctx: &RequestContext,
        params: &SessionCreateParams,
    ) -> Result<SessionCreateResult, HandlerError> {
        self.session.session_create(ctx, params)
    }

    fn message_deliver(
        &self,
        _ctx: &RequestContext,
        _params: &MessageDeliverParams,
    ) -> Result<(), HandlerError> {
        self.reach("wmp.message.deliver");
        Ok(())
    }

    fn message_ack(&self, _ctx: &RequestContext, _params: &MessageAckParams) {
        self.reach("wmp.message.ack");
    }

    fn message_poll(
        &self,
        _ctx: &RequestContext,
        params: &MessagePollParams,
    ) -> Result<MessagePollResult, HandlerError> {
        self.reach("wmp.message.poll");
        Ok(MessagePollResult {
            wmp: params.wmp.clone(),
            messages: Vec::new(),
        })
    }

    fn flow_start(
        &self,
        _ctx: &RequestContext,
        params: &FlowStartParams,
    ) -> Result<FlowStartResult, HandlerError> {
        self.reach("wmp.flow.start");
        Ok(FlowStartResult {
            wmp: params.wmp.clone(),
            flow_id: params.flow_id.clone(),
            flow_type: params.flow_type.clone(),
        })
    }
}

fn peer() -> (Arc<Peer>, Arc<Recording>) {
    let counter = std::sync::atomic::AtomicU64::new(0);
    let service = SessionService::new(SessionServiceConfig {
        store: Some(Arc::new(MemorySessionStore::new())),
        entropy: Some(Arc::new(move |bytes: &mut [u8]| {
            let n = counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            for (byte, value) in bytes.iter_mut().zip(n.to_le_bytes().iter().cycle()) {
                *byte = *value;
            }
            true
        })),
        ..SessionServiceConfig::default()
    })
    .expect("the service config is valid");
    let handler = Arc::new(Recording {
        session: SessionHandler::new(Arc::new(service), Arc::new(|| Ok(1_730_000_000))),
        reached: Mutex::new(Vec::new()),
    });
    (PeerBuilder::new(handler.clone()).build(), handler)
}

fn as_principal(subject: &str) -> RequestContext {
    RequestContext {
        principal: Some(Principal::new(subject, "acme")),
        ..RequestContext::default()
    }
}

/// Sends one message, answering the parsed response, or `None` for no
/// response.
fn send(peer: &Arc<Peer>, ctx: &RequestContext, message: &Value) -> Option<Value> {
    peer.handle_request_sync(ctx, &serde_json::to_vec(message).expect("serializes"))
        .expect("the peer answers")
        .map(|bytes| serde_json::from_slice(&bytes).expect("a JSON response"))
}

/// `method` naming `session`, as a request when `id` is `Some`.
fn message(method: &str, id: Option<&str>, session: &str) -> Value {
    let mut params = match method {
        "wmp.message.deliver" => {
            json!({ "to": [session], "content_type": "text/plain", "body": {} })
        }
        "wmp.message.ack" => json!({ "message_ids": ["msg-1"], "status": "received" }),
        "wmp.message.poll" => json!({}),
        _ => json!({ "flow_id": "flow-1", "flow_type": "test.flow", "params": {} }),
    };
    params["wmp"] = json!({ "version": "0.1", "session_id": session });
    let mut message = json!({ "jsonrpc": "2.0", "method": method, "params": params });
    if let Some(id) = id {
        message["id"] = json!(id);
    }
    message
}

#[test]
fn only_the_owner_reaches_the_handler() {
    let (peer, handler) = peer();
    let alice = as_principal("alice");
    let mallory = as_principal("mallory");
    let created = send(
        &peer,
        &alice,
        &json!({
            "jsonrpc": "2.0", "id": "c1", "method": "wmp.session.create",
            "params": { "wmp": { "version": "0.1" } }
        }),
    )
    .expect("the create answers");
    let session = created["result"]["wmp"]["session_id"]
        .as_str()
        .expect("the session id")
        .to_owned();

    let rows = [
        ("wmp.message.deliver", None),
        ("wmp.message.ack", None),
        ("wmp.message.poll", Some("r1")),
        ("wmp.flow.start", Some("r1")),
    ];
    for (method, id) in rows {
        let foreign = send(&peer, &mallory, &message(method, id, &session));
        let unknown = send(&peer, &mallory, &message(method, id, "ses-unknown"));
        assert_eq!(handler.take(), Vec::<&str>::new(), "{method}: refused");
        match id {
            None => assert_eq!((&foreign, &unknown), (&None, &None), "{method}: dropped"),
            Some(_) => {
                let foreign = foreign.expect("a request answers");
                assert_eq!(foreign["error"]["code"], -31000, "{method}: {foreign}");
                assert_eq!(
                    foreign.to_string().replace(&session, "ses-unknown"),
                    unknown.expect("a request answers").to_string(),
                    "{method}: the foreign answer equals the unknown one"
                );
            }
        }
        send(&peer, &alice, &message(method, id, &session));
        assert_eq!(handler.take(), vec![method], "{method}: the owner passes");
    }

    let anonymous = send(
        &peer,
        &RequestContext::default(),
        &message("wmp.message.poll", Some("r1"), &session),
    )
    .expect("a request answers");
    assert_eq!(anonymous["error"]["code"], -31002, "{anonymous}");
    assert_eq!(handler.take(), Vec::<&str>::new(), "anonymous: refused");
}
