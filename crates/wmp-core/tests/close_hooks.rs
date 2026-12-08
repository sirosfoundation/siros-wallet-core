//! The session-close hooks run after a close that the handler accepted,
//! and never after a refused one.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use serde_json::{json, Value};

use wmp_core::context::RequestContext;
use wmp_core::error::{RpcError, ERR_INTERNAL_ERROR};
use wmp_core::handler::{Handler, HandlerError};
use wmp_core::methods::{SessionCloseParams, SessionCreateParams, SessionCreateResult};
use wmp_core::peer::{Peer, PeerBuilder};
use wmp_core::principal::Principal;
use wmp_core::profile::{PeerContext, Profile};
use wmp_core::session::{MemorySessionStore, Session, SessionStore};
use wmp_core::sessionservice::{SessionHandler, SessionService, SessionServiceConfig};
use wmp_core::version::Version;

/// A session handler that refuses each close while `refuse` holds.
struct Closer {
    session: SessionHandler,
    refuse: AtomicBool,
}

impl Handler for Closer {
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

    fn session_close(
        &self,
        ctx: &RequestContext,
        params: &SessionCloseParams,
    ) -> Result<(), HandlerError> {
        if self.refuse.load(Ordering::SeqCst) {
            return Err(RpcError::code(ERR_INTERNAL_ERROR).into());
        }
        self.session.session_close(ctx, params)
    }
}

/// A profile that records the session of each close hook it runs.
#[derive(Default)]
struct Hook {
    closed: Mutex<Vec<String>>,
}

impl Profile for Hook {
    fn name(&self) -> String {
        "close-hook".to_owned()
    }

    fn capabilities(&self) -> Vec<String> {
        Vec::new()
    }

    fn init(&self, _ctx: Arc<dyn PeerContext>) -> Result<(), HandlerError> {
        Ok(())
    }

    fn has_session_hooks(&self) -> bool {
        true
    }

    fn on_session_close(
        &self,
        _ctx: &RequestContext,
        session: &Session,
        _params: &SessionCloseParams,
    ) {
        self.closed
            .lock()
            .expect("the record")
            .push(session.id.clone());
    }
}

fn send(peer: &Arc<Peer>, ctx: &RequestContext, message: &Value) -> Value {
    let bytes = peer
        .handle_request_sync(ctx, &serde_json::to_vec(message).expect("serializes"))
        .expect("the peer answers")
        .expect("a request gets an answer");
    serde_json::from_slice(&bytes).expect("a JSON response")
}

#[test]
fn only_an_accepted_close_runs_the_close_hooks() {
    let counter = std::sync::atomic::AtomicU64::new(0);
    let service = SessionService::new(SessionServiceConfig {
        store: Some(Arc::new(MemorySessionStore::new())),
        entropy: Some(Arc::new(move |bytes: &mut [u8]| {
            let n = counter.fetch_add(1, Ordering::SeqCst);
            for (byte, value) in bytes.iter_mut().zip(n.to_le_bytes().iter().cycle()) {
                *byte = *value;
            }
            true
        })),
        ..SessionServiceConfig::default()
    })
    .expect("the service config is valid");
    let handler = Arc::new(Closer {
        session: SessionHandler::new(Arc::new(service), Arc::new(|| Ok(1_730_000_000))),
        refuse: AtomicBool::new(true),
    });
    let peer = PeerBuilder::new(handler.clone()).build();
    let hook = Arc::new(Hook::default());
    peer.use_profile(hook.clone()).expect("the hook registers");
    let owner = RequestContext {
        principal: Some(Principal::new("alice", "acme")),
        ..RequestContext::default()
    };
    let created = send(
        &peer,
        &owner,
        &json!({"jsonrpc": "2.0", "id": "c", "method": "wmp.session.create",
                "params": {"wmp": {"version": "0.1"}}}),
    );
    let session = created["result"]["wmp"]["session_id"]
        .as_str()
        .expect("the session id")
        .to_owned();
    let close = json!({"jsonrpc": "2.0", "id": "x", "method": "wmp.session.close",
                       "params": {"wmp": {"version": "0.1", "session_id": session}}});

    let refused = send(&peer, &owner, &close);
    assert_eq!(refused["error"]["code"], ERR_INTERNAL_ERROR, "{refused}");
    assert!(
        hook.closed.lock().expect("the record").is_empty(),
        "a refused close runs no hook"
    );

    handler.refuse.store(false, Ordering::SeqCst);
    let closed = send(&peer, &owner, &close);
    assert!(closed.get("result").is_some(), "{closed}");
    assert_eq!(*hook.closed.lock().expect("the record"), [session]);
}
