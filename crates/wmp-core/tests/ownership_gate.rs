//! The session-ownership gate (#275): a request that carries an
//! authenticated principal resolves the session it names only when the
//! principal owns it — wmp-core §8.7.1, "a credential for a different
//! principal is refused **as for an unknown session**".
//!
//! The property under test is the spec's indistinguishability
//! (wmp-transport §4.3.1): a request naming another principal's session
//! and the same request after that session is deleted answer with the
//! SAME error bytes, so the caller cannot use the engine as a
//! session-id enumeration oracle. The refusal is asserted byte for byte,
//! not code for code — the bytes are what a caller sees.

use std::sync::Arc;

use serde_json::{json, Value};

use wmp_core::context::RequestContext;
use wmp_core::handler::HandlerError;
use wmp_core::methods::{FlowStartParams, FlowStartResult};
use wmp_core::peer::{Peer, PeerBuilder};
use wmp_core::principal::Principal;
use wmp_core::profile::Profile;
use wmp_core::session::{owned_session, MemorySessionStore, Session, SessionStore};
use wmp_core::sessionservice::{SessionHandler, SessionService, SessionServiceConfig};
use wmp_core::types::{Capabilities, Metadata};

/// A deterministic entropy source: every call yields a different counter
/// value, so session ids are distinct per request.
fn counter_entropy() -> wmp_core::sessionservice::EntropyFn {
    let counter = Arc::new(std::sync::atomic::AtomicU64::new(0));
    Arc::new(move |bytes: &mut [u8]| {
        let n = counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        for (i, b) in bytes.iter_mut().enumerate() {
            *b = (n >> (i % 8)) as u8;
        }
        true
    })
}

/// A fixed clock: the service never reads the wall clock.
fn fixed_clock() -> wmp_core::sessionservice::Clock {
    Arc::new(|| 1_730_000_000)
}

/// A profile whose flows arrive only when a session resolved and carried
/// the `flows` capability: its start counter observes what the gate let
/// through.
struct CountingProfile {
    starts: std::sync::atomic::AtomicUsize,
}

impl CountingProfile {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            starts: std::sync::atomic::AtomicUsize::new(0),
        })
    }

    fn starts(&self) -> usize {
        self.starts.load(std::sync::atomic::Ordering::SeqCst)
    }
}

impl Profile for CountingProfile {
    fn name(&self) -> String {
        "counting".to_owned()
    }

    fn capabilities(&self) -> Vec<String> {
        Vec::new()
    }

    fn init(&self, _ctx: Arc<dyn wmp_core::profile::PeerContext>) -> Result<(), HandlerError> {
        Ok(())
    }

    fn flow_types(&self) -> Vec<String> {
        vec!["oid4vci".to_owned()]
    }

    fn required_capability(&self, _flow_type: &str) -> String {
        "flows".to_owned()
    }

    fn start_flow(
        &self,
        _ctx: &RequestContext,
        params: &FlowStartParams,
    ) -> Result<FlowStartResult, HandlerError> {
        let _ = self
            .starts
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Ok(FlowStartResult {
            wmp: Metadata::default(),
            flow_id: params.flow_id.clone(),
            flow_type: params.flow_type.clone(),
        })
    }
}

/// The peer of the engine-server shape: a session service over an
/// in-memory store, one profile recording the starts that reach it.
fn gated_peer() -> (Arc<Peer>, Arc<MemorySessionStore>, Arc<CountingProfile>) {
    let store = Arc::new(MemorySessionStore::new());
    let supported = Capabilities(
        [(
            "flows".to_owned(),
            serde_json::from_str::<Box<serde_json::value::RawValue>>(r#"{"max_flows":16}"#)
                .expect("parse capability"),
        )]
        .into_iter()
        .collect(),
    );
    let service = Arc::new(
        SessionService::new(SessionServiceConfig {
            store: Some(store.clone()),
            supported,
            entropy: Some(counter_entropy()),
            ..SessionServiceConfig::default()
        })
        .expect("the service config is valid"),
    );
    let handler = Arc::new(SessionHandler::new(service, fixed_clock()));
    let profile = CountingProfile::new();
    let peer = PeerBuilder::new(handler)
        .session_store(store.clone())
        .profile(profile.clone())
        .expect("register the counting profile")
        .build();
    (peer, store, profile)
}

/// The request context of `subject` in `tenant` — the transport's
/// authenticated principal.
fn ctx_of(subject: &str, tenant: &str) -> RequestContext {
    RequestContext {
        principal: Some(Principal::new(subject, tenant)),
        ..RequestContext::default()
    }
}

/// `wmp.session.create` under `ctx`, offering the `flows` capability;
/// answers the created session id.
fn create_session(peer: &Arc<Peer>, ctx: &RequestContext) -> String {
    let body = json!({
        "jsonrpc": "2.0",
        "id": "c1",
        "method": "wmp.session.create",
        "params": {
            "wmp": { "version": "0.1" },
            "capabilities_offered": { "flows": {} },
            "security": { "mode": "tls" },
        }
    });
    let response = peer
        .handle_request_sync(ctx, &serde_json::to_vec(&body).expect("serializes"))
        .expect("the create answers")
        .expect("the create answers a payload");
    let value: Value = serde_json::from_slice(&response).expect("a JSON response");
    value["result"]["wmp"]["session_id"]
        .as_str()
        .expect("the session id")
        .to_owned()
}

/// The raw response bytes of one `wmp.flow.start` naming `session_id`
/// under `ctx`. The request id is fixed, so two calls' bytes differ only
/// in what the PEER answered.
fn start_bytes(peer: &Arc<Peer>, ctx: &RequestContext, session_id: &str) -> Vec<u8> {
    start_bytes_of_flow(peer, ctx, session_id, "flow-gate")
}

/// One flow start naming `flow_id` — the id is the caller's to choose
/// (wmp-core §6.1, spec #83: an id the session already used is refused
/// `-31006` before any gate, so each start here names its own).
fn start_bytes_of_flow(
    peer: &Arc<Peer>,
    ctx: &RequestContext,
    session_id: &str,
    flow_id: &str,
) -> Vec<u8> {
    let body = json!({
        "jsonrpc": "2.0",
        "id": flow_id,
        "method": "wmp.flow.start",
        "params": {
            "wmp": { "version": "0.1", "session_id": session_id },
            "flow_id": flow_id,
            "flow_type": "oid4vci",
        }
    });
    peer.handle_request_sync(ctx, &serde_json::to_vec(&body).expect("serializes"))
        .expect("the start answers a response")
        .expect("the start answers a payload")
}

/// The gate's own contract (wmp-core §8.7.1): the owner's session
/// resolves, and a different principal's session does not — exactly as
/// little as an id the store never held. An unauthenticated principal
/// owns nothing, so it resolves no session at all. The store's own
/// answer is unwrapped separately (`expect("the store answers")`), so
/// the assertions test the gate, never a backend failure read as a
/// refusal (#228).
#[test]
fn owned_session_resolves_only_for_the_owner() {
    let store = MemorySessionStore::new();
    let alice = Principal::new("alice", "acme");
    store
        .create(Session {
            id: "ses-alice".to_owned(),
            owner: alice.key(),
            ..Session::default()
        })
        .expect("create");

    let resolved = owned_session(&store, &alice, "ses-alice");
    assert_eq!(
        resolved
            .expect("the store answers")
            .expect("the owner's session resolves")
            .id,
        "ses-alice"
    );
    // A different principal, and an unknown id: the same None.
    let mallory = Principal::new("mallory", "acme");
    assert!(
        owned_session(&store, &mallory, "ses-alice")
            .expect("the store answers")
            .is_none(),
        "a foreign principal's session is refused"
    );
    assert!(
        owned_session(&store, &alice, "ses-never-was")
            .expect("the store answers")
            .is_none(),
        "an unknown session is refused"
    );
    // Unauthenticated (no subject): nothing resolves, fail closed.
    let anonymous = Principal::default();
    assert!(
        owned_session(&store, &anonymous, "ses-alice")
            .expect("the store answers")
            .is_none(),
        "an unauthenticated principal owns nothing"
    );
}

/// The indistinguishability the transport's §4.3.1 demands, answered at
/// the peer: a start from principal B naming A's live session, and the
/// same start once that session is deleted, produce the SAME error
/// bytes — B cannot tell "exists, not yours" from "never existed". The
/// owner's own start reached the profile in between, proving the
/// refusal is the ownership gate's, not the capability gate's.
#[test]
fn a_foreign_session_is_as_unresolvable_as_an_unknown_one() {
    let (peer, store, profile) = gated_peer();
    let alice = ctx_of("alice", "acme");
    let mallory = ctx_of("mallory", "acme");
    let session = create_session(&peer, &alice);

    // The owner's start reaches the profile — the control that the
    // session is live and carries the capability.
    let owner_answer = start_bytes(&peer, &alice, &session);
    let owner_value: Value =
        serde_json::from_slice(&owner_answer).expect("the owner's start answers");
    assert!(
        owner_value.get("result").is_some(),
        "the owner's start passed the gate: {owner_value}"
    );
    assert_eq!(profile.starts(), 1, "the profile ran the owner's start");

    // The foreign start: same session, B's principal, a fresh flow id
    // (the owner's start above spent `flow-gate` for the session —
    // wmp-core §6.1: a used id is refused `-31006` before any gate).
    // Then A's session is deleted from the store, and B's start is
    // repeated verbatim.
    let foreign = start_bytes_of_flow(&peer, &mallory, &session, "flow-gate-foreign");
    store
        .delete(&session)
        .expect("the owner's session leaves the store");
    let unknown = start_bytes_of_flow(&peer, &mallory, &session, "flow-gate-foreign");

    assert_eq!(
        foreign,
        unknown,
        "wmp-transport §4.3.1: a session owned by a different principal and an unknown session are indistinguishable"
    );
    let refused: Value = serde_json::from_slice(&foreign).expect("the refusal is JSON");
    assert_eq!(
        refused["error"]["code"], -31000,
        "both answers are Session not found: {refused}"
    );
    assert_eq!(
        refused["error"]["message"], "Session not found",
        "the message both SDKs' WmpSession recovery keys on"
    );
    assert_eq!(profile.starts(), 1, "neither refusal reached the profile");
}
