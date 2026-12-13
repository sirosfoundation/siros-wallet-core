//! Security invariants at the peer boundary (wmp-core §4.2.3, §5.1,
//! §8.7.1; wmp-transport §4.3.1).
//!
//! The independent properties are authorization and fail-closed dispatch:
//! one principal must never supply another session's flow outcome or mutate
//! its MLS state, and a negotiated encryption requirement must never reach a
//! message handler as plaintext. Handler counters are independent oracles for
//! the absence of every side effect, not snapshots of the implementation.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use serde_json::{json, Value};
use wmp_core::context::RequestContext;
use wmp_core::error::{
    ERR_ENCRYPTION_REQUIRED, ERR_GROUP_NOT_FOUND, ERR_NOT_AUTHORIZED, ERR_SESSION_NOT_FOUND,
};
use wmp_core::handler::{Handler, HandlerError};
use wmp_core::methods::{
    FlowCompleteParams, FlowStartParams, FlowStartResult, SessionCloseParams, SessionCreateParams,
    SessionCreateResult, SessionResumeParams, SessionResumeResult,
};
use wmp_core::mls::{
    GroupAddParams, GroupAddResult, GroupDirectory, MlsHandler, MlsProfile, METHOD_GROUP_ADD,
};
use wmp_core::peer::{Peer, PeerBuilder};
use wmp_core::principal::Principal;
use wmp_core::profile::Profile;
use wmp_core::session::{MemorySessionStore, Session, SessionStore};
use wmp_core::sessionservice::{SessionHandler, SessionService, SessionServiceConfig};
use wmp_core::types::{Capabilities, Metadata, SecurityMode};
use wmp_core::version::Version;

fn entropy() -> wmp_core::sessionservice::EntropyFn {
    let counter = Arc::new(AtomicUsize::new(0));
    Arc::new(move |bytes: &mut [u8]| {
        let n = counter.fetch_add(1, Ordering::SeqCst);
        for (index, byte) in bytes.iter_mut().enumerate() {
            *byte = (n >> (index % 8)) as u8;
        }
        true
    })
}

fn clock() -> wmp_core::sessionservice::Clock {
    Arc::new(|| 1_730_000_000)
}

fn principal(subject: &str) -> RequestContext {
    RequestContext {
        principal: Some(Principal::new(subject, "")),
        ..RequestContext::default()
    }
}

fn capabilities(names: &[&str]) -> Capabilities {
    Capabilities(
        names
            .iter()
            .map(|name| {
                (
                    (*name).to_owned(),
                    serde_json::from_str::<Box<serde_json::value::RawValue>>("{}")
                        .expect("empty capability parameters"),
                )
            })
            .collect(),
    )
}

fn service(store: Arc<MemorySessionStore>, supported: Capabilities) -> Arc<SessionService> {
    Arc::new(
        SessionService::new(SessionServiceConfig {
            store: Some(store),
            supported,
            security_modes: vec!["tls".to_owned(), "mls-optional".to_owned()],
            entropy: Some(entropy()),
            ..SessionServiceConfig::default()
        })
        .expect("valid session service"),
    )
}

fn request(peer: &Arc<Peer>, ctx: &RequestContext, method: &str, params: Value) -> Value {
    let body = json!({
        "jsonrpc": "2.0",
        "id": "security-check",
        "method": method,
        "params": params,
    });
    let response = peer
        .handle_request_sync(ctx, &serde_json::to_vec(&body).expect("request JSON"))
        .expect("dispatch succeeds")
        .expect("a request has a response");
    serde_json::from_slice(&response).expect("response JSON")
}

fn create_session(peer: &Arc<Peer>, ctx: &RequestContext, security: Value) -> String {
    let answer = request(
        peer,
        ctx,
        "wmp.session.create",
        json!({
            "wmp": {"version": "0.1"},
            "capabilities_offered": {"messaging": {}, "flows": {}},
            "security": security,
        }),
    );
    answer
        .pointer("/result/wmp/session_id")
        .and_then(Value::as_str)
        .expect("session created")
        .to_owned()
}

#[derive(Default)]
struct FlowObserver {
    starts: AtomicUsize,
    completions: AtomicUsize,
    errors: AtomicUsize,
}

impl Profile for FlowObserver {
    fn name(&self) -> String {
        "flow-observer".to_owned()
    }

    fn capabilities(&self) -> Vec<String> {
        vec!["flows".to_owned()]
    }

    fn init(&self, _ctx: Arc<dyn wmp_core::profile::PeerContext>) -> Result<(), HandlerError> {
        Ok(())
    }

    fn flow_types(&self) -> Vec<String> {
        vec!["approval".to_owned()]
    }

    fn start_flow(
        &self,
        _ctx: &RequestContext,
        params: &FlowStartParams,
    ) -> Result<FlowStartResult, HandlerError> {
        self.starts.fetch_add(1, Ordering::SeqCst);
        Ok(FlowStartResult {
            wmp: Metadata::default(),
            flow_id: params.flow_id.clone(),
            flow_type: params.flow_type.clone(),
        })
    }

    fn handle_complete(&self, _ctx: &RequestContext, _params: &FlowCompleteParams) {
        self.completions.fetch_add(1, Ordering::SeqCst);
    }

    fn handle_error(&self, _ctx: &RequestContext, _params: &wmp_core::methods::FlowErrorParams) {
        self.errors.fetch_add(1, Ordering::SeqCst);
    }
}

#[test]
fn a_foreign_principal_cannot_supply_another_sessions_flow_outcome() {
    let store = Arc::new(MemorySessionStore::new());
    let observer = Arc::new(FlowObserver::default());
    let peer = PeerBuilder::new(Arc::new(SessionHandler::new(
        service(store.clone(), capabilities(&["messaging", "flows"])),
        clock(),
    )))
    .session_store(store)
    .profile(observer.clone())
    .expect("profile registers")
    .build();
    let alice = principal("alice");
    let mallory = principal("mallory");
    let session = create_session(&peer, &alice, json!({"mode": "tls"}));

    for (flow_id, method) in [
        ("flow-complete", "wmp.flow.complete"),
        ("flow-error", "wmp.flow.error"),
    ] {
        let started = request(
            &peer,
            &alice,
            "wmp.flow.start",
            json!({
                "wmp": {"version": "0.1", "session_id": session},
                "flow_id": flow_id,
                "flow_type": "approval",
            }),
        );
        assert!(
            started.get("error").is_none(),
            "owner starts flow: {started}"
        );

        let mut params = json!({
            "wmp": {"version": "0.1", "session_id": session},
            "flow_id": flow_id,
            "result": {"attacker_controlled": true},
            "code": 1,
            "message": "attacker controlled",
        });
        let foreign = request(&peer, &mallory, method, params.clone());
        params["wmp"]["session_id"] = json!("ses-never-existed");
        let unknown = request(&peer, &mallory, method, params.clone());
        params["wmp"]["session_id"] = json!(session.clone());
        // The refusal is the same function of the attacker's request in both
        // worlds: only the recovery data's session id differs, and it echoes
        // the id that request supplied. It therefore carries no existence
        // signal (wmp-transport §4.3.1), while preserving the #104/#48
        // recovery contract.
        assert_eq!(foreign["error"]["code"], unknown["error"]["code"]);
        assert_eq!(foreign["error"]["message"], unknown["error"]["message"]);
        assert_eq!(
            foreign["error"]["data"]["capability"],
            unknown["error"]["data"]["capability"]
        );
        assert_eq!(foreign["error"]["data"]["session_id"], session);
        assert_eq!(
            unknown["error"]["data"]["session_id"],
            "ses-never-existed"
        );
        assert_eq!(
            foreign.pointer("/error/code"),
            Some(&json!(ERR_SESSION_NOT_FOUND))
        );

        // A notification has no error channel: it must disappear before the
        // route, not reach the pending operation with a forged result.
        params["wmp"]["sender"] = json!("mallory");
        let notification = json!({
            "jsonrpc": "2.0",
            "method": method,
            "params": params,
        });
        assert!(peer
            .handle_request_sync(
                &RequestContext::default(),
                &serde_json::to_vec(&notification).expect("notification JSON"),
            )
            .expect("notification dispatch")
            .is_none());

        let owned = request(
            &peer,
            &alice,
            method,
            json!({
                "wmp": {"version": "0.1", "session_id": session},
                "flow_id": flow_id,
                "result": {"owner_controlled": true},
                "code": 0,
                "message": "done",
            }),
        );
        assert!(
            owned.get("error").is_none(),
            "owner outcome routes: {owned}"
        );
    }
    assert_eq!(observer.starts.load(Ordering::SeqCst), 2);
    assert_eq!(observer.completions.load(Ordering::SeqCst), 1);
    assert_eq!(observer.errors.load(Ordering::SeqCst), 1);
}

#[derive(Default)]
struct MlsObserver {
    adds: AtomicUsize,
}

impl MlsHandler for MlsObserver {
    fn group_add(
        &self,
        _ctx: &RequestContext,
        params: &GroupAddParams,
    ) -> Result<GroupAddResult, HandlerError> {
        self.adds.fetch_add(1, Ordering::SeqCst);
        Ok(GroupAddResult {
            wmp: params.wmp.clone(),
            epoch: 1,
        })
    }
}

struct Directory;
impl GroupDirectory for Directory {
    fn session_group(&self, _session_id: &str) -> String {
        "group-one".to_owned()
    }

    fn group_member(&self, group_id: &str, participant: &str) -> bool {
        group_id == "group-one" && participant == "alice"
    }
}

fn mls_peer(
    store: Arc<MemorySessionStore>,
    observer: Arc<MlsObserver>,
    with_directory: bool,
) -> Arc<Peer> {
    let handler: Arc<dyn MlsHandler> = observer;
    let profile = if with_directory {
        MlsProfile::new_with_directory(handler, Arc::new(Directory))
    } else {
        MlsProfile::new(handler)
    };
    PeerBuilder::new(Arc::new(NoopHandler))
        .session_store(store)
        .profile(profile)
        .expect("MLS profile registers")
        .build()
}

struct NoopHandler;
impl Handler for NoopHandler {}

fn owned_mls_session(store: &Arc<MemorySessionStore>, owner: &Principal) {
    store
        .create(Session {
            id: "ses-mls".to_owned(),
            owner: owner.key(),
            security: SecurityMode {
                mode: "mls".to_owned(),
                ..SecurityMode::default()
            },
            ..Session::default()
        })
        .expect("MLS session seeds");
}

fn add_params(sender: Option<&str>) -> Value {
    let mut wmp = json!({"version": "0.1", "session_id": "ses-mls"});
    if let Some(sender) = sender {
        wmp["sender"] = json!(sender);
    }
    json!({
        "wmp": wmp,
        "participant": "did:key:z6MkNew",
        "commit": "commit",
        "welcome": "welcome",
    })
}

#[test]
fn mls_dispatch_requires_ownership_and_principal_bound_membership() {
    let store = Arc::new(MemorySessionStore::new());
    let alice = Principal::new("alice", "");
    owned_mls_session(&store, &alice);
    let observer = Arc::new(MlsObserver::default());
    let peer = mls_peer(store.clone(), observer.clone(), true);

    for ctx in [RequestContext::default(), principal("mallory")] {
        let refused = request(&peer, &ctx, METHOD_GROUP_ADD, add_params(Some("alice")));
        assert_eq!(
            refused.pointer("/error/code"),
            Some(&json!(ERR_SESSION_NOT_FOUND))
        );
    }
    let spoofed = request(
        &peer,
        &principal("alice"),
        METHOD_GROUP_ADD,
        add_params(Some("mallory")),
    );
    assert_eq!(
        spoofed.pointer("/error/code"),
        Some(&json!(ERR_NOT_AUTHORIZED))
    );
    assert_eq!(observer.adds.load(Ordering::SeqCst), 0);

    // No sender claim is needed: membership uses the identifier bound to the
    // authenticated principal at the peer boundary, not attacker JSON.
    let owned = request(
        &peer,
        &principal("alice"),
        METHOD_GROUP_ADD,
        add_params(None),
    );
    assert!(
        owned.get("error").is_none(),
        "owned member add runs: {owned}"
    );
    assert_eq!(observer.adds.load(Ordering::SeqCst), 1);

    let without_directory = mls_peer(store, observer.clone(), false);
    let refused = request(
        &without_directory,
        &principal("alice"),
        METHOD_GROUP_ADD,
        add_params(None),
    );
    assert_eq!(
        refused.pointer("/error/code"),
        Some(&json!(ERR_GROUP_NOT_FOUND))
    );
    assert_eq!(observer.adds.load(Ordering::SeqCst), 1);
}

struct EncryptionHandler {
    sessions: SessionHandler,
    deliveries: AtomicUsize,
}

impl Handler for EncryptionHandler {
    fn session_create(
        &self,
        ctx: &RequestContext,
        params: &SessionCreateParams,
    ) -> Result<SessionCreateResult, HandlerError> {
        self.sessions.create(1_730_000_000, ctx, params)
    }

    fn session_resume(
        &self,
        ctx: &RequestContext,
        params: &SessionResumeParams,
    ) -> Result<SessionResumeResult, HandlerError> {
        self.sessions.resume(1_730_000_000, ctx, params)
    }

    fn session_close(&self, ctx: &RequestContext, params: &SessionCloseParams) {
        self.sessions.close(1_730_000_000, ctx, params);
    }

    fn session_store(&self) -> Option<Arc<dyn SessionStore>> {
        self.sessions.session_store()
    }

    fn supported_versions(&self) -> &[Version] {
        self.sessions.supported_versions()
    }

    fn message_deliver(
        &self,
        _ctx: &RequestContext,
        _params: &wmp_core::methods::MessageDeliverParams,
    ) {
        self.deliveries.fetch_add(1, Ordering::SeqCst);
    }
}

#[test]
fn negotiated_encryption_is_preserved_and_plaintext_never_reaches_the_handler() {
    let store = Arc::new(MemorySessionStore::new());
    let handler = Arc::new(EncryptionHandler {
        sessions: SessionHandler::new(
            service(store.clone(), capabilities(&["messaging", "flows"])),
            clock(),
        ),
        deliveries: AtomicUsize::new(0),
    });
    let peer = PeerBuilder::new(handler.clone())
        .session_store(store.clone())
        .build();
    let alice = principal("alice");
    let session = create_session(
        &peer,
        &alice,
        json!({
            "mode": "mls-optional",
            "min_tls_version": "1.3",
            "cipher_suites": [1, 2],
            "mls_group_info": "group-info",
            "encrypted_capabilities": ["messaging"],
        }),
    );
    let stored = store
        .get(&session)
        .expect("store answers")
        .expect("created session");
    assert_eq!(stored.security.mode, "mls-optional");
    assert_eq!(stored.security.min_tls_version, "1.3");
    assert_eq!(stored.security.cipher_suites, vec![1, 2]);
    assert_eq!(stored.security.cipher_suite, Some(1));
    assert_eq!(stored.security.mls_group_info, "group-info");
    assert_eq!(stored.security.encrypted_capabilities, vec!["messaging"]);

    let plaintext = request(
        &peer,
        &alice,
        "wmp.message.deliver",
        json!({
            "wmp": {"version": "0.1", "session_id": session},
            "to": [session],
            "content_type": "text/plain",
            "body": "must not be delivered",
        }),
    );
    assert_eq!(
        plaintext.pointer("/error/code"),
        Some(&json!(ERR_ENCRYPTION_REQUIRED))
    );
    assert_eq!(handler.deliveries.load(Ordering::SeqCst), 0);

    let encrypted = request(
        &peer,
        &alice,
        "wmp.message.deliver",
        json!({
            "wmp": {"version": "0.1", "session_id": session, "encrypted": true, "epoch": 0},
            "to": [session],
            "ciphertext": "opaque-mls-message",
        }),
    );
    assert!(
        encrypted.get("error").is_none(),
        "MLS envelope passes: {encrypted}"
    );
    assert_eq!(handler.deliveries.load(Ordering::SeqCst), 1);
}
