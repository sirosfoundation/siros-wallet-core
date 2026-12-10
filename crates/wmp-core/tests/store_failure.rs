//! The store failure model (#228, wmp-core §3.8): a store that cannot
//! answer is never a session that does not exist. `-31000` sends a client
//! to §4.5.4's session recreation — a backend outage would destroy every
//! client's session state — and `-31002` burns an invitation the client
//! still holds, so the seams distinguish found (`-31000`/`-31002` answers)
//! from backend failure (`-32603`), and the fallback paths run only on a
//! genuine not-found.
//!
//! Driven through the peer exactly as the transport drives it, like
//! `capability_gate.rs`: raw JSON-RPC over `handle_request_sync`, a session
//! service over a store that can be told to fail the way a dead Valkey
//! does.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use serde_json::{json, Value};

use wmp_core::context::RequestContext;
use wmp_core::invitation::{Invitation, InvitationStore, MemoryInvitationStore};
use wmp_core::peer::{Peer, PeerBuilder};
use wmp_core::principal::Principal;
use wmp_core::session::{MemorySessionStore, Session, SessionStore, StoreError};
use wmp_core::sessionservice::{SessionHandler, SessionService, SessionServiceConfig};

/// A deterministic entropy source: every call yields a different counter
/// value, so session ids are distinct per request.
fn counter_entropy() -> wmp_core::sessionservice::EntropyFn {
    let counter = Arc::new(std::sync::atomic::AtomicU64::new(0));
    Arc::new(move |bytes: &mut [u8]| {
        let n = counter.fetch_add(1, Ordering::SeqCst);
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

/// The session store under test: the memory store, until `fail` is set,
/// when every operation answers the backend failure a dead Valkey does —
/// `Backend`, never `Unsupported` (which would run the service's fallback
/// paths) and never a silent `None` (#226's error mapping, driven as the
/// outage it models).
struct FailingStore {
    inner: MemorySessionStore,
    fail: AtomicBool,
    /// Fails only the rotation: the reads answer, so a resume reaches the
    /// rotation seam itself.
    fail_rotate: AtomicBool,
}

impl FailingStore {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: MemorySessionStore::new(),
            fail: AtomicBool::new(false),
            fail_rotate: AtomicBool::new(false),
        })
    }

    /// Every later operation answers the backend failure.
    fn fail(&self) {
        self.fail.store(true, Ordering::SeqCst);
    }

    /// Every later rotation answers the backend failure; reads stay
    /// healthy, so the resume reaches the rotation seam.
    fn fail_rotation(&self) {
        self.fail_rotate.store(true, Ordering::SeqCst);
    }

    fn failing(&self) -> bool {
        self.fail.load(Ordering::SeqCst)
    }

    fn down<T>(&self) -> Result<T, StoreError> {
        Err(StoreError::Backend("the store is down".to_owned()))
    }
}

impl SessionStore for FailingStore {
    fn create(&self, session: Session) -> Result<(), StoreError> {
        if self.failing() {
            return self.down();
        }
        self.inner.create(session)
    }

    fn get(&self, id: &str) -> Result<Option<Session>, StoreError> {
        if self.failing() {
            return self.down();
        }
        self.inner.get(id)
    }

    fn update(&self, session: Session) -> Result<(), StoreError> {
        if self.failing() {
            return self.down();
        }
        self.inner.update(session)
    }

    fn delete(&self, id: &str) -> Result<(), StoreError> {
        if self.failing() {
            return self.down();
        }
        self.inner.delete(id)
    }

    fn get_by_metadata(
        &self,
        now: i64,
        key: &str,
        value: &str,
    ) -> Result<Vec<Session>, StoreError> {
        if self.failing() {
            return self.down();
        }
        self.inner.get_by_metadata(now, key, value)
    }

    fn list(&self, now: i64) -> Result<Vec<Session>, StoreError> {
        if self.failing() {
            return self.down();
        }
        self.inner.list(now)
    }

    fn cleanup(&self, now: i64) -> Result<usize, StoreError> {
        if self.failing() {
            return self.down();
        }
        self.inner.cleanup(now)
    }

    // The rotation is implemented: a failure here must answer the
    // backend error itself, never `Unsupported`, which the service reads
    // as "run the non-atomic fallback path" (#226, #228).
    fn rotate_resumption_token(
        &self,
        now: i64,
        id: &str,
        old_token: &str,
        new_token: &str,
        expires_at: Option<i64>,
    ) -> Result<Session, StoreError> {
        if self.failing() || self.fail_rotate.load(Ordering::SeqCst) {
            return self.down();
        }
        self.inner
            .rotate_resumption_token(now, id, old_token, new_token, expires_at)
    }
}

/// The invitation store under test, over the same fail switch: a nonce the
/// store cannot answer for is never an invalid one (#228).
struct FailingInvitations {
    inner: MemoryInvitationStore,
    fail: Arc<AtomicBool>,
}

impl InvitationStore for FailingInvitations {
    fn put(
        &self,
        now: i64,
        nonce: &str,
        inv: &Invitation,
    ) -> Result<(), wmp_core::invitation::InvitationError> {
        if self.fail.load(Ordering::SeqCst) {
            return Err(wmp_core::invitation::InvitationError::Store(
                "the store is down".to_owned(),
            ));
        }
        self.inner.put(now, nonce, inv)
    }

    fn reserve(
        &self,
        now: i64,
        nonce: &str,
    ) -> Result<wmp_core::invitation::ReserveOutcome, wmp_core::invitation::InvitationError> {
        if self.fail.load(Ordering::SeqCst) {
            return Err(wmp_core::invitation::InvitationError::Store(
                "the store is down".to_owned(),
            ));
        }
        self.inner.reserve(now, nonce)
    }

    fn consume(&self, nonce: &str) -> Result<(), wmp_core::invitation::InvitationError> {
        if self.fail.load(Ordering::SeqCst) {
            return Err(wmp_core::invitation::InvitationError::Store(
                "the store is down".to_owned(),
            ));
        }
        self.inner.consume(nonce)
    }

    fn release(&self, nonce: &str) {
        self.inner.release(nonce);
    }

    fn cleanup(&self, now: i64) -> Result<usize, wmp_core::invitation::InvitationError> {
        if self.fail.load(Ordering::SeqCst) {
            return Err(wmp_core::invitation::InvitationError::Store(
                "the store is down".to_owned(),
            ));
        }
        self.inner.cleanup(now)
    }
}

/// A session service and its peer over the failing store: the
/// engine-server shape, with the outage switch in hand.
fn failing_peer() -> (Arc<Peer>, Arc<FailingStore>) {
    let store = FailingStore::new();
    let service = Arc::new(
        SessionService::new(SessionServiceConfig {
            store: Some(store.clone()),
            entropy: Some(counter_entropy()),
            ..SessionServiceConfig::default()
        })
        .expect("the service config is valid"),
    );
    let handler = Arc::new(SessionHandler::new(service, fixed_clock()));
    let peer = PeerBuilder::new(handler)
        .session_store(store.clone())
        .build();
    (peer, store)
}

/// The request context a principal rides.
fn ctx() -> RequestContext {
    RequestContext {
        principal: Some(Principal::new("wallet", "")),
        ..RequestContext::default()
    }
}

/// `wmp.session.create` through the peer, answering the parsed response.
fn create_session(peer: &Arc<Peer>, ctx: &RequestContext) -> Value {
    let body = json!({
        "jsonrpc": "2.0",
        "id": "c1",
        "method": "wmp.session.create",
        "params": { "wmp": { "version": "0.1" } },
    });
    let response = peer
        .handle_request_sync(ctx, &serde_json::to_vec(&body).expect("serializes"))
        .expect("create answers a response")
        .expect("create answers a payload");
    serde_json::from_slice(&response).expect("a JSON response")
}

/// `wmp.session.resume` through the peer for `session_id` with `token`.
fn resume_session(peer: &Arc<Peer>, ctx: &RequestContext, session_id: &str, token: &str) -> Value {
    let body = json!({
        "jsonrpc": "2.0",
        "id": "r1",
        "method": "wmp.session.resume",
        "params": {
            "wmp": { "version": "0.1" },
            "session_id": session_id,
            "resumption_token": token,
        },
    });
    let response = peer
        .handle_request_sync(ctx, &serde_json::to_vec(&body).expect("serializes"))
        .expect("resume answers a response")
        .expect("resume answers a payload");
    serde_json::from_slice(&response).expect("a JSON response")
}

/// `wmp.flow.start` through the peer, naming `session_id`: the request the
/// capability gate resolves the session for — the enrichment path whose
/// flattening the gdc 2026-11-17 repro showed answering `-31000` to every
/// connected wallet.
fn start_flow(peer: &Arc<Peer>, ctx: &RequestContext, session_id: &str) -> Value {
    let body = json!({
        "jsonrpc": "2.0",
        "id": "f1",
        "method": "wmp.flow.start",
        "params": {
            "wmp": { "version": "0.1", "session_id": session_id },
            "flow_id": "flow-failure",
            "flow_type": "oid4vci",
        }
    });
    let response = peer
        .handle_request_sync(ctx, &serde_json::to_vec(&body).expect("serializes"))
        .expect("the start answers a response")
        .expect("the start answers a payload");
    serde_json::from_slice(&response).expect("a JSON response")
}

/// A resume of a session whose store cannot answer answers `-32603`
/// Internal error, never `-31000` Session not found — wmp-core §3.8 keeps
/// the codes apart, and §4.5.4's client recovery drops the session state on
/// exactly `-31000`, which a store outage must never trigger (#228).
#[test]
fn a_resume_under_a_store_failure_answers_the_internal_error() {
    let (peer, store) = failing_peer();
    let ctx = ctx();
    let create = create_session(&peer, &ctx);
    let session_id = create["result"]["wmp"]["session_id"]
        .as_str()
        .expect("the session id")
        .to_owned();
    let token = create["result"]["resumption_token"]
        .as_str()
        .expect("the resumption token")
        .to_owned();

    // The outage: the store answers nothing.
    store.fail();
    let answer = resume_session(&peer, &ctx, &session_id, &token);
    assert_eq!(answer["error"]["code"], -32603, "the internal error");
    assert_eq!(answer["error"]["message"], "Internal error");
}

/// A resume of a session that genuinely does not exist still answers
/// `-31000` with its standard message — the code both SDKs' `WmpSession`
/// recovery keys on — so the failure model sharpens the outage answer
/// without blunting the not-found one (wmp-core §3.8).
#[test]
fn a_resume_of_a_missing_session_still_answers_session_not_found() {
    let (peer, _store) = failing_peer();
    let answer = resume_session(&peer, &ctx(), "ses-never-created", "rt-any");
    assert_eq!(answer["error"]["code"], -31000);
    assert_eq!(answer["error"]["message"], "Session not found");
}

/// A flow start naming a session the store cannot answer for answers
/// `-32603`, never `-31000`: the gdc 2026-11-17 class — every connected
/// wallet's start answered "Session not found" over a store outage, and
/// the recovery re-created every session within 110ms (#228).
#[test]
fn a_flow_start_under_a_store_failure_answers_the_internal_error() {
    let (peer, store) = failing_peer();
    let ctx = ctx();
    let session_id = create_session(&peer, &ctx)["result"]["wmp"]["session_id"]
        .as_str()
        .expect("the session id")
        .to_owned();

    store.fail();
    let answer = start_flow(&peer, &ctx, &session_id);
    assert_eq!(answer["error"]["code"], -32603, "the internal error");
    assert_eq!(answer["error"]["message"], "Internal error");
}

/// A session create whose store cannot answer answers `-32603`: the
/// create's fallback path (create-if-absent unsupported, then a read) must
/// not read a failed store as an absent session and create over it (#228).
#[test]
fn a_create_under_a_store_failure_answers_the_internal_error() {
    let (peer, store) = failing_peer();
    store.fail();
    let answer = create_session(&peer, &ctx());
    assert_eq!(answer["error"]["code"], -32603, "the internal error");
    assert_eq!(answer["error"]["message"], "Internal error");
}

/// A nonce check whose store cannot answer answers `-32603`, never `-31002`
/// Not authorized — the invalid-nonce answer burns the client's invitation,
/// and wmp-invitation §2.4's single-use is only safe when the store's
/// answer is (#228): a reserve under an outage answers the internal
/// error, never the `-31002` a client would read as a burnt invitation.
#[test]
fn a_nonce_check_under_a_store_failure_answers_the_internal_error() {
    let invitations = Arc::new(FailingInvitations {
        inner: MemoryInvitationStore::new(),
        fail: Arc::new(AtomicBool::new(false)),
    });
    let inv = Invitation {
        nonce: "inv-nonce-1".to_owned(),
        ..Invitation::default()
    };
    invitations
        .put(1_730_000_000, &inv.nonce, &inv)
        .expect("the healthy store puts");

    // A genuinely unknown nonce: the caller's own refusal.
    let refusal = wmp_core::invitation::start_invitation_create(
        invitations.clone(),
        1_730_000_000,
        "inv-unknown",
        None,
    )
    .expect_err("an unknown nonce refuses");
    assert_eq!(refusal.to_rpc().code, -31002, "Not authorized");

    // The outage: the same check answers the internal error.
    invitations.fail.store(true, Ordering::SeqCst);
    let refusal = wmp_core::invitation::start_invitation_create(
        invitations.clone(),
        1_730_000_000,
        &inv.nonce,
        None,
    )
    .expect_err("the outage refuses");
    assert_eq!(refusal.to_rpc().code, -32603, "the internal error");
}

/// A sweep whose store cannot answer answers the internal error, never a
/// count it could not compute (#228: `sweep`'s fallback runs the store's
/// own `cleanup`, whose failures propagate).
#[test]
fn a_sweep_under_a_store_failure_answers_the_internal_error() {
    let store = FailingStore::new();
    let service = Arc::new(
        SessionService::new(SessionServiceConfig {
            store: Some(store.clone()),
            entropy: Some(counter_entropy()),
            ..SessionServiceConfig::default()
        })
        .expect("the service config is valid"),
    );
    store.fail();
    let refusal = service.sweep(1_730_000_000).expect_err("the sweep refuses");
    assert_eq!(refusal.to_rpc().code, -32603, "the internal error");
}

/// A rotation the store cannot answer for does not run the service's
/// non-atomic fallback: the reads answer (the resume reaches the rotation
/// seam), the rotation fails, and the error propagates as the internal
/// error — where a fallback-triggering mapping would have re-read the
/// healthy store and rotated through the racy path (#226, #228).
#[test]
fn a_rotation_under_a_store_failure_reports_the_backend_error() {
    let (peer, store) = failing_peer();
    let ctx = ctx();
    let create = create_session(&peer, &ctx);
    let session_id = create["result"]["wmp"]["session_id"]
        .as_str()
        .expect("the session id")
        .to_owned();
    let token = create["result"]["resumption_token"]
        .as_str()
        .expect("the resumption token")
        .to_owned();

    store.fail_rotation();
    let answer = resume_session(&peer, &ctx, &session_id, &token);
    assert_eq!(answer["error"]["code"], -32603, "no fallback ran");
}

/// The file store's contract answers a genuinely absent session with the
/// session's own not-found on rotation — never `Unsupported`, which the
/// service reads as "run the fallback path" — and its rotation failures
/// answer the backend error, keeping the same seam as the memory and
/// Valkey stores (the trait's documented contract, wmp-core §4.5.2's
/// token dying with the session).
#[test]
fn the_file_store_rotation_answers_the_contract_not_the_fallback_trigger() {
    let dir = std::env::temp_dir().join(format!(
        "wmp-core-store-failure-test-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("the temp dir");
    let path = dir.join("sessions.json");
    let path = path.to_str().expect("a UTF-8 path").to_owned();
    let store = wmp_core::session::FileSessionStore::open(&path).expect("the store opens");

    // A session that is not there: the session's own not-found.
    assert_eq!(
        store.rotate_resumption_token(0, "ses-missing", "tok-old", "tok-new", None),
        Err(StoreError::NoSuchSession)
    );

    // A flush that cannot write: the backend error, never `Unsupported`.
    store
        .create(Session {
            id: "ses-live".to_owned(),
            resumption_token: "tok-1".to_owned(),
            ..Session::default()
        })
        .expect("create");
    let block = std::path::PathBuf::from(&path).with_extension("tmp");
    std::fs::create_dir_all(&block).expect("block the flush target");
    assert!(matches!(
        store.rotate_resumption_token(0, "ses-live", "tok-1", "tok-2", None),
        Err(StoreError::Backend(_))
    ));
    let _ = std::fs::remove_dir_all(&dir);
}

/// A close whose store reads fail keeps its fail-safe (no hook runs, the
/// record stays), and each failed read reaches the dispatch's report: the
/// middleware chain sees it, and the notification answers nothing.
#[test]
fn a_close_under_a_store_failure_reports_each_failed_read() {
    let (peer, store) = failing_peer();
    let ctx = ctx();
    let create = create_session(&peer, &ctx);
    let session_id = create["result"]["wmp"]["session_id"]
        .as_str()
        .expect("the session id")
        .to_owned();
    let reported: Arc<std::sync::Mutex<Vec<String>>> = Arc::default();
    let seen = Arc::clone(&reported);
    let outage = Arc::clone(&store);
    // The outage begins once the peer read the session into the request's
    // context: the close's own reads meet it.
    peer.use_middleware(Arc::new(move |ctx, method, params, next| {
        if method == "wmp.session.close" {
            outage.fail();
        }
        let result = next(ctx, method, params);
        if method == "wmp.session.close" {
            if let Err(wmp_core::handler::HandlerError::Internal(source)) = &result {
                seen.lock().expect("the report").push(source.to_string());
            }
        }
        result
    }));

    let close = json!({
        "jsonrpc": "2.0",
        "method": "wmp.session.close",
        "params": { "wmp": { "version": "0.1", "session_id": session_id } },
    });
    let answer = peer
        .handle_request_sync(&ctx, &serde_json::to_vec(&close).expect("serializes"))
        .expect("the peer takes the notification");
    assert!(answer.is_none(), "a notification answers nothing");
    assert_eq!(
        *reported.lock().expect("the report"),
        ["wmp: the session close's store reads failed; \
          before the close: wmp: the session store failed: the store is down; \
          after the close: wmp: the session store failed: the store is down"]
    );
}
