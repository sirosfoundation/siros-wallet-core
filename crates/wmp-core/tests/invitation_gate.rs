//! The invitation gate's responder-side lifecycle (wmp-invitation §4.2
//! Step 6, §5.2, §5.3, §5.4), through the peer the gate serves — the
//! mirror of go-wmp #85's `invitation_gate_test.go`: the nonce's
//! reserve/consume/release settlement by refusal type, the
//! challenge-response pending session completed by
//! `wmp.session.authenticate`, the join create, and the `-32603`
//! ordering when the store cannot confirm a consume.

use std::sync::{Arc, Mutex};

use serde_json::{json, Value};
use wmp_core::context::{RequestContext, SessionAccess};
use wmp_core::handler::HandlerError;
use wmp_core::invitation::{new_invitation, Invitation, InvitationStore, MemoryInvitationStore};
use wmp_core::invitation_gate::{ChallengeVerifier, InvitationGate, InvitationGateConfig};
use wmp_core::methods::{AuthObject, METHOD_SESSION_AUTHENTICATE, METHOD_SESSION_CLOSE};
use wmp_core::peer::{Peer, PeerBuilder};
use wmp_core::principal::Principal;
use wmp_core::session::{MemorySessionStore, Session, SessionStore};
use wmp_core::sessionservice::{EntropyFn, SessionHandler, SessionService, SessionServiceConfig};
use wmp_core::types::Capabilities;

/// The fixed clock's instant, and the entropy counter's shape (the
/// harness's own, so ids and challenges are reproducible).
const NOW: i64 = 1_730_000_000;

fn counter_entropy() -> EntropyFn {
    let counter = Arc::new(Mutex::new(0u64));
    Arc::new(move |bytes: &mut [u8]| {
        let n = *counter.lock().expect("lock");
        *counter.lock().expect("lock") = n + 1;
        for (i, b) in bytes.iter_mut().enumerate() {
            *b = (n >> (i % 8)) as u8;
        }
        true
    })
}

/// A verifier that accepts the good signature and nothing else.
struct FixedChallengeVerifier;

impl ChallengeVerifier for FixedChallengeVerifier {
    fn verify_challenge(&self, _sender: &str, auth: &AuthObject) -> Result<(), HandlerError> {
        (!auth.signature.is_empty() && auth.signature == "the-proof")
            .then_some(())
            .ok_or_else(|| {
                wmp_core::error::RpcError::code(wmp_core::error::ERR_NOT_AUTHORIZED).into()
            })
    }
}

/// A live invitation for `nonce`, naming `session_id` when given (the
/// §5.3 join shape).
fn invitation(nonce: &str, session_id: Option<&str>) -> Invitation {
    let mut invitation = new_invitation(
        "x509:san:dns:inviter.example.com",
        "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
        3600,
        NOW,
        &counter_entropy(),
    )
    .expect("the fixture mints");
    invitation.nonce = nonce.to_owned();
    if let Some(session_id) = session_id {
        invitation.purpose = wmp_core::invitation::INVITATION_PURPOSE_JOIN.to_owned();
        invitation.session_id = session_id.to_owned();
    }
    invitation
}

/// One request through the peer, answering the parsed response (or
/// `None` for a notification).
fn request(peer: &Arc<Peer>, ctx: &RequestContext, body: Value) -> Option<Value> {
    // This harness drives the invitation middleware as a trusted in-process
    // caller when no transport principal exists; external ownership is tested
    // separately in security_dispatch.rs.
    let trusted;
    let ctx = if ctx.principal.is_none() {
        trusted = RequestContext {
            session_access: SessionAccess::TrustedInProcess,
            ..ctx.clone()
        };
        &trusted
    } else {
        ctx
    };
    let response = peer
        .handle_request_sync(ctx, &serde_json::to_vec(&body).expect("serializes"))
        .expect("the peer answers")
        .expect("a request answers a payload");
    Some(serde_json::from_slice(&response).expect("a JSON response"))
}

/// A `wmp.session.create` body over `params`.
fn create(params: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": "c1",
        "method": "wmp.session.create",
        "params": params,
    })
}

/// The invited create's params for `nonce`, `sender`, and the extra
/// members `more` (a join_session_id, an auth object, …).
fn invited(nonce: &str, sender: &str, more: Value) -> Value {
    let mut params = json!({
        "wmp": {"version": "0.1", "sender": sender},
        "security": {"mode": "tls"},
        "invitation_nonce": nonce,
    });
    let Some(map) = params.as_object_mut() else {
        unreachable!("the params are an object")
    };
    for (member, value) in more.as_object().expect("more is an object") {
        map.insert(member.clone(), value.clone());
    }
    params
}

/// The context an authenticated principal rides.
fn principal_ctx(subject: &str) -> RequestContext {
    RequestContext {
        principal: Some(Principal::new(subject, "")),
        ..RequestContext::default()
    }
}

/// The gate peer: the session service over the memory store, the gate's
/// middleware registered (the reference responder of go-wmp #85).
fn gate_peer(
    invitations: Arc<dyn InvitationStore>,
    join: Option<wmp_core::invitation_gate::JoinSession>,
    challenge_verify: Option<Arc<dyn ChallengeVerifier>>,
) -> (Arc<Peer>, Arc<MemorySessionStore>) {
    let store = Arc::new(MemorySessionStore::new());
    let service = Arc::new(
        SessionService::new(SessionServiceConfig {
            store: Some(store.clone()),
            supported: Capabilities::default(),
            versions: vec![wmp_core::version::VERSION],
            entropy: Some(counter_entropy()),
            ..SessionServiceConfig::default()
        })
        .expect("the service configures"),
    );
    let handler = Arc::new(SessionHandler::new(service, Arc::new(|| NOW)));
    let peer = PeerBuilder::new(handler)
        .session_store(store.clone())
        .build();
    let gate = InvitationGate::new(InvitationGateConfig {
        store: invitations,
        sessions: Some(store.clone()),
        clock: Arc::new(|| NOW),
        challenge_verify,
        join_session: join,
        entropy: Some(counter_entropy()),
        ..InvitationGateConfig::new(Arc::new(MemoryInvitationStore::new()))
    });
    peer.use_middleware(gate.middleware());
    (peer, store)
}

// ─── §5.4: the challenge-response pending session ───────────────────────────

/// A `did:key` invitee rides the pending session (§5.4): the create
/// answers the pending session and its challenge, the session is bound
/// to nobody, and only `wmp.session.authenticate` is accepted on it —
/// every other request answers `-31002` `session_pending` (core §8.2.1).
#[test]
fn a_did_key_invitee_rides_the_pending_session() {
    let invitations: Arc<dyn InvitationStore> = Arc::new(MemoryInvitationStore::new());
    invitations
        .put(NOW, "nonce-pending", &invitation("nonce-pending", None))
        .expect("the precondition seeds");
    let (peer, store) = gate_peer(
        invitations.clone(),
        None,
        Some(Arc::new(FixedChallengeVerifier)),
    );

    let answer = request(
        &peer,
        &RequestContext::default(),
        create(invited(
            "nonce-pending",
            "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
            json!({"participants": ["did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"]}),
        )),
    )
    .expect("the create answers");
    let session_id = answer
        .pointer("/result/wmp/session_id")
        .and_then(Value::as_str)
        .expect("the pending session id")
        .to_owned();
    let challenge = answer
        .pointer("/result/challenge")
        .and_then(Value::as_str)
        .expect("the challenge")
        .to_owned();
    assert!(
        session_id.starts_with("ses-"),
        "the pending session id has the metadata shape"
    );

    // The pending session is bound to nobody (§5.4: the nonce is never a
    // credential), and accepts only the authenticate.
    let pending_session = store
        .get(&session_id)
        .expect("the store answers")
        .expect("the pending session is stored");
    assert!(
        pending_session.owner.is_empty(),
        "the pending session is owned by nobody yet"
    );
    let refused = request(
        &peer,
        &RequestContext::default(),
        json!({
            "jsonrpc": "2.0",
            "id": "x1",
            "method": METHOD_SESSION_CLOSE,
            "params": {"wmp": {"version": "0.1", "session_id": session_id}},
        }),
    )
    .expect("the close is refused")
    .get("error")
    .expect("the refusal")
    .clone();
    assert_eq!(
        refused.pointer("/data/reason"),
        Some(&json!("session_pending")),
        "a pending session accepts only wmp.session.authenticate"
    );

    // The authenticate: the invitee signs the challenge (§5.4, core
    // §4.4.3) and the session activates, bound to the sender.
    let activated = request(
        &peer,
        &RequestContext::default(),
        json!({
            "jsonrpc": "2.0",
            "id": "a1",
            "method": METHOD_SESSION_AUTHENTICATE,
            "params": {
                "wmp": {"version": "0.1", "session_id": session_id},
                "auth": {"type": "signed_challenge", "challenge": challenge, "signature": "the-proof"},
            },
        }),
    )
    .expect("the authenticate answers");
    assert_eq!(
        activated
            .pointer("/result/authenticated")
            .and_then(Value::as_bool),
        Some(true),
        "the challenge verified"
    );
    assert_eq!(
        activated
            .pointer("/result/identity")
            .and_then(Value::as_str),
        Some("did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"),
        "the identity is the sender"
    );

    // The session is the invitee's now (§5.4, core §8.7.1): bound to the
    // principal that authenticated as its wmp.sender.
    let session = store
        .get(&session_id)
        .expect("the store answers")
        .expect("the session lives");
    assert_eq!(
        session.owner,
        Principal::new(
            "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
            ""
        )
        .key(),
        "the invitee's binding moved to the session"
    );

    // The nonce is spent (§5.2 rule 1): the replay answers consumed.
    let replay = request(
        &peer,
        &RequestContext::default(),
        create(invited(
            "nonce-pending",
            "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
            json!({}),
        )),
    )
    .expect("the replay answers")
    .get("error")
    .expect("the refusal")
    .clone();
    assert_eq!(
        replay.pointer("/data/reason"),
        Some(&json!("invitation_consumed"))
    );
}

/// An unproven challenge — the wrong one, or a signature that does not
/// verify — settles by rule 2 (§5.4): the nonce is consumed, the
/// create never ran anonymously, and the pending session is gone.
#[test]
fn an_unproven_challenge_spends_the_nonce() {
    let invitations: Arc<dyn InvitationStore> = Arc::new(MemoryInvitationStore::new());
    invitations
        .put(NOW, "nonce-unproven", &invitation("nonce-unproven", None))
        .expect("the precondition seeds");
    let (peer, store) = gate_peer(
        invitations.clone(),
        None,
        Some(Arc::new(FixedChallengeVerifier)),
    );

    let answer = request(
        &peer,
        &RequestContext::default(),
        create(invited(
            "nonce-unproven",
            "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
            json!({}),
        )),
    )
    .expect("the create answers");
    let session_id = answer
        .pointer("/result/wmp/session_id")
        .and_then(Value::as_str)
        .expect("the pending session id")
        .to_owned();
    let challenge = answer
        .pointer("/result/challenge")
        .and_then(Value::as_str)
        .expect("the challenge")
        .to_owned();

    // The wrong signature: refused, the nonce spent, the pending session
    // ended.
    let refusal = request(
        &peer,
        &RequestContext::default(),
        json!({
            "jsonrpc": "2.0",
            "id": "a1",
            "method": METHOD_SESSION_AUTHENTICATE,
            "params": {
                "wmp": {"version": "0.1", "session_id": session_id},
                "auth": {"type": "signed_challenge", "challenge": challenge, "signature": "not-the-proof"},
            },
        }),
    )
    .expect("the authenticate refuses")
    .get("error")
    .expect("the refusal")
    .clone();
    assert_eq!(
        refusal.pointer("/data/reason"),
        Some(&json!("invitation_credential_invalid"))
    );
    assert!(
        store.get(&session_id).expect("the store answers").is_none(),
        "the pending session ended"
    );
    let replay = request(
        &peer,
        &RequestContext::default(),
        create(invited(
            "nonce-unproven",
            "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
            json!({}),
        )),
    )
    .expect("the replay answers")
    .get("error")
    .expect("the refusal")
    .clone();
    assert_eq!(
        replay.pointer("/data/reason"),
        Some(&json!("invitation_consumed"))
    );

    // The wrong CHALLENGE (a signature over something else): the same
    // refusal, on a fresh nonce.
    invitations
        .put(NOW, "nonce-wrong", &invitation("nonce-wrong", None))
        .expect("the second nonce seeds");
    let answer = request(
        &peer,
        &RequestContext::default(),
        create(invited(
            "nonce-wrong",
            "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
            json!({}),
        )),
    )
    .expect("the create answers");
    let session_id = answer
        .pointer("/result/wmp/session_id")
        .and_then(Value::as_str)
        .expect("the pending session id")
        .to_owned();
    let refusal = request(
        &peer,
        &RequestContext::default(),
        json!({
            "jsonrpc": "2.0",
            "id": "a2",
            "method": METHOD_SESSION_AUTHENTICATE,
            "params": {
                "wmp": {"version": "0.1", "session_id": session_id},
                "auth": {"type": "signed_challenge", "challenge": "some-other-challenge", "signature": "the-proof"},
            },
        }),
    )
    .expect("the authenticate refuses")
    .get("error")
    .expect("the refusal")
    .clone();
    assert_eq!(
        refusal.pointer("/data/reason"),
        Some(&json!("invitation_credential_invalid")),
        "the challenge binds the pending session (core 4.4.3)"
    );
}

/// No challenge verifier configured: the challenge-response create is
/// refused, the nonce spent — the gate never runs a create anonymously
/// (§5.4's fail-closed).
#[test]
fn without_a_verifier_the_challenge_create_fails_closed() {
    let invitations: Arc<dyn InvitationStore> = Arc::new(MemoryInvitationStore::new());
    invitations
        .put(NOW, "nonce-closed", &invitation("nonce-closed", None))
        .expect("the precondition seeds");
    let (peer, _store) = gate_peer(invitations.clone(), None, None);
    let refusal = request(
        &peer,
        &RequestContext::default(),
        create(invited(
            "nonce-closed",
            "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
            json!({}),
        )),
    )
    .expect("the create refuses")
    .get("error")
    .expect("the refusal")
    .clone();
    assert_eq!(
        refusal.pointer("/data/reason"),
        Some(&json!("invitation_credential_invalid"))
    );
    assert_eq!(refusal.get("code"), Some(&json!(-31002)));
}

// ─── §5.3: the join create ──────────────────────────────────────────────────

/// The join create (§5.3): the responder uses the session the invitation
/// names — the create answers THAT session's id, the participant is
/// added to its list, and the join hook's Welcome rides the result's
/// MLS group info.
#[test]
fn a_join_create_answers_the_invitation_s_session() {
    let invitations: Arc<dyn InvitationStore> = Arc::new(MemoryInvitationStore::new());
    invitations
        .put(
            NOW,
            "nonce-join",
            &invitation("nonce-join", Some("ses-join001")),
        )
        .expect("the precondition seeds");
    let join: wmp_core::invitation_gate::JoinSession =
        Arc::new(|_session, _sender| Ok("a-welcome".to_owned()));
    let (peer, store) = gate_peer(invitations.clone(), Some(join), None);

    // The join session the invitation names must be live.
    store
        .create(Session {
            id: "ses-join001".to_owned(),
            ..Session::default()
        })
        .expect("the join session seeds");

    let answer = request(
        &peer,
        &principal_ctx("x509:san:dns:bob.example.com"),
        create(invited(
            "nonce-join",
            "x509:san:dns:bob.example.com",
            json!({"join_session_id": "ses-join001"}),
        )),
    )
    .expect("the join answers");
    assert_eq!(
        answer.pointer("/result/wmp/session_id"),
        Some(&json!("ses-join001")),
        "the join answers the invitation's own session (§5.3)"
    );
    assert_eq!(
        answer.pointer("/result/security/mls_group_info"),
        Some(&json!("a-welcome")),
        "the join hook's Welcome rides the result (§5.3 step 4)"
    );
    let session = store
        .get("ses-join001")
        .expect("the store answers")
        .expect("the session lives");
    assert!(
        session
            .participants
            .iter()
            .any(|p| p == "x509:san:dns:bob.example.com"),
        "the participant joined the session's list"
    );

    // The nonce is spent (§5.2 rule 1).
    let replay = request(
        &peer,
        &principal_ctx("x509:san:dns:bob.example.com"),
        create(invited(
            "nonce-join",
            "x509:san:dns:bob.example.com",
            json!({"join_session_id": "ses-join001"}),
        )),
    )
    .expect("the replay answers")
    .get("error")
    .expect("the refusal")
    .clone();
    assert_eq!(
        replay.pointer("/data/reason"),
        Some(&json!("invitation_consumed"))
    );
}

/// A join session that is not live rests on the responder (§5.2 rule
/// 3): the nonce is RELEASED — the retry, once the session exists,
/// succeeds with the same nonce.
#[test]
fn a_dead_join_session_releases_the_nonce() {
    let invitations: Arc<dyn InvitationStore> = Arc::new(MemoryInvitationStore::new());
    invitations
        .put(
            NOW,
            "nonce-dead",
            &invitation("nonce-dead", Some("ses-gone")),
        )
        .expect("the precondition seeds");
    let (peer, store) = gate_peer(invitations.clone(), None, None);

    let refusal = request(
        &peer,
        &principal_ctx("x509:san:dns:bob.example.com"),
        create(invited(
            "nonce-dead",
            "x509:san:dns:bob.example.com",
            json!({"join_session_id": "ses-gone"}),
        )),
    )
    .expect("the join refuses")
    .get("error")
    .expect("the refusal")
    .clone();
    assert_eq!(
        refusal.get("code"),
        Some(&json!(-31000)),
        "the join session is not live: the session's own semantics (§5.2 rule 3)"
    );

    // The nonce was released: the session materialises and the SAME
    // nonce joins through it.
    store
        .create(Session {
            id: "ses-gone".to_owned(),
            ..Session::default()
        })
        .expect("the join session seeds");
    let answer = request(
        &peer,
        &principal_ctx("x509:san:dns:bob.example.com"),
        create(invited(
            "nonce-dead",
            "x509:san:dns:bob.example.com",
            json!({"join_session_id": "ses-gone"}),
        )),
    )
    .expect("the retry joins");
    assert_eq!(
        answer.pointer("/result/wmp/session_id"),
        Some(&json!("ses-gone"))
    );
}

// ─── §5.3: join_session_id only ────────────────────────────────────────────

/// A `wmp.session.create` carries no session id of its own
/// (wmp-transport §4.3.1): one smuggled in the `wmp` object is invalid
/// params, and the nonce is spent (§5.2 rule 2).
#[test]
fn a_smuggled_session_id_refuses_and_spends() {
    let invitations: Arc<dyn InvitationStore> = Arc::new(MemoryInvitationStore::new());
    invitations
        .put(NOW, "nonce-smuggled", &invitation("nonce-smuggled", None))
        .expect("the precondition seeds");
    let (peer, _store) = gate_peer(invitations.clone(), None, None);

    let mut params = invited("nonce-smuggled", "x509:san:dns:bob.example.com", json!({}));
    params["wmp"]["session_id"] = json!("ses-smuggled");
    let refusal = request(
        &peer,
        &principal_ctx("x509:san:dns:bob.example.com"),
        create(params),
    )
    .expect("the create refuses")
    .get("error")
    .expect("the refusal")
    .clone();
    assert_eq!(refusal.get("code"), Some(&json!(-32602)));

    // The nonce is spent: the retry without the smuggled id does not
    // proceed either.
    let replay = request(
        &peer,
        &principal_ctx("x509:san:dns:bob.example.com"),
        create(invited(
            "nonce-smuggled",
            "x509:san:dns:bob.example.com",
            json!({}),
        )),
    )
    .expect("the replay answers")
    .get("error")
    .expect("the refusal")
    .clone();
    assert_eq!(
        replay.pointer("/data/reason"),
        Some(&json!("invitation_consumed"))
    );
}

// ─── §5.2: the settlement of the ordinary invited create ───────────────────

/// The ordinary invited create with an inline credential: the create
/// runs through the service, and the nonce is spent on success (§5.2
/// rule 1).
#[test]
fn an_ordinary_invited_create_spends_the_nonce_on_success() {
    let invitations: Arc<dyn InvitationStore> = Arc::new(MemoryInvitationStore::new());
    invitations
        .put(NOW, "nonce-plain", &invitation("nonce-plain", None))
        .expect("the precondition seeds");
    let (peer, _store) = gate_peer(invitations.clone(), None, None);

    let answer = request(
        &peer,
        &principal_ctx("x509:san:dns:bob.example.com"),
        create(invited(
            "nonce-plain",
            "x509:san:dns:bob.example.com",
            json!({"auth": {"type": "mtls"}}),
        )),
    )
    .expect("the create answers");
    assert!(
        answer.pointer("/result/wmp/session_id").is_some(),
        "the session was created: {answer}"
    );
    let replay = request(
        &peer,
        &principal_ctx("x509:san:dns:bob.example.com"),
        create(invited(
            "nonce-plain",
            "x509:san:dns:bob.example.com",
            json!({"auth": {"type": "mtls"}}),
        )),
    )
    .expect("the replay answers")
    .get("error")
    .expect("the refusal")
    .clone();
    assert_eq!(
        replay.pointer("/data/reason"),
        Some(&json!("invitation_consumed"))
    );
}

/// A refusal that rests on the request — a version the responder cannot
/// answer — spends the nonce (§5.2 rule 2: a refusal that left it
/// usable would let a holder of the nonce probe the responder without
/// limit).
#[test]
fn a_refusal_resting_on_the_request_spends_the_nonce() {
    let invitations: Arc<dyn InvitationStore> = Arc::new(MemoryInvitationStore::new());
    invitations
        .put(NOW, "nonce-refused", &invitation("nonce-refused", None))
        .expect("the precondition seeds");
    let (peer, _store) = gate_peer(invitations.clone(), None, None);

    let mut params = invited(
        "nonce-refused",
        "x509:san:dns:bob.example.com",
        json!({"auth": {"type": "mtls"}}),
    );
    params["wmp"]["version"] = json!("9.9");
    let refusal = request(
        &peer,
        &principal_ctx("x509:san:dns:bob.example.com"),
        create(params),
    )
    .expect("the create refuses")
    .get("error")
    .expect("the refusal")
    .clone();
    assert_eq!(refusal.get("code"), Some(&json!(-31013)));

    // The nonce is spent.
    let replay = request(
        &peer,
        &principal_ctx("x509:san:dns:bob.example.com"),
        create(invited(
            "nonce-refused",
            "x509:san:dns:bob.example.com",
            json!({"auth": {"type": "mtls"}}),
        )),
    )
    .expect("the replay answers")
    .get("error")
    .expect("the refusal")
    .clone();
    assert_eq!(
        replay.pointer("/data/reason"),
        Some(&json!("invitation_consumed"))
    );
}

// ─── §5.2, store failure: the -32603 ordering ───────────────────────────────

/// A store whose consume the responder cannot confirm: the answer is
/// `-32603`, the session the create made is undone first, and the nonce
/// never becomes valid again (§5.2, store failure).
#[test]
fn an_unconfirmable_consume_answers_the_internal_error_and_undoes_the_session() {
    /// A store whose `consume` fails on demand — the §5.2 store-failure
    /// shape: the consume may or may not have been recorded.
    struct FlakyConsume {
        inner: MemoryInvitationStore,
        fail: std::sync::atomic::AtomicBool,
    }
    impl InvitationStore for FlakyConsume {
        fn put(
            &self,
            now: i64,
            nonce: &str,
            inv: &Invitation,
        ) -> Result<(), wmp_core::invitation::InvitationError> {
            self.inner.put(now, nonce, inv)
        }
        fn reserve(
            &self,
            now: i64,
            nonce: &str,
        ) -> Result<wmp_core::invitation::ReserveOutcome, wmp_core::invitation::InvitationError>
        {
            self.inner.reserve(now, nonce)
        }
        fn consume(&self, nonce: &str) -> Result<(), wmp_core::invitation::InvitationError> {
            if self.fail.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(wmp_core::invitation::InvitationError::Store(
                    "the consume may not have been recorded".to_owned(),
                ));
            }
            self.inner.consume(nonce)
        }
        fn release(&self, nonce: &str) {
            self.inner.release(nonce);
        }
        fn cleanup(&self, now: i64) -> Result<usize, wmp_core::invitation::InvitationError> {
            self.inner.cleanup(now)
        }
    }

    let invitations: Arc<dyn InvitationStore> = Arc::new(FlakyConsume {
        inner: MemoryInvitationStore::new(),
        fail: std::sync::atomic::AtomicBool::new(true),
    });
    invitations
        .put(NOW, "nonce-flaky", &invitation("nonce-flaky", None))
        .expect("the precondition seeds");
    let (peer, store) = gate_peer(invitations.clone(), None, None);

    let refusal = request(
        &peer,
        &principal_ctx("x509:san:dns:bob.example.com"),
        create(invited(
            "nonce-flaky",
            "x509:san:dns:bob.example.com",
            json!({"auth": {"type": "mtls"}}),
        )),
    )
    .expect("the create refuses")
    .get("error")
    .expect("the refusal")
    .clone();
    assert_eq!(
        refusal.get("code"),
        Some(&json!(-32603)),
        "the consume the store cannot confirm answers the internal error"
    );
    // Everything the create did is provisional: no session it made
    // lives (§5.2, store failure).
    let created: Vec<Session> = store
        .list(NOW)
        .expect("the store answers")
        .into_iter()
        .filter(|session| !session.id.is_empty())
        .collect();
    assert!(
        created.is_empty(),
        "the session the create made was undone: {created:?}"
    );
    // And the reservation was never released: the nonce answers
    // reserved — never valid again by this reservation — until its
    // expiry.
    assert!(matches!(
        invitations.reserve(NOW, "nonce-flaky"),
        Ok(wmp_core::invitation::ReserveOutcome::Reserved)
    ));
}

// ─── §5.4 + core §4.4.7: the sweep of expired pendings ──────────────────────

/// A pending create whose challenge expired while no authenticate
/// arrived settles by the sweep (§5.4, core §4.4.7): its nonce is
/// consumed (rule 2) and its pending session ends.
#[test]
fn the_sweep_settles_expired_pending_creates() {
    let now = Arc::new(Mutex::new(NOW));
    let clock: wmp_core::sessionservice::Clock = {
        let now = Arc::clone(&now);
        Arc::new(move || *now.lock().expect("lock"))
    };
    let invitations: Arc<dyn InvitationStore> = Arc::new(MemoryInvitationStore::new());
    invitations
        .put(NOW, "nonce-sweep", &invitation("nonce-sweep", None))
        .expect("the precondition seeds");
    let store = Arc::new(MemorySessionStore::new());
    let service = Arc::new(
        SessionService::new(SessionServiceConfig {
            store: Some(store.clone()),
            supported: Capabilities::default(),
            versions: vec![wmp_core::version::VERSION],
            entropy: Some(counter_entropy()),
            ..SessionServiceConfig::default()
        })
        .expect("the service configures"),
    );
    let peer = PeerBuilder::new(Arc::new(SessionHandler::new(service, Arc::new(|| NOW))))
        .session_store(store.clone())
        .build();
    let gate = InvitationGate::new(InvitationGateConfig {
        store: invitations.clone(),
        sessions: Some(store.clone()),
        clock,
        challenge_verify: Some(Arc::new(FixedChallengeVerifier)),
        entropy: Some(counter_entropy()),
        ..InvitationGateConfig::new(Arc::new(MemoryInvitationStore::new()))
    });
    peer.use_middleware(gate.middleware());

    let answer = request(
        &peer,
        &RequestContext::default(),
        create(invited(
            "nonce-sweep",
            "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
            json!({}),
        )),
    )
    .expect("the create answers");
    let session_id = answer
        .pointer("/result/wmp/session_id")
        .and_then(Value::as_str)
        .expect("the pending session id")
        .to_owned();
    assert!(
        store.get(&session_id).expect("the store answers").is_some(),
        "the pending session lives while its challenge is out"
    );

    // The challenge's TTL passes with no authenticate.
    *now.lock().expect("lock") = NOW + 301;
    gate.sweep();

    assert!(
        store.get(&session_id).expect("the store answers").is_none(),
        "the expired pending session ended"
    );
    // The nonce is consumed (rule 2): the retry answers consumed, never
    // a fresh pending session.
    let replay = request(
        &peer,
        &RequestContext::default(),
        create(invited(
            "nonce-sweep",
            "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
            json!({}),
        )),
    )
    .expect("the replay answers")
    .get("error")
    .expect("the refusal")
    .clone();
    assert_eq!(
        replay.pointer("/data/reason"),
        Some(&json!("invitation_consumed"))
    );
}
