//! The lifecycle sweeps (#283, #282): the periodic task that ends
//! expired state — the sessions (`SessionService::sweep`, whose expire
//! hooks release each ended session's mailbox box, outbox log and
//! group memberships), the invitation nonces (`InvitationStore::
//! cleanup`), and the per-session state whose session the store no
//! longer holds (the retention's orphan release — the state an
//! unauthenticated deliver minted for an id that never was a session).
//!
//! The sweep reads its time from a caller-provided clock, so the tests
//! drive expiry deterministically (`now + 4000` past a one-second TTL)
//! — tokio's paused time advances the TICK, never a slept wall clock.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::body::Body;
use axum::http::{Request, StatusCode};
use engine_adapter_server::config::Config;
use engine_adapter_server::transport::router;
use tower::ServiceExt;
use wmp_core::invitation::{Invitation, InvitationStore, MemoryInvitationStore};
use wmp_core::session::{MemorySessionStore, SessionStore, StoreError};
use wmp_core::sessionservice::Clock;

/// The wall clock's unix seconds (the sweep's `now`).
fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("the clock is after the epoch")
        .as_secs() as i64
}

/// `POST /wmp` (a JSON-RPC call or a notification), answering the status
/// and the parsed body.
async fn post_wmp(app: &axum::Router, body: String) -> (StatusCode, serde_json::Value) {
    let request = Request::builder()
        .method("POST")
        .uri("/wmp")
        .header("content-type", "application/json")
        .header("authorization", "Bearer e2e-lifecycle")
        .body(Body::from(body))
        .expect("build request");
    let response = app.clone().oneshot(request).await.expect("serve");
    let status = response.status();
    if status == StatusCode::NO_CONTENT {
        return (status, serde_json::Value::Null);
    }
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .expect("read");
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null),
    )
}

/// A `wmp.session.create` answering the created session id.
async fn create_session(app: &axum::Router, id: &str, ttl: i64) -> String {
    let (_, answer) = post_wmp(
        app,
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "wmp.session.create",
            "params": {
                "wmp": { "version": "0.1" },
                // Core 5.1/10.3: the deliveries this suite drives need
                // the messaging capability negotiated.
                "capabilities_offered": { "messaging": {} },
                "security": { "mode": "tls" },
                "ttl": ttl
            }
        })
        .to_string(),
    )
    .await;
    answer
        .pointer("/result/wmp/session_id")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default()
        .to_owned()
}

/// A `wmp.message.deliver` notification from `sender` to `to`.
async fn deliver(app: &axum::Router, sender: &str, to: &str) {
    let (status, _) = post_wmp(
        app,
        serde_json::json!({
            "jsonrpc": "2.0",
            "method": "wmp.message.deliver",
            "params": {
                "wmp": { "version": "0.1", "session_id": sender },
                "to": [to],
                "content_type": "text/plain",
                "body": { "text": "hello" }
            }
        })
        .to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "the deliver notification");
}

/// How many entries `session`'s mailbox box holds (the poll route).
async fn box_entries(app: &axum::Router, session: &str) -> usize {
    let (_, answer) = post_wmp(
        app,
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": format!("poll-{session}"),
            "method": "wmp.message.poll",
            "params": {
                "wmp": { "version": "0.1", "session_id": session },
                "since": ""
            }
        })
        .to_string(),
    )
    .await;
    answer
        .pointer("/result/messages")
        .and_then(serde_json::Value::as_array)
        .cloned()
        .unwrap_or_default()
        .len()
}

/// An invitation expiring `ttl` seconds from the wall clock, under a
/// counter entropy source (the nonce the put-oracle keys on).
fn invitation(nonce_seed: u8, ttl: i64) -> Invitation {
    let counter = Arc::new(std::sync::atomic::AtomicU8::new(nonce_seed));
    let entropy: wmp_core::sessionservice::EntropyFn = Arc::new(move |bytes| {
        let value = counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        bytes.fill(value);
        true
    });
    wmp_core::invitation::new_invitation(
        "https://wallet.example.com",
        "e2e-lifecycle",
        ttl,
        unix_now(),
        &entropy,
    )
    .expect("the invitation mints")
}

/// The sweep expires the sessions, cleans the nonces, and releases the
/// ended sessions' state — while the live session's state is untouched.
#[tokio::test]
async fn the_sweep_expires_sessions_cleans_nonces_and_releases_state() {
    let store = Arc::new(MemorySessionStore::new());
    let nonces = Arc::new(MemoryInvitationStore::new());
    let server = Arc::new(engine_adapter_server::EngineServer::with_stores(
        // The explicit no-AS dev mode (#281): this suite rides the raw
        // bearer its helper sends as its principal — #349's auth stack
        // refuses it without the flag.
        Config {
            dev_no_as_trust_raw_bearer: true,
            ..Config::default()
        },
        store.clone(),
        nonces.clone(),
    ));
    let app = router(server.clone());

    // Two sessions: A lives one second, B outlives the sweep's `now`.
    let session_a = create_session(&app, "req-a", 1).await;
    let session_b = create_session(&app, "req-b", 7200).await;
    assert!(!session_a.is_empty() && !session_b.is_empty());
    // The W2W pairing's registration (core 5.1, spec #74: a deliver's
    // recipients are participants of the session it rides): each
    // session's participants name its counterparty — the pairing is the
    // deployment's own registration, seeded here as the group registry
    // carries the group fan-out's.
    for (session, counterparty) in [(&session_a, &session_b), (&session_b, &session_a)] {
        let mut record = store
            .get(session)
            .expect("the store answers")
            .expect("the pairing session lives");
        if !record.participants.iter().any(|p| p == counterparty) {
            record.participants.push(counterparty.clone());
            store.update(record).expect("the pairing registers");
        }
    }
    // Both hold state: boxes, outbox logs, and B's membership in the
    // group A's session names (the group entry keyed on A).
    deliver(&app, &session_a, &session_b).await;
    deliver(&app, &session_b, &session_a).await;
    server
        .retention
        .groups()
        .join(&session_a, &session_b)
        .unwrap();
    assert_eq!(box_entries(&app, &session_a).await, 1);
    assert_eq!(box_entries(&app, &session_b).await, 1);
    assert_eq!(server.outbox.backlog().unwrap().session_logs, 2);

    // Two nonces: one expired an hour ago, one live past the sweep's
    // `now` (the same window B's session outlives). The put-oracle: a
    // duplicate put refuses while the nonce is stored.
    let expired = invitation(1, -3600);
    let live = invitation(90, 7200);
    nonces
        .put(unix_now(), &expired.nonce, &expired)
        .expect("the expired nonce stores");
    nonces
        .put(unix_now(), &live.nonce, &live)
        .expect("the live nonce stores");
    assert!(
        InvitationStore::put(&*nonces, unix_now(), &expired.nonce, &expired).is_err(),
        "the expired nonce is stored before the sweep"
    );

    // The sweep, at a `now` past A's one-second TTL and inside B's.
    let report = engine_adapter_server::run_lifecycle_sweeps(unix_now() + 4000, &server);
    assert_eq!(report.expired_sessions, Some(1), "A expired; B lives");
    assert_eq!(report.cleaned_nonces, Some(1), "the expired nonce went");
    assert_eq!(
        report.released_orphans,
        Some(0),
        "the expire hook released A with its record; the orphan pass has nothing left"
    );

    // A is gone with its state; B stands with all of its own.
    assert!(
        store.get(&session_a).expect("the store answers").is_none(),
        "the expired session is removed"
    );
    assert!(
        store.get(&session_b).expect("the store answers").is_some(),
        "the live session stands"
    );
    assert_eq!(box_entries(&app, &session_a).await, 0, "A's box released");
    assert_eq!(
        box_entries(&app, &session_b).await,
        1,
        "B's box keeps its entry"
    );
    assert_eq!(
        server.outbox.backlog().unwrap().session_logs,
        1,
        "only B's log remains"
    );
    assert!(
        server
            .retention
            .groups()
            .members(&session_a)
            .unwrap()
            .is_empty(),
        "the group entry keyed on the ended session released"
    );

    // The nonce oracle after the sweep: the expired nonce is gone (its
    // re-put succeeds), the live one stays (its re-put still refuses).
    InvitationStore::put(&*nonces, unix_now(), &expired.nonce, &expired)
        .expect("the expired nonce was cleaned, the re-put is fresh");
    assert!(
        InvitationStore::put(&*nonces, unix_now(), &live.nonce, &live).is_err(),
        "the live nonce stays stored"
    );
}

/// #282's own scenario: an unauthenticated deliver names a recipient
/// string that never was a session, and the sweep releases the state it
/// minted — the box, the outbox log — while the no-session log (the
/// messages outside any session) never releases.
#[tokio::test]
async fn the_sweep_releases_an_orphaned_deliverys_state() {
    // The orphan minting: a session that creates, holds state, and then
    // slips out of the store's live set without a close — the expired
    // session's record is swept (#283) before the retention pass, so
    // its id is a candidate the store no longer counts. (The original
    // #282 shape minted via an anonymous deliver naming a never-session;
    // the ownership gate (#275) now refuses that path, so the orphan is
    // minted through a real session instead — the release semantics the
    // sweep owns are unchanged.)
    let store = Arc::new(MemorySessionStore::new());
    let server = Arc::new(engine_adapter_server::EngineServer::with_stores(
        // The explicit no-AS dev mode (#281): this suite rides the raw
        // bearer its helper sends as its principal — #349's auth stack
        // refuses it without the flag.
        Config {
            dev_no_as_trust_raw_bearer: true,
            ..Config::default()
        },
        store.clone(),
        Arc::new(MemoryInvitationStore::new()),
    ));
    let app = router(server.clone());
    let orphan = create_session(&app, "req-orphan", 1).await;
    deliver(&app, &orphan, &orphan).await;
    assert_eq!(box_entries(&app, &orphan).await, 1);
    assert_eq!(server.outbox.backlog().unwrap().session_logs, 1);

    // A message outside any session: the outbox's no-session log.
    let no_session = serde_json::json!({
        "jsonrpc": "2.0",
        "method": "wmp.flow.progress",
        "params": { "wmp": { "version": "0.1" } }
    });
    server
        .outbox
        .write(no_session.to_string().as_bytes())
        .unwrap();
    assert_eq!(server.outbox.backlog().unwrap().session_logs, 2);

    // The sweep at one second past the orphan's expiry: the record goes,
    // and the retention pass releases its box and log — while the
    // no-session log never releases.
    let report = engine_adapter_server::run_lifecycle_sweeps(unix_now() + 2, &server);
    assert_eq!(report.expired_sessions, Some(1), "the orphan expired");
    assert_eq!(
        report.released_orphans,
        Some(0),
        "the expiry hook released it; no orphan remains"
    );

    assert_eq!(
        box_entries(&app, &orphan).await,
        0,
        "the expired session's box released"
    );
    assert_eq!(
        server.outbox.backlog().unwrap().session_logs,
        1,
        "the expired session's log released; the no-session log stays"
    );
}

/// The tick itself: a spawned sweep task runs the sweeps every
/// [`SWEEP_PERIOD_SECS`](engine_adapter_server::SWEEP_PERIOD_SECS) of
/// tokio time — the first tick at spawn, the next at the period — with
/// the clock the embedder passes. Paused tokio time advances the tick;
/// the sweep's expiry reads the injected clock, never a slept wall.
#[tokio::test(start_paused = true)]
async fn the_tick_runs_the_sweeps() {
    let store = Arc::new(MemorySessionStore::new());
    let server = Arc::new(engine_adapter_server::EngineServer::with_stores(
        // The explicit no-AS dev mode (#281): this suite rides the raw
        // bearer its helper sends as its principal — #349's auth stack
        // refuses it without the flag.
        Config {
            dev_no_as_trust_raw_bearer: true,
            ..Config::default()
        },
        store.clone(),
        Arc::new(MemoryInvitationStore::new()),
    ));
    let app = router(server.clone());

    // The sweep's clock: always four thousand seconds past the wall, so
    // every session the test creates (a one-second TTL) is expired at
    // every tick.
    let sweep_now = unix_now() + 4000;
    let clock: Clock = Arc::new(move || sweep_now);
    let sweeps = engine_adapter_server::spawn_lifecycle_sweeps(server.clone(), clock);

    // The first tick fires at spawn: before any session exists.
    tokio::time::sleep(std::time::Duration::from_millis(10)).await;

    // The session, delivered to, is created after the first tick: only
    // the next tick can sweep it.
    let session = create_session(&app, "req-a", 1).await;
    assert!(!session.is_empty());
    deliver(&app, &session, &session).await;
    assert_eq!(box_entries(&app, &session).await, 1);
    assert!(store.get(&session).expect("the store answers").is_some());

    // One period of tokio time: the second tick sweeps.
    tokio::time::advance(std::time::Duration::from_secs(
        engine_adapter_server::SWEEP_PERIOD_SECS + 1,
    ))
    .await;
    tokio::time::sleep(std::time::Duration::from_millis(10)).await;

    assert!(
        store.get(&session).expect("the store answers").is_none(),
        "the tick expired the session"
    );
    assert_eq!(
        box_entries(&app, &session).await,
        0,
        "the tick released its state"
    );
    sweeps.abort();
}

/// A store that cannot answer surfaces in the report (and on stderr,
/// every tick): the sweep fails loud, and never mistakes a dead backend
/// for a store whose every session ended — the orphan pass aborts on
/// the `list` error rather than reading `None` as "gone" (the readyz
/// lesson, issue #229).
#[tokio::test]
async fn a_store_that_cannot_answer_fails_the_sweep_loud() {
    struct FailingStore;
    impl SessionStore for FailingStore {
        fn create(&self, _session: wmp_core::session::Session) -> Result<(), StoreError> {
            Err(StoreError::Unsupported)
        }
        fn get(&self, _id: &str) -> Result<Option<wmp_core::session::Session>, StoreError> {
            Err(StoreError::Unsupported)
        }
        fn update(&self, _session: wmp_core::session::Session) -> Result<(), StoreError> {
            Err(StoreError::Unsupported)
        }
        fn delete(&self, _id: &str) -> Result<(), StoreError> {
            Err(StoreError::Unsupported)
        }
        fn get_by_metadata(
            &self,
            _now: i64,
            _key: &str,
            _value: &str,
        ) -> Result<Vec<wmp_core::session::Session>, StoreError> {
            Err(StoreError::Unsupported)
        }
        fn list(&self, _now: i64) -> Result<Vec<wmp_core::session::Session>, StoreError> {
            Err(StoreError::Unsupported)
        }
        fn cleanup(&self, _now: i64) -> Result<usize, StoreError> {
            Err(StoreError::Unsupported)
        }
    }

    let server = Arc::new(engine_adapter_server::EngineServer::with_stores(
        Config::default(),
        Arc::new(FailingStore),
        Arc::new(MemoryInvitationStore::new()),
    ));
    let report = engine_adapter_server::run_lifecycle_sweeps(unix_now(), &server);
    assert_eq!(
        report.expired_sessions, None,
        "the session sweep's failure surfaces"
    );
    assert_eq!(report.cleaned_nonces, Some(0), "the nonce store answers");
    assert_eq!(
        report.released_orphans, None,
        "the orphan pass aborts on the store's error — no release on a dead backend"
    );
}
