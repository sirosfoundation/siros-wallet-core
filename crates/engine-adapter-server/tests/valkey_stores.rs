//! The Valkey stores, run against the store that `VALKEY_URL` names. Each
//! test is ignored, and it panics without `VALKEY_URL`:
//! `VALKEY_URL=redis://… cargo test --features valkey --test valkey_stores
//! -- --ignored`. `wmp-core/tests/session.rs` checks the memory and file
//! stores against the same rules.

#![cfg(feature = "valkey")]

use std::sync::{Arc, Barrier};

use axum::body::Body;
use axum::http::{Request, StatusCode};
use engine_adapter_server::config::Config;
use engine_adapter_server::valkey_stores::{ValkeyInvitationStore, ValkeySessionStore};
use engine_adapter_server::EngineServer;
use tower::ServiceExt;
use wmp_core::invitation::{new_invitation, Invitation, InvitationStore};
use wmp_core::session::{Rotation, Session, SessionStore, StoreError};

/// The reason each test is ignored.
const NEEDS_VALKEY: &str = "needs the Valkey store that VALKEY_URL names";

/// The rounds of the race. Each round starts its rotations at one barrier.
const ROUNDS: usize = 50;
/// The concurrent rotations per round.
const RIVALS: usize = 8;

fn now() -> i64 {
    let since = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("the clock is past the epoch");
    i64::try_from(since.as_secs()).expect("the time fits i64")
}

/// An identifier no other run shares.
fn unique(name: &str) -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("the clock is past the epoch")
        .as_nanos();
    format!("{name}-{}-{nanos}", std::process::id())
}

/// An invitation under a fresh nonce that expires `secs` from now.
fn invitation(sender: &str, secs: i64) -> Invitation {
    let entropy: wmp_core::sessionservice::EntropyFn = Arc::new(|bytes: &mut [u8]| {
        bytes.fill(7);
        true
    });
    let mut invitation = new_invitation("p", sender, secs, now(), &entropy).expect("invitation");
    invitation.nonce = unique("inv");
    invitation
}

fn valkey_url() -> String {
    std::env::var("VALKEY_URL").unwrap_or_else(|_| panic!("{NEEDS_VALKEY}"))
}

fn session_store() -> Arc<ValkeySessionStore> {
    Arc::new(
        ValkeySessionStore::new(&valkey_url())
            .unwrap_or_else(|err| panic!("the session store at VALKEY_URL answers: {err}")),
    )
}

fn invitation_store() -> Arc<ValkeyInvitationStore> {
    Arc::new(
        ValkeyInvitationStore::new(&valkey_url())
            .unwrap_or_else(|err| panic!("the invitation store at VALKEY_URL answers: {err}")),
    )
}

/// Core §4.5.2: the token is single-use. Of the rotations that present one
/// token at once, exactly one succeeds, and the store holds its successor.
#[test]
#[ignore = "needs the Valkey store that VALKEY_URL names"]
fn concurrent_rotations_leave_exactly_one_successor() {
    let store = session_store();
    for round in 0..ROUNDS {
        let id = unique(&format!("ses-race-{round}"));
        let now = now();
        store
            .create_if_absent(Session {
                id: id.clone(),
                resumption_token: "tok-0".to_owned(),
                expires_at: Some(now + 600),
                ..Session::default()
            })
            .expect("create");
        let barrier = Arc::new(Barrier::new(RIVALS));
        let rivals: Vec<_> = (1..=RIVALS)
            .map(|rival| {
                let (store, barrier, id) = (store.clone(), barrier.clone(), id.clone());
                std::thread::spawn(move || {
                    let token = format!("tok-{rival}");
                    let rotation =
                        Rotation::new(now, "tok-0", &token, None).expect("a fresh token");
                    barrier.wait();
                    (token.clone(), store.rotate_resumption_token(&id, &rotation))
                })
            })
            .collect();
        let results: Vec<_> = rivals
            .into_iter()
            .map(|rival| rival.join().expect("the rival finishes"))
            .collect();
        let winners: Vec<&String> = results
            .iter()
            .filter_map(|(token, result)| result.as_ref().ok().map(|_| token))
            .collect();
        assert_eq!(winners.len(), 1, "round {round}: {results:?}");
        for (token, result) in &results {
            if Some(&token) != winners.first() {
                assert_eq!(result, &Err(StoreError::TokenMismatch), "round {round}");
            }
        }
        let stored = store
            .get(&id)
            .expect("the store answers")
            .expect("the session stays");
        assert_eq!(
            Some(&&stored.resumption_token),
            winners.first(),
            "round {round}: the store holds the winner's token"
        );
        store.delete(&id).expect("delete");
    }
}

/// A taken identifier refuses a second create (`SET NX`), and a taken nonce
/// refuses a second invitation (wmp-invitation §2.4: the nonce is unique).
#[test]
#[ignore = "needs the Valkey store that VALKEY_URL names"]
fn a_taken_session_id_or_nonce_refuses_the_second_write() {
    {
        let store = session_store();
        let id = unique("ses-taken");
        let first = Session {
            id: id.clone(),
            resumption_token: "tok-first".to_owned(),
            expires_at: Some(now() + 600),
            ..Session::default()
        };
        store
            .create_if_absent(first.clone())
            .expect("the first create");
        let second = Session {
            resumption_token: "tok-second".to_owned(),
            ..first.clone()
        };
        assert_eq!(
            store.create_if_absent(second),
            Err(StoreError::SessionExists)
        );
        assert_eq!(store.get(&id), Ok(Some(first)), "the first session stays");
        store.delete(&id).expect("delete");
    }
    {
        let store = invitation_store();
        let first = invitation("first", 600);
        let nonce = first.nonce.clone();
        store.put(&nonce, &first).expect("the first put");
        let second = Invitation {
            sender: "second".to_owned(),
            ..first.clone()
        };
        let refusal = store.put(&nonce, &second).expect_err("the nonce is taken");
        assert!(refusal.to_string().ends_with("already exists"), "{refusal}");
        let consumed = store
            .consume(now(), &nonce)
            .expect("the consume")
            .expect("the first invitation");
        assert_eq!(consumed.sender, "first");
    }
}

/// Each Valkey key expires one second after its record's expiry
/// (wmp-invitation §2.4: the nonce is cleaned up after `expires_at`).
#[test]
#[ignore = "needs the Valkey store that VALKEY_URL names"]
fn a_valkey_key_expires_with_its_record() {
    let url = valkey_url();
    let config = fred::prelude::Config::from_url(&url).expect("the url parses");
    let runtime = tokio::runtime::Runtime::new().expect("a runtime");
    let client = fred::prelude::Client::new(config, None, None, None);
    runtime
        .block_on(fred::prelude::ClientLike::init(&client))
        .expect("connect");
    let ttl = |key: String| -> i64 {
        runtime
            .block_on(fred::prelude::KeysInterface::ttl(&client, key))
            .expect("TTL")
    };

    let sessions = ValkeySessionStore::new(&url).expect("connect");
    let id = unique("ses-ttl");
    let session_expiry = now() + 900;
    sessions
        .create(Session {
            id: id.clone(),
            expires_at: Some(session_expiry),
            ..Session::default()
        })
        .expect("create");
    let left = ttl(format!("engine:sessions:{id}"));
    let bound = session_expiry + 1 - now();
    assert!(
        (bound - 2..=bound).contains(&left),
        "the session key lives {left} s, bound {bound}"
    );
    sessions.delete(&id).expect("delete");

    let invitations = ValkeyInvitationStore::new(&url).expect("connect");
    let invitation_expiry = now() + 300;
    let expiring = invitation("ttl", 300);
    let nonce = expiring.nonce.clone();
    invitations.put(&nonce, &expiring).expect("put");
    let left = ttl(format!("engine:invitations:{nonce}"));
    let bound = invitation_expiry + 1 - now();
    assert!(
        (bound - 2..=bound).contains(&left),
        "the nonce key lives {left} s, bound {bound}"
    );
    let refusal = invitations
        .put(
            &unique("inv-no-expiry"),
            &Invitation {
                expires_at: None,
                ..Invitation::default()
            },
        )
        .expect_err("an invitation without expiry");
    assert!(
        refusal.to_string().contains("no readable expires_at"),
        "{refusal}"
    );
}

/// The sweep reads the expiry index. It drops the entry of an expired
/// session and keeps a live one, so the index stays bounded.
#[test]
#[ignore = "needs the Valkey store that VALKEY_URL names"]
fn a_sweep_drops_the_index_entry_of_an_expired_session() {
    let url = valkey_url();
    let config = fred::prelude::Config::from_url(&url).expect("the url parses");
    let runtime = tokio::runtime::Runtime::new().expect("a runtime");
    let client = fred::prelude::Client::new(config, None, None, None);
    runtime
        .block_on(fred::prelude::ClientLike::init(&client))
        .expect("connect");
    let indexed = |id: &str| -> Option<f64> {
        runtime
            .block_on(fred::prelude::SortedSetsInterface::zscore(
                &client,
                "engine:session-expiry",
                format!("engine:sessions:{id}"),
            ))
            .expect("ZSCORE")
    };

    let store = session_store();
    let dead = unique("ses-dead");
    let live = unique("ses-live");
    for (id, expires_at) in [(&dead, now() - 5), (&live, now() + 900)] {
        store
            .create(Session {
                id: id.clone(),
                expires_at: Some(expires_at),
                ..Session::default()
            })
            .expect("create");
    }
    assert!(indexed(&dead).is_some(), "the expired session is indexed");

    let removed = store.cleanup(now()).expect("cleanup");
    assert!(removed >= 1, "the sweep removed {removed} entries");
    assert_eq!(indexed(&dead), None, "the expired entry is gone");
    assert!(indexed(&live).is_some(), "the live entry stays");
    assert!(
        store
            .list(now())
            .expect("list")
            .iter()
            .any(|session| session.id == live),
        "the live session is listed"
    );
    store.delete(&live).expect("delete");
}

/// One JSON-RPC request on `POST /wmp` as the bearer `alice`, answering the
/// status and the parsed reply.
async fn post_wmp(app: &axum::Router, body: serde_json::Value) -> (StatusCode, serde_json::Value) {
    let request = Request::builder()
        .method("POST")
        .uri("/wmp")
        .header("content-type", "application/json")
        .header("authorization", "Bearer alice")
        .body(Body::from(body.to_string()))
        .expect("build request");
    let response = app.clone().oneshot(request).await.expect("serve");
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .expect("read body");
    (
        status,
        serde_json::from_slice(&bytes).expect("a JSON-RPC reply"),
    )
}

/// The engine's routes read and write the Valkey stores from inside their
/// runtime. Each store command blocks the route's task, so a store that
/// called `Handle::block_on` there would panic.
async fn the_routes_reach_the_valkey_stores() {
    let server = Arc::new(EngineServer::with_stores(
        Config::default(),
        session_store(),
        invitation_store(),
    ));
    let app = engine_adapter_server::transport::router(server);
    let (status, created) = post_wmp(
        &app,
        serde_json::json!({
            "jsonrpc": "2.0", "id": "c", "method": "wmp.session.create",
            "params": { "wmp": { "version": "0.1" } }
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{created}");
    let session = created["result"]["wmp"]["session_id"]
        .as_str()
        .unwrap_or_else(|| panic!("the create answers a session: {created}"));
    let (status, polled) = post_wmp(
        &app,
        serde_json::json!({
            "jsonrpc": "2.0", "id": "p", "method": "wmp.message.poll",
            "params": { "wmp": { "version": "0.1", "session_id": session } }
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{polled}");
    assert!(
        polled["result"]["messages"].is_array(),
        "the owner gate reads the session from Valkey: {polled}"
    );
    let ready = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/readyz")
                .body(Body::empty())
                .expect("build request"),
        )
        .await
        .expect("serve");
    assert_eq!(ready.status(), StatusCode::OK);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the Valkey store that VALKEY_URL names"]
async fn the_routes_reach_the_valkey_stores_on_a_multi_thread_runtime() {
    the_routes_reach_the_valkey_stores().await;
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "needs the Valkey store that VALKEY_URL names"]
async fn the_routes_reach_the_valkey_stores_on_a_current_thread_runtime() {
    the_routes_reach_the_valkey_stores().await;
}
