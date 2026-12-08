//! The atomic operations of the Valkey stores, run against the store that
//! `VALKEY_URL` names. Without `VALKEY_URL` these tests run the memory
//! stores alone: `VALKEY_URL=redis://… cargo test --features valkey --test
//! valkey_stores` runs both.

#![cfg(feature = "valkey")]

use std::sync::{Arc, Barrier};

use engine_adapter_server::valkey_stores::{ValkeyInvitationStore, ValkeySessionStore};
use wmp_core::invitation::{new_invitation, Invitation, InvitationStore, MemoryInvitationStore};
use wmp_core::session::{MemorySessionStore, Rotation, Session, SessionStore, StoreError};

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

fn valkey_url() -> Option<String> {
    std::env::var("VALKEY_URL").ok()
}

fn session_stores() -> Vec<(&'static str, Arc<dyn SessionStore>)> {
    let mut stores: Vec<(&'static str, Arc<dyn SessionStore>)> =
        vec![("memory", Arc::new(MemorySessionStore::new()))];
    if let Some(url) = valkey_url() {
        let store = ValkeySessionStore::new(&url)
            .unwrap_or_else(|err| panic!("VALKEY_URL is set but the store answers: {err}"));
        stores.push(("valkey", Arc::new(store)));
    }
    stores
}

fn invitation_stores() -> Vec<(&'static str, Arc<dyn InvitationStore>)> {
    let mut stores: Vec<(&'static str, Arc<dyn InvitationStore>)> =
        vec![("memory", Arc::new(MemoryInvitationStore::new()))];
    if let Some(url) = valkey_url() {
        let store = ValkeyInvitationStore::new(&url)
            .unwrap_or_else(|err| panic!("VALKEY_URL is set but the store answers: {err}"));
        stores.push(("valkey", Arc::new(store)));
    }
    stores
}

/// Core §4.5.2: the token is single-use. Of the rotations that present one
/// token at once, exactly one succeeds, and the store holds its successor.
#[test]
fn concurrent_rotations_leave_exactly_one_successor() {
    for (name, store) in session_stores() {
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
            assert_eq!(winners.len(), 1, "{name} round {round}: {results:?}");
            for (token, result) in &results {
                if Some(&token) != winners.first() {
                    assert_eq!(
                        result,
                        &Err(StoreError::TokenMismatch),
                        "{name} round {round}"
                    );
                }
            }
            let stored = store.get(&id).expect("the session stays");
            assert_eq!(
                Some(&&stored.resumption_token),
                winners.first(),
                "{name} round {round}: the store holds the winner's token"
            );
            store.delete(&id).expect("delete");
        }
    }
}

/// A taken identifier refuses a second create (`SET NX`), and a taken nonce
/// refuses a second invitation (wmp-invitation §2.4: the nonce is unique).
#[test]
fn a_taken_session_id_or_nonce_refuses_the_second_write() {
    for (name, store) in session_stores() {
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
            Err(StoreError::SessionExists),
            "{name}"
        );
        assert_eq!(
            store.get(&id),
            Some(first),
            "{name}: the first session stays"
        );
        store.delete(&id).expect("delete");
    }
    for (name, store) in invitation_stores() {
        let first = invitation("first", 600);
        let nonce = first.nonce.clone();
        store.put(&nonce, &first).expect("the first put");
        let second = Invitation {
            sender: "second".to_owned(),
            ..first.clone()
        };
        let refusal = store.put(&nonce, &second).expect_err("the nonce is taken");
        assert!(
            refusal.to_string().ends_with("already exists"),
            "{name}: {refusal}"
        );
        let consumed = store.consume(now(), &nonce).expect("the first invitation");
        assert_eq!(consumed.sender, "first", "{name}");
    }
}

/// Each Valkey key expires one second after its record's expiry
/// (wmp-invitation §2.4: the nonce is cleaned up after `expires_at`).
#[test]
fn a_valkey_key_expires_with_its_record() {
    let Some(url) = valkey_url() else {
        return;
    };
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
