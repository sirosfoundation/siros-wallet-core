//! The Valkey stores' seam answers (#228): found, not-found and failure
//! are distinct through the real backend — `get` answers `Ok(None)` for a
//! record the store holds none of (never a flattening that could also
//! mean "the backend is dead"), `consume` is single-use
//! (wmp-invitation §2.4) and answers unknown for a nonce it holds none
//! of, the tombstone for a consumed one. Run when `VALKEY_URL` names a
//! live store (the conformance pattern of external-store suites on
//! demand).

use wmp_core::invitation::{Invitation, InvitationStore};
use wmp_core::session::{Session, SessionStore};
use wmp_core::types::SecurityMode;

/// The stores under test, or the reason the suite skips.
fn stores() -> Option<(
    engine_adapter_server::valkey_stores::ValkeySessionStore,
    engine_adapter_server::valkey_stores::ValkeyInvitationStore,
)> {
    #[cfg(feature = "valkey")]
    if let Ok(url) = std::env::var("VALKEY_URL") {
        let sessions = engine_adapter_server::valkey_stores::ValkeySessionStore::new(&url)
            .expect("VALKEY_URL is set but the session store cannot connect");
        let invitations = engine_adapter_server::valkey_stores::ValkeyInvitationStore::new(&url)
            .expect("VALKEY_URL is set but the invitation store cannot connect");
        return Some((sessions, invitations));
    }
    None
}

fn session(id: &str) -> Session {
    Session {
        id: id.to_owned(),
        participants: vec!["alice".to_owned()],
        security: SecurityMode::default(),
        ..Session::default()
    }
}

/// A session the store holds none of answers `Ok(None)` — the not-found
/// the seams distinguish from a backend failure (#228).
#[test]
fn a_missing_session_answers_not_found_not_a_failure() {
    let Some((sessions, _)) = stores() else {
        return;
    };
    assert!(
        sessions
            .get("ses-valkey-missing")
            .expect("the store answers")
            .is_none(),
        "a record the store holds none of"
    );
}

/// A stored session reads back equal; the found side of the seam.
#[test]
fn a_stored_session_reads_back() {
    let Some((sessions, _)) = stores() else {
        return;
    };
    let id = format!("ses-valkey-{}", std::process::id());
    sessions.create(session(&id)).expect("create answers");
    let read = sessions
        .get(&id)
        .expect("the store answers")
        .expect("the session is stored");
    assert_eq!(read.id, id);
    assert_eq!(read.participants, vec!["alice".to_owned()]);
    sessions.delete(&id).expect("delete answers");
}

/// A nonce the store holds none of answers unknown, a held one reserves
/// exactly once, the reservation's consume tombstones, and the replay
/// answers the §2.4 tombstone — kept, not deleted, so the replay is told
/// from an unknown nonce (wmp-invitation §2.4, §5.2).
#[test]
fn a_nonce_reserves_once_consumes_and_answers_the_tombstone_on_replay() {
    let Some((_, invitations)) = stores() else {
        return;
    };
    let nonce = format!("inv-valkey-{}", std::process::id());
    assert!(
        matches!(
            invitations
                .reserve(1_730_000_000, &nonce)
                .expect("the store answers"),
            wmp_core::invitation::ReserveOutcome::Unknown
        ),
        "a nonce the store holds none of"
    );
    let invitation = Invitation {
        nonce: nonce.clone(),
        ..Invitation::default()
    };
    invitations
        .put(1_730_000_000, &nonce, &invitation)
        .expect("put answers");
    match invitations
        .reserve(1_730_000_000, &nonce)
        .expect("the store answers")
    {
        wmp_core::invitation::ReserveOutcome::Valid(reserved) => {
            assert_eq!(reserved.nonce, nonce)
        }
        other => panic!("the held nonce reserves, not {other:?}"),
    }
    // §4.2 Step 6 item 3: exactly one create proceeds — the concurrent
    // reserve of the held nonce answers reserved.
    assert!(
        matches!(
            invitations
                .reserve(1_730_000_000, &nonce)
                .expect("the store answers"),
            wmp_core::invitation::ReserveOutcome::Reserved
        ),
        "the concurrent create does not proceed"
    );
    // The spend: the reservation's consume tombstones the nonce (§5.2
    // rules 1 and 2), and rule 3's release of the spent hold changes
    // nothing (a release never un-consumes).
    invitations
        .consume(&nonce)
        .expect("the consume is recorded");
    invitations.release(&nonce);
    assert!(
        matches!(
            invitations
                .reserve(1_730_000_000, &nonce)
                .expect("the store answers"),
            wmp_core::invitation::ReserveOutcome::Consumed
        ),
        "the replay answers the tombstone, not an unknown nonce"
    );
}

/// A mint never overwrites a stored nonce (§2.4's uniqueness): a second
/// put of the same nonce refuses, so a consumed nonce is never made valid
/// again (§5.2).
#[test]
fn a_stored_nonce_refuses_a_duplicate_put() {
    let Some((_, invitations)) = stores() else {
        return;
    };
    let nonce = format!("inv-valkey-dup-{}", std::process::id());
    let invitation = Invitation {
        nonce: nonce.clone(),
        ..Invitation::default()
    };
    invitations
        .put(1_730_000_000, &nonce, &invitation)
        .expect("put answers");
    assert!(
        invitations.put(1_730_000_000, &nonce, &invitation).is_err(),
        "a stored nonce is never overwritten"
    );
}

/// Rule 3 (§5.2): a released reservation returns its nonce to available —
/// the next create reserves it again, valid until `expires_at`.
#[test]
fn a_released_reservation_returns_the_nonce_to_available() {
    let Some((_, invitations)) = stores() else {
        return;
    };
    let nonce = format!("inv-valkey-rel-{}", std::process::id());
    let invitation = Invitation {
        nonce: nonce.clone(),
        ..Invitation::default()
    };
    invitations
        .put(1_730_000_000, &nonce, &invitation)
        .expect("put answers");
    assert!(matches!(
        invitations
            .reserve(1_730_000_000, &nonce)
            .expect("the store answers"),
        wmp_core::invitation::ReserveOutcome::Valid(_)
    ));
    invitations.release(&nonce);
    assert!(
        matches!(
            invitations
                .reserve(1_730_000_000, &nonce)
                .expect("the store answers"),
            wmp_core::invitation::ReserveOutcome::Valid(_)
        ),
        "the released nonce is available again"
    );
}

/// Core §4.5.2: the token is single-use. Of the rotations that present one
/// token at once, exactly one succeeds, and the store holds its successor.
/// GET then SET in place of the store's compare-and-set left several
/// successors in the first round against valkey/valkey:8.
#[test]
fn concurrent_rotations_leave_exactly_one_successor() {
    use std::sync::{Arc, Barrier};
    use wmp_core::session::StoreError;
    /// The rounds of the race.
    const ROUNDS: usize = 50;
    /// The concurrent rotations per round.
    const RIVALS: usize = 8;
    let Some((sessions, _)) = stores() else {
        return;
    };
    let store = Arc::new(sessions);
    let pid = std::process::id();
    for round in 0..ROUNDS {
        let id = format!("ses-race-{pid}-{round}");
        let mut record = session(&id);
        record.resumption_token = "tok-0".to_owned();
        store.create(record).expect("create");
        let barrier = Arc::new(Barrier::new(RIVALS));
        let rivals: Vec<_> = (1..=RIVALS)
            .map(|rival| {
                let (store, barrier, id) = (store.clone(), barrier.clone(), id.clone());
                std::thread::spawn(move || {
                    let token = format!("tok-{rival}");
                    barrier.wait();
                    let result = store.rotate_resumption_token(0, &id, "tok-0", &token, None);
                    (token, result)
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
