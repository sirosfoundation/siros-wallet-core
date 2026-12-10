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

/// A nonce the store holds none of answers unknown, a held one consumes
/// exactly once, and the replay answers the §2.4 tombstone — kept, not
/// deleted, so the replay is told from an unknown nonce
/// (wmp-invitation §2.4).
#[test]
fn a_nonce_consumes_once_and_answers_the_tombstone_on_replay() {
    let Some((_, invitations)) = stores() else {
        return;
    };
    let nonce = format!("inv-valkey-{}", std::process::id());
    assert!(
        matches!(
            invitations
                .consume(1_730_000_000, &nonce)
                .expect("the store answers"),
            wmp_core::invitation::ConsumeOutcome::Unknown
        ),
        "a nonce the store holds none of"
    );
    let invitation = Invitation {
        nonce: nonce.clone(),
        ..Invitation::default()
    };
    invitations.put(&nonce, &invitation).expect("put answers");
    match invitations
        .consume(1_730_000_000, &nonce)
        .expect("the store answers")
    {
        wmp_core::invitation::ConsumeOutcome::Valid(consumed) => {
            assert_eq!(consumed.nonce, nonce)
        }
        other => panic!("the held nonce consumes, not {other:?}"),
    }
    assert!(
        matches!(
            invitations
                .consume(1_730_000_000, &nonce)
                .expect("the store answers"),
            wmp_core::invitation::ConsumeOutcome::Consumed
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
    invitations.put(&nonce, &invitation).expect("put answers");
    assert!(
        invitations.put(&nonce, &invitation).is_err(),
        "a stored nonce is never overwritten"
    );
}
