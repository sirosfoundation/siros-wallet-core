//! The Valkey stores' seam answers (#228): found, not-found and failure
//! are distinct through the real backend — `get` answers `Ok(None)` for a
//! record the store holds none of (never a flattening that could also
//! mean "the backend is dead"), `consume` is single-use
//! (wmp-invitation §2.4) and answers `Ok(None)` for a nonce it holds
//! none of. Run when `VALKEY_URL` names a live store (the conformance
//! pattern of external-store suites on demand).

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

/// A nonce the store holds none of answers `Ok(None)`, and a held one
/// consumes exactly once (wmp-invitation §2.4's single-use).
#[test]
fn a_nonce_consumes_once_and_a_missing_one_is_not_found() {
    let Some((_, invitations)) = stores() else {
        return;
    };
    let nonce = format!("inv-valkey-{}", std::process::id());
    assert!(
        invitations
            .consume(1_730_000_000, &nonce)
            .expect("the store answers")
            .is_none(),
        "a nonce the store holds none of"
    );
    invitations
        .put(
            &nonce,
            &Invitation {
                nonce: nonce.clone(),
                ..Invitation::default()
            },
        )
        .expect("put answers");
    let consumed = invitations
        .consume(1_730_000_000, &nonce)
        .expect("the store answers")
        .expect("the held nonce consumes");
    assert_eq!(consumed.nonce, nonce);
    assert!(
        invitations
            .consume(1_730_000_000, &nonce)
            .expect("the store answers")
            .is_none(),
        "the consume was single-use"
    );
}
