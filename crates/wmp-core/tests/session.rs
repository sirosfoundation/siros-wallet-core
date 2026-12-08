//! The session's owner binding and expiry, and the stores' optional
//! operations.

use wmp_core::session::{
    FileSessionStore, MemorySessionStore, Rotation, Session, SessionStore, StoreError,
};

fn session(id: &str, expires: Option<i64>) -> Session {
    Session {
        id: id.to_owned(),
        resumption_token: "tok-1".to_owned(),
        expires_at: expires,
        owner: "acme/alice".to_owned(),
        ..Session::default()
    }
}

#[test]
fn owner_binding_never_matches_an_empty_key() {
    let s = session("ses-1", None);
    assert!(!s.owned_by(""));
    assert!(s.owned_by("acme/alice"));
    let unowned = Session::default();
    assert!(!unowned.owned_by(""));
}

#[test]
fn expiry_takes_the_now_argument() {
    let s = session("ses-1", Some(100));
    assert!(!s.is_expired(99));
    assert!(!s.is_expired(100));
    assert!(s.is_expired(101));
    assert!(!session("ses-2", None).is_expired(1_000_000_000));
}

fn rotate(
    store: &dyn SessionStore,
    now: i64,
    id: &str,
    old: &str,
    new: &str,
    expires_at: Option<i64>,
) -> Result<Session, StoreError> {
    store.rotate_resumption_token(id, &Rotation::new(now, old, new, expires_at)?)
}

/// Core §4.5.2: the token is single-use. Every store that rotates answers
/// the same refusals.
#[test]
fn token_rotation_is_single_use_and_checked_by_every_store() {
    let dir = std::env::temp_dir().join(format!("wmp-core-rotation-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("the scratch directory");
    let path = dir.join("sessions.json");
    let file = FileSessionStore::open(path.to_str().expect("a UTF-8 path"));
    let memory = MemorySessionStore::new();
    for (name, store) in [("memory", &memory as &dyn SessionStore), ("file", &file)] {
        store.create(session("ses-1", Some(1_000))).expect("create");
        let refusals = [
            (
                "an unknown session",
                0,
                "ses-9",
                "tok-1",
                "tok-2",
                StoreError::NoSuchSession,
            ),
            (
                "a wrong old token",
                0,
                "ses-1",
                "wrong",
                "tok-2",
                StoreError::TokenMismatch,
            ),
            (
                "an empty old token",
                0,
                "ses-1",
                "",
                "tok-2",
                StoreError::TokenMismatch,
            ),
            (
                "the old token again",
                0,
                "ses-1",
                "tok-1",
                "tok-1",
                StoreError::InvalidNewToken,
            ),
            (
                "an empty new token",
                0,
                "ses-1",
                "tok-1",
                "",
                StoreError::InvalidNewToken,
            ),
            (
                "an expired session",
                1_001,
                "ses-1",
                "tok-1",
                "tok-2",
                StoreError::NoSuchSession,
            ),
        ];
        for (case, now, id, old, new, refusal) in refusals {
            assert_eq!(
                rotate(store, now, id, old, new, None),
                Err(refusal),
                "{name}: {case}"
            );
        }
        let updated = rotate(store, 0, "ses-1", "tok-1", "tok-2", Some(500)).expect("rotate");
        assert_eq!(updated.resumption_token, "tok-2", "{name}");
        assert_eq!(updated.resumption_token_expires_at, Some(500), "{name}");
        assert_eq!(
            store.get("ses-1"),
            Ok(Some(updated)),
            "{name}: the store holds the successor"
        );
        assert_eq!(
            rotate(store, 0, "ses-1", "tok-1", "tok-3", None),
            Err(StoreError::TokenMismatch),
            "{name}: the consumed token"
        );
        assert_eq!(
            rotate(store, 501, "ses-1", "tok-2", "tok-3", None),
            Err(StoreError::TokenExpired),
            "{name}: the token's own expiry"
        );
        let updated = rotate(store, 499, "ses-1", "tok-2", "tok-3", None).expect("rotate");
        assert_eq!(updated.resumption_token, "tok-3", "{name}");
    }
    std::fs::remove_dir_all(&dir).expect("the scratch directory goes");
}

#[test]
fn create_if_absent_and_update_if_present() {
    let store = MemorySessionStore::new();
    store
        .create_if_absent(session("ses-1", None))
        .expect("first");
    assert_eq!(
        store.create_if_absent(session("ses-1", None)),
        Err(StoreError::SessionExists)
    );
    let mut second = session("ses-2", None);
    assert_eq!(
        store.update_if_present(second.clone()),
        Err(StoreError::NoSuchSession)
    );
    second.id = "ses-1".to_owned();
    store.update_if_present(second).expect("update");
}

#[test]
fn listing_and_cleanup_respect_expiry() {
    let store = MemorySessionStore::new();
    store
        .create(session("ses-live", Some(100)))
        .expect("create");
    store.create(session("ses-dead", Some(10))).expect("create");
    assert_eq!(store.list(50).expect("list").len(), 1);
    assert_eq!(store.list_expired(50).expect("list").len(), 1);
    assert_eq!(store.cleanup(50).expect("cleanup"), 1);
    assert_eq!(store.get("ses-dead"), Ok(None));
}
