//! The file-backed stores (#109): the sessions and invitations survive a
//! restart (a new `FileSessionStore::open` on the same path) — the
//! property the engine's `ENGINE_PERSISTENCE_PATH` buys.

use wmp_core::invitation::{
    FileInvitationStore, Invitation, InvitationError, InvitationStore as _,
};
use wmp_core::session::{FileSessionStore, Session, SessionStore as _, StoreError};
use wmp_core::types::SecurityMode;

fn temp_path(name: &str) -> String {
    let dir = std::env::temp_dir().join(format!("wmp-core-persistence-test-{name}"));
    match std::fs::remove_dir_all(&dir) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => panic!("clear {}: {err}", dir.display()),
    }
    std::fs::create_dir_all(&dir).unwrap();
    dir.join(name).to_str().unwrap().to_owned()
}

#[test]
fn sessions_survive_a_restart() {
    let path = temp_path("sessions");

    // Create + mutate.
    {
        let store = FileSessionStore::open(&path).expect("the store opens");
        store
            .create(Session {
                id: "ses-persist-1".to_owned(),
                participants: vec!["alice".to_owned()],
                security: SecurityMode::default(),
                ..Default::default()
            })
            .unwrap();
        store
            .create(Session {
                id: "ses-persist-2".to_owned(),
                ..Default::default()
            })
            .unwrap();
        store.delete("ses-persist-2").unwrap();
    }

    // Reopen: the state survived.
    let reopened = FileSessionStore::open(&path).expect("the store reopens");
    assert!(
        reopened.get("ses-persist-1").expect("get").is_some(),
        "the live session"
    );
    assert!(
        reopened.get("ses-persist-2").expect("get").is_none(),
        "the deleted session"
    );
}

#[test]
fn invitations_survive_a_restart() {
    let path = temp_path("invitations");

    // Put.
    {
        let store = FileInvitationStore::open(&path).expect("the store opens");
        store
            .put(
                "nonce-persist-1",
                &Invitation {
                    provider: "https://relay.example.com".to_owned(),
                    sender: "x509:san:dns:alice.example.com".to_owned(),
                    nonce: "nonce-persist-1".to_owned(),
                    ..Default::default()
                },
            )
            .unwrap();
    }

    // Reopen: the nonce survived.
    let reopened = FileInvitationStore::open(&path).expect("the store reopens");
    let inv = reopened
        .consume(999_999_999_999, "nonce-persist-1")
        .expect("the invitation survived the restart");
    assert_eq!(inv.nonce, "nonce-persist-1");
    assert!(
        reopened
            .consume(999_999_999_999, "nonce-persist-1")
            .is_none(),
        "the consume was single-use"
    );
}

/// A store file that exists and does not load refuses the open, with the
/// path and the cause. The first flush would otherwise overwrite it.
#[test]
fn a_store_file_that_does_not_load_refuses_the_open() {
    let dir = std::env::temp_dir().join(format!("wmp-core-unloadable-{}", std::process::id()));
    std::fs::create_dir_all(dir.join("a-directory")).expect("the scratch directory");
    let corrupt = dir.join("corrupt.json");
    std::fs::write(&corrupt, b"{\"ses-1\": ").expect("the corrupt file");
    let cases = [(corrupt, "parse: "), (dir.join("a-directory"), "read: ")];
    for (path, cause) in cases {
        let expected = format!("{}: {cause}", path.display());
        match FileSessionStore::open(&path) {
            Err(StoreError::Backend(reason)) => {
                assert!(reason.starts_with(&expected), "sessions: {reason}");
            }
            Err(other) => panic!("sessions at {}: {other}", path.display()),
            Ok(_) => panic!("sessions at {}: the store opened", path.display()),
        }
        match FileInvitationStore::open(&path) {
            Err(InvitationError::Nonce(reason)) => {
                assert!(reason.starts_with(&expected), "invitations: {reason}");
            }
            Err(other) => panic!("invitations at {}: {other}", path.display()),
            Ok(_) => panic!("invitations at {}: the store opened", path.display()),
        }
    }
}
