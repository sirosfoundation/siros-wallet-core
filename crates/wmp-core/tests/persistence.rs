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
                    expires_at: Some("2100-01-01T00:00:00Z".to_owned()),
                    ..Default::default()
                },
            )
            .unwrap();
    }

    // Reopen: the nonce survived.
    let reopened = FileInvitationStore::open(&path).expect("the store reopens");
    match reopened.consume(0, "nonce-persist-1") {
        Ok(Some(inv)) => assert_eq!(inv.nonce, "nonce-persist-1"),
        other => panic!("the invitation survived the restart: {other:?}"),
    }
    assert!(
        matches!(reopened.consume(0, "nonce-persist-1"), Ok(None)),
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
            Err(InvitationError::Load {
                path: named,
                reason,
            }) => {
                assert_eq!(named, path.display().to_string(), "invitations");
                assert!(reason.starts_with(cause), "invitations: {reason}");
            }
            Err(other) => panic!("invitations at {}: {other}", path.display()),
            Ok(_) => panic!("invitations at {}: the store opened", path.display()),
        }
    }
}

/// A consume whose removal does not reach the file refuses, and the nonce
/// stays (wmp-invitation §2.4). A restart must not find a nonce that
/// already granted a session.
#[cfg(unix)]
#[test]
fn a_consume_that_does_not_persist_refuses_and_keeps_the_nonce() {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = std::env::temp_dir().join(format!("wmp-core-consume-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("the scratch directory");
    let store = FileInvitationStore::open(dir.join("invitations.json")).expect("the store opens");
    let invitation = Invitation {
        nonce: "nonce-durable".to_owned(),
        expires_at: Some("2100-01-01T00:00:00Z".to_owned()),
        ..Default::default()
    };
    store.put("nonce-durable", &invitation).expect("the put");

    let mode = |bits| std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(bits));
    mode(0o555).expect("the directory turns read-only");
    let probe = std::fs::write(dir.join("probe"), b"");
    let refused = store.consume(0, "nonce-durable");
    mode(0o755).expect("the directory turns writable");
    assert!(probe.is_err(), "the read-only directory refuses a write");
    assert!(
        matches!(refused, Err(InvitationError::Store(_))),
        "the consume answered {refused:?}"
    );
    assert!(
        matches!(
            store.consume(0, "nonce-durable"),
            Ok(Some(inv)) if inv.nonce == "nonce-durable"
        ),
        "the nonce stays"
    );
}

/// A close whose removal does not reach the file refuses, and the session
/// stays in memory as in the file. A restart then finds what the store
/// answered before it. A removal that the rename put in place, before a
/// directory sync failed, refuses too, and the memory follows the file.
#[cfg(unix)]
#[test]
fn a_delete_that_does_not_persist_refuses_and_keeps_the_session() {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = std::env::temp_dir().join(format!("wmp-core-delete-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("the scratch directory");
    let path = dir.join("sessions.json");
    let store = FileSessionStore::open(&path).expect("the store opens");
    store
        .create(Session {
            id: "ses-durable".to_owned(),
            ..Default::default()
        })
        .expect("the create");

    let mode = |bits| std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(bits));
    mode(0o555).expect("the directory turns read-only");
    let probe = std::fs::write(dir.join("probe"), b"");
    let refused = store.delete("ses-durable");
    mode(0o755).expect("the directory turns writable");
    assert!(probe.is_err(), "the read-only directory refuses a write");
    assert!(
        matches!(refused, Err(StoreError::Backend(_))),
        "the delete answered {refused:?}"
    );
    assert!(
        store.get("ses-durable").expect("get").is_some(),
        "the session stays in memory"
    );
    assert!(
        FileSessionStore::open(&path)
            .expect("the store reopens")
            .get("ses-durable")
            .expect("get")
            .is_some(),
        "the file holds the session"
    );

    // Write and search, and no read: the rename works, and the directory
    // does not open for its sync.
    mode(0o300).expect("the directory turns unreadable");
    let unsynced = store.delete("ses-durable");
    mode(0o755).expect("the directory turns readable");
    assert!(
        matches!(&unsynced, Err(StoreError::Backend(reason)) if reason.starts_with("sync the directory")),
        "the delete answered {unsynced:?}"
    );
    assert!(
        FileSessionStore::open(&path)
            .expect("the store reopens")
            .get("ses-durable")
            .expect("get")
            .is_none(),
        "the file lacks the session"
    );
    assert!(
        store.get("ses-durable").expect("get").is_none(),
        "the memory follows the file"
    );
}
