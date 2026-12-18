//! The file-backed stores (#109): the sessions and invitations survive a
//! restart (a new `FileSessionStore::open` on the same path) — the
//! property the engine's `ENGINE_PERSISTENCE_PATH` buys.

use wmp_core::invitation::{FileInvitationStore, Invitation, InvitationStore as _};
use wmp_core::session::{FileSessionStore, Session, SessionStore as _, StoreError};
use wmp_core::types::SecurityMode;

fn temp_path(name: &str) -> String {
    let dir = std::env::temp_dir().join(format!("wmp-core-persistence-test-{name}"));
    let _ = std::fs::remove_dir_all(&dir);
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
        reopened
            .get("ses-persist-1")
            .expect("the store answers")
            .is_some(),
        "the live session"
    );
    assert!(
        reopened
            .get("ses-persist-2")
            .expect("the store answers")
            .is_none(),
        "the deleted session"
    );
}

#[test]
fn invitations_survive_a_restart() {
    let path = temp_path("invitations");

    // Put.
    {
        let store = FileInvitationStore::open(&path);
        store
            .put(
                0,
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
    let reopened = FileInvitationStore::open(&path);
    match reopened
        .reserve(999_999_999_999, "nonce-persist-1")
        .expect("the store answers")
    {
        wmp_core::invitation::ReserveOutcome::Valid(inv) => {
            assert_eq!(inv.nonce, "nonce-persist-1")
        }
        other => panic!("the invitation survived the restart, not {other:?}"),
    }
    // The take is single-use: the reservation the reopen granted is
    // consumed here (§5.2 rule 1), and the §2.4 tombstone — the consume
    // is the tombstone write — survives the next restart too.
    reopened
        .consume("nonce-persist-1")
        .expect("the reservation settles");
    assert!(matches!(
        reopened
            .reserve(999_999_999_999, "nonce-persist-1")
            .expect("the store answers"),
        wmp_core::invitation::ReserveOutcome::Consumed
    ));
}

/// A consume whose persistence fails neither burns nor resurrects the
/// nonce (wmp-invitation §2.4: the nonce is consumed after a *successful*
/// session creation — a create refused over a failed flush was no
/// success; §5.2's store-failure ordering: a failed flush means the
/// consume was NOT recorded, so the nonce stays valid). The failed
/// consume answers the store error, keeps memory and file holding the
/// same truth, and the retry succeeds once the disk answers again
/// (#231).
#[test]
fn a_consume_whose_flush_fails_neither_burns_nor_resurrects_the_nonce() {
    let path = temp_path("invitations-flush");

    // Put: the nonce persists.
    let store = FileInvitationStore::open(&path);
    let inv = Invitation {
        provider: "https://relay.example.com".to_owned(),
        sender: "x509:san:dns:alice.example.com".to_owned(),
        nonce: "nonce-flush-1".to_owned(),
        ..Default::default()
    };
    store
        .put(0, "nonce-flush-1", &inv)
        .expect("the healthy flush");

    // The reservation is granted: the create may proceed.
    assert!(matches!(
        store
            .reserve(999_999_999_999, "nonce-flush-1")
            .expect("the store answers"),
        wmp_core::invitation::ReserveOutcome::Valid(_)
    ));

    // The disk stops answering: the flush target is a directory now.
    let blocked = std::path::PathBuf::from(&path).with_extension("tmp");
    std::fs::create_dir_all(&blocked).expect("block the flush target");

    // The consume reports the failure — it does not leave the nonce
    // consumed on a guess (the create would answer -32603, §5.2) and it
    // does not silently drop the nonce either.
    let refusal = store
        .consume("nonce-flush-1")
        .expect_err("the failed flush refuses the consume");
    assert!(
        matches!(refusal, wmp_core::invitation::InvitationError::Store(_)),
        "the store's own failure, not a nonce refusal"
    );

    // The disk answers again: the same create settles — the failed
    // attempt burnt nothing.
    std::fs::remove_dir_all(&blocked).expect("unblock the flush target");
    store.consume("nonce-flush-1").expect("the retrying flush");
    // The consume was single-use: the tombstone answers the next create
    // (§2.4).
    assert!(matches!(
        store
            .reserve(999_999_999_999, "nonce-flush-1")
            .expect("the store answers"),
        wmp_core::invitation::ReserveOutcome::Consumed
    ));
}

/// A consume whose rename put the tombstone in place, before the directory
/// sync failed, answers the store's failure and keeps the tombstone in
/// memory: the memory follows the file (#231), so the nonce reads consumed
/// before a restart as after it.
#[cfg(unix)]
#[test]
fn a_consume_the_rename_placed_keeps_its_tombstone_in_memory() {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = std::env::temp_dir().join(format!("wmp-core-unsynced-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("the scratch directory");
    let path = dir.join("invitations.json").display().to_string();
    let store = FileInvitationStore::open(&path);
    let inv = Invitation {
        provider: "https://relay.example.com".to_owned(),
        sender: "x509:san:dns:alice.example.com".to_owned(),
        nonce: "nonce-unsynced".to_owned(),
        ..Default::default()
    };
    store.put(0, "nonce-unsynced", &inv).expect("the put");
    assert!(matches!(
        store
            .reserve(999_999_999_999, "nonce-unsynced")
            .expect("the store answers"),
        wmp_core::invitation::ReserveOutcome::Valid(_)
    ));

    // Write and search, and no read: the rename works, and the directory
    // does not open for its sync.
    let mode = |bits| std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(bits));
    mode(0o300).expect("the directory turns unreadable");
    let unsynced = store.consume("nonce-unsynced");
    mode(0o755).expect("the directory turns readable");
    assert!(
        matches!(&unsynced, Err(wmp_core::invitation::InvitationError::Store(reason)) if reason.contains("sync the directory")),
        "the consume answered {unsynced:?}"
    );
    for (name, read) in [
        (
            "the memory",
            store.reserve(999_999_999_999, "nonce-unsynced"),
        ),
        (
            "the file",
            FileInvitationStore::open(&path).reserve(999_999_999_999, "nonce-unsynced"),
        ),
    ] {
        assert!(
            matches!(
                read.expect("the store answers"),
                wmp_core::invitation::ReserveOutcome::Consumed
            ),
            "{name} holds the tombstone"
        );
    }
}

/// A session store file that does not read or parse refuses the open, and
/// the refusal names the path (#231). The next flush would overwrite it.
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
    }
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
