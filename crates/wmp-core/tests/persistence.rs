//! The file-backed stores (#109): the sessions and invitations survive a
//! restart (a new `FileSessionStore::open` on the same path) — the
//! property the engine's `ENGINE_PERSISTENCE_PATH` buys.

use wmp_core::invitation::{FileInvitationStore, Invitation, InvitationStore as _};
use wmp_core::session::{FileSessionStore, Session, SessionStore as _};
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
        let store = FileSessionStore::open(&path);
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
    let reopened = FileSessionStore::open(&path);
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
