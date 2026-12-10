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
        .consume(999_999_999_999, "nonce-persist-1")
        .expect("the store answers")
    {
        wmp_core::invitation::ConsumeOutcome::Valid(inv) => {
            assert_eq!(inv.nonce, "nonce-persist-1")
        }
        other => panic!("the invitation survived the restart, not {other:?}"),
    }
    // The §2.4 tombstone survived the restart too: the replay answers
    // consumed, still told from an unknown nonce.
    assert!(matches!(
        reopened
            .consume(999_999_999_999, "nonce-persist-1")
            .expect("the store answers"),
        wmp_core::invitation::ConsumeOutcome::Consumed
    ));
}

/// A consume whose persistence fails neither burns nor resurrects the
/// nonce (wmp-invitation §2.4: the nonce is consumed after a *successful*
/// session creation — a create refused over a failed flush was no
/// success). The failed consume answers the store error, keeps memory and
/// file holding the same truth, and the retry succeeds once the disk
/// answers again (#231).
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
    store.put("nonce-flush-1", &inv).expect("the healthy flush");

    // The disk stops answering: the flush target is a directory now.
    let blocked = std::path::PathBuf::from(&path).with_extension("tmp");
    std::fs::create_dir_all(&blocked).expect("block the flush target");

    // The consume reports the failure — it does not answer the invitation
    // (the create would run on an unpersisted consume) and it does not
    // silently drop the nonce either.
    let refusal = store
        .consume(999_999_999_999, "nonce-flush-1")
        .expect_err("the failed flush refuses the consume");
    assert!(
        matches!(refusal, wmp_core::invitation::InvitationError::Store(_)),
        "the store's own failure, not a nonce refusal"
    );

    // The disk answers again: the same nonce consumes — the failed attempt
    // burnt nothing.
    std::fs::remove_dir_all(&blocked).expect("unblock the flush target");
    match store
        .consume(999_999_999_999, "nonce-flush-1")
        .expect("the retrying flush")
    {
        wmp_core::invitation::ConsumeOutcome::Valid(consumed) => {
            assert_eq!(consumed.nonce, "nonce-flush-1")
        }
        other => panic!("the nonce was never consumed, not {other:?}"),
    }
    // The consume was single-use: the tombstone answers the replay
    // (§2.4).
    assert!(matches!(
        store
            .consume(999_999_999_999, "nonce-flush-1")
            .expect("the store answers"),
        wmp_core::invitation::ConsumeOutcome::Consumed
    ));
}
