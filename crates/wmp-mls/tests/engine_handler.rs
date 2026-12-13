//! The engine handler's real-or-refused contract (#291): every
//! `wmp.mls.*` method either does its REAL MLS processing through the
//! provider or refuses with the spec's error code — no fake success, no
//! cross-session state.
//!
//! The oracle: a second and third member's own providers (independent
//! MLS engines driving the same groups) — a commit is real when the
//! engine's provider lands on the epoch the COMMITTING member's own
//! state shows, and the epochs answer the named group's own timeline,
//! never another session's.
//!
//! The spec: wmp-mls §3 (the group lifecycle), §3.2 (the join names its
//! group — spec PR #55), §9.4 (the session→group mapping: the relay
//! that hosts the session knows it); wmp-core §3.8 (the error codes).

use std::collections::BTreeMap;

use base64::Engine;
use wmp_core::context::{RequestContext, SessionAccess};
use wmp_core::error::{
    ERR_CAPABILITY_NOT_SUPPORTED, ERR_GROUP_NOT_FOUND, ERR_INVALID_PARAMS, ERR_MLS_ERROR,
};
use wmp_core::handler::HandlerError;
use wmp_core::mls::{
    GroupAddParams, GroupCreateParams, GroupJoinParams, GroupRemoveParams, GroupUpdateParams,
    MessageFetchParams, MlsHandler as _, MlsProvider as _,
};
use wmp_mls::{EngineMlsHandler, OpenMlsProvider};

/// base64url, unpadded — the wire form of the group ids (wmp-mls §9.1:
/// the MLS GroupId bytes, encoded).
fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

/// The `wmp` envelope for a session.
fn wmp(session: &str) -> wmp_core::types::Metadata {
    wmp_core::types::Metadata {
        version: "0.1".to_owned(),
        session_id: session.to_owned(),
        ..wmp_core::types::Metadata::default()
    }
}

fn ctx() -> RequestContext {
    RequestContext {
        session_access: SessionAccess::TrustedInProcess,
        ..RequestContext::default()
    }
}

fn create_params(session: &str, group: &str) -> GroupCreateParams {
    GroupCreateParams {
        wmp: wmp(session),
        group_id: group.to_owned(),
        cipher_suite: 0x0001,
        accepted_credential_types: Vec::new(),
        accepted_identity_schemes: Vec::new(),
        group_info: String::new(),
        welcomes: BTreeMap::new(),
    }
}

fn join_params(session: &str, group: &str, processed: bool) -> GroupJoinParams {
    GroupJoinParams {
        wmp: wmp(session),
        group_id: group.to_owned(),
        welcome_processed: processed,
    }
}

fn add_params(session: &str, participant: &str, commit: &str) -> GroupAddParams {
    GroupAddParams {
        wmp: wmp(session),
        participant: participant.to_owned(),
        commit: commit.to_owned(),
        welcome: String::new(),
    }
}

fn remove_params(session: &str, participant: &str, commit: &str) -> GroupRemoveParams {
    GroupRemoveParams {
        wmp: wmp(session),
        participant: participant.to_owned(),
        commit: commit.to_owned(),
    }
}

fn update_params(session: &str, commit: &str) -> GroupUpdateParams {
    GroupUpdateParams {
        wmp: wmp(session),
        commit: commit.to_owned(),
    }
}

/// The code a refusal answers.
fn code(err: &HandlerError) -> i32 {
    err.to_rpc().code
}

/// The engine's own member plus two more members' providers — three
/// independent MLS engines.
struct Trio {
    handler: EngineMlsHandler,
    wallet_b: OpenMlsProvider,
    wallet_c: OpenMlsProvider,
}

fn trio() -> Trio {
    Trio {
        handler: EngineMlsHandler::new(
            OpenMlsProvider::for_identity("engine").expect("the engine's provider"),
        ),
        wallet_b: OpenMlsProvider::for_identity("wallet-b").expect("B's provider"),
        wallet_c: OpenMlsProvider::for_identity("wallet-c").expect("C's provider"),
    }
}

/// Creates a group over the handler and adds `wallet` to it through the
/// engine's local drive path (the add staging — the same member the
/// handler answers for), returning the group id and the Welcome.
fn created_with(
    t: &Trio,
    session: &str,
    name: &[u8],
    wallet: &OpenMlsProvider,
) -> (String, String) {
    let group = b64(name);
    let created = t
        .handler
        .group_create(&ctx(), &create_params(session, &group))
        .expect("the create answers");
    assert_eq!(
        created.group_id, group,
        "the create answers the named group"
    );
    assert_eq!(created.epoch, 0);
    let package = wallet.generate_key_package(0x0001).expect("the package");
    let (_commit, welcome) = t
        .handler
        .provider()
        .add_member(&group, &package.key_package)
        .expect("the engine stages the add");
    (group, welcome)
}

#[test]
fn the_create_refuses_the_shapes_it_cannot_serve() {
    let t = trio();
    // Welcomes: the add flow's shape (spec §3.1 — the engine-side create
    // mints the group alone).
    let mut with_welcomes = create_params("ses-a", &b64(b"a"));
    with_welcomes
        .welcomes
        .insert("wallet-b".to_owned(), "welcome".to_owned());
    let refused = t
        .handler
        .group_create(&ctx(), &with_welcomes)
        .expect_err("the welcomes-naming create refuses");
    assert_eq!(code(&refused), ERR_INVALID_PARAMS);
    // A caller-minted GroupInfo: a group minted elsewhere, which this
    // engine's own provider cannot adopt.
    let mut with_info = create_params("ses-a", &b64(b"a"));
    with_info.group_info = "group-info-minted-elsewhere".to_owned();
    let refused = t
        .handler
        .group_create(&ctx(), &with_info)
        .expect_err("the caller-minted GroupInfo create refuses");
    assert_eq!(code(&refused), ERR_INVALID_PARAMS);
    // An unnamed group.
    let refused = t
        .handler
        .group_create(&ctx(), &create_params("ses-a", ""))
        .expect_err("the unnamed create refuses");
    assert_eq!(code(&refused), ERR_INVALID_PARAMS);
    // A duplicate in the same session: the create used to overwrite the
    // entry with epoch 0 (#291).
    let group = b64(b"the-duplicate");
    t.handler
        .group_create(&ctx(), &create_params("ses-a", &group))
        .expect("the first create answers");
    let refused = t
        .handler
        .group_create(&ctx(), &create_params("ses-a", &group))
        .expect_err("the duplicate create refuses");
    assert_eq!(code(&refused), ERR_MLS_ERROR);
    // A malformed name: not the base64url form the spec defines (§9.1) —
    // the provider's decoder refuses it (an MLS wire-form failure,
    // -31004).
    let refused = t
        .handler
        .group_create(&ctx(), &create_params("ses-a", "not!base64"))
        .expect_err("the malformed name refuses");
    assert_eq!(code(&refused), ERR_MLS_ERROR);
}

#[test]
fn the_lifecycle_processes_real_commits() {
    let t = trio();
    let (group, welcome) = created_with(&t, "ses-a", b"the-lifecycle", &t.wallet_b);
    // B joins by the Welcome (the epoch the add committed: 1).
    let (joined_id, joined_epoch) = t
        .wallet_b
        .process_welcome(&welcome)
        .expect("B joins by the Welcome");
    assert_eq!(joined_id, group);
    assert_eq!(joined_epoch, 1);

    // The join (§3.2) answers the NAMED group's live epoch — never the
    // greatest id in some map (#291).
    let joined = t
        .handler
        .group_join(&ctx(), &join_params("ses-a", &group, true))
        .expect("the join answers");
    assert_eq!(joined.group_id, group);
    assert_eq!(joined.epoch, 1);

    // B (a member now) stages the add of C: the commit is REAL — the
    // engine's provider must land on the epoch B's own state shows.
    let package = t
        .wallet_c
        .generate_key_package(0x0001)
        .expect("C's package");
    let (commit, _welcome_c) = t
        .wallet_b
        .add_member(&group, &package.key_package)
        .expect("B stages the add of C");
    t.wallet_c
        .process_welcome(&_welcome_c)
        .expect("C joins by the Welcome");
    let added = t
        .handler
        .group_add(&ctx(), &add_params("ses-a", "wallet-c", &commit))
        .expect("the add answers");
    assert_eq!(added.epoch, 2, "the add answers the commit's own epoch");

    // The removal: B stages it, the engine processes the commit.
    let commit = t
        .wallet_b
        .remove_member(&group, "wallet-c")
        .expect("B stages the removal of C");
    let removed = t
        .handler
        .group_remove(&ctx(), &remove_params("ses-a", "wallet-c", &commit))
        .expect("the removal answers");
    assert_eq!(
        removed.epoch, 3,
        "the removal answers the commit's own epoch"
    );

    // The update (§3.5, a notification): processed for its real effect
    // — the engine's provider advances (the independent read).
    let commit = t.wallet_b.self_update(&group).expect("B rotates");
    t.handler
        .group_update(&ctx(), &update_params("ses-a", &commit));
    assert_eq!(
        t.handler
            .provider()
            .group_epoch(&group)
            .expect("the engine holds the group"),
        4,
        "the update's commit advanced the engine's own state"
    );
}

#[test]
fn the_join_and_the_commits_refuse_fail_closed() {
    let t = trio();
    let (group, _welcome) = created_with(&t, "ses-a", b"the-refusals", &t.wallet_b);

    // The join announces a processed Welcome (§3.2) and names its group
    // (spec PR #55).
    let refused = t
        .handler
        .group_join(&ctx(), &join_params("ses-a", &group, false))
        .expect_err("the unprocessed join refuses");
    assert_eq!(code(&refused), ERR_INVALID_PARAMS);
    let refused = t
        .handler
        .group_join(&ctx(), &join_params("ses-a", "", true))
        .expect_err("the unnamed join refuses");
    assert_eq!(code(&refused), ERR_INVALID_PARAMS);
    // A group the member does not hold: -31022 (wmp-core §3.8's Group
    // not found — the old code answered the greatest id in the map,
    // from any session, #291).
    let refused = t
        .handler
        .group_join(&ctx(), &join_params("ses-a", &b64(b"never-created"), true))
        .expect_err("the unknown group join refuses");
    assert_eq!(code(&refused), ERR_GROUP_NOT_FOUND);

    // An add from a session that holds no group: -31022.
    let refused = t
        .handler
        .group_add(&ctx(), &add_params("ses-none", "wallet-b", "commit"))
        .expect_err("the session without a group refuses");
    assert_eq!(code(&refused), ERR_GROUP_NOT_FOUND);
    // An empty commit: the method processes it, never acknowledges it
    // unread.
    let refused = t
        .handler
        .group_add(&ctx(), &add_params("ses-a", "wallet-b", ""))
        .expect_err("the empty commit refuses");
    assert_eq!(code(&refused), ERR_INVALID_PARAMS);
    // A junk commit: MLS processing fails closed (-31004).
    let refused = t
        .handler
        .group_add(&ctx(), &add_params("ses-a", "wallet-b", "commit"))
        .expect_err("the junk commit refuses");
    assert_eq!(code(&refused), ERR_MLS_ERROR);
    let refused = t
        .handler
        .group_remove(&ctx(), &remove_params("ses-a", "wallet-b", "commit"))
        .expect_err("the junk removal commit refuses");
    assert_eq!(code(&refused), ERR_MLS_ERROR);

    // The fetch (§5.4): no queue is wired to the handler — it refuses
    // (-31005), never answering an empty page as if the queue were
    // empty (#291).
    let refused = t
        .handler
        .message_fetch(
            &ctx(),
            &MessageFetchParams {
                wmp: wmp("ses-a"),
                since_epoch: None,
                sessions: Vec::new(),
            },
        )
        .expect_err("the unwired fetch refuses");
    assert_eq!(code(&refused), ERR_CAPABILITY_NOT_SUPPORTED);
}

#[test]
fn the_sessions_groups_do_not_cross_contaminate() {
    let t = trio();
    // Two sessions, two groups, one member engine: ses-a with B, ses-b
    // with C.
    let (group_a, _welcome_b) = created_with(&t, "ses-a", b"session-a-group", &t.wallet_b);
    let (group_b, _welcome_c) = created_with(&t, "ses-b", b"session-b-group", &t.wallet_c);
    t.wallet_b
        .process_welcome(&_welcome_b)
        .expect("B joins group A");
    t.wallet_c
        .process_welcome(&_welcome_c)
        .expect("C joins group B");

    // B rotates group A; C rotates group B — each session's commit
    // answers its own group's epoch.
    let commit_a = t.wallet_b.self_update(&group_a).expect("B rotates A");
    let commit_b = t.wallet_c.self_update(&group_b).expect("C rotates B");
    t.handler
        .group_update(&ctx(), &update_params("ses-a", &commit_a));
    t.handler
        .group_update(&ctx(), &update_params("ses-b", &commit_b));
    assert_eq!(
        t.handler.provider().group_epoch(&group_a).expect("group A"),
        2
    );
    assert_eq!(
        t.handler.provider().group_epoch(&group_b).expect("group B"),
        2,
        "each session's group advanced its own"
    );

    // The join answers the NAMED group's epoch, whichever session asks
    // — the old defect answered the greatest id in the map, from any
    // session (#291).
    for (session, group, wanted) in [("ses-a", &group_a, 2), ("ses-b", &group_b, 2)] {
        let joined = t
            .handler
            .group_join(&ctx(), &join_params(session, group, true))
            .expect("the join answers the named group");
        assert_eq!(joined.group_id, *group);
        assert_eq!(joined.epoch, wanted);
    }

    // A third session, no records: its add answers -31022, not some
    // other session's group.
    let refused = t
        .handler
        .group_add(&ctx(), &add_params("ses-c", "wallet-b", &commit_a))
        .expect_err("the recordless session refuses");
    assert_eq!(code(&refused), ERR_GROUP_NOT_FOUND);

    // A session holding several groups: the commit-carrying methods
    // name no group (§3.3/§3.4) and cannot say which — refuse rather
    // than guess (the old defect: the add answered the greatest id in
    // the map).
    t.handler
        .group_create(&ctx(), &create_params("ses-a", &b64(b"session-a-second")))
        .expect("the second create in ses-a answers");
    let refused = t
        .handler
        .group_add(&ctx(), &add_params("ses-a", "wallet-b", &commit_a))
        .expect_err("the ambiguous session refuses");
    assert_eq!(code(&refused), ERR_MLS_ERROR);
}
