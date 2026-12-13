//! The engine's MLS surface (the `mls` feature): the `wmp.mls.*` methods
//! answering through the peer's registry — the handler bridge over the
//! OpenMLS provider. The level-3 chain's engine leg.
//!
//! The e2e asserts the WIRE answers: the refusal codes the handler gives
//! through the full JSON-RPC dispatch, and the real commit processing —
//! the epochs answered are the committing member's own timeline (#291:
//! every add/remove used to answer epoch 0 without reading the commit).
//! The handler's full real-or-refused contract is pinned in
//! wmp-mls's own `engine_handler` suite; this file pins the wire.
//!
//! Requires the `mls` feature (the profile registers only under it); the
//! suite is `#![cfg(feature = "mls")`-gated so the default build skips it.

#![cfg(feature = "mls")]

use std::sync::Arc;

use base64::Engine;
use serde_json::{json, Value};
use wmp_core::context::RequestContext;
use wmp_core::error::{
    ERR_CAPABILITY_NOT_SUPPORTED, ERR_GROUP_NOT_FOUND, ERR_INVALID_PARAMS, ERR_MLS_ERROR,
};
use wmp_core::peer::{Peer, PeerBuilder};
use wmp_core::principal::Principal;
use wmp_core::session::{MemorySessionStore, Session, SessionStore};
use wmp_core::sessionservice::{SessionHandler, SessionService, SessionServiceConfig};
use wmp_core::types::{Capabilities, SecurityMode};
use wmp_mls::{EngineMlsHandler, OpenMlsProvider};

/// base64url, unpadded — the wire form of the group ids (wmp-mls §9.1).
fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

/// A fixed clock.
fn fixed_clock() -> wmp_core::sessionservice::Clock {
    let now = std::sync::atomic::AtomicI64::new(1_000_000);
    Arc::new(move || now.load(std::sync::atomic::Ordering::SeqCst))
}

/// Deterministic "randomness".
fn counter_entropy() -> wmp_core::sessionservice::EntropyFn {
    let counter = std::sync::atomic::AtomicU64::new(0);
    Arc::new(move |bytes: &mut [u8]| {
        let n = counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        for (i, b) in bytes.iter_mut().enumerate() {
            *b = (n.wrapping_shr((i as u32) * 8) & 0xff) as u8;
        }
        true
    })
}

/// The engine-shape peer (the handler + the MlsProfile registered), the
/// engine's own member identity — and the handler beside it, so the
/// test drives the engine's LOCAL staging path (the add) the production
/// drive code runs.
fn mls_peer() -> (Arc<Peer>, Arc<EngineMlsHandler>) {
    let store = Arc::new(MemorySessionStore::new());
    // The peer's central ownership gate resolves every session-scoped method
    // before the MLS handler. Seed MLS records the engine principal owns:
    // `ses-a` for the lifecycle, `ses-none` for the no-group refusal.
    let capabilities = Capabilities(
        [(
            "mls".to_owned(),
            serde_json::from_str::<Box<serde_json::value::RawValue>>("{}")
                .expect("empty MLS capability parameters"),
        )]
        .into_iter()
        .collect(),
    );
    for id in ["ses-a", "ses-none"] {
        store
            .create(Session {
                id: id.to_owned(),
                owner: Principal::new("engine", "").key(),
                capabilities: capabilities.clone(),
                security: SecurityMode {
                    mode: "mls".to_owned(),
                    ..SecurityMode::default()
                },
                ..Session::default()
            })
            .expect("the wallet's session seeds");
    }
    let service = Arc::new(
        SessionService::new(SessionServiceConfig {
            store: Some(store.clone()),
            entropy: Some(counter_entropy()),
            ..SessionServiceConfig::default()
        })
        .expect("the service config is valid"),
    );
    let handler = Arc::new(SessionHandler::new(service, fixed_clock()));
    let provider = OpenMlsProvider::for_identity("engine").expect("the provider");
    let mls_handler = Arc::new(EngineMlsHandler::new(provider));
    let peer = PeerBuilder::new(handler)
        .session_store(store.clone())
        .profile(wmp_core::mls::MlsProfile::new_with_directory(
            mls_handler.clone(),
            mls_handler.clone(),
        ))
        .expect("register the mls profile")
        .build();
    (peer, mls_handler)
}

fn ctx() -> RequestContext {
    RequestContext {
        principal: Some(Principal::new("engine", "")),
        ..RequestContext::default()
    }
}

/// One request against the peer.
fn request(peer: &Arc<Peer>, method: &str, params: Value) -> Result<Value, Value> {
    let body = json!({
        "jsonrpc": "2.0",
        "id": "r1",
        "method": method,
        "params": params,
    });
    let response = peer
        .handle_request_sync(&ctx(), &serde_json::to_vec(&body).expect("serializes"))
        .expect("the request answers a response")
        .expect("the request answers a payload");
    let value: Value = serde_json::from_slice(&response).expect("a JSON response");
    match value.get("error") {
        Some(_) => Err(value),
        None => Ok(value["result"].clone()),
    }
}

fn create_params(session: &str, group: &str) -> Value {
    json!({
        "wmp": { "version": "0.1", "session_id": session },
        "group_id": group,
        "cipher_suite": 1,
        "group_info": "",
        "welcomes": {},
    })
}

#[test]
fn a_create_mints_the_named_group_or_refuses() {
    let (peer, _handler) = mls_peer();
    // The create mints the group under the caller-named id (RFC 9420
    // §11: the creator chooses the opaque GroupId) — answering it at
    // epoch 0.
    let group = b64(b"e2e-group");
    let created = request(
        &peer,
        "wmp.mls.group.create",
        create_params("ses-a", &group),
    )
    .expect("the create answers");
    assert_eq!(created["group_id"], json!(group));
    assert_eq!(created["epoch"], json!(0));
    // The duplicate refuses (#291: the create used to overwrite the
    // entry with epoch 0).
    let refused = request(
        &peer,
        "wmp.mls.group.create",
        create_params("ses-a", &group),
    )
    .expect_err("the duplicate create refuses");
    assert_eq!(refused["error"]["code"], json!(ERR_MLS_ERROR));
    // The welcomes-naming create is the add flow's shape: -32602, never
    // placeholder Welcomes.
    let refused = request(
        &peer,
        "wmp.mls.group.create",
        json!({
            "wmp": { "version": "0.1", "session_id": "ses-a" },
            "group_id": b64(b"another"),
            "cipher_suite": 1,
            "group_info": "",
            "welcomes": { "wallet-b": "welcome" },
        }),
    )
    .expect_err("the participant-naming create refuses");
    assert_eq!(refused["error"]["code"], json!(ERR_INVALID_PARAMS));
    // A caller-minted GroupInfo names a group minted elsewhere — the
    // engine's own provider cannot adopt it (#291: the create used to
    // ignore the param).
    let refused = request(
        &peer,
        "wmp.mls.group.create",
        json!({
            "wmp": { "version": "0.1", "session_id": "ses-a" },
            "group_id": b64(b"another"),
            "cipher_suite": 1,
            "group_info": "minted-elsewhere",
            "welcomes": {},
        }),
    )
    .expect_err("the caller-minted GroupInfo create refuses");
    assert_eq!(refused["error"]["code"], json!(ERR_INVALID_PARAMS));
    // An unnamed group refuses.
    let refused = request(&peer, "wmp.mls.group.create", create_params("ses-a", ""))
        .expect_err("the unnamed create refuses");
    assert_eq!(refused["error"]["code"], json!(ERR_INVALID_PARAMS));
}

#[test]
fn a_join_names_its_group_or_refuses() {
    let (peer, _handler) = mls_peer();
    // Give the owned session a group whose creator is the authenticated
    // engine principal, so the membership gate admits these requests to
    // the parameter and group checks they exercise.
    request(
        &peer,
        "wmp.mls.group.create",
        create_params("ses-a", &b64(b"none")),
    )
    .expect("the session's group is created");
    // The join names its group (wmp-mls §3.2, spec PR #55): a join
    // without one refuses at the param parse.
    let refused = request(
        &peer,
        "wmp.mls.group.join",
        json!({
            "wmp": { "version": "0.1", "session_id": "ses-a" },
            "welcome_processed": true,
        }),
    )
    .expect_err("the unnamed join refuses");
    assert_eq!(refused["error"]["code"], json!(ERR_INVALID_PARAMS));
    // An unprocessed Welcome refuses.
    let refused = request(
        &peer,
        "wmp.mls.group.join",
        json!({
            "wmp": { "version": "0.1", "session_id": "ses-a" },
            "group_id": b64(b"none"),
            "welcome_processed": false,
        }),
    )
    .expect_err("the unprocessed join refuses");
    assert_eq!(refused["error"]["code"], json!(ERR_INVALID_PARAMS));
    // A group the member does not hold answers -31022 (wmp-core §3.8's
    // Group not found) — never the greatest id in some map (#291).
    let refused = request(
        &peer,
        "wmp.mls.group.join",
        json!({
            "wmp": { "version": "0.1", "session_id": "ses-a" },
            "group_id": b64(b"never-created"),
            "welcome_processed": true,
        }),
    )
    .expect_err("the unknown group join refuses");
    assert_eq!(refused["error"]["code"], json!(ERR_GROUP_NOT_FOUND));
}

#[test]
fn add_remove_and_update_process_the_commit() {
    let (peer, handler) = mls_peer();
    let group = b64(b"e2e-lifecycle");
    let created = request(
        &peer,
        "wmp.mls.group.create",
        create_params("ses-a", &group),
    )
    .expect("the create answers");

    // The engine's LOCAL staging (the add — the same member the handler
    // answers for): B's package joins the group, B processes the
    // Welcome.
    use wmp_core::mls::MlsProvider as _;
    let wallet = OpenMlsProvider::for_identity("wallet-b").expect("B's provider");
    let package = wallet.generate_key_package(0x0001).expect("B's package");
    let (_commit, welcome) = handler
        .provider()
        .add_member(&group, &package.key_package)
        .expect("the engine stages the add");
    wallet.process_welcome(&welcome).expect("B joins");
    let joined = request(
        &peer,
        "wmp.mls.group.join",
        json!({
            "wmp": { "version": "0.1", "session_id": "ses-a" },
            "group_id": created["group_id"],
            "welcome_processed": true,
        }),
    )
    .expect("the join answers");
    assert_eq!(joined["group_id"], json!(group));
    assert_eq!(joined["epoch"], json!(1));

    // An add from a session with no group: -31022.
    let refused = request(
        &peer,
        "wmp.mls.group.add",
        json!({
            "wmp": { "version": "0.1", "session_id": "ses-none" },
            "participant": "wallet-b",
            "commit": "commit",
            "welcome": "",
        }),
    )
    .expect_err("the session without a group refuses");
    assert_eq!(refused["error"]["code"], json!(ERR_GROUP_NOT_FOUND));
    // A junk commit: the MLS processing fails closed (-31004) — #291:
    // the add used to answer epoch 0 without reading the commit.
    let refused = request(
        &peer,
        "wmp.mls.group.add",
        json!({
            "wmp": { "version": "0.1", "session_id": "ses-a" },
            "participant": "wallet-b",
            "commit": "commit",
            "welcome": "",
        }),
    )
    .expect_err("the junk commit refuses");
    assert_eq!(refused["error"]["code"], json!(ERR_MLS_ERROR));
    // An empty commit refuses the params.
    let refused = request(
        &peer,
        "wmp.mls.group.add",
        json!({
            "wmp": { "version": "0.1", "session_id": "ses-a" },
            "participant": "wallet-b",
            "commit": "",
            "welcome": "",
        }),
    )
    .expect_err("the empty commit refuses");
    assert_eq!(refused["error"]["code"], json!(ERR_INVALID_PARAMS));

    // A REAL add commit: B (a member now) stages the add of C — the
    // commit is REAL, the engine's provider must land on the epoch B's
    // own state shows; C joins by the Welcome B minted.
    let wallet_c = OpenMlsProvider::for_identity("wallet-c").expect("C's provider");
    let package_c = wallet_c.generate_key_package(0x0001).expect("C's package");
    let (commit, welcome_c) = wallet
        .add_member(&group, &package_c.key_package)
        .expect("B stages the add of C");
    wallet_c.process_welcome(&welcome_c).expect("C joins");
    let added = request(
        &peer,
        "wmp.mls.group.add",
        json!({
            "wmp": { "version": "0.1", "session_id": "ses-a" },
            "participant": "wallet-c",
            "commit": commit,
            "welcome": welcome_c,
        }),
    )
    .expect("the add answers");
    assert_eq!(added["epoch"], json!(2), "the commit's own epoch");

    // The update notification (§3.5): no result expected back (a
    // notification carries no reply channel, JSON-RPC 2.0 §4.2) — but
    // the commit it carries is processed for its real effect: B's
    // rotation advances the ENGINE's own state from 2 to 3 (#291: the
    // update used to ignore the commit entirely).
    let commit = wallet.self_update(&group).expect("B rotates");
    peer.handle_request_sync(
        &ctx(),
        &serde_json::to_vec(&json!({
            "jsonrpc": "2.0",
            "method": "wmp.mls.group.update",
            "params": {
                "wmp": { "version": "0.1", "session_id": "ses-a" },
                "commit": commit,
            },
        }))
        .expect("serializes"),
    )
    .expect("the update answers a response");
    assert_eq!(
        handler
            .provider()
            .group_epoch(&group)
            .expect("the engine holds the group"),
        3,
        "the notification's commit advanced the engine's own state",
    );

    // A REAL removal commit (B removes C — openmls refuses a member
    // removing ITSELF): the removal answers its own epoch.
    let commit = wallet
        .remove_member(&group, "wallet-c")
        .expect("B stages the removal of C");
    let removed = request(
        &peer,
        "wmp.mls.group.remove",
        json!({
            "wmp": { "version": "0.1", "session_id": "ses-a" },
            "participant": "wallet-c",
            "commit": commit,
        }),
    )
    .expect("the removal answers");
    assert_eq!(removed["epoch"], json!(4), "the removal commit's own epoch");
}

#[test]
fn the_unwired_fetch_refuses() {
    let (peer, _handler) = mls_peer();
    // The fetch's answer source is the relay's message queue (wmp-mls
    // §5.4) — the engine's mailbox, not this handler: the unwired
    // fetch refuses (-31005), never an empty page as if the queue were
    // empty (#291).
    let refused = request(
        &peer,
        "wmp.message.fetch",
        json!({
            "wmp": { "version": "0.1", "session_id": "ses-a" },
            "since_epoch": 0,
            "sessions": [],
        }),
    )
    .expect_err("the unwired fetch refuses");
    assert_eq!(
        refused["error"]["code"],
        json!(ERR_CAPABILITY_NOT_SUPPORTED)
    );
}
