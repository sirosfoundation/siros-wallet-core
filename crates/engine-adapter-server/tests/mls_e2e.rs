//! The engine's MLS surface (the `mls` feature): the `wmp.mls.*` methods
//! answering through the peer's registry — the handler bridge over the
//! OpenMLS provider. The level-3 chain's engine leg.
//!
//! Requires the `mls` feature (the profile registers only under it); the
//! suite is `#![cfg(feature = "mls")`-gated so the default build skips it.

#![cfg(feature = "mls")]

use std::sync::Arc;

use serde_json::{json, Value};
use wmp_core::context::RequestContext;
use wmp_core::peer::{Peer, PeerBuilder};
use wmp_core::principal::Principal;
use wmp_core::session::MemorySessionStore;
use wmp_core::sessionservice::{SessionHandler, SessionService, SessionServiceConfig};

/// A fixed clock.
fn fixed_clock() -> wmp_core::sessionservice::Clock {
    let now = std::sync::atomic::AtomicI64::new(1_000_000);
    Arc::new(move || Ok(now.load(std::sync::atomic::Ordering::SeqCst)))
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
/// engine's own member identity.
fn mls_peer() -> Arc<Peer> {
    let store = Arc::new(MemorySessionStore::new());
    let service = Arc::new(
        SessionService::new(SessionServiceConfig {
            store: Some(store.clone()),
            entropy: Some(counter_entropy()),
            ..SessionServiceConfig::default()
        })
        .expect("the service config is valid"),
    );
    let handler = Arc::new(SessionHandler::new(service, fixed_clock()));
    let provider = wmp_mls::OpenMlsProvider::for_identity("engine").expect("the provider");
    let mls_handler = wmp_mls::EngineMlsHandler::new(provider);
    PeerBuilder::new(handler)
        .session_store(store.clone())
        .profile(wmp_core::mls::MlsProfile::new(Arc::new(mls_handler)))
        .expect("register the mls profile")
        .build()
}

fn ctx() -> RequestContext {
    as_principal("wallet")
}

fn as_principal(subject: &str) -> RequestContext {
    RequestContext {
        principal: Some(Principal::new(subject, "")),
        ..RequestContext::default()
    }
}

/// Sends one message as the principal of `ctx`, answering the parsed
/// response, or `None` for no response.
fn send_as(peer: &Arc<Peer>, ctx: &RequestContext, message: &Value) -> Option<Value> {
    peer.handle_request_sync(ctx, &serde_json::to_vec(message).expect("serializes"))
        .expect("the peer answers")
        .map(|bytes| serde_json::from_slice(&bytes).expect("a JSON response"))
}

/// The session the [`ctx`] principal creates. Every MLS call names it,
/// because the peer's owner gate admits a call only on an owned session.
fn create_session(peer: &Arc<Peer>) -> String {
    create_session_as(peer, &ctx())
}

/// The session the principal of `ctx` creates.
fn create_session_as(peer: &Arc<Peer>, ctx: &RequestContext) -> String {
    let created = send_as(
        peer,
        ctx,
        &json!({
            "jsonrpc": "2.0", "id": "c1", "method": "wmp.session.create",
            "params": { "wmp": { "version": "0.1" } }
        }),
    )
    .expect("the create answers");
    created["result"]["wmp"]["session_id"]
        .as_str()
        .expect("the session id")
        .to_owned()
}

/// One request in `session`, answering the result or the error response.
fn request(peer: &Arc<Peer>, session: &str, method: &str, params: Value) -> Result<Value, Value> {
    request_as(peer, &ctx(), session, method, params)
}

/// One request in `session` as the principal of `ctx`.
fn request_as(
    peer: &Arc<Peer>,
    ctx: &RequestContext,
    session: &str,
    method: &str,
    mut params: Value,
) -> Result<Value, Value> {
    params["wmp"] = json!({ "version": "0.1", "session_id": session });
    let value = send_as(
        peer,
        ctx,
        &json!({ "jsonrpc": "2.0", "id": "r1", "method": method, "params": params }),
    )
    .expect("a request answers");
    match value.get("error") {
        Some(_) => Err(value),
        None => Ok(value["result"].clone()),
    }
}

#[test]
fn a_group_create_answers_the_callers_named_group() {
    let peer = mls_peer();
    let session = create_session(&peer);
    let create = |group_id: &str, welcomes: Value| {
        request(
            &peer,
            &session,
            "wmp.mls.group.create",
            json!({ "group_id": group_id, "cipher_suite": 1, "group_info": "", "welcomes": welcomes }),
        )
    };
    let created = create("grp-test-1", json!({})).expect("the create answers");
    assert_eq!(created["group_id"], json!("grp-test-1"));
    assert_eq!(created["epoch"], json!(0));
    // The welcomes-naming create (participants) is the add flow's shape:
    // the create refuses it (-32602), never mints placeholder Welcomes.
    let refused = create("grp-test-2", json!({ "wallet-b": "welcome" }))
        .expect_err("the participant-naming create refuses");
    assert_eq!(
        refused["error"]["code"],
        json!(wmp_core::error::ERR_INVALID_PARAMS)
    );
    let unnamed = create("", json!({})).expect_err("the unnamed create refuses");
    assert_eq!(
        unnamed["error"]["code"],
        json!(wmp_core::error::ERR_INVALID_PARAMS)
    );
    let duplicate = create("grp-test-1", json!({})).expect_err("the second create refuses");
    assert_eq!(
        duplicate["error"]["code"],
        json!(wmp_core::error::ERR_MLS_ERROR)
    );
}

/// wmp-mls §3.1 makes a group for a session, and join, add, remove and
/// update name no group. Each acts on the group of the session it names.
#[test]
fn each_session_acts_on_its_own_group() {
    let peer = mls_peer();
    let alice = as_principal("alice");
    let mallory = as_principal("mallory");
    let ses_a = create_session_as(&peer, &alice);
    let ses_m = create_session_as(&peer, &mallory);
    let create = |ctx: &RequestContext, session: &str, group_id: &str| {
        request_as(
            &peer,
            ctx,
            session,
            "wmp.mls.group.create",
            json!({ "group_id": group_id, "cipher_suite": 1, "group_info": "", "welcomes": {} }),
        )
    };
    let join = |ctx: &RequestContext, session: &str| {
        request_as(
            &peer,
            ctx,
            session,
            "wmp.mls.group.join",
            json!({ "welcome_processed": true }),
        )
    };
    create(&alice, &ses_a, "grp-a").expect("Alice's create answers");

    let refused = join(&mallory, &ses_m).expect_err("Mallory's session holds no group");
    assert_eq!(
        refused["error"]["code"],
        json!(wmp_core::error::ERR_MLS_ERROR),
        "{refused}"
    );
    create(&mallory, &ses_m, "grp-a").expect("a group id is the session's own");
    create(&mallory, &ses_m, "grp-m").expect("Mallory's create answers");

    let joined = join(&alice, &ses_a).expect("Alice's join answers");
    assert_eq!(joined["group_id"], json!("grp-a"), "Alice's own group");
    let joined = join(&mallory, &ses_m).expect("Mallory's join answers");
    assert_eq!(joined["group_id"], json!("grp-m"), "Mallory's newest group");
    let unnamed = create(&mallory, "", "grp-none").expect_err("a create names its session");
    assert_eq!(
        unnamed["error"]["code"],
        json!(wmp_core::error::ERR_MLS_ERROR),
        "{unnamed}"
    );
}

#[test]
fn a_join_announces_the_processed_welcome() {
    let peer = mls_peer();
    let session = create_session(&peer);
    // A join without the processed Welcome refuses (-32602).
    let refused = request(
        &peer,
        &session,
        "wmp.mls.group.join",
        json!({ "welcome_processed": false }),
    )
    .expect_err("the unprocessed join refuses");
    assert_eq!(
        refused["error"]["code"],
        json!(wmp_core::error::ERR_INVALID_PARAMS)
    );
}

/// A staged commit that the group cannot process is refused with the MLS
/// error, so an add or a removal never answers an epoch it did not reach.
#[test]
fn a_commit_the_group_cannot_process_is_refused() {
    let peer = mls_peer();
    let session = create_session(&peer);
    request(
        &peer,
        &session,
        "wmp.mls.group.create",
        json!({ "group_id": "grp-lifecycle", "cipher_suite": 1, "group_info": "", "welcomes": {} }),
    )
    .expect("the create answers");
    for (method, params) in [
        (
            "wmp.mls.group.add",
            json!({ "participant": "wallet-b", "commit": "commit", "welcome": "welcome" }),
        ),
        (
            "wmp.mls.group.remove",
            json!({ "participant": "wallet-b", "commit": "commit" }),
        ),
        ("wmp.mls.group.update", json!({ "commit": "commit" })),
    ] {
        let refused = request(&peer, &session, method, params).expect_err("the commit refuses");
        assert_eq!(
            refused["error"]["code"],
            json!(wmp_core::error::ERR_MLS_ERROR),
            "{method}: {refused}"
        );
    }
}

#[test]
fn the_engine_serves_no_fetch() {
    let peer = mls_peer();
    let session = create_session(&peer);
    let refused = request(
        &peer,
        &session,
        "wmp.message.fetch",
        json!({ "since_epoch": 0, "sessions": [] }),
    )
    .expect_err("the fetch refuses");
    assert_eq!(
        refused["error"]["code"],
        json!(wmp_core::error::ERR_CAPABILITY_NOT_SUPPORTED)
    );
}
