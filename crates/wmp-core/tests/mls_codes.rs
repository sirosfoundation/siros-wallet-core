//! The `wmp.mls.*` refusals of wmp-core §3.8.0 (spec #80, #83), through
//! the peer the MLS profile serves — the mirror of go-wmp #86's
//! `codes_test.go`: a session whose mode does not establish MLS refuses
//! every MLS method `-31005 {"unsupported": "mls"}`; in an MLS session a
//! group-acting method is `-31022` when the session holds no group, when
//! the request names one it does not hold, or when the sender is not a
//! member; `wmp.mls.group.create` is exempt, and `-31004` stays the
//! handler's own answer for a processing error of a group that is known.

use std::sync::{Arc, Mutex};

use serde_json::{json, Value};
use wmp_core::context::{RequestContext, SessionAccess};
use wmp_core::handler::HandlerError;
use wmp_core::mls::{
    GroupAddParams, GroupAddResult, GroupCreateParams, GroupCreateResult, GroupDirectory,
    GroupUpdateParams, MlsHandler, MlsProfile, METHOD_GROUP_ADD, METHOD_GROUP_CREATE,
    METHOD_GROUP_UPDATE,
};
use wmp_core::peer::{Peer, PeerBuilder};
use wmp_core::session::Session;

/// An MLS handler that answers success for the group methods, recording
/// what it was asked — the count is the gate's observable: a refused
/// request never reaches it.
#[derive(Default)]
struct RecordingHandler {
    calls: Mutex<Vec<String>>,
}

impl MlsHandler for RecordingHandler {
    fn group_create(
        &self,
        _ctx: &RequestContext,
        p: &GroupCreateParams,
    ) -> Result<GroupCreateResult, HandlerError> {
        self.calls.lock().expect("lock").push("create".to_owned());
        Ok(GroupCreateResult {
            wmp: p.wmp.clone(),
            group_id: p.group_id.clone(),
            epoch: 1,
        })
    }
    fn group_add(
        &self,
        _ctx: &RequestContext,
        p: &GroupAddParams,
    ) -> Result<GroupAddResult, HandlerError> {
        self.calls.lock().expect("lock").push("add".to_owned());
        Ok(GroupAddResult {
            wmp: p.wmp.clone(),
            epoch: 2,
        })
    }
    fn group_update(&self, _ctx: &RequestContext, _p: &GroupUpdateParams) {
        self.calls.lock().expect("lock").push("update".to_owned());
    }
}

/// The directory the handler also is: one group, with the members given.
struct FixedDirectory {
    group: String,
    members: Vec<String>,
}

impl GroupDirectory for FixedDirectory {
    fn session_group(&self, _session_id: &str) -> String {
        self.group.clone()
    }
    fn group_member(&self, group_id: &str, participant: &str) -> bool {
        group_id == self.group && self.members.iter().any(|m| m == participant)
    }
}

/// A peer serving the MLS profile over the recording handler and the
/// fixed directory.
fn mls_peer(handler: Arc<RecordingHandler>, directory: Option<Arc<FixedDirectory>>) -> Arc<Peer> {
    let mut builder = PeerBuilder::new(Arc::new(NoopHandler));
    builder = match directory {
        Some(directory) => builder.profile(MlsProfile::new_with_directory(
            handler as Arc<dyn MlsHandler>,
            directory as Arc<dyn GroupDirectory>,
        )),
        None => builder.profile(MlsProfile::new(handler as Arc<dyn MlsHandler>)),
    }
    .expect("the profile registers");
    builder.build()
}

/// A handler for the peer's non-MLS dispatches.
struct NoopHandler;
impl wmp_core::handler::Handler for NoopHandler {}

/// The context of a session in `mode`, named `ses-1`, held by `sender`.
fn mls_ctx(mode: &str, sender: &str) -> RequestContext {
    RequestContext {
        session: Some(Session {
            id: "ses-1".to_owned(),
            security: serde_json::from_value(json!({"mode": mode})).expect("the mode parses"),
            participants: vec![sender.to_owned()],
            ..Session::default()
        }),
        sender: sender.to_owned(),
        session_access: SessionAccess::TrustedInProcess,
        ..RequestContext::default()
    }
}

/// One MLS request through the peer, answering the parsed response.
fn mls_request(peer: &Arc<Peer>, ctx: &RequestContext, method: &str, params: Value) -> Value {
    let body = json!({
        "jsonrpc": "2.0",
        "id": "m-1",
        "method": method,
        "params": params,
    });
    let response = peer
        .handle_request_sync(ctx, &serde_json::to_vec(&body).expect("serializes"))
        .expect("the peer answers")
        .expect("a request answers a payload");
    serde_json::from_slice(&response).expect("a JSON response")
}

/// A `wmp.mls.*` request in a session whose mode does not establish MLS
/// is `-31005 {"unsupported": "mls"}` (wmp-core §3.8.0, spec #80); the
/// `mls-optional` mode establishes MLS too (§4.2.3), so the same
/// request runs.
#[test]
fn mls_without_an_mls_mode_is_unsupported() {
    let handler = Arc::new(RecordingHandler::default());
    let peer = mls_peer(
        handler.clone(),
        Some(Arc::new(FixedDirectory {
            group: "g1".to_owned(),
            members: vec!["did:key:z6MkA".to_owned()],
        })),
    );

    let add = json!({
        "wmp": {"version": "0.1", "session_id": "ses-1", "sender": "did:key:z6MkA"},
        "participant": "did:key:z6MkB",
        "commit": "c",
        "welcome": "w",
    });
    let refused = mls_request(
        &peer,
        &mls_ctx("tls", "did:key:z6MkA"),
        METHOD_GROUP_ADD,
        add.clone(),
    );
    assert_eq!(
        refused.pointer("/error/code"),
        Some(&json!(-31005)),
        "a tls session establishes no MLS"
    );
    assert_eq!(
        refused.pointer("/error/data"),
        Some(&json!({"unsupported": "mls"})),
        "the data names the capability"
    );
    assert!(
        handler.calls.lock().expect("lock").is_empty(),
        "a refused MLS request must not reach the handler"
    );

    // mls-optional establishes MLS too: the same request runs.
    let ok = mls_request(
        &peer,
        &mls_ctx("mls-optional", "did:key:z6MkA"),
        METHOD_GROUP_ADD,
        add,
    );
    assert!(
        ok.get("error").is_none(),
        "the mls-optional session runs the add: {ok}"
    );
    assert_eq!(handler.calls.lock().expect("lock").len(), 1);
}

/// In an MLS session, a group-acting method is `-31022` when the session
/// holds no group, when the named `group_id` is one the session does not
/// hold, or when the sender is not a member of the group (wmp-core
/// §3.8.0, spec #83; the removed member is §8.12's case);
/// `wmp.mls.group.create` is exempt, and a request that names no
/// `group_id` acts on the session's own group.
#[test]
fn mls_group_refusals() {
    let handler = Arc::new(RecordingHandler::default());
    let peer = mls_peer(
        handler.clone(),
        Some(Arc::new(FixedDirectory {
            group: "g1".to_owned(),
            members: vec!["did:key:z6MkA".to_owned()],
        })),
    );

    let update = |sender: &str, extra: Value| {
        let mut params = json!({
            "wmp": {"version": "0.1", "session_id": "ses-1", "sender": sender},
            "commit": "c",
        });
        if let (Some(map), Some(extra)) = (params.as_object_mut(), extra.as_object()) {
            for (member, value) in extra {
                map.insert(member.clone(), value.clone());
            }
        }
        mls_request(&peer, &mls_ctx("mls", sender), METHOD_GROUP_UPDATE, params)
    };

    // No group held: -31022.
    let refused = update("did:key:z6MkA", json!({"group_id": "g-none"}));
    assert_eq!(
        refused.pointer("/error/code"),
        Some(&json!(-31022)),
        "a group the session does not hold"
    );

    // A directory that holds no group: every group-acting method is
    // -31022 (the session's own group is what a nameless request acts
    // on).
    let handler = Arc::new(RecordingHandler::default());
    let empty = mls_peer(
        handler.clone(),
        Some(Arc::new(FixedDirectory {
            group: String::new(),
            members: vec!["did:key:z6MkA".to_owned()],
        })),
    );
    let body = json!({
        "wmp": {"version": "0.1", "session_id": "ses-1", "sender": "did:key:z6MkA"},
        "commit": "c",
    });
    let response = {
        let body = json!({
            "jsonrpc": "2.0",
            "id": "m-1",
            "method": METHOD_GROUP_UPDATE,
            "params": body,
        });
        let bytes = serde_json::to_vec(&body).expect("serializes");
        let response = empty
            .handle_request_sync(&mls_ctx("mls", "did:key:z6MkA"), &bytes)
            .expect("the peer answers")
            .expect("a payload");
        serde_json::from_slice::<Value>(&response).expect("JSON")
    };
    assert_eq!(
        response.pointer("/error/code"),
        Some(&json!(-31022)),
        "no group held"
    );
    assert!(
        handler.calls.lock().expect("lock").is_empty(),
        "the refused update reached no handler"
    );

    // The sender is not a member (the removed member, §8.12): -31022.
    let refused = update("did:key:z6MkRemoved", json!({}));
    assert_eq!(
        refused.pointer("/error/code"),
        Some(&json!(-31022)),
        "a sender that is not a member"
    );

    // A member's nameless update acts on the session's own group: it
    // runs.
    let ok = update("did:key:z6MkA", json!({}));
    assert!(ok.get("error").is_none(), "a member's update runs: {ok}");

    // group.create is exempt: it introduces the group the session will
    // hold, and runs with no group held yet.
    let handler = Arc::new(RecordingHandler::default());
    let empty = mls_peer(
        handler.clone(),
        Some(Arc::new(FixedDirectory {
            group: String::new(),
            members: vec![],
        })),
    );
    let body = json!({
        "wmp": {"version": "0.1", "session_id": "ses-1", "sender": "did:key:z6MkA"},
        "group_id": "g-new",
        "cipher_suite": 1,
        "group_info": "gi",
        "welcomes": {},
    });
    let response = {
        let body = json!({
            "jsonrpc": "2.0",
            "id": "m-1",
            "method": METHOD_GROUP_CREATE,
            "params": body,
        });
        let bytes = serde_json::to_vec(&body).expect("serializes");
        let response = empty
            .handle_request_sync(&mls_ctx("mls", "did:key:z6MkA"), &bytes)
            .expect("the peer answers")
            .expect("a payload");
        serde_json::from_slice::<Value>(&response).expect("JSON")
    };
    assert!(
        response.get("error").is_none(),
        "group.create is exempt from the group gate: {response}"
    );
}

/// Without a [`GroupDirectory`] the handler answers the group refusals
/// itself (wmp-core §3.8.0): the profile's mode gate still runs, and the
/// handler's own `-31022`/`-31004` answers are unchanged by §3.8.0.
#[test]
fn without_a_directory_the_handler_answers_the_group_refusals() {
    let handler = Arc::new(RecordingHandler::default());
    let peer = mls_peer(handler.clone(), None);

    // The mode gate still refuses a tls session.
    let body = json!({
        "wmp": {"version": "0.1", "session_id": "ses-1", "sender": "did:key:z6MkA"},
        "participant": "did:key:z6MkB",
        "commit": "c",
        "welcome": "w",
    });
    let refused = mls_request(
        &peer,
        &mls_ctx("tls", "did:key:z6MkA"),
        METHOD_GROUP_ADD,
        body,
    );
    assert_eq!(refused.pointer("/error/code"), Some(&json!(-31005)));

    // In an MLS session the handler answers: the add runs (this handler
    // holds no group of its own — its refusal is its business, not the
    // profile's).
    let body = json!({
        "wmp": {"version": "0.1", "session_id": "ses-1", "sender": "did:key:z6MkA"},
        "participant": "did:key:z6MkB",
        "commit": "c",
        "welcome": "w",
    });
    let ok = mls_request(
        &peer,
        &mls_ctx("mls", "did:key:z6MkA"),
        METHOD_GROUP_ADD,
        body,
    );
    assert!(ok.get("error").is_none(), "the handler answers: {ok}");
    assert_eq!(handler.calls.lock().expect("lock").len(), 1);
}

/// An externally dispatched MLS request without an authenticated, owned
/// session is `-31000` and never reaches the handler (wmp-core §8.7.1).
#[test]
fn a_sessionless_external_mls_request_fails_closed() {
    let handler = Arc::new(RecordingHandler::default());
    let peer = mls_peer(
        handler.clone(),
        Some(Arc::new(FixedDirectory {
            group: String::new(),
            members: vec![],
        })),
    );
    let body = json!({
        "wmp": {"version": "0.1", "session_id": "ses-none", "sender": "did:key:z6MkA"},
        "participant": "did:key:z6MkB",
        "commit": "c",
        "welcome": "w",
    });
    let ctx = RequestContext {
        sender: "did:key:z6MkA".to_owned(),
        ..RequestContext::default()
    };
    let response = mls_request(&peer, &ctx, METHOD_GROUP_ADD, body);
    assert_eq!(response.pointer("/error/code"), Some(&json!(-31000)));
    assert!(
        handler.calls.lock().expect("lock").is_empty(),
        "an unowned external request never reaches the handler"
    );
}
