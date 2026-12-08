//! Relay mode (issue #77's wmp-mcp backend): the engine runs as a WMP
//! relay — sessions, invitations, the mailbox, the SSE outbox, the
//! well-known, MCP tools — with NO issuance flows registered. A
//! `wmp.flow.start` answers `-31005` (capability not supported, core
//! §10.3: nobody registered the family), while every relay surface
//! method keeps answering.

use std::sync::Arc;

use serde_json::{json, Value};
use wmp_core::context::RequestContext;
use wmp_core::principal::Principal;

use engine_adapter_server::config::Config;
use engine_adapter_server::EngineServer;

fn send(server: &EngineServer, message: &Value) -> Value {
    let ctx = RequestContext {
        principal: Some(Principal::new("relay-test", "")),
        ..RequestContext::default()
    };
    let response = server
        .peer
        .handle_request_sync(&ctx, &serde_json::to_vec(message).expect("serializes"))
        .expect("the request answers a response")
        .expect("the request answers a payload");
    serde_json::from_slice(&response).expect("a JSON response")
}

#[tokio::test(flavor = "multi_thread")]
async fn a_relay_mode_engine_starts_no_issuance_flow() {
    let server = Arc::new(EngineServer::new(Config {
        relay_mode: true,
        ..Config::default()
    }));
    let created = send(
        &server,
        &json!({
            "jsonrpc": "2.0", "id": "c1", "method": "wmp.session.create",
            "params": {
                "wmp": { "version": "0.1" },
                "capabilities_offered": { "flows": {} },
                "security": { "mode": "tls" },
            }
        }),
    );
    let session = created
        .pointer("/result/wmp/session_id")
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("the relay answers the session create: {created}"));
    let refused = send(
        &server,
        &json!({
            "jsonrpc": "2.0", "id": "r1", "method": "wmp.flow.start",
            "params": {
                "wmp": { "version": "0.1", "session_id": session },
                "flow_id": "flow-relay",
                "flow_type": "oid4vci",
                "params": {},
            }
        }),
    );
    assert_eq!(
        refused.pointer("/error/code").and_then(Value::as_i64),
        Some(-31005),
        "the relay registered no oid4vci family: {refused}"
    );
}
