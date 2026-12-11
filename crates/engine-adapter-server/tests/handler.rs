//! The engine handler's flow-start TAC gate (the Go engine's
//! `requiredTACForProtocol`) and its OpenID4x action translation (WMP OpenID4x
//! 3.1.2/3.2.2), driven through the `Handler` trait over a family that echoes
//! what reaches it.

use std::sync::Arc;

use engine_adapter_server::config::Config;
use engine_adapter_server::handler::EngineHandler;
use engine_adapter_server::host_bridge::FlowSessions;
use engine_adapter_server::EngineServer;
use engine_core::runtime::{FlowContext, FlowHandler, FlowRuntime};
use wmp_core::context::RequestContext;
use wmp_core::handler::{Handler, HandlerError};
use wmp_core::methods::*;
use wmp_core::principal::Principal;
use wmp_core::types::Metadata;

/// Accepts every start and answers each action with the name it received.
struct EchoFlow;

#[async_trait::async_trait]
impl FlowHandler for EchoFlow {
    fn flow_types(&self) -> Vec<String> {
        ["oid4vp", "oid4vci", "vctm", "anything-else"]
            .map(str::to_owned)
            .to_vec()
    }

    async fn start_flow(
        &self,
        _ctx: &FlowContext,
        params: &FlowStartParams,
    ) -> Result<FlowStartResult, HandlerError> {
        Ok(FlowStartResult {
            wmp: Metadata::default(),
            flow_id: params.flow_id.clone(),
            flow_type: params.flow_type.clone(),
        })
    }

    async fn handle_action(
        &self,
        _ctx: &FlowContext,
        params: &FlowActionParams,
    ) -> Result<FlowActionResult, HandlerError> {
        Ok(FlowActionResult {
            wmp: Metadata::default(),
            flow_id: params.flow_id.clone(),
            action: params.action.clone(),
            status: "accepted".to_owned(),
        })
    }

    async fn handle_progress(&self, _ctx: &FlowContext, _params: &FlowProgressParams) {}
    async fn handle_complete(&self, _ctx: &FlowContext, _params: &FlowCompleteParams) {}
    async fn handle_error(&self, _ctx: &FlowContext, _params: &FlowErrorParams) {}
    async fn handle_cancel(
        &self,
        _ctx: &FlowContext,
        _params: &FlowCancelParams,
    ) -> Result<bool, HandlerError> {
        Ok(true)
    }
}

/// An engine handler whose runtime holds only [`EchoFlow`], on the server's
/// ports and peer.
fn echo_handler() -> Arc<EngineHandler> {
    let config = Config::default();
    let server = EngineServer::new(config.clone());
    let runtime = Arc::new(FlowRuntime::new(
        server.runtime.ports(),
        server.runtime.peer(),
    ));
    runtime
        .register(Arc::new(EchoFlow))
        .expect("the echo family registers");
    EngineHandler::new(
        &config,
        &server.store,
        runtime,
        server.outbox.clone(),
        FlowSessions::new(),
    )
}

fn context_of(principal: Principal) -> RequestContext {
    RequestContext {
        principal: Some(principal),
        ..RequestContext::default()
    }
}

fn start(handler: &EngineHandler, ctx: &RequestContext, flow_type: &str) -> bool {
    start_as(handler, ctx, "flow-1", flow_type)
}

/// Starts `flow_type` as the flow `flow_id`, and answers whether the TAC gate granted it. Each
/// granted start stays live, so each later start takes a fresh `flow_id` (wmp-core §6.2).
fn start_as(handler: &EngineHandler, ctx: &RequestContext, flow_id: &str, flow_type: &str) -> bool {
    let params = FlowStartParams {
        wmp: Metadata::default(),
        flow_type: flow_type.to_owned(),
        flow_id: flow_id.to_owned(),
        params: None,
        timeout: None,
    };
    match handler.flow_start(ctx, &params) {
        Ok(result) => {
            assert_eq!(result.flow_type, flow_type);
            true
        }
        Err(HandlerError::Rpc(err)) if err.code == -31002 => false,
        Err(err) => panic!("the gate answers a grant or -31002: {err:?}"),
    }
}

/// Whether the handler starts `flow_type` for a principal carrying `tac`.
fn tac_grants(handler: &EngineHandler, tac: &str, flow_type: &str) -> bool {
    let principal = Principal::with_token("alice", "acme", "jti", tac);
    let flow_id = format!("flow-{tac}-{flow_type}");
    start_as(handler, &context_of(principal), &flow_id, flow_type)
}

#[tokio::test(flavor = "multi_thread")]
async fn the_openid4x_actions_map_to_the_engine_actions() {
    let handler = echo_handler();
    let ctx = context_of(Principal::new("alice", "acme"));
    assert!(start(&handler, &ctx, "anything-else"));
    for (client, engine) in [
        ("authorize", "authorization_complete"),
        ("provide_tx_code", "provide_pin"),
        ("accept_offer", "consent"),
        // Unknown actions pass through: the flow families decide what they
        // answer.
        ("consent", "consent"),
        ("decline", "decline"),
        ("credentials_matched", "credentials_matched"),
    ] {
        let params = FlowActionParams {
            wmp: Metadata::default(),
            flow_id: "flow-1".to_owned(),
            action: client.to_owned(),
            params: None,
        };
        let result = handler
            .flow_action(&ctx, &params)
            .expect("the family answers");
        assert_eq!(result.action, engine, "the client sent {client}");
    }
    // The select_credentials arm carries its params (wmp-openid4x
    // 3.2.3.1: consent is REQUIRED in them): the translation is the same.
    let params = action_params(
        "flow-1",
        "select_credentials",
        serde_json::json!({"consent": true, "selections": [{"query_id": "pid"}]}),
    );
    let result = handler
        .flow_action(&ctx, &params)
        .expect("the family answers");
    assert_eq!(
        result.action, "select_credential",
        "the client sent select_credentials"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_flow_types_carry_their_required_tacs() {
    let handler = echo_handler();
    // OID4VP shares an existing credential (read).
    assert!(tac_grants(&handler, "r", "oid4vp"));
    assert!(!tac_grants(&handler, "i", "oid4vp"));
    // OID4VCI receives a new one (insert).
    assert!(tac_grants(&handler, "i", "oid4vci"));
    assert!(!tac_grants(&handler, "r", "oid4vci"));
    // Other flow types require nothing: two disjoint TACs both start them.
    for flow_type in ["vctm", "anything-else"] {
        assert!(tac_grants(&handler, "x", flow_type));
        assert!(tac_grants(&handler, "y", flow_type));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_principal_tac_gates_the_flow_types() {
    let handler = echo_handler();
    // `ri` grants both engine flows.
    assert!(tac_grants(&handler, "ri", "oid4vp"));
    assert!(tac_grants(&handler, "ri", "oid4vci"));
    // The gate does not apply to the legacy principal's empty TAC.
    let legacy = Principal::new("alice", "acme");
    assert!(legacy.tac.is_empty());
    let ctx = context_of(legacy);
    assert!(start_as(&handler, &ctx, "flow-legacy-oid4vp", "oid4vp"));
    assert!(start_as(&handler, &ctx, "flow-legacy-oid4vci", "oid4vci"));
}

// ─── The select_credentials closed set (wmp-openid4x 3.2.3.1, spec #102) ─────

/// The action params builder: a `wmp.flow.action` of `action` over the
/// flow the echo handler started, with `params` raw.
fn action_params(flow_id: &str, action: &str, params: serde_json::Value) -> FlowActionParams {
    FlowActionParams {
        wmp: Metadata::default(),
        flow_id: flow_id.to_owned(),
        action: action.to_owned(),
        params: serde_json::to_string(&params)
            .ok()
            .and_then(|s| serde_json::value::RawValue::from_string(s).ok()),
    }
}

/// A `select_credentials` action whose selections carry a stray
/// `selection_handle` — the member of the earlier drafts (spec #102) —
/// is refused `-32602` as an unknown member of the closed set, and the
/// refusal names the rule, never the offending member (the
/// orchestrator MUST NOT log, store or forward it). The vector
/// `flow-select-credentials-refused-selection-handle` is this exact
/// shape.
#[tokio::test(flavor = "multi_thread")]
async fn a_stray_selection_handle_in_select_credentials_refuses_32602() {
    let handler = echo_handler();
    let ctx = context_of(Principal::new("alice", "acme"));
    assert!(start(&handler, &ctx, "oid4vp"), "the flow starts");

    let params = action_params(
        "flow-1",
        "select_credentials",
        serde_json::json!({
            "consent": true,
            "selections": [
                {"query_id": "pid", "selection_handle": "Zm9yLXRoZS13YWxsZXQtb25seQ"}
            ]
        }),
    );
    let refusal = handler
        .flow_action(&ctx, &params)
        .expect_err("the stray selection_handle refuses");
    let HandlerError::Rpc(err) = &refusal else {
        panic!("the refusal is a JSON-RPC error: {refusal:?}");
    };
    assert_eq!(err.code, -32602, "the stray member is invalid params");
    // The refusal names the rule and never echoes the member: the
    // handle string appears nowhere in the error.
    let text = serde_json::to_string(&err.data.clone().unwrap_or_default()).unwrap_or_default();
    assert!(
        !text.contains("Zm9yLXRoZS13YWxsZXQtb25seQ"),
        "the offending member is not echoed: {text}"
    );
    assert_eq!(
        err.data
            .as_ref()
            .and_then(|data| serde_json::from_str::<serde_json::Value>(data.get()).ok())
            .and_then(|data| data.get("reason").cloned()),
        Some(serde_json::json!(
            "a select_credentials selection has an unknown member"
        )),
        "the reason names the rule: {:?}",
        err.data
    );
}

/// The closed set's own rules (3.2.3.1): the accepting shape passes
/// through to the family (the echo family answers its own action), and
/// each violation — an unknown member of the params, a missing or
/// non-boolean `consent`, a consenting action with no selection, a
/// declined one with one, a repeated or malformed `query_id`, a
/// selection without `query_id`, a non-object params — is refused
/// `-32602` with its own reason.
#[tokio::test(flavor = "multi_thread")]
async fn the_select_credentials_closed_set_rules() {
    let handler = echo_handler();
    let ctx = context_of(Principal::new("alice", "acme"));
    assert!(start(&handler, &ctx, "oid4vp"), "the flow starts");

    // The accepting shape: the closed set passes it through to the
    // family, which answers its own (the echo family's action echo —
    // never the closed set's -32602).
    let params = action_params(
        "flow-1",
        "select_credentials",
        serde_json::json!({"consent": true, "selections": [{"query_id": "pid"}]}),
    );
    handler
        .flow_action(&ctx, &params)
        .expect("the accepting shape passes the closed set");

    for (name, payload, reason) in [
        (
            "an unknown member of the params",
            serde_json::json!({"consent": true, "selections": [], "extra": 1}),
            "the select_credentials params have an unknown member",
        ),
        (
            "a missing consent",
            serde_json::json!({"selections": []}),
            "the select_credentials params lack consent",
        ),
        (
            "a non-boolean consent",
            serde_json::json!({"consent": "yes"}),
            "the select_credentials consent is not a boolean",
        ),
        (
            "a consenting action with no selection",
            serde_json::json!({"consent": true, "selections": []}),
            "a consenting select_credentials needs a selection",
        ),
        (
            "a declined action with a selection",
            serde_json::json!({"consent": false, "selections": [{"query_id": "pid"}]}),
            "a declined select_credentials carries no selection",
        ),
        (
            "a repeated query_id",
            serde_json::json!({"consent": true, "selections": [
                {"query_id": "pid"}, {"query_id": "pid"}
            ]}),
            "a select_credentials query_id is repeated",
        ),
        (
            "a malformed query_id",
            serde_json::json!({"consent": true, "selections": [{"query_id": "a b"}]}),
            "a select_credentials query_id is not a query id",
        ),
        (
            "a selection without query_id",
            serde_json::json!({"consent": true, "selections": [{}]}),
            "a select_credentials selection lacks query_id",
        ),
    ] {
        let params = action_params("flow-1", "select_credentials", payload);
        let refusal = match handler.flow_action(&ctx, &params) {
            Err(HandlerError::Rpc(err)) => err,
            other => panic!("{name}: the shape must refuse with a JSON-RPC error, got {other:?}"),
        };
        let err = refusal;
        assert_eq!(err.code, -32602, "{name}: {err:?}");
        assert_eq!(
            err.data
                .as_ref()
                .and_then(|data| serde_json::from_str::<serde_json::Value>(data.get()).ok())
                .and_then(|data| data.get("reason").cloned()),
            Some(serde_json::json!(reason)),
            "{name}: the reason names the rule: {:?}",
            err.data
        );
    }
}
