//! wmp-core §6.2 scopes a `flow_id` to its session. A request reaches only
//! the flows of the session it names, and a flow's host asks reach only the
//! client of that session.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use engine_adapter_server::config::Config;
use engine_adapter_server::EngineServer;
use engine_core::runtime::{FlowContext, FlowHandler};
use serde_json::{json, Value};
use wmp_core::context::RequestContext;
use wmp_core::handler::HandlerError;
use wmp_core::methods::*;
use wmp_core::principal::Principal;

/// A flow family that records each action and cancel with its session. Its
/// `ask` action asks the host to sign, and nobody answers.
#[derive(Default)]
struct Recorder {
    seen: Mutex<Vec<String>>,
}

/// The id of the flow's session.
fn session_of(ctx: &FlowContext) -> &str {
    ctx.session
        .as_ref()
        .map_or("", |session| session.id.as_str())
}

impl Recorder {
    fn note(&self, ctx: &FlowContext, what: &str, flow_id: &str) {
        self.seen
            .lock()
            .expect("the record")
            .push(format!("{what} {flow_id} in {}", session_of(ctx)));
    }
}

#[async_trait::async_trait]
impl FlowHandler for Recorder {
    fn flow_types(&self) -> Vec<String> {
        vec!["recorder".to_owned()]
    }
    async fn start_flow(
        &self,
        _ctx: &FlowContext,
        params: &FlowStartParams,
    ) -> Result<FlowStartResult, HandlerError> {
        Ok(FlowStartResult {
            wmp: params.wmp.clone(),
            flow_id: params.flow_id.clone(),
            flow_type: params.flow_type.clone(),
        })
    }
    async fn handle_action(
        &self,
        ctx: &FlowContext,
        params: &FlowActionParams,
    ) -> Result<FlowActionResult, HandlerError> {
        self.note(ctx, "action", &params.flow_id);
        if params.action == "ask" {
            let sign = engine_ports::SignParams {
                flow_id: params.flow_id.clone(),
                to_sign: session_of(ctx).as_bytes().to_vec(),
                credential_configuration_id: None,
                key_id: None,
                algorithm: "ES256".to_owned(),
            };
            let asked =
                tokio::time::timeout(Duration::from_millis(300), ctx.host().request_sign(sign))
                    .await;
            assert!(asked.is_err(), "nobody answers the ask");
        }
        Ok(FlowActionResult {
            wmp: params.wmp.clone(),
            flow_id: params.flow_id.clone(),
            action: params.action.clone(),
            status: "active".to_owned(),
        })
    }
    async fn handle_progress(&self, _ctx: &FlowContext, _params: &FlowProgressParams) {}
    async fn handle_complete(&self, _ctx: &FlowContext, _params: &FlowCompleteParams) {}
    async fn handle_error(&self, _ctx: &FlowContext, _params: &FlowErrorParams) {}
    async fn handle_cancel(
        &self,
        ctx: &FlowContext,
        params: &FlowCancelParams,
    ) -> Result<bool, HandlerError> {
        self.note(ctx, "cancel", &params.flow_id);
        Ok(true)
    }
}

fn as_principal(subject: &str) -> RequestContext {
    RequestContext {
        principal: Some(Principal::new(subject, "")),
        ..RequestContext::default()
    }
}

fn send(server: &EngineServer, ctx: &RequestContext, message: &Value) -> Value {
    let bytes = server
        .peer
        .handle_request_sync(ctx, &serde_json::to_vec(message).expect("encodes"))
        .expect("the peer answers")
        .expect("a request gets an answer");
    serde_json::from_slice(&bytes).expect("the answer parses")
}

fn create(server: &EngineServer, ctx: &RequestContext) -> String {
    let created = send(
        server,
        ctx,
        &json!({"jsonrpc": "2.0", "id": "c", "method": "wmp.session.create",
                "params": {"wmp": {"version": "0.1"}}}),
    );
    created["result"]["wmp"]["session_id"]
        .as_str()
        .expect("the session id")
        .to_owned()
}

fn call(method: &str, session: &str, mut params: Value) -> Value {
    params["wmp"] = json!({"version": "0.1", "session_id": session});
    json!({"jsonrpc": "2.0", "id": "r", "method": method, "params": params})
}

/// The asks that the session's event log holds, by their sign payload.
fn asks_in(server: &EngineServer, session: &str) -> Vec<Value> {
    server
        .outbox
        .replay(session, 0)
        .expect("the log replays")
        .iter()
        .map(|event| serde_json::from_slice::<Value>(&event.data).expect("an event parses"))
        .filter(|event| event["params"]["flow_type"] == "sign")
        .map(|event| event["params"]["params"]["to_sign"].clone())
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_flow_id_reaches_only_the_flow_of_its_own_session() {
    let server = EngineServer::new(Config::default());
    let recorder = Arc::new(Recorder::default());
    server
        .runtime
        .register(recorder.clone())
        .expect("the family registers");
    let alice = as_principal("alice");
    let mallory = as_principal("mallory");
    let ses_a = create(&server, &alice);
    let ses_m = create(&server, &mallory);
    let start = json!({"flow_id": "flow-1", "flow_type": "recorder", "params": {}});
    let unknown_flow = |answer: &Value| {
        answer["error"]["code"] == wmp_core::error::ERR_FLOW_ERROR
            && answer["error"]["data"]["reason"] == "flow not found: flow-1"
    };

    let started = send(
        &server,
        &alice,
        &call("wmp.flow.start", &ses_a, start.clone()),
    );
    assert_eq!(started["result"]["flow_id"], "flow-1", "{started}");
    // A refused start under Alice's flow id in Mallory's session.
    let refused = send(
        &server,
        &mallory,
        &call(
            "wmp.flow.start",
            &ses_m,
            json!({"flow_id": "flow-1", "flow_type": "none", "params": {}}),
        ),
    );
    assert_eq!(refused["error"]["code"], -31005, "{refused}");

    // Alice's ask reaches Alice's session alone.
    let asked = send(
        &server,
        &alice,
        &call(
            "wmp.flow.action",
            &ses_a,
            json!({"flow_id": "flow-1", "action": "ask"}),
        ),
    );
    assert_eq!(asked["result"]["status"], "active", "{asked}");
    assert_eq!(
        asks_in(&server, &ses_a),
        [json!(ses_a.as_bytes())],
        "Alice's log holds her ask"
    );
    assert!(
        asks_in(&server, &ses_m).is_empty(),
        "Mallory's log holds no ask"
    );

    // Mallory's action and cancel on the id find no flow of her session.
    let acted = send(
        &server,
        &mallory,
        &call(
            "wmp.flow.action",
            &ses_m,
            json!({"flow_id": "flow-1", "action": "poke"}),
        ),
    );
    assert!(unknown_flow(&acted), "{acted}");
    let cancelled = send(
        &server,
        &mallory,
        &call("wmp.flow.cancel", &ses_m, json!({"flow_id": "flow-1"})),
    );
    assert!(unknown_flow(&cancelled), "{cancelled}");
    let after = send(
        &server,
        &alice,
        &call(
            "wmp.flow.action",
            &ses_a,
            json!({"flow_id": "flow-1", "action": "poke"}),
        ),
    );
    assert_eq!(after["result"]["status"], "active", "{after}");

    // Mallory's own flow of the same id runs beside Alice's.
    let own = send(&server, &mallory, &call("wmp.flow.start", &ses_m, start));
    assert_eq!(own["result"]["flow_id"], "flow-1", "{own}");
    let asked = send(
        &server,
        &mallory,
        &call(
            "wmp.flow.action",
            &ses_m,
            json!({"flow_id": "flow-1", "action": "ask"}),
        ),
    );
    assert_eq!(asked["result"]["status"], "active", "{asked}");
    assert_eq!(
        asks_in(&server, &ses_m),
        [json!(ses_m.as_bytes())],
        "Mallory's log holds her own ask"
    );
    assert_eq!(
        asks_in(&server, &ses_a).len(),
        1,
        "Alice's log keeps one ask"
    );
    assert_eq!(
        *recorder.seen.lock().expect("the record"),
        [
            format!("action flow-1 in {ses_a}"),
            format!("action flow-1 in {ses_a}"),
            format!("action flow-1 in {ses_m}"),
        ]
    );
}
