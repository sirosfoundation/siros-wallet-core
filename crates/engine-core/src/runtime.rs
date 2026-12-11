//! The flow runtime: the registry that dispatches flow starts to the
//! families that own them, the capability gate, and the context the
//! families run in.
//!
//! This is the engine's S0 shape: the seam the engine spec demands, with
//! the second non-OpenID4 flow provable through it. The flow families
//! (OpenID4VCI, OpenID4VP) register through the [`FlowHandler`] trait; the
//! runtime supplies the ports and the flow context; a family never reaches
//! into the runtime's internals.

use std::sync::Arc;

use rustc_hash::FxHashMap;

use crate::Ports;

use wmp_core::context::RequestContext;
use wmp_core::error::{RpcError, ERR_CAPABILITY_NOT_SUPPORTED};
use wmp_core::handler::HandlerError;
use wmp_core::methods::*;
use wmp_core::session::Session;

/// A flow family: the handler plus its registration.
///
/// A family is identified by its flow types (`oid4vci`, `oid4vp`, a future
/// `qerds` or an MCP flow). The runtime registers handlers by flow type,
/// gates them on the session's negotiated capabilities, and routes
/// sub-flow requests through the flow context. A family never reaches
/// into the runtime's internals.
///
/// Adding a family takes: its parameter and result schemas in the WMP
/// spec with vectors, a handler module, and new ports only if the family
/// needs effects the existing ports do not cover. **No change to this
/// runtime.**
#[async_trait::async_trait]
pub trait FlowHandler: Send + Sync {
    /// The flow type identifiers this handler manages.
    fn flow_types(&self) -> Vec<String>;

    /// The capability that must have been negotiated before a flow of
    /// `flow_type` may start (core §6.5 item 2, §10.3). An empty string
    /// means no capability is required.
    fn required_capability(&self, flow_type: &str) -> String {
        let _ = flow_type;
        String::new()
    }

    /// `wmp.flow.start` for a flow type this handler owns.
    async fn start_flow(
        &self,
        ctx: &FlowContext,
        params: &FlowStartParams,
    ) -> Result<FlowStartResult, HandlerError>;

    /// `wmp.flow.action` on a flow this handler owns.
    async fn handle_action(
        &self,
        ctx: &FlowContext,
        params: &FlowActionParams,
    ) -> Result<FlowActionResult, HandlerError>;

    /// `wmp.flow.progress` on a flow this handler owns.
    async fn handle_progress(&self, ctx: &FlowContext, params: &FlowProgressParams);

    /// `wmp.flow.complete` on a flow this handler owns.
    async fn handle_complete(&self, ctx: &FlowContext, params: &FlowCompleteParams);

    /// `wmp.flow.error` on a flow this handler owns.
    async fn handle_error(&self, ctx: &FlowContext, params: &FlowErrorParams);

    /// `wmp.flow.cancel` for a flow this handler owns: `Ok(true)` when the
    /// handler stopped a flow, `Ok(false)` when it did not.
    async fn handle_cancel(
        &self,
        ctx: &FlowContext,
        params: &FlowCancelParams,
    ) -> Result<bool, HandlerError>;
}

/// What a flow's handler runs with: the ports, the session, the flow's
/// identity, and the WMP peer it sends through.
pub struct FlowContext {
    /// The flow's identifier.
    pub flow_id: String,
    /// The flow's type.
    pub flow_type: String,
    /// The session the flow belongs to, when there is one.
    pub session: Option<Session>,
    /// The ports the flow runs on.
    pub ports: Arc<Ports>,
    /// The WMP peer the flow sends notifications through.
    pub peer: Arc<wmp_core::peer::Peer>,
    /// The request context the flow was started in.
    pub request_context: RequestContext,
}

impl FlowContext {
    /// The id of the flow's session, empty when there is none.
    pub fn session_id(&self) -> &str {
        self.session
            .as_ref()
            .map_or("", |session| session.id.as_str())
    }

    /// Sends a `wmp.flow.progress` notification through the peer.
    pub async fn progress(
        &self,
        step: &str,
        payload: &impl serde::Serialize,
    ) -> Result<(), HandlerError> {
        let payload = serde_json::to_value(payload)
            .map_err(|_| HandlerError::Rpc(RpcError::code(wmp_core::error::ERR_INTERNAL_ERROR)))?;
        let params = FlowProgressParams {
            wmp: wmp_core::types::Metadata {
                session_id: self
                    .session
                    .as_ref()
                    .map_or_else(String::new, |s| s.id.clone()),
                ..wmp_core::types::Metadata::default()
            },
            flow_id: self.flow_id.clone(),
            step: step.to_owned(),
            payload: serde_json::to_string(&payload)
                .ok()
                .and_then(|s| serde_json::value::RawValue::from_string(s).ok()),
        };
        let value = serde_json::to_value(&params)
            .map_err(|_| HandlerError::Rpc(RpcError::code(wmp_core::error::ERR_INTERNAL_ERROR)))?;
        self.peer
            .notify(&self.request_context, METHOD_FLOW_PROGRESS, &value)
    }

    /// Sends a `wmp.flow.complete` notification through the peer.
    pub async fn complete(&self, result: &impl serde::Serialize) -> Result<(), HandlerError> {
        let result = serde_json::to_value(result)
            .map_err(|_| HandlerError::Rpc(RpcError::code(wmp_core::error::ERR_INTERNAL_ERROR)))?;
        let params = FlowCompleteParams {
            wmp: wmp_core::types::Metadata {
                session_id: self
                    .session
                    .as_ref()
                    .map_or_else(String::new, |s| s.id.clone()),
                ..wmp_core::types::Metadata::default()
            },
            flow_id: self.flow_id.clone(),
            result: serde_json::to_string(&result)
                .ok()
                .and_then(|s| serde_json::value::RawValue::from_string(s).ok()),
        };
        let value = serde_json::to_value(&params)
            .map_err(|_| HandlerError::Rpc(RpcError::code(wmp_core::error::ERR_INTERNAL_ERROR)))?;
        self.peer
            .notify(&self.request_context, METHOD_FLOW_COMPLETE, &value)
    }

    /// Sends a `wmp.flow.error` notification through the peer.
    pub async fn error(&self, code: i64, message: &str) -> Result<(), HandlerError> {
        let params = FlowErrorParams {
            wmp: wmp_core::types::Metadata {
                session_id: self
                    .session
                    .as_ref()
                    .map_or_else(String::new, |s| s.id.clone()),
                ..wmp_core::types::Metadata::default()
            },
            flow_id: self.flow_id.clone(),
            code,
            message: message.to_owned(),
            data: None,
        };
        let value = serde_json::to_value(&params)
            .map_err(|_| HandlerError::Rpc(RpcError::code(wmp_core::error::ERR_INTERNAL_ERROR)))?;
        self.peer
            .notify(&self.request_context, METHOD_FLOW_ERROR, &value)
    }

    /// The HTTP port the flow fetches through.
    pub fn http(&self) -> &Arc<dyn engine_ports::HttpClient> {
        &self.ports.http
    }

    /// The clock the flow reads.
    pub fn clock(&self) -> &Arc<dyn engine_ports::Clock> {
        &self.ports.clock
    }

    /// The host the flow asks for sign, consent and selection.
    pub fn host(&self) -> &Arc<dyn engine_ports::Host> {
        &self.ports.host
    }

    /// The PDP the flow evaluates trust through.
    pub fn pdp(&self) -> &Arc<dyn engine_ports::Pdp> {
        &self.ports.pdp
    }

    /// The randomness the flow samples (the OAuth state, the PKCE
    /// verifier — the core's own random choices).
    pub fn rng(&self) -> &Arc<dyn engine_ports::Rng> {
        &self.ports.rng
    }

    /// The persistence the flow stashes its cross-call state in (the
    /// authorization-code resume: the verifier, the state, the offer).
    pub fn kv(&self) -> &Arc<dyn engine_ports::KeyValue> {
        &self.ports.kv
    }
}

/// An in-flight flow: the family that owns it, and its type.
type InFlight = (Arc<dyn FlowHandler>, String);

/// A flow's identity: its session and its id. wmp-core §6.2 scopes a
/// `flow_id` to its session, so two sessions may run flows of one id.
#[derive(Clone, PartialEq, Eq, Hash)]
pub(crate) struct FlowKey {
    /// The session's id, empty for a request that names no session.
    session: String,
    /// The `flow_id`.
    flow: String,
}

impl FlowKey {
    /// The flow `flow_id` of the session `session`.
    pub(crate) fn new(session: &str, flow_id: &str) -> Self {
        Self {
            session: session.to_owned(),
            flow: flow_id.to_owned(),
        }
    }

    /// The flow `flow_id` of the request's session.
    fn of(ctx: &RequestContext, flow_id: &str) -> Self {
        Self::new(
            ctx.session
                .as_ref()
                .map_or("", |session| session.id.as_str()),
            flow_id,
        )
    }
}

/// The KeyValue key of a record that one flow of one session owns:
/// `<prefix>:<length of the session id>:<session id>:<flow id>`. The
/// length keeps two pairs from joining into one key.
pub(crate) fn flow_scoped_key(prefix: &str, session: &str, flow_id: &str) -> String {
    format!("{prefix}:{}:{session}:{flow_id}", session.len())
}

/// The KV key a flow's registry record lives under.
fn flow_registry_key(key: &FlowKey) -> String {
    flow_scoped_key("runtime:flow", &key.session, &key.flow)
}

/// The `-32603` of a store the runtime could not read or write: `reason` names the operation and
/// the store's failure.
fn store_failed(reason: String) -> HandlerError {
    HandlerError::Rpc(RpcError::new(
        wmp_core::error::ERR_INTERNAL_ERROR,
        Some(serde_json::json!({ "reason": reason })),
    ))
}

/// The flow runtime: the registry that dispatches flow starts to the
/// families that own them, and the capability gate that refuses a flow
/// type whose capability was not negotiated (core §10.3).
pub struct FlowRuntime {
    handlers: parking_lot::RwLock<FxHashMap<String, Arc<dyn FlowHandler>>>,
    /// The in-flight flows: each flow's session and id to the family that
    /// owns it and the flow's type. A start registers; a completion, an
    /// error or a cancel unregisters. The authorization-code grant spans
    /// two WMP calls on the strength of this map.
    flows: parking_lot::RwLock<FxHashMap<FlowKey, InFlight>>,
    ports: Arc<Ports>,
    /// The peer the flows send through. Swappable: the peer's handler
    /// dispatches to this runtime and the runtime sends through the
    /// peer, a cycle an adapter can only break by constructing the
    /// runtime over a placeholder peer and swapping the real one in
    /// once it exists — before any flow can start (the peer is not
    /// reachable until it is).
    peer: parking_lot::RwLock<Arc<wmp_core::peer::Peer>>,
}

impl FlowRuntime {
    /// An empty runtime over the given ports and peer.
    pub fn new(ports: Arc<Ports>, peer: Arc<wmp_core::peer::Peer>) -> Self {
        Self {
            handlers: parking_lot::RwLock::new(FxHashMap::default()),
            flows: parking_lot::RwLock::new(FxHashMap::default()),
            ports,
            peer: parking_lot::RwLock::new(peer),
        }
    }

    /// Swaps the peer the flows send through — the cycle breaker: an
    /// adapter whose peer's handler dispatches to this runtime
    /// constructs the runtime over a placeholder peer, builds the real
    /// peer over the handler, then swaps it in. No flow can start
    /// before the swap: the real peer is not reachable until it exists.
    pub fn set_peer(&self, peer: Arc<wmp_core::peer::Peer>) {
        *self.peer.write() = peer;
    }

    /// The peer the flows send through.
    #[must_use]
    pub fn peer(&self) -> Arc<wmp_core::peer::Peer> {
        self.peer.read().clone()
    }

    /// Registers a flow family. Errors when one of its flow types is
    /// already registered.
    pub fn register(&self, handler: Arc<dyn FlowHandler>) -> Result<(), HandlerError> {
        let mut handlers = self.handlers.write();
        for flow_type in handler.flow_types() {
            if handlers.contains_key(&flow_type) {
                return Err(HandlerError::Rpc(RpcError::new(
                    wmp_core::error::ERR_INTERNAL_ERROR,
                    Some(
                        serde_json::json!({ "reason": format!("flow type {flow_type:?} already registered") }),
                    ),
                )));
            }
        }
        for flow_type in handler.flow_types() {
            handlers.insert(flow_type, handler.clone());
        }
        Ok(())
    }

    /// The session half of the peer's flow-start gate (wmp-core's `Peer::dispatch_flow_start`;
    /// core §10.3, #48), for an adapter that hands each start to [`FlowRuntime::start_flow`]
    /// itself. A start of a type whose family needs a capability:
    /// - on a session expired at `now` answers `-31001`;
    /// - that names a session the store lacks answers `-31000`.
    ///
    /// [`FlowRuntime::start_flow`] then applies the capability half. It answers `-31005` for a
    /// type no family registers, for a start that names no session, and for a session without
    /// the capability.
    ///
    /// # Errors
    ///
    /// `-31001` or `-31000`, each with the start's `session_id` and the `capability` in `data`.
    pub fn admit_start(
        &self,
        ctx: &RequestContext,
        params: &FlowStartParams,
        now: i64,
    ) -> Result<(), HandlerError> {
        let Some(need) = self
            .lookup(&params.flow_type)
            .map(|handler| handler.required_capability(&params.flow_type))
            .filter(|need| !need.is_empty())
        else {
            return Ok(());
        };
        let code = match &ctx.session {
            Some(session) if session.is_expired(now) => wmp_core::error::ERR_SESSION_EXPIRED,
            None if !params.wmp.session_id.is_empty() => wmp_core::error::ERR_SESSION_NOT_FOUND,
            _ => return Ok(()),
        };
        Err(HandlerError::Rpc(RpcError::new(
            code,
            Some(serde_json::json!({
                "session_id": params.wmp.session_id,
                "capability": need,
            })),
        )))
    }

    /// Handles a `wmp.flow.start`: finds the family, checks the capability
    /// gate, and runs the start.
    pub async fn start_flow(
        &self,
        ctx: &RequestContext,
        params: &FlowStartParams,
    ) -> Result<FlowStartResult, HandlerError> {
        let handler = self.lookup(&params.flow_type).ok_or_else(|| {
            // Nobody here implements this flow type: an unsupported
            // capability (core §10.3), not an unknown method.
            HandlerError::Rpc(RpcError::new(
                ERR_CAPABILITY_NOT_SUPPORTED,
                Some(serde_json::json!({ "unsupported": params.flow_type })),
            ))
        })?;

        // Core §10.3: a flow type whose capability was not negotiated is
        // refused with -31005 before the family sees it. With no session
        // resolvable, nothing counts as negotiated: a family that declares
        // a requirement fails closed.
        let need = handler.required_capability(&params.flow_type);
        if !need.is_empty() {
            let negotiated = ctx
                .session
                .as_ref()
                .is_some_and(|session| session.has_capability(&need));
            if !negotiated {
                return Err(HandlerError::Rpc(RpcError::new(
                    ERR_CAPABILITY_NOT_SUPPORTED,
                    Some(serde_json::json!({
                        "unsupported": params.flow_type,
                        "capability": need,
                    })),
                )));
            }
        }

        let key = FlowKey::of(ctx, &params.flow_id);
        let flow_ctx = self.context(ctx, &key, params.flow_type.clone());

        // The KV registry records the flow before it runs, so a later action on a fresh runtime
        // — the page reloaded between the handoff and the redirect — resolves the family from
        // the persisted flow type (the stateless resume). A store that fails refuses the start
        // before the family runs.
        let record = serde_json::to_vec(&serde_json::json!({ "flow_type": params.flow_type }))
            .map_err(|err| store_failed(format!("the flow registry record: {err}")))?;
        self.ports
            .kv
            .put(
                &flow_registry_key(&key),
                engine_ports::KeyValueEntry {
                    value: record,
                    ttl_secs: Some(600),
                },
            )
            .await
            .map_err(|err| store_failed(format!("the flow registry's write: {err}")))?;
        let result = match handler.start_flow(&flow_ctx, params).await {
            Ok(result) => result,
            Err(refused) => {
                // A start the family refused leaves no record; the refusal stays the answer.
                self.unregister(&key).await;
                return Err(refused);
            }
        };

        // The flow is in flight: the action, progress, complete and
        // cancel calls of its session resolve the family through this
        // map. A flow the family completed inside the start (the
        // pre-authorized grant) is unregistered by the complete handler
        // below — a start that returns without completing (the
        // authorization-code handoff) stays registered for the
        // redirect's action.
        self.flows
            .write()
            .insert(key.clone(), (handler.clone(), params.flow_type.clone()));

        Ok(result)
    }

    /// Handles a `wmp.flow.action`.
    pub async fn handle_action(
        &self,
        ctx: &RequestContext,
        params: &FlowActionParams,
    ) -> Result<FlowActionResult, HandlerError> {
        // #105: an authorization answer may arrive on a flow that did
        // not start the grant — the openid4vp login flow the consent
        // opened, while the stash (the code verifier, the state) lives
        // with the issuance flow that did. The answer's state
        // correlates it to the owner; route the action there first.
        let routed = self.route_to_authorization_owner(ctx, params).await?;
        let params = routed.as_ref();
        let key = FlowKey::of(ctx, &params.flow_id);
        let flow_ctx = self.context_of(ctx, &key);
        let handler = self.handler_of_flow(&key).await?.ok_or_else(|| {
            HandlerError::Rpc(RpcError::new(
                wmp_core::error::ERR_FLOW_ERROR,
                Some(
                    serde_json::json!({ "reason": format!("flow not found: {}", params.flow_id) }),
                ),
            ))
        })?;
        handler.handle_action(&flow_ctx, params).await
    }

    /// Handles a `wmp.flow.progress`. A notification answers nothing, so a registry the
    /// runtime cannot read goes to the telemetry port as the event `kv_failure`.
    pub async fn handle_progress(&self, ctx: &RequestContext, params: &FlowProgressParams) {
        let key = FlowKey::of(ctx, &params.flow_id);
        match self.handler_of_flow(&key).await {
            Ok(Some(handler)) => {
                let flow_ctx = self.context_of(ctx, &key);
                handler.handle_progress(&flow_ctx, params).await;
            }
            Ok(None) => {}
            Err(_) => self.notify_failure(&key, "the flow registry's read"),
        }
    }

    /// Handles a `wmp.flow.complete`.
    pub async fn handle_complete(&self, ctx: &RequestContext, params: &FlowCompleteParams) {
        let key = FlowKey::of(ctx, &params.flow_id);
        match self.handler_of_flow(&key).await {
            Ok(Some(handler)) => {
                let flow_ctx = self.context_of(ctx, &key);
                handler.handle_complete(&flow_ctx, params).await;
                // The flow is done: unregister it — in memory and in the KV
                // registry, or a later action would resurrect it.
                self.unregister(&key).await;
            }
            Ok(None) => {}
            Err(_) => self.notify_failure(&key, "the flow registry's read"),
        }
    }

    /// Handles a `wmp.flow.error`.
    pub async fn handle_error(&self, ctx: &RequestContext, params: &FlowErrorParams) {
        let key = FlowKey::of(ctx, &params.flow_id);
        match self.handler_of_flow(&key).await {
            Ok(Some(handler)) => {
                let flow_ctx = self.context_of(ctx, &key);
                handler.handle_error(&flow_ctx, params).await;
                // The flow is dead: unregister it — in memory and in the KV
                // registry.
                self.unregister(&key).await;
            }
            Ok(None) => {}
            Err(_) => self.notify_failure(&key, "the flow registry's read"),
        }
    }

    /// Unregisters the flow `key`: in memory, and in the KV registry. A notification answers
    /// nothing, so a removal the store refuses goes to the telemetry port.
    async fn unregister(&self, key: &FlowKey) {
        self.flows.write().remove(key);
        if self.ports.kv.delete(&flow_registry_key(key)).await.is_err() {
            self.notify_failure(key, "the flow registry's removal");
        }
    }

    /// Reports a store failure that no answer can carry, on the telemetry port: the event
    /// `kv_failure` with the flow and the operation. The store's reason stays out, as the
    /// port's allow-list requires.
    fn notify_failure(&self, key: &FlowKey, operation: &str) {
        self.ports.telemetry.event(engine_ports::TelemetryEvent {
            name: "kv_failure".to_owned(),
            flow_id: Some(key.flow.clone()),
            fields: vec![("operation".to_owned(), operation.to_owned())],
        });
    }

    /// Handles a `wmp.flow.cancel`.
    pub async fn handle_cancel(
        &self,
        ctx: &RequestContext,
        params: &FlowCancelParams,
    ) -> Result<FlowCancelResult, HandlerError> {
        let key = FlowKey::of(ctx, &params.flow_id);
        let Some(handler) = self.handler_of_flow(&key).await? else {
            return Err(HandlerError::Rpc(RpcError::new(
                wmp_core::error::ERR_FLOW_ERROR,
                Some(
                    serde_json::json!({ "reason": format!("flow not found: {}", params.flow_id) }),
                ),
            )));
        };
        let flow_ctx = self.context_of(ctx, &key);
        let stopped = handler.handle_cancel(&flow_ctx, params).await?;
        if stopped {
            // The flow is cancelled: unregister it — in memory and in
            // the KV registry.
            self.flows.write().remove(&key);
            self.ports
                .kv
                .delete(&flow_registry_key(&key))
                .await
                .map_err(|err| store_failed(format!("the flow registry's removal: {err}")))?;
        }
        Ok(FlowCancelResult {
            wmp: wmp_core::types::Metadata::default(),
            flow_id: params.flow_id.clone(),
            status: if stopped { "cancelled" } else { "active" }.to_owned(),
        })
    }

    /// The ports this runtime runs on — for building a fresh runtime
    /// over the same KV (the stateless resume's tests).
    pub fn ports(&self) -> Arc<Ports> {
        self.ports.clone()
    }

    fn lookup(&self, flow_type: &str) -> Option<Arc<dyn FlowHandler>> {
        self.handlers.read().get(flow_type).cloned()
    }

    /// #105: the authorization answer's state names the flow that
    /// stashed the grant — route the action to that owner when the
    /// answer arrives on another flow (the openid4vp login the consent
    /// opened). Everything else passes through untouched: the target
    /// family answers exactly as it did before.
    async fn route_to_authorization_owner<'p>(
        &self,
        ctx: &RequestContext,
        params: &'p FlowActionParams,
    ) -> Result<std::borrow::Cow<'p, FlowActionParams>, HandlerError> {
        use std::borrow::Cow;
        // The translated engine name (the adapter translates the
        // client's `authorize` before this) and the raw client name
        // for any caller that bypasses the adapter.
        if !matches!(
            params.action.as_str(),
            "authorization_complete" | "authorize"
        ) {
            return Ok(Cow::Borrowed(params));
        }
        // The state, read exactly as the resume reads the answer's
        // params — an answer without one has nothing to correlate.
        let Some(state) = params
            .params
            .as_deref()
            .map(|raw| raw.get())
            .and_then(|text| serde_json::from_str::<serde_json::Value>(text).ok())
            .and_then(|v| v.get("state").and_then(|s| s.as_str()).map(str::to_owned))
        else {
            return Ok(Cow::Borrowed(params));
        };
        let Some(entry) = self
            .ports
            .kv
            .get(&crate::oid4vci::authorization_state_key(&state))
            .await
            .map_err(|err| store_failed(format!("the authorization state index's read: {err}")))?
        else {
            return Ok(Cow::Borrowed(params));
        };
        let owner = String::from_utf8_lossy(&entry.value).trim().to_owned();
        if owner.is_empty() || owner == params.flow_id {
            return Ok(Cow::Borrowed(params));
        }
        // The owner must resolve in the action's session — an index
        // outliving its flow (the grant completed, errored or was
        // cancelled elsewhere) or naming another session's flow is not a
        // route; the action keeps its own target and its own answer.
        if self
            .handler_of_flow(&FlowKey::of(ctx, &owner))
            .await?
            .is_none()
        {
            return Ok(Cow::Borrowed(params));
        }
        let mut routed = params.clone();
        routed.flow_id = owner;
        Ok(Cow::Owned(routed))
    }

    /// The family of the flow `key` names, in this runtime's memory or in
    /// the KV registry; `None` for a flow neither holds.
    ///
    /// # Errors
    ///
    /// `-32603` when the store fails, or holds a record that names no flow type.
    async fn handler_of_flow(
        &self,
        key: &FlowKey,
    ) -> Result<Option<Arc<dyn FlowHandler>>, HandlerError> {
        if let Some((handler, _)) = self.flows.read().get(key) {
            return Ok(Some(handler.clone()));
        }
        // Not in this runtime's memory: the stateless resume — the flow
        // started on another instance (the page reloaded) and left its
        // type in the KV registry. Resolve the family from it.
        let Some(entry) = self
            .ports
            .kv
            .get(&flow_registry_key(key))
            .await
            .map_err(|err| store_failed(format!("the flow registry's read: {err}")))?
        else {
            return Ok(None);
        };
        let flow_type = serde_json::from_slice::<serde_json::Value>(&entry.value)
            .ok()
            .and_then(|record| record.get("flow_type")?.as_str().map(str::to_owned))
            .ok_or_else(|| {
                store_failed("the flow registry holds a record of no flow type".to_owned())
            })?;
        Ok(self.lookup(&flow_type))
    }

    /// The context of the in-flight flow `key` names.
    fn context_of(&self, ctx: &RequestContext, key: &FlowKey) -> FlowContext {
        let flow_type = self
            .flows
            .read()
            .get(key)
            .map(|(_, flow_type)| flow_type.clone())
            .unwrap_or_default();
        self.context(ctx, key, flow_type)
    }

    /// The context a flow of `flow_type` runs in. Its host asks the client
    /// of the flow's session.
    fn context(&self, ctx: &RequestContext, key: &FlowKey, flow_type: String) -> FlowContext {
        let ports = match self.ports.host.for_session(&key.session) {
            Some(host) => Arc::new(Ports {
                host,
                ..(*self.ports).clone()
            }),
            None => self.ports.clone(),
        };
        FlowContext {
            flow_id: key.flow.clone(),
            flow_type,
            session: ctx.session.clone(),
            ports,
            peer: self.peer(),
            request_context: ctx.clone(),
        }
    }
}
