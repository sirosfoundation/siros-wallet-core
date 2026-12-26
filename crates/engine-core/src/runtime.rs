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

use rustc_hash::{FxHashMap, FxHashSet};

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

/// A flow outcome, prior to delivery to the local wallet or a WMP session.
pub enum FlowEvent<'a> {
    /// An intermediate step and its details.
    Progress(&'a str, Box<serde_json::value::RawValue>),
    /// A successful protocol result.
    Complete(Box<serde_json::value::RawValue>),
    /// A terminal protocol error with optional details.
    Error(i64, &'a str, Option<Box<serde_json::value::RawValue>>),
}

/// The single destination for a flow's events.
pub trait FlowEvents: Send + Sync {
    /// Negotiated metadata for remote sessions.
    fn metadata(&self, _session_id: &str) -> wmp_core::types::Metadata {
        wmp_core::types::Metadata::default()
    }

    /// Deliver this event to its initiating wallet or session.
    ///
    /// # Errors
    /// The receiving wallet or session refused the event.
    fn deliver(&self, ctx: &FlowContext, event: FlowEvent<'_>) -> Result<(), HandlerError>;
}

impl FlowEvents for wmp_core::peer::Peer {
    fn metadata(&self, session_id: &str) -> wmp_core::types::Metadata {
        use wmp_core::profile::PeerContext;
        wmp_core::types::Metadata {
            version: self.version_for(session_id),
            session_id: session_id.to_owned(),
            ..Default::default()
        }
    }

    fn deliver(&self, ctx: &FlowContext, event: FlowEvent<'_>) -> Result<(), HandlerError> {
        let wmp = ctx.metadata();
        let flow_id = ctx.flow_id.clone();
        let request = &ctx.request_context;
        match event {
            FlowEvent::Progress(step, payload) => self.notify(
                request,
                METHOD_FLOW_PROGRESS,
                &FlowProgressParams {
                    wmp,
                    flow_id,
                    step: step.to_owned(),
                    payload: Some(payload),
                },
            ),
            FlowEvent::Complete(result) => self.notify(
                request,
                METHOD_FLOW_COMPLETE,
                &FlowCompleteParams {
                    wmp,
                    flow_id,
                    result: Some(result),
                },
            ),
            FlowEvent::Error(code, message, data) => self.notify(
                request,
                METHOD_FLOW_ERROR,
                &FlowErrorParams {
                    wmp,
                    flow_id,
                    code,
                    message: message.to_owned(),
                    data,
                },
            ),
        }
    }
}

/// Ports, session and destination of a single flow.
#[derive(Clone)]
pub struct FlowContext {
    /// The flow's identifier.
    pub flow_id: String,
    /// The flow's type.
    pub flow_type: String,
    /// The session the flow belongs to, when there is one.
    pub session: Option<Session>,
    /// The ports the flow runs on.
    pub ports: Arc<Ports>,
    /// The wallet or remote session that initiated this flow.
    pub events: Arc<dyn FlowEvents>,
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

    /// The owner key of the flow's session (`Session::owner`), empty when there is none.
    pub fn session_owner(&self) -> &str {
        self.session
            .as_ref()
            .map_or("", |session| session.owner.as_str())
    }

    /// Metadata for replies on a negotiated session.
    pub fn metadata(&self) -> wmp_core::types::Metadata {
        self.events.metadata(self.session_id())
    }

    /// Report a flow step to the initiating wallet or session.
    pub async fn progress(
        &self,
        step: &str,
        payload: &impl serde::Serialize,
    ) -> Result<(), HandlerError> {
        let payload = serde_json::value::to_raw_value(payload)
            .map_err(|_| HandlerError::Rpc(RpcError::code(wmp_core::error::ERR_INTERNAL_ERROR)))?;
        self.events
            .deliver(self, FlowEvent::Progress(step, payload))
    }

    /// Deliver the terminal result.
    pub async fn complete(&self, result: &impl serde::Serialize) -> Result<(), HandlerError> {
        let result = serde_json::value::to_raw_value(result)
            .map_err(|_| HandlerError::Rpc(RpcError::code(wmp_core::error::ERR_INTERNAL_ERROR)))?;
        self.events.deliver(self, FlowEvent::Complete(result))
    }

    /// Report a terminal protocol error.
    pub async fn error(&self, code: i64, message: &str) -> Result<(), HandlerError> {
        self.events
            .deliver(self, FlowEvent::Error(code, message, None))
    }

    /// Report a terminal protocol error with additional details.
    pub fn error_with_data(
        &self,
        code: i64,
        message: &str,
        data: Option<Box<serde_json::value::RawValue>>,
    ) -> Result<(), HandlerError> {
        self.events
            .deliver(self, FlowEvent::Error(code, message, data))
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
/// The authorization state index stores it as JSON.
#[derive(Clone, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub(crate) struct FlowKey {
    /// The session's id, empty for a request that names no session.
    session: String,
    /// The `flow_id`.
    pub(crate) flow: String,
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

    /// The KeyValue key of this flow's record under `prefix`:
    /// `<prefix>:<length of the session id>:<session id>:<flow id>`. The
    /// length keeps two pairs from joining into one key.
    pub(crate) fn scoped_key(&self, prefix: &str) -> String {
        format!(
            "{prefix}:{}:{}:{}",
            self.session.len(),
            self.session,
            self.flow
        )
    }
}

/// The time to live of each KeyValue record a waiting flow keeps: the
/// registry record, the authorization-code stash and the state index.
pub(crate) const FLOW_RECORD_TTL_SECS: u64 = 600;

/// The KV key a flow's registry record lives under.
fn flow_registry_key(key: &FlowKey) -> String {
    key.scoped_key("runtime:flow")
}

/// The registry record of a flow of `flow_type`, as the KV stores it.
fn registry_record(flow_type: &str) -> Result<engine_ports::KeyValueEntry, HandlerError> {
    let value = serde_json::to_vec(&serde_json::json!({ "flow_type": flow_type }))
        .map_err(|err| store_failed(format!("the flow registry record: {err}")))?;
    Ok(engine_ports::KeyValueEntry {
        value,
        ttl_secs: Some(FLOW_RECORD_TTL_SECS),
    })
}

/// A flow whose stash waits for one authorization answer: its key, its
/// family and type, and its stash as the KV holds it.
struct WaitingFlow {
    key: FlowKey,
    in_flight: InFlight,
    stash: Vec<u8>,
}

/// A move that failed, with where it left the flow.
enum MoveFailure {
    /// The flow stays under its source alone.
    Stayed(HandlerError),
    /// The flow lives under its target alone.
    Moved(HandlerError),
}

/// A flow that one request moves to another session. Each other request
/// leaves it alone until the guard drops.
struct MoveGuard<'r> {
    moving: &'r parking_lot::Mutex<FxHashSet<FlowKey>>,
    key: FlowKey,
}

impl<'r> MoveGuard<'r> {
    /// The guard of the flow `key`, or `None` while another request moves it.
    fn take(moving: &'r parking_lot::Mutex<FxHashSet<FlowKey>>, key: &FlowKey) -> Option<Self> {
        moving.lock().insert(key.clone()).then(|| Self {
            moving,
            key: key.clone(),
        })
    }
}

impl Drop for MoveGuard<'_> {
    fn drop(&mut self) {
        self.moving.lock().remove(&self.key);
    }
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
    /// error or a cancel unregisters. A move re-keys a flow to another
    /// session (`move_flow`). The authorization-code grant spans two WMP
    /// calls on the strength of this map.
    flows: parking_lot::RwLock<FxHashMap<FlowKey, InFlight>>,
    /// The flows that a request moves to another session (`claim_authorization`).
    moving: parking_lot::Mutex<FxHashSet<FlowKey>>,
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
            moving: parking_lot::Mutex::new(FxHashSet::default()),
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

    /// Runs a `wmp.flow.start` through the whole of the peer's flow-start gate. An adapter that
    /// hands each start to the runtime without its peer calls it. The runtime's peer
    /// ([`FlowRuntime::peer`]) holds the gate's state. The steps follow wmp-core's
    /// `Peer::dispatch_flow_start` for a start that the peer's handler runs:
    /// 1. `Peer::reserve_flow_start` reserves the start's `flow_id` in its session (wmp-core
    ///    §6.2). A repeated start of a live flow answers the peer's acknowledgement.
    /// 2. [`FlowRuntime::admit_start`] applies the session half of the gate at `now`.
    /// 3. [`FlowRuntime::start_flow`] runs the start.
    /// 4. `Peer::finish_flow_start` ends the reservation. A start that failed returns its
    ///    `flow_id` to the session.
    ///
    /// An adapter whose peer dispatches the start calls [`FlowRuntime::start_flow`]. That peer
    /// has reserved the `flow_id` already.
    ///
    /// # Errors
    ///
    /// - `-31006` with `data` `{"reason": "flow_id_in_use", "retryable": false}` when the
    ///   session already used the `flow_id`, live or ended;
    /// - each refusal of [`FlowRuntime::admit_start`] and [`FlowRuntime::start_flow`];
    /// - `-32603` when the peer's registry fails, or when the start's result does not serialize.
    pub async fn start_flow_gated(
        &self,
        ctx: &RequestContext,
        params: &FlowStartParams,
        now: i64,
    ) -> Result<serde_json::Value, HandlerError> {
        let peer = self.peer();
        if let wmp_core::peer::FlowStartReservation::Duplicate(ack) =
            peer.reserve_flow_start(ctx, params)?
        {
            return Ok(ack);
        }
        let started = match self.admit_start(ctx, params, now) {
            Ok(()) => self.start_flow(ctx, params).await,
            Err(refused) => Err(refused),
        };
        peer.finish_flow_start(&params.flow_id, started.is_ok())?;
        serde_json::to_value(started?).map_err(|err| {
            HandlerError::Rpc(RpcError::new(
                wmp_core::error::ERR_INTERNAL_ERROR,
                Some(serde_json::json!({ "reason": format!("the start's result: {err}") })),
            ))
        })
    }

    /// Handles a `wmp.flow.start`: finds the family, checks the capability
    /// gate, and runs the start.
    ///
    /// A start never replaces a live flow. A live flow is one in the runtime's memory, or one
    /// whose KV registry record names a registered family. The runtime refuses a start whose
    /// session and `flow_id` name a live flow, before it writes anything. The refusal is
    /// `-31006` with `data` `{"reason": "flow_id_in_use", "retryable": false}`. It covers a flow
    /// from before a page reload or a restart, which the peer's registry no longer knows. The
    /// peer's registry (`Peer::reserve_flow_start`) stays the one rule for ended flows.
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
        if self.in_flight(&key).await?.is_some() {
            return Err(RpcError::flow_id_in_use().into());
        }
        let flow_ctx = self.context(ctx, &key, params.flow_type.clone());

        // The KV registry records the flow before it runs, so a later action on a fresh runtime
        // — the page reloaded between the handoff and the redirect — resolves the family from
        // the persisted flow type (the stateless resume). A store that fails refuses the start
        // before the family runs.
        self.ports
            .kv
            .put(
                &flow_registry_key(&key),
                registry_record(&params.flow_type)?,
            )
            .await
            .map_err(|err| store_failed(format!("the flow registry's write: {err}")))?;
        // A handler may dispatch to a background task and complete before start_flow
        // returns. Publish its route first so a finished flow cannot be resurrected.
        self.flows
            .write()
            .insert(key.clone(), (handler.clone(), params.flow_type.clone()));
        let result = match handler.start_flow(&flow_ctx, params).await {
            Ok(result) => result,
            Err(refused) => {
                // A start the family refused leaves no record; the refusal stays the answer.
                self.unregister(&key).await;
                return Err(refused);
            }
        };

        Ok(result)
    }

    /// Retire the runtime route after an asynchronous handler sends its terminal event.
    pub async fn finish(&self, ctx: &FlowContext) {
        self.unregister(&FlowKey::of(&ctx.request_context, &ctx.flow_id))
            .await;
    }

    /// Handles a `wmp.flow.action`.
    pub async fn handle_action(
        &self,
        ctx: &RequestContext,
        params: &FlowActionParams,
    ) -> Result<FlowActionResult, HandlerError> {
        let routed = self.claim_authorization(ctx, params).await?;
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

    /// The flow that an authorization answer reaches (#105, wmp-core §6.2). The answer's `state`
    /// names, through the state index, the flow that stashed the grant. The index lies under the
    /// owner of the session that started the flow, and the answer reads it under the owner of
    /// its own session. That binds the `state` to its owner's user agents (RFC 9700 §2.1,
    /// §4.7.1). The flow takes the answer when its stash waits for exactly this `state`:
    /// - a flow of the answer's session takes it in place;
    /// - a flow of another session of the same owner moves to the answer's session first
    ///   (`move_flow`).
    ///
    /// Each other action keeps its own target, and that target answers it. These are a plain
    /// action, an answer without a state, a state the index lacks under the answer's owner, and a
    /// state whose flow waits for another answer. An answer from another owner's session thus
    /// gets the answer of an unknown `state`. A flow moves into an owned session only, and it
    /// replaces no flow there.
    ///
    /// # Errors
    ///
    /// `-32603` when the store fails, when the index holds no flow key, when a stash holds no
    /// state, or when the move fails.
    async fn claim_authorization<'p>(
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
        let answering_owner = ctx
            .session
            .as_ref()
            .map_or("", |session| session.owner.as_str());
        let Some(entry) = self
            .ports
            .kv
            .get(&crate::oid4vci::authorization_state_key(
                answering_owner,
                &state,
            ))
            .await
            .map_err(|err| store_failed(format!("the authorization state index's read: {err}")))?
        else {
            return Ok(Cow::Borrowed(params));
        };
        let stashed: FlowKey = serde_json::from_slice(&entry.value).map_err(|err| {
            store_failed(format!(
                "the authorization state index holds no flow key: {err}"
            ))
        })?;
        let answering = FlowKey::of(ctx, &params.flow_id);
        if stashed == answering {
            return Ok(Cow::Borrowed(params));
        }
        let target = FlowKey::new(&answering.session, &stashed.flow);
        let claimed = if stashed.session == target.session {
            self.waiting_flow(&stashed, &state).await?.is_some()
        } else {
            // The index lies under the answering session's owner, so both sessions have that
            // owner. An unowned session moves no flow: `Session::owned_by` matches no empty key.
            !answering_owner.is_empty() && self.move_waiting_flow(&stashed, &target, &state).await?
        };
        if !claimed {
            return Ok(Cow::Borrowed(params));
        }
        let mut routed = params.clone();
        routed.flow_id = stashed.flow;
        Ok(Cow::Owned(routed))
    }

    /// The flow `key` names when its stash waits for the answer of `state`: the flow is in
    /// flight, and its authorization-code stash holds `state`. `None` for any other flow.
    ///
    /// # Errors
    ///
    /// `-32603` when the store fails, or when the stash holds no state.
    async fn waiting_flow(
        &self,
        key: &FlowKey,
        state: &str,
    ) -> Result<Option<WaitingFlow>, HandlerError> {
        let Some(in_flight) = self.in_flight(key).await? else {
            return Ok(None);
        };
        let Some(stash) = self
            .ports
            .kv
            .get(&crate::oid4vci::authorization_stash_key(key))
            .await
            .map_err(|err| store_failed(format!("the authorization stash's read: {err}")))?
        else {
            return Ok(None);
        };
        let stashed = crate::oid4vci::stash_state(&stash.value).map_err(|err| {
            store_failed(format!("the authorization stash holds no state: {err}"))
        })?;
        if stashed != state {
            return Ok(None);
        }
        Ok(Some(WaitingFlow {
            key: key.clone(),
            in_flight,
            stash: stash.value,
        }))
    }

    /// Moves the flow `from` to the key `to` when its stash waits for the answer of `state`.
    /// `Ok(true)` when it moved the flow. `Ok(false)` leaves both keys as they were, for each of
    /// these:
    /// - another request moves a flow from or to either key;
    /// - `from` waits for another answer, or for none;
    /// - a flow is in flight under `to`;
    /// - the session of `to` already used the flow's id, live or ended (wmp-core §6.2).
    ///
    /// The moved flow holds its id in the session of `to`. The peer's registry reserves the id
    /// there before the move writes anything (`Peer::reserve_flow_move`). A move that leaves the
    /// flow under `from` returns the id.
    ///
    /// # Errors
    ///
    /// `-32603` when the store fails, when the move fails, or when the peer's registry fails.
    async fn move_waiting_flow(
        &self,
        from: &FlowKey,
        to: &FlowKey,
        state: &str,
    ) -> Result<bool, HandlerError> {
        let Some(_moving_from) = MoveGuard::take(&self.moving, from) else {
            return Ok(false);
        };
        let Some(_moving_to) = MoveGuard::take(&self.moving, to) else {
            return Ok(false);
        };
        let Some(waiting) = self.waiting_flow(from, state).await? else {
            return Ok(false);
        };
        if self.in_flight(to).await?.is_some() {
            return Ok(false);
        }
        let peer = self.peer();
        if !peer.reserve_flow_move(&to.session, &to.flow)? {
            return Ok(false);
        }
        match self.move_flow(waiting, to).await {
            Ok(()) => {
                peer.finish_flow_start(&to.flow, true)?;
                Ok(true)
            }
            Err(MoveFailure::Moved(err)) => {
                peer.finish_flow_start(&to.flow, true)?;
                Err(err)
            }
            Err(MoveFailure::Stayed(err)) => {
                peer.finish_flow_start(&to.flow, false)?;
                Err(err)
            }
        }
    }

    /// Moves the waiting flow to the key `to`. The move covers each record that the flow's
    /// session and id key: the flow's entry in memory, its registry record and its
    /// authorization-code stash. The KeyValue port holds no transaction, so the move runs in
    /// this order:
    /// 1. It copies the stash under `to`. The copy is inert while no registry record names it.
    /// 2. It copies the registry record under `to`, and enters the flow in memory under `to`.
    /// 3. It deletes the source's stash. The source then waits for no answer.
    /// 4. It removes the source's memory entry and deletes its registry record.
    ///
    /// A failure at step 1 writes nothing. A failure at step 2 or 3 undoes the steps before it.
    /// The flow then stays under the source alone. A failure at step 4 leaves the flow under `to`
    /// alone. The source's registry record then names a flow without a stash until its TTL ends.
    ///
    /// # Errors
    ///
    /// [`MoveFailure`] says where the failure left the flow. Its `-32603` names the failed step.
    /// A failed undo also names each copy it left.
    async fn move_flow(&self, waiting: WaitingFlow, to: &FlowKey) -> Result<(), MoveFailure> {
        let kv = &self.ports.kv;
        let from = &waiting.key;
        let (handler, flow_type) = waiting.in_flight;
        let registry = registry_record(&flow_type).map_err(MoveFailure::Stayed)?;
        let stash_copy = crate::oid4vci::authorization_stash_key(to);
        let registry_copy = flow_registry_key(to);

        kv.put(
            &stash_copy,
            engine_ports::KeyValueEntry {
                value: waiting.stash,
                ttl_secs: Some(FLOW_RECORD_TTL_SECS),
            },
        )
        .await
        .map_err(|err| {
            MoveFailure::Stayed(store_failed(format!("the move's copy of the stash: {err}")))
        })?;

        if let Err(err) = kv.put(&registry_copy, registry).await {
            let failure = format!("the move's copy of the registry record: {err}");
            return Err(MoveFailure::Stayed(
                self.undo_copies(&[stash_copy], failure).await,
            ));
        }
        self.flows.write().insert(to.clone(), (handler, flow_type));

        if let Err(err) = kv
            .delete(&crate::oid4vci::authorization_stash_key(from))
            .await
        {
            self.flows.write().remove(to);
            let failure = format!("the move's removal of the source's stash: {err}");
            return Err(MoveFailure::Stayed(
                self.undo_copies(&[registry_copy, stash_copy], failure)
                    .await,
            ));
        }

        self.flows.write().remove(from);
        kv.delete(&flow_registry_key(from)).await.map_err(|err| {
            MoveFailure::Moved(store_failed(format!(
                "the move's removal of the source's registry record: {err}; the flow moved"
            )))
        })
    }

    /// Deletes the move's copies, in order, and answers the move's `failure`. The first delete
    /// that fails ends the undo, and the answer names each copy left.
    async fn undo_copies(&self, copies: &[String], failure: String) -> HandlerError {
        let mut left = copies;
        while let Some((copy, rest)) = left.split_first() {
            if let Err(err) = self.ports.kv.delete(copy).await {
                return store_failed(format!(
                    "{failure}; the undo failed: {err}; it left {}",
                    left.join(", ")
                ));
            }
            left = rest;
        }
        store_failed(failure)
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
        Ok(self.in_flight(key).await?.map(|(handler, _)| handler))
    }

    /// The flow `key` names, with its family and its type, from this runtime's memory or from
    /// the KV registry. `None` for a flow neither holds.
    ///
    /// # Errors
    ///
    /// `-32603` when the store fails, or holds a record that names no flow type.
    async fn in_flight(&self, key: &FlowKey) -> Result<Option<InFlight>, HandlerError> {
        if let Some(in_flight) = self.flows.read().get(key) {
            return Ok(Some(in_flight.clone()));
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
        Ok(self.lookup(&flow_type).map(|handler| (handler, flow_type)))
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
            events: self.peer(),
            request_context: ctx.clone(),
        }
    }
}
