//! The peer: one side of a WMP connection. It dispatches incoming messages
//! to a [`Handler`] and profiles, and sends outgoing messages.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};

use rustc_hash::FxHashMap;
use serde_json::value::RawValue;

use crate::context::{RequestContext, SessionAccess};
use crate::error::{
    RpcError, ERR_CAPABILITY_NOT_SUPPORTED, ERR_ENCRYPTION_REQUIRED, ERR_FLOW_ERROR,
    ERR_INTERNAL_ERROR, ERR_INVALID_PARAMS, ERR_INVALID_REQUEST, ERR_METHOD_NOT_FOUND,
    ERR_NOT_AUTHORIZED, ERR_PARSE_ERROR, ERR_PARTICIPANT_NOT_FOUND, ERR_SESSION_EXPIRED,
    ERR_SESSION_NOT_FOUND,
};
use crate::handler::{Handler, HandlerError};
use crate::jsonrpc::{
    decode_message, new_error_response, new_response, DecodeOptions, Request, Response,
};
use crate::methods::*;
use crate::principal::Principal;
use crate::profile::{ChainStep, DispatchResult, Middleware, Profile};
use crate::registry::{DeferKind, Registry, StartOutcome};
use crate::session::{Session, SessionStore, StoreError};
use crate::sessionservice::METADATA_KEY_VERSION;
use crate::token::RESUMPTION_TOKEN_BYTES;
use crate::version::{
    negotiate_version, offered_version, version_not_supported, Version, VersionError, VERSION,
};

/// An optional hook that validates incoming JSON-RPC params before dispatch.
pub trait Validator: Send + Sync {
    /// Validates the params of `method`; an error message rejects the
    /// request with `-32602` and that reason.
    fn validate_method(&self, method: &str, data: &[u8]) -> Result<(), String>;
}

/// An optional hook that decides whether an incoming request or notification
/// may proceed.
pub trait Authorizer: Send + Sync {
    /// Whether the request is allowed.
    fn authorize(&self, ctx: &RequestContext, method: &str, params: &serde_json::Value) -> bool;
}

/// Maps an authenticated principal to the WMP participant identifier it
/// presents (core §7.4) — the identifier `wmp.sender` carries.
pub type PrincipalIdentifier = Arc<dyn Fn(&crate::principal::Principal) -> String + Send + Sync>;

/// An observer of the inbound `wmp.message.*` methods an orchestrator peer
/// intercepts. Must not block.
pub trait InboundMessageObserver: Send + Sync {
    /// `method` is one of the message methods; `refused` is true when the
    /// peer answered the message with an error (a deliver request), false
    /// when it was only logged and dropped.
    fn observe_inbound_message(&self, ctx: &RequestContext, method: &str, refused: bool);
}

/// Configures the orchestrator behaviour of [`PeerBuilder::orchestrator_messages`].
#[derive(Default)]
pub struct OrchestratorMessageOptions {
    /// Optional; called once per intercepted message.
    pub observer: Option<Arc<dyn InboundMessageObserver>>,
}

/// The session identity outbound messages are stamped with.
struct SessionIdentity {
    session_id: String,
    sender: String,
}

/// What [`Peer::reserve_flow_start`] decided for a `wmp.flow.start`.
#[derive(Debug)]
pub enum FlowStartReservation {
    /// The start's `flow_id` is reserved for it. Run the start, then end the
    /// reservation with [`Peer::finish_flow_start`].
    Reserved,
    /// The same start was already accepted, and its flow is live. Answer the
    /// start with this acknowledgement, and run nothing.
    Duplicate(serde_json::Value),
}

/// One side of a WMP connection. Handles incoming messages by dispatching to
/// a [`Handler`] and the registered profiles, and sends outgoing messages.
///
/// The mirror's divergences from go-wmp, all consequences of the
/// no-ambient-state rule: there is no logger (telemetry is an adapter
/// concern); the peer takes the current time and an entropy source from its
/// callers; the request context is an explicit [`RequestContext`] rather
/// than `context.Context`; and params pass through the middleware chain and
/// the dispatch table as parsed JSON values, not raw bytes.
pub struct Peer {
    transport: Option<Arc<dyn crate::transport::Transport>>,
    handler: Arc<dyn Handler>,
    registry: Arc<Registry>,
    sessions: Option<Arc<dyn SessionStore>>,
    validator: Option<Arc<dyn Validator>>,
    authorizer: Option<Arc<dyn Authorizer>>,
    identity: Option<SessionIdentity>,
    orchestrator: Option<OrchestratorMessageOptions>,
    /// Maps an authenticated principal to the WMP participant identifier
    /// it presents (core §7.4) — the identifier `wmp.sender` MUST carry
    /// (§5.1, §8.7.1). `None` means the principal's subject.
    principal_identifier: Option<PrincipalIdentifier>,
    max_message_size: usize,
    entropy: Option<crate::sessionservice::EntropyFn>,
    /// The clock the session-expiry check at the flow-start capability
    /// gate reads (#48): `None` (the default) skips it — the pre-check
    /// behaviour, which every peer without a clock keeps.
    clock: Option<crate::sessionservice::Clock>,
    versions: Mutex<FxHashMap<String, String>>,
    pending: Mutex<FxHashMap<String, mpsc::Sender<Response>>>,
    closed: AtomicBool,
}

/// Builds a [`Peer`] — the mirror of go-wmp's `PeerOption` functions, which
/// can propagate registration errors instead of logging them away.
pub struct PeerBuilder {
    handler: Arc<dyn Handler>,
    registry: Registry,
    transport: Option<Arc<dyn crate::transport::Transport>>,
    validator: Option<Arc<dyn Validator>>,
    authorizer: Option<Arc<dyn Authorizer>>,
    sessions: Option<Arc<dyn SessionStore>>,
    identity: Option<SessionIdentity>,
    orchestrator: Option<OrchestratorMessageOptions>,
    principal_identifier: Option<PrincipalIdentifier>,
    max_message_size: usize,
    entropy: Option<crate::sessionservice::EntropyFn>,
    clock: Option<crate::sessionservice::Clock>,
}

impl PeerBuilder {
    /// A peer dispatching to `handler`.
    pub fn new(handler: Arc<dyn Handler>) -> Self {
        Self {
            handler,
            registry: Registry::new(),
            transport: None,
            validator: None,
            authorizer: None,
            sessions: None,
            identity: None,
            orchestrator: None,
            principal_identifier: None,
            max_message_size: crate::jsonrpc::DEFAULT_MAX_MESSAGE_SIZE,
            entropy: None,
            clock: None,
        }
    }

    /// Sets the transport outgoing messages are written to.
    /// [`Peer::handle_request_sync`] needs none.
    pub fn transport(mut self, transport: Arc<dyn crate::transport::Transport>) -> Self {
        self.transport = Some(transport);
        self
    }

    /// Sets the maximum incoming message size in bytes (default 1 MiB).
    pub fn max_message_size(mut self, size: usize) -> Self {
        self.max_message_size = size;
        self
    }

    /// Sets a validator for incoming JSON-RPC request parameters.
    pub fn validator(mut self, validator: Arc<dyn Validator>) -> Self {
        self.validator = Some(validator);
        self
    }

    /// Sets the clock the session-expiry check at the flow-start
    /// capability gate reads (#48): with one, a start naming an expired
    /// session answers `-31001` Session expired — the session's own
    /// semantics, which the clients' session-loss recovery keys on —
    /// instead of running the flow against a dead session record. Without
    /// one (the default) the gate skips the expiry check (the pre-check
    /// behaviour).
    pub fn clock(mut self, clock: crate::sessionservice::Clock) -> Self {
        self.clock = Some(clock);
        self
    }

    /// Sets an authorization hook for incoming requests.
    pub fn authorizer(mut self, authorizer: Arc<dyn Authorizer>) -> Self {
        self.authorizer = Some(authorizer);
        self
    }

    /// Sets the session store used for session context enrichment and
    /// [`Peer::session`]. The store cannot change after the build (go-wmp's
    /// `SetSessionStore`): a peer is shared behind an `Arc`.
    pub fn session_store(mut self, store: Arc<dyn SessionStore>) -> Self {
        self.sessions = Some(store);
        self
    }

    /// Makes every outbound notification and call carry the `wmp` metadata
    /// object: the negotiated protocol version, session id and sender (core
    /// §2.2.3 requires `wmp.version` on all messages). Metadata the caller
    /// already set is never overwritten; only empty members are filled.
    /// Empty arguments are simply not stamped.
    pub fn session_identity(mut self, session_id: &str, sender: &str) -> Self {
        self.identity = Some(SessionIdentity {
            session_id: session_id.to_owned(),
            sender: sender.to_owned(),
        });
        self
    }

    /// Sets the entropy source the peer generates request ids from; without
    /// one, [`Peer::call`] answers an internal error instead of drawing
    /// randomness (go-wmp samples `crypto/rand` itself).
    pub fn entropy(mut self, entropy: crate::sessionservice::EntropyFn) -> Self {
        self.entropy = Some(entropy);
        self
    }

    /// Makes the peer behave as a tls-mode orchestrator (a party that runs
    /// flows and relays nothing) for inbound `wmp.message.*`: a deliver
    /// request is answered with the refusal of wmp-core §5.1 — `-31005`
    /// with `data` `{"unsupported": "messaging"}` when the session did
    /// not negotiate `messaging` (§3.8.1, §10.3), and `-31008` when it
    /// did and has no recipient — and acks and statuses are observed,
    /// never routed to the handler. Without this option the peer is
    /// peer-to-peer: all three are dispatched to the handler.
    pub fn orchestrator_messages(mut self, opts: OrchestratorMessageOptions) -> Self {
        self.orchestrator = Some(opts);
        self
    }

    /// Sets how an authenticated principal names itself as a WMP
    /// participant identifier (core §7.4) — the identifier `wmp.sender`
    /// MUST carry on a message it sends (§5.1, §8.7.1, spec #74). The
    /// default is the principal's subject; an embedding whose transport
    /// authenticates by an internal subject shape supplies the mapping
    /// to the identifier its principals present.
    pub fn principal_identifier(mut self, id: PrincipalIdentifier) -> Self {
        self.principal_identifier = Some(id);
        self
    }

    /// Registers a profile with the peer, initialising it immediately.
    pub fn profile(self, profile: Arc<dyn Profile>) -> Result<Self, HandlerError> {
        self.registry.register(profile)?;
        Ok(self)
    }

    /// Adds middleware to the processing chain, called in registration order
    /// for every incoming request.
    pub fn middleware(self, mw: Middleware) -> Self {
        self.registry.add_middleware(mw);
        self
    }

    /// Builds the peer behind an `Arc`: the middleware chain and the flow
    /// deferrals hold on to it. Profiles are initialised with the built
    /// peer, as go-wmp's `Peer.Use` does.
    pub fn build(self) -> Arc<Peer> {
        let profiles = self.registry.profiles();
        let peer = Arc::new(Peer {
            transport: self.transport,
            handler: self.handler,
            registry: Arc::new(self.registry),
            sessions: self.sessions,
            validator: self.validator,
            authorizer: self.authorizer,
            identity: self.identity,
            orchestrator: self.orchestrator,
            principal_identifier: self.principal_identifier,
            max_message_size: self.max_message_size,
            entropy: self.entropy,
            clock: self.clock,
            versions: Mutex::new(FxHashMap::default()),
            pending: Mutex::new(FxHashMap::default()),
            closed: AtomicBool::new(false),
        });
        for profile in profiles {
            let _ = profile.init(peer.clone());
        }
        peer
    }
}

impl Peer {
    /// Handles one raw JSON-RPC message synchronously, without a transport —
    /// the entry the conformance harness drives and an in-process caller
    /// uses.
    ///
    /// Returns the response bytes, `None` for a notification (which never
    /// gets a response).
    pub fn handle_request_sync(
        self: &Arc<Self>,
        ctx: &RequestContext,
        data: &[u8],
    ) -> Result<Option<Vec<u8>>, HandlerError> {
        if data.len() > self.max_message_size {
            return self.respond(&new_error_response(
                None,
                RpcError::new(
                    ERR_INVALID_REQUEST,
                    Some(serde_json::json!({ "reason": "message too large" })),
                ),
            ));
        }
        let options = DecodeOptions {
            max_size: Some(self.max_message_size),
            max_depth: None,
        };
        let msg = match decode_message(data, options) {
            Ok(msg) => msg,
            Err(_) => {
                return self.respond(&new_error_response(None, RpcError::code(ERR_PARSE_ERROR)));
            }
        };
        if msg.is_response() {
            self.handle_response(&msg.as_response());
            return Ok(None);
        }
        let request = msg.as_request();
        let ctx = RequestContext {
            is_notification: request.is_notification(),
            ..ctx.clone()
        };
        if let Some(authorizer) = &self.authorizer {
            if !authorizer.authorize(&ctx, &request.method, &params_value(&request)?) {
                return self.respond(&new_error_response(
                    request.id.clone(),
                    RpcError::code(ERR_NOT_AUTHORIZED),
                ));
            }
        }
        if let Some(validator) = &self.validator {
            if let Err(reason) = validator.validate_method(&request.method, data) {
                return self.respond(&new_error_response(
                    request.id.clone(),
                    RpcError::new(
                        ERR_INVALID_PARAMS,
                        Some(serde_json::json!({ "reason": reason })),
                    ),
                ));
            }
        }
        // Enrich the context with the (unauthenticated) sender claim and
        // the owner-gated session (#275); callers verify identity
        // assertions. A store failure here fails the request: it must
        // not read as "no session" (#228).
        let ctx = match self.enrich_context(&ctx, &request) {
            Ok(ctx) => ctx,
            Err(HandlerError::Rpc(err)) => {
                if request.is_notification() {
                    return Ok(None);
                }
                return self.respond(&new_error_response(request.id.clone(), err));
            }
            Err(_) => {
                if request.is_notification() {
                    return Ok(None);
                }
                return self.respond(&new_error_response(
                    request.id.clone(),
                    RpcError::code(ERR_INTERNAL_ERROR),
                ));
            }
        };
        let params = params_value(&request)?;
        let this = self.clone();
        let final_step: ChainStep =
            Arc::new(move |ctx, method, params| this.dispatch_method_internal(ctx, method, params));
        let result = self
            .registry
            .run_middleware(&ctx, &request.method, &params, final_step);
        if request.is_notification() {
            return Ok(None);
        }
        let id = request.id.clone();
        match result {
            Ok(Some(value)) => {
                let resp = new_response(id, &value).map_err(internal)?;
                self.respond(&resp)
            }
            Ok(None) => {
                let resp = new_response(id, &serde_json::json!({})).map_err(internal)?;
                self.respond(&resp)
            }
            Err(err) => self.respond(&new_error_response(id, err.to_rpc())),
        }
    }

    fn respond(&self, resp: &Response) -> Result<Option<Vec<u8>>, HandlerError> {
        Ok(Some(serde_json::to_vec(resp).map_err(|_| {
            HandlerError::Rpc(RpcError::code(ERR_INTERNAL_ERROR))
        })?))
    }

    /// Registers a profile with this peer, initialising it immediately.
    pub fn use_profile(self: &Arc<Self>, profile: Arc<dyn Profile>) -> Result<(), HandlerError> {
        self.registry.register(profile.clone())?;
        profile.init(self.clone())
    }

    /// Adds middleware to the processing chain.
    pub fn use_middleware(&self, mw: Middleware) {
        self.registry.add_middleware(mw);
    }

    /// The session with this identifier: `Ok(None)` when the peer holds
    /// none, the store's error when the store cannot answer — the caller
    /// distinguishes, because "no such session" and "cannot say" answer
    /// different JSON-RPC codes (wmp-core §3.8).
    pub fn session(&self, id: &str) -> Result<Option<Session>, StoreError> {
        match self.store() {
            Some(store) => store.get(id),
            None => Ok(None),
        }
    }

    /// The store: the builder's, else the handler's, else none.
    fn store(&self) -> Option<Arc<dyn SessionStore>> {
        self.sessions
            .clone()
            .or_else(|| self.handler.session_store())
    }

    /// Resolves the request's session context before any middleware, profile,
    /// or flow-registry operation. External session-scoped dispatches must
    /// resolve an authenticated session they own; foreign, anonymous, and
    /// unknown sessions all take the same `-31000` path and notifications are
    /// dropped (wmp-core §8.7.1, wmp-transport §4.3.1). A trusted in-process
    /// caller must explicitly opt into [`SessionAccess::TrustedInProcess`].
    ///
    /// The authenticated principal, not the envelope, determines `ctx.sender`.
    /// A non-empty envelope sender that disagrees is refused (wmp-core §5.1).
    /// Store failures remain distinguishable from an unknown session and answer
    /// `-32603` (wmp-core §3.8).
    fn enrich_context(
        &self,
        ctx: &RequestContext,
        request: &Request,
    ) -> Result<RequestContext, HandlerError> {
        let params = params_value(request)?;
        let mut ctx = ctx.clone();
        if let Some(sender) = params
            .pointer("/wmp/sender")
            .and_then(serde_json::Value::as_str)
        {
            if !sender.is_empty() {
                ctx.sender = sender.to_owned();
            }
        }

        if ctx.session_access == SessionAccess::TrustedInProcess {
            if let Some(session_id) = session_id(&params) {
                if let Some(store) = self.store() {
                    ctx.session = store
                        .get(session_id)
                        .map_err(|_| RpcError::code(ERR_INTERNAL_ERROR))?;
                }
            }
            return Ok(ctx);
        }

        if request.method == crate::mls::METHOD_MESSAGE_FETCH {
            let sessions = self.resolve_fetch_sessions(&ctx, &params)?;
            ctx.session = sessions.into_iter().next();
        } else if self.session_scoped(&request.method) {
            let session_id = session_id(&params).ok_or_else(|| {
                HandlerError::Rpc(RpcError::new(
                    ERR_INVALID_PARAMS,
                    Some(serde_json::json!({ "reason": "session id required" })),
                ))
            })?;
            // The session's own semantics before the ownership resolution:
            // a resolved-but-expired record answers `-31001` (re-create), a
            // named-but-unresolved one answers `-31000` with the session id
            // and the capability (issues #104/#48). The expired check reads
            // the already-resolved session the embedder supplied.
            let capability = self.recovery_capability(&request.method, &params);
            if let (Some(clock), Some(session)) = (&self.clock, ctx.session.as_ref()) {
                if session.is_expired(clock()) {
                    return Err(RpcError::new(
                        ERR_SESSION_EXPIRED,
                        Some(serde_json::json!({
                            "session_id": session_id,
                            "capability": capability,
                        })),
                    )
                    .into());
                }
            }
            // Use the embedder's already-resolved session when it supplied
            // one (its expiry is checked by the handler with the profile's
            // clock); only an absent context needs the store resolution,
            // which carries the rich not-found error.
            if ctx.session.is_none() {
                ctx.session = Some(
                    self.resolve_owned_session(&ctx, session_id)
                        .map_err(|error| session_recovery_error(error, session_id, &capability))?,
                );
            }
        } else if let Some(session_id) = session_id(&params) {
            // Session-exempt and unknown methods never turn an unowned record
            // into an authenticated context. Unknown methods still answer
            // `-32601`, independently of whether the identifier exists.
            if let Some(principal) = authenticated_principal(&ctx) {
                ctx.session = self
                    .store()
                    .map(|store| {
                        crate::session::owned_session(&*store, principal, session_id)
                            .map_err(|_| HandlerError::Rpc(RpcError::code(ERR_INTERNAL_ERROR)))
                    })
                    .transpose()?
                    .flatten();
            }
        }
        self.bind_sender(&mut ctx, &params)?;
        Ok(ctx)
    }

    /// Routes an inbound response to a pending [`Peer::call`].
    fn handle_response(&self, response: &Response) {
        let Some(id) = response.id.as_ref() else {
            return;
        };
        let Ok(mut pending) = self.pending.lock() else {
            return;
        };
        if let Some(sender) = pending.remove(id.get()) {
            let _ = sender.send(response.clone());
        }
    }

    /// Sends a JSON-RPC 2.0 notification (no response expected), stamped
    /// with the peer's session identity.
    pub fn notify(
        &self,
        _ctx: &RequestContext,
        method: &str,
        params: &impl serde::Serialize,
    ) -> Result<(), HandlerError> {
        let params = self.stamp(method, params)?;
        let request = crate::jsonrpc::new_notification(method, &params).map_err(internal)?;
        let data = serde_json::to_vec(&request).map_err(internal)?;
        self.write_outgoing(&data)
    }

    /// Sends a JSON-RPC 2.0 request and waits for the response.
    pub fn call(
        &self,
        _ctx: &RequestContext,
        method: &str,
        params: &impl serde::Serialize,
    ) -> DispatchResult {
        let id = self.new_request_id()?;
        let params = self.stamp(method, params)?;
        let request = crate::jsonrpc::new_request(Some(&id), method, &params).map_err(internal)?;
        let (sender, receiver) = mpsc::channel();
        {
            let Ok(mut pending) = self.pending.lock() else {
                return Err(HandlerError::Rpc(RpcError::code(ERR_INTERNAL_ERROR)));
            };
            pending.insert(id.clone(), sender);
        }
        let data = serde_json::to_vec(&request).map_err(internal)?;
        self.write_outgoing(&data)?;
        match receiver.recv() {
            Ok(response) => match response.result {
                Some(result) => Ok(Some(serde_json::from_str(result.get()).map_err(internal)?)),
                None => match response.error {
                    Some(error) => Err(HandlerError::Rpc(error)),
                    None => Ok(None),
                },
            },
            Err(_) => {
                if let Ok(mut pending) = self.pending.lock() {
                    pending.remove(&id);
                }
                Err(HandlerError::Rpc(RpcError::code(ERR_INTERNAL_ERROR)))
            }
        }
    }

    /// Writes to the transport, which the peer must have.
    fn write_outgoing(&self, data: &[u8]) -> Result<(), HandlerError> {
        let transport = self
            .transport
            .as_ref()
            .ok_or_else(|| HandlerError::Rpc(RpcError::code(ERR_INTERNAL_ERROR)))?;
        transport
            .write_message(data)
            .map_err(|_| HandlerError::Rpc(RpcError::code(ERR_INTERNAL_ERROR)))
    }

    /// A fresh request identifier: `req-` plus 128 entropy bits, base64url
    /// unpadded. go-wmp samples `crypto/rand`; the mirror takes its entropy
    /// from the builder.
    fn new_request_id(&self) -> Result<String, HandlerError> {
        let entropy = self
            .entropy
            .as_ref()
            .ok_or_else(|| HandlerError::Rpc(RpcError::code(ERR_INTERNAL_ERROR)))?;
        let mut bytes = [0u8; RESUMPTION_TOKEN_BYTES];
        if !entropy(&mut bytes) {
            return Err(HandlerError::Rpc(RpcError::code(ERR_INTERNAL_ERROR)));
        }
        let sixteen: Vec<u8> = bytes.iter().take(16).copied().collect();
        Ok(format!(
            "req-{}",
            crate::token::base64url_unpadded(&sixteen)
        ))
    }

    /// The peer's registry: the profiles, the middleware chain, and the
    /// routes of active flows. Read-only access for adapters that route
    /// sub-flow completions through the same machinery the dispatch does
    /// — the host bridge claims a child flow's route here so the child's
    /// `wmp.flow.complete`/`error` reaches its pending ask.
    pub fn registry(&self) -> &Arc<Registry> {
        &self.registry
    }

    /// Closes the peer and its underlying transport. Idempotent.
    pub fn close(&self) -> Result<(), HandlerError> {
        if self
            .closed
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
        {
            if let Some(transport) = &self.transport {
                transport
                    .close()
                    .map_err(|_| HandlerError::Rpc(RpcError::code(ERR_INTERNAL_ERROR)))?;
            }
        }
        Ok(())
    }

    /// The session a flow started by this request belongs to: the
    /// store-resolved one when there is one, else the one the request names,
    /// else the peer's own identity's.
    fn flow_session(&self, ctx: &RequestContext, named: &str) -> String {
        if let Some(session) = &ctx.session {
            return session.id.clone();
        }
        if !named.is_empty() {
            return named.to_owned();
        }
        self.identity
            .as_ref()
            .map_or_else(String::new, |id| id.session_id.clone())
    }

    /// The negotiated version of the session, or [`VERSION`] — the
    /// `version_for` the [`PeerContext`](crate::profile::PeerContext)
    /// implementation exposes.
    fn version_for_session(&self, session_id: &str) -> String {
        self.version_for(session_id)
    }

    /// Sends a JSON-RPC 2.0 notification with the params as a value — the
    /// `PeerContext` surface.
    fn notify_value(
        &self,
        ctx: &RequestContext,
        method: &str,
        params: &serde_json::Value,
    ) -> Result<(), HandlerError> {
        self.notify(ctx, method, params)
    }

    /// Sends a JSON-RPC 2.0 request with the params as a value and waits for
    /// the response — the `PeerContext` surface.
    fn call_value(
        &self,
        ctx: &RequestContext,
        method: &str,
        params: &serde_json::Value,
    ) -> crate::profile::DispatchResult {
        self.call(ctx, method, params)
    }

    /// The negotiated version of the session, or [`VERSION`].
    fn version_for(&self, session_id: &str) -> String {
        self.recorded_version(&self.version_key(session_id))
            .unwrap_or_else(|| VERSION.to_string())
    }

    fn version_key(&self, session_id: &str) -> String {
        if session_id.is_empty() {
            if let Some(identity) = &self.identity {
                return identity.session_id.clone();
            }
        }
        session_id.to_owned()
    }

    /// The version on record for a session: the store's, else the cache's.
    fn recorded_version(&self, key: &str) -> Option<String> {
        if let Some(version) = self.stored_version(key) {
            return Some(version);
        }
        self.versions.lock().ok()?.get(key).cloned()
    }

    /// The version recorded in the session store, if any.
    fn stored_version(&self, key: &str) -> Option<String> {
        if key.is_empty() {
            return None;
        }
        // A store failure reads as no recorded version: the negotiated one
        // serves, and the paths that need the store answer loudly anyway.
        let session = self.store()?.get(key).ok().flatten()?;
        let version = session.metadata.get(METADATA_KEY_VERSION)?.clone();
        (!version.is_empty()).then_some(version)
    }

    /// Remembers the version negotiated for a session, so messages of one
    /// session never carry the version negotiated for another. When the
    /// session store already holds the version nothing is cached: the store
    /// is authoritative and its expiry also ends the entry.
    fn record_version(&self, session_id: &str, version: &str) {
        if version.is_empty() {
            return;
        }
        let key = self.version_key(session_id);
        if self.stored_version(&key).is_some() {
            return;
        }
        if let Ok(mut versions) = self.versions.lock() {
            versions.insert(key, version.to_owned());
        }
    }

    /// Drops the cached version of a session that is gone. A close the
    /// handler refused (the session still exists) keeps its version.
    fn forget_version(&self, session_id: &str) {
        let key = self.version_key(session_id);
        if let Some(store) = self.store() {
            match store.get(&key) {
                // The session lives: keep the pinned version.
                Ok(Some(_)) => return,
                // Gone: forget.
                Ok(None) => {}
                // The store cannot say: keep the cached version — dropping
                // a live session's pinned negotiation on an unreadable
                // store is the worse wrong (the entry is re-checked on
                // every path that uses it).
                Err(_) => return,
            }
        }
        if let Ok(mut versions) = self.versions.lock() {
            versions.remove(&key);
        }
    }

    /// The requests that are not session-scoped, or that select their
    /// session or sessions by a method parameter (wmp-core §3.2,
    /// wmp-transport §4.5): a session-scoped request other than these
    /// names its session by the binding's carrier — this metadata member,
    /// and on HTTPS also the `Wmp-Session-Id` header or the `session_id`
    /// query parameter.
    fn session_exempt(method: &str) -> bool {
        matches!(
            method,
            METHOD_SESSION_CREATE
                | METHOD_SESSION_RESUME
                | crate::mls::METHOD_MESSAGE_FETCH
                | METHOD_RELAY_REGISTER
        )
    }

    /// Whether `method` is session-scoped and therefore needs the ownership
    /// invariant. Unknown methods are left to the ordinary `-32601` path.
    fn session_scoped(&self, method: &str) -> bool {
        if Self::session_exempt(method) {
            return false;
        }
        const CORE_SESSION_SCOPED: &[&str] = &[
            METHOD_SESSION_CLOSE,
            METHOD_SESSION_AUTHENTICATE,
            METHOD_MESSAGE_DELIVER,
            METHOD_MESSAGE_ACK,
            METHOD_MESSAGE_STATUS,
            METHOD_MESSAGE_POLL,
            METHOD_CAPABILITY_UPDATE,
            METHOD_CAPABILITY_LIST,
            METHOD_FLOW_START,
            METHOD_FLOW_PROGRESS,
            METHOD_FLOW_ACTION,
            METHOD_FLOW_COMPLETE,
            METHOD_FLOW_ERROR,
            METHOD_FLOW_CANCEL,
            METHOD_RESOLVE,
            METHOD_CREDENTIAL_NOTIFICATION,
        ];
        CORE_SESSION_SCOPED.contains(&method) || self.registry.lookup_method(method).is_some()
    }

    /// The capability a lost or expired session must re-negotiate for this
    /// request (issues #104/#48). A flow start takes it from the profile that
    /// owns the named flow type, just as the capability gate does; a profile
    /// method takes the profile's advertised capability.
    fn recovery_capability(&self, method: &str, params: &serde_json::Value) -> String {
        if method == METHOD_FLOW_START {
            if let Some(flow_type) = params.get("flow_type").and_then(serde_json::Value::as_str) {
                if let Some(profile) = self.registry.lookup_flow_handler(flow_type) {
                    return profile.required_capability(flow_type);
                }
            }
        }
        self.registry
            .lookup_method(method)
            .and_then(|profile| profile.capabilities().first().cloned())
            .unwrap_or_default()
    }

    /// Resolves one externally named session through the single ownership
    /// gate. An anonymous caller, a foreign session, an unknown identifier,
    /// and a peer without a store are deliberately indistinguishable.
    fn resolve_owned_session(
        &self,
        ctx: &RequestContext,
        session_id: &str,
    ) -> Result<Session, HandlerError> {
        let Some(principal) = authenticated_principal(ctx) else {
            return Err(RpcError::code(ERR_SESSION_NOT_FOUND).into());
        };
        let Some(store) = self.store() else {
            return Err(RpcError::code(ERR_SESSION_NOT_FOUND).into());
        };
        crate::session::owned_session(&*store, principal, session_id)
            .map_err(|_| HandlerError::Rpc(RpcError::code(ERR_INTERNAL_ERROR)))?
            .ok_or_else(|| HandlerError::Rpc(RpcError::code(ERR_SESSION_NOT_FOUND)))
    }

    /// Resolves every session selected by `wmp.message.fetch` (wmp-mls §5.4).
    /// A fetch may name its sessions only in `params.sessions`; the optional
    /// envelope id is honoured as well, and every selected record must be
    /// owned before the handler can observe any of them.
    fn resolve_fetch_sessions(
        &self,
        ctx: &RequestContext,
        params: &serde_json::Value,
    ) -> Result<Vec<Session>, HandlerError> {
        let mut ids = Vec::<String>::new();
        if let Some(id) = session_id(params) {
            ids.push(id.to_owned());
        }
        if let Some(value) = params.get("sessions") {
            let selected = value
                .as_array()
                .ok_or_else(|| HandlerError::Rpc(RpcError::code(ERR_INVALID_PARAMS)))?;
            for id in selected.iter().filter_map(serde_json::Value::as_str) {
                if !id.is_empty() && !ids.iter().any(|present| present == id) {
                    ids.push(id.to_owned());
                }
            }
        }
        if ids.is_empty() {
            return Err(RpcError::new(
                ERR_INVALID_PARAMS,
                Some(serde_json::json!({ "reason": "session id required" })),
            )
            .into());
        }
        ids.iter()
            .map(|id| self.resolve_owned_session(ctx, id))
            .collect()
    }

    /// Binds the context sender to the authenticated principal once at the
    /// peer boundary. The raw parameter remains available for wire handling,
    /// but authorization code must use `ctx.sender`, never that claim.
    fn bind_sender(
        &self,
        ctx: &mut RequestContext,
        params: &serde_json::Value,
    ) -> Result<(), HandlerError> {
        let Some(principal) = authenticated_principal(ctx) else {
            return Ok(());
        };
        let identifier = self.participant_identifier(principal);
        let claimed = params
            .pointer("/wmp/sender")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default();
        if !claimed.is_empty() && claimed != identifier {
            return Err(RpcError::code(ERR_NOT_AUTHORIZED).into());
        }
        ctx.sender = identifier;
        Ok(())
    }

    /// Rechecks the invariant after middleware, which may have replaced the
    /// parameter value. Routing subsequently uses the resolved `Session::id`,
    /// never the envelope string.
    fn require_session(
        &self,
        ctx: &RequestContext,
        method: &str,
        params: &serde_json::Value,
    ) -> Result<(), HandlerError> {
        if method == crate::mls::METHOD_MESSAGE_FETCH {
            if ctx.session_access == SessionAccess::External {
                let _ = self.resolve_fetch_sessions(ctx, params)?;
            }
            self.bind_sender(&mut ctx.clone(), params)?;
            return Ok(());
        }
        if !self.session_scoped(method) {
            self.bind_sender(&mut ctx.clone(), params)?;
            return Ok(());
        }
        let session_id = session_id(params).ok_or_else(|| {
            HandlerError::Rpc(RpcError::new(
                ERR_INVALID_PARAMS,
                Some(serde_json::json!({ "reason": "session id required" })),
            ))
        })?;
        if ctx.session_access == SessionAccess::External {
            // The session's own semantics, which the recovery path keys on
            // (issues #104/#48): a resolved-but-expired record answers
            // `-31001` (re-create), a named-but-unresolved one answers
            // `-31000` with the session id and the capability it would
            // re-negotiate. Ownership is enforced by the same resolution —
            // an anonymous caller, a foreign session, and an unknown id all
            // take this not-found path.
            let capability = self.recovery_capability(method, params);
            if let (Some(clock), Some(session)) = (&self.clock, ctx.session.as_ref()) {
                if session.is_expired(clock()) {
                    return Err(RpcError::new(
                        ERR_SESSION_EXPIRED,
                        Some(serde_json::json!({
                            "session_id": session_id,
                            "capability": capability,
                        })),
                    )
                    .into());
                }
            }
            // Use the embedder's already-resolved session when it supplied
            // one; only an absent context needs the store resolution (the
            // rich not-found error).
            let resolved = match ctx.session.as_ref() {
                Some(session) if session.id == session_id => session.clone(),
                _ => self
                    .resolve_owned_session(ctx, session_id)
                    .map_err(|error| session_recovery_error(error, session_id, &capability))?,
            };
            if ctx
                .session
                .as_ref()
                .is_none_or(|session| session.id != resolved.id)
            {
                return Err(session_not_found(session_id, &capability).into());
            }
        }
        self.bind_sender(&mut ctx.clone(), params)?;
        Ok(())
    }

    /// Enforces core §5.1's sender and recipients rules (spec #74) on an
    /// inbound `wmp.message.deliver`:
    ///
    /// - `wmp.sender`, when the deliver carries one (§3.2 makes it
    ///   OPTIONAL), MUST equal the participant identifier of the
    ///   authenticated principal the session is bound to (§8.7.1). A
    ///   deliver whose sender differs is refused with `-31002` and is
    ///   neither stored nor forwarded.
    /// - `to` holds participant identifiers, never session identifiers,
    ///   and each MUST name a participant of the session. One that does
    ///   not is refused with `-31008`, and no recipient receives the
    ///   message.
    ///
    /// The checks need the session record and the authenticated
    /// principal; a peer that cannot see the session, or a deliver that
    /// arrives unauthenticated, exposes neither, and the transport's
    /// own authentication posture (core §4.4) is what refuses those.
    fn check_deliver(
        &self,
        ctx: &RequestContext,
        ps: &MessageDeliverParams,
    ) -> Result<(), HandlerError> {
        let (Some(session), Some(principal)) = (
            ctx.session.as_ref(),
            ctx.principal.as_ref().filter(|p| p.is_authenticated()),
        ) else {
            return Ok(());
        };
        // §3.8.1 item 1 with §10.3: a deliver needs the `messaging`
        // capability negotiated for the session — the refusal of
        // §5.1's first arm, for every responder (the orchestrator option
        // intercepts it first when enabled).
        if !session.has_capability("messaging") {
            return Err(RpcError::new(
                ERR_CAPABILITY_NOT_SUPPORTED,
                Some(serde_json::json!({ "unsupported": "messaging" })),
            )
            .into());
        }
        // wmp-core §4.2.3 and §5.2: an encryption-required capability accepts
        // only the MLS envelope. Refuse before the observer, handler, queue,
        // or any other state sees plaintext or a contradictory envelope.
        if session.requires_encryption("messaging")
            && (!ps.wmp.encrypted
                || ps.wmp.epoch.is_none()
                || ps.ciphertext.is_empty()
                || ps.body.is_some())
        {
            return Err(RpcError::new(
                ERR_ENCRYPTION_REQUIRED,
                Some(serde_json::json!({ "capability": "messaging" })),
            )
            .into());
        }
        if !ps.wmp.sender.is_empty() && ps.wmp.sender != self.participant_identifier(principal) {
            return Err(RpcError::code(ERR_NOT_AUTHORIZED).into());
        }
        for to in &ps.to {
            if !session
                .participants
                .iter()
                .any(|participant| participant == to)
            {
                return Err(RpcError::code(ERR_PARTICIPANT_NOT_FOUND).into());
            }
        }
        Ok(())
    }

    /// The participant identifier the principal presents (core §7.4):
    /// its subject by default, [`PeerBuilder::principal_identifier`]'s
    /// mapping when one is set.
    fn participant_identifier(&self, principal: &Principal) -> String {
        match &self.principal_identifier {
            Some(identifier) => identifier(principal),
            None => principal.subject.clone(),
        }
    }

    /// Handles an inbound `wmp.message.*` for an orchestrator peer.
    /// Reports `handled` false when the option is off.
    fn intercept_message(&self, ctx: &RequestContext, method: &str) -> Result<bool, HandlerError> {
        let Some(orchestrator) = &self.orchestrator else {
            return Ok(false);
        };
        let refused = method == METHOD_MESSAGE_DELIVER && !ctx.is_notification;
        if let Some(observer) = &orchestrator.observer {
            observer.observe_inbound_message(ctx, method, refused);
        }
        if refused {
            return Err(self.orchestrator_deliver_refusal(ctx).into());
        }
        Ok(true)
    }

    /// The refusal a flow-orchestrating responder answers a
    /// `wmp.message.deliver` request with: it has no participant to
    /// deliver to (wmp-core §5.1). The session's negotiated capabilities
    /// pick the code (spec #29): `-31005` with `data`
    /// `{"unsupported": "messaging"}` when the session did not negotiate
    /// `messaging` (§3.8.1, §10.3), and `-31008` when it did and no
    /// recipient is there. The session is the one the request context
    /// resolved — a session the store has no record of negotiated
    /// nothing.
    fn orchestrator_deliver_refusal(&self, ctx: &RequestContext) -> RpcError {
        if ctx
            .session
            .as_ref()
            .is_some_and(|session| session.has_capability("messaging"))
        {
            return RpcError::code(ERR_PARTICIPANT_NOT_FOUND);
        }
        RpcError::new(
            ERR_CAPABILITY_NOT_SUPPORTED,
            Some(serde_json::json!({ "unsupported": "messaging" })),
        )
    }

    /// The dispatch table: one method at a time, mirroring go-wmp's
    /// `dispatchMethodInternal`.
    fn dispatch_method_internal(
        &self,
        ctx: &RequestContext,
        method: &str,
        params: &serde_json::Value,
    ) -> DispatchResult {
        macro_rules! params_of {
            ($t:ty) => {
                serde_json::from_value::<$t>(params.clone()).map_err(invalid_params)?
            };
        }
        // A session-scoped request names its session on every binding
        // (core §3.2, spec #80): one that names none is refused and not
        // run — the responder does not choose a session for it, not even
        // when the principal owns exactly one.
        self.require_session(ctx, method, params)?;
        macro_rules! value_of {
            ($result:expr) => {
                serde_json::to_value($result).map_err(internal)?
            };
        }
        match method {
            METHOD_SESSION_CREATE => {
                let ps: SessionCreateParams = params_of!(SessionCreateParams);
                Ok(Some(self.dispatch_session_create(ctx, &ps)?))
            }
            METHOD_SESSION_RESUME => {
                let ps: SessionResumeParams = params_of!(SessionResumeParams);
                Ok(Some(self.dispatch_session_resume(ctx, &ps)?))
            }
            METHOD_SESSION_CLOSE => {
                let ps: SessionCloseParams = params_of!(SessionCloseParams);
                self.close_session(ctx, &ps);
                Ok(None)
            }
            METHOD_SESSION_AUTHENTICATE => {
                let ps: SessionAuthenticateParams = params_of!(SessionAuthenticateParams);
                Ok(Some(value_of!(self
                    .handler
                    .session_authenticate(ctx, &ps)?)))
            }
            METHOD_MESSAGE_DELIVER => {
                let ps: MessageDeliverParams = params_of!(MessageDeliverParams);
                self.check_deliver(ctx, &ps)?;
                if self.intercept_message(ctx, METHOD_MESSAGE_DELIVER)? {
                    return Ok(None);
                }
                self.handler.message_deliver(ctx, &ps);
                Ok(None)
            }
            METHOD_MESSAGE_ACK => {
                let ps: MessageAckParams = params_of!(MessageAckParams);
                if self.intercept_message(ctx, METHOD_MESSAGE_ACK)? {
                    return Ok(None);
                }
                self.handler.message_ack(ctx, &ps);
                Ok(None)
            }
            METHOD_MESSAGE_STATUS => {
                let ps: MessageStatusParams = params_of!(MessageStatusParams);
                if self.intercept_message(ctx, METHOD_MESSAGE_STATUS)? {
                    return Ok(None);
                }
                self.handler.message_status(ctx, &ps);
                Ok(None)
            }
            METHOD_MESSAGE_POLL => {
                let ps: MessagePollParams = params_of!(MessagePollParams);
                Ok(Some(value_of!(self.handler.message_poll(ctx, &ps)?)))
            }
            METHOD_CAPABILITY_UPDATE => {
                let ps: CapabilityUpdateParams = params_of!(CapabilityUpdateParams);
                Ok(Some(value_of!(self.handler.capability_update(ctx, &ps)?)))
            }
            METHOD_CAPABILITY_LIST => {
                let ps: CapabilityListParams = params_of!(CapabilityListParams);
                Ok(Some(value_of!(self.handler.capability_list(ctx, &ps)?)))
            }
            METHOD_FLOW_START => {
                let ps: FlowStartParams = params_of!(FlowStartParams);
                self.dispatch_flow_start(ctx, &ps)
            }
            METHOD_FLOW_PROGRESS => {
                let ps: FlowProgressParams = params_of!(FlowProgressParams);
                let session_id = self.flow_session(ctx, &ps.wmp.session_id);
                let flow_id = ps.flow_id.clone();
                self.deliver_flow(
                    &flow_id,
                    &session_id,
                    DeferKind::Progress,
                    FlowMessage::Progress(ctx.clone(), ps),
                );
                Ok(None)
            }
            METHOD_FLOW_ACTION => {
                let ps: FlowActionParams = params_of!(FlowActionParams);
                self.dispatch_flow_action(ctx, &ps)
            }
            METHOD_FLOW_COMPLETE => {
                let ps: FlowCompleteParams = params_of!(FlowCompleteParams);
                let session_id = self.flow_session(ctx, &ps.wmp.session_id);
                let flow_id = ps.flow_id.clone();
                self.deliver_flow(
                    &flow_id,
                    &session_id,
                    DeferKind::Terminal,
                    FlowMessage::Complete(ctx.clone(), ps),
                );
                Ok(None)
            }
            METHOD_FLOW_ERROR => {
                let ps: FlowErrorParams = params_of!(FlowErrorParams);
                let session_id = self.flow_session(ctx, &ps.wmp.session_id);
                let flow_id = ps.flow_id.clone();
                self.deliver_flow(
                    &flow_id,
                    &session_id,
                    DeferKind::Terminal,
                    FlowMessage::Error(ctx.clone(), ps),
                );
                Ok(None)
            }
            METHOD_FLOW_CANCEL => {
                let ps: FlowCancelParams = params_of!(FlowCancelParams);
                self.dispatch_flow_cancel(ctx, &ps)
            }
            METHOD_RESOLVE => {
                let ps: ResolveParams = params_of!(ResolveParams);
                if let Some(resolver) = self.registry.lookup_resolver(&ps.r#type) {
                    return Ok(Some(value_of!(resolver.handle_resolve(ctx, &ps)?)));
                }
                Ok(Some(value_of!(self.handler.resolve(ctx, &ps)?)))
            }
            METHOD_CREDENTIAL_NOTIFICATION => {
                let ps: CredentialNotificationParams = params_of!(CredentialNotificationParams);
                if let Err(err) = validate_credential_notification(&ps) {
                    // A real request gets the fast, synchronous rejection
                    // this validation exists for. A notification can never
                    // receive it back, so returning here would silently drop
                    // the message instead of giving the handler a chance to
                    // see it at all.
                    if !ctx.is_notification {
                        return Err(err.into());
                    }
                }
                self.handler.credential_notification(ctx, &ps);
                Ok(None)
            }
            other => {
                if let Some(handler) = self.registry.lookup_method(other) {
                    return handler.handle_method(ctx, other, params);
                }
                Err(HandlerError::Rpc(RpcError::code(ERR_METHOD_NOT_FOUND)))
            }
        }
    }

    /// Negotiates the version, calls the handler, runs the create hooks and
    /// only then commits the negotiated version for the session.
    fn dispatch_session_create(
        &self,
        ctx: &RequestContext,
        ps: &SessionCreateParams,
    ) -> Result<serde_json::Value, HandlerError> {
        let selected = negotiate_version(
            offered_version(&ps.wmp.version)?,
            self.handler.supported_versions(),
        )?;
        let mut result = self.handler.session_create(ctx, ps)?;
        if result.wmp.version.is_empty() {
            result.wmp.version = selected.to_string();
        }
        if self.store().is_some() && !result.wmp.session_id.is_empty() {
            self.run_create_hooks(ctx, ps, &mut result)?;
        }
        self.record_version(&result.wmp.session_id, &result.wmp.version);
        serde_json::to_value(result).map_err(internal)
    }

    /// Runs the registered session-create hooks on the stored or a fresh
    /// session, persisting what the hooks produced and answering the client
    /// with exactly that.
    fn run_create_hooks(
        &self,
        ctx: &RequestContext,
        ps: &SessionCreateParams,
        result: &mut SessionCreateResult,
    ) -> Result<(), HandlerError> {
        let Some(store) = self.store() else {
            return Ok(());
        };
        // A handler that owns the session lifecycle (the session service)
        // has already stored the session with its owner and token expiry;
        // never replace that record with a bare copy. A store that cannot
        // answer is not an empty store: the hooks must not run against a
        // record whose existence is unknown (#228).
        let existing = match store.get(&result.wmp.session_id) {
            Ok(existing) => existing,
            Err(_) => return Err(RpcError::code(ERR_INTERNAL_ERROR).into()),
        };
        if self.handler.session_store().is_some() && existing.is_none() {
            // The handler persists its own sessions and the record is gone
            // (it expired and was swept meanwhile). Recreating a bare copy
            // would lose owner and expiry.
            return Err(RpcError::code(ERR_SESSION_EXPIRED).into());
        }
        let mut session = match &existing {
            Some(session) => session.clone(),
            None => Session {
                id: result.wmp.session_id.clone(),
                participants: ps.participants.clone(),
                capabilities: result.capabilities.clone(),
                security: result.security.clone(),
                resumption_token: result.resumption_token.clone(),
                metadata: [(METADATA_KEY_VERSION.to_owned(), result.wmp.version.clone())]
                    .into_iter()
                    .collect(),
                ..Session::default()
            },
        };
        self.registry
            .run_session_create_hooks(ctx, &mut session, ps)?;
        let write = match existing {
            Some(_) => update_if_present(&store, session.clone()),
            None => store.create(session.clone()),
        };
        match write {
            Ok(()) => {}
            Err(StoreError::NoSuchSession) => {
                // The session was removed (expired and swept) while the
                // hooks ran: writing it back would resurrect it.
                return Err(RpcError::code(ERR_SESSION_EXPIRED).into());
            }
            Err(_) => {
                // The hook's changes (or the record itself) were not
                // persisted and the client would hold a session the server
                // cannot honour.
                let _ = store.delete(&session.id);
                return Err(RpcError::code(ERR_INTERNAL_ERROR).into());
            }
        }
        // What was persisted is what the client is told.
        result.capabilities = session.capabilities.clone();
        result.security = session.security.clone();
        result.resumption_token = session.resumption_token.clone();
        Ok(())
    }

    /// Negotiates the version, calls the handler, runs the resume hooks and
    /// commits the version only for a successful resume.
    fn dispatch_session_resume(
        &self,
        ctx: &RequestContext,
        ps: &SessionResumeParams,
    ) -> Result<serde_json::Value, HandlerError> {
        let offered = offered_version(&ps.wmp.version)?;
        let selected = negotiate_version(offered, self.handler.supported_versions())?;
        let mut result = self.handler.session_resume(ctx, ps)?;
        if !result.resumed {
            if result.wmp.version.is_empty() {
                result.wmp.version = selected.to_string();
            }
            return serde_json::to_value(result).map_err(internal);
        }
        if result.wmp.version.is_empty() {
            // A session keeps the version negotiated at create (core
            // §2.2.3). Checked only after the handler authorised the
            // resume, so a version error cannot reveal that a session
            // exists.
            result.wmp.version = self
                .resume_version(&ps.session_id, offered, selected)?
                .to_string();
        }
        self.run_resume_hooks(ctx, ps)?;
        self.record_version(&ps.session_id, &result.wmp.version);
        serde_json::to_value(result).map_err(internal)
    }

    /// The resume hooks on a private copy of the session. Without a session
    /// to show them, the resume is refused: resume authorisation must not
    /// be bypassed. The token has already been rotated, so a rejecting hook
    /// ends this session's resumability (core §4.5.4).
    fn run_resume_hooks(
        &self,
        ctx: &RequestContext,
        ps: &SessionResumeParams,
    ) -> Result<(), HandlerError> {
        if !self.registry.has_resumers() {
            return Ok(());
        }
        // Both a missing record and a store failure answer `-32603`:
        // resume authorisation must not be bypassed, and a store outage is
        // never a resume the hooks skip quietly (#228).
        let session = self
            .store()
            .and_then(|store| store.get(&ps.session_id).ok())
            .flatten()
            .ok_or_else(|| HandlerError::Rpc(RpcError::code(ERR_INTERNAL_ERROR)))?;
        self.registry.run_session_resumers(ctx, &session, ps)
    }

    /// The version for a resume whose handler named none: the session's
    /// recorded one if the client still offers at least that, else the
    /// freshly negotiated one.
    fn resume_version(
        &self,
        session_id: &str,
        offered: Version,
        negotiated: Version,
    ) -> Result<Version, HandlerError> {
        let Some(recorded) = self.recorded_version(&self.version_key(session_id)) else {
            return Ok(negotiated);
        };
        // The recorded version must still be supported; never advertise one
        // that is not.
        let supported = self.handler.supported_versions();
        match recorded.parse() {
            Ok(pinned) if supported.contains(&pinned) => Ok(negotiate_version(offered, &[pinned])?),
            Ok(_) | Err(VersionError) => Err(version_not_supported(supported).into()),
        }
    }

    /// Adds the session identity to the `wmp` object of outbound params.
    /// Params that are not a JSON object are returned as is.
    fn stamp(
        &self,
        method: &str,
        params: &impl serde::Serialize,
    ) -> Result<serde_json::Value, HandlerError> {
        let Some(identity) = &self.identity else {
            return serde_json::to_value(params).map_err(internal);
        };
        let mut value = serde_json::to_value(params).map_err(internal)?;
        let Some(obj) = value.as_object_mut() else {
            return Ok(value);
        };
        let mut meta = obj
            .get("wmp")
            .and_then(|v| v.as_object())
            .cloned()
            .unwrap_or_default();
        // Patch only missing or empty members; everything else the caller
        // put in the envelope stays as it is.
        let mut session_id = string_member(&meta, "session_id");
        if session_id.is_empty() && method == METHOD_SESSION_RESUME {
            // A resume names its target session at the top level, not in
            // wmp.
            session_id = obj
                .get("session_id")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_owned();
        }
        if session_id.is_empty() {
            session_id = identity.session_id.clone();
        }
        fill_member(&mut meta, "session_id", &session_id)?;
        fill_member(&mut meta, "version", &self.version_for(&session_id))?;
        fill_member(&mut meta, "sender", &identity.sender)?;
        obj.insert("wmp".to_owned(), serde_json::Value::Object(meta));
        Ok(value)
    }

    // --- Flow dispatch ---

    /// Reserves the `flow_id` of a `wmp.flow.start` in the start's session
    /// (wmp-core §6.2). The peer's own dispatch reserves each start this
    /// way before a profile or the handler runs it. An adapter that runs a
    /// start outside this dispatch calls `reserve_flow_start` before the
    /// start. A start reserved here ends with [`Peer::finish_flow_start`].
    ///
    /// The session is the request's resolved session, else the one the
    /// start names, else the peer's own.
    ///
    /// # Errors
    ///
    /// - `-31006` with `data` `{"reason": "flow_id_in_use", "retryable":
    ///   false}` when the session already used the `flow_id`, live or
    ///   ended. A `flow_id` held by another running start, or by another
    ///   session's route, answers the same.
    /// - `-32603` when the registry's lock is poisoned.
    pub fn reserve_flow_start(
        &self,
        ctx: &RequestContext,
        ps: &FlowStartParams,
    ) -> Result<FlowStartReservation, HandlerError> {
        let session = self.flow_session(ctx, &ps.wmp.session_id);
        self.reserve_start(ps, &session, start_identity(ps))
    }

    /// [`Peer::reserve_flow_start`] for the start with the identity
    /// `start_id`, in `session`.
    fn reserve_start(
        &self,
        ps: &FlowStartParams,
        session: &str,
        start_id: [u8; 32],
    ) -> Result<FlowStartReservation, HandlerError> {
        // A flow_id that is routed (a claim for a sub-flow of this peer, or
        // a flow still running) or being started is not available to the
        // remote peer's start. Reserving it before the handler runs keeps a
        // claim made meanwhile from being overwritten.
        match self.registry.begin_start(&ps.flow_id, session, start_id)? {
            StartOutcome::Refused => {
                // The flow_id was already used in the session, live or
                // ended (wmp-core 6.1, spec #83): the existing flow is
                // untouched.
                Err(RpcError::flow_id_in_use().into())
            }
            StartOutcome::Duplicate => {
                // The same start again (a re-issue after a resume): the flow
                // exists, and a second worker is not launched.
                Ok(FlowStartReservation::Duplicate(serde_json::json!({
                    "wmp": {
                        "version": self.version_for(session),
                        "session_id": session,
                    },
                    "flow_id": ps.flow_id,
                    "flow_type": ps.flow_type,
                })))
            }
            StartOutcome::Reserved => Ok(FlowStartReservation::Reserved),
        }
    }

    /// Reserves `flow_id` in `session_id` for a flow that moves into that
    /// session. The moved flow then holds the id there, as a started flow
    /// does (wmp-core §6.2). The rule of [`Peer::reserve_flow_start`]
    /// applies. A reservation made here ends with
    /// [`Peer::finish_flow_start`].
    ///
    /// `Ok(false)` when the session already used the `flow_id`, live or
    /// ended. A `flow_id` held by another running start, or by another
    /// session's route, answers the same.
    ///
    /// # Errors
    ///
    /// `-32603` when the registry's lock is poisoned.
    pub fn reserve_flow_move(&self, session_id: &str, flow_id: &str) -> Result<bool, HandlerError> {
        self.registry.begin_move(flow_id, session_id)
    }

    /// Ends a reservation of [`Peer::reserve_flow_start`] or
    /// [`Peer::reserve_flow_move`], once its start or its move has returned.
    ///
    /// - A reservation whose flow now exists under the id (`created`) keeps
    ///   the `flow_id` in the session for good. The messages held for the
    ///   flow meanwhile apply now, in arrival order.
    /// - A reservation without such a flow returns its `flow_id` to the
    ///   session, and the held messages are dropped. A retry with the same
    ///   `flow_id` then runs.
    ///
    /// # Errors
    ///
    /// `-32603` when the registry's lock is poisoned, or when no start of
    /// `flow_id` is reserved.
    pub fn finish_flow_start(&self, flow_id: &str, created: bool) -> Result<(), HandlerError> {
        if !created {
            return self.registry.discard_start(flow_id);
        }
        loop {
            let (ops, done) = self.registry.take_deferred(flow_id)?;
            if done {
                return Ok(());
            }
            for op in ops {
                op();
            }
        }
    }

    /// Routes a `wmp.flow.start` to the profile that owns its flow type, or
    /// to the handler.
    fn dispatch_flow_start(&self, ctx: &RequestContext, ps: &FlowStartParams) -> DispatchResult {
        let session = self.flow_session(ctx, &ps.wmp.session_id);
        let start_id = start_identity(ps);
        if let FlowStartReservation::Duplicate(ack) = self.reserve_start(ps, &session, start_id)? {
            return Ok(Some(ack));
        }
        let handler = match self.registry.lookup_flow_handler(&ps.flow_type) {
            Some(handler) => handler,
            None => {
                return match self.handler.flow_start(ctx, ps) {
                    Err(err) if is_method_not_found(&err) => {
                        // Nobody here implements this flow type: that is an
                        // unsupported capability (core §10.3), not an
                        // unknown method.
                        self.finish_flow_start(&ps.flow_id, false)?;
                        Err(new_unsupported_error(&ps.flow_type, None).into())
                    }
                    Ok(result) => {
                        self.finish_flow_start(&ps.flow_id, true)?;
                        Ok(Some(serde_json::to_value(result).map_err(internal)?))
                    }
                    Err(err) => {
                        self.finish_flow_start(&ps.flow_id, false)?;
                        Err(err)
                    }
                };
            }
        };
        // Core §10.3: a flow type whose capability was not negotiated is
        // refused with -31005 before the profile sees it.
        //
        // #48: a start whose session no longer RESOLVES is not that
        // refusal. The store holds no such session — an engine restart
        // lost the in-memory store, or the session expired — and the
        // answer must carry the session's own semantics, -31000 Session
        // not found, the same code every session-bound method answers:
        // the client's session recovery (both SDKs' WmpSession)
        // re-creates the session and retries on exactly that answer,
        // while -31005 sends the investigation into capability
        // negotiation and bricks the wallet until a full app restart
        // (gdc 2026-11-17: a routine engine restart, every connected
        // wallet answered "Capability not supported" within 110ms).
        // A start that names no session at all keeps the fail-closed
        // -31005: nothing counts as negotiated there (core §10.3), and
        // the client lost no session it could re-create.
        let need = handler.required_capability(&ps.flow_type);
        if !need.is_empty() {
            match ctx.session.as_ref() {
                Some(session) => {
                    // #48: an expired session record is not a live one — a
                    // start naming one answers the session's own semantics
                    // (`-31001` Session expired), the same answer the
                    // clients' session-loss recovery keys on, instead of
                    // running the flow (and its asks) against a dead
                    // record. Only when a clock is set; without one the
                    // gate keeps the pre-check behaviour.
                    if let Some(clock) = &self.clock {
                        if session.is_expired(clock()) {
                            self.finish_flow_start(&ps.flow_id, false)?;
                            return Err(HandlerError::Rpc(RpcError::new(
                                ERR_SESSION_EXPIRED,
                                Some(serde_json::json!({
                                    "session_id": ps.wmp.session_id,
                                    "capability": need,
                                })),
                            )));
                        }
                    }
                    if !session.has_capability(&need) {
                        // A live session that did not negotiate the capability:
                        // the genuine refusal.
                        self.finish_flow_start(&ps.flow_id, false)?;
                        return Err(new_unsupported_error(
                            &ps.flow_type,
                            Some(serde_json::json!({ "capability": need })),
                        )
                        .into());
                    }
                }
                None if !ps.wmp.session_id.is_empty() => {
                    // The session the start named is gone from the store:
                    // the session's own semantics, so the client's
                    // self-heal can trigger.
                    self.finish_flow_start(&ps.flow_id, false)?;
                    return Err(HandlerError::Rpc(RpcError::new(
                        ERR_SESSION_NOT_FOUND,
                        Some(serde_json::json!({
                            "session_id": ps.wmp.session_id,
                            "capability": need,
                        })),
                    )));
                }
                None => {
                    // No session named (the peer's own start): the
                    // fail-closed refusal, unchanged.
                    self.finish_flow_start(&ps.flow_id, false)?;
                    return Err(new_unsupported_error(
                        &ps.flow_type,
                        Some(serde_json::json!({ "capability": need })),
                    )
                    .into());
                }
            }
        }
        // Route the flow's messages before its worker can run, under a
        // generation of its own: a worker that finishes first releases
        // exactly this route, and messages that arrive while the start runs
        // are held until it returns.
        let Some((gen, replaced)) =
            self.registry
                .route(&ps.flow_id, &session, handler.clone(), start_id)
        else {
            self.finish_flow_start(&ps.flow_id, false)?;
            return Err(HandlerError::Rpc(RpcError::code(ERR_INTERNAL_ERROR)));
        };
        // The route handle the profile's start receives: the generation and
        // the functions that end exactly this route.
        let (release_flow, release_gen) = (ps.flow_id.clone(), gen);
        let release_registry = self.registry.clone();
        let release: Arc<dyn Fn() + Send + Sync> =
            Arc::new(move || release_registry.release(&release_flow, release_gen));
        let (terminal_flow, terminal_gen) = (ps.flow_id.clone(), gen);
        let terminal_registry = self.registry.clone();
        let terminal: Arc<dyn Fn() + Send + Sync> =
            Arc::new(move || terminal_registry.mark_terminal(&terminal_flow, terminal_gen));
        let route_ctx = RequestContext {
            flow_gen: Some(gen),
            flow_route: Some(crate::context::FlowRouteHandle {
                gen,
                release,
                terminal,
            }),
            ..ctx.clone()
        };
        match handler.start_flow(&route_ctx, ps) {
            Ok(result) => {
                self.finish_flow_start(&ps.flow_id, true)?;
                Ok(Some(serde_json::to_value(result).map_err(internal)?))
            }
            Err(err) => {
                // The flow did not start: its route goes, and the one it was
                // to replace (an ordinary handler's earlier flow) is routed
                // again.
                self.registry.abandon_route(&ps.flow_id, gen, replaced);
                self.finish_flow_start(&ps.flow_id, false)?;
                Err(err)
            }
        }
    }

    /// Hands a progress, completion or error message to the route of its
    /// flow: now, or after the flow's start has returned when that is still
    /// running (held within the registry's limits). A message for a flow no
    /// route exists for goes to the handler, as does one that was held for
    /// a start that published no route. A message from another session than
    /// the flow's is dropped.
    fn deliver_flow(&self, flow_id: &str, session: &str, kind: DeferKind, msg: FlowMessage) {
        if let Some(start_session) = self.registry.starting_session(flow_id) {
            if !start_session.is_empty() && start_session != session {
                return;
            }
            let registry = self.registry.clone();
            let handler = self.handler.clone();
            let flow_id_arg = flow_id.to_owned();
            let session = session.to_owned();
            let msg = msg.clone();
            let op = move || deliver_once(&registry, &handler, &flow_id_arg, &session, &msg);
            if self
                .registry
                .defer_while_starting(flow_id, kind, Box::new(op))
            {
                return;
            }
        }
        deliver_once(&self.registry, &self.handler, flow_id, session, &msg);
    }

    /// Routes a `wmp.flow.action` to its flow.
    fn dispatch_flow_action(&self, ctx: &RequestContext, ps: &FlowActionParams) -> DispatchResult {
        let session_id = self.flow_session(ctx, &ps.wmp.session_id);
        match self.registry.lookup_flow(&ps.flow_id) {
            None => {
                // A flow whose start is running and has published no route
                // cannot take the action yet: refused, for the starting
                // session only, to be repeated.
                if let Some(start_session) = self.registry.starting_session(&ps.flow_id) {
                    if !start_session.is_empty() && start_session != session_id {
                        return Err(RpcError::code(ERR_NOT_AUTHORIZED).into());
                    }
                    return Err(RpcError::new(
                        ERR_FLOW_ERROR,
                        Some(serde_json::json!({ "reason": "flow is still starting" })),
                    )
                    .into());
                }
                let result = self.handler.flow_action(ctx, ps)?;
                Ok(Some(serde_json::to_value(result).map_err(internal)?))
            }
            Some(entry) => {
                if !entry.session.is_empty() && entry.session != session_id {
                    return Err(RpcError::code(ERR_NOT_AUTHORIZED).into());
                }
                // A route that is published (its start is running) is
                // dispatched to at once: a worker that asked for an action
                // before the start returned must get it, and waiting for the
                // start would deadlock a start that itself waits for the
                // action.
                if let Some(current) = self.registry.acquire(&ps.flow_id, entry.gen) {
                    let gen_ctx = RequestContext {
                        flow_gen: Some(entry.gen),
                        ..ctx.clone()
                    };
                    let result = current.handler.handle_action(&gen_ctx, ps);
                    self.registry.done(&ps.flow_id, entry.gen);
                    return Ok(Some(
                        serde_json::to_value(result.map_err(internal)?).map_err(internal)?,
                    ));
                }
                let result = self.handler.flow_action(ctx, ps)?;
                Ok(Some(serde_json::to_value(result).map_err(internal)?))
            }
        }
    }

    /// Routes a `wmp.flow.cancel` to its flow.
    fn dispatch_flow_cancel(&self, ctx: &RequestContext, ps: &FlowCancelParams) -> DispatchResult {
        let session_id = self.flow_session(ctx, &ps.wmp.session_id);
        let entry = self.registry.lookup_flow(&ps.flow_id);
        let starting = self.registry.starting_session(&ps.flow_id);
        if let Some(entry) = &entry {
            if !entry.session.is_empty() && entry.session != session_id {
                return Err(RpcError::code(ERR_NOT_AUTHORIZED).into());
            }
        }
        if entry.is_none() {
            if let Some(start_session) = &starting {
                if !start_session.is_empty() && *start_session != session_id {
                    return Err(RpcError::code(ERR_NOT_AUTHORIZED).into());
                }
            }
        }
        let cancelled = serde_json::json!({
            "wmp": {
                "version": self.version_for(&session_id),
                "session_id": session_id,
            },
            "flow_id": ps.flow_id,
            "status": "cancelled",
        });
        if starting.is_some() {
            // A cancel of a flow whose start is running is applied the
            // moment the flow exists, but only when it can then be honoured:
            // the route is published and its handler stops flows. Anything
            // else is refused, not acknowledged.
            if let Some(entry) = &entry {
                if entry.handler.is_flow_canceller() {
                    let registry = self.registry.clone();
                    let ps = ps.clone();
                    let flow_id = ps.flow_id.clone();
                    let entry = entry.clone();
                    let ctx = ctx.clone();
                    let op = move || {
                        let _ = apply_cancel(&registry, &ctx, &entry, &ps);
                    };
                    if self
                        .registry
                        .defer_while_starting(&flow_id, DeferKind::Cancel, Box::new(op))
                    {
                        return Ok(Some(cancelled));
                    }
                }
            }
            return Err(RpcError::new(
                ERR_FLOW_ERROR,
                Some(serde_json::json!({ "reason": "flow is still starting" })),
            )
            .into());
        }
        let Some(entry) = entry else {
            let result = self.handler.flow_cancel(ctx, ps)?;
            return Ok(Some(serde_json::to_value(result).map_err(internal)?));
        };
        let stopped = apply_cancel(&self.registry, ctx, &entry, ps);
        match stopped {
            Ok(true) => Ok(Some(cancelled)),
            Ok(false) if entry.managed || entry.claimed => {
                let result = self.handler.flow_cancel(ctx, ps)?;
                Ok(Some(serde_json::to_value(result).map_err(internal)?))
            }
            Ok(false) => {
                // An ordinary handler's flow that has no canceller: the
                // handler answers, and the route goes only if it accepted.
                let result = self.handler.flow_cancel(ctx, ps)?;
                self.registry.release(&ps.flow_id, entry.gen);
                Ok(Some(serde_json::to_value(result).map_err(internal)?))
            }
            Err(err) => Err(err),
        }
    }

    /// Closes the session the request names through the handler. The close
    /// is a notification (core §4.3), so its one success report is the
    /// session gone from the store. The handler refuses a close by a
    /// principal that does not own the session (wmp-core §8.7.1), and a
    /// refused close leaves the session's state alone:
    ///
    /// - the session-close hooks run only after a close that removed the
    ///   session, on the session as the store held it before the close;
    /// - the session's flow ids go once the store holds no such session
    ///   (core 6.1: an id is scoped to its session).
    ///
    /// A store failure runs no hooks and the record stays: the close is
    /// answered by the store's own state, which the next read reports. A
    /// peer without a store holds no session record, so its close forgets
    /// the flow ids alone.
    ///
    /// The peer's own dispatch closes each session this way. An adapter
    /// that runs a close without this dispatch calls it.
    pub fn close_session(&self, ctx: &RequestContext, ps: &SessionCloseParams) {
        let id = &ps.wmp.session_id;
        // The peer and the in-process adapter both pass the resolved
        // session. Never run cleanup on a different envelope's record.
        let closing = ctx.session.as_ref();
        if closing.is_some_and(|session| session.id != *id) {
            return;
        }
        if ctx.session_access == SessionAccess::External {
            let Some(principal) = authenticated_principal(ctx) else {
                return;
            };
            if !closing.is_some_and(|session| session.owned_by(&principal.key())) {
                return;
            }
        }
        self.handler.session_close(ctx, ps);
        if let Some(store) = self.store() {
            if !matches!(store.get(id), Ok(None)) {
                return;
            }
            if let Some(session) = closing {
                self.registry.run_session_close_hooks(ctx, session, ps);
            }
        }
        self.forget_version(id);
        self.registry.forget_flows(id);
    }

    /// Resolves a WMP identifier to an endpoint using the registered
    /// identifier resolvers, tried in registration order; the first `Some`
    /// result wins. `Ok(None)` when no resolver can handle the identifier —
    /// the caller falls back to well-known configuration or session
    /// parameters.
    pub fn resolve_identifier(
        &self,
        ctx: &RequestContext,
        identifier: &str,
    ) -> Result<Option<crate::profile::DiscoveredEndpoint>, HandlerError> {
        self.registry.resolve_identifier(ctx, identifier)
    }
}

impl crate::profile::FlowRouter for Peer {
    fn claim_flow(
        &self,
        flow_id: &str,
        session_id: &str,
        handler: Arc<dyn Profile>,
    ) -> Option<crate::profile::Claim> {
        self.registry.claim_flow(flow_id, session_id, handler)
    }
}

impl crate::profile::PeerContext for Peer {
    fn notify(
        &self,
        ctx: &RequestContext,
        method: &str,
        params: &serde_json::Value,
    ) -> Result<(), HandlerError> {
        self.notify_value(ctx, method, params)
    }

    fn call(
        &self,
        ctx: &RequestContext,
        method: &str,
        params: &serde_json::Value,
    ) -> crate::profile::DispatchResult {
        self.call_value(ctx, method, params)
    }

    fn session(&self, id: &str) -> Option<Session> {
        // The profile context's lookup degrades a store failure to
        // "not held": the request path has already passed the store's
        // fail-closed gates (enrichment), and a profile that cannot see
        // its session refuses the flow loudly.
        Peer::session(self, id).ok().flatten()
    }

    fn version_for(&self, session_id: &str) -> String {
        self.version_for_session(session_id)
    }

    fn default_session_id(&self) -> String {
        self.identity
            .as_ref()
            .map_or_else(String::new, |id| id.session_id.clone())
    }

    fn claim_flow_route(
        &self,
        flow_id: &str,
        session_id: &str,
        handler: Arc<dyn Profile>,
    ) -> Option<crate::profile::Claim> {
        self.registry.claim_flow(flow_id, session_id, handler)
    }

    fn entropy(&self) -> Option<crate::sessionservice::EntropyFn> {
        self.entropy.clone()
    }
}

/// One delivery through a route: acquire, deliver, done — the mirror of
/// go-wmp's `viaRoute`.
fn deliver_once(
    registry: &Arc<Registry>,
    handler: &Arc<dyn Handler>,
    flow_id: &str,
    session: &str,
    msg: &FlowMessage,
) {
    match registry.lookup_flow(flow_id) {
        Some(entry) => {
            if entry.session.is_empty() || entry.session == session {
                if let Some(current) = registry.acquire(flow_id, entry.gen) {
                    deliver_to_profile(registry, &current, &msg.with_gen(entry.gen));
                    registry.done(flow_id, entry.gen);
                }
            }
            // A message from another session than the flow's is dropped.
        }
        None => deliver_to_handler(handler, msg),
    }
}

/// Applies a cancel to the authorized route `entry`, and reports whether it
/// stopped the flow, or the error that says it cannot (already terminal).
/// Only the route's own generation is acted on: if that flow has ended and
/// the id was reused, the cancel is not applied to the replacement.
fn apply_cancel(
    registry: &Arc<Registry>,
    ctx: &RequestContext,
    entry: &crate::registry::FlowEntry,
    ps: &FlowCancelParams,
) -> Result<bool, HandlerError> {
    let Some(current) = registry.acquire(&entry.flow_id, entry.gen) else {
        return Ok(false);
    };
    let gen_ctx = RequestContext {
        flow_gen: Some(entry.gen),
        ..ctx.clone()
    };
    let result = current.handler.handle_cancel(&gen_ctx, ps);
    registry.done(&entry.flow_id, entry.gen);
    let stopped = matches!(result, Ok(true));
    // The route of an ordinary handler's flow ends only once the handler
    // stopped it; one that refused keeps it.
    if stopped && !current.managed {
        registry.release(&entry.flow_id, entry.gen);
    }
    result
}

fn deliver_to_profile(
    registry: &Arc<Registry>,
    entry: &crate::registry::FlowEntry,
    msg: &FlowMessage,
) {
    let end_route = |entry: &crate::registry::FlowEntry| {
        // The route of an ordinary handler's flow ends with its terminal
        // notification; a claim's claimant and a route-managing handler end
        // their own.
        if !entry.claimed && !entry.managed {
            registry.release(&entry.flow_id, entry.gen);
        }
    };
    match msg {
        FlowMessage::Progress(ctx, ps) => entry.handler.handle_progress(ctx, ps),
        FlowMessage::Complete(ctx, ps) => {
            entry.handler.handle_complete(ctx, ps);
            end_route(entry);
        }
        FlowMessage::Error(ctx, ps) => {
            entry.handler.handle_error(ctx, ps);
            end_route(entry);
        }
    }
}

fn deliver_to_handler(handler: &Arc<dyn Handler>, msg: &FlowMessage) {
    match msg {
        FlowMessage::Progress(ctx, ps) => handler.flow_progress(ctx, ps),
        FlowMessage::Complete(ctx, ps) => handler.flow_complete(ctx, ps),
        FlowMessage::Error(ctx, ps) => handler.flow_error(ctx, ps),
    }
}

/// The flow messages routed to a handler, with the context they arrived in.
#[derive(Clone)]
enum FlowMessage {
    /// A `wmp.flow.progress`.
    Progress(RequestContext, FlowProgressParams),
    /// A `wmp.flow.complete`.
    Complete(RequestContext, FlowCompleteParams),
    /// A `wmp.flow.error`.
    Error(RequestContext, FlowErrorParams),
}

/// Adds the recovery data only to a genuine session-not-found refusal.
/// A store failure keeps its `-32603` internal error: wmp-core §3.8 and
/// §4.5.4 forbid turning an outage into the response that makes a client
/// discard a live session (#228).
fn session_recovery_error(error: HandlerError, session_id: &str, capability: &str) -> HandlerError {
    match error {
        HandlerError::Rpc(rpc) if rpc.code == ERR_SESSION_NOT_FOUND => {
            session_not_found(session_id, capability).into()
        }
        other => other,
    }
}

/// The session-not-found refusal, carrying the session id and the
/// capability the recovery path re-negotiates (issues #104/#48).
fn session_not_found(session_id: &str, capability: &str) -> RpcError {
    RpcError::new(
        ERR_SESSION_NOT_FOUND,
        Some(serde_json::json!({
            "session_id": session_id,
            "capability": capability,
        })),
    )
}

impl FlowMessage {
    /// The message with the route's generation set on its context.
    fn with_gen(&self, gen: u64) -> FlowMessage {
        match self {
            Self::Progress(ctx, ps) => Self::Progress(
                RequestContext {
                    flow_gen: Some(gen),
                    ..ctx.clone()
                },
                ps.clone(),
            ),
            Self::Complete(ctx, ps) => Self::Complete(
                RequestContext {
                    flow_gen: Some(gen),
                    ..ctx.clone()
                },
                ps.clone(),
            ),
            Self::Error(ctx, ps) => Self::Error(
                RequestContext {
                    flow_gen: Some(gen),
                    ..ctx.clone()
                },
                ps.clone(),
            ),
        }
    }
}

/// The non-empty session identifier carried by the envelope.
fn session_id(params: &serde_json::Value) -> Option<&str> {
    params
        .pointer("/wmp/session_id")
        .and_then(serde_json::Value::as_str)
        .filter(|id| !id.is_empty())
}

/// The transport-established principal, excluding anonymous placeholders.
fn authenticated_principal(ctx: &RequestContext) -> Option<&Principal> {
    ctx.principal
        .as_ref()
        .filter(|principal| principal.is_authenticated())
}

/// The params of a request as a parsed value.
fn params_value(request: &Request) -> Result<serde_json::Value, HandlerError> {
    match &request.params {
        Some(params) => serde_json::from_str(params.get()).map_err(invalid_params),
        None => Ok(serde_json::Value::Null),
    }
}

/// Whether an error answers `-32601`.
fn is_method_not_found(err: &HandlerError) -> bool {
    matches!(err, HandlerError::Rpc(rpc) if rpc.code == ERR_METHOD_NOT_FOUND)
}

/// The `-31005` error whose data names the unsupported item.
fn new_unsupported_error(unsupported: &str, extra: Option<serde_json::Value>) -> RpcError {
    let mut data = extra.unwrap_or_else(|| serde_json::json!({}));
    if let Some(map) = data.as_object_mut() {
        map.insert(
            "unsupported".to_owned(),
            serde_json::Value::String(unsupported.to_owned()),
        );
    }
    RpcError::new(ERR_CAPABILITY_NOT_SUPPORTED, Some(data))
}

fn invalid_params<E>(_err: E) -> HandlerError {
    HandlerError::Rpc(RpcError::code(ERR_INVALID_PARAMS))
}

fn internal<E>(_err: E) -> HandlerError {
    HandlerError::Rpc(RpcError::code(ERR_INTERNAL_ERROR))
}

/// `meta[key]` as a string, empty when absent or not a string.
fn string_member(meta: &serde_json::Map<String, serde_json::Value>, key: &str) -> String {
    meta.get(key)
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_owned()
}

/// Sets `meta[key]` to `value` unless it already holds a non-empty string or
/// the value is empty.
fn fill_member(
    meta: &mut serde_json::Map<String, serde_json::Value>,
    key: &str,
    value: &str,
) -> Result<(), HandlerError> {
    if value.is_empty() || !string_member(meta, key).is_empty() {
        return Ok(());
    }
    meta.insert(key.to_owned(), serde_json::Value::String(value.to_owned()));
    Ok(())
}

/// The identity of a `wmp.flow.start`: what it asks for — the flow type, its
/// timeout and its params, the params compared as canonical JSON — so the
/// same start sent again is recognised.
fn start_identity(ps: &FlowStartParams) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(ps.flow_type.as_bytes());
    hasher.update([0]);
    hasher.update(ps.timeout.unwrap_or_default().to_string().as_bytes());
    hasher.update([0]);
    hasher.update(canonical_json(ps.params.as_deref()));
    hasher.finalize().into()
}

/// Re-encodes raw JSON with sorted object members and no insignificant
/// whitespace; raw JSON that does not parse is returned as is.
fn canonical_json(raw: Option<&RawValue>) -> Vec<u8> {
    let Some(raw) = raw else {
        return Vec::new();
    };
    match serde_json::from_str::<serde_json::Value>(raw.get()) {
        Ok(value) => serde_json::to_vec(&value).unwrap_or_else(|_| raw.get().as_bytes().to_vec()),
        Err(_) => raw.get().as_bytes().to_vec(),
    }
}

/// go-wmp's `updateIfPresent` helper: the store's atomic
/// update-if-present, else a non-atomic read followed by an update. The
/// fallback's read must not turn a store failure into "no such session"
/// — the store's own error propagates, so the caller answers `-32603`,
/// never `-31000` (#228).
fn update_if_present(store: &Arc<dyn SessionStore>, session: Session) -> Result<(), StoreError> {
    match store.update_if_present(session.clone()) {
        Err(StoreError::Unsupported) => {}
        other => return other,
    }
    match store.get(&session.id) {
        Ok(Some(_)) => {}
        Ok(None) => return Err(StoreError::NoSuchSession),
        Err(err) => return Err(err),
    }
    store.update(session)
}
