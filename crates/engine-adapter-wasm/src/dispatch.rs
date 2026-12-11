//! The JSON-RPC dispatcher: the WMP surface the browser drives — the
//! session methods and the flow methods, routed to the SessionService
//! and the FlowRuntime the same way the server adapter's EngineHandler
//! routes them, but native-async (the browser has no `block_in_place`
//! to bridge through).
//!
//! The dispatcher is plain Rust over `serde_json::Value` — no wasm
//! types — so the routing, the capability gate, and the session
//! plumbing are testable on the host target exactly as they run in the
//! browser.

use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;

use wmp_core::context::RequestContext;
use wmp_core::error::RpcError;
use wmp_core::handler::{Handler, HandlerError};
use wmp_core::methods::*;
use wmp_core::session::SessionStore;
use wmp_core::sessionservice::{SessionService, SessionServiceConfig};

use engine_core::runtime::FlowRuntime;

/// The session methods' principal: the page's wallet. WMP requires an
/// authenticated principal to own a session; the browser wallet is it.
const PRINCIPAL: &str = "wasm-wallet";

/// The page's clock. Each request reads it once, at its start, and that read is the request's
/// time. The session service, the peer and a session record's time to live read that time. When
/// the page gives `now`, the engine's flows read it too ([`crate::ports::PageNow`]).
#[derive(Clone)]
pub struct PageClock {
    /// The page's read: unix seconds, or why the read failed.
    read: Arc<dyn Fn() -> Result<i64, String> + Send + Sync>,
    /// The latest request's read.
    now: Arc<AtomicI64>,
}

impl PageClock {
    /// The clock over the page's `read`: unix seconds, or why the read failed.
    pub fn new(read: impl Fn() -> Result<i64, String> + Send + Sync + 'static) -> Self {
        Self {
            read: Arc::new(read),
            now: Arc::new(AtomicI64::new(0)),
        }
    }

    /// The time the latest request read.
    pub fn now(&self) -> i64 {
        self.now.load(Ordering::SeqCst)
    }

    /// Reads the page's clock for a request. [`PageClock::now`] then answers the read.
    fn read(&self) -> Result<i64, String> {
        let now = (self.read)()?;
        self.now.store(now, Ordering::SeqCst);
        Ok(now)
    }
}

/// The engine behind the JS surface: the session service, the runtime
/// with both flow families registered, the session store they share, and
/// the page's persistence beneath that store.
pub struct Dispatcher {
    sessions: Arc<wmp_core::sessionservice::SessionHandler>,
    runtime: Arc<FlowRuntime>,
    store: Arc<dyn SessionStore>,
    /// The page's `kv`: each session's record outlives a page reload in it.
    kv: Arc<dyn engine_ports::KeyValue>,
    /// The page's clock, read once at the start of each request.
    page_clock: PageClock,
}

/// The `kv` key of the record of session `id`.
fn session_key(id: &str) -> String {
    format!("wmp:session:{id}")
}

impl Dispatcher {
    /// Builds the dispatcher over the given ports, with the page's
    /// clock and entropy closures (the browser's `Date.now` and
    /// `crypto.getRandomValues`; the tests inject fixed ones). Each
    /// request reads the clock first, and a failed read answers `-32603`.
    /// wmp-core's session clock is infallible, so it reads the request's
    /// value. The
    /// session store is in memory, and each session's record also lives in
    /// the ports' `kv`. After a page reload, `wmp.session.resume` reads the
    /// record back (stateless-resume.md, the wasm page), so the flows that
    /// the session's id keys resume with it.
    ///
    /// `outgoing` receives the engine's peer notifications — the
    /// `wmp.flow.progress` and `wmp.flow.complete` messages — the wasm
    /// side's JS forwarder. With `None`, the peer's transport drops each
    /// notification, so a flow that awaits its sends still runs.
    pub fn new(
        ports: Arc<engine_core::Ports>,
        page_clock: PageClock,
        entropy: wmp_core::sessionservice::EntropyFn,
        outgoing: Option<std::sync::Arc<dyn wmp_core::transport::Transport>>,
    ) -> Result<Self, String> {
        let store: Arc<dyn SessionStore> = Arc::new(wmp_core::session::MemorySessionStore::new());
        let clock: wmp_core::sessionservice::Clock = {
            let page_clock = page_clock.clone();
            Arc::new(move || page_clock.now())
        };

        let service = SessionService::new(SessionServiceConfig {
            store: Some(store.clone()),
            // The browser wallet offers the flows capability; the
            // engine's families gate on it.
            supported: flows_capability(16)?,
            entropy: Some(entropy),
            ..SessionServiceConfig::default()
        })
        .map_err(|err| format!("the session service config: {err}"))?;

        let service = Arc::new(service);

        let session_handler = Arc::new(wmp_core::sessionservice::SessionHandler::new(
            service.clone(),
            clock.clone(),
        ));
        let peer = wmp_core::peer::PeerBuilder::new(session_handler.clone())
            .session_store(store.clone())
            // The peer's own flow-start gate reads this clock. The dispatcher hands each start
            // to the runtime, so `Dispatcher::admit_start` applies the same gate.
            .clock(clock.clone())
            // The Longfellow zkp proofs are ~620KB; the JWE-wrapped
            // presentation is ~1.1MB. The default 1MB peer message cap
            // refuses the JARM's own response at the last inch — found
            // live: the proof builds, the token assembles, the flow
            // reaches submitting_response, and the peer drops it.
            .max_message_size(4 * 1024 * 1024)
            .transport(outgoing.unwrap_or_else(|| Arc::new(Dropped)))
            .build();

        let kv = ports.kv.clone();
        let runtime = Arc::new(FlowRuntime::new(ports, peer));
        runtime
            .register(Arc::new(engine_core::oid4vci::Oid4vciFlow))
            .map_err(|err| format!("register the oid4vci family: {err}"))?;
        runtime
            .register(Arc::new(engine_oid4vp::Oid4vpFlow::new(Some(Arc::new(
                engine_oid4vp::PdpTrust,
            )))))
            .map_err(|err| format!("register the oid4vp family: {err}"))?;
        runtime
            .register(Arc::new(
                engine_core::oid4vci::notification::CredentialNotificationFlow,
            ))
            .map_err(|err| format!("register the credential_notification family: {err}"))?;

        Ok(Self {
            sessions: session_handler,
            runtime,
            store,
            kv,
            page_clock,
        })
    }

    /// Handles one JSON-RPC message: the params as the caller sends
    /// them (the `params` member of the envelope), the method name,
    /// and the raw envelope's session for the request context. The
    /// answer is the JSON-RPC result value, or the error the method
    /// refused with.
    pub async fn request(
        &self,
        method: &str,
        params: &serde_json::Value,
    ) -> Result<serde_json::Value, DispatchError> {
        self.page_clock.read().map_err(|reason| {
            HandlerError::Rpc(RpcError::new(
                wmp_core::error::ERR_INTERNAL_ERROR,
                Some(serde_json::json!({ "reason": reason })),
            ))
        })?;
        // A resume after a page reload names a session the memory store lost: its record comes
        // back from the page's kv before anything reads the store.
        let resume = match method {
            "wmp.session.resume" => Some(Self::typed::<SessionResumeParams>(params)?),
            _ => None,
        };
        if let Some(resume) = &resume {
            self.restore(&resume.session_id).await?;
        }
        let ctx = self.context_for(params)?;

        match (method, resume) {
            ("wmp.session.create", _) => {
                let params: SessionCreateParams = Self::typed(params)?;
                let result = self.sessions.session_create(&ctx, &params)?;
                self.save(&result.wmp.session_id).await?;
                Ok(serde_json::to_value(&result).unwrap_or_default())
            }
            ("wmp.session.resume", Some(params)) => {
                let result = self.sessions.session_resume(&ctx, &params);
                // The rotated token, or the removal of an expired session.
                self.save(&params.session_id).await?;
                result
                    .map(|result| serde_json::to_value(&result).unwrap_or_default())
                    .map_err(DispatchError::from)
            }
            ("wmp.session.close", _) => {
                let params: SessionCloseParams = Self::typed(params)?;
                self.sessions.session_close(&ctx, &params);
                if let Some(session) = &ctx.session {
                    self.save(&session.id).await?;
                }
                Ok(serde_json::Value::Null)
            }
            ("wmp.session.authenticate", _) => {
                let params: SessionAuthenticateParams = Self::typed(params)?;
                let result = self.sessions.session_authenticate(&ctx, &params);
                if let Some(session) = &ctx.session {
                    self.save(&session.id).await?;
                }
                result
                    .map(|result| serde_json::to_value(&result).unwrap_or_default())
                    .map_err(DispatchError::from)
            }
            ("wmp.flow.start", _) => {
                let params: FlowStartParams = Self::typed(params)?;
                self.admit_start(&ctx, &params)?;
                self.runtime
                    .start_flow(&ctx, &params)
                    .await
                    .map(|result| serde_json::to_value(&result).unwrap_or_default())
                    .map_err(DispatchError::from)
            }
            ("wmp.flow.action", _) => {
                let params: FlowActionParams = Self::typed(params)?;
                self.runtime
                    .handle_action(&ctx, &params)
                    .await
                    .map(|result| serde_json::to_value(&result).unwrap_or_default())
                    .map_err(DispatchError::from)
            }
            ("wmp.flow.cancel", _) => {
                let params: FlowCancelParams = Self::typed(params)?;
                self.runtime
                    .handle_cancel(&ctx, &params)
                    .await
                    .map(|result| serde_json::to_value(&result).unwrap_or_default())
                    .map_err(DispatchError::from)
            }
            // The notifications the wallet host sends back: no result,
            // and the flow registry's hygiene (a completion, an error
            // or a cancel unregisters the flow).
            ("wmp.flow.progress", _) => {
                let params: FlowProgressParams = Self::typed(params)?;
                self.runtime.handle_progress(&ctx, &params).await;
                Ok(serde_json::Value::Null)
            }
            ("wmp.flow.complete", _) => {
                let params: FlowCompleteParams = Self::typed(params)?;
                self.runtime.handle_complete(&ctx, &params).await;
                Ok(serde_json::Value::Null)
            }
            ("wmp.flow.error", _) => {
                let params: FlowErrorParams = Self::typed(params)?;
                self.runtime.handle_error(&ctx, &params).await;
                Ok(serde_json::Value::Null)
            }
            (other, _) => Err(DispatchError::MethodNotFound(other.to_owned())),
        }
    }

    /// Writes the record of session `id` to the page's kv, for as long as the session lives. A
    /// session the store no longer holds loses its record.
    ///
    /// # Errors
    ///
    /// `-32603` when the store or the page's kv fails to answer.
    async fn save(&self, id: &str) -> Result<(), DispatchError> {
        let key = session_key(id);
        let internal = || HandlerError::Rpc(RpcError::code(wmp_core::error::ERR_INTERNAL_ERROR));
        let stored = |result: Result<(), engine_ports::KeyValueError>| {
            result.map_err(|err| {
                DispatchError::from(HandlerError::Rpc(RpcError::new(
                    wmp_core::error::ERR_INTERNAL_ERROR,
                    Some(serde_json::json!({ "reason": err.to_string() })),
                )))
            })
        };
        let Some(session) = self.store.get(id).map_err(|_| internal())? else {
            return stored(self.kv.delete(&key).await);
        };
        let now = self.page_clock.now();
        let ttl_secs = match session.expires_at {
            None => None,
            Some(expires) => match u64::try_from(expires.saturating_sub(now)) {
                Ok(left) if left > 0 => Some(left),
                // An expired session keeps no record.
                _ => return stored(self.kv.delete(&key).await),
            },
        };
        let value = serde_json::to_vec(&session).map_err(|_| internal())?;
        stored(
            self.kv
                .put(&key, engine_ports::KeyValueEntry { value, ttl_secs })
                .await,
        )
    }

    /// Puts the record of session `id` from the page's kv back into the store, when the store
    /// lost the session in a page reload. The resume then checks the record's owner, expiry and
    /// resumption token, as for a session the store never lost (core §4.5.2).
    ///
    /// # Errors
    ///
    /// `-32603` when the store or the page's kv fails to answer, or the record is no session.
    async fn restore(&self, id: &str) -> Result<(), DispatchError> {
        let internal = || HandlerError::Rpc(RpcError::code(wmp_core::error::ERR_INTERNAL_ERROR));
        if id.is_empty() || self.store.get(id).map_err(|_| internal())?.is_some() {
            return Ok(());
        }
        let Some(record) = self.kv.get(&session_key(id)).await.map_err(|err| {
            HandlerError::Rpc(RpcError::new(
                wmp_core::error::ERR_INTERNAL_ERROR,
                Some(serde_json::json!({ "reason": err.to_string() })),
            ))
        })?
        else {
            return Ok(());
        };
        let session: wmp_core::session::Session =
            serde_json::from_slice(&record.value).map_err(|_| internal())?;
        if session.id != id {
            return Err(internal().into());
        }
        self.store.create(session).map_err(|_| internal())?;
        Ok(())
    }

    /// The session half of the peer's flow-start gate (wmp-core's `Peer::dispatch_flow_start`;
    /// core §10.3, #48), for a start of a type whose family needs a capability:
    /// - a start on an expired session answers `-31001`;
    /// - a start that names a session the store lacks answers `-31000`.
    ///
    /// The runtime then applies the capability half. It answers `-31005` for a type no family
    /// registers, for a start that names no session, and for a session without the capability.
    ///
    /// # Errors
    ///
    /// `-31001` or `-31000`, each with the start's `session_id` and the `capability` in `data`.
    fn admit_start(
        &self,
        ctx: &RequestContext,
        params: &FlowStartParams,
    ) -> Result<(), DispatchError> {
        let Some(need) = self
            .runtime
            .required_capability(&params.flow_type)
            .filter(|need| !need.is_empty())
        else {
            return Ok(());
        };
        let code = match &ctx.session {
            Some(session) if session.is_expired(self.page_clock.now()) => {
                wmp_core::error::ERR_SESSION_EXPIRED
            }
            None if !params.wmp.session_id.is_empty() => wmp_core::error::ERR_SESSION_NOT_FOUND,
            _ => return Ok(()),
        };
        Err(HandlerError::Rpc(RpcError::new(
            code,
            Some(serde_json::json!({
                "session_id": params.wmp.session_id,
                "capability": need,
            })),
        ))
        .into())
    }

    /// Deserializes the typed params, refusing malformed input the way
    /// the peer does.
    fn typed<T: serde::de::DeserializeOwned>(
        params: &serde_json::Value,
    ) -> Result<T, DispatchError> {
        serde_json::from_value(params.clone())
            .map_err(|err| DispatchError::InvalidParams(err.to_string()))
    }

    /// The request context: the wallet's principal, with the session
    /// resolved from the envelope the way the peer resolves it —
    /// everything the capability gate needs.
    ///
    /// # Errors
    ///
    /// `-32603` when the session store fails to answer.
    fn context_for(&self, params: &serde_json::Value) -> Result<RequestContext, DispatchError> {
        let mut ctx = RequestContext {
            principal: Some(wmp_core::principal::Principal::new(PRINCIPAL, "")),
            ..RequestContext::default()
        };
        if let Some(session_id) = params
            .get("wmp")
            .and_then(|wmp| wmp.get("session_id"))
            .and_then(|id| id.as_str())
        {
            if !session_id.is_empty() {
                ctx.session = self.store.get(session_id).map_err(|_| {
                    HandlerError::Rpc(RpcError::code(wmp_core::error::ERR_INTERNAL_ERROR))
                })?;
            }
        }
        Ok(ctx)
    }
}

/// Why a dispatch refused.
#[derive(Debug, thiserror::Error)]
pub enum DispatchError {
    /// An unknown method.
    #[error("wmp: method not found: {0}")]
    MethodNotFound(String),
    /// Malformed params.
    #[error("wmp: invalid params: {0}")]
    InvalidParams(String),
    /// The handler refused: the WMP error to answer with.
    #[error("{0}")]
    Handler(#[from] HandlerError),
}

impl DispatchError {
    /// The JSON-RPC error object the refusal answers with.
    pub fn to_rpc(&self) -> RpcError {
        match self {
            Self::MethodNotFound(_) => RpcError::code(wmp_core::error::ERR_METHOD_NOT_FOUND),
            Self::InvalidParams(reason) => RpcError::new(
                wmp_core::error::ERR_INVALID_PARAMS,
                Some(serde_json::json!({ "reason": reason })),
            ),
            Self::Handler(err) => err.to_rpc(),
        }
    }
}

/// The peer's transport for a page without `onNotification`. It drops each notification the engine
/// sends, as the config's contract states. The page's requests arrive through
/// [`Dispatcher::request`], so the peer reads nothing through it.
struct Dropped;

impl wmp_core::transport::Transport for Dropped {
    fn read_message(&self) -> Result<Vec<u8>, wmp_core::transport::TransportError> {
        Err(wmp_core::transport::TransportError::Closed)
    }

    fn write_message(&self, _data: &[u8]) -> Result<(), wmp_core::transport::TransportError> {
        Ok(())
    }

    fn close(&self) -> Result<(), wmp_core::transport::TransportError> {
        Ok(())
    }
}

/// The flows capability the dispatcher grants.
fn flows_capability(max_concurrent: i64) -> Result<wmp_core::types::Capabilities, String> {
    // The credential_notification capability (WMP OpenID4x 2.4): the
    // events the engine forwards and the TTL of the context it
    // retains. A wallet that wants to run the flow offers it; a
    // session that did not negotiate it refuses the flow (-31005,
    // core 10.3).
    serde_json::from_value(serde_json::json!({
        "flows": { "max_concurrent": max_concurrent },
        "credential_notification": {
            "events": ["credential_accepted", "credential_failure"],
            "context_ttl_seconds": 300,
        },
    }))
    .map_err(|err| format!("the flows capability does not serialize: {err}"))
}
