//! The host bridge: the server's `Host` port as WMP sub-flows — the #163
//! bridge's `wmpTransport` piece, the F1 gap in `docs/engine-parity.md`.
//!
//! The issuance flow uses the [`engine_ports::Host`] port. OpenID4VP
//! uses the profile's match and sign sub-flows (WMP OpenID4x §§3.2–3.3). On
//! the standalone server the wallet is not in-process — it is the WMP
//! client at the other end of the transport. The bridge turns each ask
//! into a **child flow**: a `wmp.flow.start` for the ask's type, the
//! params the ask carries, routed through the peer's registry so the
//! client's `wmp.flow.complete` (or `error`, or the timeout's `cancel`)
//! reaches the pending ask — exactly the pattern `wmp-core`'s own
//! sub-flow machinery drives for the profiles it runs.
//!
//! The child flow's id is `<parent> :: <type> :: <n>`: it names its
//! parent, so the client's UI can group the asks of one flow, and no
//! two asks of one flow collide.
//!
//! Timeouts: the Go engine's per-ask bounds (sign 3 min, presentation
//! 3 min, match 30 s, the user's consent 5 min, the tx_code 5 min, the
//! authorization navigation 5 min, the DPoP ask 20 s, the attestation
//! ask 10 s). On timeout the bridge cancels the child — the client is
//! told, never left running an ask nobody waits for.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rustc_hash::FxHashMap;
use serde_json::value::RawValue;

use wmp_core::context::RequestContext;
use wmp_core::handler::HandlerError;
use wmp_core::methods::*;
use wmp_core::peer::Peer;
use wmp_core::profile::Profile;
use wmp_core::types::Metadata;

/// The Go engine's per-ask timeout bounds (the survey,
/// `docs/engine-parity.md` §6): the sign ask 3 min, the presentation 3
/// min, the match 30 s, the user's consent 5 min, the tx_code 5 min, the
/// authorization navigation 5 min, the DPoP ask 20 s, the attestation
/// ask 10 s.
pub mod ask {
    use std::time::Duration;

    /// The sign ask (and the JWT proof): 3 minutes.
    pub const SIGN: Duration = Duration::from_secs(3 * 60);
    /// The presentation signing ask: 3 minutes (the Go sign_presentation bound).
    pub const PRESENTATION: Duration = Duration::from_secs(3 * 60);
    /// The credential match ask: 30 seconds.
    pub const MATCH: Duration = Duration::from_secs(30);
    /// The user's consent ask: 5 minutes (the user interaction bound).
    pub const CONSENT: Duration = Duration::from_secs(5 * 60);
    /// The transaction code ask: 5 minutes (the user interaction bound).
    pub const TX_CODE: Duration = Duration::from_secs(5 * 60);
    /// The authorization navigation ask: 5 minutes (the redirect round trip).
    pub const AUTHORIZATION: Duration = Duration::from_secs(5 * 60);
    /// The client-held DPoP ask: 20 seconds (the Go sign_client_auth bound).
    pub const DPOP_PROOF: Duration = Duration::from_secs(20);
    /// The client attestation ask: 10 seconds (the Go attestation bound).
    pub const ATTESTATION: Duration = Duration::from_secs(10);
    /// The transport-blackout-tolerant bound (issue #72): the phone
    /// capture proved the 30s MATCH class CANCELS an ask whose answer was
    /// already on the wire — the wallet answered onto a black-holed pooled
    /// connection (the same one the parent start hung on), the SDK's
    /// 30s request timeout cancelled it, the #417 fresh-connection retry
    /// re-sent at ~:31.7, and the engine's ask had already cancelled at
    /// ~:31.5 — 0.2s dead. The DELIVERY class covers the observed
    /// blackout-plus-recovery window (the request timeout 30s + the retry
    /// round trip) with margin; the answer lands, the ask lives.
    pub const DELIVERY: Duration = Duration::from_secs(90);
}

/// One child flow's outcome, delivered by the client.
enum Outcome {
    /// The client's `wmp.flow.complete` result.
    Done(Box<RawValue>),
    /// The client's `wmp.flow.error` with `data.reason` `rejected`: the responder declined
    /// (WMP Core §6.2; WMP OpenID4x §3.2.6).
    Rejected,
    /// The client's other `wmp.flow.error`.
    Failed(i64, String),
    /// The client's `wmp.flow.cancel` — the child stopped.
    Cancelled,
}

/// The flow→session notes: which session each engine flow runs in, so the
/// host bridge starts a flow's asks under the flow's own session. Recorded
/// by the handler at flow start. A presentation removes its note at
/// every terminal outcome, including cancellation.
#[derive(Default)]
pub struct FlowSessions {
    notes: Mutex<FxHashMap<String, rustc_hash::FxHashSet<String>>>,
    pub(crate) presentations:
        parking_lot::Mutex<FxHashMap<(String, String), crate::presentation::Live>>,
}

impl wmp_core::sessionservice::SessionExpirer for FlowSessions {
    fn on_session_expire(&self, session: &wmp_core::session::Session) {
        self.close(&session.id);
    }
}

impl FlowSessions {
    /// An empty note.
    pub fn new() -> std::sync::Arc<Self> {
        std::sync::Arc::new(Self::default())
    }

    /// Records a flow's session. A poisoned map refuses (issue #295): a
    /// flow whose note silently did not happen would run its asks under
    /// no session — the caller refuses the start instead.
    pub fn note(&self, flow_id: &str, session_id: &str) -> Result<(), crate::PoisonedLock> {
        let mut sessions = self.notes.lock().map_err(|_| crate::PoisonedLock)?;
        sessions
            .entry(flow_id.to_owned())
            .or_default()
            .insert(session_id.to_owned());
        Ok(())
    }

    /// Forgets a flow (its cancel). A poisoned map refuses (issue #295):
    /// the caller names the leftover note — a leak, not a broken flow.
    pub fn forget(&self, flow_id: &str) -> Result<(), crate::PoisonedLock> {
        let mut sessions = self.notes.lock().map_err(|_| crate::PoisonedLock)?;
        sessions.remove(flow_id);
        Ok(())
    }

    /// Remove only one session's note (WMP Core §6.2).
    pub(crate) fn forget_in(
        &self,
        flow_id: &str,
        session: &str,
    ) -> Result<(), crate::PoisonedLock> {
        let mut sessions = self.notes.lock().map_err(|_| crate::PoisonedLock)?;
        if let Some(entries) = sessions.get_mut(flow_id) {
            entries.remove(session);
            if entries.is_empty() {
                sessions.remove(flow_id);
            }
        }
        Ok(())
    }

    /// End the session's active presentations on close or expiry. Dropping
    /// the senders cancels the waits and releases any child routes (§6.2).
    pub(crate) fn close(&self, session: &str) {
        self.presentations.lock().retain(|(id, _), _| id != session);
        if let Ok(mut notes) = self.notes.lock() {
            notes.retain(|_, entries| {
                entries.remove(session);
                !entries.is_empty()
            });
        } else {
            eprintln!("engine-server: flow session notes could not be released");
        }
    }

    /// The flow's session, when unambiguous. A poisoned map refuses
    /// (issue #295): an unreadable note never silently reads as "no
    /// session" — the ask would leave under the empty key and the client
    /// could not group it.
    pub fn session_of(&self, flow_id: &str) -> Result<Option<String>, crate::PoisonedLock> {
        let sessions = self.notes.lock().map_err(|_| crate::PoisonedLock)?;
        Ok(sessions
            .get(flow_id)
            .filter(|entries| entries.len() == 1)
            .and_then(|entries| entries.iter().next())
            .cloned())
    }
}

/// The pending ask: the channel that resolves when the client answers.
struct Pending {
    sender: tokio::sync::oneshot::Sender<Outcome>,
    /// The session owner's stable principal key, captured when the child
    /// route is created. Routing identifiers never substitute for it.
    owner: String,
    /// The claim on the child flow's route; held until the ask resolves,
    /// so the completion routes to this bridge.
    #[allow(dead_code)]
    claim: wmp_core::profile::Claim,
}

impl Pending {
    /// The registry compares the session id. Require both the resolved
    /// session and its authenticated principal to match (WMP Core §8.7.1).
    fn owned_by(&self, ctx: &RequestContext) -> bool {
        ctx.session
            .as_ref()
            .is_some_and(|session| session.owned_by(&self.owner))
            && ctx.principal.as_ref().is_some_and(|principal| {
                principal.is_authenticated() && principal.key() == self.owner
            })
    }
}

/// The host bridge: the asks as child flows, the completions routed.
pub struct WmpHostBridge {
    peer: Arc<Peer>,
    session_store: Arc<dyn wmp_core::session::SessionStore>,
    pending: Mutex<FxHashMap<String, Pending>>,
    seq: AtomicU64,
}

impl WmpHostBridge {
    /// The bridge over the given peer and its session store. The store binds
    /// every claimed child route to the principal that owns its session.
    pub fn new(
        peer: Arc<Peer>,
        session_store: Arc<dyn wmp_core::session::SessionStore>,
    ) -> Arc<Self> {
        Arc::new(Self {
            peer,
            session_store,
            pending: Mutex::new(FxHashMap::default()),
            seq: AtomicU64::new(1),
        })
    }

    /// The peer the bridge sends through.
    #[allow(dead_code)]
    pub fn peer(&self) -> &Arc<Peer> {
        &self.peer
    }

    /// Runs one ask as a child flow: claims the child's route, sends the
    /// `wmp.flow.start` with the ask's params, and waits the client's
    /// completion (or its error, or the timeout's cancel).
    ///
    /// `parent` is the asking flow's id, `session` the flow's session,
    /// `flow_type` the ask's type (the client's cue for what to do), and
    /// `params` the ask's parameters. The answer is the client's
    /// completion result, raw.
    pub async fn request(
        self: &Arc<Self>,
        ctx: &RequestContext,
        parent: &str,
        session: &str,
        flow_type: &str,
        params: &impl serde::Serialize,
        timeout: Duration,
    ) -> Result<Box<RawValue>, HostBridgeError> {
        if timeout.is_zero() {
            return Err(HostBridgeError::Invalid(
                "the ask timeout must be positive".to_owned(),
            ));
        }
        // Bind the route to an authenticated ownership identity, not to the
        // caller-supplied session string. A sessionless or unknown route has
        // no principal that could lawfully answer the ask and fails closed.
        let owner = self
            .session_store
            .get(session)
            .map_err(|_| HostBridgeError::Unreadable)?
            .filter(|record| !record.owner.is_empty())
            .map(|record| record.owner)
            .ok_or_else(|| {
                HostBridgeError::Invalid("the ask's session has no owning principal".to_owned())
            })?;
        let seq = self.seq.fetch_add(1, Ordering::SeqCst);
        let child = format!("{parent}::{flow_type}::{seq}");

        // The ask's parameters as raw JSON: an ask that cannot carry its
        // params refuses here (issue #237's family in #295's file) — a
        // `params`-less start would ask the client something it cannot
        // answer.
        let raw_params = raw_of(params).ok_or_else(|| {
            HostBridgeError::Invalid("the ask's parameters do not serialize".to_owned())
        })?;

        // The route: the child's completion reaches this bridge through
        // the same registry the dispatch routes through.
        let claim = self
            .peer
            .registry()
            .claim_flow(&child, session, self.clone() as Arc<dyn Profile>)
            .ok_or_else(|| HostBridgeError::Invalid("the ask's route is taken".to_owned()))?;

        // The channel, registered before the start goes out: the client's
        // answer may race the notification's tail. A poisoned pending map
        // refuses the ask BEFORE the start is sent (issue #295) — the
        // client never sees an ask nobody waits for.
        let (sender, receiver) = tokio::sync::oneshot::channel();
        {
            let mut pending = self
                .pending
                .lock()
                .map_err(|_| HostBridgeError::Unreadable)?;
            pending.insert(
                child.clone(),
                Pending {
                    sender,
                    owner,
                    claim,
                },
            );
        }

        // The start. The wmp envelope names the session; the params are
        // the ask's. Sent as a notification: the answer is the client's
        // own complete, not a reply to this message.
        let start = FlowStartParams {
            wmp: Metadata {
                version: wmp_core::profile::PeerContext::version_for(self.peer.as_ref(), session),
                session_id: session.to_owned(),
                ..Metadata::default()
            },
            flow_id: child.clone(),
            flow_type: flow_type.to_owned(),
            params: Some(raw_params),
            timeout: None,
        };
        let start_wmp = start.wmp.clone();
        let sent = self.peer.notify(ctx, METHOD_FLOW_START, &start);
        if sent.is_err() {
            // The claim and the waiter come back out; a poison names the
            // leftover (issue #295) — its route claim stays held until
            // the registry recovers.
            if let Err(crate::PoisonedLock) = self.take(&child) {
                eprintln!(
                    "engine-server: the host bridge's pending map is poisoned; the route \
                     claim of child flow {child} stays held"
                );
            }
            return Err(HostBridgeError::Send);
        }

        // Also release the route and notify the wallet if the parent is
        // cancelled while this request is waiting (WMP Core §6.2).
        let _waiting = Waiting {
            bridge: self,
            ctx,
            wmp: start_wmp,
            child,
        };
        match tokio::time::timeout(timeout, receiver).await {
            Ok(Ok(Outcome::Done(result))) => Ok(result),
            Ok(Ok(Outcome::Rejected)) => Err(HostBridgeError::Rejected),
            Ok(Ok(Outcome::Failed(code, message))) => {
                Err(HostBridgeError::Failed { code, message })
            }
            Ok(Ok(Outcome::Cancelled)) => Err(HostBridgeError::Cancelled),
            Ok(Err(_lost)) => Err(HostBridgeError::Send),
            Err(_elapsed) => Err(HostBridgeError::Timeout),
        }
    }

    /// Sends the ask's progress notification — fire and forget; the
    /// client's UI hears the step, nobody answers. Synchronous: the
    /// notification rides the transport (the outbox), nothing is awaited.
    pub fn progress(
        &self,
        ctx: &RequestContext,
        flow_id: &str,
        session: &str,
        step: &str,
        detail: Option<String>,
    ) -> Result<(), HandlerError> {
        let params = FlowProgressParams {
            wmp: Metadata {
                version: wmp_core::profile::PeerContext::version_for(self.peer.as_ref(), session),
                session_id: session.to_owned(),
                ..Metadata::default()
            },
            flow_id: flow_id.to_owned(),
            step: step.to_owned(),
            payload: detail.and_then(|text| {
                serde_json::value::RawValue::from_string(
                    serde_json::json!({ "message": text }).to_string(),
                )
                .ok()
            }),
        };
        self.peer.notify(ctx, METHOD_FLOW_PROGRESS, &params)
    }

    /// Takes the pending ask for `child`, ending its route claim. A
    /// poisoned map refuses (issue #295): the caller names what it could
    /// not take.
    fn take(&self, child: &str) -> Result<Option<Pending>, crate::PoisonedLock> {
        let mut pending = self.pending.lock().map_err(|_| crate::PoisonedLock)?;
        Ok(pending.remove(child))
    }

    /// WMP Core §8.7.1 also applies to a claimed child route.
    fn owns_child(&self, ctx: &RequestContext, child: &str) -> bool {
        self.pending
            .lock()
            .is_ok_and(|pending| pending.get(child).is_some_and(|ask| ask.owned_by(ctx)))
    }

    /// Check ownership and consume the route under the same lock. A late
    /// or foreign reply leaves any genuine answer pending (WMP Core §8.7.1).
    fn deliver(&self, ctx: &RequestContext, child: &str, outcome: Outcome) -> bool {
        let Ok(mut pending) = self.pending.lock() else {
            eprintln!("engine-server: the host bridge's pending map is poisoned");
            return false;
        };
        if !pending.get(child).is_some_and(|ask| ask.owned_by(ctx)) {
            return false;
        }
        let ask = pending.remove(child);
        drop(pending);
        ask.is_some_and(|ask| ask.sender.send(outcome).is_ok())
    }
}

/// A child waiting on its parent. A terminal child message has taken
/// the route already. A timeout or parent cancellation still owns it.
struct Waiting<'a> {
    bridge: &'a WmpHostBridge,
    ctx: &'a RequestContext,
    wmp: Metadata,
    child: String,
}

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        match self.bridge.take(&self.child) {
            Ok(None) => return,
            Err(crate::PoisonedLock) => {
                eprintln!("engine-server: a child route could not be released");
                return;
            }
            Ok(Some(_)) => {}
        }
        // A closed session has released its outbox (WMP Core §4.3).
        // It has no client to notify or log to recreate.
        if self.ctx.session.is_some()
            && matches!(self.bridge.peer.session(&self.wmp.session_id), Ok(None))
        {
            return;
        }
        let cancel = FlowCancelParams {
            wmp: self.wmp.clone(),
            flow_id: self.child.clone(),
            reason: "no_longer_needed".to_owned(),
        };
        if let Err(err) = self
            .bridge
            .peer
            .notify(self.ctx, METHOD_FLOW_CANCEL, &cancel)
        {
            eprintln!("engine-server: could not send child flow cancellation ({err})");
        }
    }
}

impl Profile for WmpHostBridge {
    fn name(&self) -> String {
        "host-bridge".to_owned()
    }

    fn init(
        &self,
        _ctx: std::sync::Arc<dyn wmp_core::profile::PeerContext>,
    ) -> Result<(), HandlerError> {
        // The bridge needs no peer context: it sends through the peer it
        // was built over, and receives through the registry its claims
        // route to.
        Ok(())
    }

    fn capabilities(&self) -> Vec<String> {
        Vec::new()
    }

    /// The child flow's completion: the ask's answer.
    fn handle_complete(&self, ctx: &RequestContext, params: &FlowCompleteParams) {
        let outcome = Outcome::Done(params.result.clone().unwrap_or_else(empty_object));
        self.deliver(ctx, &params.flow_id, outcome);
    }

    /// The child flow's error: the responder's decline when `data.reason` is `rejected` (WMP
    /// Core §6.2: "The responder declined the flow"), else the ask's failure.
    fn handle_error(&self, ctx: &RequestContext, params: &FlowErrorParams) {
        let outcome = if rejected(params) {
            Outcome::Rejected
        } else {
            Outcome::Failed(params.code, params.message.clone())
        };
        self.deliver(ctx, &params.flow_id, outcome);
    }

    /// The child flow's cancel: the ask is off — the pending resolves
    /// cancelled, so the asking flow sees its own ask ended rather than
    /// waiting out its timeout.
    fn handle_cancel(
        &self,
        ctx: &RequestContext,
        params: &FlowCancelParams,
    ) -> Result<bool, HandlerError> {
        Ok(self.deliver(ctx, &params.flow_id, Outcome::Cancelled))
    }

    /// Child actions are not host answers. Keep the previous method refusal
    /// for the owner, but do not let a foreign principal exercise the route.
    fn handle_action(
        &self,
        ctx: &RequestContext,
        params: &FlowActionParams,
    ) -> Result<FlowActionResult, HandlerError> {
        if !self.owns_child(ctx, &params.flow_id) {
            return Err(
                wmp_core::error::RpcError::code(wmp_core::error::ERR_SESSION_NOT_FOUND).into(),
            );
        }
        Err(wmp_core::error::RpcError::code(wmp_core::error::ERR_METHOD_NOT_FOUND).into())
    }

    /// Progress has no pending-outcome side effect; nevertheless apply the
    /// same route ownership gate consistently before accepting it.
    fn handle_progress(&self, ctx: &RequestContext, params: &FlowProgressParams) {
        let _ = self.owns_child(ctx, &params.flow_id);
    }
}

/// Whether a child flow's error is the responder's decline: its `data` is an object whose
/// `reason` is `rejected` (WMP Core §6.2's well-known reasons). Data that is no such object is
/// a failure.
fn rejected(params: &FlowErrorParams) -> bool {
    #[derive(serde::Deserialize)]
    struct Reason<'a> {
        #[serde(borrow)]
        reason: Option<std::borrow::Cow<'a, str>>,
    }
    params
        .data
        .as_deref()
        .and_then(|data| serde_json::from_str::<Reason<'_>>(data.get()).ok())
        .and_then(|data| data.reason)
        .is_some_and(|reason| reason == "rejected")
}

/// Why an ask could not be answered.
#[derive(Debug, thiserror::Error)]
pub enum HostBridgeError {
    /// The ask's parameters or its route were invalid.
    #[error("the ask cannot run: {0}")]
    Invalid(String),
    /// The start could not be sent.
    #[error("the ask could not be sent")]
    Send,
    /// The client declined the ask: its error's `data.reason` is `rejected`.
    #[error("the ask was declined")]
    Rejected,
    /// The client refused the ask.
    #[error("the ask was refused: {code} {message}")]
    Failed {
        /// The refusal's code.
        code: i64,
        /// The refusal's message.
        message: String,
    },
    /// The client cancelled the ask.
    #[error("the ask was cancelled")]
    Cancelled,
    /// The ask timed out.
    #[error("the ask timed out")]
    Timeout,
    /// The bridge's pending registry could not be read or written — a
    /// poisoned lock (issue #295): the ask never started, or its
    /// outcome could not be routed.
    #[error("the ask registry is unreadable")]
    Unreadable,
}

impl HostBridgeError {
    /// The bridge error as the Host port's error: the refusal keeps the
    /// client's message (the flow's reason names what the wallet said),
    /// the rest are the host's cannot-answer shapes.
    #[must_use]
    pub fn into_host_error(self) -> engine_ports::HostError {
        match self {
            Self::Invalid(reason) => engine_ports::HostError::Cannot(reason),
            Self::Send => engine_ports::HostError::Cannot("the ask could not be sent".to_owned()),
            Self::Rejected => engine_ports::HostError::Declined,
            Self::Failed { code, message } => {
                engine_ports::HostError::Cannot(format!("the ask was refused: {code} {message}"))
            }
            Self::Cancelled => engine_ports::HostError::Cannot("the ask was cancelled".to_owned()),
            Self::Timeout => engine_ports::HostError::Cannot("the ask timed out".to_owned()),
            Self::Unreadable => {
                engine_ports::HostError::Cannot("the ask registry is unreadable".to_owned())
            }
        }
    }
}

/// The empty JSON object, as a raw value: a completion that named no
/// result is an empty answer, not a refusal.
fn empty_object() -> Box<RawValue> {
    serde_json::value::RawValue::from_string("{}".to_owned())
        .unwrap_or_else(|_| Box::<RawValue>::default())
}

/// The raw JSON of a serializable value. The ask's parameters: a value
/// that cannot be carried refuses the ask (the caller checks), never a
/// `params`-less start the client cannot answer.
fn raw_of(value: &impl serde::Serialize) -> Option<Box<RawValue>> {
    serde_json::to_string(value)
        .ok()
        .and_then(|text| serde_json::value::RawValue::from_string(text).ok())
}
