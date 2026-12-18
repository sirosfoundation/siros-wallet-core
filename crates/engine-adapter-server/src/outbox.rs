//! The outbound event log: the transport-side outbox every WMP
//! notification from the engine lands in, keyed by session, with the
//! per-session id sequence the SSE binding replays from.
//!
//! **The SSE binding (wmp-transport.md §4.3):** each outbound message is
//! one event — `id: <n>` (the per-session sequence number), `event: wmp`,
//! `data: {json}`. A client reconnecting with `Last-Event-ID: <n>` gets the
//! events it missed replayed first, then the live stream; a `Last-Event-ID`
//! the log no longer retains answers `410 Gone` (the client must resume the
//! session).
//!
//! **The redaction (go-wmp's replay redaction, #163):** before retention,
//! every event recursively loses bearer/DPoP renewal material and OAuth
//! grants, PKCE verifiers, transaction codes and authorization response
//! codes. Progress events are replayable too, so redaction is not limited
//! to three top-level `wmp.flow.complete` members.

use std::collections::VecDeque;
use std::sync::Mutex;

use rustc_hash::FxHashMap;
use wmp_core::transport::{Transport, TransportError};

/// How many events each session's log retains for replay. A client whose
/// `Last-Event-ID` falls below the window is answered `410 Gone` (the SSE
/// binding, wmp-transport.md §4.3): it must resume the session.
pub const RETAIN: usize = 1024;

/// One logged outbound event.
#[derive(Debug, Clone)]
pub struct LoggedEvent {
    /// The event's sequence number, per session, starting at 1.
    pub id: u64,
    /// The redacted JSON message.
    pub data: Vec<u8>,
}

/// The log's fill level, as [`Outbox::backlog`] reads it — the
/// `wallet.debug.status` tool's outback source (issue #236).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Backlog {
    /// How many sessions carry a log.
    pub session_logs: usize,
    /// How many events the logs retain, across sessions.
    pub retained_events: usize,
}

/// The `wmp.session.resume` result's missed-message count, answered from
/// the log: one log, one truth — the same events the SSE route replays
/// (go-wmp's replayer contract).
pub struct OutboxReplayer {
    /// The log the count reads.
    pub outbox: std::sync::Arc<Outbox>,
}

impl wmp_core::sessionservice::MessageReplayer for OutboxReplayer {
    fn missed_since(&self, session_id: &str, last_received_id: &str) -> i64 {
        self.outbox.missed_since(session_id, last_received_id)
    }
}

/// A session's event log: the retained events and the live broadcast.
struct SessionLog {
    events: VecDeque<LoggedEvent>,
    next_id: u64,
    broadcast: tokio::sync::broadcast::Sender<LoggedEvent>,
}

impl SessionLog {
    fn new() -> Self {
        let (broadcast, _) = tokio::sync::broadcast::channel(RETAIN);
        Self {
            events: VecDeque::with_capacity(RETAIN),
            next_id: 1,
            broadcast,
        }
    }

    /// Appends one event; drops the oldest when the log is full.
    fn push(&mut self, data: Vec<u8>) -> LoggedEvent {
        let event = LoggedEvent {
            id: self.next_id,
            data,
        };
        self.next_id = self.next_id.saturating_add(1);
        self.events.push_back(event.clone());
        if self.events.len() > RETAIN {
            self.events.pop_front();
        }
        // A subscriber gone is not an error: it reconnects through the log.
        let _ = self.broadcast.send(event.clone());
        event
    }

    /// The oldest retained id; `None` when the log holds nothing yet.
    fn oldest(&self) -> Option<u64> {
        self.events.front().map(|event| event.id)
    }
}

/// The engine's outbound event log: every session's events, fed by the
/// [`OutboxTransport`], read by the SSE route and the resume result's
/// missed-message count.
#[derive(Default)]
pub struct Outbox {
    logs: Mutex<FxHashMap<String, SessionLog>>,
}

impl Outbox {
    /// An empty log.
    pub fn new() -> Self {
        Self::default()
    }

    /// Logs one outbound message under its session, and broadcasts it to the
    /// live subscribers. The message is the full JSON-RPC envelope; the
    /// session is the `wmp.session_id` its params carry, or the empty key
    /// when none does (a message outside any session — logged all the same,
    /// under that key). A poisoned lock refuses the write (issue #237):
    /// the event is not logged, and the caller learns it.
    pub fn write(&self, message: &[u8]) -> Result<LoggedEvent, crate::PoisonedLock> {
        let redacted = redact(message);
        let session = session_of(message);
        // A poison never logs onto half-written state (issue #237): the
        // caller propagates or names the drop.
        let mut logs = self.logs.lock().map_err(|_| crate::PoisonedLock)?;
        let log = logs.entry(session).or_insert_with(SessionLog::new);
        Ok(log.push(redacted))
    }

    /// The events after `last_id` the session still retains, oldest first.
    /// A client at 0 — a fresh connect, no `Last-Event-ID` — **replays the
    /// whole retained window** (issue #72): a stream that never delivered a
    /// byte (the black-holed half-open socket, the 2026-11-14 class) carries
    /// no `lastEventId` to name what it missed, and the engine's asks are
    /// unrecoverable without the replay — the wallet's first scan of a fresh
    /// pre-authorized code lost its attestation ask this way (the request
    /// went out without the client attestation, the issuer refused, the
    /// single-use code burnt). A client past 0 replays its gap; a
    /// `last_id` below the retained window answers
    /// [`ReplayError::Gap`] — the SSE binding's `410 Gone`, and the
    /// client must resume the session; a poisoned log answers
    /// [`ReplayError::Poisoned`] (issue #237 — never half-written);
    /// a dead store [`ReplayError::Store`] (#227 — never an empty log).
    ///
    /// The redaction (the log's `redact`, go-wmp's #163) already guards
    /// the replayable events; the client dedupes by event id (the SDK's
    /// `seenEventIds`), so a redelivered overlap is dropped, not doubled.
    pub fn replay(&self, session: &str, last_id: u64) -> Result<Vec<LoggedEvent>, ReplayError> {
        // A poison never serves the half-written log (issue #237): the
        // route answers 503, the client retries.
        let logs = self.logs.lock().map_err(|_| ReplayError::Poisoned)?;
        let Some(log) = logs.get(session) else {
            // No log: nothing was ever sent. A client past 0 claims to have
            // seen something — behind a log that never existed. A client at
            // 0 missed nothing: the live stream is the whole truth.
            if last_id == 0 {
                return Ok(Vec::new());
            }
            return Err(ReplayError::Gap);
        };
        let Some(oldest) = log.oldest() else {
            // An empty log: the same rule as no log.
            if last_id == 0 {
                return Ok(Vec::new());
            }
            return Err(ReplayError::Gap);
        };
        // A cursor at u64::MAX is past the newest event, not an addition
        // that wraps to a false gap (wmp-transport §4.3.3: past the
        // newest, nothing is replayed; #230).
        if last_id.checked_add(1).is_some_and(|next| next < oldest) {
            return Err(ReplayError::Gap);
        }
        // A client at 0 replays from the OLDEST RETAINED event (the whole
        // window): the black-holed first stream never named what it missed
        // (issue #72), so 0 means "nothing was delivered", not "all was".
        let after = if last_id == 0 {
            oldest.saturating_sub(1)
        } else {
            last_id
        };
        Ok(log
            .events
            .iter()
            .filter(|event| event.id > after)
            .cloned()
            .collect())
    }

    /// How many events the session sent after `last_id` — the
    /// `wmp.session.resume` result's `missed_messages`, answered from the
    /// same log the SSE route replays (go-wmp's replayer contract). The
    /// [`MessageReplayer`](wmp_core::sessionservice::MessageReplayer) trait is infallible, so a poisoned log counts
    /// as missed (the safe direction — the answer tells the client it is
    /// behind, never that it is caught up) and names the poison in the
    /// log (issue #237).
    pub fn missed_since(&self, session: &str, last_id: &str) -> i64 {
        let Ok(last) = last_id.parse::<u64>() else {
            return 0;
        };
        match self.replay(session, last) {
            Ok(events) => i64::try_from(events.len()).unwrap_or(i64::MAX),
            // A gap counts as missed: the resume answer tells the client
            // it is behind, never that it is caught up. So does a store
            // failure — answering 0 over an outage would tell the client
            // it missed nothing (#227) — and a poison (issue #237).
            Err(ReplayError::Gap) => i64::MAX,
            Err(ReplayError::Poisoned) => {
                eprintln!(
                    "engine-server: the event log is poisoned; the missed-message count of \
                     session {session} answers 'behind' (i64::MAX)"
                );
                i64::MAX
            }
            Err(ReplayError::Store(_)) => i64::MAX,
        }
    }

    /// Subscribes to the session's live events. A session with no log yet
    /// subscribes to the log that is created on its first write. A
    /// poisoned lock refuses (issue #237): the caller either answers
    /// (the SSE route's 503) or names the undelivered stream.
    pub fn subscribe(
        &self,
        session: &str,
    ) -> Result<tokio::sync::broadcast::Receiver<LoggedEvent>, crate::PoisonedLock> {
        let mut logs = self.logs.lock().map_err(|_| crate::PoisonedLock)?;
        let log = logs
            .entry(session.to_owned())
            .or_insert_with(SessionLog::new);
        Ok(log.broadcast.subscribe())
    }

    /// How many live subscribers the session's log has (issue #72): the
    /// ask's delivery anchor — an ask streamed while this is 0 has no
    /// reader, and its timeout must not burn in the delivery-less
    /// window. A poisoned lock refuses (issue #237).
    pub fn subscriber_count(&self, session: &str) -> Result<usize, crate::PoisonedLock> {
        let logs = self.logs.lock().map_err(|_| crate::PoisonedLock)?;
        Ok(logs
            .get(session)
            .map(|log| log.broadcast.receiver_count())
            .unwrap_or(0))
    }

    /// The log's fill level (the `wallet.debug.status` tool, issue #236):
    /// how many session logs the log holds and how many events they
    /// retain. The outbox is the SSE binding's replay truth
    /// (wmp-transport.md §4.3), not a work queue — events are retained
    /// for the reconnect's replay, up to [`RETAIN`] per session, so this
    /// is the retention window's fill level, never a depth that drains.
    /// A poisoned lock refuses (issue #237): the debug tool answers its
    /// UNAVAILABLE, never a stale fill level.
    pub fn backlog(&self) -> Result<Backlog, crate::PoisonedLock> {
        let logs = self.logs.lock().map_err(|_| crate::PoisonedLock)?;
        Ok(Backlog {
            session_logs: logs.len(),
            retained_events: logs.values().map(|log| log.events.len()).sum(),
        })
    }

    /// Releases the session's log (#282): the session has ended — closed
    /// (§4.3) or expired (§4.5) — and the 1,024-slot preallocation plus
    /// its retained events go with it. The live broadcast channel closes
    /// under the subscribers (the sender drops with the log), which is
    /// the honest end: the SSE route refuses a reconnect for a session
    /// the store no longer holds, and `wmp.session.resume` answers
    /// `-31001`.
    ///
    /// The empty key — messages outside any session — is never released:
    /// it belongs to no session that could end.
    pub fn release_session(&self, session: &str) -> bool {
        if session.is_empty() {
            return false;
        }
        let mut logs = self.logs.lock().unwrap_or_else(|p| p.into_inner());
        logs.remove(session).is_some()
    }

    /// The session ids that hold a log (the retention sweep's candidate
    /// set, #282), the empty key included: the sweep skips it, the
    /// callers see the whole truth.
    pub fn session_ids(&self) -> Vec<String> {
        let logs = self.logs.lock().unwrap_or_else(|p| p.into_inner());
        logs.keys().cloned().collect()
    }
}

/// Why a replay could not be served — the three answers a reconnecting
/// client must tell apart (wmp-transport §4.3.4's `410` is not a
/// transport failure to be retried; a poisoned or dead store is).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReplayError {
    /// The retention window passed the client's `Last-Event-ID`, or the
    /// session was never written: the client must resume the session
    /// (the SSE binding's `410 Gone`).
    Gap,
    /// The log's lock is poisoned — a holder died mid-mutation, and the
    /// log cannot be read without serving half-written state (issue
    /// #237: never stale, never silent).
    Poisoned,
    /// The store backend failed to answer: `503`, and the client retries
    /// the stream — the log may hold every event the cursor names
    /// (#227: a failed read must not answer as an empty log).
    Store(wmp_core::session::StoreError),
}

/// The outbox as a [`Transport`]: the peer's outbound messages land in the
/// log, and the SSE route reads them. Inbound never travels through here —
/// the `POST /wmp` route is the inbound path — so reading refuses.
pub struct OutboxTransport {
    outbox: std::sync::Arc<Outbox>,
}

impl OutboxTransport {
    /// The transport over the given log.
    pub fn new(outbox: std::sync::Arc<Outbox>) -> Self {
        Self { outbox }
    }

    /// The log the transport writes to (the routes share the instance).
    pub fn outbox(&self) -> &std::sync::Arc<Outbox> {
        &self.outbox
    }
}

impl Transport for OutboxTransport {
    fn read_message(&self) -> Result<Vec<u8>, TransportError> {
        // The POST route is the inbound path; the transport only writes.
        Err(TransportError::Closed)
    }

    fn write_message(&self, data: &[u8]) -> Result<(), TransportError> {
        // A poisoned log refuses the write (issue #237): the peer's send
        // fails and the caller learns its notification did not land —
        // the same refusal shape wmp-core's channel transport answers a
        // poison with.
        self.outbox
            .write(data)
            .map_err(|_| TransportError::Other("poisoned".to_owned()))?;
        Ok(())
    }

    fn close(&self) -> Result<(), TransportError> {
        // The outbox is not a connection: the SSE subscribers close on
        // their own, the log is the durable side.
        Ok(())
    }
}

/// The `wmp.session_id` a JSON-RPC envelope's params carry, or the empty
/// key when none does.
fn session_of(message: &[u8]) -> String {
    serde_json::from_slice::<serde_json::Value>(message)
        .ok()
        .and_then(|value| {
            value
                .pointer("/params/wmp/session_id")
                .and_then(|v| v.as_str())
                .map(str::to_owned)
        })
        .unwrap_or_default()
}

/// Recursively removes secrets before any event is retained or broadcast.
/// OID4VCI progress carries grant and PKCE objects, not just completion
/// results, so the filter applies to every method and every nesting depth.
fn redact(message: &[u8]) -> Vec<u8> {
    let Ok(mut value) = serde_json::from_slice::<serde_json::Value>(message) else {
        return message.to_vec();
    };
    let state = presentation_state(&value).map(str::to_owned);
    redact_value(&mut value, None);
    if let (Some(state), Some(serde_json::Value::Object(sign))) =
        (state, value.pointer_mut("/params/params"))
    {
        sign.insert("state".to_owned(), serde_json::Value::String(state));
    }
    serde_json::to_vec(&value).unwrap_or_else(|_| message.to_vec())
}

/// WMP OpenID4x §7.7 requires the wallet to seal the verifier's state
/// inside direct_post.jwt. Preserve that one string on the signing ask.
/// OAuth issuance state and every nested member still undergo redaction.
fn presentation_state(message: &serde_json::Value) -> Option<&str> {
    let params = message.get("params")?;
    let sign = params.get("params")?;
    if message.get("method")?.as_str()? != wmp_core::methods::METHOD_FLOW_START
        || params.get("flow_type")?.as_str()? != "sign"
        || sign.get("action")?.as_str()? != "sign_presentation"
        || sign.get("response_mode")?.as_str()? != "direct_post.jwt"
        || !sign.get("response_encryption")?.is_object()
    {
        return None;
    }
    sign.get("state")?.as_str()
}

/// Secret member names from OAuth/OID4VCI grant, token, PKCE and user-code
/// structures. Withholding the whole member emits only non-secret progress.
fn redact_value(value: &mut serde_json::Value, parent: Option<&str>) {
    const WITHHELD: [&str; 13] = [
        "refresh_token",
        "dpop_jwk",
        "dpop_key_id",
        "pre-authorized_code",
        "pre_authorized_code",
        "code_verifier",
        "tx_code",
        "transaction_code",
        "transaction_codes",
        "authorization_code",
        "authorization_response_code",
        "access_token",
        "state",
    ];
    match value {
        serde_json::Value::Object(object) => {
            let is_authorization_response = object.contains_key("state")
                || matches!(
                    parent,
                    Some("authorization_response" | "authorizationResponse")
                );
            for member in WITHHELD {
                object.remove(member);
            }
            // OAuth's authorization response uses the generic member name
            // `code` (RFC 6749 §4.1.2). Remove it only in that context, not
            // JSON-RPC error codes or non-secret diagnostic codes.
            if is_authorization_response {
                object.remove("code");
            }
            for (key, child) in object.iter_mut() {
                redact_value(child, Some(key));
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                redact_value(item, parent);
            }
        }
        _ => {}
    }
}

// ─── The shared-outbox trait over the memory log (issue #65) ──────────────

/// The memory log AS the shared outbox: the deployment's default backend.
/// The trait's [`SharedOutbox::write`](crate::shared_outbox::SharedOutbox::write) takes the session and the
/// **already-redacted** data (the redaction stays the transport's job —
/// a shared store never sees the withheld members); the memory log's own
/// [`Outbox::write`] derives the session from the message, so the adapter
/// re-derives and writes the redacted bytes directly.
impl crate::shared_outbox::SharedOutbox for Outbox {
    fn write(
        &self,
        session: &str,
        data: &[u8],
    ) -> Result<LoggedEvent, crate::shared_outbox::LogError> {
        let mut logs = self
            .logs
            .lock()
            .map_err(|_| crate::shared_outbox::LogError::Poisoned)?;
        let log = logs
            .entry(session.to_owned())
            .or_insert_with(SessionLog::new);
        Ok(log.push(data.to_vec()))
    }

    fn replay(&self, session: &str, last_id: u64) -> Result<Vec<LoggedEvent>, ReplayError> {
        Outbox::replay(self, session, last_id)
    }

    fn subscribe(
        &self,
        session: &str,
    ) -> Result<tokio::sync::broadcast::Receiver<LoggedEvent>, crate::shared_outbox::LogError> {
        Outbox::subscribe(self, session).map_err(|_| crate::shared_outbox::LogError::Poisoned)
    }

    fn subscriber_count(&self, session: &str) -> Result<usize, crate::shared_outbox::LogError> {
        Outbox::subscriber_count(self, session)
            .map_err(|_| crate::shared_outbox::LogError::Poisoned)
    }
}
