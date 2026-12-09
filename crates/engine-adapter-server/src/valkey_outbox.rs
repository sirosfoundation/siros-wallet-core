//! The Valkey-backed shared outbox (issue #65): the engine's outbound event
//! log behind a shared store (a Valkey server — the RESP-compatible open
//! source store, via `fred`, "an async client for Redis and Valkey"), so a
//! multi-replica deployment's SSE replay and resume counts read the same
//! truth from any replica.
//!
//! The layout (one key family per session):
//!
//! - `wmp:outbox:{session}:seq` — the next event id (INCR: concurrent
//!   appends from any replica serialize here);
//! - `wmp:outbox:{session}:log` — a LIST of the retained events;
//! - `wmp:outbox:{session}:ch` — a pub/sub channel for the live tail.
//!
//! The retention window: the write trims the log to [`RETAIN`] entries
//! after each append — the same window the memory log keeps.
//!
//! No lease, no ownership (the trait's documented failure model): the log
//! is append-only and per-session; the client dedupes by event id.

use fred::prelude::*;
use std::sync::Arc;
use tokio::sync::broadcast;

use crate::outbox::{LoggedEvent, RETAIN};
use crate::shared_outbox::{LogError, ReplayError, SharedOutbox};

/// The Valkey-backed shared outbox.
pub struct ValkeyOutbox {
    client: Client,
    /// The store's URL: the pub/sub listener builds its own dedicated
    /// client from it (a subscribed connection refuses every other
    /// command — the listener can never share the writer's).
    url: String,
    /// The runtime the async client and its pub/sub listener live on: the
    /// trait's methods are sync (the SSE route calls them from its
    /// handler), so they drive the client through this runtime's handle.
    /// The listener (`tokio::spawn`) needs a running reactor, hence the
    /// dedicated one rather than `Handle::try_current` (the caller's
    /// context may have none — a plain `#[test]`).
    runtime: tokio::runtime::Handle,
    /// The live-tail broadcasters, per session: the pub/sub listener feeds
    /// them, the SSE route subscribes. Shared with the listener — a
    /// clone of the `DashMap` is a snapshot of an empty map, and every
    /// subscriber that arrives after construction would be invisible to
    /// the listener forever (#227).
    channels: Arc<dashmap::DashMap<String, broadcast::Sender<LoggedEvent>>>,
}

impl ValkeyOutbox {
    /// Connects to the store at `url` (a RESP URL: `valkey://` or
    /// `redis://` — either protocol-identical form) and starts the pub/sub
    /// listener.
    pub fn new(url: &str) -> Result<Self, String> {
        let config =
            Config::from_url(url).map_err(|err| format!("the valkey url does not parse: {err}"))?;
        // A dedicated multi-thread runtime: the client's pub/sub listener
        // spawns on it (`listen`), and the sync trait methods drive the
        // client through its handle.
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .map_err(|err| format!("the valkey runtime failed: {err}"))?;
        let handle = runtime.handle().clone();
        let client = handle
            .block_on(async {
                let client = Client::new(config, None, None, None);
                client.init().await?;
                Ok::<Client, fred::error::Error>(client)
            })
            .map_err(|err| format!("the valkey connection failed: {err}"))?;
        // The runtime never drops: the outbox outlives it, the listener
        // runs on it for the process's life (the engine server is a
        // long-running daemon; a drop would strand the listener mid-task).
        std::mem::forget(runtime);
        let url = url.to_owned();
        let outbox = Self {
            client: client.clone(),
            url: url.clone(),
            runtime: handle.clone(),
            channels: Arc::new(dashmap::DashMap::new()),
        };
        // The listener spawns ON the dedicated runtime (a plain
        // tokio::spawn from this sync context has no reactor; the
        // handle's spawn is the runtime-context call).
        outbox.listen_on(&handle);
        Ok(outbox)
    }

    /// The pub/sub listener: feeds every session's broadcaster from the
    /// store's channel. One pattern subscription (`wmp:outbox:*:ch`) for
    /// every session.
    ///
    /// **The cursor and the lag (#294):** fred's message channel is a
    /// bounded broadcast (capacity 32 by default); a burst the listener
    /// cannot drain answers `Lagged`, which must not end the loop — a
    /// listener that stops silently stops delivering live events until
    /// the process restarts. On a lag the listener re-syncs from its
    /// cursor: for every session it has seen that has a live receiver, it
    /// re-reads the session's log and delivers every event after the
    /// cursor. The redelivery is safe (wmp-transport §4.3.3: the client
    /// dedupes by event id) and bounded by the retained window — the
    /// events a lag dropped below the window are the resume's, not the
    /// live tail's (§4.3.4).
    ///
    /// The spawn goes through an explicit handle: `tokio::spawn` needs a
    /// running reactor, which the dedicated runtime IS even when the
    /// constructor's caller has none (a plain `#[test]`).
    fn listen_on(&self, handle: &tokio::runtime::Handle) {
        let url = self.url.clone();
        let channels = Arc::clone(&self.channels);
        // The re-sync reads the log through the WRITER's client: the
        // listener's own connection is subscribed, and a subscribed
        // connection refuses every other command.
        let writer = self.client.clone();
        handle.spawn(async move {
            // A dedicated client: a subscribed connection refuses every
            // other command, so the listener can never share the writer's.
            let Ok(config) = Config::from_url(&url) else {
                return;
            };
            let client = Client::new(config, None, None, None);
            if client.init().await.is_err() {
                return;
            }
            // The pattern channel: every session's events ride
            // `wmp:outbox:*:ch`, the session parsed out of the channel name.
            if client.psubscribe("wmp:outbox:*:ch").await.is_err() {
                return;
            }
            // The listener's cursor: the newest event id observed per
            // session. On a lag it names what the re-sync must deliver.
            let mut cursors: rustc_hash::FxHashMap<String, u64> = rustc_hash::FxHashMap::default();
            let mut rx = client.message_rx();
            loop {
                let message = match rx.recv().await {
                    Ok(message) => message,
                    // The listener fell behind fred's bounded message
                    // channel: re-sync from the cursor and keep listening
                    // instead of stopping (#294).
                    Err(broadcast::error::RecvError::Lagged(_)) => {
                        resync_from_cursors(&writer, &channels, &mut cursors).await;
                        continue;
                    }
                    // The store's client is gone; nothing more can arrive.
                    // Resubscribing after a reconnect is #227's remaining
                    // listener work (the SubscriberClient and a reconnect
                    // policy), not this one.
                    Err(broadcast::error::RecvError::Closed) => break,
                };
                let channel = message.channel.to_string();
                let Some(session) = channel
                    .strip_prefix("wmp:outbox:")
                    .and_then(|rest| rest.strip_suffix(":ch"))
                else {
                    continue;
                };
                // The payload rides as a bulk string; fred's FromValue
                // (Bytes) carries it.
                let payload: fred::bytes::Bytes =
                    match <_ as fred::types::FromValue>::from_value(message.value) {
                        Ok(payload) => payload,
                        Err(_) => continue,
                    };
                let payload: Vec<u8> = payload.as_ref().to_vec();
                let Some(event) = decode_published(&payload) else {
                    continue;
                };
                if let Some(sender) = channels.get(session) {
                    // A subscriber gone is not an error: it reconnects
                    // through the log (the same rule as the in-memory
                    // outbox's broadcast).
                    let _ = sender.send(event.clone());
                }
                cursors.insert(session.to_owned(), event.id);
            }
        });
    }
}

/// Re-syncs every live-received session from the listener's cursor: the
/// events a lag dropped are re-delivered from the log (the truth), and
/// the cursor advances to what was delivered (#294).
///
/// A session whose channel has no live receiver is skipped: the SSE
/// route replays a fresh subscriber's gap from its own `Last-Event-ID`
/// (§4.3.3), so the re-sync serves only the receivers already attached.
async fn resync_from_cursors(
    writer: &Client,
    channels: &dashmap::DashMap<String, broadcast::Sender<LoggedEvent>>,
    cursors: &mut rustc_hash::FxHashMap<String, u64>,
) {
    for session in cursors.keys().cloned().collect::<Vec<String>>() {
        let Some(cursor) = cursors.get(&session).copied() else {
            continue;
        };
        let Some(sender) = channels.get(&session) else {
            continue;
        };
        if sender.receiver_count() == 0 {
            continue;
        }
        let entries: Vec<Vec<u8>> = match writer.lrange(key_log(&session), 0, -1).await {
            Ok(entries) => entries,
            Err(err) => {
                // The re-sync is a repair, not the log's own truth: a
                // store that cannot answer leaves the listening to the
                // next event and the replay to the route (§4.3.4).
                eprintln!("engine: valkey outbox resync for {session} failed: {err}");
                continue;
            }
        };
        let mut newest = cursor;
        for entry in &entries {
            let Some(event) = decode_published(entry) else {
                continue;
            };
            if event.id > cursor {
                let _ = sender.send(event.clone());
            }
            newest = newest.max(event.id);
        }
        drop(sender);
        cursors.insert(session, newest);
    }
}

/// One published event's wire form: `id` as a decimal string, `|`, the
/// data — a bulk string. The listener parses it back.
fn encode_published(event: &LoggedEvent) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + event.data.len());
    out.extend_from_slice(event.id.to_string().as_bytes());
    out.push(b'|');
    out.extend_from_slice(&event.data);
    out
}

fn decode_published(payload: &[u8]) -> Option<LoggedEvent> {
    let at = payload.iter().position(|&b| b == b'|')?;
    let id = std::str::from_utf8(payload.get(..at)?).ok()?.parse().ok()?;
    Some(LoggedEvent {
        id,
        data: payload.get(at + 1..)?.to_vec(),
    })
}

fn key_seq(session: &str) -> String {
    format!("wmp:outbox:{session}:seq")
}
fn key_log(session: &str) -> String {
    format!("wmp:outbox:{session}:log")
}
fn key_channel(session: &str) -> String {
    format!("wmp:outbox:{session}:ch")
}

impl SharedOutbox for ValkeyOutbox {
    fn write(&self, session: &str, data: &[u8]) -> Result<LoggedEvent, LogError> {
        let client = self.client.clone();
        // INCR (the id), RPUSH (the entry), LTRIM (the window), PUBLISH
        // (the live tail): one task, atomic-enough at the store (the id
        // sequence serializes the concurrent appends).
        //
        // A failed write reports itself — never a fabricated event id 1
        // the caller would stream as truth (#227): the send fails
        // visibly and the client's cursor never moves on a lie.
        let id: u64 = self
            .runtime
            .block_on(async {
                let id: u64 = client.incr(&key_seq(session)).await?;
                let entry = encode_published(&LoggedEvent {
                    id,
                    data: data.to_vec(),
                });
                let _: () = client.rpush(&key_log(session), entry.as_slice()).await?;
                // The window: keep the newest RETAIN entries, then the live
                // tail.
                let _: () = client
                    .ltrim(&key_log(session), -(RETAIN as i64), -1)
                    .await?;
                let _: () = client
                    .publish(&key_channel(session), entry.as_slice())
                    .await?;
                Ok::<u64, fred::error::Error>(id)
            })
            .map_err(|err| {
                // The store failure is named (issue #65's diagnostics
                // ride the log) and the caller learns the event was not
                // logged (#227, issue #237: never a fabricated id).
                eprintln!("engine: valkey outbox write for {session} failed: {err}");
                LogError::Store(err.to_string())
            })?;
        Ok(LoggedEvent {
            id,
            data: data.to_vec(),
        })
    }

    fn replay(&self, session: &str, last_id: u64) -> Result<Vec<LoggedEvent>, ReplayError> {
        let client = self.client.clone();
        // A read that fails answers the store's failure — never an empty
        // log: the client would see no gap and miss every event (#227);
        // the route answers 503 and the client retries the stream.
        let entries: Vec<Vec<u8>> = self
            .runtime
            .block_on(async { client.lrange::<_, _>(&key_log(session), 0, -1).await })
            .map_err(|err| {
                // An unreadable store never reads as an empty log (#227,
                // issue #237: the failure is named and the answer is the
                // Store error, never a silent skip).
                eprintln!("engine: valkey outbox replay for {session} failed: {err}");
                ReplayError::Store(wmp_core::session::StoreError::Backend(format!(
                    "the valkey outbox read for {session} failed: {err}"
                )))
            })?;
        let mut events = Vec::with_capacity(entries.len());
        for entry in &entries {
            // An entry that does not decode is corruption, not a
            // skip: silently dropping it would hide an event the
            // client's cursor names (#227).
            let event = decode_published(entry).ok_or_else(|| {
                ReplayError::Store(wmp_core::session::StoreError::Backend(
                    "the retained log holds an undecodable entry".to_owned(),
                ))
            })?;
            events.push(event);
        }
        let Some(oldest) = events.first().map(|event| event.id) else {
            // An empty log: a client past 0 claims to have seen something
            // behind it — a gap; a client at 0 missed nothing (the empty
            // session's whole truth is the live stream).
            if last_id == 0 {
                return Ok(Vec::new());
            }
            return Err(ReplayError::Gap);
        };
        // A cursor at u64::MAX is past the newest event, not an addition
        // that wraps to a false gap (wmp-transport §4.3.3: past the
        // newest, nothing is replayed; #230).
        if last_id != 0 && last_id.checked_add(1).is_some_and(|next| next < oldest) {
            // Below the retained window: the client must resume the session.
            return Err(ReplayError::Gap);
        }
        // A client at 0 replays the whole retained window (issue #72);
        // past 0, its gap.
        let after = if last_id == 0 {
            oldest.saturating_sub(1)
        } else {
            last_id
        };
        Ok(events
            .into_iter()
            .filter(|event| event.id > after)
            .collect())
    }

    fn subscribe(&self, session: &str) -> Result<broadcast::Receiver<LoggedEvent>, LogError> {
        let sender = self
            .channels
            .entry(session.to_owned())
            .or_insert_with(|| {
                let (sender, _) = broadcast::channel(RETAIN);
                sender
            })
            .clone();
        Ok(sender.subscribe())
    }

    fn subscriber_count(&self, session: &str) -> Result<usize, LogError> {
        Ok(self
            .channels
            .get(session)
            .map(|sender| sender.receiver_count())
            .unwrap_or(0))
    }
}
