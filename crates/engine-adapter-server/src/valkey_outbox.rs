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

use std::sync::Arc;

use fred::prelude::*;
use tokio::sync::broadcast;

use crate::outbox::{LoggedEvent, RETAIN};
use crate::shared_outbox::{OutboxError, ReplayFailure, SharedOutbox};
use crate::valkey::Valkey;

/// The live-tail broadcasters, per session. The pub/sub listener and the
/// outbox share one map, so a subscriber the outbox adds receives what the
/// listener forwards.
type Channels = Arc<dashmap::DashMap<String, broadcast::Sender<LoggedEvent>>>;

/// The Valkey-backed shared outbox.
pub struct ValkeyOutbox {
    valkey: Valkey,
    /// The live-tail broadcasters: the pub/sub listener feeds them, the
    /// SSE route subscribes.
    channels: Channels,
}

impl ValkeyOutbox {
    /// Connects to the store at `url` (a RESP URL: `valkey://` or
    /// `redis://`) and starts the pub/sub listener.
    pub fn new(url: &str) -> Result<Self, String> {
        let outbox = Self {
            valkey: Valkey::connect(url)?,
            channels: Channels::default(),
        };
        outbox.listen();
        Ok(outbox)
    }

    /// The pub/sub listener: feeds every session's broadcaster from the
    /// store's channel. One pattern subscription (`wmp:outbox:*:ch`) serves
    /// every session, and the client subscribes again after each reconnect.
    /// A listener failure silences the live tail, and the replay still
    /// holds every event; the failure goes to the log.
    fn listen(&self) {
        // A dedicated client: a subscribed connection refuses every other
        // command, so the listener never shares the writer's.
        let client = self.valkey.subscriber();
        let channels = self.channels.clone();
        self.valkey.handle().spawn(async move {
            if let Err(err) = client.init().await {
                eprintln!("engine: the valkey outbox listener cannot connect: {err}");
                return;
            }
            let resubscriber = client.manage_subscriptions();
            if let Err(err) = client.psubscribe("wmp:outbox:*:ch").await {
                eprintln!("engine: the valkey outbox listener cannot subscribe: {err}");
                resubscriber.abort();
                return;
            }
            let mut rx = client.message_rx();
            loop {
                let message = match rx.recv().await {
                    Ok(message) => message,
                    Err(err) => {
                        eprintln!("engine: the valkey outbox listener stopped: {err}");
                        resubscriber.abort();
                        return;
                    }
                };
                let channel = message.channel.to_string();
                let Some(session) = channel
                    .strip_prefix("wmp:outbox:")
                    .and_then(|rest| rest.strip_suffix(":ch"))
                else {
                    eprintln!("engine: the valkey outbox listener skips channel {channel}");
                    continue;
                };
                let event = match <fred::bytes::Bytes as FromValue>::from_value(message.value)
                    .map_err(|err| err.to_string())
                    .and_then(|payload| {
                        decode_published(&payload)
                            .ok_or_else(|| "the payload is not an event".to_owned())
                    }) {
                    Ok(event) => event,
                    Err(err) => {
                        eprintln!(
                            "engine: the valkey outbox listener skips an event of {session}: {err}"
                        );
                        continue;
                    }
                };
                forward(&channels, session, event);
            }
        });
    }
}

/// Hands `event` to the session's live subscribers. A broadcaster whose
/// subscribers are all gone is removed: the replay holds the event, and the
/// next subscriber creates a new broadcaster.
fn forward(channels: &Channels, session: &str, event: LoggedEvent) {
    let delivered = match channels.get(session) {
        Some(sender) => sender.send(event).is_ok(),
        None => return,
    };
    if !delivered {
        channels.remove_if(session, |_, sender| sender.receiver_count() == 0);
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
    fn write(&self, session: &str, data: &[u8]) -> Result<LoggedEvent, OutboxError> {
        let client = &self.valkey.client;
        // INCR (the id), RPUSH (the entry), LTRIM (the window), PUBLISH
        // (the live tail). The id sequence serializes concurrent appends.
        let id = self
            .valkey
            .run(async {
                let id: u64 = client.incr(&key_seq(session)).await?;
                let entry = encode_published(&LoggedEvent {
                    id,
                    data: data.to_vec(),
                });
                client
                    .rpush::<(), _, _>(&key_log(session), entry.as_slice())
                    .await?;
                client
                    .ltrim::<(), _>(&key_log(session), -(RETAIN as i64), -1)
                    .await?;
                client
                    .publish::<(), _, _>(&key_channel(session), entry.as_slice())
                    .await?;
                Ok(id)
            })
            .map_err(|err| OutboxError::new(format!("the write for {session}: {err}")))?;
        Ok(LoggedEvent {
            id,
            data: data.to_vec(),
        })
    }

    fn replay(&self, session: &str, last_id: u64) -> Result<Vec<LoggedEvent>, ReplayFailure> {
        let client = &self.valkey.client;
        let entries: Vec<Vec<u8>> = self
            .valkey
            .run(async { client.lrange(&key_log(session), 0, -1).await })
            .map_err(|err| OutboxError::new(format!("the replay of {session}: {err}")))?;
        let events = entries
            .iter()
            .map(|entry| {
                decode_published(entry).ok_or_else(|| {
                    OutboxError::new(format!(
                        "the log of {session} holds an entry that is no event"
                    ))
                })
            })
            .collect::<Result<Vec<LoggedEvent>, OutboxError>>()?;
        let Some(oldest) = events.first().map(|event| event.id) else {
            // An empty log: a client past 0 claims to have seen something
            // behind it, which is a gap. A client at 0 missed nothing.
            if last_id == 0 {
                return Ok(Vec::new());
            }
            return Err(ReplayFailure::Gap);
        };
        if last_id != 0 && last_id.saturating_add(1) < oldest {
            // Below the retained window: the client must resume the session.
            return Err(ReplayFailure::Gap);
        }
        // A client at 0 replays the whole retained window (issue #72); past
        // 0, its gap.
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

    fn subscribe(&self, session: &str) -> broadcast::Receiver<LoggedEvent> {
        let sender = self
            .channels
            .entry(session.to_owned())
            .or_insert_with(|| {
                let (sender, _) = broadcast::channel(RETAIN);
                sender
            })
            .clone();
        sender.subscribe()
    }

    fn subscriber_count(&self, session: &str) -> usize {
        self.channels
            .get(session)
            .map(|sender| sender.receiver_count())
            .unwrap_or(0)
    }
}
