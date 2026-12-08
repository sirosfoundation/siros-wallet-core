//! The engine's message mailbox (issue #77): the store `wmp.message.poll`
//! reads from and `wmp.message.deliver` writes into, per session.
//!
//! The delivery model: a `deliver` names its recipients (`to`), each a
//! session id (W2W: the wallet the counterparty's invitation bootstrapped).
//! The message lands in each recipient session's mailbox (ordered, the
//! sender's envelope preserved) AND on its outbox (the SSE stream delivers
//! it live; the replay serves the reconnect) — so a connected wallet
//! receives it pushed, a reconnecting wallet replays it, and a polling
//! wallet pulls it.
//!
//! The ack model: the recipient marks entries by id with an ack status
//! (`received`, `read`, `processed` or `failed`). The mailbox records the
//! status. `poll` answers every entry after its cursor, acked or not: it is
//! the pull of a wallet without the SSE stream, and it carries the same
//! messages the stream carried.

use std::sync::Mutex;

use rustc_hash::FxHashMap;
use wmp_core::methods::MessageDeliverParams;

/// One mailbox entry: the delivery envelope, the message id and the ack
/// state.
#[derive(Debug, Clone)]
pub struct MailboxEntry {
    /// The message id the deliver assigned.
    pub id: String,
    /// The delivered envelope, JSON, sender-preserved.
    pub message: Vec<u8>,
    /// The ack state: `received`/`read`/`processed`/`failed` (wmp-core's
    /// ACK_*), empty until the first ack.
    pub ack: String,
}

/// The per-session mailboxes.
#[derive(Default)]
pub struct Mailbox {
    boxes: Mutex<FxHashMap<String, Vec<MailboxEntry>>>,
}

impl Mailbox {
    /// An empty mailbox.
    pub fn new() -> Self {
        Self::default()
    }

    /// Appends one entry to the box of each non-empty `to` session, and
    /// answers those sessions in order.
    pub fn deliver(
        &self,
        params: &MessageDeliverParams,
        message_id: &str,
        message: &[u8],
    ) -> Vec<String> {
        let mut boxes = self.boxes.lock().unwrap_or_else(|p| p.into_inner());
        params
            .to
            .iter()
            .filter(|to| !to.is_empty())
            .map(|to| {
                boxes.entry(to.clone()).or_default().push(MailboxEntry {
                    id: message_id.to_owned(),
                    message: message.to_vec(),
                    ack: String::new(),
                });
                to.clone()
            })
            .collect()
    }

    /// The entries after `since`, oldest first, up to `limit` entries.
    ///
    /// - An empty `since` answers every entry.
    /// - A `since` the box does not hold also answers every entry, so a
    ///   client that lost its place reads the box again.
    /// - A `limit` of `None` answers the whole box.
    pub fn poll(&self, session: &str, since: &str, limit: Option<usize>) -> Vec<MailboxEntry> {
        let boxes = self.boxes.lock().unwrap_or_else(|p| p.into_inner());
        let Some(entries) = boxes.get(session) else {
            return Vec::new();
        };
        let after = if since.is_empty() {
            0
        } else {
            // The position after the `since` id's last occurrence.
            entries
                .iter()
                .rposition(|entry| entry.id == since)
                .map(|position| position + 1)
                .unwrap_or(0)
        };
        entries
            .iter()
            .skip(after)
            .take(limit.unwrap_or(usize::MAX))
            .cloned()
            .collect()
    }

    /// Marks the session's entries whose id `ids` names with the ack
    /// status.
    pub fn ack(&self, session: &str, ids: &[String], status: &str) {
        let mut boxes = self.boxes.lock().unwrap_or_else(|p| p.into_inner());
        for entry in boxes
            .get_mut(session)
            .into_iter()
            .flatten()
            .filter(|entry| ids.contains(&entry.id))
        {
            entry.ack = status.to_owned();
        }
    }
}
