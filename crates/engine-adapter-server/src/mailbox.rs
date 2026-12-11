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
//! The ack model: the recipient marks entries by id (`received`/`read`/
//! `processed`/`failed`/`rejected`, the ack statuses). An entry
//! acknowledged `received`, `read` or `processed` is never redelivered
//! (wmp-core §5.3.1): its payload is freed at the ack, its id and status
//! stay as a marker so a repeated deliver with the same id is still one
//! delivery, and `poll` skips it. One acknowledged `failed` or
//! `rejected` stays queued for its retry.
//!
//! **The retention model (#269, #282):** wmp-core §5.3 defines the ack
//! statuses and says nothing about when the server may drop an entry —
//! the spec question (#269, Q14) is open, so an acknowledged entry stays
//! until its session ends, which holds under every answer ("the mailbox
//! goes when its session ends"). [`Mailbox::release_session`] is that
//! end-of-session release; [`Mailbox::release_acknowledged`] is the
//! per-acknowledged-entry release path, composed for the retention sweep
//! to call once #269's semantics land (§5.3.1's "server-default retention"
//! is the deployment's knob to set; this engine's default keeps entries).

use std::sync::Mutex;

use rustc_hash::FxHashMap;
use wmp_core::methods::MessageDeliverParams;

/// One mailbox entry: the delivery envelope + the message id + the ack
/// state.
#[derive(Debug, Clone)]
pub struct MailboxEntry {
    /// The message id (the sender's `message_id` or the derived one).
    pub id: String,
    /// The delivered envelope, JSON, sender-preserved.
    pub message: Vec<u8>,
    /// The unix seconds the delivery arrived.
    pub at: i64,
    /// The ack state: `received`/`read`/`processed`/`failed` (wmp-core's
    /// ACK_*), empty until the first ack.
    pub ack: String,
    /// When the entry was first acknowledged, unix seconds; 0 until the
    /// first ack (#269): the retention clock of an acknowledged entry
    /// starts at its first ack, not at its delivery.
    pub acked_at: i64,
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

    /// Delivers one message to each recipient session: the mailbox entry
    /// (ordered, appended) per `to`, answering the entries' ids. A
    /// poisoned lock refuses the whole delivery ([`PoisonedLock`](crate::PoisonedLock), issue
    /// #237) — nothing was written, so no recipient holds a half-written
    /// box.
    pub fn deliver(
        &self,
        params: &MessageDeliverParams,
        message_id: &str,
        message: &[u8],
        at: i64,
    ) -> Result<Vec<(String, MailboxEntry)>, crate::PoisonedLock> {
        // A poison never reads as a healthy (empty) box: the lock's
        // owner died mid-mutation, the entries may be half-written
        // (issue #237). The caller refuses or logs; nothing here.
        let mut boxes = self.boxes.lock().map_err(|_| crate::PoisonedLock)?;
        Ok(params
            .to
            .iter()
            .filter(|to| !to.is_empty())
            .map(|to| {
                let box_entries = boxes.entry((*to).clone()).or_default();
                // A repeated deliver with the same id has the effect of
                // one delivery (wmp-core §5.3.1): an id the box still
                // holds — an entry, or the marker of an acknowledged one —
                // is not enqueued again. The answer names the entry the
                // id already has, so the push and the replay stay keyed
                // to one delivery.
                if let Some(entry) = box_entries.iter().find(|entry| entry.id == message_id) {
                    return ((*to).clone(), entry.clone());
                }
                let entry = MailboxEntry {
                    id: message_id.to_owned(),
                    message: message.to_vec(),
                    at,
                    ack: String::new(),
                    acked_at: 0,
                };
                box_entries.push(entry.clone());
                ((*to).clone(), entry)
            })
            .collect())
    }

    /// The entries after `since` (a message id; empty = every entry),
    /// oldest first, up to `limit` (None = the whole box). A poisoned
    /// lock refuses the read ([`PoisonedLock`](crate::PoisonedLock), issue #237): the poll
    /// answers `-32603` instead of serving the half-written box as if
    /// it were a consistent (even empty) one.
    pub fn poll(
        &self,
        session: &str,
        since: &str,
        limit: Option<i64>,
    ) -> Result<Vec<MailboxEntry>, crate::PoisonedLock> {
        let boxes = self.boxes.lock().map_err(|_| crate::PoisonedLock)?;
        let Some(entries) = boxes.get(session) else {
            return Ok(Vec::new());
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
        Ok(entries
            .iter()
            // An entry acknowledged received, read or processed is never
            // redelivered (wmp-core 5.3.1) — the poll is the redelivery
            // surface of a wallet without the SSE stream. One
            // acknowledged failed or rejected stays queued: its retry is
            // this poll's own business.
            .filter(|entry| !frees_entry(&entry.ack))
            .skip(after)
            .take(limit.map_or(usize::MAX, |limit| limit.max(0) as usize))
            .cloned()
            .collect())
    }

    /// Marks the entries (by id) with the ack status at `now`, answering
    /// how many matched. The first mark stamps
    /// [`MailboxEntry::acked_at`](#269) — the entry's retention clock.
    /// A poisoned lock refuses the marks ([`crate::PoisonedLock`],
    /// issue #237): the caller names the drop — a mark that silently
    /// did not happen reads the sender's message as undelivered
    /// forever.
    pub fn ack(
        &self,
        now: i64,
        session: &str,
        ids: &[String],
        status: &str,
    ) -> Result<usize, crate::PoisonedLock> {
        let mut boxes = self.boxes.lock().map_err(|_| crate::PoisonedLock)?;
        let Some(entries) = boxes.get_mut(session) else {
            return Ok(0);
        };
        let marked = entries
            .iter_mut()
            .filter(|entry| ids.contains(&entry.id))
            .map(|entry| {
                if entry.acked_at == 0 {
                    entry.acked_at = now;
                }
                entry.ack = status.to_owned();
                if frees_entry(status) {
                    // The entry is never redelivered: the payload is
                    // freed at the ack (wmp-core 5.3.1 — the freeing is
                    // the server's to do by the entry's expiry at the
                    // latest); the id, the status and the retention
                    // clock stay as the marker that keeps a repeated
                    // deliver to one delivery.
                    entry.message = Vec::new();
                }
            })
            .count();
        Ok(marked)
    }

    /// Releases the session's whole box (#282, #269): the session has
    /// ended — `wmp.session.close` deleted it (§4.3), or the expiry
    /// sweep removed it (§4.5's `-31001` is the only answer a dead
    /// session gives) — and under every retention option the mailbox
    /// goes when its session ends. Answers how many entries went.
    pub fn release_session(&self, session: &str) -> usize {
        if session.is_empty() {
            return 0;
        }
        let mut boxes = self.boxes.lock().unwrap_or_else(|p| p.into_inner());
        boxes.remove(session).map_or(0, |entries| entries.len())
    }

    /// Releases the session's acknowledged entries — those first
    /// acknowledged at or before `before` — answering how many went
    /// (#269's release path; §5.3.1 names "server-default retention" as
    /// the deployment's decision, and this engine's default makes no
    /// such drop before the session ends). Unacknowledged entries stay.
    pub fn release_acknowledged(&self, session: &str, before: i64) -> usize {
        let mut boxes = self.boxes.lock().unwrap_or_else(|p| p.into_inner());
        let Some(entries) = boxes.get_mut(session) else {
            return 0;
        };
        let before_count = entries.len();
        entries
            .retain(|entry| entry.ack.is_empty() || entry.acked_at == 0 || entry.acked_at > before);
        before_count - entries.len()
    }

    /// The session ids that hold a box (the retention sweep's candidate
    /// set, #282: an id the store no longer holds releases).
    pub fn session_ids(&self) -> Vec<String> {
        let boxes = self.boxes.lock().unwrap_or_else(|p| p.into_inner());
        boxes.keys().cloned().collect()
    }
}

/// Whether an acknowledgment status ends the entry's redelivery
/// (wmp-core §5.3.1): `received`, `read` and `processed` do; `failed` and
/// `rejected` leave the entry queued for its retry.
fn frees_entry(status: &str) -> bool {
    matches!(
        status,
        wmp_core::methods::ACK_RECEIVED
            | wmp_core::methods::ACK_READ
            | wmp_core::methods::ACK_PROCESSED
    )
}
