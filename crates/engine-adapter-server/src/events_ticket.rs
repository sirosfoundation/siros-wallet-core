//! The event-stream ticket (wmp-transport §4.3.1): a browser `EventSource`
//! cannot set an `Authorization` header, so a client that cannot obtain one
//! authenticates its stream with a **single-use ticket** — minted by an
//! authenticated `POST /wmp/events/ticket` and redeemed by the `GET` that
//! opens the stream.
//!
//! A ticket carries at least 128 bits from a cryptographically secure
//! source, is single-use, valid for at most 60 seconds, and is bound to one
//! session, one principal and the cursor it was issued for. The server
//! redeems it when the stream opens and refuses one that is expired, used,
//! or bound to another session or principal with `401`. A ticket is
//! accepted **only** on the event-stream GET; it is not a credential for
//! any other request. The ticket is never logged, and the URL carrying it
//! must not be passed on in a `Referer`.

use std::sync::Mutex;

use rustc_hash::FxHashMap;

/// The most a ticket may live (wmp-transport §4.3.1: "valid for at most
/// 60 seconds").
pub const MAX_TICKET_TTL_SECS: i64 = 60;

/// One issued ticket: what it is bound to, and until when.
#[derive(Debug, Clone)]
pub struct TicketRecord {
    /// The session the ticket was minted for.
    pub session_id: String,
    /// The owner key of the principal it was minted for.
    pub principal_id: String,
    /// The `last_event_id` it was issued for (empty = from now).
    pub cursor: String,
    /// When it expires, unix seconds.
    pub expires_at: i64,
}

/// Why the ticket box cannot answer. The route answers `503`, as for every other store failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum TicketError {
    /// The crypto source answered no entropy, so no ticket is minted.
    #[error("the ticket source is unavailable")]
    Entropy,
    /// The box's lock is poisoned, so no ticket is stored or redeemed.
    #[error("the ticket store's lock is poisoned")]
    Poisoned,
}

/// The issued tickets of one server (wmp-transport §4.3.1). A ticket is
/// minted by one instance and redeemed by whichever instance serves the
/// stream GET — a deployment behind a load balancer shares the box's
/// backing store the way it shares the session store, and the single-use
/// redeem is the whole point: a replayed ticket answers `401`.
#[derive(Default)]
pub struct TicketBox {
    tickets: Mutex<FxHashMap<String, TicketRecord>>,
}

impl TicketBox {
    /// An empty box: no ticket has been issued.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Mints a ticket bound to `session_id`, `principal_id` and `cursor`,
    /// expiring at most [`MAX_TICKET_TTL_SECS`] from `now`
    /// (wmp-transport §4.3.1). Answers the ticket and its `expires_in`.
    ///
    /// The entropy: at least 128 bits from the crypto source (§4.3.1);
    /// a source that cannot answer mints no ticket — the route answers
    /// `503`, never a guessable ticket.
    ///
    /// # Errors
    ///
    /// [`TicketError::Entropy`] when the source answers nothing, and
    /// [`TicketError::Poisoned`] when the box cannot store the ticket: a
    /// ticket the box does not hold is never handed out.
    pub fn issue(
        &self,
        entropy: &wmp_core::sessionservice::EntropyFn,
        session_id: &str,
        principal_id: &str,
        cursor: &str,
        now: i64,
    ) -> Result<(String, i64), TicketError> {
        let mut raw = [0u8; 16]; // 128 bits, §4.3.1
        if !entropy(&mut raw) {
            return Err(TicketError::Entropy);
        }
        let ticket = wmp_core::token::base64url_unpadded(&raw);
        let expires_at = now + MAX_TICKET_TTL_SECS;
        let mut tickets = self.tickets.lock().map_err(|_| TicketError::Poisoned)?;
        // Drop what expired while issuing.
        tickets.retain(|_, record| record.expires_at > now);
        tickets.insert(
            ticket.clone(),
            TicketRecord {
                session_id: session_id.to_owned(),
                principal_id: principal_id.to_owned(),
                cursor: cursor.to_owned(),
                expires_at,
            },
        );
        Ok((ticket, MAX_TICKET_TTL_SECS))
    }

    /// Takes a ticket for `session_id` and `principal_id` (wmp-transport
    /// §4.3.1): single-use — redeemed or not, it is spent — at most
    /// [`MAX_TICKET_TTL_SECS`] old, and bound to exactly that session and
    /// principal. Answers the cursor it was issued for, or `None` for a
    /// ticket that is expired, used, or bound to another session or
    /// principal (the stream answers `401`).
    ///
    /// # Errors
    ///
    /// [`TicketError::Poisoned`] when the box cannot be read: the stream
    /// answers `503`, since the ticket's state is unknown.
    pub fn redeem(
        &self,
        ticket: &str,
        session_id: &str,
        principal_id: &str,
        now: i64,
    ) -> Result<Option<String>, TicketError> {
        let mut tickets = self.tickets.lock().map_err(|_| TicketError::Poisoned)?;
        // Single-use: spent either way.
        let Some(record) = tickets.remove(ticket) else {
            return Ok(None);
        };
        if record.expires_at <= now {
            return Ok(None);
        }
        if record.session_id != session_id || record.principal_id != principal_id {
            return Ok(None);
        }
        Ok(Some(record.cursor))
    }
}
