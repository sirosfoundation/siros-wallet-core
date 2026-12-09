//! The Valkey-backed session and invitation stores (#109): the production
//! persistence for multi-replica deployments. The same `fred` client the
//! shared outbox uses (issue #65), behind the same `valkey` feature.
//!
//! The [`SessionStore`] and [`InvitationStore`] traits are the boundary;
//! this module provides the Valkey implementation. Sessions live at
//! `engine:sessions:<id>`, nonces at `engine:invitations:<nonce>`, each
//! with Valkey TTLs matching their expiry. A SET index (`engine:session-ids`)
//! tracks the live session ids for listing — the standard Redis pattern,
//! no SCAN needed. The store's `cleanup` sweeps the index for sessions
//! whose Valkey TTL has already expired (the skew-tolerance catch).
//!
//! **The failure model (#226):** every fred error, and every record that
//! does not decode, is a backend failure — [`StoreError::Backend`] on the
//! session side, [`InvitationError::Store`] on the invitation side — so
//! the callers answer `-32603` (wmp-core §3.8). A dead Valkey never reads
//! as "no such session" (`-31000`) or "invalid nonce" (`-31002`), the
//! answers that make clients drop their live session state and invitations
//! (#228); and it never reads as [`StoreError::Unsupported`], which makes
//! the session service run its non-atomic fallback paths.

use wmp_core::invitation::{Invitation, InvitationError, InvitationStore};
use wmp_core::session::{Session, SessionStore, StoreError};
use wmp_core::token::tokens_equal;

use fred::prelude::*;
use std::sync::Arc;

const SESSION_PREFIX: &str = "engine:sessions:";
const SESSION_INDEX: &str = "engine:session-ids";
const INVITATION_PREFIX: &str = "engine:invitations:";

/// The shared Valkey runtime + client (the same pattern as the outbox: a
/// dedicated tokio runtime the sync trait methods drive through `block_on`).
struct Valkey {
    client: Client,
    runtime: tokio::runtime::Handle,
}

impl Valkey {
    fn new(url: &str) -> Result<Self, String> {
        let config =
            Config::from_url(url).map_err(|err| format!("the valkey url does not parse: {err}"))?;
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
        std::mem::forget(runtime);
        Ok(Self {
            client,
            runtime: handle,
        })
    }
}

fn session_key(id: &str) -> String {
    format!("{SESSION_PREFIX}{id}")
}

/// One fred error, as the store's seams read it: a backend failure, never
/// a not-found and never "operation unsupported" (#226, #228).
fn backend(failure: fred::error::Error) -> StoreError {
    StoreError::Backend(format!("the valkey store failed: {failure}"))
}

/// The Valkey-backed [`SessionStore`]: sessions as JSON at
/// `engine:sessions:<id>` with Valkey TTLs, a SET index for listing.
pub struct ValkeySessionStore {
    valkey: Arc<Valkey>,
}

impl ValkeySessionStore {
    /// Connects to the Valkey store at `url` (a RESP URL: `valkey://` or
    /// `redis://`), starting the shared runtime.
    pub fn new(url: &str) -> Result<Self, String> {
        Ok(Self {
            valkey: Arc::new(Valkey::new(url)?),
        })
    }

    fn session_ttl(session: &Session) -> Option<Expiration> {
        session
            .expires_at
            .map(|exp| Expiration::EX((exp - session.created_at).max(0)))
    }

    fn read(&self, key: &str) -> Result<Option<Session>, StoreError> {
        let value: Option<Vec<u8>> = self
            .valkey
            .runtime
            .block_on(async { self.valkey.client.get(key).await })
            .map_err(backend)?;
        let Some(bytes) = value else {
            return Ok(None);
        };
        // A record that does not decode is a corrupt one, not a missing
        // one: a damaged store must not read as an empty one (#228).
        serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(|_| StoreError::Backend("the stored session does not decode".to_owned()))
    }

    fn ids(&self) -> Result<Vec<String>, StoreError> {
        self.valkey
            .runtime
            .block_on(async { self.valkey.client.smembers(SESSION_INDEX).await })
            .map_err(backend)
    }
}

impl SessionStore for ValkeySessionStore {
    fn create(&self, session: Session) -> Result<(), StoreError> {
        let key = session_key(&session.id);
        let value = serde_json::to_vec(&session)
            .map_err(|err| StoreError::Backend(format!("the session does not serialize: {err}")))?;
        let expire = Self::session_ttl(&session);
        self.valkey
            .runtime
            .block_on(async {
                let _: () = self
                    .valkey
                    .client
                    .set(&key, value, expire, None, false)
                    .await?;
                let _: () = self.valkey.client.sadd(SESSION_INDEX, &key).await?;
                Ok::<(), fred::error::Error>(())
            })
            .map_err(backend)
    }

    fn get(&self, id: &str) -> Result<Option<Session>, StoreError> {
        self.read(&session_key(id))
    }

    fn update(&self, session: Session) -> Result<(), StoreError> {
        self.create(session)
    }

    fn delete(&self, id: &str) -> Result<(), StoreError> {
        let key = session_key(id);
        self.valkey
            .runtime
            .block_on(async {
                let _: () = self.valkey.client.del(&key).await?;
                let _: () = self.valkey.client.srem(SESSION_INDEX, &key).await?;
                Ok::<(), fred::error::Error>(())
            })
            .map_err(backend)
    }

    fn get_by_metadata(
        &self,
        now: i64,
        key: &str,
        value: &str,
    ) -> Result<Vec<Session>, StoreError> {
        let all = self.list(now)?;
        Ok(all
            .into_iter()
            .filter(|sess| sess.metadata.get(key).is_some_and(|v| v == value))
            .collect())
    }

    fn list(&self, now: i64) -> Result<Vec<Session>, StoreError> {
        let keys = self.ids()?;
        let mut sessions = Vec::with_capacity(keys.len());
        for key in keys {
            // One unreadable key fails the listing: a store whose records
            // cannot be read must not answer as a shorter list (#228).
            if let Some(session) = self.read(&key)? {
                if !session.is_expired(now) {
                    sessions.push(session);
                }
            }
        }
        Ok(sessions)
    }

    fn cleanup(&self, now: i64) -> Result<usize, StoreError> {
        // Valkey's TTL expired most sessions; this sweep catches the skew
        // cases and cleans the index of dead keys.
        let keys = self.ids()?;
        let mut dead = Vec::new();
        for key in keys {
            let value: Option<Vec<u8>> = self
                .valkey
                .runtime
                .block_on(async { self.valkey.client.get(key.clone()).await })
                .map_err(backend)?;
            match value {
                None => dead.push(key), // the TTL expired the key; the index is stale
                Some(bytes) => {
                    if let Ok(session) = serde_json::from_slice::<Session>(&bytes) {
                        if session.is_expired(now) {
                            dead.push(key);
                        }
                    }
                }
            }
        }
        for key in &dead {
            // The removals report their own failure: a sweep that cannot
            // delete must not answer a count it did not remove.
            self.valkey
                .runtime
                .block_on(async {
                    let _: () = self.valkey.client.del(key).await?;
                    let _: () = self.valkey.client.srem(SESSION_INDEX, key).await?;
                    Ok::<(), fred::error::Error>(())
                })
                .map_err(backend)?;
        }
        Ok(dead.len())
    }

    fn rotate_resumption_token(
        &self,
        now: i64,
        id: &str,
        old_token: &str,
        new_token: &str,
        expires_at: Option<i64>,
    ) -> Result<Session, StoreError> {
        // The read distinguishes: a missing session is the session's own
        // not-found (never `Unsupported`, which the service reads as "run
        // the fallback path"), and a store failure propagates as itself
        // (#226, #228).
        let mut session = match self.get(id)? {
            Some(session) => session,
            None => return Err(StoreError::NoSuchSession),
        };
        // An expired record does not rotate (wmp-core §4.5.2: the token
        // dies with the session).
        if session.is_expired(now) {
            return Err(StoreError::NoSuchSession);
        }
        if new_token.is_empty() || tokens_equal(new_token, old_token) {
            return Err(StoreError::InvalidNewToken);
        }
        // The comparison is constant-time (the store contract, as
        // go-wmp's rotation does).
        if old_token.is_empty() || !tokens_equal(&session.resumption_token, old_token) {
            return Err(StoreError::TokenMismatch);
        }
        if session
            .resumption_token_expires_at
            .is_some_and(|expires| now > expires)
        {
            return Err(StoreError::TokenExpired);
        }
        session.resumption_token = new_token.to_owned();
        session.resumption_token_expires_at = expires_at;
        self.update(session.clone())?;
        Ok(session)
    }
}

/// The Valkey-backed [`InvitationStore`]: nonces as keys with TTLs.
pub struct ValkeyInvitationStore {
    valkey: Arc<Valkey>,
}

impl ValkeyInvitationStore {
    /// Connects to the Valkey store at `url` (the same URL as the session
    /// store; the two share the client's protocol but not the connection).
    pub fn new(url: &str) -> Result<Self, String> {
        Ok(Self {
            valkey: Arc::new(Valkey::new(url)?),
        })
    }

    fn key(nonce: &str) -> String {
        format!("{INVITATION_PREFIX}{nonce}")
    }

    fn ttl_secs(inv: &Invitation) -> i64 {
        inv.expires_at
            .as_deref()
            .and_then(wmp_core::invitation::rfc3339_to_unix)
            .map(|exp| exp.max(0))
            .unwrap_or(3600)
            .min(86400)
    }
}

impl InvitationStore for ValkeyInvitationStore {
    fn put(&self, nonce: &str, inv: &Invitation) -> Result<(), InvitationError> {
        let key = Self::key(nonce);
        let value = serde_json::to_vec(inv).map_err(|err| {
            InvitationError::Store(format!("the invitation does not serialize: {err}"))
        })?;
        let expire = Expiration::EX(Self::ttl_secs(inv));
        self.valkey
            .runtime
            .block_on(async {
                let _: () = self
                    .valkey
                    .client
                    .set(key, value, Some(expire), None, false)
                    .await?;
                Ok::<(), fred::error::Error>(())
            })
            // A store failure is never a nonce failure: the caller answers
            // `-32603`, not `-31002` (wmp-core §3.8, #226).
            .map_err(|err| InvitationError::Store(format!("write: {err}")))
    }

    fn consume(&self, now: i64, nonce: &str) -> Result<Option<Invitation>, InvitationError> {
        let key = Self::key(nonce);
        // GETDEL: the atomic single-use consume.
        let value: Option<Vec<u8>> = self
            .valkey
            .runtime
            .block_on(async { self.valkey.client.getdel(key).await })
            .map_err(|err| InvitationError::Store(format!("read: {err}")))?;
        let Some(bytes) = value else {
            return Ok(None);
        };
        // A record that does not decode is a corrupt one, not a missing
        // nonce (#228).
        let inv: Invitation = serde_json::from_slice(&bytes).map_err(|_| {
            InvitationError::Store("the stored invitation does not decode".to_owned())
        })?;
        if inv.is_expired(now) {
            return Ok(None);
        }
        Ok(Some(inv))
    }

    fn cleanup(&self, now: i64) -> Result<usize, InvitationError> {
        // The skew-tolerance sweep: Valkey's TTL did most of the work.
        // Without a SCAN, we accept that expired-but-unconsumed nonces
        // whose Valkey TTL hasn't fired yet are simply not swept here —
        // the `is_expired(now)` check in `consume` catches them, and
        // Valkey's TTL eventually does. The count is a best-effort 0
        // (the TTL is the primary cleanup).
        let _ = now;
        Ok(0)
    }
}
