//! The Valkey-backed session and invitation stores (#109): the production
//! persistence for multi-replica deployments. The same `fred` client the
//! shared outbox uses (issue #65), behind the same `valkey` feature.
//!
//! The [`SessionStore`] and [`InvitationStore`] traits are the boundary;
//! this module provides the Valkey implementation. Sessions live at
//! `engine:sessions:<id>`, nonces at `engine:invitations:<nonce>`. Each key
//! expires through `EXAT` one second after its record's expiry, the first
//! second at which `is_expired` holds. A SET index (`engine:session-ids`)
//! tracks the live session ids for listing — the standard Redis pattern,
//! no SCAN needed. The store's `cleanup` sweeps the index for sessions
//! whose Valkey TTL has already expired (the skew-tolerance catch).
//!
//! The token rotation and the creates are atomic in the store, so replicas
//! that share it agree:
//!
//! - The rotation reads the session, applies [`Rotation::apply`], and
//!   writes the successor through a compare-and-set script. The script
//!   writes only when the stored bytes still equal the bytes read.
//! - `create_if_absent` and the invitation `put` write with `SET NX`.
//! - `update_if_present` writes with `SET XX`.

use wmp_core::invitation::{Invitation, InvitationError, InvitationStore};
use wmp_core::session::{Rotation, Session, SessionStore, StoreError};

use fred::bytes::Bytes;
use fred::prelude::*;
use fred::types::{Expiration, SetOptions};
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

/// The refusal of a failed Valkey command or a session that does not encode.
fn backend(err: impl std::fmt::Display) -> StoreError {
    StoreError::Backend(err.to_string())
}

fn session_key(id: &str) -> String {
    format!("{SESSION_PREFIX}{id}")
}

/// Writes `ARGV[2]` at `KEYS[1]` when the key still holds `ARGV[1]`, keeping
/// the key's expiry. Answers 1 when it wrote, else 0. The compared bytes are
/// the record the store answered: the secret token was compared before, in
/// constant time, by [`Rotation::apply`].
const COMPARE_AND_SET: &str = "if redis.call('GET', KEYS[1]) == ARGV[1] then \
     redis.call('SET', KEYS[1], ARGV[2], 'KEEPTTL') return 1 else return 0 end";

/// The rotations one call attempts. Each failed compare-and-set means that
/// another writer changed the session in between.
const ROTATION_ATTEMPTS: usize = 16;

/// The key expiry for a record that expires at `expires_at` (unix seconds):
/// the first second at which `now > expires_at`.
fn expiry(expires_at: i64) -> Expiration {
    Expiration::EXAT(expires_at.saturating_add(1))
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

    /// The stored bytes at `key`.
    fn read_bytes(&self, key: &str) -> Result<Option<Bytes>, StoreError> {
        self.valkey
            .runtime
            .block_on(async { self.valkey.client.get(key).await })
            .map_err(backend)
    }

    /// The stored session at `key`.
    fn read(&self, key: &str) -> Result<Option<Session>, StoreError> {
        self.read_bytes(key)?
            .map(|bytes| serde_json::from_slice(&bytes).map_err(backend))
            .transpose()
    }

    fn ids(&self) -> Result<Vec<String>, StoreError> {
        self.valkey
            .runtime
            .block_on(async { self.valkey.client.smembers(SESSION_INDEX).await })
            .map_err(backend)
    }

    /// Writes `session` with `options`, then indexes it. Answers whether
    /// the write happened: `SET NX` and `SET XX` skip it on a taken or a
    /// free key.
    fn write(&self, session: &Session, options: Option<SetOptions>) -> Result<bool, StoreError> {
        let key = session_key(&session.id);
        let value = serde_json::to_vec(session).map_err(backend)?;
        let expire = session.expires_at.map(expiry);
        self.valkey
            .runtime
            .block_on(async {
                let written: Option<String> = self
                    .valkey
                    .client
                    .set(&key, value, expire, options, false)
                    .await?;
                if written.is_some() {
                    let _added: i64 = self.valkey.client.sadd(SESSION_INDEX, &key).await?;
                }
                Ok::<bool, fred::error::Error>(written.is_some())
            })
            .map_err(backend)
    }

    /// Runs [`COMPARE_AND_SET`]: writes `next` at `key` when the key still
    /// holds `current`.
    fn compare_and_set(
        &self,
        key: &str,
        current: Bytes,
        next: Vec<u8>,
    ) -> Result<bool, StoreError> {
        let written: i64 = self
            .valkey
            .runtime
            .block_on(async {
                self.valkey
                    .client
                    .eval(
                        COMPARE_AND_SET,
                        key,
                        vec![Value::Bytes(current), Value::Bytes(Bytes::from(next))],
                    )
                    .await
            })
            .map_err(backend)?;
        match written {
            1 => Ok(true),
            0 => Ok(false),
            other => Err(StoreError::Backend(format!(
                "the compare-and-set script answered {other}"
            ))),
        }
    }

    /// Removes the session at `key` and its index entry.
    fn remove(&self, key: &str) -> Result<(), StoreError> {
        self.valkey
            .runtime
            .block_on(async {
                let _removed: i64 = self.valkey.client.del(key).await?;
                let _unindexed: i64 = self.valkey.client.srem(SESSION_INDEX, key).await?;
                Ok::<(), fred::error::Error>(())
            })
            .map_err(backend)
    }
}

impl SessionStore for ValkeySessionStore {
    fn create(&self, session: Session) -> Result<(), StoreError> {
        self.write(&session, None).map(|_written| ())
    }

    /// Answers `None` for a session that the store fails to answer: the
    /// trait carries no error here.
    fn get(&self, id: &str) -> Option<Session> {
        self.read(&session_key(id)).ok().flatten()
    }

    fn update(&self, session: Session) -> Result<(), StoreError> {
        self.write(&session, None).map(|_written| ())
    }

    fn delete(&self, id: &str) -> Result<(), StoreError> {
        self.remove(&session_key(id))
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
            match self.read(&key)? {
                None => dead.push(key), // the TTL expired the key; the index is stale
                Some(session) if session.is_expired(now) => dead.push(key),
                Some(_) => {}
            }
        }
        for key in &dead {
            self.remove(key)?;
        }
        Ok(dead.len())
    }

    fn rotate_resumption_token(
        &self,
        id: &str,
        rotation: &Rotation<'_>,
    ) -> Result<Session, StoreError> {
        let key = session_key(id);
        for _attempt in 0..ROTATION_ATTEMPTS {
            let current = self.read_bytes(&key)?.ok_or(StoreError::NoSuchSession)?;
            let session: Session = serde_json::from_slice(&current).map_err(backend)?;
            let updated = rotation.apply(&session)?;
            let next = serde_json::to_vec(&updated).map_err(backend)?;
            if self.compare_and_set(&key, current, next)? {
                return Ok(updated);
            }
        }
        Err(StoreError::Backend(format!(
            "session {id:?} changed during {ROTATION_ATTEMPTS} rotation attempts"
        )))
    }

    fn create_if_absent(&self, session: Session) -> Result<(), StoreError> {
        if self.write(&session, Some(SetOptions::NX))? {
            Ok(())
        } else {
            Err(StoreError::SessionExists)
        }
    }

    fn update_if_present(&self, session: Session) -> Result<(), StoreError> {
        if self.write(&session, Some(SetOptions::XX))? {
            Ok(())
        } else {
            Err(StoreError::NoSuchSession)
        }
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
}

impl InvitationStore for ValkeyInvitationStore {
    /// Refuses an invitation without a readable `expires_at`, which
    /// wmp-invitation §2.1 requires: §2.4 removes the nonce at that expiry.
    fn put(&self, nonce: &str, inv: &Invitation) -> Result<(), InvitationError> {
        let expires_at = inv
            .expires_at
            .as_deref()
            .and_then(wmp_core::invitation::rfc3339_to_unix)
            .ok_or_else(|| {
                InvitationError::Nonce(format!(
                    "the invitation for nonce {nonce:?} names no readable expires_at"
                ))
            })?;
        let key = Self::key(nonce);
        let value =
            serde_json::to_vec(inv).map_err(|e| InvitationError::Nonce(format!("encode: {e}")))?;
        let written: Option<String> = self
            .valkey
            .runtime
            .block_on(async {
                self.valkey
                    .client
                    .set(
                        key,
                        value,
                        Some(expiry(expires_at)),
                        Some(SetOptions::NX),
                        false,
                    )
                    .await
            })
            .map_err(|e| InvitationError::Nonce(format!("write: {e}")))?;
        match written {
            Some(_) => Ok(()),
            None => Err(InvitationError::Nonce(format!(
                "nonce {nonce:?} already exists"
            ))),
        }
    }

    fn consume(&self, now: i64, nonce: &str) -> Option<Invitation> {
        let key = Self::key(nonce);
        // GETDEL: the atomic single-use consume.
        let value: Option<Vec<u8>> = self
            .valkey
            .runtime
            .block_on(async { self.valkey.client.getdel(key).await })
            .ok()?;
        let inv: Invitation = serde_json::from_slice(&value?).ok()?;
        if inv.is_expired(now) {
            return None;
        }
        Some(inv)
    }

    /// Answers 0: each key expires at its invitation's expiry, and
    /// `consume` refuses an expired invitation.
    fn cleanup(&self, _now: i64) -> Result<usize, InvitationError> {
        Ok(0)
    }
}
