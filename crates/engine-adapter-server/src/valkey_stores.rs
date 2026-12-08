//! The Valkey-backed session and invitation stores (#109): the production
//! persistence for multi-replica deployments. Each store holds its own
//! Valkey connection, of the type the shared outbox uses (issue #65), behind
//! the same `valkey` feature. That connection drives each command from the
//! stores' synchronous traits, inside or outside a runtime.
//!
//! The [`SessionStore`] and [`InvitationStore`] traits are the boundary;
//! this module provides the Valkey implementation. Sessions live at
//! `engine:sessions:<id>`, nonces at `engine:invitations:<nonce>`. Each key
//! expires through `EXAT` one second after its record's expiry, the first
//! second at which `is_expired` holds.
//!
//! A sorted set (`engine:session-expiry`) indexes each session key by its
//! record's `expires_at`. A session without an expiry scores `+inf`. A
//! score only rises (`ZADD GT`), so no record outlives its entry's score.
//!
//! - `list` reads the keys that score `now` or later.
//! - `cleanup` removes the entries that score before `now` with one
//!   `ZREMRANGEBYSCORE`. Their records expired through their own `EXAT`.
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
use fred::types::sorted_sets::Ordering;
use fred::types::{Expiration, SetOptions};

use crate::valkey::Valkey;

const SESSION_PREFIX: &str = "engine:sessions:";
const SESSION_INDEX: &str = "engine:session-expiry";
const INVITATION_PREFIX: &str = "engine:invitations:";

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

/// The index score of a record that expires at `expires_at` (unix seconds).
/// A unix second is exact in an `f64` until the year 285 million.
fn score(expires_at: Option<i64>) -> f64 {
    expires_at.map_or(f64::INFINITY, |at| at as f64)
}

/// The Valkey-backed [`SessionStore`]: sessions as JSON at
/// `engine:sessions:<id>` with Valkey TTLs, indexed by expiry.
pub struct ValkeySessionStore {
    valkey: Valkey,
}

impl ValkeySessionStore {
    /// Connects to the Valkey store at `url` (a RESP URL: `valkey://` or
    /// `redis://`), starting the shared runtime.
    pub fn new(url: &str) -> Result<Self, String> {
        Ok(Self {
            valkey: Valkey::connect(url)?,
        })
    }

    /// The stored bytes at `key`.
    fn read_bytes(&self, key: &str) -> Result<Option<Bytes>, StoreError> {
        self.valkey
            .run(async { self.valkey.client.get(key).await })
            .map_err(backend)
    }

    /// The stored session at `key`.
    fn read(&self, key: &str) -> Result<Option<Session>, StoreError> {
        self.read_bytes(key)?
            .map(|bytes| serde_json::from_slice(&bytes).map_err(backend))
            .transpose()
    }

    /// The indexed session keys whose score lies in `[min, max]`.
    fn indexed(&self, min: f64, max: f64) -> Result<Vec<String>, StoreError> {
        self.valkey
            .run(async {
                self.valkey
                    .client
                    .zrangebyscore(SESSION_INDEX, min, max, false, None)
                    .await
            })
            .map_err(backend)
    }

    /// Writes `session` with `options`, and indexes it. Answers whether
    /// the write happened: `SET NX` and `SET XX` skip it on a taken or a
    /// free key.
    ///
    /// A write that can make a record indexes it first, so a failure
    /// between the two commands leaves no record above its entry's score.
    /// `SET XX` replaces a record that an entry indexes already, so it
    /// indexes after the write. A refused `SET XX` then leaves no entry
    /// for a key that holds no record.
    fn write(&self, session: &Session, options: Option<SetOptions>) -> Result<bool, StoreError> {
        let key = session_key(&session.id);
        let value = serde_json::to_vec(session).map_err(backend)?;
        let expire = session.expires_at.map(expiry);
        let replaces = options == Some(SetOptions::XX);
        let index = || async {
            self.valkey
                .client
                .zadd::<i64, _, _>(
                    SESSION_INDEX,
                    None,
                    Some(Ordering::GreaterThan),
                    false,
                    false,
                    (score(session.expires_at), key.as_str()),
                )
                .await
        };
        self.valkey
            .run(async {
                if !replaces {
                    index().await?;
                }
                let written: Option<String> = self
                    .valkey
                    .client
                    .set(&key, value, expire, options, false)
                    .await?;
                if replaces && written.is_some() {
                    index().await?;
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
            .run(async {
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
            .run(async {
                let _removed: i64 = self.valkey.client.del(key).await?;
                let _unindexed: i64 = self.valkey.client.zrem(SESSION_INDEX, key).await?;
                Ok::<(), fred::error::Error>(())
            })
            .map_err(backend)
    }
}

impl SessionStore for ValkeySessionStore {
    fn create(&self, session: Session) -> Result<(), StoreError> {
        self.write(&session, None).map(|_written| ())
    }

    fn get(&self, id: &str) -> Result<Option<Session>, StoreError> {
        self.read(&session_key(id))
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
        let keys = self.indexed(score(Some(now)), f64::INFINITY)?;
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

    /// Removes the index entries of the records that expired at `now`,
    /// and counts them. Each record expired through its own `EXAT`, one
    /// second after its `expires_at`. An entry's score is at least its
    /// record's `expires_at`, so the call removes no entry of a live
    /// record.
    fn cleanup(&self, now: i64) -> Result<usize, StoreError> {
        // An entry expired when its score is below `now`, since
        // `is_expired` holds when `now > expires_at`.
        let removed: u64 = self
            .valkey
            .run(async {
                self.valkey
                    .client
                    .zremrangebyscore(
                        SESSION_INDEX,
                        f64::NEG_INFINITY,
                        score(Some(now.saturating_sub(1))),
                    )
                    .await
            })
            .map_err(backend)?;
        usize::try_from(removed).map_err(backend)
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
    valkey: Valkey,
}

impl ValkeyInvitationStore {
    /// Connects to the Valkey store at `url` (the same URL as the session
    /// store; the two share the client's protocol but not the connection).
    pub fn new(url: &str) -> Result<Self, String> {
        Ok(Self {
            valkey: Valkey::connect(url)?,
        })
    }

    fn key(nonce: &str) -> String {
        format!("{INVITATION_PREFIX}{nonce}")
    }
}

impl InvitationStore for ValkeyInvitationStore {
    /// Asks the store whether a probe key exists.
    fn probe(&self) -> Result<(), InvitationError> {
        self.valkey
            .run(async {
                self.valkey
                    .client
                    .exists::<u64, _>(Self::key("readyz-probe"))
                    .await
            })
            .map(drop)
            .map_err(|err| InvitationError::Nonce(format!("EXISTS: {err}")))
    }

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
            .run(async {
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

    fn consume(&self, now: i64, nonce: &str) -> Result<Option<Invitation>, InvitationError> {
        let key = Self::key(nonce);
        // GETDEL: the atomic single-use consume.
        let value: Option<Vec<u8>> = self
            .valkey
            .run(async { self.valkey.client.getdel(key).await })
            .map_err(|e| InvitationError::Nonce(format!("getdel: {e}")))?;
        let Some(value) = value else {
            return Ok(None);
        };
        let inv: Invitation = serde_json::from_slice(&value)
            .map_err(|e| InvitationError::Nonce(format!("decode: {e}")))?;
        Ok(Some(inv).filter(|inv| !inv.is_expired(now)))
    }

    /// Answers 0: each key expires at its invitation's expiry, and
    /// `consume` refuses an expired invitation.
    fn cleanup(&self, _now: i64) -> Result<usize, InvitationError> {
        Ok(0)
    }
}
