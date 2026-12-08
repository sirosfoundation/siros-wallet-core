//! The session state, the store that persists it, and the in-memory store.

use std::sync::RwLock;

use rustc_hash::FxHashMap;
use serde::{Deserialize, Serialize};

use crate::token::tokens_equal;
use crate::types::{Capabilities, OrderedMap, SecurityMode};

/// Why a store operation failed — the analogue of go-wmp's sentinel errors,
/// distinct from the numeric JSON-RPC codes.
#[derive(Debug, thiserror::Error, PartialEq)]
pub enum StoreError {
    /// The session does not exist or has expired.
    #[error("wmp: no such session")]
    NoSuchSession,
    /// The presented resumption token is not the session's current token
    /// (never issued, already rotated, or empty).
    #[error("wmp: resumption token mismatch")]
    TokenMismatch,
    /// The replacement token is empty or equal to the presented token,
    /// which would leave the old token usable and break single-use.
    #[error("wmp: invalid replacement resumption token")]
    InvalidNewToken,
    /// A session with the same identifier is already stored.
    #[error("wmp: session already exists")]
    SessionExists,
    /// The presented token is current but its own expiry has passed.
    #[error("wmp: resumption token expired")]
    TokenExpired,
    /// The store does not implement this optional operation.
    #[error("wmp: store does not support this operation")]
    Unsupported,
    /// The store failed: a lock holder panicked, or the file or the
    /// backend refused the operation.
    #[error("wmp: the session store failed: {0}")]
    Backend(String),
}

impl StoreError {
    /// The refusal of a lock whose holder panicked.
    pub fn poisoned<T>(_: T) -> Self {
        Self::Backend("a lock holder panicked".to_owned())
    }
}

/// The state of an active WMP session.
///
/// Timestamps are unix seconds. go-wmp reads the wall clock through
/// `time.Now`; this crate takes the current time as an argument, so expiry
/// is decided by the caller's clock and tests are deterministic.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Session {
    /// The session identifier.
    pub id: String,
    /// The session participants.
    pub participants: Vec<String>,
    /// The negotiated capabilities.
    pub capabilities: Capabilities,
    /// The session security configuration.
    pub security: SecurityMode,
    /// Free-form session metadata.
    pub metadata: OrderedMap<String, String>,
    /// The session's current single-use resumption token.
    pub resumption_token: String,
    /// When the session was created, unix seconds.
    pub created_at: i64,
    /// When the session expires, unix seconds; absent for a session that
    /// does not expire on its own.
    pub expires_at: Option<i64>,
    /// The opaque owner key of the authenticated principal that created the
    /// session ([`crate::principal::Principal::key`]). Empty means unowned, which is
    /// the behaviour of sessions created before owner binding existed.
    pub owner: String,
    /// When [`Session::resumption_token`] expires, unix seconds; absent
    /// when the token does not expire on its own (it still dies with the
    /// session).
    pub resumption_token_expires_at: Option<i64>,
}

impl Session {
    /// Whether an invitation bootstrapped the session (wmp-invitation §5.2):
    /// its owner is a [`Principal::invitee`](crate::principal::Principal::invitee).
    pub fn invitation_bootstrapped(&self) -> bool {
        self.owner
            .starts_with(crate::principal::INVITATION_OWNER_PREFIX)
    }

    /// Whether the session is bound to `owner_key`. An empty key never
    /// matches, so an unauthenticated caller cannot claim an unowned session
    /// by presenting an empty owner.
    pub fn owned_by(&self, owner_key: &str) -> bool {
        !owner_key.is_empty() && self.owner == owner_key
    }

    /// Whether the session has exceeded its TTL at `now` (unix seconds).
    pub fn is_expired(&self, now: i64) -> bool {
        self.expires_at.is_some_and(|expires| now > expires)
    }

    /// Whether the named capability was negotiated.
    pub fn has_capability(&self, name: &str) -> bool {
        self.capabilities.0.contains_key(name)
    }

    /// Whether the named capability requires encryption.
    pub fn requires_encryption(&self, capability: &str) -> bool {
        self.security
            .encrypted_capabilities
            .iter()
            .any(|c| c == capability)
    }
}

/// A resumption-token rotation whose replacement keeps the token single-use
/// (core §4.5.2: the token "is rotated on each successful resume (one-time
/// use)"). Every store applies it through [`Rotation::apply`].
#[derive(Debug, Clone, Copy)]
pub struct Rotation<'t> {
    now: i64,
    old_token: &'t str,
    new_token: &'t str,
    expires_at: Option<i64>,
}

impl<'t> Rotation<'t> {
    /// The rotation at `now` (unix seconds) from `old_token` to `new_token`.
    /// The new token expires at `expires_at`.
    ///
    /// # Errors
    ///
    /// [`StoreError::InvalidNewToken`] when `new_token` is empty or equals
    /// `old_token`.
    pub fn new(
        now: i64,
        old_token: &'t str,
        new_token: &'t str,
        expires_at: Option<i64>,
    ) -> Result<Self, StoreError> {
        if new_token.is_empty() || tokens_equal(new_token, old_token) {
            return Err(StoreError::InvalidNewToken);
        }
        Ok(Self {
            now,
            old_token,
            new_token,
            expires_at,
        })
    }

    /// The session after the rotation.
    ///
    /// # Errors
    ///
    /// - [`StoreError::NoSuchSession`] when the session has expired.
    /// - [`StoreError::TokenMismatch`] when the old token is empty or is not
    ///   the session's token. [`tokens_equal`] compares them in constant time.
    /// - [`StoreError::TokenExpired`] when the old token has passed its own
    ///   expiry.
    pub fn apply(&self, session: &Session) -> Result<Session, StoreError> {
        if session.is_expired(self.now) {
            return Err(StoreError::NoSuchSession);
        }
        if self.old_token.is_empty() || !tokens_equal(&session.resumption_token, self.old_token) {
            return Err(StoreError::TokenMismatch);
        }
        if session
            .resumption_token_expires_at
            .is_some_and(|expires| self.now > expires)
        {
            return Err(StoreError::TokenExpired);
        }
        let mut updated = session.clone();
        updated.resumption_token = self.new_token.to_owned();
        updated.resumption_token_expires_at = self.expires_at;
        Ok(updated)
    }
}

/// The store that persists sessions.
///
/// go-wmp splits optional capabilities (token rotation, create-if-absent,
/// update-if-present, expired listing) into separate interfaces the peer
/// discovers by type assertion. Rust has no cross-trait downcast, so they are
/// default methods here: a store overrides the ones it supports, and the
/// default returns [`StoreError::Unsupported`].
///
/// Stores hand out owned copies of sessions; nothing held by a caller is
/// mutated by a later store operation.
pub trait SessionStore: Send + Sync {
    /// Stores `session`, overwriting any session with the same identifier.
    fn create(&self, session: Session) -> Result<(), StoreError>;

    /// Returns a copy of the session with this identifier, if stored.
    /// Expiry is not checked here; the caller decides with
    /// [`Session::is_expired`].
    ///
    /// # Errors
    ///
    /// [`StoreError::Backend`] when the store fails to answer. The caller
    /// must not read that failure as an absent session.
    fn get(&self, id: &str) -> Result<Option<Session>, StoreError>;

    /// Replaces the stored session with `session`.
    fn update(&self, session: Session) -> Result<(), StoreError>;

    /// Removes the session with this identifier.
    fn delete(&self, id: &str) -> Result<(), StoreError>;

    /// Returns the non-expired sessions whose metadata maps `key` to
    /// `value`, at `now` (unix seconds).
    fn get_by_metadata(&self, now: i64, key: &str, value: &str)
        -> Result<Vec<Session>, StoreError>;

    /// Returns all non-expired sessions at `now` (unix seconds).
    fn list(&self, now: i64) -> Result<Vec<Session>, StoreError>;

    /// Removes all expired sessions at `now` (unix seconds) and returns how
    /// many were removed.
    fn cleanup(&self, now: i64) -> Result<usize, StoreError>;

    /// Applies `rotation` to the session `id` atomically: at most one of any
    /// number of concurrent callers that present the same old token
    /// succeeds. Returns the stored session.
    ///
    /// # Errors
    ///
    /// [`StoreError::NoSuchSession`] when the session is absent, and the
    /// refusals of [`Rotation::apply`].
    fn rotate_resumption_token(
        &self,
        _id: &str,
        _rotation: &Rotation<'_>,
    ) -> Result<Session, StoreError> {
        Err(StoreError::Unsupported)
    }

    /// Stores `session` only if its identifier is free, atomically.
    /// [`SessionStore::create`] alone overwrites, so a colliding identifier
    /// would silently replace another session's owner and token.
    fn create_if_absent(&self, session: Session) -> Result<(), StoreError> {
        let _ = session;
        Err(StoreError::Unsupported)
    }

    /// Replaces the stored session only if one with that identifier exists.
    fn update_if_present(&self, session: Session) -> Result<(), StoreError> {
        let _ = session;
        Err(StoreError::Unsupported)
    }

    /// Returns the expired sessions at `now` (unix seconds).
    fn list_expired(&self, now: i64) -> Result<Vec<Session>, StoreError> {
        let _ = now;
        Err(StoreError::Unsupported)
    }
}

/// A thread-safe in-memory [`SessionStore`] that implements every optional
/// operation.
#[derive(Debug, Default)]
pub struct MemorySessionStore {
    sessions: RwLock<FxHashMap<String, Session>>,
}

impl MemorySessionStore {
    /// Creates an empty store.
    pub fn new() -> Self {
        Self::default()
    }
}

impl SessionStore for MemorySessionStore {
    fn create(&self, session: Session) -> Result<(), StoreError> {
        self.sessions
            .write()
            .map_err(StoreError::poisoned)?
            .insert(session.id.clone(), session);
        Ok(())
    }

    fn get(&self, id: &str) -> Result<Option<Session>, StoreError> {
        Ok(self
            .sessions
            .read()
            .map_err(StoreError::poisoned)?
            .get(id)
            .cloned())
    }

    fn update(&self, session: Session) -> Result<(), StoreError> {
        self.sessions
            .write()
            .map_err(StoreError::poisoned)?
            .insert(session.id.clone(), session);
        Ok(())
    }

    fn delete(&self, id: &str) -> Result<(), StoreError> {
        self.sessions
            .write()
            .map_err(StoreError::poisoned)?
            .remove(id);
        Ok(())
    }

    fn get_by_metadata(
        &self,
        now: i64,
        key: &str,
        value: &str,
    ) -> Result<Vec<Session>, StoreError> {
        let sessions = self.sessions.read().map_err(StoreError::poisoned)?;
        Ok(sessions
            .values()
            .filter(|sess| {
                !sess.is_expired(now) && sess.metadata.get(key).is_some_and(|v| v == value)
            })
            .cloned()
            .collect())
    }

    fn list(&self, now: i64) -> Result<Vec<Session>, StoreError> {
        let sessions = self.sessions.read().map_err(StoreError::poisoned)?;
        Ok(sessions
            .values()
            .filter(|sess| !sess.is_expired(now))
            .cloned()
            .collect())
    }

    fn cleanup(&self, now: i64) -> Result<usize, StoreError> {
        let mut sessions = self.sessions.write().map_err(StoreError::poisoned)?;
        let expired: Vec<String> = sessions
            .iter()
            .filter(|(_, sess)| sess.is_expired(now))
            .map(|(id, _)| id.clone())
            .collect();
        let count = expired.len();
        for id in expired {
            sessions.remove(&id);
        }
        Ok(count)
    }

    fn rotate_resumption_token(
        &self,
        id: &str,
        rotation: &Rotation<'_>,
    ) -> Result<Session, StoreError> {
        let mut sessions = self.sessions.write().map_err(StoreError::poisoned)?;
        let session = sessions.get_mut(id).ok_or(StoreError::NoSuchSession)?;
        let updated = rotation.apply(session)?;
        *session = updated.clone();
        Ok(updated)
    }

    fn create_if_absent(&self, session: Session) -> Result<(), StoreError> {
        let mut sessions = self.sessions.write().map_err(StoreError::poisoned)?;
        if sessions.contains_key(&session.id) {
            return Err(StoreError::SessionExists);
        }
        sessions.insert(session.id.clone(), session);
        Ok(())
    }

    fn update_if_present(&self, session: Session) -> Result<(), StoreError> {
        let mut sessions = self.sessions.write().map_err(StoreError::poisoned)?;
        if !sessions.contains_key(&session.id) {
            return Err(StoreError::NoSuchSession);
        }
        sessions.insert(session.id.clone(), session);
        Ok(())
    }

    fn list_expired(&self, now: i64) -> Result<Vec<Session>, StoreError> {
        let sessions = self.sessions.read().map_err(StoreError::poisoned)?;
        Ok(sessions
            .values()
            .filter(|sess| sess.is_expired(now))
            .cloned()
            .collect())
    }
}

// ─── The file-backed store (#109) ───────────────────────────────────────────

/// A file-backed [`SessionStore`] (#109): the sessions persist across
/// restarts as a single JSON file, loaded on construction, atomically
/// rewritten (tmp + rename) on every mutation. The engine's
/// `ENGINE_PERSISTENCE_PATH` wires it; the memory store stays the default
/// (an empty path).
///
/// The in-memory map still serves reads — the file is only read once, at
/// construction — so lookups stay in-process fast.
pub struct FileSessionStore {
    path: std::path::PathBuf,
    sessions: RwLock<FxHashMap<String, Session>>,
}

impl FileSessionStore {
    /// Loads the sessions from `path` (an absent file = the empty store),
    /// panicking on a read or parse error: a corrupt persistence file is a
    /// deployment error the operator must see, not silently skip.
    pub fn open(path: &str) -> Self {
        let p = std::path::PathBuf::from(path);
        let sessions: FxHashMap<String, Session> = match std::fs::read(&p) {
            Ok(bytes) if !bytes.is_empty() => serde_json::from_slice(&bytes).unwrap_or_else(|e| {
                eprintln!(
                    "wmp-core: the session store at {} is corrupt ({e}), starting empty",
                    p.display()
                );
                FxHashMap::default()
            }),
            _ => FxHashMap::default(),
        };
        Self {
            path: p,
            sessions: RwLock::new(sessions),
        }
    }

    /// Atomically writes the sessions (tmp + rename).
    fn flush(&self, sessions: &FxHashMap<String, Session>) -> Result<(), StoreError> {
        let bytes =
            serde_json::to_vec(sessions).map_err(|err| StoreError::Backend(err.to_string()))?;
        let tmp = self.path.with_extension("tmp");
        std::fs::write(&tmp, bytes)
            .and_then(|()| std::fs::rename(&tmp, &self.path))
            .map_err(|err| StoreError::Backend(format!("{}: {err}", self.path.display())))
    }

    /// Runs `body` with the write lock, then flushes.
    fn mutate(&self, body: impl FnOnce(&mut FxHashMap<String, Session>)) -> Result<(), StoreError> {
        let mut sessions = self.sessions.write().map_err(StoreError::poisoned)?;
        body(&mut sessions);
        self.flush(&sessions)
    }
}

impl SessionStore for FileSessionStore {
    fn create(&self, session: Session) -> Result<(), StoreError> {
        self.mutate(|map| {
            map.insert(session.id.clone(), session);
        })
    }

    fn get(&self, id: &str) -> Result<Option<Session>, StoreError> {
        Ok(self
            .sessions
            .read()
            .map_err(StoreError::poisoned)?
            .get(id)
            .cloned())
    }

    fn update(&self, session: Session) -> Result<(), StoreError> {
        self.mutate(|map| {
            map.insert(session.id.clone(), session);
        })
    }

    fn delete(&self, id: &str) -> Result<(), StoreError> {
        self.mutate(|map| {
            map.remove(id);
        })
    }

    fn get_by_metadata(
        &self,
        now: i64,
        key: &str,
        value: &str,
    ) -> Result<Vec<Session>, StoreError> {
        let sessions = self.sessions.read().map_err(StoreError::poisoned)?;
        Ok(sessions
            .values()
            .filter(|sess| {
                !sess.is_expired(now) && sess.metadata.get(key).is_some_and(|v| v == value)
            })
            .cloned()
            .collect())
    }

    fn list(&self, now: i64) -> Result<Vec<Session>, StoreError> {
        let sessions = self.sessions.read().map_err(StoreError::poisoned)?;
        Ok(sessions
            .values()
            .filter(|sess| !sess.is_expired(now))
            .cloned()
            .collect())
    }

    fn cleanup(&self, now: i64) -> Result<usize, StoreError> {
        let expired: Vec<String> = {
            let sessions = self.sessions.read().map_err(StoreError::poisoned)?;
            sessions
                .iter()
                .filter(|(_, sess)| sess.is_expired(now))
                .map(|(id, _)| id.clone())
                .collect()
        };
        let count = expired.len();
        if count > 0 {
            self.mutate(|map| {
                for id in &expired {
                    map.remove(id);
                }
            })?;
        }
        Ok(count)
    }

    /// Flushes under the write lock. A failed flush restores the previous
    /// session, so the old token stays the one the file holds.
    fn rotate_resumption_token(
        &self,
        id: &str,
        rotation: &Rotation<'_>,
    ) -> Result<Session, StoreError> {
        let mut sessions = self.sessions.write().map_err(StoreError::poisoned)?;
        let session = sessions.get_mut(id).ok_or(StoreError::NoSuchSession)?;
        let updated = rotation.apply(session)?;
        let previous = std::mem::replace(session, updated.clone());
        if let Err(err) = self.flush(&sessions) {
            sessions.insert(id.to_owned(), previous);
            return Err(err);
        }
        Ok(updated)
    }
}
