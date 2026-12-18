//! The session state, the store that persists it, and the in-memory store.

use std::sync::RwLock;

use rustc_hash::FxHashMap;
use serde::{Deserialize, Serialize};

use crate::persistence::Edit;
use crate::token::tokens_equal;
use crate::types::{Capabilities, OrderedMap, SecurityMode};

/// Why a store operation failed — the analogue of go-wmp's sentinel errors,
/// distinct from the numeric JSON-RPC codes.
#[derive(Debug, Clone, thiserror::Error, PartialEq, Eq)]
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
    /// The store does not implement this optional operation — the only
    /// meaning `Unsupported` carries; the service's fallback paths key on
    /// it, so a failure must never wear it.
    #[error("wmp: store does not support this operation")]
    Unsupported,
    /// The store backend failed, so the record's existence is not known:
    /// a poisoned lock, file IO, a Valkey connection. Never read as
    /// [`StoreError::NoSuchSession`] (`-31000`, which tells a client its
    /// session does not exist and sends it to §4.5's recreation path) —
    /// the JSON-RPC surface answers `-32603` Internal error instead
    /// (wmp-core §3.8).
    #[error("wmp: the session store failed: {0}")]
    Backend(String),
}

/// A poisoned store lock, as every store's failure mapping reads it: the
/// store cannot answer, which is a backend failure
/// ([`StoreError::Backend`]) and never "operation unsupported" — the
/// fallback paths key on `Unsupported` and must not run on one.
fn poisoned<T>(_poison: std::sync::PoisonError<T>) -> StoreError {
    StoreError::Backend("the store's lock is poisoned".to_owned())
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

    /// Whether the named capability requires MLS encryption. In `mls` mode
    /// every application message is encrypted (wmp-core §4.2.3); in
    /// `mls-optional` mode the negotiated `encrypted_capabilities` list makes
    /// that requirement capability-specific.
    pub fn requires_encryption(&self, capability: &str) -> bool {
        self.security.mode == "mls"
            || self
                .security
                .encrypted_capabilities
                .iter()
                .any(|c| c == capability)
    }
}

/// The session `id` names when the store holds it and `principal` owns it.
///
/// The one session-ownership gate every session-scoped method answers
/// through (the review's S2/S3/S4/S13, #275): wmp-core §8.7.1 — "a
/// credential for a different principal is refused **as for an unknown
/// session**" — makes a session the store does not hold and one owned by
/// another principal indistinguishable, both answering `None`, so no
/// caller learns that a session exists (wmp-transport §4.3.1: "A server
/// MUST NOT reveal that a session ID exists to a principal that does not
/// own it").
///
/// A request method that needs the session maps the `None` to the
/// `-31000` (Session not found) refusal — the refusal itself carries no
/// hint of which case it was; a notification drops the message silently.
/// An unauthenticated principal (an empty [`Principal::key`](crate::principal::Principal::key)) owns
/// nothing, so the gate fails closed for it too.
pub fn owned_session(
    store: &dyn SessionStore,
    principal: &crate::principal::Principal,
    id: &str,
) -> Result<Option<Session>, StoreError> {
    let key = principal.key();
    if key.is_empty() {
        return Ok(None);
    }
    // A store that cannot answer fails the caller (#228): the read's own
    // error propagates — it must not read as "not owned" (the -31000
    // refusal would drive the client's session-loss recovery into a
    // re-create over an outage).
    store
        .get(id)
        .map(|session| session.filter(|session| session.owned_by(&key)))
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

    /// Returns a copy of the session with this identifier: `Ok(None)` when
    /// the store holds no such record, [`StoreError::Backend`] when the
    /// store cannot answer. A backend failure is never a not-found — the
    /// caller answers `-32603` (wmp-core §3.8), never `-31000`, or a
    /// client following §4.5.4 drops its live session state over a store
    /// outage (#228). Expiry is not checked here; the caller decides with
    /// [`Session::is_expired`].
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

    /// Rotates the resumption token atomically: succeeds for at most one of
    /// any number of concurrent callers presenting the same old token.
    ///
    /// Returns the updated session, [`StoreError::NoSuchSession`] if the
    /// session is absent or expired, [`StoreError::TokenMismatch`] if
    /// `old_token` is empty or not the current token,
    /// [`StoreError::TokenExpired`] if it is current but past its expiry, or
    /// [`StoreError::InvalidNewToken`] if `new_token` is empty or equals
    /// `old_token`. The comparison must be constant-time
    /// ([`crate::token::tokens_equal`]).
    fn rotate_resumption_token(
        &self,
        now: i64,
        id: &str,
        old_token: &str,
        new_token: &str,
        expires_at: Option<i64>,
    ) -> Result<Session, StoreError> {
        let _ = (now, id, old_token, new_token, expires_at);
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
            .map_err(poisoned)?
            .insert(session.id.clone(), session);
        Ok(())
    }

    fn get(&self, id: &str) -> Result<Option<Session>, StoreError> {
        let sessions = self.sessions.read().map_err(poisoned)?;
        Ok(sessions.get(id).cloned())
    }

    fn update(&self, session: Session) -> Result<(), StoreError> {
        self.sessions
            .write()
            .map_err(poisoned)?
            .insert(session.id.clone(), session);
        Ok(())
    }

    fn delete(&self, id: &str) -> Result<(), StoreError> {
        self.sessions.write().map_err(poisoned)?.remove(id);
        Ok(())
    }

    fn get_by_metadata(
        &self,
        now: i64,
        key: &str,
        value: &str,
    ) -> Result<Vec<Session>, StoreError> {
        let sessions = self.sessions.read().map_err(poisoned)?;
        Ok(sessions
            .values()
            .filter(|sess| {
                !sess.is_expired(now) && sess.metadata.get(key).is_some_and(|v| v == value)
            })
            .cloned()
            .collect())
    }

    fn list(&self, now: i64) -> Result<Vec<Session>, StoreError> {
        let sessions = self.sessions.read().map_err(poisoned)?;
        Ok(sessions
            .values()
            .filter(|sess| !sess.is_expired(now))
            .cloned()
            .collect())
    }

    fn cleanup(&self, now: i64) -> Result<usize, StoreError> {
        let mut sessions = self.sessions.write().map_err(poisoned)?;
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
        now: i64,
        id: &str,
        old_token: &str,
        new_token: &str,
        expires_at: Option<i64>,
    ) -> Result<Session, StoreError> {
        if new_token.is_empty() || tokens_equal(new_token, old_token) {
            return Err(StoreError::InvalidNewToken);
        }
        let mut sessions = self.sessions.write().map_err(poisoned)?;
        let sess = sessions.get(id).ok_or(StoreError::NoSuchSession)?;
        if sess.is_expired(now) {
            return Err(StoreError::NoSuchSession);
        }
        if old_token.is_empty() || !tokens_equal(&sess.resumption_token, old_token) {
            return Err(StoreError::TokenMismatch);
        }
        if sess
            .resumption_token_expires_at
            .is_some_and(|expires| now > expires)
        {
            return Err(StoreError::TokenExpired);
        }
        let mut updated = sess.clone();
        updated.resumption_token = new_token.to_owned();
        updated.resumption_token_expires_at = expires_at;
        sessions.insert(id.to_owned(), updated.clone());
        Ok(updated)
    }

    fn create_if_absent(&self, session: Session) -> Result<(), StoreError> {
        let mut sessions = self.sessions.write().map_err(poisoned)?;
        if sessions.contains_key(&session.id) {
            return Err(StoreError::SessionExists);
        }
        sessions.insert(session.id.clone(), session);
        Ok(())
    }

    fn update_if_present(&self, session: Session) -> Result<(), StoreError> {
        let mut sessions = self.sessions.write().map_err(poisoned)?;
        if !sessions.contains_key(&session.id) {
            return Err(StoreError::NoSuchSession);
        }
        sessions.insert(session.id.clone(), session);
        Ok(())
    }

    fn list_expired(&self, now: i64) -> Result<Vec<Session>, StoreError> {
        let sessions = self.sessions.read().map_err(poisoned)?;
        Ok(sessions
            .values()
            .filter(|sess| sess.is_expired(now))
            .cloned()
            .collect())
    }
}

// ─── The file-backed store (#109) ───────────────────────────────────────────

/// A file-backed [`SessionStore`] (#109): the sessions persist across
/// restarts as a single JSON file, loaded on construction, rewritten on
/// every mutation so that a power loss leaves the old file or the new one
/// whole (tmp, sync, rename, directory sync; #231). The engine's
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
    /// Loads the sessions from `path`. An absent file is the empty store.
    ///
    /// # Errors
    ///
    /// [`StoreError::Backend`], naming the path, for a file that does not
    /// read or does not parse. The next flush would overwrite it, so a
    /// corrupt persistence file is a deployment error the operator must
    /// see (#231).
    pub fn open(path: impl AsRef<std::path::Path>) -> Result<Self, StoreError> {
        let path = path.as_ref().to_path_buf();
        let sessions = crate::persistence::read_map(&path)
            .map_err(|err| StoreError::Backend(format!("{}: {err}", path.display())))?;
        Ok(Self {
            path,
            sessions: RwLock::new(sessions),
        })
    }

    /// Runs `body` on a copy of the sessions under the write lock. A changed
    /// copy replaces the sessions once the file holds it, so the memory
    /// never holds a state that the file lacks (#231).
    fn commit<T>(
        &self,
        body: impl FnOnce(&mut FxHashMap<String, Session>) -> Result<Edit<T>, StoreError>,
    ) -> Result<T, StoreError> {
        let mut sessions = self.sessions.write().map_err(poisoned)?;
        let mut next = sessions.clone();
        let answer = match body(&mut next)? {
            Edit::Unchanged(answer) => return Ok(answer),
            Edit::Changed(answer) => answer,
        };
        match crate::persistence::write_map(&self.path, &next) {
            Ok(()) => {
                *sessions = next;
                Ok(answer)
            }
            Err(err) => {
                if err.replaced() {
                    *sessions = next;
                }
                Err(StoreError::Backend(err.to_string()))
            }
        }
    }

    /// Runs `body`, which changes the sessions, through [`Self::commit`].
    fn mutate(&self, body: impl FnOnce(&mut FxHashMap<String, Session>)) -> Result<(), StoreError> {
        self.commit(|sessions| {
            body(sessions);
            Ok(Edit::Changed(()))
        })
    }
}

impl SessionStore for FileSessionStore {
    fn create(&self, session: Session) -> Result<(), StoreError> {
        self.mutate(|map| {
            map.insert(session.id.clone(), session);
        })
    }

    fn get(&self, id: &str) -> Result<Option<Session>, StoreError> {
        let sessions = self.sessions.read().map_err(poisoned)?;
        Ok(sessions.get(id).cloned())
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
        let sessions = self.sessions.read().map_err(poisoned)?;
        Ok(sessions
            .values()
            .filter(|sess| {
                !sess.is_expired(now) && sess.metadata.get(key).is_some_and(|v| v == value)
            })
            .cloned()
            .collect())
    }

    fn list(&self, now: i64) -> Result<Vec<Session>, StoreError> {
        let sessions = self.sessions.read().map_err(poisoned)?;
        Ok(sessions
            .values()
            .filter(|sess| !sess.is_expired(now))
            .cloned()
            .collect())
    }

    fn cleanup(&self, now: i64) -> Result<usize, StoreError> {
        self.commit(|sessions| {
            let before = sessions.len();
            sessions.retain(|_, sess| !sess.is_expired(now));
            Ok(Edit::of(before - sessions.len()))
        })
    }

    fn rotate_resumption_token(
        &self,
        now: i64,
        id: &str,
        old_token: &str,
        new_token: &str,
        expires_at: Option<i64>,
    ) -> Result<Session, StoreError> {
        if new_token.is_empty() || tokens_equal(new_token, old_token) {
            return Err(StoreError::InvalidNewToken);
        }
        // The rotation runs under the write lock. A failed write keeps the
        // old token, the one that the file holds (#231).
        self.commit(|sessions| {
            // An absent session answers the session's own not-found — never
            // `Unsupported`, which the service reads as "run the fallback
            // path": a not-found must be answered directly (#228).
            let session = sessions.get_mut(id).ok_or(StoreError::NoSuchSession)?;
            if session.is_expired(now) {
                return Err(StoreError::NoSuchSession);
            }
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
            Ok(Edit::Changed(session.clone()))
        })
    }
}
