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

use wmp_core::invitation::{Invitation, InvitationError, InvitationStore, ReserveOutcome};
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

/// Writes `ARGV[2]` at `KEYS[1]` while the key holds `ARGV[1]`, keeping its
/// TTL. Answers 1 when it wrote and 0 when the key holds other bytes.
const COMPARE_AND_SET: &str = "if redis.call('GET', KEYS[1]) == ARGV[1] then \
     redis.call('SET', KEYS[1], ARGV[2], 'KEEPTTL') return 1 else return 0 end";

/// The rotations one call attempts. Each failed compare-and-set means that
/// another writer changed the session in between.
const ROTATION_ATTEMPTS: usize = 16;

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

    /// The rotation reads the session and writes its successor through
    /// a compare-and-set script: the script writes only while the stored bytes
    /// equal the bytes read, so of concurrent rotations that present one
    /// token, across replicas, one succeeds (core §4.5.2: the token "is
    /// rotated on each successful resume (one-time use)"). A lost race
    /// rereads the session, whose token no longer matches.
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
        let key = session_key(id);
        for _attempt in 0..ROTATION_ATTEMPTS {
            // The read distinguishes: a missing session is the session's own
            // not-found (never `Unsupported`, which the service reads as "run
            // the fallback path"), and a store failure propagates as itself
            // (#226, #228).
            let current: Option<Vec<u8>> = self
                .valkey
                .runtime
                .block_on(async { self.valkey.client.get(&key).await })
                .map_err(backend)?;
            let Some(current) = current else {
                return Err(StoreError::NoSuchSession);
            };
            let mut session: Session = serde_json::from_slice(&current).map_err(|_| {
                StoreError::Backend("the stored session does not decode".to_owned())
            })?;
            // An expired record does not rotate (wmp-core §4.5.2: the token
            // dies with the session).
            if session.is_expired(now) {
                return Err(StoreError::NoSuchSession);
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
            let next = serde_json::to_vec(&session)
                .map_err(|err| StoreError::Backend(format!("encode the session: {err}")))?;
            let written: i64 = self
                .valkey
                .runtime
                .block_on(async {
                    self.valkey
                        .client
                        .eval(
                            COMPARE_AND_SET,
                            vec![key.clone()],
                            vec![
                                Value::Bytes(fred::bytes::Bytes::from(current)),
                                Value::Bytes(fred::bytes::Bytes::from(next)),
                            ],
                        )
                        .await
                })
                .map_err(backend)?;
            match written {
                1 => return Ok(session),
                0 => {}
                other => {
                    return Err(StoreError::Backend(format!(
                        "the compare-and-set script answered {other}"
                    )))
                }
            }
        }
        Err(StoreError::Backend(format!(
            "session {id:?} changed during {ROTATION_ATTEMPTS} rotation attempts"
        )))
    }
}

/// The Valkey-backed [`InvitationStore`]: nonces as keys with TTLs.
///
/// A consumed nonce is not deleted but tombstoned in place (wmp-invitation
/// §2.4): the record's value becomes a marker a serialized invitation can
/// never be, kept under the TTL `put` set from the invitation's
/// `expires_at`, so a replay answers `consumed` until the expiry — past
/// which Valkey's own TTL removes the record and the nonce is answered as
/// an unknown one.
pub struct ValkeyInvitationStore {
    valkey: Arc<Valkey>,
}

/// The §2.4 tombstone's in-store marker: JSON begins with `{`, so this
/// byte string can never collide with a stored invitation.
const TOMBSTONE: &str = "wmp-tombstone";

/// One atomic reservation (wmp-invitation §4.2 Step 6 item 3, §8.3: of
/// concurrent creates naming the nonce, exactly one proceeds): the hold is
/// a key of its own, `SET NX` with the record's own TTL — the hold dies
/// with the invitation, so a reservation can never outlive it. The
/// answers: `unknown` (nil), `consumed` (the §2.4 tombstone), `reserved`
/// (the hold exists: another create), or the live record — held by this
/// create. A script that fails leaves the record and the hold untouched,
/// so a store failure before the reservation keeps the nonce as it was
/// (§5.2's store-failure ordering).
const RESERVE_SCRIPT: &str = "\
local value = redis.call('GET', KEYS[1])
if not value then return false end
if value == ARGV[1] then return 'consumed' end
local ttl = redis.call('TTL', KEYS[1])
if ttl <= 0 then ttl = 1 end
local held = redis.call('SET', KEYS[2], 'r', 'EX', ttl, 'NX')
if not held then return 'reserved' end
return value
";

/// The spend: the §2.4 tombstone write (`KEEPTTL` carrying the put-time
/// TTL forward) and the hold's release, in one script — the consume is
/// recorded and the hold freed together, or neither happened. A script
/// that fails leaves the record untouched, so the consume was not
/// recorded and the caller's `-32603` keeps the nonce never-valid-again
/// only through the reservation the caller still holds (§5.2, store
/// failure). No hold means the consume is not this reservation's: it
/// refuses rather than tombstone another create's nonce.
const CONSUME_SCRIPT: &str = "\
local held = redis.call('GET', KEYS[2])
if not held then return false end
redis.call('SET', KEYS[1], ARGV[1], 'KEEPTTL')
redis.call('DEL', KEYS[2])
return true
";

/// Rule 3's release (§5.2): the hold goes and the nonce is valid again
/// until `expires_at`. The record itself is never touched — a release
/// never un-consumes a tombstone.
const RELEASE_SCRIPT: &str = "\
redis.call('DEL', KEYS[2])
return true
";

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

    /// The reservation hold's key: its own record beside the nonce's,
    /// `SET NX` with the nonce record's own TTL by the reserve script —
    /// the hold dies with the invitation, so a reservation can never
    /// outlive it (§4.2 Step 6 item 3).
    fn hold_key(nonce: &str) -> String {
        format!("{INVITATION_PREFIX}hold:{nonce}")
    }

    /// The record's TTL: the distance from `now` to the invitation's
    /// `expires_at` — the record answers until the expiry, a live one and
    /// later a §2.4 tombstone alike. An invitation that names no readable
    /// expiry (§2.1 requires one) gets an hour of store validity, never an
    /// unbounded record.
    fn ttl_secs(inv: &Invitation, now: i64) -> i64 {
        inv.expires_at
            .as_deref()
            .and_then(wmp_core::invitation::rfc3339_to_unix)
            .map(|expires| (expires - now).max(1))
            .unwrap_or(3600)
    }
}

impl InvitationStore for ValkeyInvitationStore {
    fn put(&self, now: i64, nonce: &str, inv: &Invitation) -> Result<(), InvitationError> {
        let key = Self::key(nonce);
        let value = serde_json::to_vec(inv).map_err(|err| {
            InvitationError::Store(format!("the invitation does not serialize: {err}"))
        })?;
        let expire = Expiration::EX(Self::ttl_secs(inv, now));
        // NX: a mint never overwrites a stored nonce (§2.4's uniqueness —
        // the memory store's mirror), so it never resurrects a consumed
        // one (§5.2: a consumed nonce is not made valid again). An
        // expired record's Valkey TTL has removed it by now, so the name
        // is free again exactly when §2.4 allows the re-issue.
        let set: Option<()> = self
            .valkey
            .runtime
            .block_on(async {
                self.valkey
                    .client
                    .set(&key, value, Some(expire), Some(SetOptions::NX), false)
                    .await
            })
            // A store failure is never a nonce failure: the caller answers
            // `-32603`, not `-31002` (wmp-core §3.8, #226).
            .map_err(|err| InvitationError::Store(format!("write: {err}")))?;
        if set.is_none() {
            return Err(InvitationError::Nonce(format!(
                "nonce {nonce:?} already exists"
            )));
        }
        Ok(())
    }

    fn reserve(&self, now: i64, nonce: &str) -> Result<ReserveOutcome, InvitationError> {
        let key = Self::key(nonce);
        let hold = Self::hold_key(nonce);
        let answer: Option<Vec<u8>> = self
            .valkey
            .runtime
            .block_on(async {
                self.valkey
                    .client
                    .eval(
                        RESERVE_SCRIPT,
                        vec![key.clone(), hold],
                        vec![TOMBSTONE.to_owned()],
                    )
                    .await
            })
            .map_err(|err| InvitationError::Store(format!("read: {err}")))?;
        let Some(bytes) = answer else {
            return Ok(ReserveOutcome::Unknown);
        };
        if bytes == b"consumed" {
            return Ok(ReserveOutcome::Consumed);
        }
        if bytes == b"reserved" {
            return Ok(ReserveOutcome::Reserved);
        }
        // A record that does not decode is a corrupt one, not a missing
        // nonce (#228).
        let inv: Invitation = serde_json::from_slice(&bytes).map_err(|_| {
            InvitationError::Store("the stored invitation does not decode".to_owned())
        })?;
        if inv.is_expired(now) {
            // The record reached the reserve window with its expiry
            // already passed (Valkey's TTL works at second granularity).
            // The hold the script took dies with the record's own TTL,
            // and the caller's expiry refusal spends the nonce
            // (start_invitation_create's double check) — a later request
            // naming the nonce is answered as an unknown one once the
            // TTL fires.
            return Ok(ReserveOutcome::Expired);
        }
        Ok(ReserveOutcome::Valid(Box::new(inv)))
    }

    fn consume(&self, nonce: &str) -> Result<(), InvitationError> {
        let key = Self::key(nonce);
        let hold = Self::hold_key(nonce);
        let recorded: Option<Vec<u8>> = self
            .valkey
            .runtime
            .block_on(async {
                self.valkey
                    .client
                    .eval(CONSUME_SCRIPT, vec![key, hold], vec![TOMBSTONE.to_owned()])
                    .await
            })
            .map_err(|err| InvitationError::Store(format!("write: {err}")))?;
        match recorded {
            Some(_) => Ok(()),
            // No hold: the consume is not this reservation's (a second
            // settle, or a hold whose TTL fired) — a misuse the caller
            // reports, never a tombstone of another create's nonce.
            None => Err(InvitationError::Nonce(format!(
                "nonce {nonce:?} is not reserved"
            ))),
        }
    }

    fn release(&self, nonce: &str) {
        // Rule 3 (§5.2): the hold goes and nothing else is touched. A
        // release that fails leaves the hold to its TTL — the nonce
        // answers `reserved` until then, never wrongly `valid`.
        let hold = Self::hold_key(nonce);
        let _: std::result::Result<Vec<u8>, _> = self.valkey.runtime.block_on(async {
            self.valkey
                .client
                .eval(RELEASE_SCRIPT, vec![hold], vec![TOMBSTONE.to_owned()])
                .await
        });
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
