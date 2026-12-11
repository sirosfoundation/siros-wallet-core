//! Invitations: self-contained, signed objects that bootstrap a WMP session
//! — the mirror of go-wmp's `invitation.go` (wmp-invitation.md §2).

use std::sync::{Arc, Mutex};

use rustc_hash::FxHashMap;

use crate::error::{RpcError, ERR_INTERNAL_ERROR, ERR_NOT_AUTHORIZED};
use crate::handler::HandlerError;
use crate::token::base64url_unpadded;
use crate::types::Capabilities;
use serde::{Deserialize, Serialize};

/// The invitation purpose: bootstrap a session.
pub const INVITATION_PURPOSE_SESSION: &str = "session";
/// The invitation purpose: OID4VCI issuance.
pub const INVITATION_PURPOSE_OID4VCI: &str = "oid4vci";
/// The invitation purpose: OID4VP presentation.
pub const INVITATION_PURPOSE_OID4VP: &str = "oid4vp";
/// The invitation purpose: join a group.
pub const INVITATION_PURPOSE_JOIN: &str = "join";

/// Verifies the signature on an [`Invitation`]. Implementations must check
/// that the invitation was signed by the sender (or a delegate authorized by
/// the sender) and that the key material is bound to the provider/sender
/// identifier.
pub trait InvitationVerifier: Send + Sync {
    /// Verifies the invitation's signature.
    fn verify_invitation(&self, inv: &Invitation) -> Result<(), HandlerError>;
}

/// A self-contained, signed object that bootstraps a WMP session.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Invitation {
    /// The provider whose session this invitation bootstraps.
    pub provider: String,
    /// The sender of the invitation.
    pub sender: String,
    /// The unguessable nonce.
    pub nonce: String,
    /// The relay to reach the sender through.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub relay: String,
    /// The invitation's purpose.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub purpose: String,
    /// The session the invitation is for, when it names one.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub session_id: String,
    /// A human-readable label.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub label: String,
    /// The capabilities the sender offers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capabilities: Option<Capabilities>,
    /// When the invitation expires, RFC 3339.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    /// The invitation's signature.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub signature: String,
}

/// Why an invitation could not be read or validated.
#[derive(Debug, thiserror::Error)]
pub enum InvitationError {
    /// The URI is not an invitation URI.
    #[error("wmp: unrecognised invitation URI scheme: {0:?}")]
    UnrecognisedUri(String),
    /// The URI carries no data.
    #[error("wmp: invitation URI missing 'data' parameter")]
    MissingData,
    /// The URI carries a `ref` parameter instead of data: fetch the URL to
    /// get the full invitation.
    #[error("wmp: invitation uses ref={0:?}: fetch the URL to get the full invitation")]
    RefNotResolved(String),
    /// The HTTPS fallback URI carries no fragment.
    #[error("wmp: HTTPS invitation URI missing fragment")]
    MissingFragment,
    /// The encoded data is not base64url.
    #[error("wmp: decode invitation data: {0}")]
    Decode(String),
    /// The decoded bytes are not an invitation.
    #[error("wmp: unmarshal invitation: {0}")]
    Unmarshal(String),
    /// The signature verification failed.
    #[error("wmp: invitation signature verification failed")]
    Signature,
    /// The nonce is missing, unknown or expired.
    #[error("wmp: {0}")]
    Nonce(String),
    /// The provider names no domain for the HTTPS fallback.
    #[error("wmp: cannot extract domain from provider {0:?}")]
    NoDomain(String),
    /// The entropy source is missing.
    #[error("wmp: no entropy source for the invitation nonce")]
    NoEntropy,
    /// The invitation's signing key failed: a thumbprint, JWK
    /// serialization or JWS operation error (the §2.3 signature and
    /// the JWKS entry that resolves its `kid`).
    #[error("wmp: invitation key: {0}")]
    Key(String),
    /// The store backend failed, so the nonce's answer is not known: a
    /// poisoned lock, file IO, a Valkey connection. Never read as an
    /// invalid nonce (`-31002`) — that tells the client its invitation is
    /// bad — the JSON-RPC surface answers `-32603` Internal error instead
    /// (wmp-core §3.8, #228).
    #[error("wmp: the invitation store failed: {0}")]
    Store(String),
}

impl Invitation {
    /// Whether the invitation has expired at `now` (RFC 3339, unix
    /// seconds). An invitation that names no expiry has not expired; one
    /// whose expiry cannot be read is treated as expired, refusing rather
    /// than guessing.
    pub fn is_expired(&self, now: i64) -> bool {
        match &self.expires_at {
            None => false,
            Some(expires) => match rfc3339_to_unix(expires) {
                Some(expires) => now > expires,
                None => true,
            },
        }
    }

    /// The invitation's JCS-canonicalized signing payload (wmp-invitation
    /// §2.3 steps 1–3): every field except `signature`, the members
    /// sorted per RFC 8785 §3.2.3 at every depth — the payload octets
    /// `M` the detached JWS signs. The `serde_json::Value` map is a
    /// `BTreeMap` keyed by code point, which agrees with §3.2.3's
    /// UTF-16 code-unit ordering for the member names the protocol's
    /// schemas define; the round trip also parses the `capabilities`
    /// raw JSON into sorted maps, so the order holds below the top
    /// level too.
    ///
    /// # Errors
    ///
    /// [`InvitationError::Unmarshal`] when serialization fails.
    pub fn signing_payload(&self) -> Result<Vec<u8>, InvitationError> {
        let mut copy = self.clone();
        copy.signature = String::new();
        serde_json::to_value(&copy)
            .and_then(|value| serde_json::to_vec(&value))
            .map_err(|err| InvitationError::Unmarshal(err.to_string()))
    }

    /// The invitation as a `wmp://invite?data=<base64url>` URI.
    pub fn uri(&self) -> Result<String, InvitationError> {
        let data =
            serde_json::to_vec(self).map_err(|err| InvitationError::Unmarshal(err.to_string()))?;
        Ok(format!("wmp://invite?data={}", base64url_unpadded(&data)))
    }

    /// The invitation as an HTTPS fallback URI on the provider's domain:
    /// `https://<domain>/wmp/invite#<base64url>`.
    pub fn https_uri(&self) -> Result<String, InvitationError> {
        let domain = crate::discovery::extract_domain(&self.provider);
        if domain.is_empty() {
            return Err(InvitationError::NoDomain(self.provider.clone()));
        }
        let data =
            serde_json::to_vec(self).map_err(|err| InvitationError::Unmarshal(err.to_string()))?;
        Ok(format!(
            "https://{domain}/wmp/invite#{}",
            base64url_unpadded(&data)
        ))
    }
}

/// Creates a fresh unguessable nonce: `inv-` plus 128 entropy bits,
/// base64url unpadded. go-wmp samples `crypto/rand`; the mirror takes its
/// entropy from the caller.
pub fn generate_nonce(
    entropy: &crate::sessionservice::EntropyFn,
) -> Result<String, InvitationError> {
    let mut bytes = [0u8; 16];
    if !entropy(&mut bytes) {
        return Err(InvitationError::NoEntropy);
    }
    Ok(format!("inv-{}", base64url_unpadded(&bytes)))
}

/// Creates a new unsigned invitation for `provider` and `sender`, expiring
/// `ttl_secs` after `now` (unix seconds). The caller must set the signature
/// after signing the payload with the sender's key.
pub fn new_invitation(
    provider: &str,
    sender: &str,
    ttl_secs: i64,
    now: i64,
    entropy: &crate::sessionservice::EntropyFn,
) -> Result<Invitation, InvitationError> {
    Ok(Invitation {
        provider: provider.to_owned(),
        sender: sender.to_owned(),
        nonce: generate_nonce(entropy)?,
        purpose: INVITATION_PURPOSE_SESSION.to_owned(),
        expires_at: Some(unix_to_rfc3339(now + ttl_secs)),
        ..Invitation::default()
    })
}

/// Parses an invitation from a `wmp://invite?data=...` URI or an
/// `https://...#...` fallback URI. Does **not** verify the signature.
pub fn parse_invitation_uri(uri: &str) -> Result<Invitation, InvitationError> {
    let encoded = if uri.starts_with("wmp://invite") {
        let query = uri.split_once('?').map_or("", |(_, q)| q);
        let data = query_param(query, "data");
        if data.is_empty() {
            let r#ref = query_param(query, "ref");
            if !r#ref.is_empty() {
                return Err(InvitationError::RefNotResolved(r#ref));
            }
            return Err(InvitationError::MissingData);
        }
        data
    } else if uri.contains("/wmp/invite#") {
        let fragment = uri.rsplit_once('#');
        match fragment {
            Some((_, encoded)) if !encoded.is_empty() => encoded.to_owned(),
            _ => return Err(InvitationError::MissingFragment),
        }
    } else {
        return Err(InvitationError::UnrecognisedUri(uri.to_owned()));
    };
    let decoded = decode_base64url(&encoded)?;
    parse_invitation_json(&decoded)
}

/// Parses an invitation from raw JSON bytes. Does **not** verify the
/// signature.
pub fn parse_invitation_json(data: &[u8]) -> Result<Invitation, InvitationError> {
    serde_json::from_slice(data).map_err(|err| InvitationError::Unmarshal(err.to_string()))
}

/// The `data` member of a `wmp://invite` query string.
fn query_param(query: &str, name: &str) -> String {
    for pair in query.split('&') {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        if key == name {
            return value.to_owned();
        }
    }
    String::new()
}

/// Unpadded base64url decoding.
pub fn decode_base64url(encoded: &str) -> Result<Vec<u8>, InvitationError> {
    fn value(b: u8) -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'-' => Some(62),
            b'_' => Some(63),
            _ => None,
        }
    }
    let bytes = encoded.as_bytes();
    if bytes.len() % 4 == 1 {
        return Err(InvitationError::Decode("odd length".to_owned()));
    }
    let mut out = Vec::with_capacity(bytes.len() * 3 / 4);
    let mut buffer = 0u32;
    let mut bits = 0u32;
    for &b in bytes {
        let Some(v) = value(b) else {
            return Err(InvitationError::Decode("invalid character".to_owned()));
        };
        buffer = (buffer << 6) | v as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buffer >> bits) & 0xff) as u8);
        }
    }
    Ok(out)
}

/// The refusal reasons of an invited create (wmp-invitation §5.2, §5.3,
/// §5.4): the `data.reason` of the `-31002` the responder answers.
pub const INVITATION_REASON_INVALID_NONCE: &str = "invalid_invitation_nonce";
/// The nonce is past the invitation's `expires_at` (§5.2).
pub const INVITATION_REASON_EXPIRED: &str = "invitation_expired";
/// The nonce's tombstone: an earlier create consumed it, and it is kept
/// until `expires_at` so the replay is told from an unknown nonce (§2.4,
/// §5.2).
pub const INVITATION_REASON_CONSUMED: &str = "invitation_consumed";
/// The invitee's inline credential is missing or failed; the create is
/// never run anonymously (§5.4).
pub const INVITATION_REASON_CREDENTIAL_INVALID: &str = "invitation_credential_invalid";

/// Builds the `-31002` (Not authorized) of a refused invited create,
/// carrying `data.reason` (wmp-invitation §5.2).
pub fn invitation_refusal(reason: &str) -> HandlerError {
    RpcError::new(
        ERR_NOT_AUTHORIZED,
        Some(serde_json::json!({ "reason": reason })),
    )
    .into()
}

/// What [`InvitationStore::reserve`] found: the live invitation a create
/// may proceed with, and the four states wmp-invitation §5.2 tells
/// apart on the wire (`-31002`, each with its own `data.reason`) before
/// the create runs.
#[derive(Debug, Clone)]
pub enum ReserveOutcome {
    /// The nonce is live and now held by this create: of concurrent
    /// creates naming the nonce, exactly one proceeds (§4.2 Step 6
    /// item 3). Boxed: the other variants carry nothing, and the
    /// invitation is the whole payload.
    Valid(Box<Invitation>),
    /// No record answers the nonce: never issued, or removed once its
    /// `expires_at` passed (§2.4's cleanup allowance) — §5.2's "not
    /// found".
    Unknown,
    /// The record's `expires_at` has passed and no create consumed it —
    /// §5.2's "expired".
    Expired,
    /// An earlier create consumed the nonce; the §2.4 tombstone, kept
    /// until `expires_at`, answers the replay. Past the expiry the
    /// tombstone answers as unknown again (§2.4).
    Consumed,
    /// Another create holds the nonce right now: it is not available to
    /// this one, which retries (§4.2 Step 6 item 3's exactly-one).
    Reserved,
}

/// A stored nonce's record: its invitation, whether an earlier create
/// consumed it, and whether one holds it now. A consumed record is the
/// §2.4 tombstone — kept, not deleted, so a replay is told from an
/// unknown nonce — held until the invitation's `expires_at` has
/// passed. The reservation is process state and never persists: a
/// restart releases it.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredInvitation {
    invitation: Invitation,
    consumed: bool,
    #[serde(skip)]
    reserved: bool,
}

/// Tracks issued invitation nonces through the lifecycle of
/// wmp-invitation §2.4 and §5.2: issued (available), reserved by a
/// create in flight, or consumed — a consumed nonce is a tombstone kept
/// until the invitation's `expires_at`, never deleted on consumption.
///
/// The store's duties, in the order a create meets them (§4.2 Step 6):
///
/// - [`reserve`](InvitationStore::reserve) is the atomic gate: exactly
///   one concurrent create with a nonce proceeds. It reports the
///   nonce's state as a [`ReserveOutcome`], or a store failure as
///   [`InvitationError::Store`] — a failure the responder cannot
///   classify answers `-32603` and the nonce stays as it was (§5.2,
///   store failure).
/// - [`consume`](InvitationStore::consume) is the spend: success (§5.2
///   rule 1), or a refusal that rests on the request or the invitee
///   (rule 2). It tombstones the nonce; an error means the consume may
///   or may not have been recorded, and the nonce must then never
///   become valid again — the responder answers `-32603` and the
///   invitation has to be reissued (§5.2, store failure). A shared or
///   replicated store records the consume durably before the responder
///   sends the result that activates the session.
/// - [`release`](InvitationStore::release) returns a reservation to
///   available (rule 3: the refusal rests on the responder). It never
///   un-consumes and never resurrects an expired nonce.
/// - [`cleanup`](InvitationStore::cleanup) drops expired nonces and
///   expired tombstones (§2.4); the embedder calls it periodically,
///   from the same ticker that sweeps its sessions.
pub trait InvitationStore: Send + Sync {
    /// Stores a newly issued nonce with its invitation. It fails when
    /// the nonce exists in any state, with the one exception of an
    /// expired tombstone (§2.4): the name may be re-issued once the
    /// record's `expires_at` has passed at `now` and nothing else holds
    /// it.
    fn put(&self, now: i64, nonce: &str, inv: &Invitation) -> Result<(), InvitationError>;

    /// Atomically holds the nonce for one create in flight (§4.2 Step 6
    /// item 3) and answers the invitation it was issued with, or the
    /// refusal states — unknown, expired, already consumed, held by a
    /// concurrent create — each with its §5.2 reason on the wire. A
    /// backend failure is [`InvitationError::Store`]: never a nonce
    /// answer, the caller answers `-32603` (wmp-core §3.8), never
    /// `-31002`, or a store outage reads as a burnt invitation (#228).
    fn reserve(&self, now: i64, nonce: &str) -> Result<ReserveOutcome, InvitationError>;

    /// Tombstones the nonce (§2.4, §5.2 rules 1 and 2): the spend of a
    /// reservation [`reserve`](InvitationStore::reserve) granted. An
    /// error means the store could not confirm the recording — the
    /// consume may or may not have been recorded — so the nonce must
    /// never become valid again: the caller answers `-32603` and the
    /// invitation has to be reissued (§5.2, store failure).
    fn consume(&self, nonce: &str) -> Result<(), InvitationError>;

    /// Returns a reserved nonce to available (§5.2 rule 3: the refusal
    /// rests on the responder). It never un-consumes a tombstone and
    /// never resurrects an expired nonce.
    fn release(&self, nonce: &str);

    /// Removes expired nonces — consumed tombstones and never-consumed
    /// records alike, both past `expires_at` (§2.4) — and answers how
    /// many.
    fn cleanup(&self, now: i64) -> Result<usize, InvitationError>;
}

/// A thread-safe in-memory [`InvitationStore`].
#[derive(Default)]
pub struct MemoryInvitationStore {
    nonces: Mutex<FxHashMap<String, StoredInvitation>>,
}

impl MemoryInvitationStore {
    /// An empty store.
    pub fn new() -> Self {
        Self::default()
    }
}

impl InvitationStore for MemoryInvitationStore {
    fn put(&self, now: i64, nonce: &str, inv: &Invitation) -> Result<(), InvitationError> {
        let Ok(mut nonces) = self.nonces.lock() else {
            return Err(InvitationError::Store(
                "the store's lock is poisoned".to_owned(),
            ));
        };
        if let Some(record) = nonces.get_mut(nonce) {
            // The one state that may be re-issued (§2.4): the tombstone
            // expired and nothing else holds the name.
            if !(record.consumed && record.invitation.is_expired(now)) {
                return Err(InvitationError::Nonce(format!(
                    "nonce {nonce:?} already exists"
                )));
            }
            *record = StoredInvitation {
                invitation: inv.clone(),
                consumed: false,
                reserved: false,
            };
            return Ok(());
        }
        nonces.insert(
            nonce.to_owned(),
            StoredInvitation {
                invitation: inv.clone(),
                consumed: false,
                reserved: false,
            },
        );
        Ok(())
    }

    fn reserve(&self, now: i64, nonce: &str) -> Result<ReserveOutcome, InvitationError> {
        let Ok(mut nonces) = self.nonces.lock() else {
            return Err(InvitationError::Store(
                "the store's lock is poisoned".to_owned(),
            ));
        };
        let Some(record) = nonces.get_mut(nonce) else {
            return Ok(ReserveOutcome::Unknown);
        };
        if record.consumed {
            // The §2.4 tombstone: kept until `expires_at`, past which a
            // request naming the nonce is answered as an unknown one.
            if record.invitation.is_expired(now) {
                return Ok(ReserveOutcome::Unknown);
            }
            return Ok(ReserveOutcome::Consumed);
        }
        if record.invitation.is_expired(now) {
            // A nonce that was never consumed is cleaned up at expiry
            // (§2.4).
            nonces.remove(nonce);
            return Ok(ReserveOutcome::Expired);
        }
        if record.reserved {
            return Ok(ReserveOutcome::Reserved);
        }
        record.reserved = true;
        Ok(ReserveOutcome::Valid(Box::new(record.invitation.clone())))
    }

    fn consume(&self, nonce: &str) -> Result<(), InvitationError> {
        let Ok(mut nonces) = self.nonces.lock() else {
            return Err(InvitationError::Store(
                "the store's lock is poisoned".to_owned(),
            ));
        };
        let Some(record) = nonces.get_mut(nonce) else {
            return Err(InvitationError::Nonce(format!(
                "nonce {nonce:?} is not reserved"
            )));
        };
        if record.consumed || !record.reserved {
            return Err(InvitationError::Nonce(format!(
                "nonce {nonce:?} is not reserved"
            )));
        }
        // The tombstone (§2.4): consumed, not deleted; the record leaves
        // with cleanup once `expires_at` has passed.
        record.consumed = true;
        record.reserved = false;
        Ok(())
    }

    fn release(&self, nonce: &str) {
        let Ok(mut nonces) = self.nonces.lock() else {
            return;
        };
        if let Some(record) = nonces.get_mut(nonce) {
            record.reserved = false;
        }
    }

    fn cleanup(&self, now: i64) -> Result<usize, InvitationError> {
        let Ok(mut nonces) = self.nonces.lock() else {
            return Err(InvitationError::Store(
                "the store's lock is poisoned".to_owned(),
            ));
        };
        let expired: Vec<String> = nonces
            .iter()
            .filter(|(_, record)| record.invitation.is_expired(now))
            .map(|(nonce, _)| nonce.clone())
            .collect();
        let count = expired.len();
        for nonce in expired {
            nonces.remove(&nonce);
        }
        Ok(count)
    }
}

/// The settle of one invited create's nonce (wmp-invitation §5.2):
/// [`start_invitation_create`] hands it out reserved, and the create
/// settles it exactly once, by the rules of §5.2:
///
/// - [`consume`](NonceReservation::consume) is the spend (rules 1 and
///   2): the create succeeded, or it was refused for a reason that
///   rests on the request or the invitee. A `Ok(())` return tombstones
///   the nonce. An `Err` means the consume may or may not have been
///   recorded: the nonce must never become valid again — answer `-32603`
///   (Internal error) and reissue the invitation.
/// - [`release`](NonceReservation::release) is rule 3: the create was
///   refused for a reason that rests on the responder (the join session
///   or group is not live, the store or a dependency is unavailable, the
///   request is rate limited), and the nonce stays valid until
///   `expires_at`.
///
/// After a consume — successful or not — a release is a no-op: a
/// consumed nonce never becomes valid again (§5.2, store failure). The
/// reservation holds its store behind an [`Arc`] so it can outlive the
/// call that built it — a challenge-response create's reservation lives
/// until its `wmp.session.authenticate` settles it (§5.4).
pub struct NonceReservation {
    store: Arc<dyn InvitationStore>,
    nonce: String,
    done: bool,
}

impl std::fmt::Debug for NonceReservation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NonceReservation")
            .field("nonce", &self.nonce)
            .field("settled", &self.done)
            .finish()
    }
}

impl NonceReservation {
    /// Tombstones the nonce (wmp-invitation §2.4, §5.2 rules 1 and 2).
    /// The reservation settles exactly once: a second consume is a no-op
    /// that reports the first settlement's outcome.
    pub fn consume(&mut self) -> Result<(), InvitationError> {
        if self.done {
            return Ok(());
        }
        self.done = true;
        self.store.consume(&self.nonce)
    }

    /// Returns the nonce to valid (wmp-invitation §5.2 rule 3). It is a
    /// no-op once the reservation has settled.
    pub fn release(&mut self) {
        if self.done {
            return;
        }
        self.done = true;
        self.store.release(&self.nonce);
    }
}

/// Validates the `invitation_nonce` of a `wmp.session.create` the way
/// wmp-invitation §4.2 Step 6 and §5.2 order it: the store is consulted
/// first, so a replaying or unknown nonce is refused by its own state;
/// the nonce is then reserved atomically — concurrent creates with the
/// same nonce let exactly one proceed — and the returned
/// [`NonceReservation`] is the settle the create owes.
///
/// The refusals, each `-31002` with its `data.reason` (§5.2): an unknown
/// nonce (or a create that carries none) → `invalid_invitation_nonce`;
/// expired → `invitation_expired`; a consumed tombstone →
/// `invitation_consumed`; a nonce held by a concurrent create →
/// `invalid_invitation_nonce` (it is not available to this create;
/// retry). A store failure the store cannot classify is `-32603`: the
/// nonce stays as it was (§5.2, store failure).
///
/// When `verifier` is given, the stored invitation's signature is
/// verified while the nonce is only reserved; a failed verification
/// consumes the nonce (rule 2) and refuses with
/// `invalid_invitation_nonce`.
pub fn start_invitation_create(
    store: Arc<dyn InvitationStore>,
    now: i64,
    nonce: &str,
    verifier: Option<&dyn InvitationVerifier>,
) -> Result<(Invitation, NonceReservation), HandlerError> {
    if nonce.is_empty() {
        return Err(invitation_refusal(INVITATION_REASON_INVALID_NONCE));
    }
    let mut reservation = NonceReservation {
        store: Arc::clone(&store),
        nonce: nonce.to_owned(),
        done: false,
    };
    let inv = match store.reserve(now, nonce) {
        Ok(ReserveOutcome::Valid(inv)) => *inv,
        // §5.2: not found — never issued, or cleaned once its expiry
        // passed (§2.4).
        Ok(ReserveOutcome::Unknown) => {
            return Err(invitation_refusal(INVITATION_REASON_INVALID_NONCE))
        }
        // §5.2: the record's `expires_at` has passed and no create
        // consumed it.
        Ok(ReserveOutcome::Expired) => return Err(invitation_refusal(INVITATION_REASON_EXPIRED)),
        // §5.2 + §2.4: an earlier create consumed the nonce; the
        // tombstone's replay is told from an unknown nonce.
        Ok(ReserveOutcome::Consumed) => return Err(invitation_refusal(INVITATION_REASON_CONSUMED)),
        // §4.2 Step 6 item 3: a concurrent create holds the nonce; this
        // one is refused and may retry.
        Ok(ReserveOutcome::Reserved) => {
            return Err(invitation_refusal(INVITATION_REASON_INVALID_NONCE))
        }
        // The store cannot answer: the nonce's validity is not known,
        // and the create must not run on the guess (§2.4's single-use is
        // only safe when the store's answer is) — a backend outage never
        // burns a client's invitation (#228).
        Err(_) => return Err(HandlerError::Rpc(RpcError::code(ERR_INTERNAL_ERROR))),
    };
    // The store's own expiry check may have missed it (a store that does
    // not look at `expires_at` on reserve): the refusal is §5.2's
    // expired case, and the nonce is spent — it is past its life in any
    // case.
    if inv.is_expired(now) {
        let _ = reservation.consume();
        return Err(invitation_refusal(INVITATION_REASON_EXPIRED));
    }
    if let Some(verifier) = verifier {
        if verifier.verify_invitation(&inv).is_err() {
            // The invitation the nonce names does not verify: a refusal
            // that rests on the request, so the nonce is spent (rule 2).
            let _ = reservation.consume();
            return Err(invitation_refusal(INVITATION_REASON_INVALID_NONCE));
        }
    }
    Ok((inv, reservation))
}

/// Minimal RFC 3339 (`YYYY-MM-DDTHH:MM:SS(.fff)?Z`) to unix seconds, for
/// expiry comparisons; `None` for anything the format does not cover.
/// RFC 3339 to unix seconds (the TTL arithmetic's helper).
pub fn rfc3339_to_unix(text: &str) -> Option<i64> {
    let bytes = text.as_bytes();
    // The separators of the canonical form, by position.
    const SHAPE: &[(usize, u8)] = &[(4, b'-'), (7, b'-'), (10, b'T'), (13, b':'), (16, b':')];
    if bytes.len() < 20 || !bytes.ends_with(b"Z") {
        return None;
    }
    for &(position, expected) in SHAPE {
        if bytes.get(position).copied() != Some(expected) {
            return None;
        }
    }
    let two = |a: usize| -> Option<i64> {
        let first = bytes.get(a).copied()?;
        let second = bytes.get(a + 1).copied()?;
        if !first.is_ascii_digit() || !second.is_ascii_digit() {
            return None;
        }
        Some(((first - b'0') as i64) * 10 + (second - b'0') as i64)
    };
    let four = |start: usize| -> Option<i64> { Some(two(start)? * 100 + two(start + 2)?) };
    let year = four(0)?;
    let month = two(5)?;
    let day = two(8)?;
    let hour = two(11)?;
    let minute = two(14)?;
    let second = two(17)?;
    // Fractional seconds, when present, are ignored: expiry works at second
    // granularity.
    let days = days_from_civil(year, month, day)?;
    Some(days * 86_400 + hour * 3_600 + minute * 60 + second)
}

/// Days from the civil date to 1970-01-01 — Howard Hinnant's algorithm.
fn days_from_civil(year: i64, month: i64, day: i64) -> Option<i64> {
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146_097 + doe - 719_468)
}

/// Unix seconds to canonical RFC 3339 — the inverse of [`rfc3339_to_unix`].
/// Formats unix seconds as the RFC 3339 form the invitation's
/// `expires_at` carries (§2.1) — the inverse of
/// [`rfc3339_to_unix`].
pub fn unix_to_rfc3339(unix: i64) -> String {
    let days = unix.div_euclid(86_400);
    let secs = unix.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let hour = secs / 3_600;
    let minute = (secs / 60) % 60;
    let second = secs % 60;
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// The civil date of days since 1970-01-01.
fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

// ─── The file-backed store (#109) ───────────────────────────────────────────

/// A file-backed [`InvitationStore`] (#109): the nonces persist across
/// restarts as a single JSON file, loaded on construction, durably
/// rewritten on every mutation. Wired by the same
/// `ENGINE_PERSISTENCE_PATH` as the session store; the memory store stays
/// the default (an empty path).
///
/// The record on disk carries the §2.4 tombstone flag; a file written
/// before the flag does not decode and starts empty (the load names it
/// on stderr) — its nonces answer as unknown until reissued.
pub struct FileInvitationStore {
    path: std::path::PathBuf,
    nonces: Mutex<FxHashMap<String, StoredInvitation>>,
}

impl FileInvitationStore {
    /// Loads the nonces from `path` (an absent file = the empty store).
    pub fn open(path: &str) -> Self {
        let p = std::path::PathBuf::from(path);
        let nonces: FxHashMap<String, StoredInvitation> = match std::fs::read(&p) {
            Ok(bytes) if !bytes.is_empty() => serde_json::from_slice(&bytes).unwrap_or_else(|e| {
                eprintln!(
                    "wmp-core: the invitation store at {} is corrupt ({e}), starting empty",
                    p.display()
                );
                FxHashMap::default()
            }),
            _ => FxHashMap::default(),
        };
        Self {
            path: p,
            nonces: Mutex::new(nonces),
        }
    }

    /// Writes the nonces so that a power loss leaves the old file or the
    /// new one whole: tmp, sync, rename, directory sync (#231). A consumed
    /// nonce's tombstone then survives a crash. A write that cannot reach
    /// the disk is the store's own failure, never a nonce failure
    /// (wmp-invitation §2.4's answers are about the nonce; the disk's are
    /// not).
    fn flush(
        &self,
        nonces: &FxHashMap<String, StoredInvitation>,
    ) -> Result<(), crate::persistence::WriteError> {
        crate::persistence::write_map(&self.path, nonces)
    }
}

/// A write that cannot reach the disk, as the store's own failure.
fn unwritten(err: crate::persistence::WriteError) -> InvitationError {
    InvitationError::Store(format!("write: {err}"))
}

impl InvitationStore for FileInvitationStore {
    fn put(&self, now: i64, nonce: &str, inv: &Invitation) -> Result<(), InvitationError> {
        let Ok(mut nonces) = self.nonces.lock() else {
            return Err(InvitationError::Store(
                "the store's lock is poisoned".to_owned(),
            ));
        };
        if let Some(record) = nonces.get_mut(nonce) {
            // The one state that may be re-issued (§2.4): the tombstone
            // expired and nothing else holds the name.
            if !(record.consumed && record.invitation.is_expired(now)) {
                return Err(InvitationError::Nonce(format!(
                    "nonce {nonce:?} already exists"
                )));
            }
        }
        nonces.insert(
            nonce.to_owned(),
            StoredInvitation {
                invitation: inv.clone(),
                consumed: false,
                reserved: false,
            },
        );
        self.flush(&nonces).map_err(unwritten)?;
        Ok(())
    }

    fn reserve(&self, now: i64, nonce: &str) -> Result<ReserveOutcome, InvitationError> {
        let Ok(mut nonces) = self.nonces.lock() else {
            return Err(InvitationError::Store(
                "the store's lock is poisoned".to_owned(),
            ));
        };
        let Some(record) = nonces.get_mut(nonce) else {
            return Ok(ReserveOutcome::Unknown);
        };
        if record.consumed {
            // The §2.4 tombstone, kept until `expires_at`; past it a
            // request naming the nonce is answered as an unknown one.
            if record.invitation.is_expired(now) {
                return Ok(ReserveOutcome::Unknown);
            }
            return Ok(ReserveOutcome::Consumed);
        }
        if record.invitation.is_expired(now) {
            // A nonce that was never consumed is cleaned up at expiry
            // (§2.4) — the sweeper's cleanup removes the record; the
            // reserve only refuses it.
            return Ok(ReserveOutcome::Expired);
        }
        if record.reserved {
            return Ok(ReserveOutcome::Reserved);
        }
        record.reserved = true;
        Ok(ReserveOutcome::Valid(Box::new(record.invitation.clone())))
    }

    fn consume(&self, nonce: &str) -> Result<(), InvitationError> {
        let mut nonces = self
            .nonces
            .lock()
            .map_err(|_| InvitationError::Store("the store's lock is poisoned".to_owned()))?;
        {
            let Some(record) = nonces.get_mut(nonce) else {
                return Err(InvitationError::Nonce(format!(
                    "nonce {nonce:?} is not reserved"
                )));
            };
            if record.consumed || !record.reserved {
                return Err(InvitationError::Nonce(format!(
                    "nonce {nonce:?} is not reserved"
                )));
            }
            record.consumed = true;
            record.reserved = false;
        }
        // The consume persists or it never happened (wmp-invitation §2.4:
        // a nonce MUST be consumed after a *successful* session creation;
        // §5.2's store failure: a failed flush means the consume was NOT
        // recorded): the tombstone is flushed whole, and a flush that left
        // the old file puts the record back live — the invitation is
        // neither burnt (the client may retry once the disk recovers) nor
        // resurrected after a restart (#231). A flush whose rename put the
        // tombstone in place before the directory sync failed leaves it in
        // memory too: the memory follows the file, and the consume still
        // answers the store's failure.
        if let Err(err) = self.flush(&nonces) {
            if !err.replaced() {
                if let Some(record) = nonces.get_mut(nonce) {
                    record.consumed = false;
                    record.reserved = true;
                }
            }
            return Err(unwritten(err));
        }
        Ok(())
    }

    fn release(&self, nonce: &str) {
        let Ok(mut nonces) = self.nonces.lock() else {
            return;
        };
        if let Some(record) = nonces.get_mut(nonce) {
            // The reservation is process state (§4.2 Step 6 item 3): it
            // never persists, so a release never flushes.
            record.reserved = false;
        }
    }

    fn cleanup(&self, now: i64) -> Result<usize, InvitationError> {
        let mut nonces = self
            .nonces
            .lock()
            .map_err(|_| InvitationError::Store("the store's lock is poisoned".to_owned()))?;
        let expired: Vec<String> = nonces
            .iter()
            .filter(|(_, record)| record.invitation.is_expired(now))
            .map(|(nonce, _)| nonce.clone())
            .collect();
        let count = expired.len();
        for nonce in &expired {
            nonces.remove(nonce);
        }
        self.flush(&nonces).map_err(unwritten)?;
        Ok(count)
    }
}
