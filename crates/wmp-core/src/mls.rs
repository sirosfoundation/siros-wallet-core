//! WMP MLS: types, method constants, the handler and provider traits, and
//! the no-op implementations for TLS-only sessions — the mirror of go-wmp's
//! `pkg/wmp/mls`.
//!
//! This module provides the protocol-level types and handler traits. Actual
//! MLS cryptographic operations are delegated to an [`MlsProvider`]
//! implementation backed by an MLS library.

use std::collections::BTreeMap;

use rustc_hash::FxHashMap;
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;

use crate::context::{RequestContext, SessionAccess};
use crate::error::{
    RpcError, ERR_CAPABILITY_NOT_SUPPORTED, ERR_GROUP_NOT_FOUND, ERR_INTERNAL_ERROR,
    ERR_INVALID_PARAMS, ERR_MLS_ERROR, ERR_SESSION_NOT_FOUND,
};
use crate::handler::HandlerError;
use crate::profile::{DispatchResult, Profile};
use crate::types::Metadata;

// --- Method names ---

/// `wmp.mls.group.create`
pub const METHOD_GROUP_CREATE: &str = "wmp.mls.group.create";
/// `wmp.mls.group.join`
pub const METHOD_GROUP_JOIN: &str = "wmp.mls.group.join";
/// `wmp.mls.group.add`
pub const METHOD_GROUP_ADD: &str = "wmp.mls.group.add";
/// `wmp.mls.group.remove`
pub const METHOD_GROUP_REMOVE: &str = "wmp.mls.group.remove";
/// `wmp.mls.group.update`
pub const METHOD_GROUP_UPDATE: &str = "wmp.mls.group.update";
/// `wmp.message.fetch`
pub const METHOD_MESSAGE_FETCH: &str = "wmp.message.fetch";

// --- Cipher suites ---

/// `MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519` (0x0001). MUST be
/// supported per the WMP MLS spec.
pub const CIPHER_SUITE_X25519_AES128_GCM: i64 = 0x0001;
/// `MLS_128_DHKEMP256_AES128GCM_SHA256_P256` (0x0002). SHOULD be supported.
pub const CIPHER_SUITE_P256_AES128_GCM: i64 = 0x0002;

// --- Credential types ---

/// The basic MLS credential type.
pub const CREDENTIAL_TYPE_BASIC: &str = "basic";
/// The X.509 MLS credential type.
pub const CREDENTIAL_TYPE_X509: &str = "x509";

/// The params of [`METHOD_GROUP_CREATE`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GroupCreateParams {
    /// The `wmp` envelope.
    pub wmp: Metadata,
    /// The group's identifier.
    pub group_id: String,
    /// The cipher suite, by its number.
    pub cipher_suite: i64,
    /// The credential types the group accepts.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub accepted_credential_types: Vec<String>,
    /// The identity schemes the group accepts.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub accepted_identity_schemes: Vec<String>,
    /// The group's GroupInfo.
    pub group_info: String,
    /// The Welcome messages, base64url-encoded, keyed by participant.
    pub welcomes: BTreeMap<String, String>,
}

/// The result of [`METHOD_GROUP_CREATE`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GroupCreateResult {
    /// The `wmp` envelope.
    pub wmp: Metadata,
    /// The group's identifier.
    pub group_id: String,
    /// The group's epoch.
    pub epoch: i64,
}

/// The params of [`METHOD_GROUP_JOIN`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GroupJoinParams {
    /// The `wmp` envelope.
    pub wmp: Metadata,
    /// The group the join announces (wmp-mls §3.2: the join names its
    /// group — a session carries many groups, so the Welcome's group is
    /// named, never guessed from the map's order).
    pub group_id: String,
    /// Whether the Welcome was processed.
    pub welcome_processed: bool,
}

/// The result of [`METHOD_GROUP_JOIN`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GroupJoinResult {
    /// The `wmp` envelope.
    pub wmp: Metadata,
    /// The group's identifier.
    pub group_id: String,
    /// The group's epoch.
    pub epoch: i64,
}

/// The params of [`METHOD_GROUP_ADD`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GroupAddParams {
    /// The `wmp` envelope.
    pub wmp: Metadata,
    /// The participant being added.
    pub participant: String,
    /// The Commit message.
    pub commit: String,
    /// The Welcome message.
    pub welcome: String,
}

/// The result of [`METHOD_GROUP_ADD`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GroupAddResult {
    /// The `wmp` envelope.
    pub wmp: Metadata,
    /// The group's epoch after the add.
    pub epoch: i64,
}

/// The params of [`METHOD_GROUP_REMOVE`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GroupRemoveParams {
    /// The `wmp` envelope.
    pub wmp: Metadata,
    /// The participant being removed.
    pub participant: String,
    /// The Commit message.
    pub commit: String,
}

/// The result of [`METHOD_GROUP_REMOVE`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GroupRemoveResult {
    /// The `wmp` envelope.
    pub wmp: Metadata,
    /// The group's epoch after the removal.
    pub epoch: i64,
}

/// The params of [`METHOD_GROUP_UPDATE`] (a notification).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GroupUpdateParams {
    /// The `wmp` envelope.
    pub wmp: Metadata,
    /// The Commit message.
    pub commit: String,
}

/// The params of [`METHOD_MESSAGE_FETCH`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MessageFetchParams {
    /// The `wmp` envelope.
    pub wmp: Metadata,
    /// Fetch messages after this epoch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since_epoch: Option<i64>,
    /// The sessions to fetch from.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sessions: Vec<String>,
}

/// The result of [`METHOD_MESSAGE_FETCH`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MessageFetchResult {
    /// The `wmp` envelope.
    pub wmp: Metadata,
    /// The fetched messages.
    pub messages: Vec<Box<RawValue>>,
    /// Whether more messages remain.
    pub has_more: bool,
}

/// A published MLS KeyPackage.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyPackage {
    /// The KeyPackage's identifier.
    pub id: String,
    /// The cipher suite, by its number.
    pub cipher_suite: i64,
    /// The KeyPackage itself, base64url-encoded.
    pub key_package: String,
    /// When the KeyPackage expires, RFC 3339.
    pub expires: String,
}

/// The response from `/.well-known/mls-key-packages`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyPackagesResponse {
    /// The published KeyPackages.
    pub key_packages: Vec<KeyPackage>,
}

/// The `RefHash` label of a KeyPackageRef (RFC 9420 §5.2):
/// `MakeKeyPackageRef(value) = RefHash("MLS 1.0 KeyPackage Reference", value)`.
const KEY_PACKAGE_REF_LABEL: &[u8] = b"MLS 1.0 KeyPackage Reference";

/// The header every encoded KeyPackage opens with (RFC 9420 §10):
/// `version` and `cipher_suite`, one `uint16` each.
const KEY_PACKAGE_HEADER_LEN: usize = 4;

/// Computes the KeyPackageRef of an encoded MLS KeyPackage (RFC 9420
/// §5.2): the hash, over the varint-framed label and the encoded
/// KeyPackage, of the cipher suite the KeyPackage itself names (its
/// second TLS field). The result is base64url without padding — the
/// `id` member a published KeyPackage list carries (wmp-mls §2.3,
/// spec #63), the same value a Welcome names the KeyPackage by.
///
/// A KeyPackage shorter than its own header, or naming a cipher suite
/// whose hash this crate does not implement, is an error: the caller
/// refuses the entry (wmp-mls §2.3).
pub fn key_package_ref(key_package: &[u8]) -> Result<String, HandlerError> {
    let suite = key_package_cipher_suite(key_package)?;
    // RefHash (RFC 9420 §5.2): the hash of the KeyPackage's own cipher
    // suite over `append_tls_vector(label) || append_tls_vector(value)`.
    Ok(crate::token::base64url_unpadded(
        &suite.hash.ref_hash(KEY_PACKAGE_REF_LABEL, key_package),
    ))
}

/// Builds one published KeyPackage entry from an encoded MLS KeyPackage
/// (wmp-mls §2.3, spec #63): the cipher suite is the one the package
/// itself names, and the `id` is computed from it — the KeyPackageRef
/// (RFC 9420 §5.2), base64url without padding.
pub fn new_key_package(encoded: &[u8]) -> Result<KeyPackage, HandlerError> {
    let suite = key_package_cipher_suite(encoded)?;
    Ok(KeyPackage {
        id: key_package_ref(encoded)?,
        cipher_suite: suite.number,
        key_package: crate::token::base64url_unpadded(encoded),
        expires: String::new(),
    })
}

/// Checks a list of published KeyPackages the way wmp-mls §2.3 (spec
/// #63) requires of a recipient: recompute each entry's KeyPackageRef
/// from its `key_package` — never trusting the `id` the list carries —
/// and treat an entry whose `id` differs as invalid. An entry whose
/// `key_package` does not decode, or names a cipher suite this crate
/// cannot hash, is invalid too.
///
/// The refusal is `-32602`: an invalid entry makes the params of the
/// resolve or the body of the well-known document invalid, which is
/// invalid params' business (wmp-core §3.8).
pub fn validate_key_packages(key_packages: &[KeyPackage]) -> Result<(), HandlerError> {
    for (index, entry) in key_packages.iter().enumerate() {
        if entry.key_package.is_empty() {
            return Err(key_package_refusal(format!(
                "key_packages entry {index} has no key_package"
            )));
        }
        let Ok(raw) = decode_base64url(&entry.key_package) else {
            return Err(key_package_refusal(format!(
                "key_packages entry {index} has an undecodable key_package"
            )));
        };
        let recomputed = key_package_ref(&raw)?;
        if entry.id != recomputed {
            return Err(key_package_refusal(format!(
                "key_packages entry {index} has an id that is not its key_package's KeyPackageRef"
            )));
        }
    }
    Ok(())
}

/// The cipher suite an encoded KeyPackage names, with the hash that
/// suite's KeyPackageRef uses (RFC 9420 §5.2: the RefHash hash is the
/// suite's own).
struct KeySuite {
    number: i64,
    hash: SuiteHash,
}

/// The hash function of a cipher suite (RFC 9420 §5.1): the DHKEM
/// X25519/P-256 family hashes with SHA-256, the X448/P-521 family with
/// SHA-512, the P-384 family with SHA-384.
enum SuiteHash {
    Sha256,
    Sha512,
    Sha384,
}

impl SuiteHash {
    /// `RefHash(label, value)` (RFC 9420 §5.2): the suite's hash over
    /// the varint-framed label and the varint-framed value.
    fn ref_hash(&self, label: &[u8], value: &[u8]) -> Vec<u8> {
        fn hash_with<D: sha2::Digest>(framed: &[u8]) -> Vec<u8> {
            let mut digest = D::new();
            digest.update(framed);
            digest.finalize().to_vec()
        }
        let mut framed = tls_vector(label);
        framed.extend_from_slice(&tls_vector(value));
        match self {
            Self::Sha256 => hash_with::<sha2::Sha256>(&framed),
            Self::Sha512 => hash_with::<sha2::Sha512>(&framed),
            Self::Sha384 => hash_with::<sha2::Sha384>(&framed),
        }
    }
}

/// Reads the cipher suite out of the encoded KeyPackage (version and
/// cipher_suite, two `uint16`s each, RFC 9420 §10).
fn key_package_cipher_suite(key_package: &[u8]) -> Result<KeySuite, HandlerError> {
    if key_package.len() < KEY_PACKAGE_HEADER_LEN {
        return Err(key_package_refusal(format!(
            "the KeyPackage is {} bytes, shorter than its {}-byte header",
            key_package.len(),
            KEY_PACKAGE_HEADER_LEN
        )));
    }
    let suite = u16::from_be_bytes(
        key_package
            .get(2..KEY_PACKAGE_HEADER_LEN)
            .and_then(|bytes| <[u8; 2]>::try_from(bytes).ok())
            .ok_or_else(|| {
                key_package_refusal("the KeyPackage carries no cipher suite".to_owned())
            })?,
    );
    let hash = match suite {
        0x0001..=0x0003 => SuiteHash::Sha256,
        0x0004..=0x0006 => SuiteHash::Sha512,
        0x0007 => SuiteHash::Sha384,
        _ => {
            return Err(key_package_refusal(format!(
                "the KeyPackage names unknown cipher suite 0x{suite:04x}"
            )))
        }
    };
    Ok(KeySuite {
        number: i64::from(suite),
        hash,
    })
}

/// The RFC 9420 §2.1.2 encoding of `value`: its length as a
/// variable-sized integer (1, 2 or 4 bytes, the two high bits of the
/// first byte) followed by the bytes.
fn tls_vector(value: &[u8]) -> Vec<u8> {
    let n = value.len();
    let mut out = match n {
        0..=63 => vec![n as u8],
        64..=16_383 => vec![0x40 | (n >> 8) as u8, n as u8],
        _ => vec![
            0x80 | (n >> 24) as u8,
            (n >> 16) as u8,
            (n >> 8) as u8,
            n as u8,
        ],
    };
    out.extend_from_slice(value);
    out
}

/// Decodes base64url (RFC 4648 §5, padded or not) — the `key_package`
/// member's wire form (wmp-mls §2.3).
fn decode_base64url(encoded: &str) -> Result<Vec<u8>, ()> {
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
    let bytes: Vec<u8> = encoded.bytes().filter(|&b| b != b'=').collect();
    if bytes.len() % 4 == 1 {
        return Err(());
    }
    let mut out = Vec::with_capacity(bytes.len() * 3 / 4);
    let mut buffer = 0u32;
    let mut bits = 0u32;
    for &b in &bytes {
        let Some(v) = value(b) else {
            return Err(());
        };
        buffer = (buffer << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buffer >> bits) & 0xff) as u8);
        }
    }
    Ok(out)
}

/// The `-32602` a published KeyPackage list's consumer answers for an
/// entry it must refuse (wmp-mls §2.3, spec #63): `data` names the
/// rule, never the entry's content.
fn key_package_refusal(reason: String) -> HandlerError {
    HandlerError::Rpc(RpcError::new(
        ERR_INVALID_PARAMS,
        Some(serde_json::json!({ "reason": reason })),
    ))
}

/// An MLS-encrypted message carried in the standard JSON-RPC envelope: the
/// method stays in plaintext, the content is in the ciphertext.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedEnvelope {
    /// The `wmp` envelope.
    pub wmp: Metadata,
    /// The base64url-encoded MLSMessage.
    pub ciphertext: String,
}

/// Processes MLS group lifecycle operations. Implement this to manage MLS
/// groups; every method has a default that answers "MLS not supported", as
/// go-wmp's `BaseMLSHandler` does.
pub trait MlsHandler: Send + Sync {
    /// `wmp.mls.group.create`
    fn group_create(
        &self,
        _ctx: &RequestContext,
        _params: &GroupCreateParams,
    ) -> Result<GroupCreateResult, HandlerError> {
        Err(RpcError::new(
            ERR_CAPABILITY_NOT_SUPPORTED,
            Some(serde_json::json!({ "message": "MLS not supported" })),
        )
        .into())
    }

    /// `wmp.mls.group.join`
    fn group_join(
        &self,
        _ctx: &RequestContext,
        _params: &GroupJoinParams,
    ) -> Result<GroupJoinResult, HandlerError> {
        Err(RpcError::code(ERR_CAPABILITY_NOT_SUPPORTED).into())
    }

    /// `wmp.mls.group.add`
    fn group_add(
        &self,
        _ctx: &RequestContext,
        _params: &GroupAddParams,
    ) -> Result<GroupAddResult, HandlerError> {
        Err(RpcError::code(ERR_CAPABILITY_NOT_SUPPORTED).into())
    }

    /// `wmp.mls.group.remove`
    fn group_remove(
        &self,
        _ctx: &RequestContext,
        _params: &GroupRemoveParams,
    ) -> Result<GroupRemoveResult, HandlerError> {
        Err(RpcError::code(ERR_CAPABILITY_NOT_SUPPORTED).into())
    }

    /// `wmp.mls.group.update` (a notification).
    fn group_update(&self, _ctx: &RequestContext, _params: &GroupUpdateParams) {}

    /// `wmp.message.fetch`
    fn message_fetch(
        &self,
        _ctx: &RequestContext,
        _params: &MessageFetchParams,
    ) -> Result<MessageFetchResult, HandlerError> {
        Err(RpcError::code(ERR_CAPABILITY_NOT_SUPPORTED).into())
    }
}

/// Enforces the wmp-core §3.8.0 refusals for the session the request
/// names (spec #80, #83):
///
/// - a `wmp.mls.*` request in a session whose negotiated security mode
///   does not establish MLS (neither `mls` nor `mls-optional`, §4.2.3)
///   is refused with `-31005` and `data` `{"unsupported": "mls"}`;
/// - in an MLS session, a method that acts on a group — everything
///   except `wmp.mls.group.create`, which introduces a new `group_id`,
///   and the sessions-wide message fetch — is refused with `-31022`
///   when the session holds no group, when the request names a
///   `group_id` the session does not hold, or when the sender is not a
///   member of the group (for example after its removal, §8.12). A
///   request that names no `group_id` acts on the session's own group.
///
/// The `-32602` (bad params) and `-31004` (MLS processing errors of a
/// known group) checks still apply where they did; §3.8.0 replaces
/// neither. The group questions need a [`GroupDirectory`] — the engine
/// owns the group state; without one the handler answers the refusals
/// itself, and a session the store has no record of is the embedding
/// transport's posture to refuse.
fn check_mls(
    ctx: &RequestContext,
    method: &str,
    params: &serde_json::Value,
    directory: Option<&dyn GroupDirectory>,
) -> Result<(), HandlerError> {
    let Some(session) = &ctx.session else {
        if ctx.session_access == SessionAccess::TrustedInProcess {
            return Ok(());
        }
        return Err(RpcError::code(ERR_SESSION_NOT_FOUND).into());
    };
    if !matches!(session.security.mode.as_str(), "mls" | "mls-optional") {
        return Err(RpcError::new(
            ERR_CAPABILITY_NOT_SUPPORTED,
            Some(serde_json::json!({ "unsupported": "mls" })),
        )
        .into());
    }
    if method == METHOD_GROUP_CREATE || method == METHOD_MESSAGE_FETCH {
        // group.create introduces the group the session will hold; the
        // fetch selects its sessions by params.sessions (wmp-mls §5.4).
        return Ok(());
    }
    let Some(directory) = directory else {
        if ctx.session_access == SessionAccess::TrustedInProcess {
            return Ok(());
        }
        // An externally reachable handler cannot prove group membership
        // without its directory (wmp-core §3.8.0), so it fails closed.
        return Err(RpcError::code(ERR_GROUP_NOT_FOUND).into());
    };
    let group = directory.session_group(&session.id);
    let named = params
        .get("group_id")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default();
    if !named.is_empty() && named != group {
        // The request names a group the session does not hold.
        return Err(RpcError::code(ERR_GROUP_NOT_FOUND).into());
    }
    // The peer bound this value to the authenticated principal. Never use
    // params.wmp.sender here: it is attacker-controlled JSON.
    let sender = &ctx.sender;
    if group.is_empty() || !directory.group_member(&group, sender) {
        return Err(RpcError::code(ERR_GROUP_NOT_FOUND).into());
    }
    Ok(())
}

/// Abstracts the MLS cryptographic engine: key packages, group creation and
/// welcomes, commits and proposals, message encryption and decryption.
pub trait MlsProvider: Send + Sync {
    /// Creates a new KeyPackage for the cipher suite.
    fn generate_key_package(&self, cipher_suite: i64) -> Result<KeyPackage, HandlerError>;

    /// Creates a new group, returning the GroupInfo and the base64url
    /// Welcomes keyed by participant. `group_id` names the group
    /// (wmp-mls §3.1's `group_id` — the base64url form of the MLS
    /// GroupId bytes, wmp-mls §9.1): an empty name mints a fresh
    /// random GroupId; a non-empty one mints the group UNDER that
    /// name (RFC 9420 §11: the group creator chooses the opaque
    /// GroupId), refusing a name the provider already holds — the
    /// same group name must answer the same group state.
    fn create_group(
        &self,
        cipher_suite: i64,
        group_id: &str,
        participants: &[String],
    ) -> Result<(String, BTreeMap<String, String>), HandlerError>;

    /// The group's current epoch, read-only (wmp-mls §3.2: the Welcome
    /// was processed before the join announces, so the epoch is the
    /// group's live one, never a stored record's guess). An unknown
    /// group refuses with `-31022` (wmp-core §3.8: the member holds no
    /// state for the group named).
    fn group_epoch(&self, group_id: &str) -> Result<i64, HandlerError>;

    /// Processes an incoming Welcome, joining the group.
    fn process_welcome(&self, welcome: &str) -> Result<(String, i64), HandlerError>;

    /// Processes an incoming Welcome whose group is already declared:
    /// the join refuses — committing **nothing** — when the Welcome's
    /// MLS GroupId is not the expected one (issue #127). The Welcome's
    /// GroupInfo is encrypted, so the caller cannot peek the group id
    /// without the key material — the check belongs inside the
    /// provider, before the group enters its map. The refusal names
    /// both ids: the one the caller declared and the one the Welcome
    /// carries.
    fn process_welcome_for_group(
        &self,
        welcome: &str,
        expected_group_id: &str,
    ) -> Result<(String, i64), HandlerError>;

    /// Generates a Commit and Welcome for adding a member.
    fn add_member(
        &self,
        group_id: &str,
        key_package: &str,
    ) -> Result<(String, String), HandlerError>;

    /// Generates a Commit for removing a member.
    fn remove_member(&self, group_id: &str, participant: &str) -> Result<String, HandlerError>;

    /// Processes an incoming Commit, advancing the epoch.
    fn process_commit(&self, group_id: &str, commit: &str) -> Result<i64, HandlerError>;

    /// Generates a Commit with a self-update proposal.
    fn self_update(&self, group_id: &str) -> Result<String, HandlerError>;

    /// Encrypts plaintext for the group, returning base64url ciphertext and
    /// the epoch.
    fn encrypt(&self, group_id: &str, plaintext: &[u8]) -> Result<(String, i64), HandlerError>;

    /// Exports the group's GroupInfo (spec 3.1's create param):
    /// the serialized MlsMessageOut, base64url, with the ratchet tree.
    fn export_group_info(&self, group_id: &str) -> Result<String, HandlerError>;

    /// Decrypts base64url ciphertext from the group.
    fn decrypt(&self, group_id: &str, ciphertext: &str) -> Result<(Vec<u8>, i64), HandlerError>;
}

/// Answers the group questions of wmp-core §3.8.0 for the sessions an
/// [`MlsHandler`] serves: which group the session holds, and who its
/// members are. The engine behind the handler owns the truth, so the
/// profile asks it before a group-acting method runs — and a handler
/// without a directory answers the refusals itself: `-31022` for a group
/// the session does not hold, and `-31004` only for a processing failure
/// of a group that is known (a malformed Commit, a wrong epoch), never
/// for a missing one.
pub trait GroupDirectory: Send + Sync {
    /// The `group_id` the session holds — the group a
    /// `wmp.mls.group.create` made, or a join joined — or `""` when it
    /// holds none.
    fn session_group(&self, session_id: &str) -> String;

    /// Whether `participant` is a member of the group named by
    /// `group_id`.
    fn group_member(&self, group_id: &str, participant: &str) -> bool;
}

/// A [`Profile`] that dispatches the `wmp.mls.*` methods to an
/// [`MlsHandler`], registered with the peer to enable MLS support.
pub struct MlsProfile {
    handler: Arc<dyn MlsHandler>,
    directory: Option<Arc<dyn GroupDirectory>>,
}

impl MlsProfile {
    /// A profile wrapping `handler`, without a [`GroupDirectory`]: the
    /// handler answers the §3.8.0 group refusals itself.
    pub fn new(handler: Arc<dyn MlsHandler>) -> Arc<Self> {
        Arc::new(Self {
            handler,
            directory: None,
        })
    }

    /// A profile wrapping `handler` with the [`GroupDirectory`] that
    /// answers its sessions' groups and members (wmp-core §3.8.0): the
    /// profile then refuses a group-acting method itself when the session
    /// holds no group, when the request names a group the session does
    /// not hold, or when the sender is not a member of the group.
    pub fn new_with_directory(
        handler: Arc<dyn MlsHandler>,
        directory: Arc<dyn GroupDirectory>,
    ) -> Arc<Self> {
        Arc::new(Self {
            handler,
            directory: Some(directory),
        })
    }
}

impl Profile for MlsProfile {
    fn name(&self) -> String {
        "mls".to_owned()
    }

    fn capabilities(&self) -> Vec<String> {
        vec!["mls".to_owned()]
    }

    fn init(&self, _ctx: Arc<dyn crate::profile::PeerContext>) -> Result<(), HandlerError> {
        Ok(())
    }

    fn methods(&self) -> Vec<String> {
        METHODS.iter().map(|m| String::from(*m)).collect()
    }

    fn handle_method(
        &self,
        ctx: &RequestContext,
        method: &str,
        params: &serde_json::Value,
    ) -> DispatchResult {
        // The wmp-core 3.8.0 refusals (spec #80, #83) run before any
        // method does.
        check_mls(ctx, method, params, self.directory.as_deref())?;
        fn value(result: &impl Serialize) -> DispatchResult {
            Ok(Some(serde_json::to_value(result).map_err(|_| {
                HandlerError::Rpc(RpcError::code(ERR_INTERNAL_ERROR))
            })?))
        }
        match method {
            METHOD_GROUP_CREATE => {
                let ps: GroupCreateParams = serde_json::from_value(params.clone())
                    .map_err(|_| HandlerError::Rpc(RpcError::code(ERR_INVALID_PARAMS)))?;
                value(&self.handler.group_create(ctx, &ps)?)
            }
            METHOD_GROUP_JOIN => {
                let ps: GroupJoinParams = serde_json::from_value(params.clone())
                    .map_err(|_| HandlerError::Rpc(RpcError::code(ERR_INVALID_PARAMS)))?;
                value(&self.handler.group_join(ctx, &ps)?)
            }
            METHOD_GROUP_ADD => {
                let ps: GroupAddParams = serde_json::from_value(params.clone())
                    .map_err(|_| HandlerError::Rpc(RpcError::code(ERR_INVALID_PARAMS)))?;
                value(&self.handler.group_add(ctx, &ps)?)
            }
            METHOD_GROUP_REMOVE => {
                let ps: GroupRemoveParams = serde_json::from_value(params.clone())
                    .map_err(|_| HandlerError::Rpc(RpcError::code(ERR_INVALID_PARAMS)))?;
                value(&self.handler.group_remove(ctx, &ps)?)
            }
            METHOD_GROUP_UPDATE => {
                let ps: GroupUpdateParams = serde_json::from_value(params.clone())
                    .map_err(|_| HandlerError::Rpc(RpcError::code(ERR_INVALID_PARAMS)))?;
                self.handler.group_update(ctx, &ps);
                Ok(None)
            }
            METHOD_MESSAGE_FETCH => {
                let ps: MessageFetchParams = serde_json::from_value(params.clone())
                    .map_err(|_| HandlerError::Rpc(RpcError::code(ERR_INVALID_PARAMS)))?;
                value(&self.handler.message_fetch(ctx, &ps)?)
            }
            _ => Err(HandlerError::Rpc(RpcError::code(
                crate::error::ERR_METHOD_NOT_FOUND,
            ))),
        }
    }
}

/// The `wmp.mls.*` method names, for registration.
pub const METHODS: &[&str] = &[
    METHOD_GROUP_CREATE,
    METHOD_GROUP_JOIN,
    METHOD_GROUP_ADD,
    METHOD_GROUP_REMOVE,
    METHOD_GROUP_UPDATE,
    METHOD_MESSAGE_FETCH,
];

// --- The no-op implementations for TLS-only sessions ---

/// An [`MlsHandler`] for TLS-only sessions: it accepts group lifecycle
/// operations but performs no MLS cryptographic operations — messages pass
/// through unencrypted, relying on transport-level TLS.
pub struct NoopMlsHandler {
    groups: Mutex<FxHashMap<String, NoopGroup>>,
}

struct NoopGroup {
    epoch: i64,
    members: Vec<String>,
}

impl Default for NoopMlsHandler {
    fn default() -> Self {
        Self::new()
    }
}

impl NoopMlsHandler {
    /// A handler suitable for TLS-only sessions.
    pub fn new() -> Self {
        Self {
            groups: Mutex::new(FxHashMap::default()),
        }
    }
}

impl MlsHandler for NoopMlsHandler {
    fn group_create(
        &self,
        ctx: &RequestContext,
        params: &GroupCreateParams,
    ) -> Result<GroupCreateResult, HandlerError> {
        if params.group_id.is_empty() {
            return Err(RpcError::new(
                ERR_INVALID_PARAMS,
                Some(serde_json::json!({ "reason": "group_id is required" })),
            )
            .into());
        }
        let Ok(mut groups) = self.groups.lock() else {
            return Err(HandlerError::Rpc(RpcError::code(ERR_INTERNAL_ERROR)));
        };
        if groups.contains_key(&params.group_id) {
            return Err(RpcError::new(
                ERR_MLS_ERROR,
                Some(serde_json::json!({ "reason": "group already exists" })),
            )
            .into());
        }
        let mut members: Vec<String> = params.welcomes.keys().cloned().collect();
        // Include the creator.
        if !ctx.sender.is_empty() {
            members.push(ctx.sender.clone());
        }
        groups.insert(params.group_id.clone(), NoopGroup { epoch: 0, members });
        Ok(GroupCreateResult {
            wmp: params.wmp.clone(),
            group_id: params.group_id.clone(),
            epoch: 0,
        })
    }

    fn group_join(
        &self,
        _ctx: &RequestContext,
        params: &GroupJoinParams,
    ) -> Result<GroupJoinResult, HandlerError> {
        // In noop mode, the join is accepted without checking a Welcome;
        // the group the join names is the group it announces (spec §3.2:
        // the join names its group).
        Ok(GroupJoinResult {
            wmp: params.wmp.clone(),
            group_id: params.group_id.clone(),
            epoch: 0,
        })
    }

    fn group_add(
        &self,
        _ctx: &RequestContext,
        params: &GroupAddParams,
    ) -> Result<GroupAddResult, HandlerError> {
        let Ok(mut groups) = self.groups.lock() else {
            return Err(HandlerError::Rpc(RpcError::code(ERR_INTERNAL_ERROR)));
        };
        let Some((_, group)) = groups.iter_mut().next() else {
            return Err(RpcError::new(
                ERR_MLS_ERROR,
                Some(serde_json::json!({ "reason": "no group found" })),
            )
            .into());
        };
        if !params.participant.is_empty() {
            group.members.push(params.participant.clone());
        }
        group.epoch += 1;
        Ok(GroupAddResult {
            wmp: params.wmp.clone(),
            epoch: group.epoch,
        })
    }

    fn group_remove(
        &self,
        _ctx: &RequestContext,
        params: &GroupRemoveParams,
    ) -> Result<GroupRemoveResult, HandlerError> {
        let Ok(mut groups) = self.groups.lock() else {
            return Err(HandlerError::Rpc(RpcError::code(ERR_INTERNAL_ERROR)));
        };
        let Some((_, group)) = groups.iter_mut().next() else {
            return Err(RpcError::new(
                ERR_MLS_ERROR,
                Some(serde_json::json!({ "reason": "no group found" })),
            )
            .into());
        };
        group.members.retain(|member| *member != params.participant);
        group.epoch += 1;
        Ok(GroupRemoveResult {
            wmp: params.wmp.clone(),
            epoch: group.epoch,
        })
    }

    fn message_fetch(
        &self,
        _ctx: &RequestContext,
        params: &MessageFetchParams,
    ) -> Result<MessageFetchResult, HandlerError> {
        Ok(MessageFetchResult {
            wmp: params.wmp.clone(),
            messages: Vec::new(),
            has_more: false,
        })
    }
}

/// An [`MlsProvider`] for TLS-only sessions: it performs no actual MLS
/// cryptographic operations — messages pass through unencrypted, relying on
/// transport-level TLS for confidentiality.
///
/// Because this provider intentionally disables end-to-end encryption, it
/// must be enabled explicitly with [`NoopMlsProvider::allow_insecure`].
/// Code that accidentally creates one without the opt-in gets errors from
/// encrypt and decrypt rather than silently leaking plaintext.
pub struct NoopMlsProvider {
    epochs: Mutex<FxHashMap<String, i64>>,
    allow_insecure: bool,
}

impl Default for NoopMlsProvider {
    fn default() -> Self {
        Self::new(false)
    }
}

impl NoopMlsProvider {
    /// A no-op provider. With `allow_insecure` false (the default), encrypt
    /// and decrypt answer errors; enable passthrough only when the transport
    /// channel already provides confidentiality and integrity, such as
    /// mutually authenticated TLS.
    pub fn new(allow_insecure: bool) -> Self {
        Self {
            epochs: Mutex::new(FxHashMap::default()),
            allow_insecure,
        }
    }

    /// Explicitly enables the plaintext passthrough mode.
    pub fn allow_insecure(self, allow: bool) -> Self {
        Self {
            allow_insecure: allow,
            ..self
        }
    }

    fn bump(&self, group_id: &str) -> i64 {
        let Ok(mut epochs) = self.epochs.lock() else {
            return 0;
        };
        let epoch = epochs.entry(group_id.to_owned()).or_insert(0);
        *epoch += 1;
        *epoch
    }
}

impl MlsProvider for NoopMlsProvider {
    fn generate_key_package(&self, cipher_suite: i64) -> Result<KeyPackage, HandlerError> {
        Ok(KeyPackage {
            id: "noop-kp-1".to_owned(),
            cipher_suite,
            key_package: String::new(),
            expires: "2099-12-31T23:59:59Z".to_owned(),
        })
    }

    fn create_group(
        &self,
        _cipher_suite: i64,
        group_id: &str,
        participants: &[String],
    ) -> Result<(String, BTreeMap<String, String>), HandlerError> {
        // Empty group info and empty welcomes, as in go-wmp. The
        // registry shape: the noop answers the name it was given.
        let welcomes: BTreeMap<String, String> = participants
            .iter()
            .map(|p| (p.clone(), String::new()))
            .collect();
        Ok((group_id.to_owned(), welcomes))
    }

    fn group_epoch(&self, group_id: &str) -> Result<i64, HandlerError> {
        // The noop's one group is its fixed id (the same contract
        // process_welcome_for_group holds): any other name is a group
        // the noop does not hold.
        if group_id == "noop-group" {
            return Ok(0);
        }
        Err(RpcError::new(
            ERR_GROUP_NOT_FOUND,
            Some(serde_json::json!({
                "reason": "unknown group", "group_id": group_id,
            })),
        )
        .into())
    }

    fn process_welcome(&self, _welcome: &str) -> Result<(String, i64), HandlerError> {
        Ok(("noop-group".to_owned(), 0))
    }

    /// The noop compares against its own fixed id — the same contract
    /// the real provider enforces, so a caller tested against the noop
    /// meets no surprises on the real one.
    fn process_welcome_for_group(
        &self,
        _welcome: &str,
        expected_group_id: &str,
    ) -> Result<(String, i64), HandlerError> {
        if expected_group_id != "noop-group" {
            return Err(RpcError::new(
                ERR_MLS_ERROR,
                Some(serde_json::json!({
                    "reason": "the Welcome names another group",
                    "expected": expected_group_id,
                    "actual": "noop-group",
                })),
            )
            .into());
        }
        Ok(("noop-group".to_owned(), 0))
    }

    fn add_member(
        &self,
        group_id: &str,
        _key_package: &str,
    ) -> Result<(String, String), HandlerError> {
        let _ = self.bump(group_id);
        Ok((String::new(), String::new()))
    }

    fn remove_member(&self, group_id: &str, _participant: &str) -> Result<String, HandlerError> {
        let _ = self.bump(group_id);
        Ok(String::new())
    }

    fn process_commit(&self, group_id: &str, _commit: &str) -> Result<i64, HandlerError> {
        Ok(self.bump(group_id))
    }

    fn self_update(&self, group_id: &str) -> Result<String, HandlerError> {
        let _ = self.bump(group_id);
        Ok(String::new())
    }

    fn encrypt(&self, _group_id: &str, plaintext: &[u8]) -> Result<(String, i64), HandlerError> {
        if !self.allow_insecure {
            return Err(RpcError::new(
                ERR_MLS_ERROR,
                Some(serde_json::json!({
                    "reason": "NoopMLSProvider plaintext mode is not enabled; use allow_insecure(true) only when transport security is sufficient",
                })),
            )
            .into());
        }
        // Passthrough: the plaintext is returned as-is (base64url is the
        // caller's concern).
        let _ = plaintext;
        Ok((String::new(), 0))
    }

    fn export_group_info(&self, _group_id: &str) -> Result<String, HandlerError> {
        Ok(String::new())
    }

    fn decrypt(&self, _group_id: &str, ciphertext: &str) -> Result<(Vec<u8>, i64), HandlerError> {
        if !self.allow_insecure {
            return Err(RpcError::new(
                ERR_MLS_ERROR,
                Some(serde_json::json!({
                    "reason": "NoopMLSProvider plaintext mode is not enabled; use allow_insecure(true) only when transport security is sufficient",
                })),
            )
            .into());
        }
        Ok((ciphertext.as_bytes().to_vec(), 0))
    }
}
