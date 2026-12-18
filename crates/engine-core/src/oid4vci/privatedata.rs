//! The SIROS extension members of `credential_metadata` that the Go engine carries
//! (go-wallet-backend `internal/engine/oid4vci.go:3632-3930`; privatedata-spec 5A):
//!
//! - `org.siros.secret_seed`: the issuer delivers a secret seed with the credential, so the
//!   response must be encrypted. A plain response that carries the member is refused, whether
//!   the configuration advertised it or not.
//! - `org.siros.holder_commitments` with `psc`: every `jwt` key proof carries the holder's
//!   commitment as the `org.siros.psc` claim, and the issuer's conflict is relayed as
//!   `PSC_CONFLICT`.
//!
//! A configuration whose `org.siros.secret_seed` advertisement is malformed is not offered
//! (privatedata-spec 2.5, §5A.3). A malformed `org.siros.holder_commitments` advertisement fails
//! its configuration's request. Credential Auxiliary Data supersedes both members; the engine
//! carries them for the issuers that still advertise them.

use serde_json::Value;

use super::types::IssuerMetadata;

/// The `credential_metadata` member advertising and delivering a secret seed.
pub const SECRET_SEED_MEMBER: &str = "org.siros.secret_seed";

/// The `credential_metadata` member advertising holder commitments.
pub const HOLDER_COMMITMENTS_MEMBER: &str = "org.siros.holder_commitments";

/// The commitment name `psc`.
pub const PSC: &str = "psc";

/// The key proof's claim carrying `psc`.
pub const PSC_CLAIM: &str = "org.siros.psc";

/// The start of the `error_description` of the issuer's `psc` conflict.
pub const PSC_CONFLICT_PREFIX: &str = "org.siros.psc_conflict:";

/// At most 8 namespaces in a seed advertisement (privatedata-spec 5A.1, 5A.4).
const MAX_SEED_NAMESPACES: usize = 8;

/// A seed namespace holds 1 to 64 bytes (privatedata-spec 5A.1).
const MAX_SEED_NAMESPACE_BYTES: usize = 64;

/// At most 4 holder commitments in an advertisement.
const MAX_HOLDER_COMMITMENTS: usize = 4;

/// A holder commitment's name holds at most 32 bytes.
const MAX_HOLDER_COMMITMENT_NAME_BYTES: usize = 32;

/// The issuer's conflict message keeps at most 512 bytes.
const MAX_PSC_CONFLICT_MESSAGE_BYTES: usize = 512;

/// What one configuration advertises of the two members.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Advertisement {
    /// The issuer delivers a secret seed: the response must be encrypted.
    pub secret_seed: bool,
    /// The key proofs carry the `psc` holder commitment.
    pub psc: bool,
}

/// Why an advertisement is malformed. The text never carries its content.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Malformed {
    /// `org.siros.secret_seed` is not `{"namespaces": [1..8 distinct names]}`.
    #[error("the issuer metadata's org.siros.secret_seed advertisement is malformed")]
    SecretSeed,
    /// `org.siros.holder_commitments` is not `{"commitments": [1..4 distinct names]}`.
    #[error("the issuer metadata's org.siros.holder_commitments advertisement is malformed")]
    HolderCommitments,
}

/// The advertisement of `configuration`: its `credential_metadata`'s two members. A
/// `credential_metadata` that is no object has neither.
///
/// # Errors
///
/// [`Malformed`] for a member present in another form.
pub fn advertisement_of(configuration: &Value) -> Result<Advertisement, Malformed> {
    let Some(metadata) = configuration
        .get("credential_metadata")
        .and_then(Value::as_object)
    else {
        return Ok(Advertisement::default());
    };
    let secret_seed = match metadata.get(SECRET_SEED_MEMBER) {
        None => false,
        Some(member) => {
            names(
                member,
                "namespaces",
                MAX_SEED_NAMESPACES,
                valid_seed_namespace,
            )
            .ok_or(Malformed::SecretSeed)?;
            true
        }
    };
    let psc = match metadata.get(HOLDER_COMMITMENTS_MEMBER) {
        None => false,
        Some(member) => names(
            member,
            "commitments",
            MAX_HOLDER_COMMITMENTS,
            valid_holder_commitment_name,
        )
        .ok_or(Malformed::HolderCommitments)?
        .contains(&PSC),
    };
    Ok(Advertisement { secret_seed, psc })
}

/// The names of an advertisement `{<list>: [names]}`: an object with that one member, 1 to
/// `max` distinct names, each valid.
fn names<'a>(
    member: &'a Value,
    list: &str,
    max: usize,
    valid: fn(&str) -> bool,
) -> Option<Vec<&'a str>> {
    let object = member.as_object().filter(|object| object.len() == 1)?;
    let entries = object.get(list)?.as_array()?;
    if entries.is_empty() || entries.len() > max {
        return None;
    }
    let mut names: Vec<&str> = Vec::with_capacity(entries.len());
    for entry in entries {
        let name = entry.as_str().filter(|name| valid(name))?;
        if names.contains(&name) {
            return None;
        }
        names.push(name);
    }
    Some(names)
}

/// A seed namespace: 1 to 64 bytes, and not `namespaces`, the advertisement's own member
/// (privatedata-spec 5A.1).
pub(super) fn valid_seed_namespace(name: &str) -> bool {
    !name.is_empty() && name != "namespaces" && name.len() <= MAX_SEED_NAMESPACE_BYTES
}

/// A holder commitment's name: `[a-z][a-z0-9_]*`, at most 32 bytes, and no 16 or more hex
/// digits alone, so a value cannot pass as a name.
fn valid_holder_commitment_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    let starts = bytes.next().is_some_and(|b| b.is_ascii_lowercase());
    let rest = bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
    let hex_like = name.len() >= 16 && name.bytes().all(|b| b.is_ascii_hexdigit());
    starts && rest && name.len() <= MAX_HOLDER_COMMITMENT_NAME_BYTES && !hex_like
}

/// Drops from `metadata` each configuration whose `org.siros.secret_seed` advertisement is
/// malformed. The specification that defines the member states it (privatedata-spec 2.5,
/// §5A.3): "An issuer metadata entry that is malformed is treated as if the configuration were
/// not offered." The rest stay. A malformed `org.siros.holder_commitments` advertisement keeps
/// its configuration, whose request then fails with [`Malformed::HolderCommitments`]: no
/// specification drops it.
pub fn drop_malformed(metadata: &mut IssuerMetadata) {
    if let Some(configurations) = metadata.credential_configurations.as_object_mut() {
        configurations.retain(|_, configuration| {
            !matches!(advertisement_of(configuration), Err(Malformed::SecretSeed))
        });
    }
}

/// Whether a response's `credential_metadata` carries a secret seed.
#[must_use]
pub fn delivers_secret_seed(credential_metadata: &Value) -> bool {
    credential_metadata
        .as_object()
        .is_some_and(|metadata| metadata.contains_key(SECRET_SEED_MEMBER))
}

/// The `psc` holder commitment: 32 bytes in canonical base64url without padding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Psc(String);

/// Why the host's `psc` is refused. The text never carries the value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the org.siros.psc holder commitment is not a 32-byte base64url value")]
pub struct PscError;

impl Psc {
    /// The host's `psc`: the canonical unpadded base64url of 32 bytes. A decoder that ignores
    /// line breaks or nonzero trailing bits would accept other texts; only the canonical one
    /// passes (go-wallet-backend `verifyProofCarriesPSC`).
    ///
    /// # Errors
    ///
    /// [`PscError`] for any other text.
    pub fn parse(text: &str) -> Result<Self, PscError> {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use base64::Engine;
        let bytes = URL_SAFE_NO_PAD.decode(text).map_err(|_| PscError)?;
        if bytes.len() != 32 || URL_SAFE_NO_PAD.encode(&bytes) != text {
            return Err(PscError);
        }
        Ok(Self(text.to_owned()))
    }

    /// The commitment as the proof claim carries it.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The issuer's `psc` conflict, when the error response is one: HTTP 400 whose
/// `error_description` starts with [`PSC_CONFLICT_PREFIX`]. The message is the issuer's, with
/// U+0000 to U+001F and U+007F removed and its length capped at 512 bytes, at a character
/// boundary.
#[must_use]
pub fn psc_conflict(status: u16, body: &[u8]) -> Option<String> {
    if status != 400 {
        return None;
    }
    let error: Value = serde_json::from_slice(body).ok()?;
    let description = error
        .get("error_description")
        .and_then(Value::as_str)
        .filter(|description| description.starts_with(PSC_CONFLICT_PREFIX))?;
    let mut message = String::with_capacity(description.len());
    for character in description
        .chars()
        .filter(|c| *c >= '\u{20}' && *c != '\u{7f}')
    {
        if message.len() + character.len_utf8() > MAX_PSC_CONFLICT_MESSAGE_BYTES {
            break;
        }
        message.push(character);
    }
    Some(message)
}
