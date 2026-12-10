//! The JWK SHA-256 thumbprint (RFC 7638) of every key type the engine names a key by: the one
//! helper the OpenID4VCI proof-header `kid` and the OpenID4VP verifier key's thumbprint call.

use serde_json::Value;
use sha2::{Digest, Sha256};

/// Why a JWK has no RFC 7638 thumbprint.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ThumbprintFault {
    /// The `kty` is none of the key types whose required members a thumbprint hashes: EC,
    /// RSA and `oct` (RFC 7638, Section 3.2), OKP (RFC 8037, Section 2) and AKP (RFC 9964,
    /// Section 6).
    #[error("no thumbprint members for the key type {kty:?} (RFC 7638, Section 3.2)")]
    KeyType {
        /// The `kty`, as the JWK carries it. `""` when the JWK has none.
        kty: String,
    },
    /// A member the key type's thumbprint hashes is missing.
    #[error("the {kty:?} JWK has no {member:?} member (RFC 7638, Section 3.2)")]
    Member {
        /// The `kty`.
        kty: String,
        /// The missing member.
        member: String,
    },
    /// The canonical form does not serialize: a member no JSON writer takes (RFC 7638,
    /// Section 3.3).
    #[error("the canonical form does not serialize: {0}")]
    Serialize(String),
}

impl ThumbprintFault {
    /// A stable identifier.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::KeyType { .. } => "thumbprint_key_type",
            Self::Member { .. } => "thumbprint_member",
            Self::Serialize(_) => "thumbprint_serialize",
        }
    }
}

/// The JWK SHA-256 thumbprint (RFC 7638): the digest of the key's required members only, in
/// lexicographic order, with no whitespace.
///
/// The required members are the key type's own:
///
/// - EC, RSA and `oct` per RFC 7638, Section 3.2;
/// - OKP per RFC 8037, Section 2 (`crv`, `kty`, `x`);
/// - AKP per RFC 9964, Section 6 (`alg`, `kty`, `pub`).
///
/// A JWK of any other key type has no thumbprint. A JWK that lacks one of its type's members
/// has no thumbprint either: the digest never covers only the members that remain.
///
/// # Errors
///
/// [`ThumbprintFault`] for a key type whose members no thumbprint names, a missing member,
/// or a canonical form no serializer writes.
pub fn rfc7638_thumbprint(jwk: &Value) -> Result<[u8; 32], ThumbprintFault> {
    let text = |name: &str| jwk.get(name).and_then(Value::as_str);
    let kty = text("kty").unwrap_or_default().to_owned();
    let required: &[&str] = match kty.as_str() {
        "EC" => &["crv", "kty", "x", "y"],
        "RSA" => &["e", "kty", "n"],
        "oct" => &["k", "kty"],
        "OKP" => &["crv", "kty", "x"],
        "AKP" => &["alg", "kty", "pub"],
        _ => return Err(ThumbprintFault::KeyType { kty }),
    };
    // The canonical form (RFC 7638, Sections 3.1 and 3.3) holds the required members in their
    // lexicographic order, with no whitespace. The table lists them in that order, so both of
    // serde_json's maps write it: the sorted map and the one that keeps the insertion order.
    // serde_json escapes each member.
    let mut canonical = serde_json::Map::with_capacity(required.len());
    for name in required {
        let member = jwk
            .get(name)
            .cloned()
            .ok_or_else(|| ThumbprintFault::Member {
                kty: kty.clone(),
                member: (*name).to_owned(),
            })?;
        canonical.insert((*name).to_owned(), member);
    }
    let bytes = serde_json::to_vec(&Value::Object(canonical))
        .map_err(|fault| ThumbprintFault::Serialize(fault.to_string()))?;
    Ok(Sha256::digest(&bytes).into())
}
