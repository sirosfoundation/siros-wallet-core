//! What a trust service states of a federation Entity: its Trust Chain as a request carries it,
//! and its final metadata of one Entity Type with the key that signs for it. The
//! `openid_federation` prefix reads both, and so does an OpenID4VCI client for signed Credential
//! Issuer Metadata.

use siros_openid4vp::json::{Node, Object};

use crate::FederationRefusal;

/// A Trust Chain as a JWS header or a request carries it: a non-empty array of strings, each an
/// Entity Statement (OpenID Federation §4.3: "a JSON array containing the sequence of Entity
/// Statements"). The trust service verifies the statements and applies their policies. Only
/// [`TrustChain::read`] makes one.
#[derive(Debug, Clone, PartialEq)]
pub struct TrustChain(Node<'static>);

impl TrustChain {
    /// The Trust Chain `chain` holds.
    ///
    /// # Errors
    ///
    /// [`FederationRefusal::TrustChain`] when `chain` is no non-empty array of strings.
    pub fn read(chain: &Node<'_>) -> Result<Self, FederationRefusal> {
        chain
            .as_array()
            .filter(|statements| {
                !statements.is_empty() && statements.iter().all(|s| s.as_str().is_some())
            })
            .map(|_| Self(chain.clone().into_owned()))
            .ok_or(FederationRefusal::TrustChain)
    }

    /// The chain as received.
    #[must_use]
    pub const fn node(&self) -> &Node<'static> {
        &self.0
    }
}

/// The final metadata of one Entity Type that a trust decision states for an Entity, its policies
/// applied. The decision's context holds it at `trust_metadata.metadata.<Entity Type>`: the
/// `metadata` member is keyed by Entity Type, as an Entity Statement's `metadata` claim is
/// (OpenID Federation §3.1.1, §5).
#[derive(Debug, Clone, Copy)]
pub struct FederationMetadata<'d> {
    entity: &'d str,
    metadata: &'d Node<'static>,
}

impl<'d> FederationMetadata<'d> {
    /// The metadata of the Entity Type `entity_type` that the decision context `context` states
    /// for the Entity `entity`.
    ///
    /// # Errors
    ///
    /// [`FederationRefusal::MetadataAbsent`] when the context states none.
    pub fn read(
        context: Option<&'d Object<'static>>,
        entity: &'d str,
        entity_type: &str,
    ) -> Result<Self, FederationRefusal> {
        context
            .and_then(|context| context.get("trust_metadata"))
            .and_then(|trust| trust.get("metadata"))
            .and_then(|metadata| metadata.get(entity_type))
            .map(|metadata| Self { entity, metadata })
            .ok_or_else(|| FederationRefusal::MetadataAbsent {
                entity: entity.to_owned(),
                entity_type: entity_type.to_owned(),
            })
    }

    /// The metadata as the decision states it.
    #[must_use]
    pub const fn node(&self) -> &'d Node<'static> {
        self.metadata
    }

    /// The key of the metadata's `jwks` that `kid` names, for signatures. Without a `kid`, the
    /// metadata's one key that is not for encryption. The keys of a federation Entity's metadata
    /// are its protocol keys for that Entity Type (OpenID Federation §5.2.1).
    ///
    /// # Errors
    ///
    /// - [`FederationRefusal::JwksUri`] or [`FederationRefusal::SignedJwksUri`]: the metadata
    ///   names its keys by URL alone (§5.2.1), and no key is fetched.
    /// - [`FederationRefusal::JwksAbsent`]: the metadata holds no `jwks`, or one without a `keys`
    ///   array.
    /// - [`FederationRefusal::Key`]: no single key has the `kid`, or, without a `kid`, no single
    ///   key is for signing.
    /// - [`FederationRefusal::KeyUse`]: the key's `use` is `enc` (RFC 7517 §4.2).
    pub fn signing_key(&self, kid: Option<&str>) -> Result<&'d Node<'static>, FederationRefusal> {
        let keys = match self.metadata.get("jwks") {
            Some(jwks) => jwks.get("keys").and_then(Node::as_array),
            None if self.metadata.get("jwks_uri").is_some() => {
                return Err(FederationRefusal::JwksUri);
            }
            None if self.metadata.get("signed_jwks_uri").is_some() => {
                return Err(FederationRefusal::SignedJwksUri);
            }
            None => None,
        }
        .ok_or_else(|| FederationRefusal::JwksAbsent {
            entity: self.entity.to_owned(),
        })?;
        let Some(kid) = kid else {
            let signing: Vec<&Node<'static>> = keys
                .iter()
                .filter(|key| text(key, "use") != Some("enc"))
                .collect();
            let [key] = signing.as_slice() else {
                return Err(FederationRefusal::Key { kid: None });
            };
            return Ok(key);
        };
        let named: Vec<&Node<'static>> = keys
            .iter()
            .filter(|key| text(key, "kid") == Some(kid))
            .collect();
        let [key] = named.as_slice() else {
            return Err(FederationRefusal::Key {
                kid: Some(kid.to_owned()),
            });
        };
        if text(key, "use") == Some("enc") {
            return Err(FederationRefusal::KeyUse {
                kid: kid.to_owned(),
            });
        }
        Ok(key)
    }
}

/// A JWK's string member.
fn text<'k>(key: &'k Node<'static>, name: &str) -> Option<&'k str> {
    key.get(name).and_then(Node::as_str)
}
