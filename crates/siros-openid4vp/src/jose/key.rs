//! Public keys as RFC 7517 writes them: the key a prefix binds and a signature verifies under, and
//! the wallet's ephemeral key. The core holds no curve arithmetic: the verifying and decrypting
//! modules check a key's fit to their algorithm, a point off its curve included.

use siros_explain::Explain;

use crate::json::{Node, Object};

/// A public key as RFC 7517 writes it: a JSON object with unique member names, `kty` a string,
/// and no private member (RFC 7518 §6.2.2, §6.3.2, §6.4; RFC 8037 §2's `d`). Only
/// [`PublicJwk::parse`] makes one.
#[derive(Debug, Clone, PartialEq)]
pub struct PublicJwk(Object<'static>);

/// A JWK that is no public key.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Explain)]
pub enum NotPublicJwk {
    /// No JSON object.
    #[error("the JWK is no JSON object")]
    #[explain(id = "jose.object")]
    Object,
    /// `kty` absent or no string.
    #[error("the JWK holds no kty")]
    #[explain(id = "jose.key_type")]
    KeyType,
    /// A private member (RFC 7518 §6.2.2, §6.3.2, §6.4).
    #[error("the JWK holds the private member {member}")]
    #[explain(id = "jose.private")]
    Private {
        /// The member's name.
        member: String,
    },
}

/// The members RFC 7518 §6.2.2, §6.3.2 and §6.4 and RFC 8037 §2 name for private keys.
const PRIVATE: [&str; 8] = ["d", "p", "q", "dp", "dq", "qi", "oth", "k"];

impl PublicJwk {
    /// The key, refused per [`NotPublicJwk`].
    ///
    /// # Errors
    ///
    /// The JWK is no object, holds no `kty`, or holds a private member.
    pub fn parse(jwk: Node<'_>) -> Result<Self, NotPublicJwk> {
        let Node::Object(object) = jwk else {
            return Err(NotPublicJwk::Object);
        };
        if object.get("kty").and_then(Node::as_str).is_none() {
            return Err(NotPublicJwk::KeyType);
        }
        if let Some(private) = PRIVATE.into_iter().find(|name| object.get(name).is_some()) {
            return Err(NotPublicJwk::Private {
                member: private.to_owned(),
            });
        }
        Ok(Self(object.into_owned()))
    }

    /// A member as the JWK writes it.
    #[must_use]
    pub fn member(&self, name: &str) -> Option<&Node<'static>> {
        self.0.get(name)
    }

    /// The JWK's members.
    #[must_use]
    pub const fn object(&self) -> &Object<'static> {
        &self.0
    }
}

/// The key a prefix binds and a signature verifies under. `Haip::verify` checks that it fits the
/// signature's `alg`, a point off its curve included.
#[derive(Debug, Clone, PartialEq)]
pub struct VerificationKey(PublicJwk);

impl VerificationKey {
    /// The key.
    #[must_use]
    pub const fn of(jwk: PublicJwk) -> Self {
        Self(jwk)
    }

    /// The JWK.
    #[must_use]
    pub const fn jwk(&self) -> &PublicJwk {
        &self.0
    }
}

#[cfg(feature = "signed")]
mod spki_key {
    use std::borrow::Cow;

    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use der::Decode;
    use der::asn1::ObjectIdentifier;
    use spki::SubjectPublicKeyInfoOwned;
    use x509_cert::Certificate;

    use super::{PublicJwk, VerificationKey};
    use crate::json::Node;

    /// id-ecPublicKey (RFC 5480 §2.1.1).
    const EC_PUBLIC_KEY: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");

    /// The named curves of RFC 5480 §2.1.1.1 the key reads, with each JWK `crv` (RFC 7518
    /// §6.2.1.1) and each coordinate's octets (SEC 1 §2.3.3).
    const EC_CURVES: [(ObjectIdentifier, &str, usize); 3] = [
        (
            ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7"),
            "P-256",
            32,
        ),
        (ObjectIdentifier::new_unwrap("1.3.132.0.34"), "P-384", 48),
        (ObjectIdentifier::new_unwrap("1.3.132.0.35"), "P-521", 66),
    ];

    /// The EdDSA keys of RFC 8410 §3, with each JWK `crv` (RFC 8037 §2) and its key's octets
    /// (RFC 8032 §5.1.5, §5.2.5).
    const EDWARDS: [(ObjectIdentifier, &str, usize); 2] = [
        (ObjectIdentifier::new_unwrap("1.3.101.112"), "Ed25519", 32),
        (ObjectIdentifier::new_unwrap("1.3.101.113"), "Ed448", 57),
    ];

    impl VerificationKey {
        /// The key of a SubjectPublicKeyInfo as a public JWK, in the algorithms a verifying
        /// module states (`Haip::verifies`):
        /// - id-ecPublicKey on the named curve secp256r1, secp384r1 or secp521r1, with an
        ///   uncompressed point (RFC 5480 §2.1.1, §2.2), as an `EC` key of `P-256`, `P-384` or
        ///   `P-521` (RFC 7518 §6.2.1);
        /// - id-Ed25519 or id-Ed448 without parameters (RFC 8410 §3, §4), as an `OKP` key (RFC
        ///   8037 §2).
        ///
        /// `None` for another algorithm or curve, and for another encoding of the key. The
        /// verifying module checks the point's place on its curve.
        #[must_use]
        pub fn of_spki(spki: &SubjectPublicKeyInfoOwned) -> Option<Self> {
            let bits = spki.subject_public_key.as_bytes()?;
            let text = |value: String| Node::String(Cow::Owned(value));
            let members = if spki.algorithm.oid == EC_PUBLIC_KEY {
                let named = spki
                    .algorithm
                    .parameters
                    .as_ref()?
                    .decode_as::<ObjectIdentifier>()
                    .ok()?;
                let (_, crv, octets) = EC_CURVES.iter().find(|(oid, _, _)| *oid == named)?;
                let [4, coordinates @ ..] = bits else {
                    return None;
                };
                let (x, y) = coordinates.split_at_checked(*octets)?;
                if y.len() != *octets {
                    return None;
                }
                vec![
                    (Cow::Borrowed("kty"), text("EC".to_owned())),
                    (Cow::Borrowed("crv"), text((*crv).to_owned())),
                    (Cow::Borrowed("x"), text(URL_SAFE_NO_PAD.encode(x))),
                    (Cow::Borrowed("y"), text(URL_SAFE_NO_PAD.encode(y))),
                ]
            } else {
                let (_, crv, octets) = EDWARDS
                    .iter()
                    .find(|(oid, _, _)| *oid == spki.algorithm.oid)?;
                if spki.algorithm.parameters.is_some() || bits.len() != *octets {
                    return None;
                }
                vec![
                    (Cow::Borrowed("kty"), text("OKP".to_owned())),
                    (Cow::Borrowed("crv"), text((*crv).to_owned())),
                    (Cow::Borrowed("x"), text(URL_SAFE_NO_PAD.encode(bits))),
                ]
            };
            let jwk = Node::object(members).ok()?;
            PublicJwk::parse(jwk).ok().map(Self::of)
        }

        /// The key of a DER certificate's SubjectPublicKeyInfo ([`VerificationKey::of_spki`]);
        /// `None` for bytes that are no DER certificate.
        pub(crate) fn of_certificate(der: &[u8]) -> Option<Self> {
            let certificate = Certificate::from_der(der).ok()?;
            Self::of_spki(certificate.tbs_certificate().subject_public_key_info())
        }
    }
}
