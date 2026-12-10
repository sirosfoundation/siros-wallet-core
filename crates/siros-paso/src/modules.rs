//! The host modules siros-paso calls beside the core's: [`RandomIds`] for a response's `jti`
//! (Core §6.1), with the identifiers it returns; [`IssuerTrust`], the wallet's trust store of
//! credential issuers, which an ad-hoc metadata JWT's chain is anchored in (Proof Metadata §5.3
//! step 3); [`MetadataSignatures`], which verifies a metadata JWT's signature (§5.3 and §7 step
//! 2); and [`CoseEncrypt`], which seals an mdoc's risk signals under the feature
//! `sealed-signals`.

use std::fmt;

use siros_explain::Explain;
use siros_openid4vp::host::Timestamp;
use siros_openid4vp::plugins::Fault;
use siros_openid4vp::request::AgreeableKey;
use siros_x509::{ChainCertificate, DerError, X5c};
use uuid::{Builder, Uuid, Variant, Version};

/// A content encryption a `COSE_Encrypt` carries (IANA "COSE Algorithms", RFC 9053 §4.1): its
/// integer value. The registry is open; a module states the ones it implements.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CoseEnc(i64);

impl CoseEnc {
    /// A128GCM (RFC 9053 §4.1).
    pub const A128GCM: Self = Self(1);
    /// A192GCM.
    pub const A192GCM: Self = Self(2);
    /// A256GCM.
    pub const A256GCM: Self = Self(3);

    /// The value as a COSE header writes it.
    #[must_use]
    pub const fn new(id: i64) -> Self {
        Self(id)
    }

    /// The value.
    #[must_use]
    pub const fn id(self) -> i64 {
        self.0
    }
}

/// A `COSE_Encrypt` (RFC 9052 §5.1, tag 96) to a public key, with one recipient holding the
/// ephemeral key and, as label 4, the key's `kid` (RFC 9053 §6.3, ECDH-ES + HKDF-256). Used when
/// the build holds it.
///
/// # Implementing
///
/// `encryptions` lists the content encryptions `encrypt_cose` implements; siros-paso seals under
/// one the risk signal's key and the statement both admit (Risk Signals §7.6: A256GCM), and
/// refuses a ciphertext of another (`NotSealedCose::Enc`). `TestCoseEncrypt` is the double.
pub trait CoseEncrypt {
    /// The content encryptions it implements.
    fn encryptions(&self) -> &'static [CoseEnc];
    /// The plaintext encrypted to a public key under the key's own agreement (`key.alg`: -25, or
    /// a key wrap -29 to -31) and `enc`.
    ///
    /// # Errors
    ///
    /// The module broke its contract.
    fn encrypt_cose(
        &self,
        key: &AgreeableKey<'_>,
        enc: CoseEnc,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, Fault>;
}

/// DER that is no certificate.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Explain)]
#[error("no DER certificate: {0}")]
#[explain(id = "root.not_root_certificate")]
pub struct NotRootCertificate(#[source] DerError);

/// A root certificate of the wallet's trust store, as DER.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RootCertificate(Vec<u8>);

impl RootCertificate {
    /// The certificate of this DER.
    ///
    /// # Errors
    ///
    /// The bytes are no DER certificate.
    pub fn parse(der: &[u8]) -> Result<Self, NotRootCertificate> {
        let certificate = ChainCertificate::from_der(der).map_err(NotRootCertificate)?;
        Ok(Self(certificate.der().to_vec()))
    }

    /// The DER.
    #[must_use]
    pub fn der(&self) -> &[u8] {
        &self.0
    }
}

/// The wallet's trust store of credential issuers: the roots an issuer's certificate chain is
/// anchored in (Proof Metadata §5.3 step 3, §7 step 3). Required by siros-paso.
///
/// # Implementing
///
/// `anchor` validates the chain, leaf first as `x5c` lists it, at the instant as RFC 5280 §6.1
/// validates a certification path ending at one of the store's roots, and returns that root; a
/// chain with no such path has no anchor. siros-paso then compares the root and the leaf's subject
/// with the credential's own chain (§7 step 6). The app implements it, siros-trust's
/// `TrustStore::anchor` over the wallet's store; `TestIssuerTrust` is the double.
pub trait IssuerTrust {
    /// The root of the store the chain has a path to at `at`; `None` when it has none.
    fn anchor(&self, chain: &X5c, at: Timestamp) -> Option<RootCertificate>;
}

/// The signature check of PaSO's metadata JWTs: the signed credential metadata JWT and the ad-hoc
/// metadata JWT (Proof Metadata §5.3 and §7 step 2). An issuer signs its metadata with the key of
/// its credentials, so the module states the algorithms of credential issuers' keys, which HAIP's
/// Request Object rule (`Haip`, ES256 alone) does not bound.
///
/// # Implementing
///
/// `verifies` is a constant: the algorithms `verify` implements, such as ES256 and ES384. `verify`
/// refuses a key that does not fit the signature's `alg`, a point off its curve included; siros-paso
/// calls it for a stated `alg` alone. `TestMetadataSignatures` is the double.
pub trait MetadataSignatures {
    /// The JWS algorithms `verify` verifies.
    fn verifies(&self) -> siros_openid4vp::jose::JwsAlgorithms;
    /// The signature over the signing input under the key, by the signature's `alg`.
    ///
    /// # Errors
    ///
    /// The signature does not verify under the key.
    fn verify(
        &self,
        key: &siros_openid4vp::jose::VerificationKey,
        signed: &siros_openid4vp::jose::Signed<'_>,
    ) -> Result<(), siros_openid4vp::host::SignatureInvalid>;
}

/// Fresh identifiers: a response's `jti`. Required by siros-paso.
///
/// # Implementing
///
/// `random_id` returns a fresh version 4 UUID from the platform's random bytes
/// ([`RandomId::from_bytes`]); siros-paso writes it as a response's `jti` (Core §6.1). The app
/// implements it; `TestRandomIds` is the double.
pub trait RandomIds {
    /// A fresh random identifier.
    fn random_id(&self) -> RandomId;
}

/// A random UUID (RFC 9562 §5.4), written as its lowercase hyphenated text (RFC 9562 §4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RandomId(Uuid);

/// A text that is no version 4 UUID in lowercase hyphenated form.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Explain)]
pub enum NotRandomId {
    /// No UUID text (RFC 9562 §4).
    #[error("{text:?} is no UUID: {cause}")]
    #[explain(id = "random_id.uuid")]
    Uuid {
        /// The text.
        text: String,
        /// uuid's reason.
        #[source]
        cause: uuid::Error,
    },
    /// A UUID of another version or variant.
    #[error("{text:?} is no version 4 UUID of the RFC 9562 variant")]
    #[explain(id = "random_id.version")]
    Version {
        /// The text.
        text: String,
    },
    /// A UUID written in another form: braces, a URN, no hyphens, or uppercase digits.
    #[error("{text:?} is no UUID's lowercase hyphenated text")]
    #[explain(id = "random_id.text")]
    Text {
        /// The text.
        text: String,
    },
}

impl RandomId {
    /// The UUID of 16 random bytes, its version and variant bits set (RFC 9562 §5.4).
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(Builder::from_random_bytes(bytes).into_uuid())
    }

    /// Parses `xxxxxxxx-xxxx-4xxx-Vxxx-xxxxxxxxxxxx` in lowercase, V one of 8, 9, a, b.
    ///
    /// # Errors
    ///
    /// The text is no UUID, a UUID of another version or variant, or a UUID in another form.
    pub fn parse(text: &str) -> Result<Self, NotRandomId> {
        let uuid = Uuid::try_parse(text).map_err(|cause| NotRandomId::Uuid {
            text: text.to_owned(),
            cause,
        })?;
        if uuid.get_version() != Some(Version::Random) || uuid.get_variant() != Variant::RFC4122 {
            return Err(NotRandomId::Version {
                text: text.to_owned(),
            });
        }
        let mut buffer = Uuid::encode_buffer();
        if uuid.hyphenated().encode_lower(&mut buffer) != text {
            return Err(NotRandomId::Text {
                text: text.to_owned(),
            });
        }
        Ok(Self(uuid))
    }
}

impl fmt::Display for RandomId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0.hyphenated(), f)
    }
}

#[cfg(feature = "test-util")]
mod test_util {
    use std::cell::Cell;

    use super::{RandomId, RandomIds};

    /// The identifiers double: `00000000-0000-4000-8000-` and the count of identifiers issued in
    /// twelve decimal digits.
    #[derive(Debug, Clone, Default)]
    pub struct TestRandomIds {
        issued: Cell<u64>,
    }

    impl TestRandomIds {
        /// The double once it has issued `count` identifiers: its next is the count after.
        #[must_use]
        pub fn after_issuing(count: u64) -> Self {
            Self {
                issued: Cell::new(count),
            }
        }

        /// How many identifiers it issued.
        #[must_use]
        pub fn issued(&self) -> u64 {
            self.issued.get()
        }
    }

    impl RandomIds for TestRandomIds {
        fn random_id(&self) -> RandomId {
            let issued = self.issued.get() + 1;
            self.issued.set(issued);
            let digits: Vec<u8> = format!("{:012}", issued % 1_000_000_000_000)
                .bytes()
                .map(|digit| digit - b'0')
                .collect();
            let mut bytes = [0u8; 16];
            for (byte, pair) in bytes.iter_mut().skip(10).zip(digits.chunks(2)) {
                *byte = pair.iter().fold(0, |value, digit| (value << 4) | digit);
            }
            RandomId::from_bytes(bytes)
        }
    }
}

#[cfg(feature = "test-util")]
pub use test_util::TestRandomIds;

#[cfg(feature = "test-util")]
mod trust_double {
    use siros_openid4vp::host::Timestamp;
    use siros_x509::X5c;

    use super::{IssuerTrust, RootCertificate};

    /// The trust store double: its roots. A chain is anchored in a root when its last certificate
    /// is that root, byte for byte; the double checks no signature or validity.
    #[derive(Debug, Clone, Default)]
    pub struct TestIssuerTrust {
        /// The roots.
        pub roots: Vec<RootCertificate>,
    }

    impl IssuerTrust for TestIssuerTrust {
        fn anchor(&self, chain: &X5c, _at: Timestamp) -> Option<RootCertificate> {
            let last = chain.certificates().last()?;
            self.roots
                .iter()
                .find(|root| root.der() == last.der())
                .cloned()
        }
    }
}

#[cfg(feature = "test-util")]
pub use trust_double::TestIssuerTrust;

#[cfg(feature = "test-util")]
mod signatures_double {
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use p256::ecdsa::signature::Verifier as _;
    use siros_openid4vp::host::SignatureInvalid;
    use siros_openid4vp::jose::{JwsAlgorithm, JwsAlgorithms, Signed, VerificationKey};
    use siros_openid4vp::json::Node;

    use super::MetadataSignatures;

    /// The algorithms the double verifies.
    const STATED: [JwsAlgorithm; 2] = [
        JwsAlgorithm::ES256,
        siros_syntax::checked!(JwsAlgorithm, "ES384"),
    ];

    /// The metadata signature double: ES256 by p256 and ES384 by p384, under an EC JWK of the
    /// algorithm's curve (RFC 7518 §3.4, §6.2.1).
    #[derive(Debug, Clone, Copy, Default)]
    pub struct TestMetadataSignatures;

    /// The SEC 1 point of an EC JWK on `crv`, each coordinate of `size` octets.
    fn point(key: &VerificationKey, crv: &str, size: usize) -> Result<Vec<u8>, SignatureInvalid> {
        let jwk = key.jwk().object();
        let text = |name: &str| jwk.get(name).and_then(Node::as_str);
        if text("kty") != Some("EC") || text("crv") != Some(crv) {
            return Err(SignatureInvalid);
        }
        let mut point = vec![0x04];
        for name in ["x", "y"] {
            let coordinate = text(name)
                .and_then(|value| URL_SAFE_NO_PAD.decode(value).ok())
                .filter(|bytes| bytes.len() == size)
                .ok_or(SignatureInvalid)?;
            point.extend(coordinate);
        }
        Ok(point)
    }

    impl MetadataSignatures for TestMetadataSignatures {
        fn verifies(&self) -> JwsAlgorithms {
            JwsAlgorithms::new(&STATED)
        }

        fn verify(
            &self,
            key: &VerificationKey,
            signed: &Signed<'_>,
        ) -> Result<(), SignatureInvalid> {
            let input = signed.signing_input();
            let signature = signed.signature().as_bytes();
            match signed.header().alg().as_str() {
                "ES256" => p256::ecdsa::VerifyingKey::from_sec1_bytes(&point(key, "P-256", 32)?)
                    .map_err(|_| SignatureInvalid)?
                    .verify(
                        input,
                        &p256::ecdsa::Signature::from_slice(signature)
                            .map_err(|_| SignatureInvalid)?,
                    )
                    .map_err(|_| SignatureInvalid),
                "ES384" => p384::ecdsa::VerifyingKey::from_sec1_bytes(&point(key, "P-384", 48)?)
                    .map_err(|_| SignatureInvalid)?
                    .verify(
                        input,
                        &p384::ecdsa::Signature::from_slice(signature)
                            .map_err(|_| SignatureInvalid)?,
                    )
                    .map_err(|_| SignatureInvalid),
                _ => Err(SignatureInvalid),
            }
        }
    }
}

#[cfg(feature = "test-util")]
pub use signatures_double::TestMetadataSignatures;
