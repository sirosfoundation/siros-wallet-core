//! Signatures that carry their algorithm (RFC 7518, Section 3.4; RFC 9053, Section 2.1).
//!
//! The algorithm is data on every signature: a signature is never read as ES256 because of its
//! length. The bytes have any length, so an algorithm with large signatures fits the same type.

use std::fmt;

/// A signature algorithm of a holder or verifier key, by its JOSE `alg` and its COSE value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SignatureAlgorithm {
    /// `ES256` (COSE -7): ECDSA on P-256 with SHA-256.
    Es256,
    /// `ES384` (COSE -35): ECDSA on P-384 with SHA-384.
    Es384,
}

impl SignatureAlgorithm {
    /// Every algorithm this crate knows.
    pub const ALL: [Self; 2] = [Self::Es256, Self::Es384];

    /// The JOSE `alg` (RFC 7518, Section 3.1).
    #[must_use]
    pub const fn jose_name(self) -> &'static str {
        match self {
            Self::Es256 => "ES256",
            Self::Es384 => "ES384",
        }
    }

    /// The algorithm whose JOSE `alg` is `name`.
    #[must_use]
    pub fn from_jose_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|a| a.jose_name() == name)
    }

    /// The COSE algorithm value (RFC 9053, Section 2.1).
    #[must_use]
    pub const fn cose_value(self) -> i64 {
        match self {
            Self::Es256 => -7,
            Self::Es384 => -35,
        }
    }

    /// The algorithm whose COSE value is `value`.
    #[must_use]
    pub fn from_cose_value(value: i64) -> Option<Self> {
        Self::ALL.into_iter().find(|a| a.cose_value() == value)
    }

    /// The bytes of a signature: `r ‖ s`, each the size of the curve's order (RFC 7518,
    /// Section 3.4).
    #[must_use]
    pub const fn signature_length(self) -> usize {
        match self {
            Self::Es256 => 64,
            Self::Es384 => 96,
        }
    }
}

impl fmt::Display for SignatureAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.jose_name())
    }
}

/// A signature: its algorithm and its bytes, in the form the algorithm defines (`r ‖ s` for
/// ECDSA).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Signature {
    algorithm: SignatureAlgorithm,
    bytes: Vec<u8>,
}

/// Bytes of another length than a signature of the algorithm has.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
#[error("an {algorithm} signature of {length} bytes")]
pub struct SignatureLength {
    /// The algorithm.
    pub algorithm: SignatureAlgorithm,
    /// The length of the bytes.
    pub length: usize,
}

impl Signature {
    /// The signature `bytes` by `algorithm`.
    ///
    /// # Errors
    ///
    /// [`SignatureLength`] for bytes of another length than the algorithm's signatures have.
    pub fn parse(algorithm: SignatureAlgorithm, bytes: &[u8]) -> Result<Self, SignatureLength> {
        if bytes.len() == algorithm.signature_length() {
            Ok(Self {
                algorithm,
                bytes: bytes.to_vec(),
            })
        } else {
            Err(SignatureLength {
                algorithm,
                length: bytes.len(),
            })
        }
    }

    /// The algorithm.
    #[must_use]
    pub fn algorithm(&self) -> SignatureAlgorithm {
        self.algorithm
    }

    /// The bytes, in the form the algorithm defines.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
}

/// Whether `signature` is `key`'s signature of `message` (RFC 7518, Section 3.4): ES256 under a
/// P-256 key, ES384 under a P-384 key. A signature of another algorithm than the key's is refused.
#[cfg(feature = "credential")]
#[must_use]
pub fn verifies(key: &crate::key::PublicKey, message: &[u8], signature: &Signature) -> bool {
    use crate::key::EcCurve;
    use p256::ecdsa::signature::Verifier as _;
    if signature.algorithm() != key.algorithm() {
        return false;
    }
    let Some(key) = key.as_ec() else {
        return false;
    };
    let point = key.sec1();
    match key.curve() {
        EcCurve::P256 => {
            let (Ok(key), Ok(signature)) = (
                p256::ecdsa::VerifyingKey::from_sec1_bytes(&point),
                p256::ecdsa::Signature::from_slice(signature.as_bytes()),
            ) else {
                return false;
            };
            key.verify(message, &signature).is_ok()
        }
        EcCurve::P384 => {
            let (Ok(key), Ok(signature)) = (
                p384::ecdsa::VerifyingKey::from_sec1_bytes(&point),
                p384::ecdsa::Signature::from_slice(signature.as_bytes()),
            ) else {
                return false;
            };
            key.verify(message, &signature).is_ok()
        }
    }
}
