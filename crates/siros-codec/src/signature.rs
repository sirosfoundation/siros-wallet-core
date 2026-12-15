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
    /// Ed25519 (COSE -8): an OKP key on the `crv` `Ed25519` signs Ed25519 (RFC 9053, Section 2).
    Ed25519,
    /// Ed448 (COSE -53): an OKP key on the `crv` `Ed448` signs Ed448 (RFC 9864, Section 2.2).
    Ed448,
    /// `ML-DSA-44` (COSE -48): an AKP key on `ML-DSA-44` (RFC 9964, Section 8.1.1.1).
    MlDsa44,
    /// `ML-DSA-65` (COSE -49): an AKP key on `ML-DSA-65` (RFC 9964, Section 8.1.1.2).
    MlDsa65,
    /// `ML-DSA-87` (COSE -50): an AKP key on `ML-DSA-87` (RFC 9964, Section 8.1.1.3).
    MlDsa87,
}

impl SignatureAlgorithm {
    /// Every algorithm this crate knows.
    pub const ALL: [Self; 7] = [
        Self::Es256,
        Self::Es384,
        Self::Ed25519,
        Self::Ed448,
        Self::MlDsa44,
        Self::MlDsa65,
        Self::MlDsa87,
    ];

    /// The JOSE `alg` (RFC 7518, Section 3.1). The OKP keys share one `alg`, `EdDSA`: RFC 8037,
    /// Section 3.1 names the Edwards-curve variant by the key's `crv`, never by the `alg`.
    #[must_use]
    pub const fn jose_name(self) -> &'static str {
        match self {
            Self::Es256 => "ES256",
            Self::Es384 => "ES384",
            Self::Ed25519 | Self::Ed448 => "EdDSA",
            Self::MlDsa44 => "ML-DSA-44",
            Self::MlDsa65 => "ML-DSA-65",
            Self::MlDsa87 => "ML-DSA-87",
        }
    }

    /// The algorithm whose JOSE `alg` is `name`. RFC 8037, Section 3.1's `EdDSA` names no one
    /// algorithm: it covers both Ed25519 and Ed448 keys, and the variant is the key's `crv` —
    /// so it refuses rather than defaulting to one of them.
    #[must_use]
    pub fn from_jose_name(name: &str) -> Option<Self> {
        if name == "EdDSA" {
            return None;
        }
        Self::ALL.into_iter().find(|a| a.jose_name() == name)
    }

    /// The COSE algorithm value (RFC 9053, Section 2.1; RFC 9864, Section 2.2 for Ed448;
    /// RFC 9964, Section 8.1.1). Ed25519 carries EdDSA's -8, the one COSE value RFC 9053
    /// registers for it; Ed448 carries the fully-specified -53, because -8 is EdDSA on any
    /// curve the key names, and RFC 9053's -12 is direct+HKDF-AES-128 (Section 4.1), no
    /// signature algorithm.
    #[must_use]
    pub const fn cose_value(self) -> i64 {
        match self {
            Self::Es256 => -7,
            Self::Es384 => -35,
            Self::Ed25519 => -8,
            Self::Ed448 => -53,
            Self::MlDsa44 => -48,
            Self::MlDsa65 => -49,
            Self::MlDsa87 => -50,
        }
    }

    /// The algorithm whose COSE value is `value`.
    #[must_use]
    pub fn from_cose_value(value: i64) -> Option<Self> {
        Self::ALL.into_iter().find(|a| a.cose_value() == value)
    }

    /// The bytes of a signature: `r ‖ s`, each the size of the curve's order (RFC 7518,
    /// Section 3.4); 64 for Ed25519 and 114 for Ed448 (RFC 8032, Sections 5.1 and 5.2); the
    /// size RFC 9964, Section 5, Table 1 gives each ML-DSA parameter set.
    #[must_use]
    pub const fn signature_length(self) -> usize {
        match self {
            Self::Es256 => 64,
            Self::Es384 => 96,
            Self::Ed25519 => 64,
            Self::Ed448 => 114,
            Self::MlDsa44 => 2420,
            Self::MlDsa65 => 3309,
            Self::MlDsa87 => 4627,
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
