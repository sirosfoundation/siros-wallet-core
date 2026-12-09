//! The COSE structures a key signs and the ECDSA signature over them (RFC 9052, Section 4.4;
//! RFC 9053, Section 2.1), and the session they bind (ISO/IEC 18013-5, 9.1.5.1).

use sha2::{Digest, Sha256, Sha384};

/// A COSE algorithm identifier (RFC 9053).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CoseAlgorithm(i64);

impl CoseAlgorithm {
    /// ES256: ECDSA with P-256 and SHA-256 (RFC 9053, Section 2.1).
    pub const ES256: Self = Self(-7);

    /// ES384: ECDSA with P-384 and SHA-384 (RFC 9053, Section 2.1).
    pub const ES384: Self = Self(-35);

    /// The algorithm `value`.
    #[must_use]
    pub fn new(value: i64) -> Self {
        Self(value)
    }

    /// The identifier.
    #[must_use]
    pub fn value(self) -> i64 {
        self.0
    }
}

/// A COSE `Sig_structure`: the bytes a `COSE_Sign1` signature covers.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SigStructure(Vec<u8>);

impl SigStructure {
    pub(crate) fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    /// The encoded structure.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// The SHA-256 of the structure: the message hash of an ES256 signature over it.
    #[must_use]
    pub fn digest(&self) -> MessageDigest {
        MessageDigest(Sha256::digest(&self.0).to_vec())
    }

    /// The message hash of a signature over the structure by `algorithm`: SHA-256 for ES256,
    /// SHA-384 for ES384 (RFC 9053, Section 2.1). `None` for an algorithm that is no ECDSA
    /// algorithm this crate knows: such a signature is refused, never checked over another hash.
    #[must_use]
    pub fn digest_for(&self, algorithm: CoseAlgorithm) -> Option<MessageDigest> {
        match algorithm {
            CoseAlgorithm::ES256 => Some(self.digest()),
            CoseAlgorithm::ES384 => Some(MessageDigest(Sha384::digest(&self.0).to_vec())),
            _ => None,
        }
    }
}

/// The message hash of a signature over a [`SigStructure`]; its length is its hash's.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct MessageDigest(Vec<u8>);

impl MessageDigest {
    /// The digest.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// The encoded `SessionTranscript` of the session a device signature binds.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SessionTranscript(Vec<u8>);

impl SessionTranscript {
    /// The encoded `SessionTranscript` `encoded`.
    #[must_use]
    pub fn new(encoded: Vec<u8>) -> Self {
        Self(encoded)
    }

    /// The encoding.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}
