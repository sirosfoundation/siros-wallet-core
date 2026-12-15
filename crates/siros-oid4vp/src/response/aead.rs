//! What the JWE and the `COSE_Encrypt` envelopes share: the ECDH-ES agreement with the
//! Verifier's key, the content encryption key, and AES GCM.

use aes_gcm::aead::consts::U12;
use aes_gcm::aead::{AeadInPlace, KeyInit};
use aes_gcm::aes::Aes192;
use aes_gcm::{Aes128Gcm, Aes256Gcm, AesGcm, Nonce};
use p256::ecdh::{EphemeralSecret, SharedSecret};
use p256::elliptic_curve::sec1::ToEncodedPoint;
use rand_core::CryptoRngCore;
use siros_codec::key::EcCurve;

use super::{EncryptionFault, ResponseError};
use crate::verified::{ContentEncryption, Encryption};

/// An ephemeral key's agreement with the Verifier's key (RFC 7518, Section 4.6; RFC 9053,
/// Section 6.3).
pub(super) struct Agreement {
    /// The ephemeral public key's coordinates.
    pub(super) x: [u8; 32],
    pub(super) y: [u8; 32],
    /// The agreement, whose x-coordinate is Z.
    pub(super) shared: SharedSecret,
}

/// A fresh ephemeral key from `rng`, agreed with the chosen key.
pub(super) fn agree(
    encryption: &Encryption,
    rng: &mut impl CryptoRngCore,
) -> Result<Agreement, ResponseError> {
    let ephemeral = EphemeralSecret::random(rng);
    let shared = ephemeral.diffie_hellman(&encryption.key);
    let point = ephemeral.public_key().to_encoded_point(false);
    let (Some(x), Some(y)) = (point.x(), point.y()) else {
        return Err(ResponseError::EncryptionFailed(
            EncryptionFault::EphemeralKey,
        ));
    };
    Ok(Agreement {
        x: (*x).into(),
        y: (*y).into(),
        shared,
    })
}

/// The curve of the ephemeral key an encrypted response encrypts under: the
/// negotiated Verifier key's. The ECDH key agreement (RFC 7518, Section 4.6)
/// runs on the one curve both keys are on, so the ephemeral key carries the
/// negotiated key's curve — read from the key: the [`EcCurve`] whose
/// coordinate length the key's encoded point carries (RFC 7518, Section
/// 6.2.1.1), never a constant. Both envelopes name it: the JWE as the `epk`'s
/// `crv` member (Section 4.7), the `COSE_Encrypt` as the ephemeral key's
/// label -1 (RFC 9053, Section 13.1).
///
/// # Errors
///
/// [`ResponseError::EncryptionFailed`] with [`EncryptionFault::EphemeralKey`]
/// for a key whose point names no curve this crate knows.
pub(super) fn curve_of(encryption: &Encryption) -> Result<EcCurve, ResponseError> {
    let point = encryption.key.to_encoded_point(false);
    let (Some(x), Some(y)) = (point.x(), point.y()) else {
        return Err(ResponseError::EncryptionFailed(
            EncryptionFault::EphemeralKey,
        ));
    };
    EcCurve::ALL
        .into_iter()
        .find(|curve| x.len() == curve.coordinate_length() && y.len() == curve.coordinate_length())
        .ok_or(ResponseError::EncryptionFailed(
            EncryptionFault::EphemeralKey,
        ))
}

/// A content encryption key: as many bytes as its `enc` takes.
#[derive(Clone, PartialEq, Eq)]
pub struct ContentKey(Vec<u8>);

impl ContentKey {
    /// The key derived for `enc` from the KDF output `derived`.
    pub(super) fn of(enc: ContentEncryption, derived: &[u8]) -> Result<Self, ResponseError> {
        derived
            .get(..enc.key_len())
            .map(|key| Self(key.to_vec()))
            .ok_or(ResponseError::EncryptionFailed(EncryptionFault::KdfLength))
    }

    /// The key.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// A fresh 96-bit IV from `rng`.
pub(super) fn iv(rng: &mut impl CryptoRngCore) -> [u8; 12] {
    let mut iv = [0u8; 12];
    rng.fill_bytes(&mut iv);
    iv
}

/// What AES GCM gives: the ciphertext and the 128-bit tag.
pub(super) struct Sealed {
    pub(super) ciphertext: Vec<u8>,
    pub(super) tag: Vec<u8>,
}

/// `plaintext` sealed under `key` with `iv` and `aad`.
pub(super) fn seal(
    enc: ContentEncryption,
    key: &ContentKey,
    iv: [u8; 12],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Sealed, ResponseError> {
    let nonce = Nonce::from(iv);
    let mut ciphertext = plaintext.to_vec();
    let failed = |_| ResponseError::EncryptionFailed(EncryptionFault::Seal);
    let key = key.as_bytes();
    let tag = match enc {
        ContentEncryption::A128Gcm => Aes128Gcm::new_from_slice(key)
            .map_err(failed)?
            .encrypt_in_place_detached(&nonce, aad, &mut ciphertext),
        ContentEncryption::A192Gcm => AesGcm::<Aes192, U12>::new_from_slice(key)
            .map_err(failed)?
            .encrypt_in_place_detached(&nonce, aad, &mut ciphertext),
        ContentEncryption::A256Gcm => Aes256Gcm::new_from_slice(key)
            .map_err(failed)?
            .encrypt_in_place_detached(&nonce, aad, &mut ciphertext),
    }
    .map_err(|_| ResponseError::EncryptionFailed(EncryptionFault::Seal))?;
    Ok(Sealed {
        ciphertext,
        tag: tag.to_vec(),
    })
}
