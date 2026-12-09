//! ECDSA verification of a signature by its algorithm (RFC 9053, Section 2.1; RFC 7518,
//! Section 3.4).

use p256::ecdsa::signature::Verifier;
use siros_codec::key::{EcCurve, PublicKey};
use siros_codec::signature::Signature;

/// Whether `signature` is a signature of `message` under `key`. A signature of another
/// algorithm than the key's, a key that is no curve point, and a signature whose `r` or `s` is
/// zero or not below the group order verify nothing.
#[must_use]
pub fn signature_verifies(key: &PublicKey, message: &[u8], signature: &Signature) -> bool {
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
