//! The host's signature checked under the holder key before phase 2 reads it. The host's keystore
//! answers each `SignAsk`, and the engine trusts no keystore's answer: `main` verified each
//! signature under the credential's holder key and refused one that did not verify
//! (siros-presentation's `Sign::verified`, a426d3fc).
//!
//! The module verifies the algorithms `main` verified: ES256 on P-256 and ES384 on P-384 (RFC 7518
//! §3.4; RFC 9053 §2.1). An SD-JWT VC's Key Binding JWT and an mdoc's device signature both carry
//! ECDSA's R and S over the signing input, so one check serves both. The key is the SD-JWT VC's
//! `cnf.jwk` (RFC 7800 §3.2), or the mdoc's `deviceKey` as siros-mdoc reads it (ISO/IEC 18013-5
//! §9.1.2.4).

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use p256::ecdsa::signature::Verifier as _;
use siros_mdoc::stored::{Curve, DeviceKey, DeviceKeyFault};
use siros_openid4vp::host::{HolderKey, SignAsk};
use siros_openid4vp::json::{Node, Object};

/// Why the host's signature is refused.
#[derive(Debug, thiserror::Error)]
pub(crate) enum HolderSignature {
    /// The ask names an algorithm the module does not verify: `main` verified ES256 and ES384.
    #[error("the holder key signs under {0}, which the engine does not verify (ES256, ES384)")]
    Algorithm(String),
    /// The holder key is no point of the algorithm's curve.
    #[error("the holder key is no {0} point")]
    Key(&'static str),
    /// The mdoc's `deviceKey` does not read.
    #[error("the holder key: {0}")]
    DeviceKey(#[from] DeviceKeyFault),
    /// The signature does not verify under the holder key.
    #[error("the host's signature does not verify under the holder key")]
    Invalid,
}

/// The host's `signature` for `ask`, verified under the ask's holder key.
///
/// # Errors
///
/// [`HolderSignature`]: an algorithm the module does not verify, a key of another curve, or a
/// signature that does not verify.
pub(crate) fn verified(ask: &SignAsk, signature: &[u8]) -> Result<(), HolderSignature> {
    match ask.algorithm().as_str() {
        "ES256" => {
            let point = point(ask.key(), "P-256", Curve::P256, 32)?;
            let key = p256::ecdsa::VerifyingKey::from_sec1_bytes(&point)
                .map_err(|_| HolderSignature::Key("P-256"))?;
            let signature = p256::ecdsa::Signature::from_slice(signature)
                .map_err(|_| HolderSignature::Invalid)?;
            key.verify(ask.input(), &signature)
                .map_err(|_| HolderSignature::Invalid)
        }
        "ES384" => {
            let point = point(ask.key(), "P-384", Curve::P384, 48)?;
            let key = p384::ecdsa::VerifyingKey::from_sec1_bytes(&point)
                .map_err(|_| HolderSignature::Key("P-384"))?;
            let signature = p384::ecdsa::Signature::from_slice(signature)
                .map_err(|_| HolderSignature::Invalid)?;
            key.verify(ask.input(), &signature)
                .map_err(|_| HolderSignature::Invalid)
        }
        other => Err(HolderSignature::Algorithm(other.to_owned())),
    }
}

/// The SEC 1 point of the holder key on the curve the JWK names `jose` and COSE `cose`, its
/// coordinates of `size` octets (RFC 7518 §6.2.1; RFC 9053 §7.1.1).
fn point(
    key: &HolderKey,
    jose: &'static str,
    cose: Curve,
    size: usize,
) -> Result<Vec<u8>, HolderSignature> {
    match key {
        HolderKey::Jwk(key) => jwk_point(key.jwk().object(), jose, size),
        HolderKey::Cose(encoded) => {
            let key = DeviceKey::of_cose(encoded)?;
            if key.curve() != Some(cose) {
                return Err(HolderSignature::Key(jose));
            }
            let sec1 = match (key.p256(), key.p256_compressed(), key.public_bytes()) {
                (Some(point), _, _) => point.sec1().to_vec(),
                (_, Some(point), _) => point.sec1().to_vec(),
                (_, _, Some(point)) => point.to_vec(),
                (None, None, None) => return Err(HolderSignature::Key(jose)),
            };
            Ok(sec1)
        }
    }
}

/// The SEC 1 uncompressed point of an EC JWK on the curve `crv`, each coordinate of `size`
/// octets (RFC 7518 §6.2.1.1 to §6.2.1.3).
fn jwk_point(jwk: &Object<'_>, crv: &'static str, size: usize) -> Result<Vec<u8>, HolderSignature> {
    let text = |name: &str| jwk.get(name).and_then(Node::as_str);
    if text("kty") != Some("EC") || text("crv") != Some(crv) {
        return Err(HolderSignature::Key(crv));
    }
    let coordinate = |name: &str| {
        text(name)
            .and_then(|value| URL_SAFE_NO_PAD.decode(value).ok())
            .filter(|bytes| bytes.len() == size)
            .ok_or(HolderSignature::Key(crv))
    };
    let mut point = vec![0x04];
    point.extend(coordinate("x")?);
    point.extend(coordinate("y")?);
    Ok(point)
}
