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
    let alg = ask.algorithm().as_str();
    let curve = Ecdsa::of(alg).ok_or_else(|| HolderSignature::Algorithm(alg.to_owned()))?;
    let point = point(ask.key(), curve)?;
    curve.verifies(&point, ask.input(), signature)
}

/// An ECDSA algorithm the module verifies, by its curve (RFC 7518 §3.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Ecdsa {
    /// ES256: P-256 and SHA-256.
    Es256,
    /// ES384: P-384 and SHA-384.
    Es384,
}

impl Ecdsa {
    /// The algorithm a JWS `alg` names; `None` for another.
    pub(crate) fn of(alg: &str) -> Option<Self> {
        match alg {
            "ES256" => Some(Self::Es256),
            "ES384" => Some(Self::Es384),
            _ => None,
        }
    }

    /// The curve's JWK name (RFC 7518 §6.2.1.1).
    const fn jose(self) -> &'static str {
        match self {
            Self::Es256 => "P-256",
            Self::Es384 => "P-384",
        }
    }

    /// The curve as siros-mdoc reads a `COSE_Key`'s (RFC 9053 §7.1).
    const fn cose(self) -> Curve {
        match self {
            Self::Es256 => Curve::P256,
            Self::Es384 => Curve::P384,
        }
    }

    /// The octets of a coordinate (RFC 7518 §6.2.1.2).
    const fn size(self) -> usize {
        match self {
            Self::Es256 => 32,
            Self::Es384 => 48,
        }
    }

    /// The signature's R and S over `input` verified under the SEC 1 point `point`.
    ///
    /// # Errors
    ///
    /// [`HolderSignature::Key`] for a point off the curve, [`HolderSignature::Invalid`] for a
    /// signature that does not verify.
    pub(crate) fn verifies(
        self,
        point: &[u8],
        input: &[u8],
        signature: &[u8],
    ) -> Result<(), HolderSignature> {
        let off_curve = |_| HolderSignature::Key(self.jose());
        let invalid = |_| HolderSignature::Invalid;
        match self {
            Self::Es256 => p256::ecdsa::VerifyingKey::from_sec1_bytes(point)
                .map_err(off_curve)?
                .verify(
                    input,
                    &p256::ecdsa::Signature::from_slice(signature).map_err(invalid)?,
                )
                .map_err(invalid),
            Self::Es384 => p384::ecdsa::VerifyingKey::from_sec1_bytes(point)
                .map_err(off_curve)?
                .verify(
                    input,
                    &p384::ecdsa::Signature::from_slice(signature).map_err(invalid)?,
                )
                .map_err(invalid),
        }
    }
}

/// The SEC 1 point of the holder key on the algorithm's curve (RFC 7518 §6.2.1; RFC 9053 §7.1.1).
fn point(key: &HolderKey, curve: Ecdsa) -> Result<Vec<u8>, HolderSignature> {
    let jose = curve.jose();
    match key {
        HolderKey::Jwk(key) => jwk_point(key.jwk().object(), curve),
        HolderKey::Cose(encoded) => {
            let key = DeviceKey::of_cose(encoded)?;
            if key.curve() != Some(curve.cose()) {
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

/// The SEC 1 uncompressed point of an EC JWK on the algorithm's curve (RFC 7518 §6.2.1.1 to
/// §6.2.1.3).
pub(crate) fn jwk_point(jwk: &Object<'_>, curve: Ecdsa) -> Result<Vec<u8>, HolderSignature> {
    let crv = curve.jose();
    let text = |name: &str| jwk.get(name).and_then(Node::as_str);
    if text("kty") != Some("EC") || text("crv") != Some(crv) {
        return Err(HolderSignature::Key(crv));
    }
    let coordinate = |name: &str| {
        text(name)
            .and_then(|value| URL_SAFE_NO_PAD.decode(value).ok())
            .filter(|bytes| bytes.len() == curve.size())
            .ok_or(HolderSignature::Key(crv))
    };
    let mut point = vec![0x04];
    point.extend(coordinate("x")?);
    point.extend(coordinate("y")?);
    Ok(point)
}
