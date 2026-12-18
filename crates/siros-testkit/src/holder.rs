//! The test holder keys: the keys the issuer stand-ins bind a credential to, and the keystore
//! that signs with them, so an engine that verifies the holder's signature accepts the test
//! wallet's. P-256's is RFC 7517 Appendix A.2's private key, and P-384's RFC 6979 A.2.6's.
//! A credential bound to a key on another curve keeps the stand-in's zero coordinates.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

/// RFC 7517 Appendix A.2's P-256 private key `d`.
const P256_D: &str = "870MB6gfuTJ4HtUnUvYMyJpr5eUZNP4Bk43bVdj3eAE";

/// RFC 6979 A.2.6's P-384 private key `x`.
const P384_D: &str = "6B9D3DAD2E1B8C1C05B19875B6659F4DE23C3B667BF297BA9AA47740787137D896D5724E4C70A825F872C9EA60D2EDF5";

/// Why the test keystore does not sign.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum HolderKeyError {
    /// No test key signs under the algorithm.
    #[error("no test holder key signs under {0}")]
    Algorithm(String),
    /// A published private key did not read.
    #[error("the published key of {0} does not read")]
    Key(&'static str),
}

/// The bytes of a hexadecimal text; `None` for a text of another form.
fn hex(text: &str) -> Option<Vec<u8>> {
    (0..text.len())
        .step_by(2)
        .map(|at| {
            text.get(at..at + 2)
                .and_then(|pair| u8::from_str_radix(pair, 16).ok())
        })
        .collect()
}

/// RFC 7517 Appendix A.2's public test vector, used in native and browser test keystores.
///
/// # Errors
///
/// Returns an error if the published P-256 key cannot be decoded.
pub fn p256_key() -> Result<p256::ecdsa::SigningKey, HolderKeyError> {
    URL_SAFE_NO_PAD
        .decode(P256_D)
        .ok()
        .and_then(|d| p256::ecdsa::SigningKey::from_slice(&d).ok())
        .ok_or(HolderKeyError::Key("P-256"))
}

fn p384_key() -> Result<p384::ecdsa::SigningKey, HolderKeyError> {
    hex(P384_D)
        .and_then(|d| p384::ecdsa::SigningKey::from_slice(&d).ok())
        .ok_or(HolderKeyError::Key("P-384"))
}

/// A test holder key's public coordinates (RFC 7518 §6.2.1.2, §6.2.1.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Coordinates {
    /// `x`.
    pub x: Vec<u8>,
    /// `y`.
    pub y: Vec<u8>,
}

/// The test holder key's public coordinates on `curve`: `P-256` or `P-384`. `None` for another
/// curve, which has no test key.
///
/// # Errors
///
/// [`HolderKeyError::Key`]: a published key did not read.
pub fn coordinates(curve: &str) -> Result<Option<Coordinates>, HolderKeyError> {
    let (point, size) = match curve {
        "P-256" => (
            p256_key()?
                .verifying_key()
                .to_sec1_point(false)
                .as_bytes()
                .to_vec(),
            32,
        ),
        "P-384" => (
            p384_key()?
                .verifying_key()
                .to_sec1_point(false)
                .as_bytes()
                .to_vec(),
            48,
        ),
        _ => return Ok(None),
    };
    // SEC 1 §2.3.3: 0x04, then x and y.
    let (x, y) = point
        .get(1..)
        .filter(|coordinates| coordinates.len() == 2 * size)
        .and_then(|coordinates| coordinates.split_at_checked(size))
        .ok_or(HolderKeyError::Key("its point"))?;
    Ok(Some(Coordinates {
        x: x.to_vec(),
        y: y.to_vec(),
    }))
}

/// The test holder key's signature over `input` under `algorithm`, ECDSA's R and S (RFC 7518
/// §3.4): `ES256` by the P-256 key, `ES384` by the P-384 key.
///
/// # Errors
///
/// [`HolderKeyError`]: no test key signs under the algorithm.
pub fn sign(algorithm: &str, input: &[u8]) -> Result<Vec<u8>, HolderKeyError> {
    use p256::ecdsa::signature::Signer as _;
    match algorithm {
        "ES256" => {
            let signature: p256::ecdsa::Signature = p256_key()?.sign(input);
            Ok(signature.to_bytes().to_vec())
        }
        "ES384" => {
            let signature: p384::ecdsa::Signature = p384_key()?.sign(input);
            Ok(signature.to_bytes().to_vec())
        }
        other => Err(HolderKeyError::Algorithm(other.to_owned())),
    }
}
