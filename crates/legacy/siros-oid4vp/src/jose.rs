//! JWS (RFC 7515) with ES256 and ES384 (RFC 7518, Section 3.4), and P-256 and P-384 public
//! JWKs (RFC 7518, Section 6.2.1).

use p256::ecdsa::signature::Verifier;
use serde_json::{Map, Value};
use siros_codec::base64url;

use crate::intake::{Coordinate, IntakeError, JwkFault, JwsError, JwsFault};
use crate::jws_rules::{self, JwsAlgorithm};
use crate::values::Kid;

/// A key a verifier signs with: its curve names the one algorithm it verifies (RFC 7518,
/// Section 3.4), ES256 for P-256 and ES384 for P-384.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum VerifierKey {
    /// A P-256 key, for ES256.
    P256(p256::PublicKey),
    /// A P-384 key, for ES384.
    P384(p384::PublicKey),
}

/// The `r ‖ s` of a signature, on the curve of its `alg`.
#[derive(Debug, Clone)]
enum Signature {
    /// ES256.
    P256(p256::ecdsa::Signature),
    /// ES384.
    P384(p384::ecdsa::Signature),
}

/// One signature over a payload: its JOSE Header and what it signs.
///
/// The header is the protected header alone: only integrity-protected parameters are read.
#[derive(Debug, Clone)]
pub(crate) struct Signed {
    header: Map<String, Value>,
    signing_input: String,
    signature: Signature,
}

/// A JWS Compact Serialization: the signature and the decoded payload.
pub(crate) fn compact(jws: &str) -> Result<(Signed, Vec<u8>), JwsError> {
    let mut segments = jws.splitn(4, '.');
    let (Some(header), Some(payload), Some(signature), None) = (
        segments.next(),
        segments.next(),
        segments.next(),
        segments.next(),
    ) else {
        return Err(JwsError::Malformed(JwsFault::Segments));
    };
    let signed = Signed::parse(header, payload, signature)?;
    Ok((signed, segment(payload)?))
}

impl Signed {
    /// The signature `signature_b64` by the protected header `protected_b64` over the payload
    /// `payload_b64`, each as written in the serialization.
    pub(crate) fn parse(
        protected_b64: &str,
        payload_b64: &str,
        signature_b64: &str,
    ) -> Result<Self, JwsError> {
        let header = jws_rules::header(&segment(protected_b64)?)?;
        let signature = segment(signature_b64)?;
        let algorithm = jws_rules::algorithm(&header)?;
        jws_rules::signature_length(algorithm, &signature)?;
        let signature = match algorithm {
            JwsAlgorithm::Es256 => {
                p256::ecdsa::Signature::from_slice(&signature).map(Signature::P256)
            }
            JwsAlgorithm::Es384 => {
                p384::ecdsa::Signature::from_slice(&signature).map(Signature::P384)
            }
        }
        .map_err(|_| JwsError::Malformed(JwsFault::Signature))?;
        Ok(Self {
            header,
            signing_input: format!("{protected_b64}.{payload_b64}"),
            signature,
        })
    }

    /// The protected header.
    pub(crate) fn header(&self) -> &Map<String, Value> {
        &self.header
    }

    /// A string Header Parameter.
    pub(crate) fn text(&self, name: &str) -> Option<&str> {
        self.header.get(name).and_then(Value::as_str)
    }

    /// The `kid` Header Parameter.
    pub(crate) fn kid(&self) -> Option<Kid> {
        self.text("kid").map(Kid::new)
    }

    /// Verifies the signature under `key`. A key on another curve than the `alg` of the header
    /// verifies nothing (RFC 7518, Section 3.4): an ES384 signature is never checked with a
    /// P-256 key, nor the reverse.
    pub(crate) fn verify(&self, key: &VerifierKey) -> Result<(), IntakeError> {
        let input = self.signing_input.as_bytes();
        match (&self.signature, key) {
            (Signature::P256(signature), VerifierKey::P256(key)) => {
                p256::ecdsa::VerifyingKey::from(key).verify(input, signature)
            }
            (Signature::P384(signature), VerifierKey::P384(key)) => {
                p384::ecdsa::VerifyingKey::from(key).verify(input, signature)
            }
            (Signature::P256(_), VerifierKey::P384(_))
            | (Signature::P384(_), VerifierKey::P256(_)) => {
                return Err(IntakeError::SignatureInvalid)
            }
        }
        .map_err(|_| IntakeError::SignatureInvalid)
    }
}

/// The bytes of the base64url segment `text` of a JWS.
pub(crate) fn segment(text: &str) -> Result<Vec<u8>, JwsError> {
    base64url::decode(text).map_err(|e| JwsError::Malformed(JwsFault::Encoding(e)))
}

/// The `crv` of a P-256 JWK and its coordinates' bytes (RFC 7518, Section 6.2.1).
const P256: (&str, usize) = ("P-256", 32);
/// The `crv` of a P-384 JWK and its coordinates' bytes (RFC 7518, Section 6.2.1).
const P384: (&str, usize) = ("P-384", 48);

/// The key of a public JWK with `kty` `EC` and `crv` `P-256`, its coordinates 32 bytes each.
pub(crate) fn p256_key(jwk: &Value) -> Result<p256::PublicKey, JwkFault> {
    let point = ec_point(jwk, P256)?;
    p256::PublicKey::from_sec1_bytes(&point).map_err(|_| JwkFault::Point)
}

/// The key of a public JWK a verifier signs with: `kty` `EC`, and `crv` `P-256` with 32-byte
/// coordinates or `P-384` with 48-byte ones.
pub(crate) fn verifier_key(jwk: &Value) -> Result<VerifierKey, JwkFault> {
    if jwk.get("crv").and_then(Value::as_str) == Some(P384.0) {
        let point = ec_point(jwk, P384)?;
        return p384::PublicKey::from_sec1_bytes(&point)
            .map(VerifierKey::P384)
            .map_err(|_| JwkFault::Point);
    }
    p256_key(jwk).map(VerifierKey::P256)
}

/// The uncompressed SEC 1 point of a public JWK with `kty` `EC` and the curve `crv`, whose
/// coordinates have `length` bytes each.
fn ec_point(jwk: &Value, (crv, length): (&str, usize)) -> Result<Vec<u8>, JwkFault> {
    let text = |name: &str| jwk.get(name).and_then(Value::as_str);
    if text("kty") != Some("EC") || text("crv") != Some(crv) {
        return Err(JwkFault::OtherKey);
    }
    let coordinate = |coordinate: Coordinate| {
        let text = text(coordinate.as_str()).ok_or(JwkFault::CoordinateAbsent(coordinate))?;
        let bytes = base64url::decode(text)
            .map_err(|error| JwkFault::CoordinateEncoding(coordinate, error))?;
        if bytes.len() == length {
            Ok(bytes)
        } else {
            Err(JwkFault::CoordinateLength(coordinate, bytes.len()))
        }
    };
    Ok([
        vec![0x04],
        coordinate(Coordinate::X)?,
        coordinate(Coordinate::Y)?,
    ]
    .concat())
}
