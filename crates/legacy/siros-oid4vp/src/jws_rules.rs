//! The rules of a JWS that need no key: the `signatures` of a JSON Serialization, the form of the
//! protected header, its `alg` and `crit`, and the signature's length for that `alg` (RFC 7515;
//! RFC 7518, Section 3.4), and the `typ` of a Request Object (RFC 9101, Section 10.8). Intake applies
//! them before it verifies a signature; the credential picker applies them and verifies none.

use serde_json::{Map, Value};

/// The `typ` of a Request Object (RFC 9101, Section 10.8).
const REQUEST_OBJECT_TYP: &str = "oauth-authz-req+jwt";

/// A JWS signature algorithm the wallet verifies (RFC 7518, Section 3.4). Any other `alg` is
/// refused as [`JwsRule::Algorithm`]; none is replaced by another.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum JwsAlgorithm {
    /// `ES256`: ECDSA on P-256 with SHA-256.
    Es256,
    /// `ES384`: ECDSA on P-384 with SHA-384.
    Es384,
}

impl JwsAlgorithm {
    /// Every algorithm the wallet verifies, in the order its metadata lists them.
    pub(crate) const ALL: [Self; 2] = [Self::Es256, Self::Es384];

    /// The `alg` value (RFC 7518, Section 3.1).
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Es256 => "ES256",
            Self::Es384 => "ES384",
        }
    }

    /// The bytes of a signature, `r ‖ s`, each the size of the curve's order (RFC 7518,
    /// Section 3.4).
    fn signature_len(self) -> usize {
        match self {
            Self::Es256 => 64,
            Self::Es384 => 96,
        }
    }
}

/// A rule of a JWS that needs no key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
#[error("{}", self.code())]
pub enum JwsRule {
    /// A JSON Serialization has no array `signatures` (RFC 7515, Section 7.2.1).
    Serialization,
    /// The protected header is no JSON object.
    Header,
    /// The signature is not the length of an `r ‖ s` of its `alg`: 64 bytes for ES256, 96 for
    /// ES384.
    Signature,
    /// `alg` is neither `ES256` nor `ES384`.
    Algorithm,
    /// The header has `crit` (RFC 7515, Section 4.1.11): the wallet understands no extension.
    Critical,
}

impl JwsRule {
    /// A stable identifier, intake's for the same rule.
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            Self::Serialization | Self::Header | Self::Signature => "jws_malformed",
            Self::Algorithm => "algorithm_unsupported",
            Self::Critical => "critical_header",
        }
    }
}

/// The `signatures` of the JWS JSON Serialization `jws`.
///
/// # Errors
///
/// [`JwsRule::Serialization`] when `jws` has no array `signatures`.
pub(crate) fn signatures(jws: &Value) -> Result<&[Value], JwsRule> {
    jws.get("signatures")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .ok_or(JwsRule::Serialization)
}

/// The decoded protected header `decoded`, a JSON object.
///
/// # Errors
///
/// [`JwsRule::Header`] when `decoded` is no JSON object.
pub(crate) fn header(decoded: &[u8]) -> Result<Map<String, Value>, JwsRule> {
    match serde_json::from_slice(decoded) {
        Ok(Value::Object(header)) => Ok(header),
        _ => Err(JwsRule::Header),
    }
}

/// Checks that the decoded `signature` has the length of an `r ‖ s` of `algorithm`.
///
/// # Errors
///
/// [`JwsRule::Signature`] for another length.
pub(crate) fn signature_length(algorithm: JwsAlgorithm, signature: &[u8]) -> Result<(), JwsRule> {
    if signature.len() == algorithm.signature_len() {
        Ok(())
    } else {
        Err(JwsRule::Signature)
    }
}

/// The algorithm the protected `header` names, `ES256` or `ES384`, when it holds no `crit`.
///
/// # Errors
///
/// [`JwsRule::Algorithm`] or [`JwsRule::Critical`].
pub(crate) fn algorithm(header: &Map<String, Value>) -> Result<JwsAlgorithm, JwsRule> {
    let alg = header.get("alg").and_then(Value::as_str);
    let algorithm = JwsAlgorithm::ALL
        .into_iter()
        .find(|algorithm| Some(algorithm.as_str()) == alg)
        .ok_or(JwsRule::Algorithm)?;
    if header.contains_key("crit") {
        return Err(JwsRule::Critical);
    }
    Ok(algorithm)
}

/// Whether the protected `header` names the `typ` of a Request Object.
pub(crate) fn is_request_object(header: &Map<String, Value>) -> bool {
    header.get("typ").and_then(Value::as_str) == Some(REQUEST_OBJECT_TYP)
}
