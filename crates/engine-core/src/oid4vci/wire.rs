//! Shared encodings for the wallet's authorization and credential requests.

use jose_rs::base64url;
use percent_encoding::{utf8_percent_encode, AsciiSet, PercentEncode, NON_ALPHANUMERIC};
use serde::Serialize;
use sha2::{Digest, Sha256};
use siros_openid4vp::json::Node;

/// RFC 3986 §2.3. Keep the existing wire spelling of spaces (%20) and tildes (~).
pub(super) fn url_encode(value: &str) -> PercentEncode<'_> {
    const ESCAPE: &AsciiSet = &NON_ALPHANUMERIC
        .remove(b'-')
        .remove(b'.')
        .remove(b'_')
        .remove(b'~');
    utf8_percent_encode(value, ESCAPE)
}

/// S256 in RFC 7636 §4.2 and the access-token hash in RFC 9449 §4.2.
pub(super) fn sha256_url(input: &str) -> String {
    base64url::encode(&Sha256::digest(input.as_bytes()))
}

/// RFC 7515 §§5.1, 7.1. Hand the host the same bytes we use in the compact JWS.
pub(super) struct SigningInput(String);

impl SigningInput {
    pub(super) fn new(
        header: &impl Serialize,
        claims: &impl Serialize,
    ) -> serde_json::Result<Self> {
        let header = base64url::encode(&serde_json::to_vec(header)?);
        let claims = base64url::encode(&serde_json::to_vec(claims)?);
        Ok(Self(format!("{header}.{claims}")))
    }

    pub(super) fn to_sign(&self) -> Vec<u8> {
        self.0.as_bytes().to_vec()
    }

    pub(super) fn finish(self, signed: engine_ports::SignResult) -> String {
        format!("{}.{}", self.0, base64url::encode(&signed.signature))
    }
}

/// RFC 6749 §5.2. Only the engine's safe error codes can cross the host boundary.
/// See docs/engine-spec.md, Errors and logs.
pub(super) struct ErrorCode(String);

impl ErrorCode {
    pub(super) fn parse(text: &str) -> Option<Self> {
        ((1..=64).contains(&text.len())
            && text
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-')))
        .then(|| Self(text.to_owned()))
    }

    pub(super) fn from_body(body: &[u8]) -> Option<Self> {
        let object = Node::parse(std::str::from_utf8(body).ok()?).ok()?;
        Self::parse(object.get("error")?.as_str()?)
    }

    pub(super) fn into_string(self) -> String {
        self.0
    }

    pub(super) fn attestation_challenge(&self, status: u16) -> bool {
        matches!(status, 400 | 401) && self.0 == "use_attestation_challenge"
    }
}
