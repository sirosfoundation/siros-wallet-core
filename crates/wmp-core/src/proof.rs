//! The per-request proof for HTTPS sessions (wmp-core §4.4.8): the DPoP
//! model (RFC 9449) — a compact JWS whose payload binds the request to the
//! session. The proof travels as `Authorization: DPoP <proof-jws>` when the
//! HTTPS transport cannot carry the client's credential at the TLS level.

use serde::{Deserialize, Serialize};

/// The proof's payload fields (RFC 9449 §4.1 + the WMP session binding).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProofPayload {
    /// The HTTP request method (`htm`).
    pub htm: String,
    /// The HTTP request URI, no query or fragment (`htu`).
    pub htu: String,
    /// The proof's issuance time, unix seconds (`iat`).
    pub iat: i64,
    /// A unique proof identifier for replay detection (`jti`).
    pub jti: String,
    /// The WMP session id the proof binds to (`sid`). Omitted for
    /// authentication on `session.create` messages, mandatory otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sid: Option<String>,
}

impl ProofPayload {
    /// Builds a proof payload for one request.
    pub fn for_request(method: &str, uri: &str, sid: &str, iat: i64, jti: &str) -> Self {
        Self {
            htm: method.to_owned(),
            htu: uri.to_owned(),
            iat,
            jti: jti.to_owned(),
            sid: Some(sid.to_owned()),
        }
    }

    /// Builds the `session.create` proof payload: no session id exists yet,
    /// so `sid` is omitted (PR #46). Mandatory on every other request.
    pub fn for_session_create(method: &str, uri: &str, iat: i64, jti: &str) -> Self {
        Self {
            htm: method.to_owned(),
            htu: uri.to_owned(),
            iat,
            jti: jti.to_owned(),
            sid: None,
        }
    }

    /// The JWS payload: the RFC 8785 form of the payload (§4.4.8).
    ///
    /// # Errors
    ///
    /// [`ProofError::MalformedJws`] on a refusal of [`crate::jcs::canonical_bytes`].
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, ProofError> {
        crate::jcs::canonical_bytes(self).map_err(|_| ProofError::MalformedJws)
    }

    /// Whether the proof's session binding is valid for this request
    /// (§4.4.8). A `session.create` proof omits `sid`. Every other proof
    /// carries the `sid` of the session the request names.
    pub fn session_binding_matches(
        &self,
        session_id: Option<&str>,
        is_session_create: bool,
    ) -> bool {
        match (&self.sid, session_id) {
            (None, None) => is_session_create,
            (Some(expected), Some(actual)) => !is_session_create && expected == actual,
            (Some(_), None) | (None, Some(_)) => false,
        }
    }
}

/// The proof header's key material: the certificate chain (`x5c`) or a
/// DID Document key id (`kid`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProofHeader {
    /// The JOSE algorithm.
    pub alg: String,
    /// The proof type marker (`wmp-proof+jwt`).
    pub typ: String,
    /// The certificate chain, base64-encoded DER, leaf first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub x5c: Vec<String>,
    /// The DID Document key id (for DID-authenticated sessions).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub kid: String,
}

/// The proof: a compact JWS (header.payload.signature).
#[derive(Debug, Clone)]
pub struct Proof {
    /// The JWS header (algorithm, key material).
    pub header: ProofHeader,
    /// The request-binding payload.
    pub payload: ProofPayload,
}

/// The proof's `typ` header (§4.4.8).
pub const PROOF_TYPE: &str = "wmp-proof+jwt";

/// Why a proof failed verification. Each variant is one check of §4.4.8.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ProofError {
    /// The receiver holds no trust anchor or no public URL, so it cannot
    /// check the chain or the `htu`.
    #[error("the receiver cannot check DPoP proofs")]
    Unconfigured,
    /// The proof is not a compact JWS with a JSON header and payload.
    #[error("the proof is not a valid JWS")]
    MalformedJws,
    /// The `typ` header is not [`PROOF_TYPE`].
    #[error("the proof type is not wmp-proof+jwt")]
    ProofType,
    /// The algorithm is not ES256, or the leaf's key does not take it.
    #[error("the algorithm is not supported")]
    UnsupportedAlgorithm,
    /// The header carries no `x5c` chain.
    #[error("the proof carries no certificate chain")]
    NoCertificateChain,
    /// An `x5c` entry is not standard base64 (RFC 7515 §4.1.6) of a DER
    /// certificate.
    #[error("the certificate chain does not parse")]
    MalformedChain,
    /// The signature does not verify under the leaf's key.
    #[error("the signature is invalid")]
    InvalidSignature,
    /// The `x5c` chain holds more certificates than the receiver checks.
    #[error("the certificate chain is too long")]
    ChainTooLong,
    /// The chain has no path to a trust anchor.
    #[error("the certificate chain is untrusted")]
    UntrustedChain,
    /// The leaf's keyUsage or extKeyUsage excludes signing a client's
    /// request (RFC 5280 §4.2.1.3, §4.2.1.12).
    #[error("the leaf certificate's purpose excludes client signatures")]
    LeafPurpose,
    /// The leaf names no SAN URI, or more than one.
    #[error("the leaf certificate names no single SAN URI")]
    NoSubject,
    /// The session id does not match.
    #[error("the session id does not match")]
    SessionMismatch,
    /// The HTTP method or URI does not match.
    #[error("the HTTP method or URI does not match")]
    RequestMismatch,
    /// The timestamp is outside the skew tolerance.
    #[error("the timestamp is outside the skew tolerance")]
    TimestampInvalid,
    /// The proof was already seen (replay).
    #[error("the proof was already seen")]
    Replay,
    /// The leaf's subject is not the principal the session is bound to.
    #[error("the identity does not match the session's")]
    IdentityMismatch,
}

impl ProofError {
    /// A stable identifier: the `error_description` of the RFC 9449 §7.1
    /// challenge.
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            Self::Unconfigured => "unconfigured",
            Self::MalformedJws => "malformed_jws",
            Self::ProofType => "proof_type",
            Self::UnsupportedAlgorithm => "unsupported_algorithm",
            Self::NoCertificateChain => "no_certificate_chain",
            Self::MalformedChain => "malformed_chain",
            Self::InvalidSignature => "invalid_signature",
            Self::ChainTooLong => "chain_too_long",
            Self::UntrustedChain => "untrusted_chain",
            Self::LeafPurpose => "leaf_purpose",
            Self::NoSubject => "no_subject",
            Self::SessionMismatch => "session_mismatch",
            Self::RequestMismatch => "request_mismatch",
            Self::TimestampInvalid => "timestamp_invalid",
            Self::Replay => "replay",
            Self::IdentityMismatch => "identity_mismatch",
        }
    }
}

/// The parsed Authorization header's scheme.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthScheme {
    /// `Authorization: Bearer <token>`.
    Bearer,
    /// `Authorization: DPoP <proof-jws>`.
    Dpop,
    /// An unrecognized or absent scheme.
    Unknown,
}

impl AuthScheme {
    /// Parses the Authorization header's scheme prefix.
    pub fn parse(value: &str) -> Self {
        let lower = value.to_ascii_lowercase();
        if lower.starts_with("dpop ") {
            Self::Dpop
        } else if lower.starts_with("bearer ") {
            Self::Bearer
        } else {
            Self::Unknown
        }
    }
}

/// The parsed Authorization header: the scheme and the raw credential.
pub struct ParsedAuth<'a> {
    /// The parsed scheme.
    pub scheme: AuthScheme,
    /// The raw credential value.
    pub credential: &'a str,
}

impl<'a> ParsedAuth<'a> {
    /// Parses an Authorization header value.
    pub fn parse(value: &'a str) -> Option<Self> {
        let scheme = AuthScheme::parse(value);
        if matches!(scheme, AuthScheme::Unknown) {
            return None;
        }
        let credential = value
            .split_once(' ')
            .map(|(_, rest)| rest)
            .unwrap_or_default();
        Some(Self { scheme, credential })
    }
}
