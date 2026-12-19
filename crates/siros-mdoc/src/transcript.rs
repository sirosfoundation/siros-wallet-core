//! The mdoc's binding to the session: OpenID4VP B.2.6's handover of the session's binding facts,
//! the RFC 7638 thumbprint of the key the core sealed to, and ISO/IEC 18013-5 §9.1.5.1's
//! SessionTranscript as B.2.6 profiles it. The thumbprint is the one RFC 7638 implementation the
//! wallet core and its engines call.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest, Sha256};
use siros_explain::Explain;
use siros_openid4vp::cbor::{self, CborError, Content, Item, Value, Written, embedded};
use siros_openid4vp::detail;
use siros_openid4vp::ids::{ClientId, Nonce, Origin};
use siros_openid4vp::json::{JsonError, Node, quote};
use siros_openid4vp::plugins::Fault;
use siros_openid4vp::request::AgreeableKey;
use siros_openid4vp::session::{Session, SessionBinding};
use siros_openid4vp::uri::ResponseUri;

/// A JWK SHA-256 Thumbprint (RFC 7638) of a key. [`Thumbprint::of_jwk`] and [`Thumbprint::of`]
/// make one from the key. [`Thumbprint::parse`] reads one that a party computed of a key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Thumbprint([u8; 32]);

/// Why no RFC 7638 thumbprint comes of a JWK, or of a text.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Explain)]
pub enum ThumbprintFault {
    /// The `kty` is none of the key types whose required members a thumbprint hashes.
    #[error("no thumbprint members for the key type {kty:?} (RFC 7638, Section 3.2)")]
    #[explain(id = "thumbprint.key_type")]
    KeyType {
        /// The `kty`, as the JWK carries it. `""` when the JWK has none.
        kty: String,
    },
    /// A member the key type's thumbprint hashes is missing, or is no string.
    #[error("the {kty:?} JWK has no string {member:?} member (RFC 7638, Section 3.2)")]
    #[explain(id = "thumbprint.member")]
    Member {
        /// The `kty`.
        kty: String,
        /// The member.
        member: &'static str,
    },
    /// The JWK's text is no JSON with unique member names.
    #[error("the JWK is no JSON: {0}")]
    #[explain(id = "thumbprint.json")]
    Json(#[source] JsonError),
    /// The text is no base64url, without padding, of 32 bytes.
    #[error("the thumbprint is no base64url, without padding, of 32 bytes (RFC 4648, Section 5)")]
    #[explain(id = "thumbprint.encoding")]
    Encoding,
}

impl ThumbprintFault {
    /// A stable identifier.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::KeyType { .. } => "thumbprint_key_type",
            Self::Member { .. } => "thumbprint_member",
            Self::Json(_) => "thumbprint_json",
            Self::Encoding => "thumbprint_encoding",
        }
    }
}

impl Thumbprint {
    /// SHA-256 over the key type's required members, in lexicographic order, with no
    /// whitespace (RFC 7638, Sections 3.1 to 3.3). The required members are:
    ///
    /// - `crv`, `kty`, `x` and `y` for an `EC` key, `e`, `kty` and `n` for an `RSA` key, and `k`
    ///   and `kty` for an `oct` key (RFC 7638, Section 3.2);
    /// - `crv`, `kty` and `x` for an `OKP` key (RFC 8037, Section 2);
    /// - `alg`, `kty` and `pub` for an `AKP` key (RFC 9964, Section 6).
    ///
    /// Each required member is a string in these key types. The digest never covers only the
    /// members that remain.
    ///
    /// # Errors
    ///
    /// [`ThumbprintFault`] for another key type, or a required member that is missing or is no
    /// string.
    pub fn of_jwk(jwk: &Node<'_>) -> Result<Self, ThumbprintFault> {
        let kty = jwk.get("kty").and_then(Node::as_str).unwrap_or_default();
        let required: &[&'static str] = match kty {
            "EC" => &["crv", "kty", "x", "y"],
            "RSA" => &["e", "kty", "n"],
            "oct" => &["k", "kty"],
            "OKP" => &["crv", "kty", "x"],
            "AKP" => &["alg", "kty", "pub"],
            _ => {
                return Err(ThumbprintFault::KeyType {
                    kty: kty.to_owned(),
                });
            }
        };
        let mut canonical = String::from("{");
        for (at, &name) in required.iter().enumerate() {
            let value =
                jwk.get(name)
                    .and_then(Node::as_str)
                    .ok_or_else(|| ThumbprintFault::Member {
                        kty: kty.to_owned(),
                        member: name,
                    })?;
            if at > 0 {
                canonical.push(',');
            }
            canonical.push_str(&quote(name));
            canonical.push(':');
            canonical.push_str(&quote(value));
        }
        canonical.push('}');
        Ok(Self(Sha256::digest(canonical.as_bytes()).into()))
    }

    /// The thumbprint of the JWK whose JSON text is `text`.
    ///
    /// # Errors
    ///
    /// [`ThumbprintFault::Json`] for a text that is no JSON, else as [`Thumbprint::of_jwk`].
    pub fn of_text(text: &str) -> Result<Self, ThumbprintFault> {
        Self::of_jwk(&Node::parse(text).map_err(ThumbprintFault::Json)?)
    }

    /// The thumbprint whose text is `text`: the base64url, without padding, of its 32 bytes
    /// (RFC 4648, Section 5). An OpenID4VP host passes a thumbprint in this form.
    ///
    /// # Errors
    ///
    /// [`ThumbprintFault::Encoding`] for a text in another form, or of another length.
    pub fn parse(text: &str) -> Result<Self, ThumbprintFault> {
        URL_SAFE_NO_PAD
            .decode(text)
            .ok()
            .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
            .map(Self)
            .ok_or(ThumbprintFault::Encoding)
    }

    /// The thumbprint of a key the wallet can agree a key with.
    ///
    /// # Errors
    ///
    /// [`ThumbprintFault`] as [`Thumbprint::of_jwk`] gives it for the key's JWK.
    pub fn of(key: &AgreeableKey<'_>) -> Result<Self, ThumbprintFault> {
        Self::of_jwk(key.jwk())
    }

    /// The digest.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// A `response_uri` as a handover takes it (B.2.6.1), its text as the request names it. Any text:
/// the hash input holds the request's bytes, a non-ASCII `response_uri` among them, which
/// [`ResponseUri`] does not parse.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HandoverUri<'s>(&'s str);

impl<'s> HandoverUri<'s> {
    /// The URI `text`.
    #[must_use]
    pub const fn new(text: &'s str) -> Self {
        Self(text)
    }

    /// The text.
    #[must_use]
    pub const fn as_str(self) -> &'s str {
        self.0
    }
}

impl<'s> From<&'s ResponseUri> for HandoverUri<'s> {
    fn from(uri: &'s ResponseUri) -> Self {
        Self(uri.as_str())
    }
}

/// The handover (B.2.6) of a session, built from its binding facts by [`Handover::of`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Handover<'s> {
    /// `OpenID4VPDCAPIHandover` (B.2.6.2).
    DcApi {
        /// The Origin, without `origin:`.
        origin: &'s Origin<'s>,
        /// The `nonce`.
        nonce: &'s Nonce<'s>,
        /// The thumbprint of the key the core sealed to; `None` for a plain mode.
        thumbprint: Option<Thumbprint>,
    },
    /// `OpenID4VPHandover` (B.2.6.1).
    Redirect {
        /// The full `client_id`.
        client_id: &'s ClientId<'s>,
        /// The `nonce`.
        nonce: &'s Nonce<'s>,
        /// The thumbprint of the key the core sealed to (B.2.6.1: "if the response is
        /// encrypted"); `None` for a plain mode.
        thumbprint: Option<Thumbprint>,
        /// The `response_uri`.
        response_uri: HandoverUri<'s>,
    },
}

impl<'s> Handover<'s> {
    /// The handover of the session's channel: its binding, its `nonce`, and the thumbprint of
    /// [`Session::encrypted_to`].
    ///
    /// # Errors
    ///
    /// The core sealed to a key RFC 7638 gives no thumbprint of, which no sealing statement
    /// admits.
    pub fn of(session: &Session<'s>) -> Result<Self, Fault> {
        let thumbprint = match session.encrypted_to() {
            None => None,
            Some(sealed) => Some(Thumbprint::of(sealed.key()).map_err(|fault| {
                crate::fault(detail!(
                    "the core sealed to a key RFC 7638 gives no thumbprint of: {fault}",
                    fault = fault.to_string()
                ))
            })?),
        };
        Ok(match session.binding() {
            SessionBinding::DcApi { origin } => Self::DcApi {
                origin,
                nonce: session.nonce(),
                thumbprint,
            },
            SessionBinding::Redirect {
                client_id,
                response_uri,
            } => Self::Redirect {
                client_id,
                nonce: session.nonce(),
                thumbprint,
                response_uri: HandoverUri::from(response_uri),
            },
        })
    }
}

/// `SessionTranscript` (ISO/IEC 18013-5 §9.1.5.1) as its CBOR encodes it: B.2.6's
/// `[null, null, Handover]` from [`SessionTranscript::of`], or a transcript a Verifier holds
/// ([`SessionTranscript::decode`]).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SessionTranscript(Item);

impl SessionTranscript {
    /// B.2.6.1's `["OpenID4VPHandover", SHA-256(CBOR([clientId, nonce, thumbprint or null,
    /// responseUri]))]` for a redirect, B.2.6.2's `["OpenID4VPDCAPIHandover",
    /// SHA-256(CBOR([origin, nonce, thumbprint or null]))]` over the DC API, after
    /// DeviceEngagementBytes and EReaderKeyBytes, both null.
    ///
    /// # Errors
    ///
    /// ciborium cannot write the handover information.
    pub fn of(handover: &Handover<'_>) -> Result<Self, CborError> {
        let thumbprint = |key: Option<Thumbprint>| {
            key.map_or(Value::Null, |key| Value::Bytes(key.as_bytes().to_vec()))
        };
        let (name, info) = match handover {
            Handover::DcApi {
                origin,
                nonce,
                thumbprint: key,
            } => (
                "OpenID4VPDCAPIHandover",
                vec![
                    Value::Text(origin.to_string()),
                    Value::Text(nonce.to_string()),
                    thumbprint(*key),
                ],
            ),
            Handover::Redirect {
                client_id,
                nonce,
                thumbprint: key,
                response_uri,
            } => (
                "OpenID4VPHandover",
                vec![
                    Value::Text(client_id.to_string()),
                    Value::Text(nonce.to_string()),
                    thumbprint(*key),
                    Value::Text(response_uri.as_str().to_owned()),
                ],
            ),
        };
        let hash = Sha256::digest(cbor::encode(&Value::Array(info))?);
        let encoded = cbor::encode(&Value::Array(vec![
            Value::Null,
            Value::Null,
            Value::Array(vec![
                Value::Text(name.to_owned()),
                Value::Bytes(hash.to_vec()),
            ]),
        ]))?;
        Item::parse(encoded).map(Self)
    }

    /// The transcript a Verifier holds, its CBOR `encoded`: one data item, an array of
    /// DeviceEngagementBytes, EReaderKeyBytes and the Handover (ISO/IEC 18013-5 §9.1.5.1).
    ///
    /// # Errors
    ///
    /// [`TranscriptError::Cbor`] when `encoded` is no single CBOR data item the wallet reads,
    /// [`TranscriptError::Items`] when the item is no array of three.
    pub fn decode(encoded: Vec<u8>) -> Result<Self, TranscriptError> {
        let written = Written::read(&encoded)?;
        match written.content() {
            Content::Array(items) if items.len() == 3 => Ok(Self(Item::from(&written))),
            _ => Err(TranscriptError::Items),
        }
    }

    /// The encoding, as B.2.6's SessionTranscript examples print it.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }

    /// The transcript as a data item DeviceAuthentication holds.
    pub(crate) fn item(&self) -> &Item {
        &self.0
    }

    /// SessionTranscriptBytes: `#6.24(bstr .cbor SessionTranscript)`.
    ///
    /// # Errors
    ///
    /// ciborium cannot write the tagged byte string.
    pub fn tagged_bytes(&self) -> Result<SessionTranscriptBytes, CborError> {
        cbor::encode(&embedded(self.0.as_bytes().to_vec())).map(SessionTranscriptBytes)
    }
}

/// Why bytes are no SessionTranscript (ISO/IEC 18013-5 §9.1.5.1).
#[derive(Debug, thiserror::Error, Explain)]
pub enum TranscriptError {
    /// No single CBOR data item the wallet reads.
    #[error("no CBOR data item the wallet reads")]
    #[explain(id = "transcript.cbor")]
    Cbor(#[from] CborError),
    /// A data item other than an array of three items.
    #[error("the data item is no array of three items")]
    #[explain(id = "transcript.items")]
    Items,
}

/// ISO/IEC 18013-5 §9.1.5.1 SessionTranscriptBytes, `#6.24(bstr .cbor SessionTranscript)`, whose
/// SHA-256 §9.1.3.5 takes as the MAC key's HKDF salt. Only [`SessionTranscript::tagged_bytes`]
/// makes them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionTranscriptBytes(Vec<u8>);

impl SessionTranscriptBytes {
    /// The bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}
