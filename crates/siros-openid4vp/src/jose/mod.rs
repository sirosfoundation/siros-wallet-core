//! JOSE as requests carry it: a JWS in compact and JSON serialization (RFC 7515 §7), under
//! `request-decryption` a compact JWE Request Object (RFC 7516 §7.1), and under `resolve` the JWT
//! claims a recipient checks (RFC 7519 §4.1) and the public JWK a signature verifies under. JSON parses
//! through the core's [`json`](crate::json) module, which refuses a repeated member name at every
//! level; base64url decodes through the `base64` crate, without padding.

#[cfg(feature = "resolve")]
mod key;
mod names;
mod parts;
#[cfg(feature = "resolve")]
mod time;

use std::borrow::Cow;

use siros_explain::Explain;

use crate::ids::KeyId;
use crate::json::{JsonError, Node, Object};
use crate::names::NameIndex;
#[cfg(feature = "request-decryption")]
use crate::request::{ContentEncryption, KeyAgreement};
pub(crate) use parts::segments;
use parts::{decode, object, utf8};

#[cfg(feature = "resolve")]
pub use key::{NotPublicJwk, PublicJwk, VerificationKey};
pub use names::{JweAlgorithms, JwsAlgorithm, JwsAlgorithms};
#[cfg(feature = "resolve")]
pub use time::{NumericDate, Skew, SkewTooLarge, TimeError, Validity};

/// Why a JWS does not parse (U10, U16).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Explain)]
pub enum JwsError {
    /// Not three parts, or a JWS JSON Serialization without its members (RFC 7515 §7).
    #[error("the JWS does not have the structure of its serialization")]
    #[explain(id = "jws.structure")]
    Structure,
    /// A part is no base64url without padding.
    #[error("a JWS part is no base64url without padding")]
    #[explain(id = "jws.base64")]
    Base64,
    /// A header, the payload or the JSON Serialization is no JSON object with unique member
    /// names at every level, or no UTF-8.
    #[error("{0}")]
    #[explain(id = "jws.json")]
    Json(#[source] JsonError),
    /// `alg` absent, no JOSE name, or `none` (RFC 8725 §3.2).
    #[error("alg {alg:?}: no signature algorithm")]
    #[explain(id = "jws.algorithm")]
    Algorithm {
        /// The `alg`, when the header names one.
        alg: Option<String>,
    },
    /// `typ` or `kid` is no string (RFC 7515 §4.1.4, §4.1.9).
    #[error("the protected header's {member} is no string")]
    #[explain(id = "jws.member")]
    Member {
        /// The member's name.
        member: &'static str,
    },
    /// `crit` empty, outside the protected header, or naming a header the wallet does not
    /// process (RFC 7515 §4.1.11; U16).
    #[error("crit {header}: the wallet does not process it")]
    #[explain(id = "jws.critical")]
    Critical {
        /// The header's name.
        header: String,
    },
    /// A name in both a signature's protected and unprotected header (RFC 7515 §7.2.1).
    #[error("the protected and unprotected headers both name {header}")]
    #[explain(id = "jws.header_twice")]
    HeaderTwice {
        /// The header's name.
        header: String,
    },
    /// A JWS JSON Serialization carries more than [`MAX_SIGNATURES`] signatures.
    #[error("the JWS carries more than {} signatures", MAX_SIGNATURES)]
    #[explain(id = "jws.signatures")]
    Signatures,
    /// A part is longer than [`MAX_PART`] characters.
    #[error("a JWS part is longer than {} characters", MAX_PART)]
    #[explain(id = "jws.too_long")]
    TooLong,
}

/// The most signatures a JWS JSON Serialization carries. RFC 7515 §7.2.1 sets no bound; this is
/// the wallet's.
///
/// - OpenID4VP 1.0 §5.9.3 defines five Client Identifier Prefixes that sign a request.
/// - Each signature keeps its own signing input, a copy of the payload (RFC 7515 §5.1 step 8).
/// - Each signature asks the host for one trust evaluation.
///
/// The signing inputs then take 16 times the payload at most.
pub const MAX_SIGNATURES: usize = 16;

/// The longest base64url part of a JWS the wallet decodes: 1 MiB, as encoded. RFC 7515 sets no
/// bound; this is the wallet's. The matcher runs in the platform's process, where an exhausted
/// heap traps, and a trap reads as no matching credential.
///
/// PaSO View §3 admits an inline image of 512 KiB as encoded. A transaction data entry encodes it
/// again (§5.1), and the payload part a third time: 524,288 bytes grow to about 932,068.
pub const MAX_PART: usize = 1 << 20;

/// A JWS part's octets, refused unread past [`MAX_PART`].
fn part(encoded: &str) -> Result<Vec<u8>, JwsError> {
    if encoded.len() > MAX_PART {
        return Err(JwsError::TooLong);
    }
    decode(encoded).map_err(|_| JwsError::Base64)
}

impl From<JsonError> for JwsError {
    fn from(cause: JsonError) -> Self {
        Self::Json(cause)
    }
}

/// A signature's octets; their length is the `alg`'s, which the verifying module checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JwsSignature(Vec<u8>);

impl JwsSignature {
    /// The octets.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// A protected header's `alg` (RFC 7515 §4.1.1): a JOSE name other than `none`. Only the header's
/// parse makes one.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct HeaderAlgorithm(String);

impl HeaderAlgorithm {
    /// The name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A protected header's `typ` as received (RFC 7515 §4.1.9). Only the header's parse makes one.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct HeaderType(String);

impl HeaderType {
    /// The text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A protected header (RFC 7515 §4): `alg` read as a name, `typ` and `kid` read, `crit` refused,
/// every member kept for the prefix plug-in, which reads its own (the certificate chain). Which
/// algorithms verify is the verifying module's statement (`Haip::verifies`, A7).
#[derive(Debug, Clone)]
pub struct ProtectedHeader {
    alg: HeaderAlgorithm,
    typ: Option<HeaderType>,
    kid: Option<KeyId<'static>>,
    members: Object<'static>,
}

impl ProtectedHeader {
    /// The header of a decoded protected header part.
    fn parse(part: &[u8]) -> Result<Self, JwsError> {
        let members = object(&utf8(part)?)?;
        let alg = match members.get("alg") {
            Some(Node::String(alg)) if alg != "none" && crate::request::jose_name(alg) => {
                HeaderAlgorithm(alg.to_string())
            }
            other => {
                return Err(JwsError::Algorithm {
                    alg: other.map(Node::written_compact),
                });
            }
        };
        critical(&members)?;
        let member = |name: &'static str| match members.get(name) {
            None => Ok(None),
            Some(Node::String(text)) => Ok(Some(text.to_string())),
            Some(_) => Err(JwsError::Member { member: name }),
        };
        let typ = member("typ")?.map(HeaderType);
        let kid = member("kid")?.map(KeyId::new);
        Ok(Self {
            alg,
            typ,
            kid,
            members,
        })
    }

    /// `alg`, a JOSE name other than `none`.
    #[must_use]
    pub const fn alg(&self) -> &HeaderAlgorithm {
        &self.alg
    }

    /// `typ` as received.
    #[must_use]
    pub const fn typ(&self) -> Option<&HeaderType> {
        self.typ.as_ref()
    }

    /// Whether `typ` names the media type `application/<subtype>` ([`typ_names`]).
    #[must_use]
    pub fn typ_is(&self, subtype: &str) -> bool {
        self.typ
            .as_ref()
            .is_some_and(|typ| typ_names(typ.as_str(), subtype))
    }

    /// `kid`, a case-sensitive string.
    #[must_use]
    pub const fn kid(&self) -> Option<&KeyId<'static>> {
        self.kid.as_ref()
    }

    /// A member as received.
    #[must_use]
    pub fn member(&self, name: &str) -> Option<&Node<'static>> {
        self.members.get(name)
    }
}

/// RFC 7515 §4.1.11: `crit` lists the extensions a recipient must process. The wallet processes
/// none, so a `crit` it finds is refused, an empty one too.
fn critical(members: &Object<'_>) -> Result<(), JwsError> {
    members.get("crit").map_or(Ok(()), |crit| {
        let first = crit
            .as_array()
            .and_then(|names| names.first())
            .map_or_else(|| crit.written_compact(), Node::written_compact);
        Err(JwsError::Critical { header: first })
    })
}

/// A JWS in compact serialization (RFC 7515 §7.1): its text, its protected header, its payload
/// decoded to UTF-8, its signing input and its signature.
#[derive(Debug, Clone)]
pub struct CompactJws<'t> {
    text: Cow<'t, str>,
    header: ProtectedHeader,
    payload: String,
    signing_input: String,
    signature: JwsSignature,
}

impl<'t> CompactJws<'t> {
    /// Splits the three parts, decodes them and parses the header; refused per [`JwsError`].
    /// The payload's JSON is read by the envelope.
    ///
    /// # Errors
    ///
    /// The text breaks a rule of [`JwsError`].
    pub fn parse(text: impl Into<Cow<'t, str>>) -> Result<Self, JwsError> {
        let text = text.into();
        let [header_part, payload_part, signature] = segments(&text).ok_or(JwsError::Structure)?;
        let header = ProtectedHeader::parse(&part(header_part)?)?;
        let payload = utf8(&part(payload_part)?)?.into_owned();
        let signature = JwsSignature(part(signature)?);
        Ok(Self {
            header,
            payload,
            signing_input: format!("{header_part}.{payload_part}"),
            signature,
            text,
        })
    }

    /// The text as received.
    #[must_use]
    pub fn text(&self) -> &str {
        &self.text
    }

    /// The protected header.
    #[must_use]
    pub const fn header(&self) -> &ProtectedHeader {
        &self.header
    }

    /// The payload, UTF-8.
    #[must_use]
    pub fn payload(&self) -> &str {
        &self.payload
    }

    /// The one signature.
    #[must_use]
    pub fn signed(&self) -> Signed<'_> {
        Signed {
            header: &self.header,
            unprotected: None,
            signing_input: self.signing_input.as_bytes(),
            signature: &self.signature,
        }
    }
}

/// A JWS in JSON serialization, general or flattened (RFC 7515 §7.2): the text as received, the
/// payload decoded, each signature with its headers: one or more, the first apart.
#[derive(Debug, Clone)]
pub struct JsonJws<'t> {
    text: Cow<'t, str>,
    payload: String,
    first: JsonSignature,
    rest: Vec<JsonSignature>,
}

/// One signature of a JWS JSON Serialization: its protected header, its unprotected header
/// (names disjoint from the protected one's), its signing input, its signature.
#[derive(Debug, Clone)]
pub struct JsonSignature {
    header: ProtectedHeader,
    unprotected: Option<Object<'static>>,
    signing_input: String,
    signature: JwsSignature,
}

impl JsonSignature {
    /// One signature object (or the flattened serialization's members) over the payload part.
    fn parse(members: &Object<'_>, payload: &str) -> Result<Self, JwsError> {
        let protected = members
            .get("protected")
            .and_then(Node::as_str)
            .ok_or(JwsError::Structure)?;
        let header = ProtectedHeader::parse(&part(protected)?)?;
        let unprotected = match members.get("header") {
            None => None,
            Some(Node::Object(unprotected)) => Some(unprotected.clone().into_owned()),
            Some(_) => return Err(JwsError::Structure),
        };
        if let Some(unprotected) = &unprotected {
            if unprotected.get("crit").is_some() {
                return Err(JwsError::Critical {
                    header: "crit".to_owned(),
                });
            }
            let protected_names = NameIndex::new(header.members.names().enumerate());
            if let Some(name) = unprotected
                .names()
                .find(|name| protected_names.position(name).is_some())
            {
                return Err(JwsError::HeaderTwice {
                    header: name.to_owned(),
                });
            }
        }
        let signature = members
            .get("signature")
            .and_then(Node::as_str)
            .ok_or(JwsError::Structure)?;
        Ok(Self {
            header,
            unprotected,
            signing_input: format!("{protected}.{payload}"),
            signature: JwsSignature(part(signature)?),
        })
    }

    fn signed(&self) -> Signed<'_> {
        Signed {
            header: &self.header,
            unprotected: self.unprotected.as_ref(),
            signing_input: self.signing_input.as_bytes(),
            signature: &self.signature,
        }
    }
}

impl<'t> JsonJws<'t> {
    /// Parses the serialization; refused per [`JwsError`], an empty `signatures` array included
    /// (RFC 7515 §7.2.1).
    ///
    /// # Errors
    ///
    /// The text breaks a rule of [`JwsError`].
    pub fn parse(text: impl Into<Cow<'t, str>>) -> Result<Self, JwsError> {
        let text = text.into();
        let Node::Object(members) = Node::parse(&text)? else {
            return Err(JwsError::Structure);
        };
        let payload_part = members
            .get("payload")
            .and_then(Node::as_str)
            .ok_or(JwsError::Structure)?;
        let payload = utf8(&part(payload_part)?)?.into_owned();
        let mut signatures = match members.get("signatures") {
            Some(Node::Array(items)) if items.len() > MAX_SIGNATURES => {
                return Err(JwsError::Signatures);
            }
            Some(Node::Array(items)) => items
                .iter()
                .map(|item| match item {
                    Node::Object(signature) => JsonSignature::parse(signature, payload_part),
                    _ => Err(JwsError::Structure),
                })
                .collect::<Result<Vec<_>, _>>()?,
            Some(_) => return Err(JwsError::Structure),
            None => vec![JsonSignature::parse(&members, payload_part)?],
        }
        .into_iter();
        let first = signatures.next().ok_or(JwsError::Structure)?;
        let rest = signatures.collect();
        Ok(Self {
            text,
            payload,
            first,
            rest,
        })
    }

    /// The text as received.
    #[must_use]
    pub fn text(&self) -> &str {
        &self.text
    }

    /// The payload, UTF-8.
    #[must_use]
    pub fn payload(&self) -> &str {
        &self.payload
    }

    /// Each signature with its unprotected header, in the order received: one or more.
    pub fn signatures(&self) -> impl Iterator<Item = Signed<'_>> {
        std::iter::once(self.first()).chain(self.rest())
    }

    /// The first signature.
    #[must_use]
    pub fn first(&self) -> Signed<'_> {
        self.first.signed()
    }

    /// The signatures after the first, in the order received.
    pub fn rest(&self) -> impl Iterator<Item = Signed<'_>> {
        self.rest.iter().map(JsonSignature::signed)
    }
}

/// A signature to verify, as the JWS holds it: its protected header, its unprotected header (a
/// JWS JSON Serialization's), its signing input (RFC 7515 §5.1 step 8) and its bytes. Only the
/// JWS it belongs to makes one, so the signing input is that header's and that payload's.
#[derive(Debug, Clone, Copy)]
pub struct Signed<'s> {
    header: &'s ProtectedHeader,
    unprotected: Option<&'s Object<'static>>,
    signing_input: &'s [u8],
    signature: &'s JwsSignature,
}

impl<'s> Signed<'s> {
    /// The protected header.
    #[must_use]
    pub const fn header(&self) -> &'s ProtectedHeader {
        self.header
    }

    /// The unprotected header; `None` for a compact JWS, and for a JSON one without it.
    #[must_use]
    pub const fn unprotected(&self) -> Option<&'s Object<'static>> {
        self.unprotected
    }

    /// ASCII(BASE64URL(protected header) || '.' || BASE64URL(payload)).
    #[must_use]
    pub const fn signing_input(&self) -> &'s [u8] {
        self.signing_input
    }

    /// The signature.
    #[must_use]
    pub const fn signature(&self) -> &'s JwsSignature {
        self.signature
    }
}

/// Why a JWE Request Object does not parse (U11).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Explain)]
pub enum JweError {
    /// Not five parts (RFC 7516 §7.1).
    #[error("the JWE does not have five parts")]
    #[explain(id = "jwe.structure")]
    Structure,
    /// A part is no base64url without padding.
    #[error("a JWE part is no base64url without padding")]
    #[explain(id = "jwe.base64")]
    Base64,
    /// The protected header is no JSON object with unique member names at every level.
    #[error("{0}")]
    #[explain(id = "jwe.json")]
    Json(#[source] JsonError),
    /// `alg` absent or none the decrypting module states (`RequestDecryption::decrypts`; RFC
    /// 8725 §3.1).
    #[error("alg {alg:?}: none the wallet decrypts")]
    #[explain(id = "jwe.algorithm")]
    Algorithm {
        /// The `alg`, when the header names one.
        alg: Option<String>,
    },
    /// `enc` absent or none the decrypting module states.
    #[error("enc {enc:?}: none the wallet decrypts")]
    #[explain(id = "jwe.encryption")]
    Encryption {
        /// The `enc`, when the header names one.
        enc: Option<String>,
    },
    /// `crit` naming a header the wallet does not process (RFC 7516 §4.1.13).
    #[error("crit {header}: the wallet does not process it")]
    #[explain(id = "jwe.critical")]
    Critical {
        /// The header's name.
        header: String,
    },
}

/// A compact JWE Request Object (RFC 7516 §7.1): five base64url parts, its protected header read,
/// with an `alg` and an `enc` the decrypting module states (`RequestDecryption::decrypts`; RFC
/// 8725 §3.1). `RequestDecryption::decrypt` decrypts it (feature `request-decryption`).
#[cfg(feature = "request-decryption")]
#[derive(Debug, Clone)]
pub struct CompactJwe<'t> {
    text: &'t str,
    header: Object<'static>,
}

#[cfg(feature = "request-decryption")]
impl<'t> CompactJwe<'t> {
    /// The JWE, refused per [`JweError`].
    ///
    /// # Errors
    ///
    /// The text breaks a rule of [`JweError`].
    pub fn parse(text: &'t str, accepted: &JweAlgorithms) -> Result<Self, JweError> {
        let parts: [&str; 5] = segments(text).ok_or(JweError::Structure)?;
        let [header, ..] = parts;
        let header = decode(header).map_err(|_| JweError::Base64)?;
        if parts.iter().any(|part| decode(part).is_err()) {
            return Err(JweError::Base64);
        }
        let header = utf8(&header)
            .and_then(|text| object(&text))
            .map_err(JweError::Json)?;
        match header.get("alg") {
            Some(Node::String(alg))
                if KeyAgreement::new(alg).is_some_and(|alg| accepted.agreement(alg)) => {}
            other => {
                return Err(JweError::Algorithm {
                    alg: other.map(Node::written_compact),
                });
            }
        }
        match header.get("enc") {
            Some(Node::String(enc))
                if ContentEncryption::new(enc).is_some_and(|enc| accepted.encryption(enc)) => {}
            other => {
                return Err(JweError::Encryption {
                    enc: other.map(Node::written_compact),
                });
            }
        }
        match header.get("crit") {
            Some(crit) => Err(JweError::Critical {
                header: crit.written_compact(),
            }),
            None => Ok(Self { text, header }),
        }
    }

    /// The text as received.
    #[must_use]
    pub const fn as_str(&self) -> &'t str {
        self.text
    }

    /// The protected header.
    #[must_use]
    pub const fn header(&self) -> &Object<'static> {
        &self.header
    }
}

/// Whether the `typ` header value `typ` names the media type `application/<subtype>`. RFC 7515
/// §4.1.9: a value that holds no `/` takes the prefix `application/`, and media type names compare
/// case-insensitively.
#[must_use]
pub fn typ_names(typ: &str, subtype: &str) -> bool {
    let bare = match typ.split_once('/') {
        None => Some(typ),
        Some((kind, rest)) => kind.eq_ignore_ascii_case("application").then_some(rest),
    };
    bare.is_some_and(|bare| bare.eq_ignore_ascii_case(subtype))
}

/// An Unsecured JWS in compact serialization (RFC 7515 Appendix A.5; RFC 7519 §6): its
/// protected header's `typ`, and its payload decoded to UTF-8. Only [`unsecured`] makes one.
#[cfg(feature = "uri")]
#[derive(Debug, Clone)]
pub(crate) struct Unsecured {
    /// `typ` as received.
    pub(crate) typ: Option<String>,
    /// The payload, UTF-8.
    pub(crate) payload: String,
}

/// The Unsecured JWS `text`: three parts, the header's `alg` exactly `none`, and an empty
/// signature, the empty octet sequence (RFC 7519 §6.1). `crit` is refused as in a signed header
/// (RFC 7515 §4.1.11), and `typ` is kept for U12.
///
/// # Errors
///
/// [`JwsError`]: the text breaks the serialization, the header names another `alg`, or its
/// signature part is not empty.
#[cfg(feature = "uri")]
pub(crate) fn unsecured(text: &str) -> Result<Unsecured, JwsError> {
    let [header_part, payload_part, signature] = segments(text).ok_or(JwsError::Structure)?;
    if !signature.is_empty() {
        return Err(JwsError::Structure);
    }
    let members = object(&utf8(&part(header_part)?)?)?;
    match members.get("alg") {
        Some(Node::String(alg)) if alg == "none" => {}
        other => {
            return Err(JwsError::Algorithm {
                alg: other.map(Node::written_compact),
            });
        }
    }
    critical(&members)?;
    let typ = match members.get("typ") {
        None => None,
        Some(Node::String(typ)) => Some(typ.to_string()),
        Some(_) => return Err(JwsError::Member { member: "typ" }),
    };
    let payload = utf8(&part(payload_part)?)?.into_owned();
    Ok(Unsecured { typ, payload })
}

/// The payload of a compact serialization's three parts, decoded to UTF-8 whatever the rest
/// holds: what a refused JWS still names (reading 3).
#[must_use]
pub fn payload_text(text: &str) -> Option<String> {
    let [_, payload, _] = segments(text)?;
    String::from_utf8(part(payload).ok()?).ok()
}
