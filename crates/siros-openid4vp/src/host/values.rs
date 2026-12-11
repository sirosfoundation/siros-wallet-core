//! The values the host's modules exchange with the core and the plug-ins: instants and
//! durations, a credential's usability, signatures and presentations.

use std::borrow::Cow;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use siros_explain::Explain;

use crate::json::{Node, quote};
use crate::plugins::members::Item;
use crate::wallet::Credential;

/// Seconds since the Unix epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Timestamp(pub u64);

/// A duration in seconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Seconds(pub u64);

/// The platform's verdict that a credential can still be presented (validity, status), which a
/// presentation requires.
#[derive(Debug, Clone, Copy)]
pub struct Usable<'c>(&'c Credential<'c>);

impl<'c> Usable<'c> {
    /// The verdict for a credential the platform checked now.
    #[must_use]
    pub const fn checked(credential: &'c Credential<'c>) -> Self {
        Self(credential)
    }

    /// The credential.
    #[must_use]
    pub const fn credential(self) -> &'c Credential<'c> {
        self.0
    }
}

/// A signature's bytes as the key made them: R and S for ECDSA (RFC 7518 §3.4, RFC 9053 §2.1).
/// The format places them and reads none of them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signature(Vec<u8>);

impl Signature {
    /// The bytes the key made.
    #[must_use]
    pub const fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    /// The bytes.
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.0
    }
}

/// A presentation in a VP Token (§8.1: "a string or a JSON object"): its JSON text, or a CBOR data
/// item. Only [`Presentation::text`], [`Presentation::object`] and [`Presentation::cbor`] make
/// one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Presentation(Form);

/// A presentation's form as its format made it.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Form {
    /// The JSON text of a string or an object.
    Json(String),
    /// A CBOR data item, which JSON carries as the base64url of its encoding.
    Cbor(Item),
}

/// A presentation's value that is no JSON object.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error, Explain)]
#[explain(id = "presentation.not_presentation")]
#[error("the presentation is no JSON object")]
pub struct NotPresentation;

impl Presentation {
    /// A presentation that is a string: an SD-JWT, a base64url DeviceResponse.
    #[must_use]
    pub fn text(text: &str) -> Self {
        Self(Form::Json(quote(text)))
    }

    /// A presentation that is a JSON object, its text kept as written.
    ///
    /// # Errors
    ///
    /// [`NotPresentation`]: another JSON value, or a text the core's `json` module refuses (a
    /// member named twice included).
    pub fn object(object: &str) -> Result<Self, NotPresentation> {
        match Node::parse(object) {
            Ok(Node::Object(_)) => Ok(Self(Form::Json(object.to_owned()))),
            _ => Err(NotPresentation),
        }
    }

    /// A presentation that is a CBOR data item, such as zkp_req's `ZkpPresentation` (zkp_req
    /// §6.1): "In CBOR, a `ZkpPresentation` is the map itself", and "In JSON, ... the base64url
    /// (without padding) of its CBOR encoding".
    #[must_use]
    pub const fn cbor(item: Item) -> Self {
        Self(Form::Cbor(item))
    }

    /// The JSON text: a string's or an object's as made, a CBOR item's base64url of its encoding
    /// as a string.
    #[must_use]
    pub fn json(&self) -> Cow<'_, str> {
        match &self.0 {
            Form::Json(text) => Cow::Borrowed(text),
            Form::Cbor(item) => Cow::Owned(quote(&URL_SAFE_NO_PAD.encode(item.as_bytes()))),
        }
    }

    /// The CBOR data item of a presentation made as one; `None` for a JSON presentation.
    #[must_use]
    pub const fn item(&self) -> Option<&Item> {
        match &self.0 {
            Form::Cbor(item) => Some(item),
            Form::Json(_) => None,
        }
    }
}
