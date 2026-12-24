// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
//! Layout v2: magic including version, little-endian u32 index size and total size,
//! a compact JSON index, then pooled blobs. Every span is relative to the pool.
//! Only the index and matching groups' spans are read by Credential Manager.

use serde::{Deserialize, Serialize};

use crate::Format;

pub(crate) const MAGIC: [u8; 4] = *b"SPK\x02";
pub(crate) const HEADER: usize = 12;
// android-credman Host::credentials uses this same upper bound.
pub(crate) const MAX_BYTES: usize = 8 * 1024 * 1024;
pub(crate) const MAX_INDEX: usize = 1024 * 1024;
pub(crate) const MAX_LABEL: usize = 512;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub(crate) struct Span(pub u32, pub u32);

// A fallback title can reuse an existing type string in the index.
#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(from = "Span", into = "Span")]
pub(crate) enum Label {
    Text(Span),
    Type(u32),
}

// Every stored label is nonempty. Zero length therefore encodes a type ID.
impl From<Span> for Label {
    fn from(span: Span) -> Self {
        match span {
            Span(id, 0) => Self::Type(id),
            other => Self::Text(other),
        }
    }
}

impl From<Label> for Span {
    fn from(label: Label) -> Self {
        match label {
            Label::Type(id) => Self(id, 0),
            Label::Text(span) => span,
        }
    }
}

#[cfg(feature = "android")]
impl Label {
    pub fn span(self) -> Option<Span> {
        match self {
            Self::Text(span) => Some(span),
            Self::Type(_) => None,
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Row {
    pub format: Format,
    pub types: Vec<u32>,
    pub title: Label,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub shape: Option<Shape>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<(String, Option<String>)>,
    pub issuer: Option<Label>,
    pub icon: Span,
    pub references: Span,
}

/// Available DCQL paths and installed proof circuits for one card. Never claim values.
#[derive(Clone, Debug, Hash, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Shape {
    /// Whether this credential also has an ordinary presentation form.
    pub ordinary: bool,
    /// One record per usable installed circuit. Never combine records.
    pub systems: Vec<ProofSystem>,
}

/// Precomputed from the catalogue at registration (zkp_req §1.3).
#[derive(Clone, Debug, Hash, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
pub struct ProofSystem {
    /// Circuit identifier.
    pub id: String,
    /// Compatible proof backends.
    pub backends: Vec<String>,
    /// Alternative complete combinations of function identifiers.
    pub options: Vec<Vec<String>>,
    /// Pseudonym parameter required by this circuit, if applicable.
    pub prf: Option<String>,
}

/// Static text resolved from the wallet’s localized catalogue at registration.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PickerLabels {
    /// Localized proof card title.
    pub title: String,
    /// Row label for a service-specific pseudonym.
    pub pseudonym: String,
    /// Row label for an age check.
    pub age: String,
    /// Localized invitation to review an ambiguous or unnamed disclosure.
    pub review: String,
}

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Index {
    pub types: Vec<String>,
    pub rows: Vec<Row>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub labels: Option<PickerLabels>,
}

pub(crate) fn safe_text(text: &str) -> bool {
    !text.trim().is_empty() && !text.chars().any(|c| {
        c.is_control() || matches!(c, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
    })
}
