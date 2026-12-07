//! The PaSO-style display vocabulary every plug-in draws into.
//!
//! Every node is a [`DisplayItem`] carrying a canonical path (`id: Vec<PathStep>`), a resolved
//! `label`, an optional formatted [`DisplayValue`] (`Text` or `Image`), an optional semantic
//! `value_type`, an optional machine [`RawValue`], and recursive child `items` for sections or
//! nested groups. A generic renderer draws any tree; a type-aware renderer locates known nodes by
//! `id` and `value_type`.

mod env;
mod https_url;

use std::borrow::Cow;

use siros_i18n::Text;

use crate::claims::Concrete;
use crate::json::{Node, Number};

pub use env::{
    BooleanText, Choice, ClaimText, Env, EnvError, Icon, IconReference, ImageMedia, NotImageMedia,
    ValueError, WalletText,
};
pub use https_url::{HttpsUrl, NotHttpsUrl};

/// An image a display item shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Image {
    /// An image the matcher holds and verified.
    Embedded(ImageRef),
    /// An https image the matcher could not fetch: phase 2 fetches and verifies it before
    /// answering. The matcher's platform draws no image; the wallet UI draws one once verified.
    Remote(RemoteImage),
}

/// Where the bytes of an image the matcher holds came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImageSource {
    /// A Data URL, of the image's media type.
    Data,
    /// An https URL the bytes were fetched from.
    Url(Box<HttpsUrl>),
}

/// An image's width in pixels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ImageWidth(u32);

impl ImageWidth {
    /// The width of this many pixels.
    #[must_use]
    pub const fn new(pixels: u32) -> Self {
        Self(pixels)
    }

    /// The pixels.
    #[must_use]
    pub const fn get(self) -> u32 {
        self.0
    }
}

/// An image's height in pixels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ImageHeight(u32);

impl ImageHeight {
    /// The height of this many pixels.
    #[must_use]
    pub const fn new(pixels: u32) -> Self {
        Self(pixels)
    }

    /// The pixels.
    #[must_use]
    pub const fn get(self) -> u32 {
        self.0
    }
}

/// An image the matcher holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageRef {
    source: ImageSource,
    media: ImageMedia,
    width: ImageWidth,
    height: ImageHeight,
}

impl ImageRef {
    /// The image of bytes from this source, of this media type and these dimensions.
    #[must_use]
    pub const fn new(
        source: ImageSource,
        media: ImageMedia,
        width: ImageWidth,
        height: ImageHeight,
    ) -> Self {
        Self {
            source,
            media,
            width,
            height,
        }
    }

    /// Where its bytes came from.
    #[must_use]
    pub const fn source(&self) -> &ImageSource {
        &self.source
    }

    /// The media type.
    #[must_use]
    pub const fn media(&self) -> &ImageMedia {
        &self.media
    }

    /// The width.
    #[must_use]
    pub const fn width(&self) -> ImageWidth {
        self.width
    }

    /// The height.
    #[must_use]
    pub const fn height(&self) -> ImageHeight {
        self.height
    }
}

/// Integrity metadata (W3C SRI §3.3.3) as a document wrote it: any text.
#[cfg_attr(
    feature = "sri",
    doc = "[`crate::sri::matches`] reads it through [`crate::sri::Integrity::parse`], and a text the"
)]
#[cfg_attr(
    not(feature = "sri"),
    doc = "`sri::matches`, with the feature `sri`, reads it through `sri::Integrity::parse`, and a text the"
)]
/// parser refuses matches nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SriMetadata(String);

impl SriMetadata {
    /// The metadata as written.
    #[must_use]
    pub const fn written(text: String) -> Self {
        Self(text)
    }

    /// The text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// An https image phase 2 fetches and verifies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteImage {
    url: Box<HttpsUrl>,
    integrity: SriMetadata,
}

impl RemoteImage {
    /// The image at this URL under this metadata.
    #[must_use]
    pub fn new(url: HttpsUrl, integrity: SriMetadata) -> Self {
        Self {
            url: Box::new(url),
            integrity,
        }
    }

    /// The URL.
    #[must_use]
    pub const fn url(&self) -> &HttpsUrl {
        &self.url
    }

    /// Its integrity metadata.
    #[must_use]
    pub const fn integrity(&self) -> &SriMetadata {
        &self.integrity
    }
}

/// A resolved card image (card icon or background image) with optional accessibility alt text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CardImage {
    /// The resolved icon asset or issuance logo.
    pub icon: Icon,
    /// Optional alternative text for accessibility (SD-JWT VC §7.1.1.1 / OpenID4VCI §12.2.4).
    pub alt_text: Option<String>,
}

impl CardImage {
    /// A card image without alt text.
    #[must_use]
    pub const fn new(icon: Icon) -> Self {
        Self {
            icon,
            alt_text: None,
        }
    }

    /// Attaches alternative text to the card image.
    #[must_use]
    pub fn with_alt_text(mut self, alt_text: Option<String>) -> Self {
        self.alt_text = alt_text;
        self
    }
}

/// One step in a [`DisplayItem`]'s canonical path (OpenID4VP §7.1 / PaSO Proof Metadata §3.1).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum PathStep {
    /// An object member name (e.g. `"payee"`, `"name"`, `"amount"`).
    Key(String),
    /// A zero-based array index (e.g. `0` in `["documents", 0]`).
    Index(usize),
}

impl PathStep {
    /// An object member step.
    #[must_use]
    pub fn key(name: impl Into<String>) -> Self {
        Self::Key(name.into())
    }

    /// An array index step.
    #[must_use]
    pub const fn index(position: usize) -> Self {
        Self::Index(position)
    }

    /// Whether this step equals a member name `name`.
    #[must_use]
    pub fn is_key(&self, name: &str) -> bool {
        matches!(self, Self::Key(k) if k == name)
    }
}

impl From<&Concrete<'_>> for PathStep {
    fn from(step: &Concrete<'_>) -> Self {
        match step {
            Concrete::Key(name) => Self::Key(name.as_ref().to_owned()),
            Concrete::Index(index) => Self::Index(index.position()),
        }
    }
}

/// A machine-readable JSON literal carried alongside a formatted [`DisplayItem`] value.
///
/// Numbers are stored as exact integers or RFC 8259 lexical text so [`RawValue`] implements [`Eq`]
/// and preserves exact precision without floating-point formatting crates (`ryu`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RawValue {
    /// JSON `null`.
    Null,
    /// JSON boolean.
    Bool(bool),
    /// Signed 64-bit integer.
    Integer(i64),
    /// Unsigned 64-bit integer.
    Unsigned(u64),
    /// Exact RFC 8259 number literal (decimals, large integers, or exponents).
    Number(String),
    /// JSON string.
    String(String),
    /// JSON array.
    Array(Vec<RawValue>),
    /// JSON object (distinct member names, in insertion order).
    Object(Vec<(String, RawValue)>),
}

impl RawValue {
    /// Converts a JSON [`Number`] into its exact [`RawValue`].
    #[must_use]
    pub fn from_number(number: &Number<'_>) -> Self {
        if let Some(u) = number.as_u64() {
            return Self::Unsigned(u);
        }
        if let Ok(i) = number.text().parse::<i64>() {
            return Self::Integer(i);
        }
        Self::Number(number.text().to_owned())
    }

    /// Converts a parsed JSON [`Node`] into an owned [`RawValue`].
    #[must_use]
    pub fn from_node(node: &Node<'_>) -> Self {
        match node {
            Node::Null => Self::Null,
            Node::Bool(b) => Self::Bool(*b),
            Node::Number(n) => Self::from_number(n),
            Node::String(s) => Self::String(s.as_ref().to_owned()),
            Node::Array(items) => Self::Array(items.iter().map(Self::from_node).collect()),
            Node::Object(object) => Self::Object(
                object
                    .members()
                    .iter()
                    .map(|m| (m.name.as_ref().to_owned(), Self::from_node(&m.value)))
                    .collect(),
            ),
        }
    }
}

/// A [`DisplayItem`]'s formatted value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DisplayValue {
    /// An image, which has no text.
    Image(Image),
    /// Localized text (styled spans under `siros-i18n/styled`, plain text without).
    Text(Text),
}

impl DisplayValue {
    /// The text; an image has none.
    #[must_use]
    pub const fn text(&self) -> Option<&Text> {
        match self {
            Self::Image(_) => None,
            Self::Text(text) => Some(text),
        }
    }
}

/// One identified node in a transaction, credential disclosure, or verifier display tree.
///
/// Generic renderers walk `label`, `value`, and `items` directly; custom renderers inspect `id`,
/// `value_type`, and `raw`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DisplayItem {
    /// Canonical path identifying this item (e.g. `["payee", "name"]`, `["documents", 0]`).
    pub id: Vec<PathStep>,
    /// Localized label for this item or section heading.
    pub label: Text,
    /// Formatted display value; `None` for label-only statements or section/group containers.
    pub value: Option<DisplayValue>,
    /// Semantic value type identifier (e.g. `"iso_currency_amount"`, `"iso_date"`, `"boolean"`,
    /// `"url"`, `"image"`, `"label_only"`).
    pub value_type: Option<Cow<'static, str>>,
    /// Machine-readable literal when typed (e.g. `"49.99 EUR"`, `"2026-12-02"`, `true`, `1`).
    pub raw: Option<RawValue>,
    /// Child items when this node is a section or nested group; empty for leaf items.
    pub items: Vec<DisplayItem>,
}

impl DisplayItem {
    /// A leaf item with a label and a formatted value.
    #[must_use]
    pub const fn leaf(id: Vec<PathStep>, label: Text, value: DisplayValue) -> Self {
        Self {
            id,
            label,
            value: Some(value),
            value_type: None,
            raw: None,
            items: Vec::new(),
        }
    }

    /// A label-only item (no associated value and no children).
    #[must_use]
    pub const fn label_only(id: Vec<PathStep>, label: Text) -> Self {
        Self {
            id,
            label,
            value: None,
            value_type: None,
            raw: None,
            items: Vec::new(),
        }
    }

    /// A section or nested group holding child items.
    #[must_use]
    pub const fn group(id: Vec<PathStep>, label: Text, items: Vec<DisplayItem>) -> Self {
        Self {
            id,
            label,
            value: None,
            value_type: None,
            raw: None,
            items,
        }
    }

    /// Attaches a semantic `value_type` identifier.
    #[must_use]
    pub fn with_type(mut self, value_type: impl Into<Cow<'static, str>>) -> Self {
        self.value_type = Some(value_type.into());
        self
    }

    /// Attaches a machine-readable [`RawValue`].
    #[must_use]
    pub fn with_raw(mut self, raw: RawValue) -> Self {
        self.raw = Some(raw);
        self
    }

    /// Whether this item's `id` equals the sequence of object member keys `keys`.
    #[must_use]
    pub fn matches_keys(&self, keys: &[&str]) -> bool {
        self.id.len() == keys.len() && self.id.iter().zip(keys).all(|(step, key)| step.is_key(key))
    }

    /// Finds the last item matching `keys` (depth-first search across a slice of items), matching
    /// PaSO's last-row rule for payment headers.
    #[must_use]
    pub fn find_by_keys<'a>(items: &'a [DisplayItem], keys: &[&str]) -> Option<&'a DisplayItem> {
        let mut found = None;
        for item in items {
            if item.matches_keys(keys) {
                found = Some(item);
            }
            if let Some(child) = Self::find_by_keys(&item.items, keys) {
                found = Some(child);
            }
        }
        found
    }
}
