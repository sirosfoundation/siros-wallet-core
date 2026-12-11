//! The display vocabulary every plug-in draws into. Each node is a [`DisplayItem`]: its id, its
//! label, its value, and the items of a group. Every text is a [`Text`] a `siros_i18n::Context`
//! resolved. A generic renderer draws any tree. A renderer that knows a type finds its items by
//! `id` and `value_type`.

mod colour;
mod env;
mod https_url;

use siros_i18n::Text;

use crate::claims::ConcretePath;
use crate::json::Number;

pub use colour::{Colour, NotColour};
pub use env::{
    BooleanText, Choice, ClaimText, Env, EnvError, Icon, IconReference, ImageMedia, NotImageMedia,
    Preselection, ValueError, WalletText,
};
pub use https_url::{HttpsUrl, NotHttpsUrl};

/// An image a display item shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Image {
    /// An image the matcher holds and verified.
    Embedded(ImageRef),
    /// An https image the matcher could not fetch: phase 2 fetches and verifies it before
    /// answering. The matcher's platform draws no image, and the wallet UI draws a placeholder.
    Remote(RemoteImage),
}

/// Where the bytes of an image the matcher holds came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImageSource {
    /// A Data URL's decoded bytes (RFC 2397), of the image's media type.
    Data(Box<[u8]>),
    /// The https URL that the host fetched the bytes from, and the integrity metadata they
    /// matched (PaSO View §3). The host holds the bytes.
    Url(RemoteImage),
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

/// An https image and its integrity metadata (W3C SRI).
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

/// A card's image and the text that stands for it (OpenID4VCI 1.0 §12.2.4 `alt_text`; SD-JWT VC
/// §8.1.1.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CardImage {
    /// The image resolved at issuance, or the wallet's icon.
    pub icon: Icon,
    /// The alternative text, read as a label through [`crate::text::DisplayText`].
    pub alt_text: Option<String>,
}

impl CardImage {
    /// An image without alternative text.
    #[must_use]
    pub const fn new(icon: Icon) -> Self {
        Self {
            icon,
            alt_text: None,
        }
    }
}

/// An RFC 8259 §6 number. Only [`NumberLiteral::of`], from a parsed JSON number, makes one.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct NumberLiteral(String);

impl NumberLiteral {
    /// The text `number` was parsed from.
    #[must_use]
    pub fn of(number: &Number<'_>) -> Self {
        Self(number.text().to_owned())
    }

    /// The literal.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A typed item's value as its `value_type` reads it, for a renderer that reads it as data. A
/// template's value is its interpolation, and a URL's its ASCII form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RawValue {
    /// `null`.
    Null,
    /// `true` or `false`.
    Bool(bool),
    /// A number as written.
    Number(NumberLiteral),
    /// A string.
    String(String),
}

impl RawValue {
    /// The number as written.
    #[must_use]
    pub fn from_number(number: &Number<'_>) -> Self {
        Self::Number(NumberLiteral::of(number))
    }
}

/// A [`DisplayItem`]'s value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DisplayValue {
    /// An image, which has no text.
    Image(Image),
    /// A text: styled spans under `siros-i18n/styled`, plain text without.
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

/// One node of what a credential, a transaction or a Verifier shows. A leaf holds a value. A
/// group holds items. An item with neither shows its label alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DisplayItem {
    /// The concrete path (OpenID4VP 1.0 §7.1) of the element the item shows in the credential's
    /// values or the transaction's payload. A profile names the path of an item it adds.
    pub id: ConcretePath<'static>,
    /// The label, or a section's heading.
    pub label: Text,
    /// The value.
    pub value: Option<DisplayValue>,
    /// The kind of value: the claims kit writes `boolean`, `null`, `number`, `bytes`, `iso_date`
    /// or `iso_date_time`; a profile writes its own. An item without a value shows its label
    /// alone, whatever its type (PaSO Generic §3.1 rule 4).
    pub value_type: Option<&'static str>,
    /// The value as its `value_type` reads it.
    pub raw: Option<RawValue>,
    /// The items of a group, in the order they show.
    pub items: Vec<DisplayItem>,
}

impl DisplayItem {
    /// An item showing a value.
    #[must_use]
    pub const fn leaf(id: ConcretePath<'static>, label: Text, value: DisplayValue) -> Self {
        Self {
            id,
            label,
            value: Some(value),
            value_type: None,
            raw: None,
            items: Vec::new(),
        }
    }

    /// An item showing its label alone.
    #[must_use]
    pub const fn label_only(id: ConcretePath<'static>, label: Text) -> Self {
        Self::group(id, label, Vec::new())
    }

    /// A group of items under a heading.
    #[must_use]
    pub const fn group(id: ConcretePath<'static>, label: Text, items: Vec<Self>) -> Self {
        Self {
            id,
            label,
            value: None,
            value_type: None,
            raw: None,
            items,
        }
    }

    /// The item with its kind of value.
    #[must_use]
    pub fn with_type(self, value_type: &'static str) -> Self {
        Self {
            value_type: Some(value_type),
            ..self
        }
    }

    /// The item with its raw value.
    #[must_use]
    pub fn with_raw(self, raw: RawValue) -> Self {
        Self {
            raw: Some(raw),
            ..self
        }
    }

    /// The value's text; an image and an absent value have none.
    #[must_use]
    pub fn text(&self) -> Option<&Text> {
        self.value.as_ref().and_then(DisplayValue::text)
    }
}
