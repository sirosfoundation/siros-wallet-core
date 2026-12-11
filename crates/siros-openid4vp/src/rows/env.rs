//! The wallet's configuration the display reads, and the statements of its own texts.

use std::borrow::Cow;
use std::num::NonZeroU32;

use siros_explain::Explain;
use siros_i18n::{CatalogError, Message, Schemas};
use siros_syntax::{Malformed, Value};

use crate::ids::LocaleTag;
use crate::media::{MediaType, NotMediaType};

/// A text of the wallet's own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Message)]
pub enum WalletText {
    /// The denial action.
    #[message(id = "wallet.deny")]
    Deny,
    /// The confirm action of a request without a transaction.
    #[message(id = "wallet.share")]
    Share,
    /// The empty choice.
    #[message(id = "wallet.none")]
    None,
    /// A card without a name.
    #[message(id = "wallet.credential")]
    Credential,
    /// The title of a request without a transaction.
    #[message(id = "wallet.request_title")]
    RequestTitle,
    /// A claim whose path names no member.
    #[message(id = "wallet.claim")]
    Claim,
    /// A claim's `null` value.
    #[message(id = "wallet.null")]
    Null,
}

/// A value shown alone, a credential's or a request's. A number, a date and a date and time
/// carry a [`Value`] the context's schemas read; the wallet's wording names the format that
/// writes it (`{$value :number}`, `{$value :date}`, `{$value :datetime}`).
#[derive(Debug, Clone, PartialEq, Eq, Message)]
pub enum ClaimText {
    /// A string value, as the credential wrote it.
    #[message(id = "wallet.text")]
    Text {
        /// The string.
        value: String,
    },
    /// A number value: an exact decimal of the schema `decimal`.
    #[message(id = "wallet.number")]
    Number {
        /// The number.
        value: Value,
    },
    /// A date value: a value of the schema `date`, or of one that reads its fields.
    #[message(id = "wallet.date")]
    Date {
        /// The date.
        value: Value,
    },
    /// A date and time value: a value of the schema `date_time`, or of one that reads its
    /// fields.
    #[message(id = "wallet.date_time")]
    DateTime {
        /// The date and time.
        value: Value,
    },
    /// A byte string value, shown by its `length` in bytes (`{$length :integer}`).
    #[message(id = "wallet.bytes")]
    Bytes {
        /// The bytes it holds.
        length: u64,
    },
    /// A label, a title or a name the credential's metadata writes, or a member name standing
    /// in for a label, as written.
    #[message(id = "wallet.label")]
    Label {
        /// The text.
        label: String,
    },
}

/// siros-syntax's `ISO` schema of a claim's number.
const DECIMAL: &str = "decimal";
/// siros-syntax's `ISO` schema of a claim's date.
const DATE: &str = "date";
/// siros-syntax's `ISO` schema of a claim's date and time.
const DATE_TIME: &str = "date_time";

impl ClaimText {
    /// The number `literal` writes, of the schema `decimal` of `schemas`.
    ///
    /// # Errors
    ///
    /// [`ValueError`]: `schemas` define no `decimal`, it refuses `literal`, or the catalog
    /// that holds it breaks a rule of its format.
    pub fn number(schemas: Schemas<'_>, literal: &str) -> Result<Self, ValueError> {
        Ok(Self::Number {
            value: value(schemas, DECIMAL, literal)?,
        })
    }

    /// The date `literal` writes, of the schema `date` of `schemas`.
    ///
    /// # Errors
    ///
    /// [`ValueError`]: `schemas` define no `date`, it refuses `literal`, or the catalog that
    /// holds it breaks a rule of its format.
    pub fn date(schemas: Schemas<'_>, literal: &str) -> Result<Self, ValueError> {
        Ok(Self::Date {
            value: value(schemas, DATE, literal)?,
        })
    }

    /// The date and time `literal` writes, of the schema `date_time` of `schemas`.
    ///
    /// # Errors
    ///
    /// [`ValueError`]: `schemas` define no `date_time`, it refuses `literal`, or the catalog
    /// that holds it breaks a rule of its format.
    pub fn date_time(schemas: Schemas<'_>, literal: &str) -> Result<Self, ValueError> {
        Ok(Self::DateTime {
            value: value(schemas, DATE_TIME, literal)?,
        })
    }
}

/// The value the schema `schema` of `schemas` reads from `literal`.
fn value(schemas: Schemas<'_>, schema: &str, literal: &str) -> Result<Value, ValueError> {
    let read = schemas.named(schema).ok_or_else(|| ValueError::Kind {
        schema: schema.to_owned(),
    })?;
    Ok(read.value(literal)??)
}

/// A literal the schemas read no value of.
#[derive(Clone, PartialEq, Eq, thiserror::Error, Explain)]
pub enum ValueError {
    /// The schemas define no schema of the literal's kind.
    #[error("no schema {schema} is defined")]
    #[explain(id = "value.no_schema")]
    Kind {
        /// The schema.
        schema: String,
    },
    /// The schema refuses the literal.
    #[error(transparent)]
    Malformed(#[from] Malformed),
    /// The catalog that holds the schema breaks a rule of its format.
    #[error(transparent)]
    Catalog(#[from] CatalogError),
}

// A derived `Debug` writes the same compact text, but its `fmt` is `#[inline]`: each caller
// that formats the error would hold a copy.
impl std::fmt::Debug for ValueError {
    #[inline(never)]
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Kind { schema } => f.debug_struct("Kind").field("schema", schema).finish(),
            Self::Malformed(malformed) => write!(f, "Malformed({malformed:?})"),
            Self::Catalog(cause) => write!(f, "Catalog({cause:?})"),
        }
    }
}

/// A boolean's text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Message)]
pub enum BooleanText {
    /// A true boolean.
    #[message(id = "wallet.yes")]
    Yes,
    /// A false boolean.
    #[message(id = "wallet.no")]
    No,
}

/// An image media type (RFC 6838 §4.2.3): the essence of a media type of top-level type `image`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ImageMedia(Cow<'static, str>);

/// A media type that names no image.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Explain)]
pub enum NotImageMedia {
    /// The text is no media type.
    #[error(transparent)]
    Media(#[from] NotMediaType),
    /// The top-level type is another than `image` (RFC 6838 §4.2.3).
    #[error("{media} is no image media type (RFC 6838 §4.2.3)")]
    #[explain(id = "image_media.type")]
    Type {
        /// The media type.
        media: String,
    },
}

impl ImageMedia {
    /// `image/png`.
    pub const PNG: Self = Self(Cow::Borrowed("image/png"));
    /// `image/jpeg` (RFC 2046 §4.2).
    pub const JPEG: Self = Self(Cow::Borrowed("image/jpeg"));
    /// `image/svg+xml` (RFC 6838).
    pub const SVG: Self = Self(Cow::Borrowed("image/svg+xml"));

    /// The image media type of a media type: its essence when its top-level type is `image`.
    ///
    /// # Errors
    ///
    /// [`NotImageMedia::Type`]: the top-level type is another.
    pub fn of(media: &MediaType) -> Result<Self, NotImageMedia> {
        match media.essence().split_once('/') {
            Some(("image", _)) => Ok(Self(Cow::Owned(media.essence().to_owned()))),
            _ => Err(NotImageMedia::Type {
                media: media.essence().to_owned(),
            }),
        }
    }

    /// The image media type a text names.
    ///
    /// # Errors
    ///
    /// [`NotImageMedia`]: the text is no media type, or names no image.
    pub fn parse(text: &str) -> Result<Self, NotImageMedia> {
        Self::of(&MediaType::parse(text)?)
    }

    /// `type/subtype`, lowercased.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// What an icon names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IconReference {
    /// A wallet asset, such as `wallet:card`.
    Asset(Cow<'static, str>),
    /// A card's logo URI.
    Logo(Cow<'static, str>),
}

impl IconReference {
    /// The asset's name or the logo's URI.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::Asset(text) | Self::Logo(text) => text,
        }
    }
}

/// An icon of at least one byte: a wallet asset or a card's logo, with its image media type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Icon {
    /// What it names.
    pub reference: IconReference,
    /// The media type.
    pub media: ImageMedia,
    /// The byte length.
    pub size: NonZeroU32,
}

impl Icon {
    /// The wallet's icon for a card without a logo.
    pub const DEFAULT: Icon = Icon {
        reference: IconReference::Asset(Cow::Borrowed("wallet:card")),
        media: ImageMedia::PNG,
        size: NonZeroU32::MIN.saturating_add(4095),
    };
    /// The wallet's icon for the empty choice.
    pub const NONE: Icon = Icon {
        reference: IconReference::Asset(Cow::Borrowed("wallet:none")),
        media: ImageMedia::PNG,
        size: NonZeroU32::MIN.saturating_add(2047),
    };
}

/// How the platform offers the consent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Choice {
    /// Each slot's default preselected; the user changes one slot at a time.
    First,
    /// One set per selection.
    LetChoose,
}

/// What a consent plan's `multiple` slot preselects. A `multiple` Credential Query takes one
/// credential or more (OpenID4VP 1.0 §6.1), and the wallet's setting picks the default. An
/// optional slot that the first alternative omits preselects nothing, whatever the setting (PaSO
/// Core §7.4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Preselection {
    /// No option in an optional slot. A required slot takes its first option, since the End-User
    /// selects none only where ∅ is present (PaSO Core §7.4.1).
    Nothing,
    /// The slot's first option.
    First,
    /// Each credential's first option, in the slot's order.
    All,
}

/// A wallet configuration that cannot exist.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Explain)]
pub enum EnvError {
    /// The priority list is empty.
    #[error("the wallet's locale priority list is empty")]
    #[explain(id = "env.no_locale")]
    NoLocale,
}

/// The wallet's configuration the display reads: the End-User's language priority list, the
/// icons resolved at issuance, the offer shape and a `multiple` slot's preselection. The
/// `siros_i18n::Context` the wallet passes holds the presentation's wording in its one locale.
///
/// The priority list chooses, as given, among the entries a credential's or a transaction's
/// metadata writes per language: SD-JWT VC §7 and §8.2's display entries, PaSO View §4's Lookup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Env {
    priority: Vec<LocaleTag>,
    icons: Vec<(String, Icon)>,
    choice: Choice,
    preselection: Preselection,
}

impl Env {
    /// The configuration: a non-empty priority list, the icons resolved at issuance by logo URI
    /// and the offer shape. The preselection is [`Preselection::Nothing`], and
    /// [`Self::with_preselection`] sets another policy.
    ///
    /// # Errors
    ///
    /// [`EnvError::NoLocale`] for an empty priority list.
    pub fn new(
        priority: Vec<LocaleTag>,
        icons: Vec<(String, Icon)>,
        choice: Choice,
    ) -> Result<Self, EnvError> {
        if priority.is_empty() {
            return Err(EnvError::NoLocale);
        }
        Ok(Self {
            priority,
            icons,
            choice,
            preselection: Preselection::Nothing,
        })
    }

    /// The configuration with what a `multiple` slot preselects.
    #[must_use]
    pub fn with_preselection(self, preselection: Preselection) -> Self {
        Self {
            preselection,
            ..self
        }
    }

    /// The End-User's priority list, as given.
    #[must_use]
    pub fn priority(&self) -> &[LocaleTag] {
        &self.priority
    }

    /// A resolved image from issuance (such as a card's logo, background image, or verifier logo);
    /// `None` when `uri` is absent, empty, or was not resolved at issuance.
    #[must_use]
    pub fn resolved_icon(&self, uri: Option<&str>) -> Option<&Icon> {
        uri.filter(|uri| !uri.is_empty())
            .and_then(|uri| self.icons.iter().find(|(known, _)| known == uri))
            .map(|(_, icon)| icon)
    }

    /// The card's icon: the logo resolved at issuance, else the wallet's default (Credential
    /// Manager drops an entry without an icon).
    #[must_use]
    pub fn icon(&self, logo: Option<&str>) -> &Icon {
        self.resolved_icon(logo).unwrap_or(&Icon::DEFAULT)
    }

    /// The offer shape.
    #[must_use]
    pub const fn choice(&self) -> Choice {
        self.choice
    }

    /// What a `multiple` slot preselects.
    #[must_use]
    pub const fn preselection(&self) -> Preselection {
        self.preselection
    }
}
