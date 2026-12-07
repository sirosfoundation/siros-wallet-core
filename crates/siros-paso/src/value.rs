//! PaSO View §3's value types, and a written value of a kind other than an image parsed into the
//! value it shows ([`Parsed`]): a date, a time, a date and time, a currency and an amount as
//! values of [`SCHEMAS`]' schemas, a boolean and a frequency as what they state, a
//! `mini_markdown` text as written, every other kind as its text. Shown alone, a value resolves
//! through the statement that carries it, a `mini_markdown` text through its spans
//! ([`Parsed::shown`]).

use std::borrow::Cow;
use std::fmt;

use siros_explain::Explain;
use siros_i18n::{CatalogError, Message, Named, Schemas, Text};
use siros_openid4vp::json::Node;
use siros_openid4vp::refusal::ReprItem;
use siros_openid4vp::rows::{BooleanText, ClaimText, HttpsUrl, RawValue};
use siros_syntax::Value;

use crate::frequency::Frequency;

use crate::markdown;

/// A value kind (PaSO View §3 value types).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ValueKind {
    /// An image.
    Image,
    /// A kind other than an image.
    Formatted(FormattedKind),
}

impl ValueKind {
    /// The kind's name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Image => "image",
            Self::Formatted(kind) => kind.as_str(),
        }
    }

    /// The normative PaSO View §3 `value_type` wire string; `None` for plain text.
    #[must_use]
    pub const fn wire_name(self) -> Option<&'static str> {
        match self {
            Self::Image => Some("image"),
            Self::Formatted(kind) => kind.wire_name(),
        }
    }
}

/// A value kind other than an image.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FormattedKind {
    /// Plain text.
    Text,
    /// A JSON boolean.
    Boolean,
    /// An ISO 20022 frequency code.
    Frequency,
    /// An ISO 8601 calendar date.
    Date,
    /// An ISO 8601 time.
    Time,
    /// An ISO 8601 date and time.
    DateTime,
    /// An ISO 4217 currency code.
    Currency,
    /// An amount and its ISO 4217 currency.
    CurrencyAmount,
    /// `mini_markdown` text.
    MiniMarkdown,
    /// An https URL.
    Url,
}

impl fmt::Display for FormattedKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FormattedKind {
    /// The kind's name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Text => "text",
            Self::Boolean => "boolean",
            Self::Frequency => "frequency",
            Self::Date => "date",
            Self::Time => "time",
            Self::DateTime => "date_time",
            Self::Currency => "currency",
            Self::CurrencyAmount => "currency_amount",
            Self::MiniMarkdown => "mini_markdown",
            Self::Url => "url",
        }
    }

    /// The normative PaSO View §3 `value_type` wire string; `None` for plain text.
    #[must_use]
    pub const fn wire_name(self) -> Option<&'static str> {
        match self {
            Self::Text => None,
            Self::Boolean => Some("boolean"),
            Self::Frequency => Some("frequency"),
            Self::Date => Some("iso_date"),
            Self::Time => Some("iso_time"),
            Self::DateTime => Some("iso_date_time"),
            Self::Currency => Some("iso_currency"),
            Self::CurrencyAmount => Some("iso_currency_amount"),
            Self::MiniMarkdown => Some("mini_markdown"),
            Self::Url => Some("url"),
        }
    }
}

/// A value as written in a payload.
#[derive(Debug, Clone, Copy)]
pub enum Written<'a> {
    /// A JSON boolean.
    Boolean(bool),
    /// A JSON string.
    Text(&'a str),
    /// Any other JSON value.
    Other(&'a Node<'a>),
}

impl Written<'_> {
    /// The value as a refusal names it.
    pub(crate) fn named(self) -> ReprItem {
        match self {
            Self::Boolean(value) => ReprItem::repr(&Node::Bool(value)),
            Self::Text(text) => ReprItem::repr(&Node::String(Cow::Borrowed(text))),
            Self::Other(node) => ReprItem::repr(node),
        }
    }
}

/// A written value that does not conform to its kind.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Explain)]
#[error("{kind} value {}: {why}", .written.repr_text())]
#[explain(id = "bad_value")]
pub struct BadValue {
    /// The kind.
    pub kind: FormattedKind,
    /// The value.
    pub written: ReprItem,
    /// The rule it breaks.
    #[source]
    pub why: Breach,
}

/// The rule of its kind a written value breaks (View §3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error, Explain)]
pub enum Breach {
    /// A boolean that is no JSON boolean.
    #[error("not a JSON boolean")]
    #[explain(id = "value.not_boolean")]
    NotBoolean,
    /// A value of a text kind that is no JSON string.
    #[error("not a string")]
    #[explain(id = "value.not_string")]
    NotString,
    /// A frequency outside ISO 20022's codes.
    #[error("not a frequency code")]
    #[explain(id = "value.not_frequency")]
    NotFrequency,
    /// A date outside ISO 8601's calendar dates.
    #[error("not an ISO 8601 calendar date")]
    #[explain(id = "value.not_date")]
    NotDate,
    /// A time outside ISO 8601's times.
    #[error("not an ISO 8601 time")]
    #[explain(id = "value.not_time")]
    NotTime,
    /// A date-time outside ISO 8601's.
    #[error("not an ISO 8601 date-time")]
    #[explain(id = "value.not_date_time")]
    NotDateTime,
    /// A currency outside ISO 4217's table.
    #[error("not an ISO 4217 code of the table")]
    #[explain(id = "value.not_currency")]
    NotCurrency,
    /// An amount that is no number, a space and a code of ISO 4217's table.
    #[error("not 'number CODE'")]
    #[explain(id = "value.not_amount")]
    NotAmount,
    /// An amount whose number is not ISO 4217's form for its currency: digits without a sign or
    /// a leading zero, then exactly its minor units as fractional digits.
    #[error("the number needs {digits} fractional digits (ISO 4217)")]
    #[explain(id = "value.number_form")]
    NumberForm {
        /// The currency's minor units.
        digits: u8,
    },
    /// A URL that is no https URL.
    #[error("not an https URL")]
    #[explain(id = "value.not_url")]
    NotUrl,
    /// A template value holding every character of the Supplementary Private Use Area-A, one of
    /// which marks a typed value while it is read.
    #[error("holds every character of the Supplementary Private Use Area-A")]
    #[explain(id = "value.no_slot")]
    NoSlot,
}

/// PaSO View §3's value types other than an image and the text kinds, as schemas over
/// siros-syntax's `ISO`: `paso_date`, `paso_time`, `paso_date_time`, `paso_currency` and
/// `paso_currency_amount`. The wallet's context loads them, and its formats write their values.
pub const SCHEMAS: &str = include_str!("paso.schemas");

/// The schemas of [`SCHEMAS`] in a context's schemas, which read the values of their kinds:
/// each decodes where it reads a value.
#[derive(Debug, Clone, Copy)]
pub struct Kinds<'k> {
    date: Named<'k>,
    time: Named<'k>,
    date_time: Named<'k>,
    currency: Named<'k>,
    amount: Named<'k>,
}

/// Schemas without a schema of [`SCHEMAS`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Explain)]
#[error("the context's schemas lack {schema} of siros-paso's SCHEMAS")]
#[explain(id = "kinds.missing")]
pub struct MissingKind {
    /// The schema.
    pub schema: String,
}

impl<'k> Kinds<'k> {
    /// The schemas of [`SCHEMAS`] in `schemas`.
    ///
    /// # Errors
    ///
    /// [`MissingKind`] for the first schema `schemas` lack.
    pub fn of(schemas: Schemas<'k>) -> Result<Self, MissingKind> {
        let schema = |name: &str| {
            schemas.named(name).ok_or_else(|| MissingKind {
                schema: name.to_owned(),
            })
        };
        Ok(Self {
            date: schema("paso_date")?,
            time: schema("paso_time")?,
            date_time: schema("paso_date_time")?,
            currency: schema("paso_currency")?,
            amount: schema("paso_currency_amount")?,
        })
    }

    /// The minor units of the ISO 4217 code `code`; `None` for a text `paso_currency` refuses.
    ///
    /// # Errors
    ///
    /// The [`CatalogError`] of a schema its catalog holds malformed, or of a read that fails.
    pub(crate) fn minor_units(self, code: &str) -> Result<Option<u8>, CatalogError> {
        let units = self.currency.field(code, "units")?;
        Ok(units.ok().flatten().and_then(|units| units.parse().ok()))
    }
}

/// A written value of a kind other than an image, parsed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Parsed {
    /// A text as shown: a text as written, a URL's [`HttpsUrl::ascii`].
    Text(String),
    /// A `mini_markdown` text as written.
    Markdown(String),
    /// A boolean.
    Boolean(bool),
    /// A frequency.
    Frequency(Frequency),
    /// A calendar date, of `paso_date`.
    Date(Value),
    /// A time of day with its offset when written, of `paso_time`.
    Time(Value),
    /// A date and time, of `paso_date_time`.
    DateTime(Value),
    /// A currency, of `paso_currency`.
    Currency(Value),
    /// An amount: its number with exactly its currency's minor digits, and its currency, of
    /// `paso_currency_amount`.
    Amount(Value),
}

/// How a value shows alone: a statement the wallet's context resolves, or a text of its own.
pub enum Shown {
    /// The statement.
    Statement(Box<dyn Message>),
    /// A `mini_markdown` text's spans ([`markdown::text`]).
    Text(Text),
}

impl Parsed {
    /// The machine-readable literal carried on a typed [`siros_openid4vp::rows::DisplayItem`];
    /// `None` for plain text and `mini_markdown`.
    #[must_use]
    pub fn raw(&self, kind: FormattedKind) -> Option<RawValue> {
        match (kind, self) {
            (FormattedKind::Text | FormattedKind::MiniMarkdown, _) => None,
            (FormattedKind::Url, Self::Text(url)) => Some(RawValue::String(url.clone())),
            (_, Self::Boolean(value)) => Some(RawValue::Bool(*value)),
            (_, Self::Frequency(frequency)) => Some(RawValue::String(frequency.code().to_owned())),
            (
                _,
                Self::Date(value)
                | Self::Time(value)
                | Self::DateTime(value)
                | Self::Currency(value)
                | Self::Amount(value),
            ) => Some(RawValue::String(value.text().to_owned())),
            (_, Self::Text(_) | Self::Markdown(_)) => None,
        }
    }

    /// How the value shows alone: siros-openid4vp's [`ClaimText`] for a text, a date and a date
    /// and time, [`BooleanText`] for a boolean, the crate's [`Frequency`] and [`ValueText`] for
    /// the other kinds; a `mini_markdown` text its spans.
    #[must_use]
    pub fn shown(self) -> Shown {
        let statement: Box<dyn Message> = match self {
            Self::Markdown(text) => return Shown::Text(markdown::text(&text)),
            Self::Text(value) => Box::new(ClaimText::Text { value }),
            Self::Boolean(true) => Box::new(BooleanText::Yes),
            Self::Boolean(false) => Box::new(BooleanText::No),
            Self::Frequency(frequency) => Box::new(frequency),
            Self::Date(value) => Box::new(ClaimText::Date { value }),
            Self::Time(value) => Box::new(ValueText::Time { value }),
            Self::DateTime(value) => Box::new(ClaimText::DateTime { value }),
            Self::Currency(code) => Box::new(ValueText::Currency { code }),
            Self::Amount(value) => Box::new(ValueText::Amount { value }),
        };
        Shown::Statement(statement)
    }
}

/// A value shown alone whose kind siros-openid4vp's statements lack. The wallet's wording names
/// the format that writes it (`{$value :time}`, `{$value :currency}`).
#[derive(Debug, Clone, PartialEq, Eq, Message)]
pub enum ValueText {
    /// A time of day (`12:30:15+02:00`), unzoned without an offset.
    #[message(id = "value.time")]
    Time {
        /// The time.
        value: Value,
    },
    /// An ISO 4217 currency (`EUR`).
    #[message(id = "value.currency")]
    Currency {
        /// The code.
        code: Value,
    },
    /// An amount: its number with exactly its currency's minor digits and the currency's code
    /// (`42.50 EUR`).
    #[message(id = "value.amount")]
    Amount {
        /// The amount.
        value: Value,
    },
}

/// A written value of a kind other than an image, parsed by the schemas of `kinds`; the inner
/// [`BadValue`] for a written value that does not conform to the kind.
///
/// # Errors
///
/// The [`CatalogError`] of a schema its catalog holds malformed, or of a read that fails.
pub fn formatted(
    kind: FormattedKind,
    written: Written<'_>,
    kinds: Kinds<'_>,
) -> Result<Result<Parsed, BadValue>, CatalogError> {
    let bad = |why: Breach| BadValue {
        kind,
        written: written.named(),
        why,
    };
    let text = match written {
        Written::Text(text) => text,
        Written::Boolean(value) if kind == FormattedKind::Boolean => {
            return Ok(Ok(Parsed::Boolean(value)));
        }
        _ if kind == FormattedKind::Boolean => return Ok(Err(bad(Breach::NotBoolean))),
        _ => return Ok(Err(bad(Breach::NotString))),
    };
    let read = |schema: Named<'_>, parsed: fn(Value) -> Parsed, why: Breach| {
        Ok(schema.value(text)?.map(parsed).map_err(|_| bad(why)))
    };
    match kind {
        FormattedKind::Boolean => Ok(Err(bad(Breach::NotBoolean))),
        FormattedKind::Text => Ok(Ok(Parsed::Text(text.to_owned()))),
        FormattedKind::MiniMarkdown => Ok(Ok(Parsed::Markdown(text.to_owned()))),
        FormattedKind::Frequency => Ok(Frequency::parse(text)
            .map(Parsed::Frequency)
            .ok_or_else(|| bad(Breach::NotFrequency))),
        FormattedKind::Date => read(kinds.date, Parsed::Date, Breach::NotDate),
        FormattedKind::Time => read(kinds.time, Parsed::Time, Breach::NotTime),
        FormattedKind::DateTime => read(kinds.date_time, Parsed::DateTime, Breach::NotDateTime),
        FormattedKind::Currency => read(kinds.currency, Parsed::Currency, Breach::NotCurrency),
        FormattedKind::CurrencyAmount => match kinds.amount.value(text)? {
            Ok(amount) => Ok(Ok(Parsed::Amount(amount))),
            Err(_) => Ok(Err(bad(amount_breach(text, kinds)?))),
        },
        FormattedKind::Url => Ok(HttpsUrl::parse(text)
            .map(|url| Parsed::Text(url.ascii().to_owned()))
            .map_err(|_| bad(Breach::NotUrl))),
    }
}

/// The rule an amount `paso_currency_amount` refuses breaks: [`Breach::NumberForm`] for a
/// `number CODE` whose code has minor units, [`Breach::NotAmount`] for any other text.
fn amount_breach(text: &str, kinds: Kinds<'_>) -> Result<Breach, CatalogError> {
    let digits = match text.split_once(' ') {
        Some((_, code)) => kinds.minor_units(code)?,
        None => None,
    };
    Ok(match digits {
        Some(digits) => Breach::NumberForm { digits },
        None => Breach::NotAmount,
    })
}
