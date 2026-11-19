//! PaSO View §3's value types, and a written value of a kind other than an image parsed into the
//! value it shows ([`Parsed`]): a date, a time, a date and time, a currency and an amount as
//! values of [`SCHEMAS`]' schemas, a boolean and a frequency as what they state, every other kind
//! as its text. Shown alone, a value resolves through the statement that carries it
//! ([`Parsed::shown`]).

use std::borrow::Cow;
use std::fmt;

use siros_explain::Explain;
use siros_i18n::{CatalogError, Message, Schemas};
use siros_openid4vp::json::Node;
use siros_openid4vp::refusal::ReprItem;
use siros_openid4vp::rows::{BooleanText, ClaimText, HttpsUrl};
use siros_syntax::{Schema, Tables, Value};

use crate::frequency::Frequency;

use crate::markdown::spans;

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

/// The schemas of [`SCHEMAS`], read from a context's schemas: what [`Kinds`] borrows.
#[derive(Debug, Clone)]
pub struct KindSchemas {
    date: Kind,
    time: Kind,
    date_time: Kind,
    currency: Kind,
    amount: Kind,
}

/// A schema of [`SCHEMAS`], with the tables it reads.
type Kind = Schema<'static, Tables>;

/// The schemas of [`SCHEMAS`] in a context's schemas, which read the values of their kinds.
#[derive(Debug, Clone, Copy)]
pub struct Kinds<'k> {
    date: &'k Kind,
    time: &'k Kind,
    date_time: &'k Kind,
    currency: &'k Kind,
    amount: &'k Kind,
}

/// Schemas without a schema of [`SCHEMAS`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Explain)]
#[error("the context's schemas lack {schema} of siros-paso's SCHEMAS")]
#[explain(id = "kinds.missing")]
pub struct MissingKind {
    /// The schema.
    pub schema: String,
}

/// Why a context's schemas give no [`KindSchemas`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Explain)]
pub enum KindsError {
    /// The schemas lack one of [`SCHEMAS`].
    #[error(transparent)]
    Missing(#[from] MissingKind),
    /// The catalog that holds the schemas breaks a rule of its format.
    #[error(transparent)]
    Catalog(#[from] CatalogError),
}

impl KindSchemas {
    /// The schemas of [`SCHEMAS`] in `schemas`, each read once with the tables it reads.
    ///
    /// # Errors
    ///
    /// [`KindsError::Missing`] for the first schema `schemas` lack, and
    /// [`KindsError::Catalog`] for a schema its catalog holds malformed.
    pub fn of(schemas: Schemas<'_>) -> Result<Self, KindsError> {
        let schema = |name: &str| {
            let kind = schemas.schema(name)?.ok_or_else(|| {
                KindsError::from(MissingKind {
                    schema: name.to_owned(),
                })
            })?;
            Ok::<_, KindsError>(kind.detached()?)
        };
        Ok(Self {
            date: schema("paso_date")?,
            time: schema("paso_time")?,
            date_time: schema("paso_date_time")?,
            currency: schema("paso_currency")?,
            amount: schema("paso_currency_amount")?,
        })
    }

    /// The kinds, borrowed.
    #[must_use]
    pub const fn kinds(&self) -> Kinds<'_> {
        Kinds {
            date: &self.date,
            time: &self.time,
            date_time: &self.date_time,
            currency: &self.currency,
            amount: &self.amount,
        }
    }
}

impl Kinds<'_> {
    /// The minor units of the ISO 4217 code `code`; `None` for a text `paso_currency` refuses.
    #[must_use]
    pub fn minor_units(self, code: &str) -> Option<u8> {
        let fields = self.currency.read(code).ok()?;
        let units = fields.get(self.currency.slot("units")?)?;
        units.to_string().parse().ok()
    }
}

/// A written value of a kind other than an image, parsed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Parsed {
    /// A text as shown: a text as written, a `mini_markdown` text without its styles, a URL's
    /// [`HttpsUrl::ascii`].
    Text(String),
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

impl Parsed {
    /// The statement that shows the value alone: siros-openid4vp's [`ClaimText`] for a text, a
    /// date and a date and time, [`BooleanText`] for a boolean, the crate's [`Frequency`] and
    /// [`ValueText`] for the other kinds.
    #[must_use]
    pub fn shown(self) -> Box<dyn Message> {
        match self {
            Self::Text(value) => Box::new(ClaimText::Text { value }),
            Self::Boolean(true) => Box::new(BooleanText::Yes),
            Self::Boolean(false) => Box::new(BooleanText::No),
            Self::Frequency(frequency) => Box::new(frequency),
            Self::Date(value) => Box::new(ClaimText::Date { value }),
            Self::Time(value) => Box::new(ValueText::Time { value }),
            Self::DateTime(value) => Box::new(ClaimText::DateTime { value }),
            Self::Currency(code) => Box::new(ValueText::Currency { code }),
            Self::Amount(value) => Box::new(ValueText::Amount { value }),
        }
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

/// A written value of a kind other than an image, parsed by the schemas of `kinds`.
///
/// # Errors
///
/// [`BadValue`]: the written value does not conform to the kind.
pub fn formatted(
    kind: FormattedKind,
    written: Written<'_>,
    kinds: Kinds<'_>,
) -> Result<Parsed, BadValue> {
    let bad = |why: Breach| BadValue {
        kind,
        written: written.named(),
        why,
    };
    let text = match written {
        Written::Text(text) => text,
        Written::Boolean(value) if kind == FormattedKind::Boolean => {
            return Ok(Parsed::Boolean(value));
        }
        _ if kind == FormattedKind::Boolean => return Err(bad(Breach::NotBoolean)),
        _ => return Err(bad(Breach::NotString)),
    };
    let read = |schema: &Kind, why: Breach| schema.value(text).map_err(|_| bad(why));
    Ok(match kind {
        FormattedKind::Boolean => return Err(bad(Breach::NotBoolean)),
        FormattedKind::Text => Parsed::Text(text.to_owned()),
        FormattedKind::MiniMarkdown => {
            Parsed::Text(spans(text).into_iter().map(|span| span.text).collect())
        }
        FormattedKind::Frequency => {
            Parsed::Frequency(Frequency::parse(text).ok_or_else(|| bad(Breach::NotFrequency))?)
        }
        FormattedKind::Date => Parsed::Date(read(kinds.date, Breach::NotDate)?),
        FormattedKind::Time => Parsed::Time(read(kinds.time, Breach::NotTime)?),
        FormattedKind::DateTime => Parsed::DateTime(read(kinds.date_time, Breach::NotDateTime)?),
        FormattedKind::Currency => Parsed::Currency(read(kinds.currency, Breach::NotCurrency)?),
        FormattedKind::CurrencyAmount => match kinds.amount.value(text) {
            Ok(amount) => Parsed::Amount(amount),
            Err(_) => return Err(bad(amount_breach(text, kinds))),
        },
        FormattedKind::Url => {
            let url = HttpsUrl::parse(text).map_err(|_| bad(Breach::NotUrl))?;
            Parsed::Text(url.ascii().to_owned())
        }
    })
}

/// The rule an amount `paso_currency_amount` refuses breaks: [`Breach::NumberForm`] for a
/// `number CODE` whose code has minor units, [`Breach::NotAmount`] for any other text.
fn amount_breach(text: &str, kinds: Kinds<'_>) -> Breach {
    match text
        .split_once(' ')
        .and_then(|(_, code)| kinds.minor_units(code))
    {
        Some(digits) => Breach::NumberForm { digits },
        None => Breach::NotAmount,
    }
}
