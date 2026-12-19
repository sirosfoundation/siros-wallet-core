//! A credential's card from its display metadata: the display entry for the wallet's locales and
//! the items of its claims.

use siros_i18n::Schemas;

use super::super::{ArrayIndex, Concrete, ConcretePath};
use super::{CardError, ClaimEntry, ClaimsFormat, Display};
use crate::ids::LocaleTag;
use crate::json::Node;
use crate::rows::{BooleanText, ClaimText, Colour, RawValue, ValueError, WalletText};
use crate::text::{DisplayText, TextError};

/// A display array's entry for the wallet's locales, which SD-JWT VC §7 and §8.2 and
/// OpenID4VCI leave to the wallet ("most appropriate"): RFC 4647 Lookup (§3.4) over the priority
/// list, then basic filtering (§3.3.1) over it, then the entry without a locale.
#[must_use]
pub fn format_entry<'n, 'e>(
    entries: &'n [Node<'e>],
    locales: &[LocaleTag],
) -> Option<&'n Node<'e>> {
    Localized::new(entries, locales).entries().next()
}

/// Rank once per display array. Each property can then take its first usable
/// value in RFC 4647 order even when the preferred translation is partial.
pub(super) struct Localized<'n, 'e>(Vec<(Preference, &'n Node<'e>)>);

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Preference {
    Lookup(usize),
    Filter(usize),
    Untagged,
}

impl<'n, 'e> Localized<'n, 'e> {
    pub(super) fn new(entries: &'n [Node<'e>], locales: &[LocaleTag]) -> Self {
        if entries.is_empty() {
            return Self(Vec::new());
        }
        let ranges: Vec<_> = locales.iter().flat_map(LocaleTag::truncations).collect();
        let mut ranked: Vec<_> = entries
            .iter()
            .filter_map(|entry| {
                let Some(locale) = entry.get("locale") else {
                    return Some((Preference::Untagged, entry));
                };
                let tag = LocaleTag::parse(locale.as_str()?).ok()?;
                let priority = ranges
                    .iter()
                    .position(|range| *range == tag)
                    .map(Preference::Lookup)
                    .or_else(|| {
                        locales
                            .iter()
                            .position(|locale| locale.filters(&tag))
                            .map(Preference::Filter)
                    })?;
                Some((priority, entry))
            })
            .collect();
        ranked.sort_by_key(|(priority, _)| *priority);
        Self(ranked)
    }

    pub(super) fn entries(&self) -> impl Iterator<Item = &'n Node<'e>> {
        self.0.iter().map(|(_, entry)| *entry)
    }

    pub(super) fn text<T>(
        &self,
        field: &str,
        read: impl Fn(&str) -> Result<Option<T>, TextError>,
    ) -> Result<Option<T>, TextError> {
        self.entries()
            .filter_map(|entry| entry.get(field)?.as_str())
            .find_map(|text| read(text).transpose())
            .transpose()
    }

    pub(super) fn title(&self) -> Result<Said, TextError> {
        Ok(self
            .text("name", Display::label)?
            .unwrap_or(Said::Wallet(WalletText::Credential)))
    }
}

/// An entry of the view's `byte_strings` or `dates`: the `path` of a string of its `values`, and
/// what the string holds.
#[derive(Debug, Clone)]
pub(crate) struct Located<'v, T> {
    pub(crate) path: Vec<Node<'v>>,
    pub(crate) held: T,
}

impl<'v, T> Located<'v, T> {
    /// The entry an element of the view's `byte_strings` or `dates` writes: an object with a
    /// `path` array and what `held` reads of it.
    pub(super) fn read(entry: Node<'v>, held: impl Fn(&Node<'v>) -> Option<T>) -> Option<Self> {
        let held = held(&entry)?;
        let Node::Object(mut entry) = entry else {
            return None;
        };
        match entry.take("path") {
            Some(Node::Array(path)) => Some(Self { path, held }),
            _ => None,
        }
    }
}

/// The length an entry of the view's `byte_strings` states: a byte string RFC 8949 §6.1 wrote as
/// text has that many bytes.
pub(super) fn length_of(entry: &Node<'_>) -> Option<u64> {
    match entry.get("length") {
        Some(Node::Number(length)) => length.text().parse().ok(),
        _ => None,
    }
}

/// Whether `text` is of the form `YYYY-MM-DD` of a `full-date` (RFC 8943; RFC 3339 §5.6): four,
/// two and two ASCII digits. The schema `date` reads its calendar.
fn full_date(text: &str) -> bool {
    let digits = |part: &[u8]| part.iter().all(u8::is_ascii_digit);
    matches!(*text.as_bytes(), [y1, y2, y3, y4, b'-', m1, m2, b'-', d1, d2]
        if digits(&[y1, y2, y3, y4, m1, m2, d1, d2]))
}

/// Whether `text` is of the form `YYYY-MM-DDThh:mm:ssZ` of a `tdate` (RFC 8949 §3.4.1; ISO/IEC
/// 18013-5 §9.1.2.4: no fraction, no offset but `Z`), its seconds 00 to 59. The schema
/// `date_time` reads its calendar and its clock.
fn tdate(text: &str) -> bool {
    let digits = |part: &[u8]| part.iter().all(u8::is_ascii_digit);
    match text.split_once('T') {
        Some((date, time)) => {
            full_date(date)
                && matches!(*time.as_bytes(), [h1, h2, b':', m1, m2, b':', s1, s2, b'Z']
                    if digits(&[h1, h2, m1, m2, s1, s2]) && s1 <= b'5')
        }
        None => false,
    }
}

/// A date of the view's `dates`: a `full-date` or a `tdate`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Dated {
    /// A `full-date`, of the schema `date`.
    Date(String),
    /// A `tdate`, of the schema `date_time`.
    DateTime(String),
}

impl Dated {
    /// The literal the context's schemas read, and its kind of value.
    fn literal(&self) -> (Literal, &'static str) {
        match self {
            Self::Date(text) => (Literal::Date(text.clone()), "iso_date"),
            Self::DateTime(text) => (Literal::DateTime(text.clone()), "iso_date_time"),
        }
    }

    /// The date as written.
    fn text(&self) -> &str {
        match self {
            Self::Date(text) | Self::DateTime(text) => text,
        }
    }
}

/// The date of an entry of the view's `dates`: its `date`, a `full-date` or a `tdate`.
pub(super) fn date_of(entry: &Node<'_>) -> Option<Dated> {
    let text = entry.get("date")?.as_str()?;
    if full_date(text) {
        Some(Dated::Date(text.to_owned()))
    } else if tdate(text) {
        Some(Dated::DateTime(text.to_owned()))
    } else {
        None
    }
}

/// What the entry of `entries` whose `path` is `path` holds.
fn entry_at<'e, T>(entries: &'e [Located<'_, T>], path: &[Concrete<'_>]) -> Option<&'e T> {
    let same = |written: &[Node<'_>]| {
        written.len() == path.len()
            && written.iter().zip(path).all(|(step, at)| match (step, at) {
                (Node::String(name), Concrete::Key(key)) => name == key,
                (Node::Number(index), Concrete::Index(at)) => {
                    index.as_u64().map(usize::try_from) == Some(Ok(at.position()))
                }
                _ => false,
            })
    };
    entries
        .iter()
        .find(|entry| same(&entry.path))
        .map(|entry| &entry.held)
}

/// A text of a card, which the context resolves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Said {
    /// A text of the wallet's.
    Wallet(WalletText),
    /// A boolean value.
    Boolean(BooleanText),
    /// A value, or a text as written.
    Claim(ClaimText),
    /// A literal the context's schemas read into the value it shows.
    Literal(Literal),
}

/// A literal a card shows through a schema of the context, which reads it into the statement's
/// value as the card resolves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Literal {
    /// An exact decimal, of the schema `decimal`.
    Number(String),
    /// A `full-date`, of the schema `date`.
    Date(String),
    /// A `tdate`, of the schema `date_time`.
    DateTime(String),
}

impl Literal {
    /// The statement of the value the schema of `schemas` reads.
    ///
    /// # Errors
    ///
    /// [`ValueError::Kind`] for schemas without the literal's schema, [`ValueError::Malformed`]
    /// for a literal the schema refuses, and [`ValueError::Catalog`] for a schema its catalog
    /// holds malformed.
    pub(crate) fn read(&self, schemas: Schemas<'_>) -> Result<ClaimText, ValueError> {
        match self {
            Self::Number(text) => ClaimText::number(schemas, text),
            Self::Date(text) => ClaimText::date(schemas, text),
            Self::DateTime(text) => ClaimText::date_time(schemas, text),
        }
    }
}

/// An item of a card whose texts the context resolves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SaidItem {
    /// The concrete path of the element it shows.
    pub(crate) id: ConcretePath<'static>,
    /// The label.
    pub(crate) label: Said,
    /// The value; `None` for a group.
    pub(crate) value: Option<Said>,
    /// The kind of value.
    pub(crate) value_type: Option<&'static str>,
    /// The JSON value it shows.
    pub(crate) raw: Option<RawValue>,
    /// The items of a group.
    pub(crate) items: Vec<SaidItem>,
}

fn label_of(
    format: &impl ClaimsFormat,
    path: &[Concrete<'_>],
    described: &[ClaimEntry<'_>],
    display: Display<'_>,
) -> Result<Option<Said>, TextError> {
    let Some(found) = described.iter().find(|known| known.path.matches(path)) else {
        return Ok(None);
    };
    Localized::new(&found.display, display.locales).text(format.label_key(), Display::label)
}

/// A label as written, read through [`DisplayText`]; `None` for a text without a visible
/// character ([`DisplayText::visible`]), which the wallet's word or a member name then stands for.
pub(super) fn label_text(text: &str) -> Result<Option<String>, TextError> {
    match DisplayText::label(text) {
        Ok(label) => Ok(Some(label.into_string())),
        Err(TextError::Empty) => Ok(None),
        Err(refused) => Err(refused),
    }
}

/// Reads each value the End-User could be shown under a view's `metadata`, whatever its language.
/// The members `name`, `alt_text` and the format's label read as labels through [`DisplayText`],
/// and `description` as a value. `background_color` and `text_color` read as CSS colours
/// (OpenID4VCI 1.0 §12.2.4). The other members show nothing.
pub(super) fn read_metadata(format: &impl ClaimsFormat, node: &Node<'_>) -> Result<(), CardError> {
    match node {
        Node::Object(object) => object.members().iter().try_for_each(|member| {
            let text = |read: Result<(), TextError>| read.map_err(CardError::Text);
            match (member.name.as_ref(), member.value.as_str()) {
                ("description", Some(value)) => text(DisplayText::value(value).map(drop)),
                ("name" | "alt_text", Some(label)) => text(label_text(label).map(drop)),
                ("background_color" | "text_color", _) => Colour::of(&member.value)
                    .map(drop)
                    .map_err(CardError::Colour),
                (name, Some(label)) if name == format.label_key() => {
                    text(label_text(label).map(drop))
                }
                _ => read_metadata(format, &member.value),
            }
        }),
        Node::Array(items) => items
            .iter()
            .try_for_each(|item| read_metadata(format, item)),
        _ => Ok(()),
    }
}

/// The label of a claim without one in the metadata: its last member name, or the wallet's word
/// for a claim when its path names no member or that name holds no visible character.
fn fallback_label(path: &[Concrete<'_>]) -> Result<Said, TextError> {
    let name = path.iter().rev().find_map(|step| match step {
        Concrete::Key(key) => Some(key),
        Concrete::Index(_) => None,
    });
    Ok(name
        .map_or(Ok(None), |name| label_text(name))?
        .map_or(Said::Wallet(WalletText::Claim), |label| {
            Said::Claim(ClaimText::Label { label })
        }))
}

/// An object is a group of its members; an array of values gives each element the array's label;
/// an array holding objects or arrays is a group of its elements. A group without a label in the
/// metadata shows its items alone. A claim without a label in the metadata shows its last member
/// name, or the wallet's word for a claim when its path names no member. A scalar value shows by
/// its type: a boolean as the wallet's yes or no, `null` as the wallet's text for no value, a
/// number as an exact decimal and past an `i32` exponent as the JSON text the credential wrote, a
/// byte string by its length, a date of the view's `dates` by its literal, which the context's
/// schemas read and the wallet's wording formats. The labels and names read through
/// [`DisplayText`]; the credential's other strings show as written. A scalar but a string or a
/// byte string carries its JSON value: a date is its string, a number its literal (RFC 8259 §6).
///
/// # Errors
///
/// [`CardError`]: a label that breaks the rule of display text.
pub(super) fn value_items(
    format: &impl ClaimsFormat,
    path: &[Concrete<'_>],
    value: &Node<'_>,
    described: &[ClaimEntry<'_>],
    display: Display<'_>,
    inherited: Option<&Said>,
) -> Result<Vec<SaidItem>, CardError> {
    let label = label_of(format, path, described, display)
        .map_err(CardError::Text)?
        .or_else(|| inherited.cloned());
    let id = || {
        path.iter()
            .map(Concrete::owned)
            .collect::<ConcretePath<'static>>()
    };
    let child = |step: Concrete<'_>| -> ConcretePath<'static> {
        let mut child = id();
        child.push(step.owned());
        child
    };
    let grouped = |label: Option<Said>, items: Vec<SaidItem>| match label {
        Some(label) => vec![SaidItem {
            id: id(),
            label,
            value: None,
            value_type: None,
            raw: None,
            items,
        }],
        None => items,
    };
    let (text, value_type, raw) = match value {
        Node::Object(object) => {
            let mut members = Vec::new();
            for member in object.members() {
                let step = child(Concrete::Key(member.name.clone()));
                members.extend(value_items(
                    format,
                    &step,
                    &member.value,
                    described,
                    display,
                    None,
                )?);
            }
            return Ok(grouped(label, members));
        }
        Node::Array(items) => {
            let shown: Vec<(usize, &Node<'_>)> = items
                .iter()
                .enumerate()
                .filter(|(_, item)| !format.withheld(item))
                .collect();
            let nested = shown
                .iter()
                .any(|(_, item)| matches!(item, Node::Object(_) | Node::Array(_)));
            let (heading, passed) = if nested {
                (label, None)
            } else if shown.is_empty() {
                (None, None)
            } else {
                let label = label
                    .map_or_else(|| fallback_label(path), Ok)
                    .map_err(CardError::Text)?;
                (None, Some(label))
            };
            let mut elements = Vec::new();
            for (at, item) in shown {
                let step = child(Concrete::Index(ArrayIndex::new(at)));
                elements.extend(value_items(
                    format,
                    &step,
                    item,
                    described,
                    display,
                    passed.as_ref(),
                )?);
            }
            return Ok(grouped(heading, elements));
        }
        Node::Bool(value) => (
            Said::Boolean(if *value {
                BooleanText::Yes
            } else {
                BooleanText::No
            }),
            Some("boolean"),
            Some(RawValue::Bool(*value)),
        ),
        Node::Null => (
            Said::Wallet(WalletText::Null),
            Some("null"),
            Some(RawValue::Null),
        ),
        Node::Number(number) => (
            match number.decimal() {
                Some(decimal) => Said::Literal(Literal::Number(decimal.literal())),
                None => Said::Claim(ClaimText::Text {
                    value: number.text().to_owned(),
                }),
            },
            Some("number"),
            Some(RawValue::from_number(number)),
        ),
        Node::String(written) => match (
            entry_at(display.byte_strings, path),
            entry_at(display.dates, path),
        ) {
            (Some(length), _) => (
                Said::Claim(ClaimText::Bytes { length: *length }),
                Some("bytes"),
                None,
            ),
            (None, Some(date)) => {
                let (literal, kind) = date.literal();
                (
                    Said::Literal(literal),
                    Some(kind),
                    Some(RawValue::String(date.text().to_owned())),
                )
            }
            (None, None) => (
                Said::Claim(ClaimText::Text {
                    value: written.to_string(),
                }),
                None,
                None,
            ),
        },
    };
    Ok(vec![SaidItem {
        id: id(),
        label: label
            .map_or_else(|| fallback_label(path), Ok)
            .map_err(CardError::Text)?,
        value: Some(text),
        value_type,
        raw,
        items: Vec::new(),
    }])
}
