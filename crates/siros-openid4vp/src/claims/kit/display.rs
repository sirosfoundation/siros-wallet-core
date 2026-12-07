//! A credential's card from its display metadata: the display entry for the wallet's locales and
//! the hierarchical typed items of its disclosed claims.

use std::borrow::Cow;

use siros_i18n::Schemas;

use super::super::{ArrayIndex, Concrete};
use super::{CardError, ClaimEntry, ClaimsFormat, Display};
use crate::ids::LocaleTag;
use crate::json::Node;
use crate::rows::{BooleanText, ClaimText, PathStep, RawValue, ValueError, WalletText};
use crate::text::{DisplayText, TextError, lookup};

/// A display array's entry for the wallet's locales, which SD-JWT VC §7 and §8.2 and
/// OpenID4VCI leave to the wallet ("most appropriate"): RFC 4647 Lookup (§3.4) over the priority
/// list, then basic filtering (§3.3.1) over it, then the entry without a locale.
#[must_use]
pub fn format_entry<'n, 'e>(
    entries: &'n [Node<'e>],
    locales: &[LocaleTag],
) -> Option<&'n Node<'e>> {
    let tagged: Vec<(&str, &Node<'e>)> = entries
        .iter()
        .filter_map(|entry| {
            entry
                .get("locale")
                .and_then(Node::as_str)
                .map(|tag| (tag, entry))
        })
        .collect();
    let parsed: Vec<(LocaleTag, &Node<'e>)> = tagged
        .iter()
        .filter_map(|(tag, entry)| LocaleTag::parse(tag).ok().map(|tag| (tag, *entry)))
        .collect();
    let looked_up = locales
        .iter()
        .flat_map(LocaleTag::truncations)
        .find_map(|range| {
            parsed
                .iter()
                .find(|(tag, _)| *tag == range)
                .map(|(_, entry)| *entry)
        });
    let tags: Vec<&str> = tagged.iter().map(|(tag, _)| *tag).collect();
    let filtered = || {
        locales.iter().find_map(|locale| {
            lookup(locale, &tags).and_then(|tag| {
                tagged
                    .iter()
                    .find(|(t, _)| t == tag)
                    .map(|(_, entry)| *entry)
            })
        })
    };
    let untagged = || entries.iter().find(|entry| entry.get("locale").is_none());
    looked_up.or_else(filtered).or_else(untagged)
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

/// The literal of an entry of the view's `dates`: its `date`, a `full-date` or a `tdate`.
pub(super) fn date_of(entry: &Node<'_>) -> Option<Literal> {
    let text = entry.get("date")?.as_str()?;
    if full_date(text) {
        Some(Literal::Date(text.to_owned()))
    } else if tdate(text) {
        Some(Literal::DateTime(text.to_owned()))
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

/// An item of a card whose texts the context resolves: its canonical path, label, optional typed
/// value, optional machine literal, and child items for objects/nested arrays.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SaidItem {
    /// Canonical path identifying the disclosed claim.
    pub(crate) id: Vec<PathStep>,
    /// The label.
    pub(crate) label: Said,
    /// The value; `None` for a group container.
    pub(crate) value: Option<Said>,
    /// Semantic `value_type` identifier when typed.
    pub(crate) value_type: Option<Cow<'static, str>>,
    /// Machine-readable literal when typed.
    pub(crate) raw: Option<RawValue>,
    /// Nested child items when this node represents an object or nested array.
    pub(crate) items: Vec<SaidItem>,
}

fn path_steps(path: &[Concrete<'_>]) -> Vec<PathStep> {
    path.iter().map(PathStep::from).collect()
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
    let entry = format_entry(&found.display, display.locales);
    entry
        .and_then(|entry| entry.get(format.label_key()))
        .and_then(Node::as_str)
        .map_or(Ok(None), Display::label)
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

/// Reads each text under a view's `metadata` through [`DisplayText`], whatever its language: the
/// members `name`, `alt_text` and the format's label as labels, `description` as a value. The
/// other members are no text the End-User reads.
pub(super) fn metadata_texts(format: &impl ClaimsFormat, node: &Node<'_>) -> Result<(), TextError> {
    match node {
        Node::Object(object) => object.members().iter().try_for_each(|member| {
            match (member.name.as_ref(), member.value.as_str()) {
                ("description", Some(text)) => DisplayText::value(text).map(drop),
                ("name" | "alt_text", Some(text)) => label_text(text).map(drop),
                (name, Some(text)) if name == format.label_key() => label_text(text).map(drop),
                _ => metadata_texts(format, &member.value),
            }
        }),
        Node::Array(items) => items
            .iter()
            .try_for_each(|item| metadata_texts(format, item)),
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

/// Builds hierarchical [`SaidItem`] nodes for `value` at `path`.
///
/// - An object with a label becomes one group item whose `items` hold its members; an unlabeled
///   object yields its members directly at their full paths.
/// - An array holding objects or arrays becomes a group item when labeled, else yields its
///   elements directly; a scalar array yields one indexed leaf per element, inheriting the array's
///   label when an element carries no metadata label of its own.
/// - Typed scalars carry both `value_type` and `raw`: booleans (`"boolean"`), `null` (`"null"`),
///   numbers (`"number"`), byte strings (`"bytes"`), `full-date` (`"iso_date"`), and `tdate`
///   (`"iso_date_time"`). Plain strings carry `value_type: None` and `raw: None`.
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
    let child = |step: Concrete<'_>| -> Vec<Concrete<'_>> {
        path.iter()
            .map(Concrete::to_owned_step)
            .chain(std::iter::once(step.to_owned_step()))
            .collect()
    };
    match value {
        Node::Object(object) => {
            let mut children = Vec::new();
            for member in object.members() {
                let step = child(Concrete::Key(member.name.clone()));
                children.extend(value_items(
                    format,
                    &step,
                    &member.value,
                    described,
                    display,
                    None,
                )?);
            }
            return Ok(match label {
                Some(label) => vec![SaidItem {
                    id: path_steps(path),
                    label,
                    value: None,
                    value_type: None,
                    raw: None,
                    items: children,
                }],
                None => children,
            });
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
            if nested {
                let mut children = Vec::new();
                for (at, item) in shown {
                    let step = child(Concrete::Index(ArrayIndex::new(at)));
                    children.extend(value_items(format, &step, item, described, display, None)?);
                }
                return Ok(match label {
                    Some(label) => vec![SaidItem {
                        id: path_steps(path),
                        label,
                        value: None,
                        value_type: None,
                        raw: None,
                        items: children,
                    }],
                    None => children,
                });
            }
            let passed = if shown.is_empty() {
                label
            } else {
                Some(
                    label
                        .map_or_else(|| fallback_label(path), Ok)
                        .map_err(CardError::Text)?,
                )
            };
            let mut leaves = Vec::new();
            for (at, item) in shown {
                let step = child(Concrete::Index(ArrayIndex::new(at)));
                leaves.extend(value_items(
                    format,
                    &step,
                    item,
                    described,
                    display,
                    passed.as_ref(),
                )?);
            }
            return Ok(leaves);
        }
        _ => {}
    }

    let (text, value_type, raw) = match value {
        Node::Bool(true) => (
            Said::Boolean(BooleanText::Yes),
            Some(Cow::Borrowed("boolean")),
            Some(RawValue::Bool(true)),
        ),
        Node::Bool(false) => (
            Said::Boolean(BooleanText::No),
            Some(Cow::Borrowed("boolean")),
            Some(RawValue::Bool(false)),
        ),
        Node::Null => (
            Said::Wallet(WalletText::Null),
            Some(Cow::Borrowed("null")),
            Some(RawValue::Null),
        ),
        Node::Number(number) => {
            let said = match number.decimal() {
                Some(decimal) => Said::Literal(Literal::Number(decimal.literal())),
                None => Said::Claim(ClaimText::Text {
                    value: number.text().to_owned(),
                }),
            };
            (
                said,
                Some(Cow::Borrowed("number")),
                Some(RawValue::from_number(number)),
            )
        }
        Node::String(written) => match (
            entry_at(display.byte_strings, path),
            entry_at(display.dates, path),
        ) {
            (Some(length), _) => (
                Said::Claim(ClaimText::Bytes { length: *length }),
                Some(Cow::Borrowed("bytes")),
                Some(RawValue::Unsigned(*length)),
            ),
            (None, Some(date)) => {
                let (kind, raw_text) = match date {
                    Literal::Date(text) => ("iso_date", text.clone()),
                    Literal::DateTime(text) => ("iso_date_time", text.clone()),
                    Literal::Number(text) => ("number", text.clone()),
                };
                (
                    Said::Literal(date.clone()),
                    Some(Cow::Borrowed(kind)),
                    Some(RawValue::String(raw_text)),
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
        Node::Object(_) | Node::Array(_) => return Ok(Vec::new()),
    };

    Ok(vec![SaidItem {
        id: path_steps(path),
        label: label
            .map_or_else(|| fallback_label(path), Ok)
            .map_err(CardError::Text)?,
        value: Some(text),
        value_type,
        raw,
        items: Vec::new(),
    }])
}

impl Concrete<'_> {
    fn to_owned_step(&self) -> Concrete<'static> {
        match self {
            Concrete::Key(key) => Concrete::Key(Cow::Owned(key.to_string())),
            Concrete::Index(at) => Concrete::Index(*at),
        }
    }
}
