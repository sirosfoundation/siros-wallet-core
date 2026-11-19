//! View §3 `template:`: placeholders `{n}` naming the claim at index `n` of the metadata's
//! `claims`, each `null` of the referenced path resolved to the referencing instance's index.
//!
//! A template is parsed against the claims it can name: a placeholder
//! naming an `image`, a `label_only` or a template claim, or a claim whose path holds more
//! `null`s than the referencing claim's, leaves the entry not compatible whatever the payload
//! holds. A template label parses with the metadata, a template value with the payload.
//!
//! A template's text renders as `mini_markdown` with each reference standing as one character,
//! which the referenced value's text replaces once the markup is read: a referenced value is
//! text, whatever it holds. An inner kind that parses its text reads the interpolation as
//! written, as its value type takes precedence over the references'.

use siros_openid4vp::claims::{ClaimPath, Step};
use siros_openid4vp::json::Node;

use crate::conform::{ClaimIndex, Conformed, NullIndices, Read, written};
use crate::metadata::{ClaimMeta, ValueType, kind_name};
use crate::outcome::{NotCompatible, Stop};
use crate::path::{at, substitute};
use crate::value::{FormattedKind, Kinds, Parsed, ValueKind, formatted};

/// A claim a placeholder can name: its path and its value type, [`ValueType::Plain`] for a
/// claim without `display`.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Referent<'a, 'm> {
    pub(crate) path: &'a ClaimPath<'m>,
    pub(crate) value: ValueType,
}

impl<'a, 'm> Referent<'a, 'm> {
    /// A claim of parsed metadata.
    pub(crate) fn of(claim: &'a ClaimMeta<'m>) -> Self {
        Self {
            path: &claim.path,
            value: claim
                .display
                .as_ref()
                .map_or(ValueType::Plain, |display| display.value),
        }
    }
}

/// What a template's placeholders can name: the metadata's claims, in order, and the number of
/// `null`s in the referencing claim's path, none for a UI label.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Referents<'a, 'm> {
    pub(crate) claims: &'a [Referent<'a, 'm>],
    pub(crate) nulls: usize,
}

/// The `null`s of a claim path.
pub(crate) fn nulls(steps: &[Step<'_>]) -> usize {
    steps.iter().filter(|step| **step == Step::All).count()
}

/// How a reference reads its value: a string as written for a claim without a value type, else
/// by the kind its value type formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReferenceKind {
    Plain,
    Formatted(FormattedKind),
}

/// A placeholder naming a claim View §3 lets a template reference.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Reference<'m> {
    index: ClaimIndex,
    path: ClaimPath<'m>,
    kind: ReferenceKind,
}

/// A piece of a template: text as written, every placeholder naming no claim included, or a
/// reference.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Piece<'t> {
    Text(&'t str),
    Reference(Reference<'t>),
}

/// A `template:` label's or value's text, its pieces in order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Template<'t> {
    pieces: Vec<Piece<'t>>,
}

/// A template interpolated for one instance: as written, a string's text and any other JSON
/// value's compact text in place of each reference; and each referenced value read by its
/// claim's value type, in order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Interpolation {
    pub(crate) written: String,
    pub(crate) values: Vec<Parsed>,
}

/// What resolving a template's references reads: the payload, the elements conformance read,
/// and the schemas of the kinds.
#[derive(Clone, Copy)]
pub(crate) struct Reads<'a, 'p> {
    pub(crate) payload: &'p Node<'p>,
    pub(crate) conformed: &'a Conformed<'p>,
    pub(crate) kinds: Kinds<'a>,
}

impl<'t> Template<'t> {
    /// `text` with each placeholder `\{[0-9]+\}` whose index names a claim of `referents` a
    /// reference; every other placeholder is text (View §3 step 1).
    ///
    /// # Errors
    ///
    /// [`NotCompatible::ForbiddenReference`] for a placeholder naming an `image`, a `label_only`
    /// or a template claim, [`NotCompatible::MoreNulls`] for one naming a claim whose path holds
    /// more `null`s than the referencing claim's; the leftmost.
    pub(crate) fn parse<'m: 't>(
        text: &'t str,
        referents: Referents<'_, 'm>,
    ) -> Result<Self, NotCompatible> {
        let mut pieces = Vec::new();
        let mut rest = text;
        while let Some((before, after)) = rest.split_once('{') {
            pieces.push(Piece::Text(before));
            let closed = after
                .trim_start_matches(|c: char| c.is_ascii_digit())
                .starts_with('}');
            let placeholder = match after.split_once(|c: char| !c.is_ascii_digit()) {
                Some((digits, tail)) if closed && !digits.is_empty() => Some((digits, tail)),
                _ => None,
            };
            let named = placeholder.and_then(|(digits, tail)| {
                let index: usize = digits.parse().ok()?;
                let referent = referents.claims.get(index)?;
                Some((ClaimIndex(index), referent, tail))
            });
            match named {
                Some((index, referent, tail)) => {
                    pieces.push(Piece::Reference(Reference::parse(
                        index,
                        referent,
                        referents.nulls,
                    )?));
                    rest = tail;
                }
                None => {
                    pieces.push(Piece::Text("{"));
                    rest = after;
                }
            }
        }
        pieces.push(Piece::Text(rest));
        pieces.retain(|piece| !matches!(piece, Piece::Text("")));
        Ok(Self { pieces })
    }

    /// Its text with each reference standing as `slot`.
    pub(crate) fn marked(&self, slot: char) -> String {
        let mut marked = String::new();
        for piece in &self.pieces {
            match piece {
                Piece::Text(text) => marked.push_str(text),
                Piece::Reference(_) => marked.push(slot),
            }
        }
        marked
    }

    /// A character of Unicode's Supplementary Private Use Area-A its text does not hold, which
    /// can stand for its references; `None` when it holds all 65,534.
    pub(crate) fn slot(&self) -> Option<char> {
        ('\u{F0000}'..='\u{FFFFD}').find(|c| {
            !self
                .pieces
                .iter()
                .any(|piece| matches!(piece, Piece::Text(text) if text.contains(*c)))
        })
    }

    /// The template interpolated for the instance whose `null`s resolved to `nulls`: `None`
    /// when the payload lacks a referenced value, which discards the entry the template is
    /// (View §3 step 2). Every reference is read.
    ///
    /// # Errors
    ///
    /// [`NotCompatible::ReferenceNotString`]: a referenced claim without a value type holds a
    /// value that is no string; [`NotCompatible::Value`]: a referenced value does not conform to
    /// its claim's value type; [`NotCompatible::Mismatch`]: a referenced path reads an element
    /// of another kind; and the fault of a read of the context's PaSO schemas that fails.
    pub(crate) fn resolve(
        &self,
        reads: Reads<'_, '_>,
        nulls: &NullIndices,
    ) -> Result<Option<Interpolation>, Stop> {
        let mut written = String::new();
        let mut values = Vec::new();
        let mut complete = true;
        for piece in &self.pieces {
            match piece {
                Piece::Text(text) => written.push_str(text),
                Piece::Reference(reference) => match reference.read(reads, nulls)? {
                    Some((value, parsed)) => {
                        written.push_str(&value.written_compact());
                        values.push(parsed);
                    }
                    None => complete = false,
                },
            }
        }
        Ok(complete.then_some(Interpolation { written, values }))
    }
}

impl<'m> Reference<'m> {
    /// The reference a placeholder naming claim `index` makes from a claim whose path holds
    /// `nulls` `null`s.
    fn parse(
        index: ClaimIndex,
        referent: &Referent<'_, 'm>,
        nulls: usize,
    ) -> Result<Self, NotCompatible> {
        let forbidden = |value_type: String| NotCompatible::ForbiddenReference {
            placeholder: index,
            value_type,
        };
        let kind = match referent.value {
            ValueType::Plain => ReferenceKind::Plain,
            ValueType::Kind(ValueKind::Formatted(kind)) => ReferenceKind::Formatted(kind),
            ValueType::Kind(ValueKind::Image) => return Err(forbidden("image".to_owned())),
            ValueType::LabelOnly => return Err(forbidden("label_only".to_owned())),
            ValueType::Template(inner) => {
                return Err(forbidden(format!(
                    "template:{}",
                    kind_name(ValueKind::Formatted(inner))
                )));
            }
        };
        if self::nulls(referent.path.steps()) > nulls {
            return Err(NotCompatible::MoreNulls { placeholder: index });
        }
        Ok(Self {
            index,
            path: referent.path.clone(),
            kind,
        })
    }

    /// The referenced element as written and as read by the claim's value type: a string as
    /// written without one, else as conformance read it; `None` when the payload lacks it.
    /// Conformance reads every element a displayed claim selects but a label alone (Generic
    /// §3.1 rule 4), which is read here.
    fn read<'p>(
        &self,
        reads: Reads<'_, 'p>,
        nulls: &NullIndices,
    ) -> Result<Option<(&'p Node<'p>, Parsed)>, Stop> {
        let Some(path) = substitute(self.path.steps(), nulls) else {
            return Ok(None);
        };
        let Some(value) = at(reads.payload, &path)? else {
            return Ok(None);
        };
        let parsed = match self.kind {
            ReferenceKind::Plain => Parsed::Text(
                value
                    .as_str()
                    .ok_or(NotCompatible::ReferenceNotString {
                        placeholder: self.index,
                    })?
                    .to_owned(),
            ),
            ReferenceKind::Formatted(kind) => match reads.conformed.get(self.index, &path) {
                Some(Read::Formatted(_, parsed)) => parsed.clone(),
                _ => formatted(kind, written(value), reads.kinds)?.map_err(|bad| {
                    NotCompatible::Value {
                        value_type: kind_name(ValueKind::Formatted(kind)),
                        bad,
                    }
                })?,
            },
        };
        Ok(Some((value, parsed)))
    }
}
