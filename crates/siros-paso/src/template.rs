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
//!
//! With the feature `scheme`, a scheme's metadata may give a claim a value template, whose
//! payload value is then data: a placeholder of a value template naming a claim without a value
//! type inserts a string as written and a number as its exact decimal text.

#[cfg(feature = "scheme")]
use std::ops::Range;

use siros_openid4vp::claims::{ClaimPath, Step};
use siros_openid4vp::json::Node;

use crate::conform::{ClaimIndex, Conformed, NullIndices, Read, written};
#[cfg(feature = "scheme")]
use crate::decimal::Exact;
use crate::metadata::{ClaimMeta, Displayed, ValueType, kind_name};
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
                .map_or(ValueType::Plain, Displayed::referenced),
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

/// How a reference reads its value: a string as written for a claim without a value type, a
/// string as written or a number as its exact decimal text for such a claim in a value template,
/// else by the kind its value type formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReferenceKind {
    Plain,
    #[cfg(feature = "scheme")]
    Data,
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
/// value's compact text in place of each reference, a number a value template inserts its exact
/// decimal text; each referenced value read by its claim's value type, in order; and, with the
/// feature `scheme`, each number inserted with where its text stands in `written`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Interpolation {
    pub(crate) written: String,
    pub(crate) values: Vec<Parsed>,
    #[cfg(feature = "scheme")]
    numbers: Vec<(Range<usize>, Exact)>,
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
        Self::pieces(text, referents, ReferenceKind::Plain)
    }

    /// A scheme's value template: [`Template::parse`], each placeholder naming a claim without a
    /// value type reading a string as written or a number as its exact decimal text.
    ///
    /// # Errors
    ///
    /// As [`Template::parse`].
    #[cfg(feature = "scheme")]
    pub(crate) fn value<'m: 't>(
        text: &'t str,
        referents: Referents<'_, 'm>,
    ) -> Result<Self, NotCompatible> {
        Self::pieces(text, referents, ReferenceKind::Data)
    }

    /// `text`'s pieces, a placeholder naming a claim without a value type read as `plain`.
    fn pieces<'m: 't>(
        text: &'t str,
        referents: Referents<'_, 'm>,
        plain: ReferenceKind,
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
                        plain,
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
    /// value that is no string, in a value template a value that is neither a string nor a
    /// number; [`NotCompatible::NumberDigits`]: a value template's number whose decimal text
    /// holds more than 38 digits; [`NotCompatible::Value`]: a referenced value does not conform
    /// to its claim's value type; [`NotCompatible::Mismatch`]: a referenced path reads an element
    /// of another kind; and the fault of a read of the context's PaSO schemas that fails.
    pub(crate) fn resolve(
        &self,
        reads: Reads<'_, '_>,
        nulls: &NullIndices,
    ) -> Result<Option<Interpolation>, Stop> {
        let mut interpolation = Interpolation {
            written: String::new(),
            values: Vec::new(),
            #[cfg(feature = "scheme")]
            numbers: Vec::new(),
        };
        let mut complete = true;
        for piece in &self.pieces {
            match piece {
                Piece::Text(text) => interpolation.written.push_str(text),
                Piece::Reference(reference) => match reference.read(reads, nulls)? {
                    Some(read) => interpolation.push(read),
                    None => complete = false,
                },
            }
        }
        Ok(complete.then_some(interpolation))
    }
}

/// A referenced value: its text as interpolated, as its claim's value type read it, and, with
/// the feature `scheme`, the number it is.
struct Referenced {
    text: String,
    parsed: Parsed,
    #[cfg(feature = "scheme")]
    number: Option<Exact>,
}

impl Interpolation {
    /// The interpolation with `read` appended.
    fn push(&mut self, read: Referenced) {
        #[cfg(feature = "scheme")]
        if let Some(number) = read.number {
            let start = self.written.len();
            self.numbers.push((start..start + read.text.len(), number));
        }
        self.written.push_str(&read.text);
        self.values.push(read.parsed);
    }

    /// Whether a value template inserted a number.
    #[cfg(feature = "scheme")]
    pub(crate) fn numbers(&self) -> bool {
        !self.numbers.is_empty()
    }

    /// The text with each number inserted written with exactly `fraction` digits after its
    /// point; `None` when one holds more.
    #[cfg(feature = "scheme")]
    pub(crate) fn with_fraction(&self, fraction: usize) -> Option<String> {
        let mut text = String::with_capacity(self.written.len());
        let mut from = 0;
        for (at, number) in &self.numbers {
            text.push_str(self.written.get(from..at.start)?);
            text.push_str(&number.text(fraction)?);
            from = at.end;
        }
        text.push_str(self.written.get(from..)?);
        Some(text)
    }
}

impl<'m> Reference<'m> {
    /// The reference a placeholder naming claim `index` makes from a claim whose path holds
    /// `nulls` `null`s, one naming a claim without a value type read as `plain`.
    fn parse(
        index: ClaimIndex,
        referent: &Referent<'_, 'm>,
        nulls: usize,
        plain: ReferenceKind,
    ) -> Result<Self, NotCompatible> {
        let forbidden = |value_type: String| NotCompatible::ForbiddenReference {
            placeholder: index,
            value_type,
        };
        let kind = match referent.value {
            ValueType::Plain => plain,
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

    /// The referenced element as interpolated and as read by the claim's value type: a string
    /// as written without one, a number in a value template as its exact decimal text, else as
    /// conformance read it; `None` when the payload lacks it. Conformance reads every element a
    /// displayed claim selects but a label alone (Generic §3.1 rule 4), which is read here.
    fn read(&self, reads: Reads<'_, '_>, nulls: &NullIndices) -> Result<Option<Referenced>, Stop> {
        let Some(path) = substitute(self.path.steps(), nulls) else {
            return Ok(None);
        };
        let Some(value) = at(reads.payload, &path)? else {
            return Ok(None);
        };
        let not_string = NotCompatible::ReferenceNotString {
            placeholder: self.index,
        };
        let parsed = match self.kind {
            ReferenceKind::Plain => Parsed::Text(value.as_str().ok_or(not_string)?.to_owned()),
            #[cfg(feature = "scheme")]
            ReferenceKind::Data => return self.data(value).map(Some),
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
        Ok(Some(Referenced {
            text: value.written_compact(),
            parsed,
            #[cfg(feature = "scheme")]
            number: None,
        }))
    }

    /// A value template's referenced value of a claim without a value type: a string as
    /// written, a number as its exact decimal text.
    #[cfg(feature = "scheme")]
    fn data(&self, value: &Node<'_>) -> Result<Referenced, Stop> {
        let number = match value {
            Node::String(text) => {
                return Ok(Referenced {
                    text: text.to_string(),
                    parsed: Parsed::Text(text.to_string()),
                    number: None,
                });
            }
            Node::Number(number) => number,
            _ => {
                return Err(NotCompatible::ReferenceNotString {
                    placeholder: self.index,
                }
                .into());
            }
        };
        let digits = NotCompatible::NumberDigits {
            placeholder: self.index,
        };
        let exact = Exact::of(number.text()).ok_or_else(|| digits.clone())?;
        let text = exact
            .fraction_digits()
            .and_then(|fraction| exact.text(fraction))
            .ok_or(digits)?;
        Ok(Referenced {
            parsed: Parsed::Text(text.clone()),
            text,
            number: Some(exact),
        })
    }
}
