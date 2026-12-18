//! Read patterns: a text read into fields.
//!
//! ```text
//! pattern     = *(text / "\{" / "\}" / "\\" / placeholder)
//! placeholder = "{" field ":" (digits / chars) "}" / "{:" schema "}"
//! digits      = ["-"] ("*" / count) ["." count]
//! chars       = "[" 1*(char ["-" char]) "]" [count]
//! count       = int ["-" [int]]
//! ```
//!
//! A pattern's bytes are read where they lie, a leaf at a time: the count of its leaves, then
//! each leaf, a tag (`0` text, `1` number, `2` characters) and its parts.

#[cfg(feature = "write")]
use crate::code::Writer;
use crate::code::{Reader, Undecoded};
use crate::number::{Field, Number};

/// How many characters a part takes: at least `least`, at most `most`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Count {
    least: usize,
    most: Option<usize>,
}

impl Count {
    /// Writes its least and its most.
    #[cfg(feature = "write")]
    fn encode(self, out: &mut Writer) {
        out.usize(self.least);
        out.option(self.most.as_ref(), |out, most| out.usize(*most));
    }

    /// Reads a count [`Count::encode`] wrote.
    ///
    /// # Errors
    ///
    /// The [`Undecoded`] rule the bytes break.
    fn decode(input: &mut Reader<'_>) -> Result<Self, Undecoded> {
        Ok(Self {
            least: input.usize()?,
            most: input.option(Reader::usize)?,
        })
    }

    /// Exactly one.
    #[cfg(feature = "write")]
    const ONE: Self = Self {
        least: 1,
        most: Some(1),
    };

    /// Whether its most is not below its least.
    #[cfg(feature = "write")]
    fn ordered(self) -> bool {
        self.most.is_none_or(|most| self.least <= most)
    }

    /// `count = int ["-" [int]]`.
    #[cfg(feature = "write")]
    fn parse(text: &str) -> Option<Self> {
        let (least, most) = match text.split_once('-') {
            None => (text, Some(text)),
            Some((least, "")) => (least, None),
            Some((least, most)) => (least, Some(most)),
        };
        let least = least.parse().ok()?;
        let most = most.map(str::parse).transpose().ok()?;
        let count = Self { least, most };
        count.ordered().then_some(count)
    }

    /// How many of the first bytes of `rest` it takes: as many as `admitted` admits, up to its
    /// most.
    fn run(self, rest: &[u8], admitted: impl Fn(u8) -> bool) -> usize {
        let most = self.most.unwrap_or(rest.len());
        rest.iter()
            .take(most)
            .take_while(|byte| admitted(**byte))
            .count()
    }
}

/// The integer digits a number part takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Integer {
    /// `*`: `0`, or digits that start with another digit.
    Natural,
    /// A count of digits.
    Digits(Count),
}

/// A part of a pattern that reads text: a literal, a number or a run of characters. A number and
/// a run of characters give the field of their slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Leaf<'b> {
    /// The text itself.
    Text(&'b str),
    /// A number: an optional minus sign, integer digits, and an optional point and fraction.
    Number {
        /// The slot of its field.
        slot: u16,
        /// Whether it takes a minus sign.
        signed: bool,
        /// Its integer digits.
        integer: Integer,
        /// Its fraction digits, when it takes a point.
        fraction: Option<Count>,
    },
    /// A run of characters of a set.
    Chars {
        /// The slot of its field.
        slot: u16,
        /// The set: ranges of bytes, each its low and its high byte.
        set: &'b [u8],
        /// How many characters.
        count: Count,
    },
}

/// A part of a pattern as its source writes it: a leaf's bytes, or the schema it includes.
#[cfg(feature = "write")]
#[derive(Debug)]
pub(crate) enum Piece<'t> {
    /// A leaf, encoded.
    Leaf(Vec<u8>),
    /// `{:schema}`.
    Include(&'t str),
}

/// Whether `name` names a field, a schema or a table: a lowercase letter, then lowercase
/// letters, digits and `_`.
#[cfg(feature = "write")]
pub(crate) fn is_name(name: &str) -> bool {
    name.starts_with(|c: char| c.is_ascii_lowercase())
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

/// The bytes of `leaf`.
#[cfg(feature = "write")]
fn encoded(leaf: &Leaf<'_>) -> Vec<u8> {
    let mut out = Writer::new();
    leaf.encode(&mut out);
    out.into_bytes()
}

/// The pattern `line` writes, each field's slot given by `slot`.
#[cfg(feature = "write")]
pub(crate) fn parse<'t>(
    line: &'t str,
    slot: &mut dyn FnMut(&str) -> Option<u16>,
) -> Option<Vec<Piece<'t>>> {
    let mut pieces = Vec::new();
    let mut text = String::new();
    let mut rest = line;
    while let Some(first) = rest.chars().next() {
        rest = rest.get(first.len_utf8()..)?;
        match first {
            '\\' => {
                let escaped = rest
                    .chars()
                    .next()
                    .filter(|c| matches!(c, '{' | '}' | '\\'))?;
                text.push(escaped);
                rest = rest.get(1..)?;
            }
            '{' => {
                let (body, after) = rest.split_once('}')?;
                if !text.is_empty() {
                    pieces.push(Piece::Leaf(encoded(&Leaf::Text(&text))));
                    text.clear();
                }
                pieces.push(placeholder(body, slot)?);
                rest = after;
            }
            '}' => return None,
            other => text.push(other),
        }
    }
    if !text.is_empty() {
        pieces.push(Piece::Leaf(encoded(&Leaf::Text(&text))));
    }
    Some(pieces)
}

/// The placeholder `body` writes between its braces.
#[cfg(feature = "write")]
fn placeholder<'t>(body: &'t str, slot: &mut dyn FnMut(&str) -> Option<u16>) -> Option<Piece<'t>> {
    let (field, spec) = body.split_once(':')?;
    if field.is_empty() {
        return is_name(spec).then_some(Piece::Include(spec));
    }
    if !is_name(field) {
        return None;
    }
    if let Some(chars) = spec.strip_prefix('[') {
        let (set, count) = chars.split_once(']')?;
        let count = if count.is_empty() {
            Count::ONE
        } else {
            Count::parse(count)?
        };
        let set = ranges(set.as_bytes())?;
        let slot = slot(field)?;
        return Some(Piece::Leaf(encoded(&Leaf::Chars {
            slot,
            set: &set,
            count,
        })));
    }
    let (signed, digits) = match spec.strip_prefix('-') {
        Some(digits) => (true, digits),
        None => (false, spec),
    };
    let (integer, fraction) = match digits.split_once('.') {
        Some((integer, fraction)) => (integer, Some(Count::parse(fraction)?)),
        None => (digits, None),
    };
    let integer = if integer == "*" {
        Integer::Natural
    } else {
        Integer::Digits(Count::parse(integer).filter(|count| count.least > 0)?)
    };
    Some(Piece::Leaf(encoded(&Leaf::Number {
        slot: slot(field)?,
        signed,
        integer,
        fraction,
    })))
}

/// The ranges `set` writes, each its low and its high byte: `a-z` is a range, any other byte is
/// itself.
#[cfg(feature = "write")]
fn ranges(mut set: &[u8]) -> Option<Vec<u8>> {
    let mut ranges = Vec::new();
    while let [first, rest @ ..] = set {
        match rest {
            [b'-', last, after @ ..] if first <= last => {
                ranges.extend_from_slice(&[*first, *last]);
                set = after;
            }
            _ => {
                ranges.extend_from_slice(&[*first, *first]);
                set = rest;
            }
        }
    }
    (!ranges.is_empty() && ranges.iter().all(u8::is_ascii)).then_some(ranges)
}

/// What a leaf read: its slot and field, when it gives one, and the offset after it.
pub(crate) struct Taken<'a> {
    pub(crate) field: Option<(u16, Field<'a>)>,
    pub(crate) end: usize,
}

impl<'b> Leaf<'b> {
    /// Writes the leaf: a tag, `0` text, `1` number, `2` characters, then its parts.
    #[cfg(feature = "write")]
    pub(crate) fn encode(&self, out: &mut Writer) {
        match *self {
            Self::Text(text) => {
                out.byte(0);
                out.str(text);
            }
            Self::Number {
                slot,
                signed,
                integer,
                fraction,
            } => {
                out.byte(1);
                out.u16(slot);
                out.bool(signed);
                match integer {
                    Integer::Natural => out.byte(0),
                    Integer::Digits(count) => {
                        out.byte(1);
                        count.encode(out);
                    }
                }
                out.option(fraction.as_ref(), |out, count| count.encode(out));
            }
            Self::Chars { slot, set, count } => {
                out.byte(2);
                out.u16(slot);
                out.usize(set.len() / 2);
                out.raw(set);
                count.encode(out);
            }
        }
    }

    /// Reads the leaf whose bytes `input` holds next.
    ///
    /// # Errors
    ///
    /// The [`Undecoded`] rule the bytes break: [`Undecoded::Tag`] for an unknown tag.
    pub(crate) fn decode(input: &mut Reader<'b>) -> Result<Self, Undecoded> {
        Ok(match input.byte()? {
            0 => Self::Text(input.str()?),
            1 => Self::Number {
                slot: input.u16()?,
                signed: input.bool()?,
                integer: match input.byte()? {
                    0 => Integer::Natural,
                    1 => Integer::Digits(Count::decode(input)?),
                    tag => return Err(Undecoded::Tag { tag }),
                },
                fraction: input.option(Count::decode)?,
            },
            2 => {
                let slot = input.u16()?;
                let ranges = input.count()?;
                let set = input.raw(ranges.checked_mul(2).ok_or(Undecoded::Count)?)?;
                Self::Chars {
                    slot,
                    set,
                    count: Count::decode(input)?,
                }
            }
            tag => return Err(Undecoded::Tag { tag }),
        })
    }

    /// Its slot, when it gives a field.
    pub(crate) const fn slot(&self) -> Option<u16> {
        match self {
            Self::Text(_) => None,
            Self::Number { slot, .. } | Self::Chars { slot, .. } => Some(*slot),
        }
    }

    /// The leaf with its slot through `to`; `None` for a slot `to` does not move.
    #[cfg(feature = "write")]
    pub(crate) fn moved(mut self, to: &dyn Fn(u16) -> Option<u16>) -> Option<Self> {
        if let Self::Number { slot, .. } | Self::Chars { slot, .. } = &mut self {
            *slot = to(*slot)?;
        }
        Some(self)
    }

    /// Whether it has the shape [`parse`] gives a leaf: a text that is not empty; integer
    /// digits whose count is above 0; a set of ranges whose low byte is not past its high one,
    /// within ASCII, and not empty; and counts whose most is not below their least.
    #[cfg(feature = "write")]
    pub(crate) fn shaped(&self) -> bool {
        match *self {
            Self::Text(text) => !text.is_empty(),
            Self::Number {
                integer, fraction, ..
            } => {
                let integer = match integer {
                    Integer::Natural => true,
                    Integer::Digits(count) => count.least > 0 && count.ordered(),
                };
                integer && fraction.is_none_or(Count::ordered)
            }
            Self::Chars { set, count, .. } => {
                let (pairs, rest) = set.as_chunks::<2>();
                !pairs.is_empty()
                    && rest.is_empty()
                    && pairs
                        .iter()
                        .all(|[low, high]| low <= high && high.is_ascii())
                    && count.ordered()
            }
        }
    }

    /// Reads `text` from `at`.
    ///
    /// # Errors
    ///
    /// The offset of the first byte it does not read.
    pub(crate) fn read<'a>(&self, text: &'a str, at: usize) -> Result<Taken<'a>, usize> {
        let rest = text.as_bytes().get(at..).ok_or(at)?;
        match *self {
            Self::Text(literal) => rest
                .starts_with(literal.as_bytes())
                .then(|| Taken {
                    field: None,
                    end: at + literal.len(),
                })
                .ok_or_else(|| {
                    let same = |(a, b): &(&u8, &u8)| a == b;
                    at + rest.iter().zip(literal.as_bytes()).take_while(same).count()
                }),
            Self::Chars { slot, set, count } => {
                let admitted = |byte| {
                    set.as_chunks::<2>()
                        .0
                        .iter()
                        .any(|[first, last]| (*first..=*last).contains(&byte))
                };
                let length = count.run(rest, admitted);
                let end = at + length;
                if length < count.least {
                    return Err(end);
                }
                let read = text.get(at..end).ok_or(at)?;
                Ok(Taken {
                    field: Some((slot, Field::Text(read))),
                    end,
                })
            }
            Self::Number {
                slot,
                signed,
                integer,
                fraction,
            } => {
                let negative = signed && rest.first() == Some(&b'-');
                let start = at + usize::from(negative);
                let digits = |from: usize, count: Count| {
                    let rest = text.as_bytes().get(from..).unwrap_or_default();
                    from + count.run(rest, |byte| byte.is_ascii_digit())
                };
                let whole = match integer {
                    Integer::Natural if text.as_bytes().get(start) == Some(&b'0') => start + 1,
                    Integer::Natural => digits(
                        start,
                        Count {
                            least: 1,
                            most: None,
                        },
                    ),
                    Integer::Digits(count) => digits(start, count),
                };
                let least = match integer {
                    Integer::Natural => 1,
                    Integer::Digits(count) => count.least,
                };
                if whole - start < least {
                    return Err(whole);
                }
                let pointed = text.as_bytes().get(whole) == Some(&b'.');
                let end = match fraction {
                    Some(count) if pointed => {
                        let end = digits(whole + 1, count);
                        if end - whole - 1 < count.least.max(1) {
                            return Err(end);
                        }
                        end
                    }
                    Some(count) if count.least > 0 => return Err(whole),
                    _ => whole,
                };
                let fraction = text.get(whole + 1..end).unwrap_or_default();
                let number = Number::new(
                    negative,
                    text.get(start..whole).ok_or(at)?,
                    fraction,
                    text.get(at..end).ok_or(at)?,
                );
                if negative && !number.is_negative() {
                    return Err(at);
                }
                Ok(Taken {
                    field: Some((slot, Field::Number(number))),
                    end,
                })
            }
        }
    }
}
