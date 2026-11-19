//! Tables: each maps a key to a text. A table is its index, which finds an entry, and its texts,
//! each entry's text after the one before it. A reader holds an index in memory and reads a text
//! where the table lies ([`Lookups`]).
//!
//! An index's bytes ([`Index::decode`]) are little-endian: the count of entries (4 bytes, at
//! least 1); the kind (1 byte), `0` for keys searched by bisection and `1` for keys that count up
//! by one; the width of an end (1 byte), 2 or 4; for counted keys, the first key (8 bytes) and
//! each entry's text end; for other keys, each entry's key end and text end, then the keys. An
//! end counts from the start of the keys or of the texts, and is past the end before it.

use std::borrow::Cow;
use std::convert::Infallible;
use std::ops::Range;

#[cfg(feature = "write")]
use crate::code::Writer;
use crate::code::{Reader, Undecoded};
use crate::number::{Digits, Field};

/// How a table finds an entry: by its key's place among keys that count up by one from
/// `first`, or by bisection over keys that ascend strictly as bytes, each ending at its end.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Keys {
    Counted { first: i64 },
    Keyed { keys: Box<str>, ends: Box<[u32]> },
}

/// A table's index: how it finds an entry, and where each entry's text ends among the table's
/// texts. Only [`Index::decode`] and a source's table make one: it holds at least one entry, its
/// keys are UTF-8 without a space or a line break, its keys ascend strictly, and its ends ascend
/// strictly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Index {
    keys: Keys,
    texts: Box<[u32]>,
}

/// The ends `bytes` hold, each `width` bytes; `None` for bytes no whole count of ends fills.
fn ends(bytes: &[u8], width: usize) -> Option<Vec<u32>> {
    if width == 0 || !bytes.len().is_multiple_of(width) {
        return None;
    }
    bytes
        .chunks_exact(width)
        .map(|word| match *word {
            [a, b] => Some(u32::from(u16::from_le_bytes([a, b]))),
            [a, b, c, d] => Some(u32::from_le_bytes([a, b, c, d])),
            _ => None,
        })
        .collect()
}

/// Whether `ends` ascend strictly from above 0 and the last is `last`.
fn ascending(ends: &[u32], last: usize) -> bool {
    let mut before = 0;
    ends.iter().all(|end| {
        let up = *end > before;
        before = *end;
        up
    }) && usize::try_from(before).ok() == Some(last)
}

impl Index {
    /// The index `bytes` hold whole.
    ///
    /// # Errors
    ///
    /// [`Undecoded::End`] for bytes that end inside it, [`Undecoded::Tag`] for an unknown kind,
    /// [`Undecoded::Text`] for keys that are no UTF-8, [`Undecoded::Order`] for keys that do not
    /// ascend strictly, and [`Undecoded::Value`] for no entry, a width other than 2 and 4, ends
    /// that do not ascend strictly or do not end at the keys' end, a key that holds a space or a
    /// line break or ends inside a character, and counted keys past an `i64`.
    pub fn decode(bytes: &[u8]) -> Result<Self, Undecoded> {
        let (&count, rest) = bytes.split_first_chunk::<4>().ok_or(Undecoded::End)?;
        let count = usize::try_from(u32::from_le_bytes(count)).map_err(|_| Undecoded::Value)?;
        let (&[kind, width], rest) = rest.split_first_chunk::<2>().ok_or(Undecoded::End)?;
        let width = usize::from(width);
        if count == 0 || !matches!(width, 2 | 4) {
            return Err(Undecoded::Value);
        }
        let words = count.checked_mul(width).ok_or(Undecoded::Value)?;
        let (keys, texts) = match kind {
            0 => {
                let records = words.checked_mul(2).ok_or(Undecoded::Value)?;
                let (records, keys) = rest.split_at_checked(records).ok_or(Undecoded::End)?;
                let records = ends(records, width).ok_or(Undecoded::Value)?;
                let (ends, texts): (Vec<u32>, Vec<u32>) = records
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|[key, text]| (*key, *text))
                    .unzip();
                let keys = std::str::from_utf8(keys).map_err(|_| Undecoded::Text)?;
                (Self::keyed(keys, ends)?, texts)
            }
            1 => {
                let (&first, rest) = rest.split_first_chunk::<8>().ok_or(Undecoded::End)?;
                let first = i64::from_le_bytes(first);
                let last = i64::try_from(count - 1).map_err(|_| Undecoded::Value)?;
                if first.checked_add(last).is_none() {
                    return Err(Undecoded::Value);
                }
                let (texts, trailing) = rest.split_at_checked(words).ok_or(Undecoded::End)?;
                if !trailing.is_empty() {
                    return Err(Undecoded::Trailing);
                }
                (
                    Keys::Counted { first },
                    ends(texts, width).ok_or(Undecoded::Value)?,
                )
            }
            tag => return Err(Undecoded::Tag { tag }),
        };
        let total = texts.last().map_or(0, |end| *end);
        let total = usize::try_from(total).map_err(|_| Undecoded::Value)?;
        if texts.len() != count || !ascending(&texts, total) {
            return Err(Undecoded::Value);
        }
        Ok(Self {
            keys,
            texts: texts.into(),
        })
    }

    /// The keys of `keys` that end at `ends`, checked.
    fn keyed(keys: &str, ends: Vec<u32>) -> Result<Keys, Undecoded> {
        let bounded = ascending(&ends, keys.len())
            && ends
                .iter()
                .all(|end| usize::try_from(*end).is_ok_and(|end| keys.is_char_boundary(end)))
            && !keys.bytes().any(|byte| byte == b' ' || byte == b'\n');
        if !bounded {
            return Err(Undecoded::Value);
        }
        let count = ends.len();
        let held = Keys::Keyed {
            keys: keys.into(),
            ends: ends.into(),
        };
        for at in 1..count {
            let before = Self::key_of(&held, at - 1).ok_or(Undecoded::Value)?;
            let key = Self::key_of(&held, at).ok_or(Undecoded::Value)?;
            if before >= key {
                return Err(Undecoded::Order);
            }
        }
        Ok(held)
    }

    /// The key of the entry at `at` of keys searched by bisection.
    fn key_of(keys: &Keys, at: usize) -> Option<&str> {
        let Keys::Keyed { keys, ends } = keys else {
            return None;
        };
        let start = match at.checked_sub(1) {
            Some(before) => usize::try_from(*ends.get(before)?).ok()?,
            None => 0,
        };
        let end = usize::try_from(*ends.get(at)?).ok()?;
        keys.get(start..end)
    }

    /// Writes the index, each end in 2 bytes where every end fits them.
    #[cfg(feature = "write")]
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let last = |ends: &[u32]| ends.last().map_or(0, |end| *end);
        let widest = match &self.keys {
            Keys::Counted { .. } => last(&self.texts),
            Keys::Keyed { ends, .. } => last(ends).max(last(&self.texts)),
        };
        let wide = u16::try_from(widest).is_err();
        let put = |out: &mut Vec<u8>, end: u32| match u16::try_from(end) {
            Ok(end) if !wide => out.extend_from_slice(&end.to_le_bytes()),
            Ok(_) | Err(_) => out.extend_from_slice(&end.to_le_bytes()),
        };
        let mut out = Vec::new();
        // Its ends ascend strictly within a `u32`, so a `u32` counts its entries.
        let count = self.texts.len() as u32;
        out.extend_from_slice(&count.to_le_bytes());
        match &self.keys {
            Keys::Counted { first } => {
                out.extend_from_slice(&[1, if wide { 4 } else { 2 }]);
                out.extend_from_slice(&first.to_le_bytes());
                for end in &self.texts {
                    put(&mut out, *end);
                }
            }
            Keys::Keyed { keys, ends } => {
                out.extend_from_slice(&[0, if wide { 4 } else { 2 }]);
                for (key, text) in ends.iter().zip(&self.texts) {
                    put(&mut out, *key);
                    put(&mut out, *text);
                }
                out.extend_from_slice(keys.as_bytes());
            }
        }
        out
    }

    /// The count of bytes of its texts.
    #[must_use]
    pub fn texts(&self) -> u32 {
        self.texts.last().map_or(0, |end| *end)
    }

    /// The count of entries.
    #[must_use]
    pub fn count(&self) -> usize {
        self.texts.len()
    }

    /// The place of the entry whose key is `key`'s text.
    pub(crate) fn find(&self, key: &Field<'_>) -> Option<usize> {
        match &self.keys {
            Keys::Counted { first } => {
                let at = usize::try_from(key.index()?.checked_sub(*first)?).ok()?;
                (at < self.count()).then_some(at)
            }
            Keys::Keyed { ends, .. } => key.key(|key| {
                let mut low = 0;
                let mut high = ends.len();
                while low < high {
                    let middle = low + (high - low) / 2;
                    match Self::key_of(&self.keys, middle)?.cmp(key) {
                        std::cmp::Ordering::Less => low = middle + 1,
                        std::cmp::Ordering::Greater => high = middle,
                        std::cmp::Ordering::Equal => return Some(middle),
                    }
                }
                None
            }),
        }
    }

    /// Where the text of the entry at `at` stands among the texts.
    #[must_use]
    pub fn span(&self, at: usize) -> Option<Range<u32>> {
        let start = match at.checked_sub(1) {
            Some(before) => *self.texts.get(before)?,
            None => 0,
        };
        Some(start..*self.texts.get(at)?)
    }

    /// The one key that writes `key`'s text in either case of its ASCII letters; `None` for no
    /// such key and for two.
    pub(crate) fn folded(&self, key: &Field<'_>) -> Option<Cow<'_, str>> {
        match &self.keys {
            Keys::Counted { first } => {
                let at = i64::try_from(self.find(key)?).ok()?;
                let counted = Digits::of(first.checked_add(at)?);
                key.key(|text| text == counted.as_str())
                    .then(|| Cow::Owned(counted.as_str().to_owned()))
            }
            Keys::Keyed { .. } => key.key(|key| {
                let mut keys = (0..self.count())
                    .filter_map(|at| Self::key_of(&self.keys, at))
                    .filter(|held| held.eq_ignore_ascii_case(key));
                let found = keys.next()?;
                keys.next().is_none().then_some(Cow::Borrowed(found))
            }),
        }
    }
}

/// The tables an expression reads, by number: their indexes, and the texts of their entries.
///
/// # Implementing
///
/// `index` gives the index of a table, `text` the text of an entry its index holds. A text
/// holds no line break.
pub trait Lookups {
    /// What a failed read of a text gives.
    type Error;

    /// The index of the table `table`; `None` for a number of no table.
    fn index(&self, table: u16) -> Option<&Index>;

    /// The text of the entry at `entry` of the table `table`; `None` for a number of no table
    /// and an entry past its index.
    ///
    /// # Errors
    ///
    /// The failure of the read of the text.
    fn text(&self, table: u16, entry: usize) -> Result<Option<Cow<'_, str>>, Self::Error>;

    /// The texts of the table `table`, each entry's after the one before it; `None` for a
    /// number of no table.
    ///
    /// # Errors
    ///
    /// The failure of the read of the texts.
    fn texts(&self, table: u16) -> Result<Option<Cow<'_, str>>, Self::Error>;
}

impl<T: Lookups + ?Sized> Lookups for &T {
    type Error = T::Error;

    fn index(&self, table: u16) -> Option<&Index> {
        (**self).index(table)
    }

    fn text(&self, table: u16, entry: usize) -> Result<Option<Cow<'_, str>>, Self::Error> {
        (**self).text(table, entry)
    }

    fn texts(&self, table: u16) -> Result<Option<Cow<'_, str>>, Self::Error> {
        (**self).texts(table)
    }
}

/// A table in memory: its number, its index and its texts, each entry's text a whole line of
/// UTF-8.
#[derive(Debug, Clone)]
struct Table {
    number: u16,
    index: Index,
    texts: Box<str>,
}

impl Table {
    /// The table `number` of `index` and `texts`; `None` for texts of another length than the
    /// index gives, and for a text that ends inside a character or holds a line break.
    fn new(number: u16, index: Index, texts: Box<str>) -> Option<Self> {
        let whole = usize::try_from(index.texts()).ok() == Some(texts.len())
            && index
                .texts
                .iter()
                .all(|end| usize::try_from(*end).is_ok_and(|end| texts.is_char_boundary(end)))
            && !texts.contains('\n');
        whole.then_some(Self {
            number,
            index,
            texts,
        })
    }

    /// The table `number` of `text`'s lines, each `key text`; `None` for a line without a key
    /// and a text, a key given twice, and a text past 4 GiB. Keys that count up by one from an
    /// integer stand in that order, any other keys ascending as bytes.
    fn of(number: u16, text: &str) -> Option<Self> {
        let mut lines: Vec<(&str, &str)> = Vec::new();
        for line in text.split('\n') {
            let (key, rest) = line.split_once(' ')?;
            if key.is_empty() || rest.is_empty() {
                return None;
            }
            lines.push((key, rest));
        }
        let first = lines.first().and_then(|(key, _)| key.parse::<i64>().ok());
        let counted = first.filter(|first| {
            lines.iter().enumerate().all(|(at, (key, _))| {
                i64::try_from(at)
                    .ok()
                    .and_then(|at| first.checked_add(at))
                    .is_some_and(|counting| Digits::of(counting).as_str() == *key)
            })
        });
        if counted.is_none() {
            lines.sort_unstable_by_key(|(key, _)| *key);
            if lines
                .windows(2)
                .any(|pair| matches!(pair, [a, b] if a.0 == b.0))
            {
                return None;
            }
        }
        let at = |offset: usize| u32::try_from(offset).ok();
        let mut texts = String::new();
        let mut ends = Vec::with_capacity(lines.len());
        for (_, text) in &lines {
            texts.push_str(text);
            ends.push(at(texts.len())?);
        }
        let keys = match counted {
            Some(first) => Keys::Counted { first },
            None => {
                let mut keys = String::new();
                let mut key_ends = Vec::with_capacity(lines.len());
                for (key, _) in &lines {
                    keys.push_str(key);
                    key_ends.push(at(keys.len())?);
                }
                Keys::Keyed {
                    keys: keys.into(),
                    ends: key_ends.into(),
                }
            }
        };
        let index = Index {
            keys,
            texts: ends.into(),
        };
        Self::new(number, index, texts.into())
    }

    /// The text of the entry at `at`.
    fn text(&self, at: usize) -> Option<&str> {
        let span = self.index.span(at)?;
        let start = usize::try_from(span.start).ok()?;
        let end = usize::try_from(span.end).ok()?;
        self.texts.get(start..end)
    }
}

/// Tables in memory, each under its number, ascending: those of a set of schemas, numbered in
/// the order their sources define them, or those a schema, rules or conditions read.
#[derive(Debug, Clone, Default)]
pub struct Tables(Vec<Table>);

impl Tables {
    /// No table.
    #[must_use]
    pub const fn new() -> Self {
        Self(Vec::new())
    }

    /// Adds the table of `text`'s lines after the others, under the number after the last's;
    /// `None` for a text that is no table and for more tables than a `u16` numbers.
    pub(crate) fn define(&mut self, text: &str) -> Option<u16> {
        let at = match self.0.last() {
            Some(last) => last.number.checked_add(1)?,
            None => 0,
        };
        self.0.push(Table::of(at, text)?);
        Some(at)
    }

    /// Adds the table `number` of `index` and `texts` after the others.
    ///
    /// # Errors
    ///
    /// [`Undecoded::Order`] for a number not past the last, and [`Undecoded::Value`] for texts
    /// of another length than the index gives, or with a text that ends inside a character or
    /// holds a line break.
    pub(crate) fn hold(
        &mut self,
        number: u16,
        index: Index,
        texts: Box<str>,
    ) -> Result<(), Undecoded> {
        if self.0.last().is_some_and(|last| last.number >= number) {
            return Err(Undecoded::Order);
        }
        self.0
            .push(Table::new(number, index, texts).ok_or(Undecoded::Value)?);
        Ok(())
    }

    fn get(&self, number: u16) -> Option<&Table> {
        let found = self
            .0
            .binary_search_by_key(&number, |table| table.number)
            .ok()?;
        self.0.get(found)
    }

    /// Whether it holds a table of the number `number`.
    pub(crate) fn holds(&self, number: u16) -> bool {
        self.get(number).is_some()
    }

    /// The tables of the numbers `read` gives, each once.
    pub(crate) fn of(&self, read: impl IntoIterator<Item = u16>) -> Self {
        let read: Vec<u16> = read.into_iter().collect();
        Self(
            self.0
                .iter()
                .filter(|table| read.contains(&table.number))
                .cloned()
                .collect(),
        )
    }

    /// Refuses tables other than those of the numbers `read` gives.
    ///
    /// # Errors
    ///
    /// [`Undecoded::Value`] for a table no number names; a number of no table the readers of
    /// the expressions refused before.
    pub(crate) fn exactly(&self, read: impl IntoIterator<Item = u16>) -> Result<(), Undecoded> {
        let read: Vec<u16> = read.into_iter().collect();
        if self.0.iter().all(|table| read.contains(&table.number)) {
            Ok(())
        } else {
            Err(Undecoded::Value)
        }
    }

    /// Each table's number, index and texts, ascending by number.
    pub fn iter(&self) -> impl Iterator<Item = (u16, &Index, &str)> {
        self.0
            .iter()
            .map(|table| (table.number, &table.index, &*table.texts))
    }

    /// The count of tables.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether it holds no table.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Writes each table under its number, ascending: the number, the index's bytes and the
    /// texts.
    #[cfg(feature = "write")]
    pub(crate) fn encode(&self, out: &mut Writer) {
        out.list(&self.0, |out, table| {
            out.u16(table.number);
            out.bytes(&table.index.encode());
            out.str(&table.texts);
        });
    }

    /// Reads the tables [`Tables::encode`] wrote.
    ///
    /// # Errors
    ///
    /// As [`Index::decode`] and [`Tables::hold`].
    pub(crate) fn decode(input: &mut Reader<'_>) -> Result<Self, Undecoded> {
        let mut tables = Self::new();
        let count = input.count()?;
        for _ in 0..count {
            let number = input.u16()?;
            let index = Index::decode(input.bytes()?)?;
            tables.hold(number, index, input.boxed()?)?;
        }
        Ok(tables)
    }
}

impl Lookups for Tables {
    type Error = Infallible;

    fn index(&self, table: u16) -> Option<&Index> {
        self.get(table).map(|table| &table.index)
    }

    fn text(&self, table: u16, entry: usize) -> Result<Option<Cow<'_, str>>, Infallible> {
        Ok(self
            .get(table)
            .and_then(|table| table.text(entry))
            .map(Cow::Borrowed))
    }

    fn texts(&self, table: u16) -> Result<Option<Cow<'_, str>>, Infallible> {
        Ok(self.get(table).map(|table| Cow::Borrowed(&*table.texts)))
    }
}
