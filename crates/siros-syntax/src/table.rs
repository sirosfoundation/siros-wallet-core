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
/// `first`, or by bisection over keys that ascend strictly as bytes, which stand from `keys` in
/// the index's bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Keys {
    Counted { first: i64 },
    Keyed { keys: usize },
}

/// A table's index, its bytes as [`Index::decode`] reads them: how it finds an entry, and where
/// each entry's text ends among the table's texts. Only [`Index::decode`] and a source's table
/// make one: it holds at least one entry, its keys are UTF-8 without a space or a line break,
/// its keys ascend strictly, and its ends ascend strictly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Index {
    bytes: Box<[u8]>,
    keys: Keys,
    count: usize,
    width: usize,
    texts: u32,
}

/// The bytes before a keyed index's records, and before a counted index's ends.
const KEYED: usize = 6;
const COUNTED: usize = 14;

impl Index {
    /// The index `bytes` hold whole, held as they are.
    ///
    /// # Errors
    ///
    /// [`Undecoded::End`] for bytes that end inside it, [`Undecoded::Tag`] for an unknown kind,
    /// [`Undecoded::Trailing`] for bytes after a counted index's ends, and [`Undecoded::Value`]
    /// for no entry, a width other than 2 and 4, and counted keys past an `i64`. The writer
    /// checks its keys and ends (`Index::check`, feature `write`).
    pub fn decode(bytes: impl Into<Box<[u8]>>) -> Result<Self, Undecoded> {
        let bytes = bytes.into();
        let (&count, rest) = bytes.split_first_chunk::<4>().ok_or(Undecoded::End)?;
        let count = usize::try_from(u32::from_le_bytes(count)).map_err(|_| Undecoded::Value)?;
        let &[kind, width] = rest.first_chunk::<2>().ok_or(Undecoded::End)?;
        let width = usize::from(width);
        if count == 0 || !matches!(width, 2 | 4) {
            return Err(Undecoded::Value);
        }
        let words = count.checked_mul(width).ok_or(Undecoded::Value)?;
        let keys = match kind {
            0 => {
                let keys = words
                    .checked_mul(2)
                    .and_then(|records| records.checked_add(KEYED))
                    .ok_or(Undecoded::Value)?;
                if keys > bytes.len() {
                    return Err(Undecoded::End);
                }
                Keys::Keyed { keys }
            }
            1 => {
                let (&first, _) = bytes
                    .get(KEYED..)
                    .and_then(<[u8]>::split_first_chunk::<8>)
                    .ok_or(Undecoded::End)?;
                let first = i64::from_le_bytes(first);
                let last = i64::try_from(count - 1).map_err(|_| Undecoded::Value)?;
                if first.checked_add(last).is_none() {
                    return Err(Undecoded::Value);
                }
                let end = words.checked_add(COUNTED).ok_or(Undecoded::Value)?;
                match bytes.len().cmp(&end) {
                    std::cmp::Ordering::Less => return Err(Undecoded::End),
                    std::cmp::Ordering::Greater => return Err(Undecoded::Trailing),
                    std::cmp::Ordering::Equal => {}
                }
                Keys::Counted { first }
            }
            tag => return Err(Undecoded::Tag { tag }),
        };
        let mut index = Self {
            bytes,
            keys,
            count,
            width,
            texts: 0,
        };
        // `count` is above 0.
        let last = index.text_end(count - 1).ok_or(Undecoded::End)?;
        index.texts = u32::try_from(last).map_err(|_| Undecoded::Value)?;
        Ok(index)
    }

    /// Checks its keys and ends (feature `write`): what a writer checks of each index it writes,
    /// and [`Index::decode`] trusts.
    ///
    /// # Errors
    ///
    /// [`Undecoded::Text`] for keys that are no UTF-8, [`Undecoded::Order`] for keys that do not
    /// ascend strictly, and [`Undecoded::Value`] for ends that do not ascend strictly from above
    /// 0 or do not end at the keys' end, and a key that holds a space or a line break or ends
    /// inside a character.
    #[cfg(feature = "write")]
    pub fn check(&self) -> Result<(), Undecoded> {
        self.checked().map(drop)
    }

    /// The count of bytes of its texts, once its ends ascend strictly from above 0 and its keys
    /// are UTF-8 without a space or a line break, end where their ends do and ascend strictly.
    fn checked(&self) -> Result<u32, Undecoded> {
        match self.width {
            2 => self.checked_in::<2>(),
            _ => self.checked_in::<4>(),
        }
    }

    /// [`Index::checked`] for ends of `W` bytes.
    fn checked_in<const W: usize>(&self) -> Result<u32, Undecoded> {
        let (records, keys) = match self.keys {
            Keys::Counted { .. } => (self.bytes.get(COUNTED..), None),
            Keys::Keyed { keys } => (self.bytes.get(KEYED..keys), self.bytes.get(keys..)),
        };
        let mut ends = records
            .ok_or(Undecoded::End)?
            .as_chunks::<W>()
            .0
            .iter()
            .map(|word| {
                let mut end = [0; 4];
                for (to, from) in end.iter_mut().zip(word) {
                    *to = *from;
                }
                u32::from_le_bytes(end)
            });
        let keys = keys
            .map(|keys| {
                let text = std::str::from_utf8(keys).map_err(|_| Undecoded::Text)?;
                if keys.iter().any(|byte| *byte == b' ' || *byte == b'\n') {
                    return Err(Undecoded::Value);
                }
                Ok((text, keys))
            })
            .transpose()?;
        let (mut text, mut key) = (0, 0);
        let mut before: &[u8] = &[];
        for _ in 0..self.count {
            if let Some((written, keys)) = keys {
                let end = ends.next().ok_or(Undecoded::Value)?;
                let at = usize::try_from(end).map_err(|_| Undecoded::Value)?;
                let held = (end > key && written.is_char_boundary(at))
                    .then(|| keys.get(usize::try_from(key).ok()?..at))
                    .flatten()
                    .ok_or(Undecoded::Value)?;
                if !before.is_empty() && before >= held {
                    return Err(Undecoded::Order);
                }
                (before, key) = (held, end);
            }
            let end = ends.next().ok_or(Undecoded::Value)?;
            if end <= text {
                return Err(Undecoded::Value);
            }
            text = end;
        }
        match keys {
            Some((_, keys)) if usize::try_from(key).ok() != Some(keys.len()) => {
                Err(Undecoded::Value)
            }
            Some(_) | None => Ok(text),
        }
    }

    /// The end `word` holds among its records.
    fn word(&self, from: usize, word: usize) -> Option<usize> {
        let at = word.checked_mul(self.width)?.checked_add(from)?;
        let end = match *self.bytes.get(at..at.checked_add(self.width)?)? {
            [a, b] => u32::from(u16::from_le_bytes([a, b])),
            [a, b, c, d] => u32::from_le_bytes([a, b, c, d]),
            _ => return None,
        };
        usize::try_from(end).ok()
    }

    /// Where the text of the entry at `at` ends among the texts.
    fn text_end(&self, at: usize) -> Option<usize> {
        match self.keys {
            Keys::Counted { .. } => self.word(COUNTED, at),
            Keys::Keyed { .. } => self.word(KEYED, at.checked_mul(2)?.checked_add(1)?),
        }
    }

    /// Where the key of the entry at `at` ends among keys searched by bisection.
    fn key_end(&self, at: usize) -> Option<usize> {
        self.word(KEYED, at.checked_mul(2)?)
    }

    /// The key of the entry at `at` of keys searched by bisection.
    fn key_of(&self, at: usize) -> Option<&str> {
        let Keys::Keyed { keys } = self.keys else {
            return None;
        };
        let start = match at.checked_sub(1) {
            Some(before) => self.key_end(before)?,
            None => 0,
        };
        let end = self.key_end(at)?;
        let keys = self.bytes.get(keys..)?;
        // `checked` found the keys UTF-8 and each end a character's.
        std::str::from_utf8(keys.get(start..end)?).ok()
    }

    /// The index of `entries`, each its key and the end of its text: keys that count up by one
    /// from `first`, or keys searched by bisection; each end in 2 bytes where every end fits
    /// them. `None` for no entry, more than a `u32` counts, and ends or keys that break the
    /// rules of [`Index::decode`] or [`Index::checked`].
    fn of(first: Option<i64>, entries: &[(&str, u32)]) -> Option<Self> {
        let keys = entries.iter().try_fold(0_u32, |length, (key, _)| {
            length.checked_add(u32::try_from(key.len()).ok()?)
        })?;
        let texts = entries.last().map_or(0, |(_, end)| *end);
        let widest = match first {
            Some(_) => texts,
            None => keys.max(texts),
        };
        let wide = u16::try_from(widest).is_err();
        let put = |out: &mut Vec<u8>, end: u32| match u16::try_from(end) {
            Ok(end) if !wide => out.extend_from_slice(&end.to_le_bytes()),
            Ok(_) | Err(_) => out.extend_from_slice(&end.to_le_bytes()),
        };
        let mut out = Vec::new();
        out.extend_from_slice(&u32::try_from(entries.len()).ok()?.to_le_bytes());
        match first {
            Some(first) => {
                out.extend_from_slice(&[1, if wide { 4 } else { 2 }]);
                out.extend_from_slice(&first.to_le_bytes());
                for (_, end) in entries {
                    put(&mut out, *end);
                }
            }
            None => {
                out.extend_from_slice(&[0, if wide { 4 } else { 2 }]);
                let mut key = 0_u32;
                for (written, end) in entries {
                    key = key.checked_add(u32::try_from(written.len()).ok()?)?;
                    put(&mut out, key);
                    put(&mut out, *end);
                }
                for (written, _) in entries {
                    out.extend_from_slice(written.as_bytes());
                }
            }
        }
        let index = Self::decode(out).ok()?;
        (index.checked().ok()? == index.texts).then_some(index)
    }

    /// Its bytes, as [`Index::decode`] reads them.
    #[cfg(feature = "write")]
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        self.bytes.to_vec()
    }

    /// The count of bytes of its texts.
    #[must_use]
    pub const fn texts(&self) -> u32 {
        self.texts
    }

    /// The count of entries.
    #[must_use]
    pub const fn count(&self) -> usize {
        self.count
    }

    /// The place of the entry whose key is `key`'s text.
    pub(crate) fn find(&self, key: &Field<'_>) -> Option<usize> {
        match self.keys {
            Keys::Counted { first } => {
                let at = usize::try_from(key.index()?.checked_sub(first)?).ok()?;
                (at < self.count).then_some(at)
            }
            Keys::Keyed { .. } => key.key(|key| {
                let mut low = 0;
                let mut high = self.count;
                while low < high {
                    let middle = low + (high - low) / 2;
                    match self.key_of(middle)?.cmp(key) {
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
            Some(before) => self.text_end(before)?,
            None => 0,
        };
        let end = self.text_end(at)?;
        Some(u32::try_from(start).ok()?..u32::try_from(end).ok()?)
    }

    /// Each entry's text end, in order.
    fn ends(&self) -> impl Iterator<Item = Option<usize>> {
        (0..self.count).map(|at| self.text_end(at))
    }

    /// The one key that writes `key`'s text in either case of its ASCII letters; `None` for no
    /// such key and for two.
    pub(crate) fn folded(&self, key: &Field<'_>) -> Option<Cow<'_, str>> {
        match self.keys {
            Keys::Counted { first } => {
                let at = i64::try_from(self.find(key)?).ok()?;
                let counted = Digits::of(first.checked_add(at)?);
                key.key(|text| text == counted.as_str())
                    .then(|| Cow::Owned(counted.as_str().to_owned()))
            }
            Keys::Keyed { .. } => key.key(|key| {
                let mut keys = (0..self.count)
                    .filter_map(|at| self.key_of(at))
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
                .ends()
                .all(|end| end.is_some_and(|end| texts.is_char_boundary(end)))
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
        let mut texts = String::new();
        let mut entries = Vec::with_capacity(lines.len());
        for (key, text) in &lines {
            texts.push_str(text);
            entries.push((*key, u32::try_from(texts.len()).ok()?));
        }
        let index = Index::of(counted, &entries)?;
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
