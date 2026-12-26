//! Tables: each maps a key to a text. A table is its index, which finds an entry, and its texts,
//! each entry's text after the one before it. A reader walks the bytes of the tables an
//! expression reads where they lie ([`Tables`]), and bisects each index there.
//!
//! The bytes of tables ([`Tables::new`]) are a record of each table, ascending by number: the
//! number (2 bytes), the lengths of the index and of the texts (4 bytes each), the index and the
//! texts.
//!
//! An index's bytes ([`Index::decode`]) are little-endian: the count of entries (4 bytes, at
//! least 1); the kind (1 byte), `0` for keys searched by bisection and `1` for keys that count up
//! by one; the width of an end (1 byte), 2 or 4; for counted keys, the first key (8 bytes) and
//! each entry's text end; for other keys, each entry's key end and text end, then the keys. An
//! end counts from the start of the keys or of the texts, and is past the end before it.

use std::borrow::Cow;
use std::ops::Range;

use crate::code::Undecoded;
use crate::number::{Digits, Field};

/// How a table finds an entry: by its key's place among keys that count up by one from
/// `first`, or by bisection over keys that ascend strictly as bytes, which stand from `keys` in
/// the index's bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Keys {
    Counted { first: i64 },
    Keyed { keys: usize },
}

/// A table's index, read where its bytes lie, as [`Index::decode`] reads them: how it finds an
/// entry, and where each entry's text ends among the table's texts. The writer checks that it
/// holds at least one entry, that its keys are UTF-8 without a space or a line break and ascend
/// strictly, and that its ends ascend strictly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Index<'a> {
    bytes: &'a [u8],
    keys: Keys,
    count: usize,
    width: usize,
    texts: u32,
}

/// The bytes before a keyed index's records, and before a counted index's ends.
const KEYED: usize = 6;
const COUNTED: usize = 14;

impl<'a> Index<'a> {
    /// The index `bytes` hold whole, read where they lie.
    ///
    /// # Errors
    ///
    /// [`Undecoded::End`] for bytes that end inside it, [`Undecoded::Tag`] for an unknown kind,
    /// and [`Undecoded::Value`] for no entry, a width other than 2 and 4, and counted keys past
    /// an `i64`. The writer checks its keys, its ends and what follows them (`Index::check`,
    /// feature `write`).
    #[inline(never)]
    pub fn decode(bytes: &'a [u8]) -> Result<Self, Undecoded> {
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
                if end > bytes.len() {
                    return Err(Undecoded::End);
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
    /// ascend strictly, [`Undecoded::Trailing`] for bytes after a counted index's ends, and
    /// [`Undecoded::Value`] for ends that do not ascend strictly from above
    /// 0 or do not end at the keys' end, and a key that holds a space or a line break or ends
    /// inside a character.
    #[cfg(feature = "write")]
    pub fn check(&self) -> Result<(), Undecoded> {
        self.checked().map(drop)
    }

    /// The count of bytes of its texts, once its ends ascend strictly from above 0 and its keys
    /// are UTF-8 without a space or a line break, end where their ends do and ascend strictly.
    #[cfg(feature = "write")]
    fn checked(&self) -> Result<u32, Undecoded> {
        match self.width {
            2 => self.checked_in::<2>(),
            _ => self.checked_in::<4>(),
        }
    }

    /// [`Index::checked`] for ends of `W` bytes.
    #[cfg(feature = "write")]
    fn checked_in<const W: usize>(&self) -> Result<u32, Undecoded> {
        let (records, keys) = match self.keys {
            Keys::Counted { .. } => {
                if self.bytes.len() != COUNTED + self.count * W {
                    return Err(Undecoded::Trailing);
                }
                (self.bytes.get(COUNTED..), None)
            }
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
    ///
    /// # Errors
    ///
    /// [`Undecoded::End`] for a key past the index's bytes, and [`Undecoded::Text`] for one that
    /// is no UTF-8.
    fn key_of(&self, keys: usize, at: usize) -> Result<&'a str, Undecoded> {
        let start = match at.checked_sub(1) {
            Some(before) => self.key_end(before).ok_or(Undecoded::End)?,
            None => 0,
        };
        let end = self.key_end(at).ok_or(Undecoded::End)?;
        let bytes: &'a [u8] = self.bytes;
        let key = bytes
            .get(keys..)
            .and_then(|keys| keys.get(start..end))
            .ok_or(Undecoded::End)?;
        std::str::from_utf8(key).map_err(|_| Undecoded::Text)
    }

    /// The index of `entries`, each its key and the end of its text: keys that count up by one
    /// from `first`, or keys searched by bisection; each end in 2 bytes where every end fits
    /// them. `None` for no entry, more than a `u32` counts, and ends or keys that break the
    /// rules of [`Index::decode`] or [`Index::checked`].
    #[cfg(feature = "write")]
    fn of(first: Option<i64>, entries: &[(&str, u32)]) -> Option<Vec<u8>> {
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
        let index = Index::decode(&out).ok()?;
        let checked = index.checked().ok()? == index.texts;
        checked.then_some(out)
    }

    /// Its bytes, as [`Index::decode`] reads them.
    #[must_use]
    pub const fn bytes(&self) -> &'a [u8] {
        self.bytes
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
    ///
    /// # Errors
    ///
    /// As [`Index::key_of`].
    pub(crate) fn find(&self, key: &Field<'_>) -> Result<Option<usize>, Undecoded> {
        match self.keys {
            Keys::Counted { first } => Ok(key
                .index()
                .and_then(|index| index.checked_sub(first))
                .and_then(|at| usize::try_from(at).ok())
                .filter(|at| *at < self.count)),
            Keys::Keyed { keys } => {
                let key = key.key();
                let mut low = 0;
                let mut high = self.count;
                while low < high {
                    let middle = low + (high - low) / 2;
                    match self.key_of(keys, middle)?.cmp(&key) {
                        std::cmp::Ordering::Less => low = middle + 1,
                        std::cmp::Ordering::Greater => high = middle,
                        std::cmp::Ordering::Equal => return Ok(Some(middle)),
                    }
                }
                Ok(None)
            }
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
    #[cfg(feature = "write")]
    fn ends(&self) -> impl Iterator<Item = Option<usize>> {
        (0..self.count).map(|at| self.text_end(at))
    }

    /// The one key that writes `key`'s text in either case of its ASCII letters, as the table
    /// writes it; `None` for no such key and for two. Of keys that count up, the key of a text
    /// or a number is the text of the key, and of an integer the integer.
    ///
    /// # Errors
    ///
    /// As [`Index::key_of`].
    pub(crate) fn folded(&self, key: Field<'a>) -> Result<Option<Field<'a>>, Undecoded> {
        match self.keys {
            Keys::Counted { first } => {
                let counted = self
                    .find(&key)?
                    .and_then(|at| i64::try_from(at).ok())
                    .and_then(|at| first.checked_add(at));
                let Some(counted) = counted else {
                    return Ok(None);
                };
                let spelled = Digits::of(counted);
                Ok(match key.key() {
                    Cow::Borrowed(text) if text == spelled.as_str() => Some(Field::Text(text)),
                    Cow::Owned(text) if text == spelled.as_str() => Some(Field::Int(counted)),
                    Cow::Borrowed(_) | Cow::Owned(_) => None,
                })
            }
            Keys::Keyed { keys } => {
                let key = key.key();
                let mut found = None;
                for at in 0..self.count {
                    let held = self.key_of(keys, at)?;
                    if held.eq_ignore_ascii_case(&key) {
                        if found.is_some() {
                            return Ok(None);
                        }
                        found = Some(held);
                    }
                }
                Ok(found.map(Field::Text))
            }
        }
    }
}

/// A table, read where its bytes lie: its number, its index and its texts.
#[derive(Debug, Clone, Copy)]
struct Table<'a> {
    number: u16,
    index: Index<'a>,
    texts: &'a [u8],
}

/// The bytes of a table's record before its index: its number, and the lengths of its index and
/// of its texts.
const RECORD: usize = 10;

impl<'a> Table<'a> {
    /// The table whose record begins `bytes`, and the bytes after the record.
    ///
    /// # Errors
    ///
    /// [`Undecoded::End`] for a record past `bytes`, [`Undecoded::Value`] for texts of another
    /// length than the index gives, and as [`Index::decode`].
    fn first(bytes: &'a [u8]) -> Result<(Self, &'a [u8]), Undecoded> {
        let (&head, rest) = bytes.split_first_chunk::<RECORD>().ok_or(Undecoded::End)?;
        let [n0, n1, i0, i1, i2, i3, t0, t1, t2, t3] = head;
        let length = |word: [u8; 4]| usize::try_from(u32::from_le_bytes(word)).ok();
        let (index, rest) = length([i0, i1, i2, i3])
            .and_then(|length| rest.split_at_checked(length))
            .ok_or(Undecoded::End)?;
        let (texts, rest) = length([t0, t1, t2, t3])
            .and_then(|length| rest.split_at_checked(length))
            .ok_or(Undecoded::End)?;
        let index = Index::decode(index)?;
        if usize::try_from(index.texts()).ok() != Some(texts.len()) {
            return Err(Undecoded::Value);
        }
        let table = Self {
            number: u16::from_le_bytes([n0, n1]),
            index,
            texts,
        };
        Ok((table, rest))
    }

    /// The text of the entry at `at`.
    ///
    /// # Errors
    ///
    /// [`Undecoded::End`] for an entry past the index, and [`Undecoded::Text`] for a text that
    /// is no UTF-8.
    fn text(&self, at: usize) -> Result<&'a str, Undecoded> {
        let span = self.index.span(at).ok_or(Undecoded::End)?;
        let start = usize::try_from(span.start).map_err(|_| Undecoded::End)?;
        let end = usize::try_from(span.end).map_err(|_| Undecoded::End)?;
        let texts: &'a [u8] = self.texts;
        let text = texts.get(start..end).ok_or(Undecoded::End)?;
        std::str::from_utf8(text).map_err(|_| Undecoded::Text)
    }

    /// Whether each entry's text is a whole line of UTF-8: it ends at a character's end and
    /// holds no line break (feature `write`).
    #[cfg(feature = "write")]
    fn lined(&self) -> bool {
        std::str::from_utf8(self.texts).is_ok_and(|texts| {
            self.index
                .ends()
                .all(|end| end.is_some_and(|end| texts.is_char_boundary(end)))
                && !texts.contains('\n')
        })
    }
}

/// The index and the texts of the table of `text`'s lines, each `key text`; `None` for a line
/// without a key and a text, a key given twice, a text past 4 GiB and a text that holds a line
/// break. Keys that count up by one from an integer stand in that order, any other keys
/// ascending as bytes (feature `write`).
#[cfg(feature = "write")]
fn table_of(text: &str) -> Option<(Vec<u8>, String)> {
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
    Some((Index::of(counted, &entries)?, texts))
}

/// Tables, read where their bytes lie: a record of each, ascending by number (the module's
/// layout). A lookup walks the records to the table's own and bisects its index; the writer
/// checks the records' order and each table's index and texts (`Tables::check`, feature `write`).
#[derive(Debug, Clone, Copy, Default)]
pub struct Tables<'a> {
    bytes: &'a [u8],
}

impl<'a> Tables<'a> {
    /// The tables whose records are `bytes`.
    #[must_use]
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes }
    }

    /// The head of the record of the table `number` whose index and texts are `index` and
    /// `texts` bytes long, which they follow.
    #[must_use]
    pub fn record(number: u16, index: u32, texts: u32) -> [u8; RECORD] {
        let mut head = [0; RECORD];
        for (to, from) in head.iter_mut().zip(
            number
                .to_le_bytes()
                .into_iter()
                .chain(index.to_le_bytes())
                .chain(texts.to_le_bytes()),
        ) {
            *to = from;
        }
        head
    }

    /// The table numbered `number`.
    ///
    /// # Errors
    ///
    /// [`Undecoded::Number`] for a number of no table it holds, and as [`Table::first`].
    fn get(self, number: u16) -> Result<Table<'a>, Undecoded> {
        let mut rest = self.bytes;
        while !rest.is_empty() {
            let (table, after) = Table::first(rest)?;
            if table.number == number {
                return Ok(table);
            }
            rest = after;
        }
        Err(Undecoded::Number)
    }

    /// The index of the table numbered `table`.
    ///
    /// # Errors
    ///
    /// As [`Tables::get`].
    pub(crate) fn index(self, table: u16) -> Result<Index<'a>, Undecoded> {
        self.get(table).map(|table| table.index)
    }

    /// The text of the entry at `entry` of the table numbered `table`.
    ///
    /// # Errors
    ///
    /// As [`Tables::get`] and [`Table::text`].
    pub(crate) fn text(self, table: u16, entry: usize) -> Result<&'a str, Undecoded> {
        self.get(table)?.text(entry)
    }

    /// Its bytes, as [`Tables::new`] reads them.
    #[must_use]
    pub const fn bytes(self) -> &'a [u8] {
        self.bytes
    }

    /// Each table's number, index and texts, ascending by number.
    ///
    /// # Errors
    ///
    /// [`Undecoded::End`] for a record past the bytes, [`Undecoded::Value`] for texts of another
    /// length than the index gives, and as [`Index::decode`].
    pub fn each(self) -> impl Iterator<Item = Result<(u16, Index<'a>, &'a [u8]), Undecoded>> {
        let mut rest = self.bytes;
        std::iter::from_fn(move || {
            if rest.is_empty() {
                return None;
            }
            Some(Table::first(rest).map(|(table, after)| {
                rest = after;
                (table.number, table.index, table.texts)
            }))
        })
    }

    #[cfg(feature = "write")]
    /// The records of the tables of the numbers `read` gives, each once (feature `write`).
    ///
    /// # Errors
    ///
    /// As [`Table::first`].
    pub(crate) fn of(self, read: &[u16]) -> Result<Vec<u8>, Undecoded> {
        let mut held = HeldTables::new();
        for table in self.each() {
            let (number, index, texts) = table?;
            if read.contains(&number) {
                held.push(number, index.bytes(), texts)
                    .ok_or(Undecoded::Value)?;
            }
        }
        Ok(held.bytes)
    }

    /// Checks what a reader of the tables trusts (feature `write`): numbers that ascend
    /// strictly, each table's index's keys and ends ([`Index::check`]), and each entry's text a
    /// whole line.
    ///
    /// # Errors
    ///
    /// [`Undecoded::Order`] for numbers that do not ascend strictly, as [`Tables::each`] and
    /// [`Index::check`], and [`Undecoded::Value`] for a text that is no UTF-8, ends inside a
    /// character or holds a line break.
    #[cfg(feature = "write")]
    pub fn check(self) -> Result<(), Undecoded> {
        let mut rest = self.bytes;
        let mut before: Option<u16> = None;
        while !rest.is_empty() {
            let (table, after) = Table::first(rest)?;
            if before.is_some_and(|before| before >= table.number) {
                return Err(Undecoded::Order);
            }
            table.index.check()?;
            if !table.lined() {
                return Err(Undecoded::Value);
            }
            (before, rest) = (Some(table.number), after);
        }
        Ok(())
    }
}

/// Tables in memory (feature `write`), their records as [`Tables::new`] reads them: those of a
/// set of schemas, numbered in the order their sources define them.
#[cfg(feature = "write")]
#[derive(Debug, Clone, Default)]
pub struct HeldTables {
    bytes: Vec<u8>,
    last: Option<u16>,
}

#[cfg(feature = "write")]
impl HeldTables {
    /// No table.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            bytes: Vec::new(),
            last: None,
        }
    }

    /// Adds the table of `text`'s lines after the others, under the number after the last's;
    /// `None` for a text that is no table and for more tables than a `u16` numbers.
    pub(crate) fn define(&mut self, text: &str) -> Option<u16> {
        let at = match self.last {
            Some(last) => last.checked_add(1)?,
            None => 0,
        };
        let (index, texts) = table_of(text)?;
        self.push(at, &index, texts.as_bytes())?;
        self.last = Some(at);
        Some(at)
    }

    /// Appends the record of the table `number` of `index` and `texts`; `None` for an index or
    /// texts past 4 GiB.
    fn push(&mut self, number: u16, index: &[u8], texts: &[u8]) -> Option<()> {
        let head = Tables::record(
            number,
            u32::try_from(index.len()).ok()?,
            u32::try_from(texts.len()).ok()?,
        );
        self.bytes.extend_from_slice(&head);
        self.bytes.extend_from_slice(index);
        self.bytes.extend_from_slice(texts);
        Some(())
    }

    /// The tables it holds.
    #[must_use]
    pub fn tables(&self) -> Tables<'_> {
        Tables::new(&self.bytes)
    }
}
