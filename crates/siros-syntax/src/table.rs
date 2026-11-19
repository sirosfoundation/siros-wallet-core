//! Tables: each maps a key to a text. A table holds its text once and its entries in key order.

#[cfg(feature = "write")]
use crate::code::Writer;
use crate::code::{Reader, Undecoded};
use crate::number::{Digits, Field};

/// A table: its lines, each `key text`, and where each entry's key and text stand. Entries
/// whose keys count up by one from an integer stand in that order, after `first`, the lowest;
/// any other table's stand in the order of their keys as texts.
#[derive(Debug, Clone)]
pub(crate) struct Table {
    text: String,
    entries: Vec<Entry>,
    first: Option<i64>,
}

/// An entry of a table: where its key starts and ends, and where its text ends. Its text starts
/// one byte after its key.
#[derive(Debug, Clone, Copy)]
struct Entry {
    key: u32,
    space: u32,
    end: u32,
}

impl Table {
    /// The table of `text`'s lines; `None` for a line without a key and a text, a key given
    /// twice, and a text past 4 GiB.
    fn of(text: String) -> Option<Self> {
        let mut entries = Vec::new();
        let mut start = 0;
        let mut sorted = true;
        let mut last = "";
        let mut first = None;
        let mut next = None;
        for line in text.split('\n') {
            let (key, rest) = line.split_once(' ')?;
            if key.is_empty() || rest.is_empty() {
                return None;
            }
            sorted &= entries.is_empty() || last < key;
            last = key;
            if entries.is_empty() {
                first = key.parse::<i64>().ok();
                next = first;
            }
            next = match next {
                Some(counted) if Digits::of(counted).as_str() == key => counted.checked_add(1),
                Some(_) | None => {
                    first = None;
                    None
                }
            };
            entries.push(Entry {
                key: u32::try_from(start).ok()?,
                space: u32::try_from(start + key.len()).ok()?,
                end: u32::try_from(start + line.len()).ok()?,
            });
            start += line.len() + 1;
        }
        let mut table = Self {
            text: String::new(),
            entries,
            first,
        };
        if !sorted && first.is_none() {
            let key = |entry: &Entry| Self::part(&text, entry.key, entry.space);
            table.entries.sort_unstable_by(|a, b| key(a).cmp(key(b)));
            let twice = |pair: &[Entry]| match pair {
                [a, b] => key(a) == key(b),
                _ => false,
            };
            if table.entries.windows(2).any(twice) {
                return None;
            }
        }
        table.text = text;
        Some(table)
    }

    /// The part of `text` from `start` to `end`.
    fn part(text: &str, start: u32, end: u32) -> &str {
        usize::try_from(start)
            .ok()
            .zip(usize::try_from(end).ok())
            .and_then(|(start, end)| text.get(start..end))
            .unwrap_or_default()
    }

    /// The text of `key`.
    pub(crate) fn lookup(&self, key: &Field<'_>) -> Option<&str> {
        let found = match self.first {
            Some(first) => usize::try_from(key.index()?.checked_sub(first)?).ok()?,
            None => key.key(|key| {
                let key_of = |entry: &Entry| Self::part(&self.text, entry.key, entry.space);
                self.entries
                    .binary_search_by(|entry| key_of(entry).cmp(key))
                    .ok()
            })?,
        };
        let entry = self.entries.get(found)?;
        Some(Self::part(&self.text, entry.space + 1, entry.end))
    }
}

impl Table {
    /// Writes the table: its text, its entries in order, and its first key.
    #[cfg(feature = "write")]
    fn encode(&self, out: &mut Writer) {
        out.str(&self.text);
        out.list(&self.entries, |out, entry| {
            out.u32(entry.key);
            out.u32(entry.space);
            out.u32(entry.end);
        });
        out.option(self.first.as_ref(), |out, first| out.i64(*first));
    }

    /// Reads a table [`Table::encode`] wrote.
    ///
    /// # Errors
    ///
    /// [`Undecoded::Value`] for an entry outside the text or one whose key and text do not stand
    /// apart by a space, [`Undecoded::Order`] for entries out of their order: keys that count up
    /// by one from the first, else keys ascending as texts.
    fn decode(input: &mut Reader<'_>) -> Result<Self, Undecoded> {
        let text: String = input.str()?.to_owned();
        let entries = input.list(|input| {
            Ok(Entry {
                key: input.u32()?,
                space: input.u32()?,
                end: input.u32()?,
            })
        })?;
        let first = input.option(Reader::i64)?;
        let size = u32::try_from(text.len()).map_err(|_| Undecoded::Value)?;
        Self::tiled(&text, &entries, size)?;
        let mut last: Option<&str> = None;
        for (at, entry) in entries.iter().enumerate() {
            let apart = entry.key < entry.space
                && entry.space < entry.end
                && entry.end <= size
                && Self::part(&text, entry.space, entry.space + 1) == " ";
            let key = Self::part(&text, entry.key, entry.space);
            if !apart || key.is_empty() || Self::part(&text, entry.space + 1, entry.end).is_empty()
            {
                return Err(Undecoded::Value);
            }
            let ordered = match first {
                Some(first) => i64::try_from(at)
                    .ok()
                    .and_then(|at| first.checked_add(at))
                    .is_some_and(|counted| Digits::of(counted).as_str() == key),
                None => last.is_none_or(|last| last < key),
            };
            if !ordered {
                return Err(Undecoded::Order);
            }
            last = Some(key);
        }
        Ok(Self {
            text,
            entries,
            first,
        })
    }

    /// Refuses entries that do not tile `text`, of `size` bytes, line by line as [`Table::of`]
    /// reads it: by where their keys start, the first at 0, each after the line before, the
    /// last ending the text, a key without a space and no part across a line.
    ///
    /// # Errors
    ///
    /// [`Undecoded::Value`] for no entry and for entries that do not tile the text.
    fn tiled(text: &str, entries: &[Entry], size: u32) -> Result<(), Undecoded> {
        let mut starts: Vec<(u32, u32, u32)> = entries
            .iter()
            .map(|entry| (entry.key, entry.space, entry.end))
            .collect();
        starts.sort_unstable();
        let mut next = 0;
        for (key, space, end) in &starts {
            let line = Self::part(text, *key, *end);
            let held = Self::part(text, *key, *space);
            if *key != next || held.contains(' ') || line.contains('\n') {
                return Err(Undecoded::Value);
            }
            next = end.checked_add(1).ok_or(Undecoded::Value)?;
        }
        if starts.is_empty() || size.checked_add(1) != Some(next) {
            return Err(Undecoded::Value);
        }
        Ok(())
    }

    /// The one key that writes `key`'s text in either case of its ASCII letters; `None` for no
    /// such key and for two.
    pub(crate) fn key_folded(&self, key: &Field<'_>) -> Option<&str> {
        key.key(|key| {
            let mut keys = self
                .entries
                .iter()
                .map(|entry| Self::part(&self.text, entry.key, entry.space))
                .filter(|held| held.eq_ignore_ascii_case(key));
            let found = keys.next()?;
            keys.next().is_none().then_some(found)
        })
    }
}

/// Tables, each under its number, ascending: those of a set of schemas, numbered in the order
/// their sources define them, or those a schema, rules or conditions read.
#[derive(Debug, Clone, Default)]
pub(crate) struct Tables(Vec<(u16, Table)>);

impl Tables {
    /// No table.
    pub(crate) const fn new() -> Self {
        Self(Vec::new())
    }

    /// Adds the table of `text`'s lines after the others, under the number after the last;
    /// `None` for a text that is no table and for more tables than a `u16` numbers.
    pub(crate) fn define(&mut self, text: String) -> Option<u16> {
        let table = Table::of(text)?;
        let at = u16::try_from(self.0.len()).ok()?;
        self.0.push((at, table));
        Some(at)
    }

    /// The table of the number `at`.
    pub(crate) fn get(&self, at: u16) -> Option<&Table> {
        let found = self
            .0
            .binary_search_by_key(&at, |(number, _)| *number)
            .ok()?;
        self.0.get(found).map(|(_, table)| table)
    }

    /// Whether it holds a table of the number `at`.
    pub(crate) fn holds(&self, at: u16) -> bool {
        self.get(at).is_some()
    }

    /// The tables of the numbers `read` gives, each once.
    pub(crate) fn of(&self, read: impl IntoIterator<Item = u16>) -> Self {
        let mut numbers: Vec<u16> = read.into_iter().collect();
        numbers.sort_unstable();
        numbers.dedup();
        Self(
            numbers
                .into_iter()
                .filter_map(|at| Some((at, self.get(at)?.clone())))
                .collect(),
        )
    }

    /// The numbers, ascending.
    pub(crate) fn numbers(&self) -> impl Iterator<Item = u16> + '_ {
        self.0.iter().map(|(number, _)| *number)
    }

    /// Refuses tables other than those of the numbers `read` gives.
    ///
    /// # Errors
    ///
    /// [`Undecoded::Value`] for a table no number names; a number of no table the readers of
    /// the expressions refused before.
    pub(crate) fn exactly(&self, read: impl IntoIterator<Item = u16>) -> Result<(), Undecoded> {
        let mut numbers: Vec<u16> = read.into_iter().collect();
        numbers.sort_unstable();
        numbers.dedup();
        if self.numbers().eq(numbers) {
            Ok(())
        } else {
            Err(Undecoded::Value)
        }
    }

    /// Writes each table under its number, ascending.
    #[cfg(feature = "write")]
    pub(crate) fn encode(&self, out: &mut Writer) {
        out.list(&self.0, |out, (number, table)| {
            out.u16(*number);
            table.encode(out);
        });
    }

    /// Reads the tables [`Tables::encode`] wrote.
    ///
    /// # Errors
    ///
    /// As [`Table::decode`], and [`Undecoded::Order`] for numbers that do not ascend.
    pub(crate) fn decode(input: &mut Reader<'_>) -> Result<Self, Undecoded> {
        let tables: Vec<(u16, Table)> =
            input.list(|input| Ok((input.u16()?, Table::decode(input)?)))?;
        let ascending = tables
            .windows(2)
            .all(|pair| matches!(pair, [(a, _), (b, _)] if a < b));
        if !ascending {
            return Err(Undecoded::Order);
        }
        Ok(Self(tables))
    }
}
