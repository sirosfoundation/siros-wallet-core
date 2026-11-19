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
    /// Writes the table: its lines in its entries' order, and whether their keys count up by
    /// one.
    #[cfg(feature = "write")]
    fn encode(&self, out: &mut Writer) {
        let lines: Vec<&str> = self
            .entries
            .iter()
            .map(|entry| Self::part(&self.text, entry.key, entry.end))
            .collect();
        out.str(&lines.join("\n"));
        out.bool(self.first.is_some());
    }

    /// Reads a table [`Table::encode`] wrote: its entries are its lines, in their order.
    ///
    /// # Errors
    ///
    /// [`Undecoded::Value`] for a line without a key and a text and for counted keys that do
    /// not count up by one from an integer, [`Undecoded::Order`] for other keys that do not
    /// ascend as texts.
    fn decode(input: &mut Reader<'_>) -> Result<Self, Undecoded> {
        let text: String = input.str()?.to_owned();
        let counted = input.bool()?;
        let lines = text.bytes().filter(|byte| *byte == b'\n').count() + 1;
        let mut entries = Vec::with_capacity(lines);
        let mut first = None;
        let mut last: &[u8] = &[];
        let mut start = 0;
        for line in text.as_bytes().split(|byte| *byte == b'\n') {
            let space = line
                .iter()
                .position(|byte| *byte == b' ')
                .filter(|space| *space > 0 && space + 1 < line.len())
                .ok_or(Undecoded::Value)?;
            let (key, _) = line.split_at_checked(space).ok_or(Undecoded::Value)?;
            if counted {
                let first = match first {
                    Some(first) => first,
                    None => *first.insert(
                        std::str::from_utf8(key)
                            .ok()
                            .and_then(|key| key.parse::<i64>().ok())
                            .ok_or(Undecoded::Value)?,
                    ),
                };
                let at = i64::try_from(entries.len()).map_err(|_| Undecoded::Value)?;
                let counting = first.checked_add(at).ok_or(Undecoded::Value)?;
                if Digits::of(counting).as_str().as_bytes() != key {
                    return Err(Undecoded::Value);
                }
            } else if !entries.is_empty() && last >= key {
                return Err(Undecoded::Order);
            }
            last = key;
            let at = |offset: usize| u32::try_from(offset).map_err(|_| Undecoded::Value);
            entries.push(Entry {
                key: at(start)?,
                space: at(start + space)?,
                end: at(start + line.len())?,
            });
            start += line.len() + 1;
        }
        Ok(Self {
            text,
            entries,
            first,
        })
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
