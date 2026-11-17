//! Tables: each maps a key to a text. A table holds its text once and its entries in key order.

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

/// The tables of a set of schemas, each under its name, in the order their sources define them.
#[derive(Debug, Clone, Default)]
pub(crate) struct Tables(Vec<(Box<str>, Table)>);

impl Tables {
    /// No table.
    pub(crate) const fn new() -> Self {
        Self(Vec::new())
    }

    /// Defines the table `name` of `text`'s lines; `false` for a text that is no table and a name
    /// a table has.
    pub(crate) fn define(&mut self, name: &str, text: String) -> bool {
        match Table::of(text) {
            Some(table) if self.at(name).is_none() => {
                self.0.push((name.into(), table));
                true
            }
            _ => false,
        }
    }

    /// The number of the table `name`.
    pub(crate) fn at(&self, name: &str) -> Option<u16> {
        let at = self.0.iter().position(|(table, _)| **table == *name)?;
        u16::try_from(at).ok()
    }

    /// The table of the number `at`.
    pub(crate) fn get(&self, at: u16) -> Option<&Table> {
        self.0.get(usize::from(at)).map(|(_, table)| table)
    }
}
