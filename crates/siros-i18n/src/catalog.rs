//! A catalog: a context compiled to bytes, which [`Context::open`](crate::Context::open) reads in
//! place, each part when a resolution needs it. Its layout follows gettext's `.mo` files: sorted
//! tables of fixed-size records, each the offset and length of a key and of its value, searched
//! by bisection where they lie. The crate documentation's "Catalogs" gives the format.

use std::borrow::Cow;
use std::fmt;
use std::io;

use siros_explain::Explain;
use siros_syntax::code::{Reader, Undecoded};
use siros_syntax::{Index as TableIndex, Schema, Tables};

use crate::compile;
#[cfg(feature = "write")]
use crate::format::Formatters;
use crate::formats::Body;
use crate::formatter::Formatter;
use crate::schemas::{self, Kind};
use crate::text::Text;

/// The bytes a catalog starts with.
pub(crate) const MAGIC: [u8; 8] = [0x89, b'S', b'M', b'C', b'\r', b'\n', 0x1a, b'\n'];

/// The version this crate writes and reads.
pub(crate) const VERSION: u32 = 1;

/// The header's bytes: the magic, the version, the head's offset and length, and each table's
/// offset and count of records.
pub(crate) const HEADER: u32 = 76;

/// The word of a schema's record that marks no default format.
pub(crate) const NO_DEFAULT: u32 = u32::MAX;

/// Bytes a reader reads at an offset. A catalog reads its bytes through one, a part at a time.
///
/// # Implementing
///
/// `read_at` fills `into` whole from the bytes at `offset`, or fails; a read past `size` fails.
pub trait ReadAt {
    /// The count of bytes.
    ///
    /// # Errors
    ///
    /// The source's failure.
    fn size(&self) -> io::Result<u64>;

    /// Fills `into` with the bytes at `offset`.
    ///
    /// # Errors
    ///
    /// The source's failure, and [`io::ErrorKind::UnexpectedEof`] for bytes past its end.
    fn read_at(&self, offset: u64, into: &mut [u8]) -> io::Result<()>;
}

impl ReadAt for [u8] {
    fn size(&self) -> io::Result<u64> {
        // A slice holds at most `isize::MAX` bytes, which a `u64` holds.
        Ok(self.len() as u64)
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> io::Result<()> {
        let found = usize::try_from(offset)
            .ok()
            .and_then(|start| self.get(start..start.checked_add(into.len())?));
        match found {
            // `bytes` holds `into.len()` bytes.
            Some(mut bytes) => io::Read::read_exact(&mut bytes, into),
            None => Err(io::ErrorKind::UnexpectedEof.into()),
        }
    }
}

impl ReadAt for Vec<u8> {
    fn size(&self) -> io::Result<u64> {
        self.as_slice().size()
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> io::Result<()> {
        self.as_slice().read_at(offset, into)
    }
}

impl<T: ReadAt + ?Sized> ReadAt for &T {
    fn size(&self) -> io::Result<u64> {
        (**self).size()
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> io::Result<()> {
        (**self).read_at(offset, into)
    }
}

/// A file, read at offsets without moving its cursor.
#[cfg(unix)]
impl ReadAt for std::fs::File {
    fn size(&self) -> io::Result<u64> {
        Ok(self.metadata()?.len())
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> io::Result<()> {
        std::os::unix::fs::FileExt::read_exact_at(self, into, offset)
    }
}

/// A file, read at offsets: each read moves its cursor.
#[cfg(windows)]
impl ReadAt for std::fs::File {
    fn size(&self) -> io::Result<u64> {
        Ok(self.metadata()?.len())
    }

    fn read_at(&self, mut offset: u64, mut into: &mut [u8]) -> io::Result<()> {
        while !into.is_empty() {
            let read = std::os::windows::fs::FileExt::seek_read(self, into, offset)?;
            if read == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            into = into.get_mut(read..).ok_or(io::ErrorKind::InvalidData)?;
            offset = offset
                .checked_add(u64::try_from(read).map_err(|_| io::ErrorKind::InvalidData)?)
                .ok_or(io::ErrorKind::InvalidData)?;
        }
        Ok(())
    }
}

/// A file on a target without positional reads (WASI among them), read at offsets through its
/// cursor, which each read moves: one reader reads it at a time.
#[cfg(not(any(unix, windows)))]
impl ReadAt for std::fs::File {
    fn size(&self) -> io::Result<u64> {
        Ok(self.metadata()?.len())
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> io::Result<()> {
        use std::io::{Read as _, Seek as _};
        let mut file = self;
        let at = file.seek(io::SeekFrom::Start(offset))?;
        if at != offset {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        file.read_exact(into)
    }
}

/// A table of a catalog, as a [`CatalogError`] names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Table {
    /// The messages, by id.
    Messages,
    /// The texts held resolved, by id and arguments.
    Held,
    /// The formats, by number.
    Formats,
    /// The formats' numbers, by name.
    Names,
    /// The schemas, by number.
    Schemas,
    /// The schemas' numbers, by name.
    SchemaNames,
    /// The tables schemas and formats read, by number.
    Tables,
}

// A derived `Debug` writes the same text, but its `fmt` is `#[inline]`: each crate that formats
// the error would hold a copy.
impl fmt::Debug for CatalogError {
    #[inline(never)]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unread {
                offset,
                length,
                kind,
            } => f
                .debug_struct("Unread")
                .field("offset", offset)
                .field("length", length)
                .field("kind", kind)
                .finish(),
            Self::Size { kind } => f.debug_struct("Size").field("kind", kind).finish(),
            Self::Window {
                start,
                length,
                size,
            } => f
                .debug_struct("Window")
                .field("start", start)
                .field("length", length)
                .field("size", size)
                .finish(),
            Self::Memory { length } => f.debug_struct("Memory").field("length", length).finish(),
            Self::Header { size } => f.debug_struct("Header").field("size", size).finish(),
            Self::Magic => f.write_str("Magic"),
            Self::Version { version } => {
                f.debug_struct("Version").field("version", version).finish()
            }
            Self::Table {
                table,
                offset,
                count,
            } => f
                .debug_struct("Table")
                .field("table", table)
                .field("offset", offset)
                .field("count", count)
                .finish(),
            Self::Span {
                offset,
                length,
                size,
            } => f
                .debug_struct("Span")
                .field("offset", offset)
                .field("length", length)
                .field("size", size)
                .finish(),
            Self::Order { table } => f.debug_struct("Order").field("table", table).finish(),
            Self::Number { table, number } => f
                .debug_struct("Number")
                .field("table", table)
                .field("number", number)
                .finish(),
            Self::Named { table } => f.debug_struct("Named").field("table", table).finish(),
            Self::Undecoded { part, rule } => f
                .debug_struct("Undecoded")
                .field("part", part)
                .field("rule", rule)
                .finish(),
            Self::Locale => f.write_str("Locale"),
            Self::Formatters { catalog, given } => f
                .debug_struct("Formatters")
                .field("catalog", catalog)
                .field("given", given)
                .finish(),
            Self::Section { formatter, section } => f
                .debug_struct("Section")
                .field("formatter", formatter)
                .field("section", section)
                .finish(),
        }
    }
}

impl fmt::Display for Table {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Messages => "messages",
            Self::Held => "held",
            Self::Formats => "formats",
            Self::Names => "names",
            Self::Schemas => "schemas",
            Self::SchemaNames => "schema names",
            Self::Tables => "tables",
        })
    }
}

/// A part of a catalog that decodes, as a [`CatalogError`] names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Part {
    /// The head.
    Head,
    /// A message.
    Message,
    /// A held text.
    Held,
    /// A format.
    Format,
    /// A schema.
    Schema,
    /// A table a schema or a format reads.
    Table,
}

impl fmt::Display for Part {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Head => "head",
            Self::Message => "message",
            Self::Held => "held text",
            Self::Format => "format",
            Self::Schema => "schema",
            Self::Table => "table",
        })
    }
}

/// A rule of the catalog format a catalog breaks, or a read of its bytes that fails (the crate
/// documentation's "Catalogs"). Offsets count from the catalog's start.
#[derive(Clone, PartialEq, Eq, thiserror::Error, Explain)]
pub enum CatalogError {
    /// The source fails to give bytes it holds.
    #[error("the catalog's source fails to read {length} bytes at {offset}: {kind}")]
    #[explain(id = "catalog.unread")]
    Unread {
        /// The offset.
        offset: u64,
        /// The bytes asked for.
        length: u32,
        /// The failure's kind.
        kind: io::ErrorKind,
    },
    /// A source that fails to give its size.
    #[error("the catalog's source fails to give its size: {kind}")]
    #[explain(id = "catalog.size")]
    Size {
        /// The failure's kind.
        kind: io::ErrorKind,
    },
    /// A window that ends past its source, or holds more bytes than a `u32` offset reaches.
    #[error("a window of {length} bytes at {start} passes its source's {size} bytes")]
    #[explain(id = "catalog.window")]
    Window {
        /// Where the window starts in its source.
        start: u64,
        /// The window's bytes.
        length: u64,
        /// The source's bytes.
        size: u64,
    },
    /// Bytes to read that find no memory.
    #[error("{length} bytes of the catalog find no memory")]
    #[explain(id = "catalog.memory")]
    Memory {
        /// The bytes.
        length: u32,
    },
    /// A catalog shorter than its header.
    #[error("the catalog's {size} bytes end inside its header")]
    #[explain(id = "catalog.header")]
    Header {
        /// The catalog's bytes.
        size: u32,
    },
    /// A catalog that starts with other bytes than the magic.
    #[error("the catalog starts with other bytes than its magic")]
    #[explain(id = "catalog.magic")]
    Magic,
    /// A version of the format this crate does not read.
    #[error("the catalog's format version {version} is unknown")]
    #[explain(id = "catalog.version")]
    Version {
        /// The header's version.
        version: u32,
    },
    /// A table whose records end past the catalog.
    #[error("the {table} table's {count} records at {offset} end past the catalog")]
    #[explain(id = "catalog.table")]
    Table {
        /// The table.
        table: Table,
        /// Its offset.
        offset: u32,
        /// Its count of records.
        count: u32,
    },
    /// A head, key or value whose bytes end past the catalog.
    #[error("{length} bytes at {offset} end past the catalog's {size}")]
    #[explain(id = "catalog.span")]
    Span {
        /// The offset.
        offset: u32,
        /// The bytes.
        length: u32,
        /// The catalog's bytes.
        size: u32,
    },
    /// A table whose keys do not ascend strictly, record by record.
    #[error("the keys of the {table} table do not ascend")]
    #[explain(id = "catalog.order")]
    Order {
        /// The table.
        table: Table,
    },
    /// A record of `table` that numbers a part past the parts it numbers: a format past the
    /// formats, a schema past the schemas.
    #[error("a record of the {table} table numbers {number}, past the parts it numbers")]
    #[explain(id = "catalog.number")]
    Number {
        /// The table.
        table: Table,
        /// The number.
        number: usize,
    },
    /// A table of names that names a part twice, or leaves one unnamed, or a name that is no
    /// UTF-8.
    #[error("the {table} table does not name each part once")]
    #[explain(id = "catalog.named")]
    Named {
        /// The table.
        table: Table,
    },
    /// A part whose bytes break a rule of their encoding.
    #[error("the catalog's {part} breaks a rule of its encoding")]
    #[explain(id = "catalog.undecoded")]
    Undecoded {
        /// The part.
        part: Part,
        /// The rule.
        #[source]
        rule: Undecoded,
    },
    /// A locale that is no language tag.
    #[error("the catalog's locale is no language tag")]
    #[explain(id = "catalog.locale")]
    Locale,
    /// Another count of formatters than the opener gives.
    #[error("the catalog's {catalog} formatters differ from the {given} the opener gives")]
    #[explain(id = "catalog.formatters")]
    Formatters {
        /// The catalog's count.
        catalog: usize,
        /// The opener's count.
        given: usize,
    },
    /// A formatter's state from a section the opener's formatter does not read.
    #[error(
        "formatter {formatter}'s state comes from the section {section}, which the opener's formatter does not read"
    )]
    #[explain(id = "catalog.section")]
    Section {
        /// The formatter's position, from 0.
        formatter: usize,
        /// The section.
        section: String,
    },
}

/// The formatters a matcher opens a catalog over, in the order the wallet's builder gave them:
/// each restores its state from the catalog.
#[derive(Clone, Default)]
pub struct Functions(Vec<Box<dyn Formatter>>);

impl Functions {
    /// No formatter.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The formatters with `formatter` after the others.
    #[must_use]
    pub fn formatter(mut self, formatter: impl Formatter) -> Self {
        self.0.push(Box::new(formatter));
        self
    }

    /// The formatters `formatters` holds, in order.
    #[cfg(feature = "write")]
    pub(crate) const fn of(formatters: Vec<Box<dyn Formatter>>) -> Self {
        Self(formatters)
    }

    /// The formatters, in order.
    pub(crate) fn into_vec(self) -> Vec<Box<dyn Formatter>> {
        self.0
    }
}

impl fmt::Debug for Functions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Functions({})", self.0.len())
    }
}

/// The size of `source`.
///
/// # Errors
///
/// [`CatalogError::Size`] for a source that gives none.
fn measured(source: &dyn ReadAt) -> Result<u64, CatalogError> {
    source
        .size()
        .map_err(|error| CatalogError::Size { kind: error.kind() })
}

/// The bytes of a catalog: `length` bytes of a source from `start`. Only [`Window::new`] makes
/// one, and it ends within its source.
#[derive(Clone, Copy)]
pub struct Window<'a> {
    source: &'a dyn ReadAt,
    start: u64,
    size: u32,
}

impl fmt::Debug for Window<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Window({} bytes at {})", self.size, self.start)
    }
}

impl<'a> Window<'a> {
    /// The `length` bytes of `source` from `start`.
    ///
    /// # Errors
    ///
    /// [`CatalogError::Size`] for a source that gives no size, and [`CatalogError::Window`] for
    /// bytes past the source's end, or past the 4,294,967,295 a catalog holds.
    pub fn new(source: &'a dyn ReadAt, start: u64, length: u64) -> Result<Self, CatalogError> {
        let size = measured(source)?;
        let refused = CatalogError::Window {
            start,
            length,
            size,
        };
        let within = start.checked_add(length).is_some_and(|end| end <= size);
        let length = u32::try_from(length).map_err(|_| refused.clone())?;
        if !within {
            return Err(refused);
        }
        Ok(Self {
            source,
            start,
            size: length,
        })
    }

    /// Every byte of `source`.
    ///
    /// # Errors
    ///
    /// As [`Window::new`].
    pub fn whole(source: &'a dyn ReadAt) -> Result<Self, CatalogError> {
        Self::new(source, 0, measured(source)?)
    }

    /// The count of bytes.
    #[must_use]
    pub const fn size(&self) -> u32 {
        self.size
    }

    /// Checks that `length` bytes at `offset` lie within the window.
    fn within(&self, offset: u32, length: u32) -> Result<(), CatalogError> {
        match offset.checked_add(length) {
            Some(end) if end <= self.size => Ok(()),
            _ => Err(CatalogError::Span {
                offset,
                length,
                size: self.size,
            }),
        }
    }

    /// Fills `into` with the bytes at `offset`, which lie within the window.
    fn fill(&self, offset: u32, into: &mut [u8]) -> Result<(), CatalogError> {
        let past = CatalogError::Span {
            offset,
            length: u32::MAX,
            size: self.size,
        };
        let length = u32::try_from(into.len()).map_err(|_| past.clone())?;
        self.within(offset, length)?;
        let at = self.start.checked_add(u64::from(offset)).ok_or(past)?;
        self.source
            .read_at(at, into)
            .map_err(|error| CatalogError::Unread {
                offset: u64::from(offset),
                length,
                kind: error.kind(),
            })
    }

    /// The `length` bytes at `offset`.
    ///
    /// # Errors
    ///
    /// [`CatalogError::Span`] for bytes past the window, [`CatalogError::Memory`] for bytes that
    /// find no memory, and the source's failure.
    pub(crate) fn bytes(&self, offset: u32, length: u32) -> Result<Vec<u8>, CatalogError> {
        let mut bytes = Vec::new();
        self.append(&mut bytes, offset, length)?;
        Ok(bytes)
    }

    /// Appends the `length` bytes at `offset` to `into`.
    ///
    /// # Errors
    ///
    /// As [`Window::bytes`].
    fn append(&self, into: &mut Vec<u8>, offset: u32, length: u32) -> Result<(), CatalogError> {
        self.within(offset, length)?;
        let memory = CatalogError::Memory { length };
        let count = usize::try_from(length).map_err(|_| memory.clone())?;
        let start = into.len();
        into.try_reserve_exact(count).map_err(|_| memory.clone())?;
        into.resize(start.checked_add(count).ok_or(memory)?, 0);
        self.fill(offset, into.get_mut(start..).unwrap_or_default())
    }

    /// The little-endian `u32`s of the `length` bytes at `offset`, a multiple of 4; none for
    /// no byte.
    ///
    /// # Errors
    ///
    /// [`CatalogError::Memory`] for words that find no memory, and the window's failure.
    #[inline(never)]
    fn words_at(&self, offset: u32, length: u32) -> Result<Box<[u32]>, CatalogError> {
        if length == 0 {
            return Ok(Box::default());
        }
        let memory = || CatalogError::Memory { length };
        let words = usize::try_from(length / 4).map_err(|_| memory())?;
        let mut bytes: Vec<[u8; 4]> = Vec::new();
        bytes.try_reserve_exact(words).map_err(|_| memory())?;
        bytes.resize(words, [0; 4]);
        self.fill(offset, bytes.as_flattened_mut())?;
        Ok(bytes.into_iter().map(u32::from_le_bytes).collect())
    }

    /// The `N` little-endian `u32`s at `offset`.
    fn words<const N: usize>(&self, offset: u32) -> Result<[u32; N], CatalogError> {
        let mut bytes = [[0_u8; 4]; N];
        self.fill(offset, bytes.as_flattened_mut())?;
        Ok(bytes.map(u32::from_le_bytes))
    }
}

/// A table's records: where they start, and how many.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Records<const N: usize> {
    offset: u32,
    count: u32,
}

impl<const N: usize> Records<N> {
    /// The bytes of a record: `N` `u32`s.
    const SIZE: u32 = 4 * N as u32;

    /// The `count` records of `table` at `offset` in `window`.
    ///
    /// # Errors
    ///
    /// [`CatalogError::Table`] for records that end past the window.
    fn of(
        window: &Window<'_>,
        table: Table,
        [offset, count]: [u32; 2],
    ) -> Result<Self, CatalogError> {
        let ends = count
            .checked_mul(Self::SIZE)
            .and_then(|length| offset.checked_add(length))
            .is_some_and(|end| end <= window.size);
        if !ends {
            return Err(CatalogError::Table {
                table,
                offset,
                count,
            });
        }
        Ok(Self { offset, count })
    }

    /// Every record, read at once; none for an empty table.
    ///
    /// # Errors
    ///
    /// [`CatalogError::Memory`] for records that find no memory, and the window's failure.
    fn all(&self, window: &Window<'_>) -> Result<Rows<N>, CatalogError> {
        // `of` checked that the records end within the window.
        window
            .words_at(self.offset, self.count * Self::SIZE)
            .map(Rows)
    }
}

/// A table's records, read at once: `N` words each, which it gives as arrays.
#[derive(Debug, Clone)]
pub(crate) struct Rows<const N: usize>(Box<[u32]>);

impl<const N: usize> std::ops::Deref for Rows<N> {
    type Target = [[u32; N]];

    fn deref(&self) -> &[[u32; N]] {
        self.0.as_chunks::<N>().0
    }
}

impl<'r, const N: usize> IntoIterator for &'r Rows<N> {
    type Item = &'r [u32; N];
    type IntoIter = std::slice::Iter<'r, [u32; N]>;

    fn into_iter(self) -> Self::IntoIter {
        (**self).iter()
    }
}

/// A table searched by key, its records and the bytes of its keys read when its catalog opens:
/// the first two words of a record are its key's offset and length. Its writer checks that its
/// keys ascend strictly, record by record, so a search finds every key it holds.
#[derive(Debug, Clone)]
pub(crate) struct Index<const N: usize> {
    records: Rows<N>,
    /// The bytes from the first key's start to the last key's end.
    keys: Box<[u8]>,
    /// The offset `keys` start at.
    from: u32,
}

impl<const N: usize> Index<N> {
    /// The index of `records`: their records and the bytes from the first key's start to the
    /// last key's end, each read once.
    ///
    /// # Errors
    ///
    /// [`CatalogError::Span`] for a key past the window, and the window's failure.
    fn read(window: &Window<'_>, records: Records<N>) -> Result<Self, CatalogError> {
        let all = records.all(window)?;
        let (keys, from) = keys_of(window, &all.0, N, all.len())?;
        Ok(Self {
            records: all,
            keys,
            from,
        })
    }

    /// Checks that its keys ascend strictly (feature `write`).
    ///
    /// # Errors
    ///
    /// [`CatalogError::Order`] for keys that do not ascend strictly.
    #[cfg(feature = "write")]
    fn check(&self, table: Table) -> Result<(), CatalogError> {
        let ascending = self.records.windows(2).all(|pair| match pair {
            [a, b] => self.key(a).zip(self.key(b)).is_some_and(|(a, b)| a < b),
            _ => false,
        });
        ascending.then_some(()).ok_or(CatalogError::Order { table })
    }

    /// The bytes of `record`'s key; `None` for a key outside those `read` read.
    fn key(&self, record: &[u32; N]) -> Option<&[u8]> {
        key_in(&self.keys, self.from, record)
    }

    /// The record whose key is `key`; `None` for a key the table lacks.
    fn find(&self, key: &[u8]) -> Option<&[u32; N]> {
        let at = find_in(
            &self.records.0,
            (N, self.records.len()),
            &self.keys,
            self.from,
            key,
        )?;
        self.records.get(at)
    }

    /// The keys, ascending.
    #[cfg(feature = "write")]
    fn keys(&self) -> impl Iterator<Item = &[u8]> {
        self.records.iter().filter_map(|record| self.key(record))
    }
}

/// The bytes from the first key's start to the last key's end of `words`, `count` records of
/// `width` words each, whose first two are a key's offset and length; and the offset they start
/// at.
///
/// # Errors
///
/// [`CatalogError::Span`] for a key past the window, and the window's failure.
#[inline(never)]
fn keys_of(
    window: &Window<'_>,
    words: &[u32],
    width: usize,
    count: usize,
) -> Result<(Box<[u8]>, u32), CatalogError> {
    let (mut from, mut to) = (u32::MAX, 0);
    for at in 0..count {
        if let Some(&[offset, length, ..]) = words.get(at * width..) {
            window.within(offset, length)?;
            from = from.min(offset);
            // `within` checked that the key ends within the window.
            to = to.max(offset + length);
        }
    }
    let from = from.min(to);
    Ok((window.bytes(from, to - from)?.into_boxed_slice(), from))
}

/// The bytes of `record`'s key among `keys`, which start at the offset `from`; `None` for a key
/// outside them.
fn key_in<'k>(keys: &'k [u8], from: u32, record: &[u32]) -> Option<&'k [u8]> {
    let &[offset, length, ..] = record else {
        return None;
    };
    let start = usize::try_from(offset.checked_sub(from)?).ok()?;
    let end = start.checked_add(usize::try_from(length).ok()?)?;
    keys.get(start..end)
}

/// The place of the record whose key is `key` among `words`, records whose `shape` is the count
/// of words of a record and the count of records, whose keys ascend among `keys` from the offset
/// `from`; `None` for a key they lack.
#[inline(never)]
fn find_in(
    words: &[u32],
    shape: (usize, usize),
    keys: &[u8],
    from: u32,
    key: &[u8],
) -> Option<usize> {
    let (width, count) = shape;
    let (mut low, mut high) = (0, count);
    while low < high {
        let middle = low + (high - low) / 2;
        let record = words.get(middle * width..)?;
        match key_in(keys, from, record).cmp(&Some(key)) {
            std::cmp::Ordering::Less => low = middle + 1,
            std::cmp::Ordering::Greater => high = middle,
            std::cmp::Ordering::Equal => return Some(middle),
        }
    }
    None
}

/// A table of names, each the name of a numbered part, a record's third word its part's number,
/// and the place of each part's record by number, `u32::MAX` for a number no record names. Its
/// writer checks that each part has one name, which is UTF-8.
#[derive(Debug, Clone)]
pub(crate) struct Names(Index<3>, Box<[u32]>);

impl Names {
    /// The names of `records`.
    ///
    /// # Errors
    ///
    /// As [`Index::read`].
    fn read(window: &Window<'_>, records: Records<3>) -> Result<Self, CatalogError> {
        let index = Index::read(window, records)?;
        let mut numbered = vec![u32::MAX; index.records.len()];
        for (place, &[_, _, number]) in (0_u32..).zip(index.records.iter()) {
            // A `u32` fits a `usize` on every target the crate builds for.
            if let Some(slot) = numbered.get_mut(number as usize) {
                *slot = place;
            }
        }
        Ok(Self(index, numbered.into()))
    }

    /// Checks that it names each of `count` parts once, by UTF-8 names that ascend strictly
    /// (feature `write`).
    ///
    /// # Errors
    ///
    /// [`CatalogError::Order`] for names that do not ascend strictly, [`CatalogError::Number`]
    /// for a number past `count`, and [`CatalogError::Named`] for a part named twice or not at
    /// all, and a name that is no UTF-8.
    #[cfg(feature = "write")]
    fn check(&self, table: Table, count: usize) -> Result<(), CatalogError> {
        self.0.check(table)?;
        let named = CatalogError::Named { table };
        if self.0.records.len() != count
            || self.0.keys().any(|key| std::str::from_utf8(key).is_err())
        {
            return Err(named);
        }
        let mut numbered = vec![false; count];
        for &[_, _, number] in &self.0.records {
            // A `u32` fits a `usize` on every target the crate builds for.
            let number = number as usize;
            let slot = numbered
                .get_mut(number)
                .ok_or(CatalogError::Number { table, number })?;
            if std::mem::replace(slot, true) {
                return Err(named);
            }
        }
        Ok(())
    }

    /// The number of the part named `name`.
    fn number(&self, name: &str) -> Option<usize> {
        self.0
            .find(name.as_bytes())
            .map(|&[_, _, number]| number as usize)
    }

    /// The name of the part numbered `number`.
    fn name(&self, number: usize) -> Option<&str> {
        let &place = self.1.get(number)?;
        let record = self.0.records.get(place as usize)?;
        std::str::from_utf8(self.0.key(record)?).ok()
    }
}

/// The header of a catalog: its head's span and its tables.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Header {
    head: [u32; 2],
    messages: Records<5>,
    held: Records<4>,
    formats: Records<3>,
    names: Records<3>,
    schemas: Records<3>,
    schema_names: Records<3>,
    tables: Records<3>,
}

impl Header {
    /// The header of the catalog `window` holds.
    ///
    /// # Errors
    ///
    /// [`CatalogError::Header`], [`CatalogError::Magic`], [`CatalogError::Version`],
    /// [`CatalogError::Span`] for a head and [`CatalogError::Table`] for records past the
    /// catalog, in that order.
    pub(crate) fn read(window: &Window<'_>) -> Result<Self, CatalogError> {
        if window.size < HEADER {
            return Err(CatalogError::Header { size: window.size });
        }
        let mut magic = [0; 8];
        window.fill(0, &mut magic)?;
        if magic != MAGIC {
            return Err(CatalogError::Magic);
        }
        let [version, head, head_length, rest @ ..] = window.words::<17>(8)?;
        if version != VERSION {
            return Err(CatalogError::Version { version });
        }
        window.within(head, head_length)?;
        let [m0, m1, h0, h1, f0, f1, n0, n1, s0, s1, sn0, sn1, t0, t1] = rest;
        Ok(Self {
            head: [head, head_length],
            messages: Records::of(window, Table::Messages, [m0, m1])?,
            held: Records::of(window, Table::Held, [h0, h1])?,
            formats: Records::of(window, Table::Formats, [f0, f1])?,
            names: Records::of(window, Table::Names, [n0, n1])?,
            schemas: Records::of(window, Table::Schemas, [s0, s1])?,
            schema_names: Records::of(window, Table::SchemaNames, [sn0, sn1])?,
            tables: Records::of(window, Table::Tables, [t0, t1])?,
        })
    }

    /// The head's bytes.
    pub(crate) fn head(&self, window: &Window<'_>) -> Result<Vec<u8>, CatalogError> {
        let [offset, length] = self.head;
        window.bytes(offset, length)
    }
}

/// `bytes` decoded whole by `decode`, a part of the catalog.
///
/// # Errors
///
/// [`CatalogError::Undecoded`] for bytes that break a rule of their encoding, or that `decode`
/// leaves unread.
pub(crate) fn decoded<'b, T>(
    bytes: &'b [u8],
    part: Part,
    decode: impl FnOnce(&mut Reader<'b>) -> Result<T, Undecoded>,
) -> Result<T, CatalogError> {
    let mut input = Reader::new(bytes);
    let refused = |rule| CatalogError::Undecoded { part, rule };
    let value = decode(&mut input).map_err(refused)?;
    input.finish().map_err(refused)?;
    Ok(value)
}

/// A message of a catalog: where its value starts, and the lengths of its head, the argument
/// keys and whether texts of it are held, and of its body, which follows the head.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Entry {
    value: u32,
    head: u32,
    body: u32,
}

/// A message's head, read where its bytes lie: whether texts of it are held, and the keys of
/// the arguments it names.
///
/// # Errors
///
/// [`CatalogError::Undecoded`] for a head that breaks a rule of its encoding.
pub(crate) fn head(bytes: &[u8]) -> Result<(bool, compile::Keys<'_>), CatalogError> {
    decoded(bytes, Part::Message, |input| {
        Ok((input.bool()?, compile::arguments(input)?))
    })
}

/// The messages and held texts of one catalog: their indexes, read when it opens, and the rest
/// read in place.
#[derive(Debug, Clone)]
pub(crate) struct Catalog<'a> {
    window: Window<'a>,
    messages: Index<5>,
    held: Index<4>,
}

impl<'a> Catalog<'a> {
    /// The messages and held texts of the catalog `window` holds under `header`.
    ///
    /// # Errors
    ///
    /// As [`Index::read`].
    pub(crate) fn new(window: Window<'a>, header: &Header) -> Result<Self, CatalogError> {
        Ok(Self {
            messages: Index::read(&window, header.messages)?,
            held: Index::read(&window, header.held)?,
            window,
        })
    }

    /// The message of `id`; `None` for an id the catalog does not word.
    pub(crate) fn message(&self, id: &str) -> Option<Entry> {
        self.messages
            .find(id.as_bytes())
            .map(|&[_, _, value, head, body]| Entry { value, head, body })
    }

    /// The bytes of the head of `entry`, which [`head`] reads.
    ///
    /// # Errors
    ///
    /// The window's failure.
    pub(crate) fn head(&self, entry: Entry) -> Result<Vec<u8>, CatalogError> {
        self.window.bytes(entry.value, entry.head)
    }

    /// The bytes of the body of `entry`, which [`Message::read`](compile::Message::read)
    /// reads.
    ///
    /// # Errors
    ///
    /// [`CatalogError::Span`] for a body past the window, and the window's failure.
    pub(crate) fn body(&self, entry: Entry) -> Result<Vec<u8>, CatalogError> {
        let start = entry
            .value
            .checked_add(entry.head)
            .ok_or(CatalogError::Span {
                offset: entry.value,
                length: entry.head,
                size: self.window.size,
            })?;
        self.window.bytes(start, entry.body)
    }

    /// The text held under `key`; `None` for a key the catalog holds none under.
    ///
    /// # Errors
    ///
    /// As [`Catalog::head`].
    pub(crate) fn held(&self, key: &[u8]) -> Result<Option<Text>, CatalogError> {
        let Some(&[_, _, offset, length]) = self.held.find(key) else {
            return Ok(None);
        };
        let bytes = self.window.bytes(offset, length)?;
        decoded(&bytes, Part::Held, Text::decode).map(Some)
    }

    /// Checks what the messages' reader trusts (feature `write`): ids and held keys that ascend
    /// strictly, ids of UTF-8, each message of the shape a load gives it over `formatters`, and
    /// each held text decoded.
    ///
    /// # Errors
    ///
    /// [`CatalogError::Order`] for keys that do not ascend strictly, [`CatalogError::Undecoded`]
    /// for an id that is no UTF-8 and a message of another shape, and as [`Catalog::head`], [`Catalog::body`] and
    /// [`Catalog::held`].
    #[cfg(feature = "write")]
    pub(crate) fn check(&self, formatters: &Formatters<'_>) -> Result<(), CatalogError> {
        self.messages.check(Table::Messages)?;
        if self
            .messages
            .keys()
            .any(|id| std::str::from_utf8(id).is_err())
        {
            return Err(CatalogError::Undecoded {
                part: Part::Message,
                rule: Undecoded::Text,
            });
        }
        self.held.check(Table::Held)?;
        let decoding = formatters.decoding(formatters.count());
        for &[_, _, value, head, body] in &self.messages.records {
            let entry = Entry { value, head, body };
            let bytes = self.head(entry)?;
            let arguments = decoded(&bytes, Part::Message, |input| {
                let _: bool = input.bool()?;
                compile::spaced(input.str()?)
            })?;
            let body = self.body(entry)?;
            compile::Message::read(&mut Reader::new(&body), decoding)
                .and_then(|message| message.check(&arguments))
                .map_err(|rule| CatalogError::Undecoded {
                    part: Part::Message,
                    rule,
                })?;
        }
        for &[_, _, offset, length] in &self.held.records {
            let bytes = self.window.bytes(offset, length)?;
            decoded(&bytes, Part::Held, Text::check)?;
        }
        Ok(())
    }
}

/// The formats of a base catalog, read in place: their records and their names read when it
/// opens, each format's body read where a resolution asks for it. A format's record is the offset of
/// the fields it needs, their length and the length of its body, which follows them.
#[derive(Debug, Clone)]
pub(crate) struct FormatTable<'a> {
    window: Window<'a>,
    formats: Rows<3>,
    names: Names,
}

impl<'a> FormatTable<'a> {
    /// The formats of the catalog `window` holds under `header`.
    ///
    /// # Errors
    ///
    /// As [`Names::read`].
    pub(crate) fn new(window: Window<'a>, header: &Header) -> Result<Self, CatalogError> {
        Ok(Self {
            formats: header.formats.all(&window)?,
            names: Names::read(&window, header.names)?,
            window,
        })
    }

    /// The count of formats.
    pub(crate) fn count(&self) -> usize {
        self.formats.len()
    }

    /// The name, the fields it needs (feature `load`) and the body of the format numbered `at`;
    /// `None` past the formats.
    ///
    /// # Errors
    ///
    /// [`CatalogError::Span`] for a format past the window, and the window's failure.
    pub(crate) fn format(&self, at: usize) -> Result<Option<Body<'_>>, CatalogError> {
        let (Some(&[offset, needs, body]), Some(name)) =
            (self.formats.get(at), self.names.name(at))
        else {
            return Ok(None);
        };
        let start = offset.checked_add(needs).ok_or(CatalogError::Span {
            offset,
            length: needs,
            size: self.window.size,
        })?;
        Ok(Some(Body {
            name: Cow::Borrowed(name),
            #[cfg(feature = "load")]
            needs: Cow::Owned(self.window.bytes(offset, needs)?),
            body: Cow::Owned(self.window.bytes(start, body)?),
        }))
    }

    /// Checks that the names name each format once (feature `write`).
    ///
    /// # Errors
    ///
    /// As [`Names::check`].
    #[cfg(feature = "write")]
    pub(crate) fn check(&self) -> Result<(), CatalogError> {
        self.names.check(Table::Names, self.count())
    }

    /// The name of the format numbered `at`; `None` past the formats.
    pub(crate) fn name(&self, at: usize) -> Option<&str> {
        self.names.name(at)
    }

    #[cfg(feature = "load")]
    /// The number of the format named `name`.
    pub(crate) fn named(&self, name: &str) -> Option<usize> {
        self.names.number(name)
    }
}

/// The schemas of a base catalog and the tables they read: their records, their names and the
/// tables' indexes read when it opens, each schema decoded and each table's text read where a
/// resolution or a reader of values asks for it. A schema's record is its offset, its length,
/// and the number of the format that is its default, or [`NO_DEFAULT`].
#[derive(Debug, Clone)]
pub(crate) struct SchemaTable<'a> {
    window: Window<'a>,
    schemas: Rows<3>,
    names: Names,
    store: Store<'a>,
}

impl<'a> SchemaTable<'a> {
    /// The schemas and tables of the catalog `window` holds under `header`.
    ///
    /// # Errors
    ///
    /// As [`Names::read`] and [`Store::new`].
    pub(crate) fn new(window: Window<'a>, header: &Header) -> Result<Self, CatalogError> {
        Ok(Self {
            schemas: header.schemas.all(&window)?,
            names: Names::read(&window, header.schema_names)?,
            store: Store::new(window, header)?,
            window,
        })
    }

    /// Checks what the schemas' reader trusts (feature `write`): names that name each schema
    /// once, each default among the `formats` formats, each schema of the shape a source gives
    /// it over the tables it reads, and the tables.
    ///
    /// # Errors
    ///
    /// As [`Names::check`], [`SchemaTable::bytes`] and [`Store::check`],
    /// [`CatalogError::Number`] for a default past the formats, and
    /// [`CatalogError::Undecoded`] for a schema of another shape.
    #[cfg(feature = "write")]
    pub(crate) fn check(&self, formats: usize) -> Result<(), CatalogError> {
        self.names.check(Table::SchemaNames, self.count())?;
        self.store.check()?;
        for (number, &[_, _, default]) in self.schemas.iter().enumerate() {
            if default != NO_DEFAULT && default as usize >= formats {
                return Err(CatalogError::Number {
                    table: Table::Schemas,
                    number: default as usize,
                });
            }
            let (name, bytes) = self.bytes(number)?.ok_or(CatalogError::Number {
                table: Table::Schemas,
                number,
            })?;
            let tables = self
                .store
                .tables(Schema::tables(&bytes).map_err(schemas::undecoded)?)?;
            Schema::check(name, &bytes, Tables::new(&tables)).map_err(schemas::undecoded)?;
        }
        Ok(())
    }

    /// The count of schemas.
    pub(crate) fn count(&self) -> usize {
        self.schemas.len()
    }

    /// The number of the schema named `name`.
    pub(crate) fn number(&self, name: &str) -> Option<usize> {
        self.names.number(name)
    }

    /// The number of the format that is the default of the schema numbered `number`.
    pub(crate) fn default_of(&self, number: usize) -> Option<usize> {
        let &[_, _, default] = self.schemas.get(number)?;
        (default != NO_DEFAULT).then_some(default as usize)
    }

    /// The tables its schemas and the catalog's formats read.
    pub(crate) const fn store(&self) -> &Store<'a> {
        &self.store
    }

    /// The name and the bytes of the schema numbered `number`; `None` past the schemas.
    ///
    /// # Errors
    ///
    /// The window's failure.
    fn bytes(&self, number: usize) -> Result<Option<(&str, Vec<u8>)>, CatalogError> {
        let (Some(&[offset, length, _]), Some(name)) =
            (self.schemas.get(number), self.names.name(number))
        else {
            return Ok(None);
        };
        Ok(Some((name, self.window.bytes(offset, length)?)))
    }

    /// The schema numbered `number`, with the tables it reads; `None` past the schemas.
    ///
    /// # Errors
    ///
    /// [`CatalogError::Undecoded`] for a schema whose tables break a rule of their encoding,
    /// and as [`SchemaTable::bytes`] and [`Store::tables`].
    pub(crate) fn schema(&self, number: usize) -> Result<Option<Kind<'_>>, CatalogError> {
        let Some((name, bytes)) = self.bytes(number)? else {
            return Ok(None);
        };
        let tables = self
            .store
            .tables(Schema::tables(&bytes).map_err(schemas::undecoded)?)?;
        Ok(Some(Kind::new(
            Cow::Borrowed(name),
            Cow::Owned(bytes),
            Cow::Owned(tables),
        )))
    }
}

/// The tables of a base catalog: each one's record, read when it opens, and its index and
/// texts, read where a part that names the table is read. A table's number is its record's
/// place; its record is its index's offset and length, and its texts' offset; the index gives
/// the texts' length.
#[derive(Debug, Clone)]
pub(crate) struct Store<'a> {
    window: Window<'a>,
    records: Rows<3>,
}

impl<'a> Store<'a> {
    /// The tables of the catalog `window` holds under `header`: their records, read at once.
    ///
    /// # Errors
    ///
    /// As [`Records::all`].
    fn new(window: Window<'a>, header: &Header) -> Result<Self, CatalogError> {
        Ok(Self {
            records: header.tables.all(&window)?,
            window,
        })
    }

    /// The bytes of the tables numbered `numbers` ([`Tables::new`]): each one's record, index
    /// and texts, read into one buffer.
    ///
    /// # Errors
    ///
    /// [`CatalogError::Undecoded`] for a number of no table and an index that breaks a rule of
    /// its encoding; [`CatalogError::Span`] for an index or texts past the catalog; and the
    /// window's failure.
    pub(crate) fn tables(&self, numbers: &[[u8; 2]]) -> Result<Vec<u8>, CatalogError> {
        let refused = |rule| CatalogError::Undecoded {
            part: Part::Table,
            rule,
        };
        let mut held = Vec::new();
        for &number in numbers {
            let &[offset, length, texts] = self
                .records
                .get(usize::from(u16::from_le_bytes(number)))
                .ok_or(refused(Undecoded::Number))?;
            let start = held.len();
            held.extend_from_slice(&[0; 10]);
            let index = held.len();
            self.window.append(&mut held, offset, length)?;
            let size = TableIndex::decode(held.get(index..).unwrap_or_default())
                .map_err(refused)?
                .texts();
            self.window.append(&mut held, texts, size)?;
            let record = Tables::record(u16::from_le_bytes(number), length, size);
            for (to, from) in held.iter_mut().skip(start).zip(record) {
                *to = from;
            }
        }
        Ok(held)
    }

    /// Checks what the tables' reader trusts (feature `write`): numbers that ascend strictly
    /// within a `u16`, each index's keys and ends, and texts within the catalog, each entry's
    /// text a whole line.
    ///
    /// # Errors
    ///
    /// [`CatalogError::Order`] for numbers that do not ascend strictly,
    /// [`CatalogError::Number`] for a number past a `u16`, and as [`Store::tables`] and
    /// [`Tables::check`].
    #[cfg(feature = "write")]
    fn check(&self) -> Result<(), CatalogError> {
        let mut numbers = Vec::with_capacity(self.records.len());
        for number in 0..self.records.len() {
            let number = u16::try_from(number).map_err(|_| CatalogError::Number {
                table: Table::Tables,
                number,
            })?;
            numbers.push(number.to_le_bytes());
        }
        Tables::new(&self.tables(&numbers)?)
            .check()
            .map_err(|rule| CatalogError::Undecoded {
                part: Part::Table,
                rule,
            })
    }
}
