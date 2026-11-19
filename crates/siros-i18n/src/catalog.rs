//! A catalog: a context compiled to bytes, which [`Context::open`](crate::Context::open) reads in
//! place, each part when a resolution needs it. Its layout follows gettext's `.mo` files: sorted
//! tables of fixed-size records, each the offset and length of a key and of its value, searched
//! by bisection where they lie. The crate documentation's "Catalogs" gives the format.

use std::borrow::Cow;
use std::fmt;
use std::io;

use siros_explain::Explain;
use siros_syntax::code::{Reader, Undecoded};
use siros_syntax::{Index as TableIndex, Lookups, Schema};

use crate::code::Decoding;
use crate::compile::{self, Compiled};
use crate::format::Formatters;
use crate::formats::Format;
use crate::formatter::Formatter;
use crate::schemas::Source;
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

/// The bytes of a base catalog's identity, which its head and each layer's head hold.
pub(crate) const IDENTITY: usize = 32;

/// The head's first byte in a base catalog.
pub(crate) const BASE: u8 = 0;

/// The head's first byte in a layer.
pub(crate) const LAYER: u8 = 1;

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
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Explain)]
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
    /// A layer where the base catalog stands, or a base catalog where a layer stands.
    #[error("a catalog of another kind stands where a {expected} catalog does")]
    #[explain(id = "catalog.kind")]
    Kind {
        /// The kind that stands there: `base` or `layer`.
        expected: &'static str,
    },
    /// A layer compiled over another base: another locale or another base's identity, or
    /// formats or schemas of its own.
    #[error("a layer of the catalog was compiled over another base")]
    #[explain(id = "catalog.layer")]
    Layer,
    /// A layer that words an id its base or an earlier layer words.
    #[error("a layer words {id}, which its base or an earlier layer words")]
    #[explain(id = "catalog.repeated")]
    Repeated {
        /// The id.
        id: String,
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
        let at = self.start + u64::from(offset);
        let length = u32::try_from(into.len()).map_err(|_| CatalogError::Span {
            offset,
            length: u32::MAX,
            size: self.size,
        })?;
        self.within(offset, length)?;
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
        self.within(offset, length)?;
        let memory = CatalogError::Memory { length };
        let count = usize::try_from(length).map_err(|_| memory.clone())?;
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(count).map_err(|_| memory)?;
        bytes.resize(count, 0);
        self.fill(offset, &mut bytes)?;
        Ok(bytes)
    }

    /// The `N` little-endian `u32`s at `offset`.
    fn words<const N: usize>(&self, offset: u32) -> Result<[u32; N], CatalogError> {
        let mut bytes = [[0_u8; 4]; N];
        self.fill(offset, bytes.as_flattened_mut())?;
        Ok(bytes.map(u32::from_le_bytes))
    }
}

/// A table's records: where they start, how many, and the table.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Records<const N: usize> {
    table: Table,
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
        Ok(Self {
            table,
            offset,
            count,
        })
    }

    /// The count of records.
    pub(crate) const fn count(&self) -> u32 {
        self.count
    }

    /// Whether it holds no record.
    const fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Every record, read at once.
    ///
    /// # Errors
    ///
    /// [`CatalogError::Memory`] for records that find no memory, and the window's failure.
    fn all(&self, window: &Window<'_>) -> Result<Vec<[u32; N]>, CatalogError> {
        let length = self.count * Self::SIZE;
        let memory = CatalogError::Memory { length };
        let count = usize::try_from(self.count).map_err(|_| memory.clone())?;
        let mut bytes: Vec<[[u8; 4]; N]> = Vec::new();
        bytes.try_reserve_exact(count).map_err(|_| memory)?;
        bytes.resize(count, [[0; 4]; N]);
        // `of` checked that the records end within the window.
        window.fill(self.offset, bytes.as_flattened_mut().as_flattened_mut())?;
        Ok(bytes
            .into_iter()
            .map(|record| record.map(u32::from_le_bytes))
            .collect())
    }
}

/// A table searched by key, its records and the bytes of its keys read when its catalog opens:
/// the first two words of a record are its key's offset and length. Its keys ascend strictly,
/// record by record, so a search finds every key it holds.
#[derive(Debug, Clone)]
pub(crate) struct Index<const N: usize> {
    records: Box<[[u32; N]]>,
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
    /// [`CatalogError::Span`] for a key past the window, [`CatalogError::Order`] for keys that
    /// do not ascend strictly, and the window's failure.
    fn read(window: &Window<'_>, records: Records<N>) -> Result<Self, CatalogError> {
        let order = || CatalogError::Order {
            table: records.table,
        };
        let all = if records.is_empty() {
            Vec::new()
        } else {
            records.all(window)?
        };
        let (mut from, mut to) = (u32::MAX, 0);
        for record in &all {
            let &[offset, length] = record.first_chunk().ok_or_else(order)?;
            window.within(offset, length)?;
            from = from.min(offset);
            // `within` checked that the key ends within the window.
            to = to.max(offset + length);
        }
        let from = from.min(to);
        let keys = window.bytes(from, to - from)?.into_boxed_slice();
        let index = Self {
            records: all.into_boxed_slice(),
            keys,
            from,
        };
        let ascending = index.records.windows(2).all(|pair| match pair {
            [a, b] => index.key(a).zip(index.key(b)).is_some_and(|(a, b)| a < b),
            _ => false,
        });
        if !ascending {
            return Err(order());
        }
        Ok(index)
    }

    /// The bytes of `record`'s key; `None` for a key outside those `read` read.
    fn key(&self, record: &[u32; N]) -> Option<&[u8]> {
        let &[offset, length] = record.first_chunk()?;
        let start = usize::try_from(offset.checked_sub(self.from)?).ok()?;
        let end = start.checked_add(usize::try_from(length).ok()?)?;
        self.keys.get(start..end)
    }

    /// The record whose key is `key`; `None` for a key the table lacks.
    fn find(&self, key: &[u8]) -> Option<&[u32; N]> {
        self.records
            .binary_search_by(|record| self.key(record).cmp(&Some(key)))
            .ok()
            .and_then(|at| self.records.get(at))
    }

    /// The keys, ascending.
    fn keys(&self) -> impl Iterator<Item = &[u8]> {
        self.records.iter().filter_map(|record| self.key(record))
    }
}

/// A table of names, each the name of a numbered part: its index, and the place of each part's
/// record in it. Each of its `count` parts has one name, which is UTF-8.
#[derive(Debug, Clone)]
pub(crate) struct Names {
    index: Index<3>,
    numbered: Box<[usize]>,
}

impl Names {
    /// The names of `records`, which name `count` parts.
    ///
    /// # Errors
    ///
    /// As [`Index::read`], [`CatalogError::Number`] for a number past `count`, and
    /// [`CatalogError::Named`] for a part named twice or not at all, and a name that is no
    /// UTF-8.
    fn read(window: &Window<'_>, records: Records<3>, count: usize) -> Result<Self, CatalogError> {
        let table = records.table;
        let index = Index::read(window, records)?;
        let named = CatalogError::Named { table };
        if index.records.len() != count || index.keys().any(|key| std::str::from_utf8(key).is_err())
        {
            return Err(named);
        }
        let mut numbered: Vec<Option<usize>> = vec![None; count];
        for (at, &[_, _, number]) in index.records.iter().enumerate() {
            // A `u32` fits a `usize` on every target the crate builds for.
            let number = number as usize;
            let slot = numbered
                .get_mut(number)
                .ok_or(CatalogError::Number { table, number })?;
            if slot.replace(at).is_some() {
                return Err(named);
            }
        }
        let numbered = numbered.into_iter().collect::<Option<Box<[usize]>>>();
        Ok(Self {
            index,
            numbered: numbered.ok_or(named)?,
        })
    }

    /// The number of the part named `name`.
    fn number(&self, name: &str) -> Option<usize> {
        // `read` checked each number against the count.
        self.index
            .find(name.as_bytes())
            .map(|&[_, _, number]| number as usize)
    }

    /// The name of the part numbered `number`.
    fn name(&self, number: usize) -> Option<&str> {
        let record = self.index.records.get(*self.numbered.get(number)?)?;
        std::str::from_utf8(self.index.key(record)?).ok()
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
    tables: Records<4>,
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

    /// Whether the catalog holds formats, schemas or tables of its own.
    pub(crate) const fn formats(&self) -> bool {
        !(self.formats.is_empty()
            && self.names.is_empty()
            && self.schemas.is_empty()
            && self.schema_names.is_empty()
            && self.tables.is_empty())
    }
}

/// `bytes` decoded whole by `decode`, a part of the catalog.
///
/// # Errors
///
/// [`CatalogError::Undecoded`] for bytes that break a rule of their encoding, or that `decode`
/// leaves unread.
pub(crate) fn decoded<T>(
    bytes: &[u8],
    part: Part,
    decode: impl FnOnce(&mut Reader<'_>) -> Result<T, Undecoded>,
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

/// A message's head: whether texts of it are held, and the keys of the arguments it names.
#[derive(Debug)]
pub(crate) struct Head {
    pub(crate) held: bool,
    pub(crate) arguments: Box<[Box<str>]>,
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

    /// The ids it words, ascending by their bytes.
    pub(crate) fn ids(&self) -> impl Iterator<Item = &[u8]> {
        self.messages.keys()
    }

    /// The head of `entry`.
    ///
    /// # Errors
    ///
    /// [`CatalogError::Undecoded`] for a head that breaks a rule of its encoding, and the
    /// window's failure.
    pub(crate) fn head(&self, entry: Entry) -> Result<Head, CatalogError> {
        let bytes = self.window.bytes(entry.value, entry.head)?;
        decoded(&bytes, Part::Message, |input| {
            Ok(Head {
                held: input.bool()?,
                arguments: compile::decode_arguments(input)?,
            })
        })
    }

    /// The message `entry` holds, which names `arguments`, compiled over `formatters`.
    ///
    /// # Errors
    ///
    /// As [`Catalog::head`].
    pub(crate) fn body(
        &self,
        entry: Entry,
        arguments: Box<[Box<str>]>,
        formatters: &Formatters<'_>,
    ) -> Result<Compiled, CatalogError> {
        let start = entry
            .value
            .checked_add(entry.head)
            .ok_or(CatalogError::Span {
                offset: entry.value,
                length: entry.head,
                size: self.window.size,
            })?;
        let bytes = self.window.bytes(start, entry.body)?;
        let decoding = formatters.decoding(formatters.count());
        decoded(&bytes, Part::Message, |input| {
            Compiled::decode_rest(input, &decoding, arguments)
        })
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
}

/// Every record of `records`, read at once; none for an empty table.
fn all<const N: usize>(
    window: &Window<'_>,
    records: Records<N>,
) -> Result<Box<[[u32; N]]>, CatalogError> {
    if records.is_empty() {
        return Ok(Box::default());
    }
    records.all(window).map(Vec::into_boxed_slice)
}

/// The end of `length` bytes at `offset` in `window`, which they lie within.
///
/// # Errors
///
/// [`CatalogError::Span`] for bytes past the window.
fn end(window: &Window<'_>, offset: u32, length: u32) -> Result<u32, CatalogError> {
    window.within(offset, length)?;
    // `within` checked that the bytes end within the window.
    Ok(offset + length)
}

/// The formats of a base catalog, read in place: their records and their names read when it
/// opens, each format decoded where a resolution asks for it. A format's record is the offset of
/// the fields it needs, their length and the length of its body, which follows them.
#[derive(Debug, Clone)]
pub(crate) struct FormatTable<'a> {
    window: Window<'a>,
    formats: Box<[[u32; 3]]>,
    names: Names,
}

impl<'a> FormatTable<'a> {
    /// The formats of the catalog `window` holds under `header`.
    ///
    /// # Errors
    ///
    /// As [`Names::read`], and [`CatalogError::Span`] for a format past the catalog.
    pub(crate) fn new(window: Window<'a>, header: &Header) -> Result<Self, CatalogError> {
        let formats = all(&window, header.formats)?;
        for &[offset, needs, body] in &formats {
            let length = needs.checked_add(body).ok_or(CatalogError::Span {
                offset,
                length: needs,
                size: window.size,
            })?;
            window.within(offset, length)?;
        }
        Ok(Self {
            names: Names::read(&window, header.names, formats.len())?,
            formats,
            window,
        })
    }

    /// The count of formats.
    pub(crate) fn count(&self) -> usize {
        self.formats.len()
    }

    /// The format numbered `at`, its calls naming what `decoding` holds; `None` past the
    /// formats. Each format its message applies to the value it writes needs no field it does
    /// not need.
    ///
    /// # Errors
    ///
    /// [`CatalogError::Undecoded`] for a format that breaks a rule of its encoding, or that
    /// needs fewer fields than a format it applies, and the window's failure.
    pub(crate) fn format(
        &self,
        at: usize,
        decoding: &Decoding<'_>,
    ) -> Result<Option<Format>, CatalogError> {
        let (Some(&[offset, needs, body]), Some(name)) =
            (self.formats.get(at), self.names.name(at))
        else {
            return Ok(None);
        };
        // `new` checked that the needs and the body lie within the window.
        let bytes = self.window.bytes(offset, needs + body)?;
        let (needs, body) =
            bytes
                .split_at_checked(needs as usize)
                .ok_or(CatalogError::Undecoded {
                    part: Part::Format,
                    rule: Undecoded::End,
                })?;
        let needs = decoded(needs, Part::Format, Format::decode_needs)?;
        let format = decoded(body, Part::Format, |input| {
            Format::decode(input, name, needs, decoding)
        })?;
        for applied in format.applied() {
            // `decode` checked that each format it applies is numbered before its own.
            let applies = self.needs(applied)?.ok_or(CatalogError::Number {
                table: Table::Formats,
                number: applied,
            })?;
            if !applies
                .iter()
                .all(|need| format.needs().any(|held| held == &**need))
            {
                return Err(CatalogError::Undecoded {
                    part: Part::Format,
                    rule: Undecoded::Value,
                });
            }
        }
        Ok(Some(format))
    }

    /// The fields the format numbered `at` needs; `None` past the formats.
    ///
    /// # Errors
    ///
    /// As [`FormatTable::format`].
    pub(crate) fn needs(&self, at: usize) -> Result<Option<Vec<Box<str>>>, CatalogError> {
        let Some(&[offset, needs, _]) = self.formats.get(at) else {
            return Ok(None);
        };
        let bytes = self.window.bytes(offset, needs)?;
        decoded(&bytes, Part::Format, Format::decode_needs).map(Some)
    }

    /// The name of the format numbered `at`; `None` past the formats.
    pub(crate) fn name(&self, at: usize) -> Option<&str> {
        self.names.name(at)
    }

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
    schemas: Box<[[u32; 3]]>,
    names: Names,
    store: Store<'a>,
}

impl<'a> SchemaTable<'a> {
    /// The schemas and tables of the catalog `window` holds under `header`.
    ///
    /// # Errors
    ///
    /// As [`Names::read`] and [`Store::new`], [`CatalogError::Span`] for a schema past the
    /// catalog, and [`CatalogError::Number`] for a default past the formats.
    pub(crate) fn new(window: Window<'a>, header: &Header) -> Result<Self, CatalogError> {
        let schemas = all(&window, header.schemas)?;
        let formats = header.formats.count() as usize;
        for &[offset, length, default] in &schemas {
            window.within(offset, length)?;
            let number = default as usize;
            if default != NO_DEFAULT && number >= formats {
                return Err(CatalogError::Number {
                    table: Table::Schemas,
                    number,
                });
            }
        }
        Ok(Self {
            names: Names::read(&window, header.schema_names, schemas.len())?,
            store: Store::new(window, header)?,
            schemas,
            window,
        })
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

    /// The numbers of the schemas whose default is the format numbered `format`.
    pub(crate) fn defaulted(&self, format: usize) -> impl Iterator<Item = usize> {
        self.schemas
            .iter()
            .enumerate()
            .filter(move |(_, [_, _, default])| {
                *default as usize == format && *default != NO_DEFAULT
            })
            .map(|(number, _)| number)
    }

    /// The tables its schemas and the catalog's formats read.
    pub(crate) const fn store(&self) -> &Store<'a> {
        &self.store
    }

    /// The schema numbered `number`, decoded, its tables read where the catalog lies; `None`
    /// past the schemas.
    ///
    /// # Errors
    ///
    /// [`CatalogError::Undecoded`] for a schema that breaks a rule of its encoding, and the
    /// window's failure.
    pub(crate) fn schema(
        &self,
        number: usize,
    ) -> Result<Option<Schema<'static, Source<'_>>>, CatalogError> {
        let (Some(&[offset, length, _]), Some(name)) =
            (self.schemas.get(number), self.names.name(number))
        else {
            return Ok(None);
        };
        let bytes = self.window.bytes(offset, length)?;
        let tables = Source::Catalog(&self.store);
        decoded(&bytes, Part::Schema, |input| {
            Schema::decode(input, name, tables)
        })
        .map(Some)
    }
}

/// The tables of a base catalog: each one's number and index, read when it opens, and where its
/// texts lie, read where a lookup asks for one. A table's record is its number, its index's
/// offset and length, and its texts' offset; the index gives the texts' length. The records
/// ascend strictly by number.
#[derive(Debug, Clone)]
pub(crate) struct Store<'a> {
    window: Window<'a>,
    tables: Box<[Held]>,
}

/// A table of a base catalog: its number, its index, and the offset of its texts.
#[derive(Debug, Clone)]
struct Held {
    number: u16,
    index: TableIndex,
    texts: u32,
}

impl<'a> Store<'a> {
    /// The tables of the catalog `window` holds under `header`: their indexes, read at once.
    ///
    /// # Errors
    ///
    /// [`CatalogError::Order`] for numbers that do not ascend strictly, [`CatalogError::Number`]
    /// for a number past a `u16`, [`CatalogError::Span`] for an index or texts past the catalog,
    /// [`CatalogError::Undecoded`] for an index that breaks a rule of its encoding, and the
    /// window's failure.
    fn new(window: Window<'a>, header: &Header) -> Result<Self, CatalogError> {
        let records = all(&window, header.tables)?;
        let ascending = records.windows(2).all(|pair| match pair {
            [[a, ..], [b, ..]] => a < b,
            _ => false,
        });
        if !ascending {
            return Err(CatalogError::Order {
                table: Table::Tables,
            });
        }
        let (mut from, mut to) = (u32::MAX, 0);
        for &[_, offset, length, _] in &records {
            to = to.max(end(&window, offset, length)?);
            from = from.min(offset);
        }
        let from = from.min(to);
        let indexes = window.bytes(from, to - from)?;
        let mut tables = Vec::with_capacity(records.len());
        for &[number, offset, length, texts] in &records {
            let number = u16::try_from(number).map_err(|_| CatalogError::Number {
                table: Table::Tables,
                number: number as usize,
            })?;
            // Each index lies within the bytes from the first's start to the last's end.
            let start = (offset - from) as usize;
            let bytes = indexes
                .get(start..start + length as usize)
                .ok_or(CatalogError::Span {
                    offset,
                    length,
                    size: window.size,
                })?;
            let index = TableIndex::decode(bytes).map_err(|rule| CatalogError::Undecoded {
                part: Part::Table,
                rule,
            })?;
            window.within(texts, index.texts())?;
            tables.push(Held {
                number,
                index,
                texts,
            });
        }
        Ok(Self {
            window,
            tables: tables.into_boxed_slice(),
        })
    }

    /// The table numbered `table`.
    fn table(&self, table: u16) -> Option<&Held> {
        self.tables
            .binary_search_by_key(&table, |held| held.number)
            .ok()
            .and_then(|at| self.tables.get(at))
    }

    /// The text of `length` bytes at `offset`.
    ///
    /// # Errors
    ///
    /// [`CatalogError::Undecoded`] for bytes that are no UTF-8 or that hold a line break, and
    /// the window's failure.
    fn read(&self, offset: u32, length: u32) -> Result<Cow<'_, str>, CatalogError> {
        let refused = |rule| CatalogError::Undecoded {
            part: Part::Table,
            rule,
        };
        let text = String::from_utf8(self.window.bytes(offset, length)?)
            .map_err(|_| refused(Undecoded::Text))?;
        if text.contains('\n') {
            return Err(refused(Undecoded::Value));
        }
        Ok(Cow::Owned(text))
    }
}

impl Lookups for Store<'_> {
    type Error = CatalogError;

    fn index(&self, table: u16) -> Option<&TableIndex> {
        self.table(table).map(|held| &held.index)
    }

    fn text(&self, table: u16, entry: usize) -> Result<Option<Cow<'_, str>>, CatalogError> {
        let Some(held) = self.table(table) else {
            return Ok(None);
        };
        let Some(span) = held.index.span(entry) else {
            return Ok(None);
        };
        // `new` checked that the texts lie within the window.
        self.read(held.texts + span.start, span.end - span.start)
            .map(Some)
    }

    fn texts(&self, table: u16) -> Result<Option<Cow<'_, str>>, CatalogError> {
        let Some(held) = self.table(table) else {
            return Ok(None);
        };
        self.read(held.texts, held.index.texts()).map(Some)
    }
}
