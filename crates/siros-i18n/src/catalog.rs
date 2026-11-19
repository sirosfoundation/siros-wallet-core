//! A catalog: a context compiled to bytes, which [`Context::open`](crate::Context::open) reads in
//! place, each part when a resolution needs it. Its layout follows gettext's `.mo` files: sorted
//! tables of fixed-size records, each the offset and length of a key and of its value, searched
//! by bisection where they lie. The crate documentation's "Catalogs" gives the format.

use std::fmt;
use std::io;

use siros_explain::Explain;
use siros_syntax::code::{Reader, Undecoded};

use siros_syntax::Schema;

use crate::compile::{self, Compiled};
use crate::format::Formatters;
use crate::formats::Format;
use crate::formatter::Formatter;
use crate::text::Text;

/// The bytes a catalog starts with.
pub(crate) const MAGIC: [u8; 8] = [0x89, b'S', b'M', b'C', b'\r', b'\n', 0x1a, b'\n'];

/// The version this crate writes and reads.
pub(crate) const VERSION: u32 = 1;

/// The header's bytes: the magic, the version, the head's offset and length, and each table's
/// offset and count of records.
pub(crate) const HEADER: u32 = 68;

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
    /// The formats' numbers, by the schema whose default each is.
    Defaults,
    /// The schemas, by name.
    Schemas,
}

impl fmt::Display for Table {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Messages => "messages",
            Self::Held => "held",
            Self::Formats => "formats",
            Self::Names => "names",
            Self::Defaults => "defaults",
            Self::Schemas => "schemas",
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
}

impl fmt::Display for Part {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Head => "head",
            Self::Message => "message",
            Self::Held => "held text",
            Self::Format => "format",
            Self::Schema => "schema",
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
    /// A record that numbers a format past the formats.
    #[error("a record numbers the format {number}, past the catalog's formats")]
    #[explain(id = "catalog.number")]
    Number {
        /// The number.
        number: usize,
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

    /// The record at position `at`; `None` past the records.
    fn get(&self, window: &Window<'_>, at: u32) -> Result<Option<[u32; N]>, CatalogError> {
        if at >= self.count {
            return Ok(None);
        }
        // `of` checked that every record ends within the window.
        window.words(self.offset + at * Self::SIZE).map(Some)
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

/// The header of a catalog: its head's span and its tables.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Header {
    head: [u32; 2],
    messages: Records<5>,
    held: Records<4>,
    formats: Records<4>,
    names: Records<3>,
    defaults: Records<3>,
    schemas: Records<4>,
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
        let [version, head, head_length, rest @ ..] = window.words::<15>(8)?;
        if version != VERSION {
            return Err(CatalogError::Version { version });
        }
        window.within(head, head_length)?;
        let [m0, m1, h0, h1, f0, f1, n0, n1, d0, d1, s0, s1] = rest;
        Ok(Self {
            head: [head, head_length],
            messages: Records::of(window, Table::Messages, [m0, m1])?,
            held: Records::of(window, Table::Held, [h0, h1])?,
            formats: Records::of(window, Table::Formats, [f0, f1])?,
            names: Records::of(window, Table::Names, [n0, n1])?,
            defaults: Records::of(window, Table::Defaults, [d0, d1])?,
            schemas: Records::of(window, Table::Schemas, [s0, s1])?,
        })
    }

    /// The head's bytes.
    pub(crate) fn head(&self, window: &Window<'_>) -> Result<Vec<u8>, CatalogError> {
        let [offset, length] = self.head;
        window.bytes(offset, length)
    }

    /// Whether the catalog holds formats or schemas of its own.
    pub(crate) const fn formats(&self) -> bool {
        !(self.formats.is_empty()
            && self.names.is_empty()
            && self.defaults.is_empty()
            && self.schemas.is_empty())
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

/// The formats of a base catalog, read in place: by number, by name and by the schema whose
/// default each is.
#[derive(Debug, Clone)]
pub(crate) struct FormatTable<'a> {
    window: Window<'a>,
    formats: Records<4>,
    names: Index<3>,
    defaults: Index<3>,
}

impl<'a> FormatTable<'a> {
    /// The formats of the catalog `window` holds under `header`.
    ///
    /// # Errors
    ///
    /// As [`Index::read`].
    pub(crate) fn new(window: Window<'a>, header: &Header) -> Result<Self, CatalogError> {
        Ok(Self {
            formats: header.formats,
            names: Index::read(&window, header.names)?,
            defaults: Index::read(&window, header.defaults)?,
            window,
        })
    }

    /// The count of formats.
    pub(crate) fn count(&self) -> usize {
        // A `u32` count fits a `usize` on every target the crate builds for.
        self.formats.count() as usize
    }

    /// The format numbered `at`, its calls naming the formats below it and `formatters`' coded
    /// formatters; `None` past the formats.
    ///
    /// # Errors
    ///
    /// [`CatalogError::Undecoded`] for a format that breaks a rule of its encoding, and the
    /// window's failure.
    pub(crate) fn format(
        &self,
        at: usize,
        formatters: &Formatters<'_>,
    ) -> Result<Option<Format>, CatalogError> {
        let Some([offset, length, _, _]) = self.record(at)? else {
            return Ok(None);
        };
        let bytes = self.window.bytes(offset, length)?;
        let decoding = formatters.decoding(at);
        decoded(&bytes, Part::Format, |input| {
            Format::decode(input, &decoding)
        })
        .map(Some)
    }

    /// The name of the format numbered `at`; `None` past the formats.
    ///
    /// # Errors
    ///
    /// [`CatalogError::Undecoded`] for a name that is no UTF-8, and the window's failure.
    pub(crate) fn name(&self, at: usize) -> Result<Option<String>, CatalogError> {
        let Some([_, _, offset, length]) = self.record(at)? else {
            return Ok(None);
        };
        let bytes = self.window.bytes(offset, length)?;
        String::from_utf8(bytes)
            .map(Some)
            .map_err(|_| CatalogError::Undecoded {
                part: Part::Format,
                rule: Undecoded::Text,
            })
    }

    /// The record of the format numbered `at`; `None` past the formats.
    fn record(&self, at: usize) -> Result<Option<[u32; 4]>, CatalogError> {
        match u32::try_from(at) {
            Ok(at) => self.formats.get(&self.window, at),
            Err(_) => Ok(None),
        }
    }

    /// The number of the format named `name`.
    ///
    /// # Errors
    ///
    /// [`CatalogError::Number`] for a number past the formats.
    pub(crate) fn named(&self, name: &str) -> Result<Option<usize>, CatalogError> {
        self.number(self.names.find(name.as_bytes()))
    }

    /// The number of the format that is the default of the schema `of`.
    ///
    /// # Errors
    ///
    /// As [`FormatTable::named`].
    pub(crate) fn default_of(&self, of: &str) -> Result<Option<usize>, CatalogError> {
        self.number(self.defaults.find(of.as_bytes()))
    }

    /// The format number a names or defaults record holds.
    fn number(&self, record: Option<&[u32; 3]>) -> Result<Option<usize>, CatalogError> {
        let Some(&[_, _, number]) = record else {
            return Ok(None);
        };
        // A `u32` fits a `usize` on every target the crate builds for.
        let number = number as usize;
        if number >= self.count() {
            return Err(CatalogError::Number { number });
        }
        Ok(Some(number))
    }
}

/// The schemas of a base catalog, by name: the index read when it opens, each schema read and
/// decoded where a resolution or a reader of values asks for it.
#[derive(Debug, Clone)]
pub(crate) struct SchemaTable<'a> {
    window: Window<'a>,
    schemas: Index<4>,
}

impl<'a> SchemaTable<'a> {
    /// The schemas of the catalog `window` holds under `header`.
    ///
    /// # Errors
    ///
    /// As [`Index::read`].
    pub(crate) fn new(window: Window<'a>, header: &Header) -> Result<Self, CatalogError> {
        Ok(Self {
            schemas: Index::read(&window, header.schemas)?,
            window,
        })
    }

    /// The schema named `name`, decoded; `None` for a name the catalog holds no schema under.
    ///
    /// # Errors
    ///
    /// [`CatalogError::Undecoded`] for a schema that breaks a rule of its encoding or that
    /// another name names, and the window's failure.
    pub(crate) fn schema(&self, name: &str) -> Result<Option<Schema<'static>>, CatalogError> {
        let Some(&[_, _, offset, length]) = self.schemas.find(name.as_bytes()) else {
            return Ok(None);
        };
        let bytes = self.window.bytes(offset, length)?;
        let schema = decoded(&bytes, Part::Schema, Schema::decode)?;
        if schema.name() != name {
            return Err(CatalogError::Undecoded {
                part: Part::Schema,
                rule: Undecoded::Value,
            });
        }
        Ok(Some(schema))
    }

    /// Whether it holds a schema named `name`.
    pub(crate) fn holds(&self, name: &str) -> bool {
        self.schemas.find(name.as_bytes()).is_some()
    }
}
