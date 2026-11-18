//! The matcher's reader of a registration (the crate README's "Format"). Opening one reads the
//! header, the directory, every span checked against the blob's size, the priority list, and
//! the head of the wording's catalog; the rest of the wording, and the layer of a transaction
//! type a request names, are read as resolutions need them.

use std::io;

use siros_explain::Explain;
use siros_i18n::{CatalogError, Context, Functions, LocaleTag, ReadAt, Window};
use siros_openid4vp::ids::TransactionType;
use siros_openid4vp::request::{Entry, Request};
use siros_syntax::AllOf;

use crate::registration::{COMMA, HEADER, Kind, MAGIC, VERSION, canonical_tag};

/// A rule of the format a registration breaks (the crate README's "Format"). An `entry` is a
/// directory entry's position, from 0.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Explain)]
pub enum Malformed {
    /// The blob holds more bytes than a u32 offset reaches.
    #[error("the registration's {size} bytes pass the 4294967295 a registration holds")]
    #[explain(id = "malformed.size")]
    Size {
        /// The blob's bytes.
        size: u64,
    },
    /// The blob ends inside the header.
    #[error("the registration's {size} bytes end inside its header")]
    #[explain(id = "malformed.header")]
    Header {
        /// The blob's bytes.
        size: u32,
    },
    /// The blob starts with other bytes than the magic.
    #[error("the registration starts with other bytes than its magic")]
    #[explain(id = "malformed.magic")]
    Magic,
    /// A version of the format this crate does not read.
    #[error("the registration's format version {version} is unknown")]
    #[explain(id = "malformed.version")]
    Version {
        /// The header's version.
        version: u32,
    },
    /// The directory ends past the blob.
    #[error("the directory's {length} bytes end past the registration's {size}")]
    #[explain(id = "malformed.directory")]
    Directory {
        /// The directory's bytes, as the header states them.
        length: u32,
        /// The blob's bytes.
        size: u32,
    },
    /// The directory ends inside an entry.
    #[error("the directory ends inside entry {entry}")]
    #[explain(id = "malformed.entry")]
    Entry {
        /// The entry.
        entry: usize,
    },
    /// A kind code the version does not define.
    #[error("entry {entry} has the unknown kind {code}")]
    #[explain(id = "malformed.kind")]
    Kind {
        /// The entry.
        entry: usize,
        /// Its kind code.
        code: u8,
    },
    /// A name that is no UTF-8 text.
    #[error("the name of entry {entry} is no UTF-8 text")]
    #[explain(id = "malformed.name")]
    Name {
        /// The entry.
        entry: usize,
    },
    /// A name on an entry of a kind that takes none.
    #[error("entry {entry}, of kind {kind}, has a name")]
    #[explain(id = "malformed.named")]
    Named {
        /// The entry.
        entry: usize,
        /// Its kind.
        kind: Kind,
    },
    /// An entry that ends past the blob.
    #[error("entry {entry}, {length} bytes at {offset}, ends past the registration's {size}")]
    #[explain(id = "malformed.span")]
    Span {
        /// The entry.
        entry: usize,
        /// Its offset.
        offset: u32,
        /// Its length.
        length: u32,
        /// The blob's bytes.
        size: u32,
    },
    /// An entry that starts elsewhere than where the bytes before it end, the previous entry's
    /// or the directory's for the first entry, and that is no transaction entry whose bytes are
    /// an earlier transaction entry's.
    #[error("entry {entry} starts at {offset}, where the bytes before it end at {end}")]
    #[explain(id = "malformed.tiling")]
    Tiling {
        /// The entry.
        entry: usize,
        /// Its offset.
        offset: u32,
        /// Where the bytes before it end.
        end: u32,
    },
    /// Bytes after the last entry.
    #[error("the entries end at {end}, before the registration's {size} bytes")]
    #[explain(id = "malformed.trailing")]
    Trailing {
        /// Where the entries end.
        end: u32,
        /// The blob's bytes.
        size: u32,
    },
    /// An entry that comes before the previous one in the directory's order.
    #[error("entry {entry} comes before the previous entry in the directory's order")]
    #[explain(id = "malformed.order")]
    Order {
        /// The entry.
        entry: usize,
    },
    /// A second entry of a kind the directory lists once, or of a transaction type.
    #[error("entry {entry} repeats an entry of kind {kind}")]
    #[explain(id = "malformed.repeated")]
    Repeated {
        /// The entry.
        entry: usize,
        /// Its kind.
        kind: Kind,
    },
    /// No entry of a kind the directory lists at least once.
    #[error("the directory lists no entry of kind {kind}")]
    #[explain(id = "malformed.missing")]
    Missing {
        /// The kind.
        kind: Kind,
    },
    /// A priority entry that is no list of language tags in their canonical form, each followed
    /// by a comma but the last.
    #[error("entry {entry}, the priority list, is no list of language tags in canonical form")]
    #[explain(id = "malformed.priority")]
    Priority {
        /// The entry.
        entry: usize,
    },
}

/// Why a registration does not read.
#[derive(Debug, thiserror::Error, Explain)]
pub enum ReadError {
    /// The reader fails.
    #[error("the registration's reader fails")]
    #[explain(id = "read.io")]
    Io {
        /// The failure.
        #[from]
        cause: io::Error,
    },
    /// The bytes of the directory or of the priority list find no memory.
    #[error("{length} bytes of the registration find no memory")]
    #[explain(id = "read.memory")]
    Memory {
        /// The bytes.
        length: u32,
    },
    /// The registration breaks a rule of its format.
    #[error(transparent)]
    Malformed(#[from] Malformed),
    /// The wording's catalog, or a transaction entry's layer, breaks a rule of the catalog
    /// format, or a read of its bytes fails.
    #[error("entry {entry}'s catalog does not read")]
    #[explain(id = "read.catalog")]
    Catalog {
        /// The entry.
        entry: usize,
        /// The rule, or the failure.
        #[source]
        cause: CatalogError,
    },
}

/// An entry's offset and length, which end within the blob.
#[derive(Debug, Clone, Copy)]
struct Bounds {
    entry: usize,
    offset: u32,
    length: u32,
    end: u32,
}

impl Bounds {
    /// The `length` bytes at `offset` of the entry at position `entry`.
    ///
    /// # Errors
    ///
    /// [`Malformed::Span`] for bytes that end past the blob's `size`.
    fn within(entry: usize, offset: u32, length: u32, size: u32) -> Result<Self, Malformed> {
        offset
            .checked_add(length)
            .filter(|end| *end <= size)
            .map(|end| Self {
                entry,
                offset,
                length,
                end,
            })
            .ok_or(Malformed::Span {
                entry,
                offset,
                length,
                size,
            })
    }
}

/// The directory's bytes not yet read.
struct Cursor<'b>(&'b [u8]);

impl<'b> Cursor<'b> {
    /// The next `N` bytes.
    fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        let (head, rest) = self.0.split_first_chunk::<N>()?;
        self.0 = rest;
        Some(*head)
    }

    /// The next `length` bytes.
    fn bytes(&mut self, length: usize) -> Option<&'b [u8]> {
        let (head, rest) = self.0.split_at_checked(length)?;
        self.0 = rest;
        Some(head)
    }

    /// The next directory entry, as written.
    fn entry(&mut self) -> Option<Written<'b>> {
        let [code] = self.array::<1>()?;
        let offset = u32::from_le_bytes(self.array::<4>()?);
        let length = u32::from_le_bytes(self.array::<4>()?);
        let name = usize::from(u16::from_le_bytes(self.array::<2>()?));
        Some(Written {
            code,
            offset,
            length,
            name: self.bytes(name)?,
        })
    }
}

/// A directory entry as written, before its rules are checked.
struct Written<'b> {
    code: u8,
    offset: u32,
    length: u32,
    name: &'b [u8],
}

/// A registered transaction type and its layer.
#[derive(Debug)]
struct Registered {
    kind: TransactionType<'static>,
    bounds: Bounds,
}

/// The entries the directory lists so far.
#[derive(Debug, Default)]
struct Found {
    priority: Option<Bounds>,
    wording: Option<Bounds>,
    transactions: Vec<Registered>,
}

/// The directory: the priority list's and the wording's bounds, and the registered transaction
/// types, ascending.
#[derive(Debug)]
struct Directory {
    priority: Bounds,
    wording: Bounds,
    transactions: Vec<Registered>,
}

/// The bounds in their slot, which holds none yet.
fn once(slot: &mut Option<Bounds>, bounds: Bounds, kind: Kind) -> Result<(), Malformed> {
    match slot {
        Some(_) => Err(Malformed::Repeated {
            entry: bounds.entry,
            kind,
        }),
        None => {
            *slot = Some(bounds);
            Ok(())
        }
    }
}

impl Found {
    /// The entry of `kind` named `name` at `bounds`, listed after the entries found.
    ///
    /// # Errors
    ///
    /// [`Malformed::Repeated`] for a second entry of a kind listed once or of a transaction type,
    /// [`Malformed::Order`] for a transaction type before the previous one, and
    /// [`Malformed::Name`] for a name that is no transaction type.
    fn add(&mut self, kind: Kind, name: &str, bounds: Bounds) -> Result<(), Malformed> {
        let entry = bounds.entry;
        match kind {
            Kind::Priority => once(&mut self.priority, bounds, kind),
            Kind::Wording => once(&mut self.wording, bounds, kind),
            Kind::Transaction => {
                if let Some(last) = self.transactions.last() {
                    match name.cmp(last.kind.as_str()) {
                        std::cmp::Ordering::Less => return Err(Malformed::Order { entry }),
                        std::cmp::Ordering::Equal => {
                            return Err(Malformed::Repeated { entry, kind });
                        }
                        std::cmp::Ordering::Greater => {}
                    }
                }
                let registered = TransactionType::parse(name.to_owned())
                    .map_err(|_| Malformed::Name { entry })?;
                self.transactions.push(Registered {
                    kind: registered,
                    bounds,
                });
                Ok(())
            }
        }
    }

    /// Whether `bounds`, of an entry of `kind`, are those of an earlier transaction entry.
    fn shares(&self, kind: Kind, bounds: Bounds) -> bool {
        kind == Kind::Transaction
            && self.transactions.iter().any(|registered| {
                registered.bounds.offset == bounds.offset
                    && registered.bounds.length == bounds.length
            })
    }

    /// The directory, once every kind it lists once is found.
    ///
    /// # Errors
    ///
    /// [`Malformed::Missing`] for the first kind, in code order, without an entry.
    fn directory(self) -> Result<Directory, Malformed> {
        Ok(Directory {
            priority: self.priority.ok_or(Malformed::Missing {
                kind: Kind::Priority,
            })?,
            wording: self.wording.ok_or(Malformed::Missing {
                kind: Kind::Wording,
            })?,
            transactions: self.transactions,
        })
    }
}

impl Directory {
    /// The directory `bytes` of a blob of `size` bytes, whose first entry starts at `start`,
    /// where the directory ends.
    ///
    /// # Errors
    ///
    /// The [`Malformed`] of the first rule an entry breaks, in the order of the crate README's
    /// "Format"; then [`Malformed::Trailing`] and [`Malformed::Missing`].
    fn parse(bytes: &[u8], start: u32, size: u32) -> Result<Self, Malformed> {
        let mut cursor = Cursor(bytes);
        let mut found = Found::default();
        let mut end = start;
        let mut previous: Option<Kind> = None;
        for entry in 0.. {
            if cursor.0.is_empty() {
                break;
            }
            let written = cursor.entry().ok_or(Malformed::Entry { entry })?;
            let kind = Kind::of(written.code).ok_or(Malformed::Kind {
                entry,
                code: written.code,
            })?;
            let name = std::str::from_utf8(written.name).map_err(|_| Malformed::Name { entry })?;
            if kind != Kind::Transaction && !name.is_empty() {
                return Err(Malformed::Named { entry, kind });
            }
            let bounds = Bounds::within(entry, written.offset, written.length, size)?;
            let shared = found.shares(kind, bounds);
            if bounds.offset != end && !shared {
                return Err(Malformed::Tiling {
                    entry,
                    offset: bounds.offset,
                    end,
                });
            }
            if previous.is_some_and(|previous| kind < previous) {
                return Err(Malformed::Order { entry });
            }
            found.add(kind, name, bounds)?;
            if !shared {
                end = bounds.end;
            }
            previous = Some(kind);
        }
        if end != size {
            return Err(Malformed::Trailing { end, size });
        }
        found.directory()
    }
}

/// The `length` bytes at `offset`.
///
/// # Errors
///
/// [`ReadError::Memory`] for bytes that find no memory, and the reader's failure.
fn bytes_at(reader: &dyn ReadAt, offset: u32, length: u32) -> Result<Vec<u8>, ReadError> {
    let memory = ReadError::Memory { length };
    let Ok(count) = usize::try_from(length) else {
        return Err(memory);
    };
    let mut bytes = Vec::new();
    if bytes.try_reserve_exact(count).is_err() {
        return Err(memory);
    }
    bytes.resize(count, 0);
    reader.read_at(u64::from(offset), &mut bytes)?;
    Ok(bytes)
}

/// The priority list the entry at `bounds` holds.
///
/// # Errors
///
/// [`Malformed::Priority`] for bytes that are no list of tags in their canonical form, and the
/// reader's failure.
fn priority(reader: &dyn ReadAt, bounds: Bounds) -> Result<AllOf<LocaleTag>, ReadError> {
    let bytes = bytes_at(reader, bounds.offset, bounds.length)?;
    Ok(std::str::from_utf8(&bytes)
        .ok()
        .and_then(|text| text.split(COMMA).map(canonical_tag).collect())
        .and_then(AllOf::new)
        .ok_or(Malformed::Priority {
            entry: bounds.entry,
        })?)
}

/// The window of the catalog the entry at `bounds` holds.
///
/// # Errors
///
/// [`ReadError::Catalog`] for a window the reader does not hold.
fn window(reader: &dyn ReadAt, bounds: Bounds) -> Result<Window<'_>, ReadError> {
    Window::new(reader, u64::from(bounds.offset), u64::from(bounds.length)).map_err(|cause| {
        ReadError::Catalog {
            entry: bounds.entry,
            cause,
        }
    })
}

/// A registration in a reader: its header, directory and priority list read, and its wording's
/// catalog opened.
pub struct Registration<'r> {
    reader: &'r dyn ReadAt,
    priority: AllOf<LocaleTag>,
    context: Context<'r>,
    transactions: Vec<Registered>,
}

impl std::fmt::Debug for Registration<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Registration")
            .field("priority", &self.priority)
            .field("context", &self.context)
            .field("transactions", &self.transactions)
            .finish_non_exhaustive()
    }
}

impl<'r> Registration<'r> {
    /// The registration `reader` holds from its start to its end: the header, the directory and
    /// the priority list read, every rule of the crate README's "Format" checked, and the
    /// wording's catalog opened over `functions`, the formatters the wallet's builder gave, in
    /// its order: its head read, the rest of it read as resolutions need it.
    ///
    /// # Errors
    ///
    /// [`ReadError::Malformed`] for the first rule the registration breaks,
    /// [`ReadError::Catalog`] for a wording that does not open, and the reader's failure.
    pub fn open(reader: &'r dyn ReadAt, functions: Functions) -> Result<Self, ReadError> {
        let size = reader.size()?;
        let size = u32::try_from(size).map_err(|_| Malformed::Size { size })?;
        if size < HEADER {
            return Err(Malformed::Header { size }.into());
        }
        let mut header = [0; HEADER as usize];
        reader.read_at(0, &mut header)?;
        let [magic @ .., v0, v1, v2, v3, d0, d1, d2, d3] = header;
        if magic != MAGIC {
            return Err(Malformed::Magic.into());
        }
        let version = u32::from_le_bytes([v0, v1, v2, v3]);
        if version != VERSION {
            return Err(Malformed::Version { version }.into());
        }
        let length = u32::from_le_bytes([d0, d1, d2, d3]);
        let start = HEADER
            .checked_add(length)
            .filter(|end| *end <= size)
            .ok_or(Malformed::Directory { length, size })?;
        let bytes = bytes_at(reader, HEADER, length)?;
        let directory = Directory::parse(&bytes, start, size)?;
        let priority = priority(reader, directory.priority)?;
        let wording = window(reader, directory.wording)?;
        let context = Context::open(wording, functions).map_err(|cause| ReadError::Catalog {
            entry: directory.wording.entry,
            cause,
        })?;
        Ok(Self {
            reader,
            priority,
            context,
            transactions: directory.transactions,
        })
    }

    /// The End-User's ranked language tags: the matcher's `Env::priority`, over which the claims
    /// kit picks a display entry and siros-paso runs PaSO View §4's Lookup.
    #[must_use]
    pub const fn priority(&self) -> &AllOf<LocaleTag> {
        &self.priority
    }

    /// The matcher's context before a request: the wording's catalog.
    #[must_use]
    pub const fn base(&self) -> &Context<'r> {
        &self.context
    }

    /// The registered transaction types, ascending by their UTF-8 bytes.
    pub fn transactions(&self) -> impl ExactSizeIterator<Item = &TransactionType<'static>> {
        self.transactions.iter().map(|registered| &registered.kind)
    }

    /// The bounds of `kind`'s layer; `None` for a type the registration does not register.
    fn find(&self, kind: &TransactionType<'_>) -> Option<Bounds> {
        let at = self
            .transactions
            .partition_point(|registered| registered.kind.as_str() < kind.as_str());
        self.transactions
            .get(at)
            .filter(|registered| registered.kind.as_str() == kind.as_str())
            .map(|registered| registered.bounds)
    }

    /// The matcher's context for `request`: [`Registration::base`] with the layer of each
    /// registered type the request's `transaction_data` names, ascending by type, a layer two
    /// types share once. It reads the header of each layer it opens and no other entry. A type
    /// the registration does not register opens nothing: its profile converts the metadata the
    /// request carries.
    ///
    /// # Errors
    ///
    /// [`ReadError::Catalog`] for a layer that does not open over the wording.
    pub fn context(&self, request: &Request<'_>) -> Result<Context<'_>, ReadError> {
        let mut kinds: Vec<&TransactionType<'static>> =
            request.entries().iter().map(Entry::kind).collect();
        kinds.sort_unstable();
        kinds.dedup();
        let mut opened: Vec<Bounds> = Vec::with_capacity(kinds.len());
        for kind in kinds {
            let Some(bounds) = self.find(kind) else {
                continue;
            };
            // Types whose metadata is one object convert to one source, which one layer words.
            let shared = opened.iter().any(|held| held.offset == bounds.offset);
            if !shared {
                opened.push(bounds);
            }
        }
        let mut layering = Context::layering(&self.context);
        for bounds in opened {
            layering = layering
                .layer(window(self.reader, bounds)?)
                .map_err(|cause| ReadError::Catalog {
                    entry: bounds.entry,
                    cause,
                })?;
        }
        Ok(layering.context())
    }
}
