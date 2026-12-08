//! The matcher's reader of a registration (the crate README's "Format"). Opening one reads the
//! header, the directory, every span checked against the blob's size, the priority list, and
//! the head of the wording's catalog; the rest of the wording is read as resolutions need it.

use std::io;

use siros_explain::Explain;
use siros_i18n::{CatalogError, Context, Functions, LocaleTag, ReadAt, Window};
use siros_openid4vp::rows::{Choice, Preselection};
use siros_syntax::AllOf;

use crate::registration::{
    COMMA, HEADER, Kind, MAGIC, VERSION, canonical_tag, choice_of, preselection_of,
};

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
    /// An offer shape's code the version does not define.
    #[error("the registration's offer shape {code} is unknown")]
    #[explain(id = "malformed.choice")]
    Choice {
        /// The header's code.
        code: u8,
    },
    /// A preselection's code the version does not define.
    #[error("the registration's preselection {code} is unknown")]
    #[explain(id = "malformed.preselection")]
    Preselection {
        /// The header's code.
        code: u8,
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
    /// or the directory's for the first entry.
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
    /// A second entry of a kind.
    #[error("entry {entry} repeats an entry of kind {kind}")]
    #[explain(id = "malformed.repeated")]
    Repeated {
        /// The entry.
        entry: usize,
        /// Its kind.
        kind: Kind,
    },
    /// No entry of a kind.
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
    /// The wording's catalog breaks a rule of the catalog format, or a read of its bytes fails.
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

    /// The next directory record, as written.
    fn entry(&mut self) -> Option<Written> {
        let [code] = self.array::<1>()?;
        let offset = u32::from_le_bytes(self.array::<4>()?);
        let length = u32::from_le_bytes(self.array::<4>()?);
        Some(Written {
            code,
            offset,
            length,
        })
    }
}

/// A directory record as written, before its rules are checked.
struct Written {
    code: u8,
    offset: u32,
    length: u32,
}

/// The entries the directory lists so far.
#[derive(Debug, Default)]
struct Found {
    priority: Option<Bounds>,
    wording: Option<Bounds>,
}

/// The directory: the priority list's and the wording's bounds.
#[derive(Debug)]
struct Directory {
    priority: Bounds,
    wording: Bounds,
}

impl Found {
    /// The entry of `kind` at `bounds`, listed after the entries found.
    ///
    /// # Errors
    ///
    /// [`Malformed::Repeated`] for a second entry of a kind.
    fn add(&mut self, kind: Kind, bounds: Bounds) -> Result<(), Malformed> {
        let slot = match kind {
            Kind::Priority => &mut self.priority,
            Kind::Wording => &mut self.wording,
        };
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

    /// The directory, once every kind is found.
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
            let bounds = Bounds::within(entry, written.offset, written.length, size)?;
            if bounds.offset != end {
                return Err(Malformed::Tiling {
                    entry,
                    offset: bounds.offset,
                    end,
                });
            }
            if previous.is_some_and(|previous| kind < previous) {
                return Err(Malformed::Order { entry });
            }
            found.add(kind, bounds)?;
            end = bounds.end;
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
    priority: AllOf<LocaleTag>,
    choice: Choice,
    preselection: Preselection,
    context: Context<'r>,
}

impl std::fmt::Debug for Registration<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Registration")
            .field("priority", &self.priority)
            .field("choice", &self.choice)
            .field("preselection", &self.preselection)
            .field("context", &self.context)
            .finish()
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
        let [
            magic @ ..,
            v0,
            v1,
            v2,
            v3,
            d0,
            d1,
            d2,
            d3,
            shape,
            preselected,
        ] = header;
        if magic != MAGIC {
            return Err(Malformed::Magic.into());
        }
        let version = u32::from_le_bytes([v0, v1, v2, v3]);
        if version != VERSION {
            return Err(Malformed::Version { version }.into());
        }
        let choice = choice_of(shape).ok_or(Malformed::Choice { code: shape })?;
        let preselection =
            preselection_of(preselected).ok_or(Malformed::Preselection { code: preselected })?;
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
            priority,
            choice,
            preselection,
            context,
        })
    }

    /// The End-User's ranked language tags: the matcher's `Env::priority`, over which the claims
    /// kit picks a display entry and siros-paso runs PaSO View §4's Lookup.
    #[must_use]
    pub const fn priority(&self) -> &AllOf<LocaleTag> {
        &self.priority
    }

    /// The wallet's offer shape: the matcher's `Env::choice`.
    #[must_use]
    pub const fn choice(&self) -> Choice {
        self.choice
    }

    /// What a `multiple` slot preselects in the wallet: the matcher's `Env::preselection`. With
    /// it, Credential Manager opens on the default of the wallet's own display.
    #[must_use]
    pub const fn preselection(&self) -> Preselection {
        self.preselection
    }

    /// The matcher's context: the wording's catalog, which every request's texts resolve
    /// through.
    #[must_use]
    pub const fn context(&self) -> &Context<'r> {
        &self.context
    }
}
