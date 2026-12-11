//! The LFA2 circuit archive and the headers of its LFC2 circuits.
//!
//! No rulebook text defines the byte layout. The system rulebook names the fields (its
//! Section 8), and the public reference defines the layout: `core/proto` of
//! google/longfellow-zk at `61a8a735964d1b22bccf79bf14ef6767249cdf92`, which the reference of
//! `systems/longfellow-nym_auth-0.7.md`, Section 10, runs on.
//!
//! An archive is the magic `LFA2`, a version byte 1, then ULEB128 integers, 32-byte ids and
//! ULEB128-length UTF-8 texts:
//! circuit version, combined id, creation time, author, generator, description, the entry
//! count, then per entry its name, circuit id and payload length. The payloads follow in entry
//! order, and nothing follows them. The combined id is the SHA-256 of the entries' circuit ids
//! in order.
//!
//! An LFC2 circuit begins with the magic `LFC2` and seven ULEB128 integers: the field id, the
//! outputs, the copies, the public inputs, the subfield boundary, the inputs and the layers.
//! The inputs and the public inputs count the constant 1.

use sha2::{Digest, Sha256};
use siros_zkp_catalogues::artifact::{ArchivePin, Unobtained};

/// The magic of an archive.
const LFA2: &[u8; 4] = b"LFA2";
/// The magic of a circuit.
const LFC2: &[u8; 4] = b"LFC2";
/// The archive version the reference writes.
const VERSION: u8 = 1;

/// Why bytes are no LFA2 archive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ArchiveError {
    /// The bytes do not begin with `LFA2`.
    #[error("the bytes do not begin with LFA2")]
    Magic,
    /// The version byte is this one, where the reference writes 1.
    #[error("archive version {0}")]
    Version(u8),
    /// The bytes end inside a field.
    #[error("the archive is truncated")]
    Truncated,
    /// A ULEB128 integer exceeds 64 bits.
    #[error("an integer exceeds 64 bits")]
    Integer,
    /// A text is not UTF-8.
    #[error("a text is not UTF-8")]
    Utf8,
    /// Bytes follow the last payload.
    #[error("bytes follow the last payload")]
    Trailing,
    /// The combined id is not the SHA-256 of the entries' circuit ids.
    #[error("the combined id is not the SHA-256 of the circuit ids")]
    CombinedId,
}

/// An LFA2 archive, read in place.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Archive<'a> {
    /// The circuit version.
    pub circuit_version: u64,
    /// The SHA-256 of the entries' circuit ids, in order.
    pub combined_id: [u8; 32],
    /// The creation time.
    pub created_at: &'a str,
    /// The author.
    pub author: &'a str,
    /// The generator.
    pub generator: &'a str,
    /// The description.
    pub description: &'a str,
    /// The entries, in archive order.
    pub entries: Vec<Entry<'a>>,
}

/// An entry of an archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry<'a> {
    /// The entry's name.
    pub name: &'a str,
    /// The circuit id the archive states.
    pub circuit_id: [u8; 32],
    /// The payload's offset in the archive.
    pub offset: usize,
    /// The payload: one LFC2 circuit.
    pub lfc2: &'a [u8],
}

/// The header of an LFC2 circuit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Lfc2Header {
    /// The field id: 1 for P-256's base field, 4 for GF(2^128).
    pub field: u64,
    /// The outputs.
    pub outputs: u64,
    /// The copies.
    pub copies: u64,
    /// The public inputs, the constant 1 included.
    pub public_inputs: u64,
    /// The subfield boundary.
    pub subfield_boundary: u64,
    /// The inputs, the constant 1 included.
    pub inputs: u64,
    /// The layers.
    pub layers: u64,
}

/// Why a circuit's bytes have no LFC2 header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum HeaderError {
    /// The bytes do not begin with `LFC2`.
    #[error("the bytes do not begin with LFC2")]
    Magic,
    /// The bytes end inside the header.
    #[error("the header is truncated")]
    Truncated,
    /// A ULEB128 integer exceeds 64 bits.
    #[error("an integer exceeds 64 bits")]
    Integer,
}

/// A reader over the archive's bytes, with its position.
struct Cursor<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], ArchiveError> {
        let end = self.at.checked_add(n).ok_or(ArchiveError::Truncated)?;
        let taken = self
            .bytes
            .get(self.at..end)
            .ok_or(ArchiveError::Truncated)?;
        self.at = end;
        Ok(taken)
    }

    fn id(&mut self) -> Result<[u8; 32], ArchiveError> {
        <[u8; 32]>::try_from(self.take(32)?).map_err(|_| ArchiveError::Truncated)
    }

    fn uleb(&mut self) -> Result<u64, ArchiveError> {
        let rest = self.bytes.get(self.at..).ok_or(ArchiveError::Truncated)?;
        let (value, used) = uleb128(rest)?;
        self.at += used;
        Ok(value)
    }

    fn len(&mut self) -> Result<usize, ArchiveError> {
        usize::try_from(self.uleb()?).map_err(|_| ArchiveError::Truncated)
    }

    fn text(&mut self) -> Result<&'a str, ArchiveError> {
        let len = self.len()?;
        std::str::from_utf8(self.take(len)?).map_err(|_| ArchiveError::Utf8)
    }
}

/// An unsigned LEB128 integer at the start of `bytes`, and the bytes it uses.
fn uleb128(bytes: &[u8]) -> Result<(u64, usize), ArchiveError> {
    let mut value = 0u64;
    for (i, byte) in bytes.iter().enumerate() {
        let shift = 7 * u32::try_from(i).map_err(|_| ArchiveError::Integer)?;
        let bits = u64::from(byte & 0x7f);
        if shift >= 64 || (shift > 0 && bits >> (64 - shift) != 0) {
            return Err(ArchiveError::Integer);
        }
        value |= bits << shift;
        if byte & 0x80 == 0 {
            return Ok((value, i + 1));
        }
    }
    Err(ArchiveError::Truncated)
}

impl<'a> Archive<'a> {
    /// The archive `bytes`, read in place.
    ///
    /// # Errors
    ///
    /// [`ArchiveError`]: the first field the bytes break.
    pub fn read(bytes: &'a [u8]) -> Result<Self, ArchiveError> {
        let mut cursor = Cursor { bytes, at: 0 };
        if cursor.take(4)? != LFA2 {
            return Err(ArchiveError::Magic);
        }
        match cursor.take(1)? {
            [VERSION] => {}
            [other] => return Err(ArchiveError::Version(*other)),
            _ => return Err(ArchiveError::Truncated),
        }
        let circuit_version = cursor.uleb()?;
        let combined_id = cursor.id()?;
        let created_at = cursor.text()?;
        let author = cursor.text()?;
        let generator = cursor.text()?;
        let description = cursor.text()?;
        let count = cursor.uleb()?;
        let mut table = Vec::new();
        for _ in 0..count {
            let name = cursor.text()?;
            let circuit_id = cursor.id()?;
            let len = cursor.len()?;
            table.push((name, circuit_id, len));
        }
        let mut entries = Vec::with_capacity(table.len());
        for (name, circuit_id, len) in table {
            let offset = cursor.at;
            entries.push(Entry {
                name,
                circuit_id,
                offset,
                lfc2: cursor.take(len)?,
            });
        }
        if cursor.at != bytes.len() {
            return Err(ArchiveError::Trailing);
        }
        let mut hash = Sha256::new();
        for entry in &entries {
            hash.update(entry.circuit_id);
        }
        if <[u8; 32]>::from(hash.finalize()) != combined_id {
            return Err(ArchiveError::CombinedId);
        }
        Ok(Self {
            circuit_version,
            combined_id,
            created_at,
            author,
            generator,
            description,
            entries,
        })
    }

    /// The entry named `name`.
    #[must_use]
    pub fn entry(&self, name: &str) -> Option<&Entry<'a>> {
        self.entries.iter().find(|entry| entry.name == name)
    }

    /// Checks the archive against the table `pin` of a system rulebook's Section 8: the header,
    /// the combined id, then each entry's name, offset, stated circuit id, LFC2 bytes and LFC2
    /// header.
    ///
    /// # Errors
    ///
    /// [`ArchiveMismatch`]: the first field that differs.
    pub fn check(&self, pin: &ArchivePin) -> Result<(), ArchiveMismatch> {
        if (self.created_at, self.author, self.generator)
            != (pin.created_at, pin.author, pin.generator)
        {
            return Err(ArchiveMismatch::Header);
        }
        if self.combined_id != pin.combined_id {
            return Err(ArchiveMismatch::CombinedId);
        }
        if self.entries.len() != pin.entries.len() {
            return Err(ArchiveMismatch::Entries(self.entries.len()));
        }
        for (index, (entry, pinned)) in self.entries.iter().zip(&pin.entries).enumerate() {
            if entry.name != pinned.lfc2.name {
                return Err(ArchiveMismatch::Name(index));
            }
            if entry.offset != pinned.offset {
                return Err(ArchiveMismatch::Offset(index));
            }
            if entry.circuit_id != pinned.circuit_id {
                return Err(ArchiveMismatch::StatedId(index));
            }
            pinned
                .lfc2
                .check(entry.lfc2)
                .map_err(|e| ArchiveMismatch::Circuit(index, e))?;
            let header =
                Lfc2Header::read(entry.lfc2).map_err(|e| ArchiveMismatch::Lfc2(index, e))?;
            let stated = (
                header.field,
                header.inputs,
                header.public_inputs,
                header.subfield_boundary,
                header.layers,
            );
            let table = (
                pinned.field.lfc2_id(),
                pinned.inputs,
                pinned.public_inputs,
                pinned.subfield_boundary,
                pinned.layers,
            );
            if stated != table {
                return Err(ArchiveMismatch::Geometry(index));
            }
        }
        Ok(())
    }
}

/// What of an archive differs from its table.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ArchiveMismatch {
    /// The creation time, the author or the generator.
    #[error("the archive header differs")]
    Header,
    /// The combined id.
    #[error("the combined id differs")]
    CombinedId,
    /// The archive holds another number of entries.
    #[error("the archive holds {0} entries")]
    Entries(usize),
    /// The entry at this position has another name.
    #[error("entry {0} has another name")]
    Name(usize),
    /// The entry lies at another offset.
    #[error("entry {0} lies at another offset")]
    Offset(usize),
    /// The archive states another circuit id for the entry.
    #[error("the archive states another circuit id for entry {0}")]
    StatedId(usize),
    /// The entry's LFC2 bytes are not the pinned circuit.
    #[error("entry {0} is not the pinned circuit")]
    Circuit(usize, #[source] Unobtained),
    /// The entry has no LFC2 header.
    #[error("entry {0} has no LFC2 header")]
    Lfc2(usize, #[source] HeaderError),
    /// The entry's LFC2 header states another field, size or depth.
    #[error("the LFC2 header of entry {0} differs")]
    Geometry(usize),
}

impl Lfc2Header {
    /// The header at the start of the circuit `lfc2`.
    ///
    /// # Errors
    ///
    /// [`HeaderError`]: the first field the bytes break.
    pub fn read(lfc2: &[u8]) -> Result<Self, HeaderError> {
        let rest = lfc2.strip_prefix(LFC2).ok_or(HeaderError::Magic)?;
        let mut cursor = Cursor { bytes: rest, at: 0 };
        let mut next = || {
            cursor.uleb().map_err(|e| match e {
                ArchiveError::Integer => HeaderError::Integer,
                _ => HeaderError::Truncated,
            })
        };
        Ok(Self {
            field: next()?,
            outputs: next()?,
            copies: next()?,
            public_inputs: next()?,
            subfield_boundary: next()?,
            inputs: next()?,
            layers: next()?,
        })
    }
}
