//! The registration writer, which the wallet links: the bytes of the crate README's "Format",
//! written once every request's context opens from them.

use siros_explain::Explain;
use siros_i18n::{CompileError, Message};

use crate::registration::{
    Base, COMMA, ENTRY, HEADER, Kind, MAGIC, VERSION, choice_code, preselection_code,
};

/// Why a registration is not written.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Explain)]
pub enum RegisterError {
    /// The wording's catalog does not compile.
    #[error("the wording's catalog does not compile")]
    #[explain(id = "register.compile")]
    Compile {
        /// The refusal.
        #[source]
        cause: CompileError,
    },
    /// More bytes than a u32 offset reaches.
    #[error("the registration passes the 4294967295 bytes a registration holds")]
    #[explain(id = "register.size")]
    Size,
    /// The registration's bytes find no memory.
    #[error("the registration's {size} bytes find no memory")]
    #[explain(id = "register.memory")]
    Memory {
        /// The bytes.
        size: u32,
    },
}

/// An entry's bytes: their offset in the blob and their length.
#[derive(Debug, Clone, Copy)]
struct Placed {
    offset: u32,
    length: u32,
}

/// The entries' bytes, each placed after the ones before it, from where the directory ends.
struct Data {
    bytes: Vec<u8>,
    end: u32,
}

impl Data {
    /// Places `bytes` after the bytes placed.
    ///
    /// # Errors
    ///
    /// [`RegisterError::Size`] for bytes that end past 4,294,967,295.
    fn put(&mut self, bytes: &[u8]) -> Result<Placed, RegisterError> {
        let length = u32::try_from(bytes.len()).map_err(|_| RegisterError::Size)?;
        let placed = Placed {
            offset: self.end,
            length,
        };
        self.end = self.end.checked_add(length).ok_or(RegisterError::Size)?;
        self.bytes.extend_from_slice(bytes);
        Ok(placed)
    }
}

/// The priority entry's text: the tags in their order, a comma after each but the last.
fn priority(base: &Base) -> String {
    let mut text = String::new();
    for (at, tag) in base.priority().items().iter().enumerate() {
        if at > 0 {
            text.push(COMMA);
        }
        text.push_str(tag.as_str());
    }
    text
}

/// The registration of `base`: the header, the directory and the entries, in the directory's
/// order (the crate README's "Format"). The wording is the base's context compiled, holding the
/// text of every message that names no argument and of each of `held` it words: the statements a
/// card shows before any request (`siros_openid4vp::matching::statements`). Every request's
/// context opens from what it writes. Equal inputs write equal bytes.
///
/// # Errors
///
/// [`RegisterError::Compile`] for a wording that does not compile,
/// [`RegisterError::Size`] for a registration past 4,294,967,295 bytes, and
/// [`RegisterError::Memory`] for bytes that find no memory.
pub fn write(base: &Base, held: &[&dyn Message]) -> Result<Vec<u8>, RegisterError> {
    let directory = 2 * ENTRY;
    let start = HEADER + directory;
    let mut data = Data {
        bytes: Vec::new(),
        end: start,
    };
    let priority = data.put(priority(base).as_bytes())?;
    let wording = base
        .context()
        .compile(held)
        .map_err(|cause| RegisterError::Compile { cause })?;
    let wording = data.put(&wording)?;
    let size = data.end;
    let memory = RegisterError::Memory { size };
    let Ok(count) = usize::try_from(size) else {
        return Err(memory);
    };
    let mut blob = Vec::new();
    if blob.try_reserve_exact(count).is_err() {
        return Err(memory);
    }
    blob.extend_from_slice(&MAGIC);
    blob.extend_from_slice(&VERSION.to_le_bytes());
    blob.extend_from_slice(&directory.to_le_bytes());
    blob.push(choice_code(base.choice()));
    blob.push(preselection_code(base.preselection()));
    for (kind, placed) in [(Kind::Priority, priority), (Kind::Wording, wording)] {
        blob.push(kind.code());
        blob.extend_from_slice(&placed.offset.to_le_bytes());
        blob.extend_from_slice(&placed.length.to_le_bytes());
    }
    blob.extend_from_slice(&data.bytes);
    Ok(blob)
}
