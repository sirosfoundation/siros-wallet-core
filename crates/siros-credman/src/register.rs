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
    let priority = priority(base);
    let wording = base
        .context()
        .compile(held)
        .map_err(|cause| RegisterError::Compile { cause })?;

    // V2 always writes the priority list then the wording. Compute their spans
    // before allocating the blob so even a large catalog is copied only once.
    let directory = 2 * ENTRY;
    let start = HEADER + directory;
    let priority_len = u32::try_from(priority.len()).map_err(|_| RegisterError::Size)?;
    let wording_len = u32::try_from(wording.len()).map_err(|_| RegisterError::Size)?;
    let wording_start = start.checked_add(priority_len).ok_or(RegisterError::Size)?;
    let size = wording_start
        .checked_add(wording_len)
        .ok_or(RegisterError::Size)?;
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
    for (kind, offset, length) in [
        (Kind::Priority, start, priority_len),
        (Kind::Wording, wording_start, wording_len),
    ] {
        blob.push(kind.code());
        blob.extend_from_slice(&offset.to_le_bytes());
        blob.extend_from_slice(&length.to_le_bytes());
    }
    blob.extend_from_slice(priority.as_bytes());
    blob.extend_from_slice(&wording);
    Ok(blob)
}
