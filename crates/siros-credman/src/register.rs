//! The registration writer, which the wallet links: the bytes of the crate README's "Format",
//! written once every request's context opens from them.

use siros_explain::Explain;
use siros_i18n::{CompileError, Context, LoadError, Message};
use siros_openid4vp::ids::TransactionType;
use siros_syntax::{Entry, Keyed};

use crate::registration::{Base, COMMA, HEADER, Kind, MAGIC, VERSION};

/// A directory entry's bytes beside its name: the kind, the offset, the length and the name's
/// length.
const ENTRY: u32 = 11;

/// Why a registration is not written.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Explain)]
pub enum RegisterError {
    /// A transaction type's source that `Context::module` refuses in a context over the base's,
    /// alone or after the sources of the types before it.
    #[error("the source of the transaction type \"{kind}\" does not load")]
    #[explain(id = "register.transaction")]
    Transaction {
        /// The type.
        kind: TransactionType<'static>,
        /// The refusal.
        #[source]
        cause: LoadError,
    },
    /// A catalog that does not compile.
    #[error("a catalog of the registration does not compile")]
    #[explain(id = "register.compile")]
    Compile {
        /// The refusal.
        #[source]
        cause: CompileError,
    },
    /// A transaction type longer than a name holds.
    #[error("a transaction type of {length} bytes passes the 65535 a name holds")]
    #[explain(id = "register.name")]
    Name {
        /// The type's bytes.
        length: usize,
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

/// The bytes of the directory entry of a name.
///
/// # Errors
///
/// [`RegisterError::Name`] for a name past 65,535 bytes.
fn listed(name: &str) -> Result<(u16, u32), RegisterError> {
    let length =
        u16::try_from(name.len()).map_err(|_| RegisterError::Name { length: name.len() })?;
    Ok((length, ENTRY + u32::from(length)))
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

/// Each type's layer, placed in `data`: the source loaded into a context over the base's alone
/// and compiled, and every source loaded into one context over it, so the layers a request
/// opens word distinct ids. A source byte-equal to an earlier type's gives that type's layer.
///
/// # Errors
///
/// [`RegisterError::Transaction`] for the first type's source either context refuses,
/// [`RegisterError::Compile`] for a layer that does not compile, and [`RegisterError::Size`].
fn layers(
    base: &Base,
    types: &[&Entry<TransactionType<'_>, String>],
    data: &mut Data,
) -> Result<Vec<Placed>, RegisterError> {
    let context = base.context();
    let mut together = Context::over(context);
    let mut placed: Vec<(&str, Placed)> = Vec::with_capacity(types.len());
    for entry in types {
        let source = entry.value().as_str();
        // Types whose metadata is one object convert to one source, which one layer words.
        let earlier = placed
            .iter()
            .find(|(held, _)| *held == source)
            .map(|(_, at)| *at);
        if let Some(at) = earlier {
            placed.push((source, at));
            continue;
        }
        let refused = |cause: LoadError| RegisterError::Transaction {
            kind: entry.key().clone().into_owned(),
            cause,
        };
        let alone = Context::over(context).module(source).map_err(refused)?;
        together = together.module(source).map_err(refused)?;
        let layer = alone
            .compile(&[])
            .map_err(|cause| RegisterError::Compile { cause })?;
        placed.push((source, data.put(&layer)?));
    }
    Ok(placed.into_iter().map(|(_, at)| at).collect())
}

/// The registration of `base` and of each transaction type's converted View source: the
/// header, the directory and the entries, in the directory's order (the crate README's
/// "Format"). The wording is the base's context compiled, holding the text of every message
/// that names no argument and of each of `held` it words: the statements a card shows before
/// any request (`siros_openid4vp::matching::statements`). Each type's source is a layer
/// compiled over it; types whose sources are byte-equal share one layer's bytes. Every
/// request's context opens from what it writes. Equal inputs write equal bytes.
///
/// # Errors
///
/// [`RegisterError::Transaction`] for a type's source that does not load,
/// [`RegisterError::Compile`] for a catalog that does not compile,
/// [`RegisterError::Name`] for a transaction type past 65,535 bytes,
/// [`RegisterError::Size`] for a registration past 4,294,967,295 bytes, and
/// [`RegisterError::Memory`] for bytes that find no memory.
pub fn write(
    base: &Base,
    transactions: &Keyed<TransactionType<'_>, String>,
    held: &[&dyn Message],
) -> Result<Vec<u8>, RegisterError> {
    let mut types: Vec<&Entry<TransactionType<'_>, String>> =
        transactions.entries().iter().collect();
    types.sort_unstable_by(|a, b| a.key().cmp(b.key()));
    let mut names = Vec::with_capacity(types.len());
    let mut directory = 2 * ENTRY;
    for entry in &types {
        let (length, bytes) = listed(entry.key().as_str())?;
        names.push(length);
        directory = directory.checked_add(bytes).ok_or(RegisterError::Size)?;
    }
    let start = HEADER.checked_add(directory).ok_or(RegisterError::Size)?;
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
    let layers = layers(base, &types, &mut data)?;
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
    let base_entries = [
        (Kind::Priority, "", 0, priority),
        (Kind::Wording, "", 0, wording),
    ];
    let transaction_entries = types
        .iter()
        .zip(names)
        .zip(layers)
        .map(|((entry, length), placed)| (Kind::Transaction, entry.key().as_str(), length, placed));
    for (kind, name, length, placed) in base_entries.into_iter().chain(transaction_entries) {
        blob.push(kind.code());
        blob.extend_from_slice(&placed.offset.to_le_bytes());
        blob.extend_from_slice(&placed.length.to_le_bytes());
        blob.extend_from_slice(&length.to_le_bytes());
        blob.extend_from_slice(name.as_bytes());
    }
    blob.extend_from_slice(&data.bytes);
    Ok(blob)
}
