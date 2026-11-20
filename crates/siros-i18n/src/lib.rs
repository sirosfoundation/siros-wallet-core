//! The wallet core's messages and their wording. A [`Message`] is an id and arguments: every
//! siros-explain error, and every statement that derives `Message`. A [`Context`] holds the
//! wallet's wording in one locale: modules of Unicode MessageFormat 2 messages, each a W3C message
//! resource whose sections prefix its ids or configure its formatters. [`Context::resolve`]
//! resolves a message into a [`Text`]; with the feature `styled`, the wording's markup
//! (`{#strong}`, `{#emphasis}`, `{#underline}`) styles its spans.
//!
//! Every function beyond `:string`, which writes a value's `Display`, comes from a [`Formatter`]
//! the context's [`Builder`] is given: it reads the sections of the modules it claims, defines
//! functions under names a call writes as `:name`, and gives the function a value of each type
//! takes where the wording names none (a placeholder `{$x}`, a declaration `.input {$x}`). A type
//! no formatter claims takes `:string`. A selector reads a variable a declaration annotates with
//! a function, directly or through other declarations; the load refuses any other selector
//! (MF2's Missing Selector Annotation). siros-i18n-formats ships a general pattern formatter
//! configured by the locale files.
//!
//! A call's resolved value is its operand's value and the options the call applies, and a later
//! call on it applies those under its own (MF2's Function Resolution). An option's value is a
//! literal or a variable's value (MF2's Option Resolution): an argument's text, a literal, or the
//! text of the operand of the call a declaration binds. Of MF2's `u:` namespace, `u:dir` (`ltr`,
//! `rtl`, `auto`, `inherit`) sets a placeholder's direction and isolates it, a call drops
//! `u:id`, and the load refuses every other `u:` option as a Bad Option. Markup takes `u:id`
//! alone.
//!
//! ```
//! use siros_i18n::{Context, Message};
//!
//! siros_i18n::scope!("wallet");
//!
//! #[derive(Message)]
//! #[message(id = "asks")]
//! struct Asks {
//!     name: String,
//! }
//!
//! fn main() -> Result<(), Box<dyn std::error::Error>> {
//!     let source = "@locale en\n@dir ltr\n---\n[wallet]\n\
//!                   asks = {$name} asks for your {#strong}age{/strong}\n";
//!     let context = Context::new().module(source)?;
//!     let text = context.resolve(&Asks { name: "Example Bank".to_owned() })?;
//!     assert_eq!(text.to_string(), "\u{2068}Example Bank\u{2069} asks for your age");
//!     assert_eq!(text.spans().len(), 2);
//!     Ok(())
//! }
//! ```
//!
//! # Catalogs
//!
//! `Context::compile` (feature `write`) writes a context's wording as a catalog, which
//! [`Context::open`] reads in place through a [`ReadAt`], each part when a resolution needs it. A
//! catalog holds a context its modules loaded: its locale, its bidi strategy, each formatter's
//! state, its schemas and the tables they read, its formats and its messages. It holds the text
//! of every message that names no argument, and of each message given to `compile` that the
//! context's modules word, under the message's id and arguments, so a resolution of that message
//! reads the text. Every other resolution reads the message's compiled form and the formats it
//! calls. A context resolves alike from its modules and from its catalog. A context that opened a
//! catalog loads messages alone (feature `load`; `LoadError::Configured` for a section that
//! configures it). Equal contexts and messages compile to equal bytes.
//!
//! The layout takes from three formats. gettext's `.mo` files: sorted tables of fixed-size records,
//! each the offset and length of a key and of its value, searched by bisection where they lie, so
//! the writer orders and no hash function is shared. Android's `resources.arsc`: tables indexed by
//! number, which a compiled call names its format by, and a format and a schema its schemas and
//! tables. ICU4X's zerovec: data read in place, so a resolution reads the parts its lookups find
//! and decodes nothing else. A catalog reads its tables' records and the keys of the tables
//! searched by key when it opens. A resolution reads each part it uses into one buffer, and walks
//! the buffer where its bytes lie: a message's head and body, a held text, a format and its
//! message, a schema, and the index and texts of each table a format's rules or a schema read.
//! The writer resolves each name a format or a schema reads to a number, and writes each schema
//! and table once.
//!
//! ## Layout
//!
//! Every integer of the header and of a record is a little-endian `u32`; offsets count bytes from
//! the catalog's start. The header:
//!
//! | Offset | Bytes | Field |
//! |---|---|---|
//! | 0 | 8 | The magic: `89 53 4D 43 0D 0A 1A 0A` |
//! | 8 | 4 | The version: `1` |
//! | 12 | 8 | The head's offset and length |
//! | 20 | 8 | The messages table's offset and count of records |
//! | 28 | 8 | The held table's |
//! | 36 | 8 | The formats table's |
//! | 44 | 8 | The names table's |
//! | 52 | 8 | The schemas table's |
//! | 60 | 8 | The schema names table's |
//! | 68 | 8 | The tables table's |
//!
//! | Table | A record | Order |
//! |---|---|---|
//! | messages | the id's offset and length, the value's offset, the lengths of its head and of its body | ascending by id |
//! | held | the key's offset and length, the text's offset and length | ascending by key |
//! | formats | the offset and length of the fields the format needs, and the length of its body, which follows them | by number, from 0 |
//! | names | the name's offset and length, the format's number | ascending by name; each format named once |
//! | schemas | the schema's offset and length, the number of the format that is its default, or `FF FF FF FF` | by number, from 0 |
//! | schema names | the name's offset and length, the schema's number | ascending by name; each schema named once |
//! | tables | the index's offset and length, the texts' offset | by number, from 0 |
//!
//! Keys order by their bytes, strictly; a table's keys stand together, and so do the tables'
//! indexes. The head, a message's value, a format, a schema and a held text are in
//! `siros_syntax::code`'s encoding; a table's index is a `siros_syntax::Index`, and its texts the
//! UTF-8 of its entries' texts, each after the one before it. The head is the locale (an option of
//! a tag), the bidi strategy (`0` the default, `1` none) and each formatter's state (a list, each
//! the sections it read and its state's bytes). A schema is its compiled form
//! (`siros_syntax::Schema::encode`), which names its tables by number. The fields a format needs
//! are a list of names. A format's body begins with its bind, which the writer computes: its
//! schema's number, the numbers of the other schemas it reads (a byte string of little-endian
//! `u16`s, each once, ascending) and its rules' bytes; then the numbers of the further schemas whose
//! values it writes, its direction, its options, each naming the schema that reads it by number,
//! its field options, which fields of its schema it reads (a byte each), the frame slot of each
//! argument of its message (little-endian `u16`s) and its message. A schema and rules list the
//! tables they read as little-endian `u16`s, and their field names as one text, each name
//! followed by a space. A message's value is its head, whether
//! texts of it are held and the keys of the arguments it names, then its body, the compiled
//! message. A held text's key is the message's id, then per argument key a tag: `0` for an
//! argument the message lacks, `1` before its text, `2` before the schema and the text of a value
//! a schema read.
//!
//! ## Reading
//!
//! [`Window::new`] refuses a window past its source (`Window`). [`Context::open`] refuses a
//! catalog at the first rule it breaks, in this order; the [`CatalogError`] variant names the
//! rule. `Header` for fewer than 76 bytes; `Magic`; `Version` for another than 1; `Span` for a
//! head past the catalog; `Table` for a table whose records end past it; `Undecoded` for a head
//! that breaks its encoding; `Locale` for a locale that is no tag; `Formatters` for another count
//! of formatters than the opener gives; `Section` for a state from a section its formatter does
//! not read; then, table by table, `Span` for a key past the catalog. A lookup then refuses bytes
//! past the catalog (`Span`), and a part that breaks its encoding (`Undecoded`): a tag past its
//! kinds, a text that is no UTF-8, a list or a byte string that ends past its part,
//! `Undecoded::Number` for a schema, a table or a format a format, a schema or a message names
//! past those the catalog holds, `Undecoded::Order` for a declared call an operand names at or
//! after the declaration's own place, `Undecoded::Value` for a slot past its fields, a variant with
//! another count of keys than its selectors and a style past the styles, and a table's index that
//! breaks its encoding or whose texts are of another length than it gives; `Undecoded::Text` for
//! a table entry's text that is no UTF-8; and `Undecoded::Depth` for a format that applies formats
//! past 16 deep. Every offset and length is checked before it is read.
//!
//! The writer checks the rest, and the reader trusts it: `Context::compile` (feature `write`)
//! refuses a catalog `Context::verify` refuses (`CompileError::Catalog`). `Order` for keys
//! that do not ascend strictly; `Named` for a names table that names a part twice or not at all, or
//! by a name that is no UTF-8; `Number` for a name's number past its parts or a default past the
//! formats; `Span` for a table's texts past the catalog; and `Undecoded` for a part of another
//! shape than its source gives it: a table index whose keys or ends break its rules, a table
//! entry's text that holds a line break, an expression that is no tree of at most 64 levels, a
//! schema or a format of another shape, a format that needs fewer fields than a format it applies
//! or does not write the values of a schema whose default it is, `Undecoded::Depth` and
//! `Undecoded::Size` for a format whose resolution applies formats past 16 deep or more than 256
//! in all; a message whose id is no UTF-8, that names an argument key twice, reads an argument
//! its keys lack, declares a variable twice, calls with an option twice, reads a variable twice,
//! out of the compile's order or that no call declares, or selects on a variable no call declares;
//! a held text with an empty span or two adjacent spans of one style set; and, with
//! `Undecoded::Order`, a message whose markup does not nest.
//!
//! # Features
//!
//! - `derive` (default): `#[derive(Message)]`.
//! - `load`: MessageFormat 2 sources: `Context::module`, its resource reader, the MF2 parser and
//!   the compiler. A matcher build leaves it out and opens catalogs alone.
//! - `write` (with `load` and `schemas`): `Context::compile`, `Builder::formatter` and `Load`,
//!   the loading half of a formatter: the wallet's side of a catalog. A matcher build leaves it
//!   out.
//! - `schemas`: `Schemas::from` a `siros_syntax::Schemas` its sources loaded. A matcher build
//!   leaves it out.
//! - `styled`: `Style`, `Styles`, `Span` and `Text::spans`; markup styles a text's spans. Without
//!   it a [`Text`] is its characters and markup styles nothing. A matcher build leaves it out.
//! - `check` (with `load`): `Context::check`, over one row per derived error and statement of
//!   every crate the binary links, and over the variable names, identifiers, variant keys and
//!   literals of every wording, which it refuses outside Unicode NFC. Test builds turn it on; a
//!   build without it holds no row and links no normalizer. A context compares names,
//!   identifiers and keys code point by code point.

#![forbid(unsafe_code)]
#![deny(missing_docs, unused_must_use, unused_results)]
#![deny(
    clippy::let_underscore_must_use,
    clippy::let_underscore_untyped,
    clippy::disallowed_types
)]
#![deny(
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::unreachable,
    clippy::todo,
    clippy::unimplemented,
    clippy::indexing_slicing,
    clippy::disallowed_methods
)]

siros_explain::scope!("i18n");

mod args;
mod catalog;
mod chain;
#[cfg(feature = "check")]
pub mod check;
mod code;
mod compile;
mod context;
mod error;
mod format;
mod formats;
mod formatter;
mod locale;
mod message;
#[cfg(feature = "load")]
mod messages;
#[cfg(feature = "load")]
mod mf2;
#[cfg(feature = "load")]
mod resource;
mod schemas;
mod scope;
#[cfg(feature = "load")]
mod seen;
#[cfg(feature = "load")]
mod string;
mod text;
#[cfg(feature = "write")]
mod write;

pub use catalog::{CatalogError, Functions, Part, ReadAt, Table, Window};
pub use context::{Bidi, Builder, Context};
#[cfg(feature = "write")]
pub use error::CompileError;
pub use error::{CheckError, Refusal, Refused, ResolveError};
#[cfg(feature = "load")]
pub use error::{FormatRule, LoadError, SyntaxRule};
#[cfg(feature = "write")]
pub use formatter::Load;
pub use formatter::{
    Direction, Formatter, FunctionId, Operand, OptionValue, Resolved, Selection, Setting,
};
pub use locale::{InvalidTag, LocaleTag};
pub use message::Message;
pub use schemas::{Named, Schemas};
pub use siros_explain::{Arg, scope};
#[cfg(feature = "derive")]
pub use siros_i18n_derive::Message;
pub use siros_syntax::code::Undecoded;
pub use siros_syntax::{Field, Number, Value};
#[cfg(feature = "styled")]
pub use text::{Span, Style, Styles};
pub use text::{Text, TextWriter};

/// One row of [`check::rows`]: `#[derive(Message)]`'s expansion registers one per id. It expands
/// to nothing in a build without `check`, so a deriving crate follows this crate's feature.
#[doc(hidden)]
#[cfg(feature = "check")]
#[macro_export]
macro_rules! __row {
    ($id:expr, [$($key:literal),* $(,)?]) => {
        $crate::check::__inventory::submit! {
            $crate::check::Row { id: $id, keys: &[$($key),*] }
        }
    };
}

/// One row of `check::rows`: nothing in a build without `check`.
#[doc(hidden)]
#[cfg(not(feature = "check"))]
#[macro_export]
macro_rules! __row {
    ($($row:tt)*) => {};
}
