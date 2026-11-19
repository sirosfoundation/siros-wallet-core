# siros-credman

Android Credential Manager's side of the SIROS wallet core's matcher: the registration the matcher
builds its wording from, the entries it adds for the core's consent display, and the delegation of
each set (A9, K4).

- `Base::load` (feature `register`): the wallet's side of a registration. It loads the wallet's
  MF2 sources into one `siros_i18n::Context` in the registration's locale, built by the wallet's
  `siros_i18n::Builder`: its formatters and its schemas.
- `register::write` (feature `register`): the wallet's writer of the registration. It compiles
  the base's context into the wording, a `siros_i18n` base catalog that holds the text of every
  statement the wallet's cards show before any request, and each transaction type's source into a
  layer over it. Every request's context then opens.
- [`Registration`]: the matcher's reader of the registration, through `siros_i18n::ReadAt`. It
  reads the header, the directory and the priority list, opens the wording in place, then opens
  the layer of each registered transaction type a request names ([`Registration::context`]). Every
  offset and length is checked against the blob's size; a registration that breaks a rule of its
  format is a [`Malformed`] naming the rule.
- [`emit`]: each choice of the core's display as Credential Manager draws it, a Standard or a
  Payment entry ([`CredmanEntry`]), each row a [`Field`] of at most [`FIELD_MAX`] characters, and
  the empty choice's title. The first choice that does not emit fails the emission
  ([`NotEmitted`]).
- [`WalletDisplay::of`] (A9) and [`Delegation::of`] (K4): whether a set needs the wallet's
  display, and the delegation the matcher sends for its entries. [`Fulfilment::check`]: the
  wallet refuses a background fulfilment of a set that needs its display with `access_denied`.

## Usage

The wallet writes the registration; the matcher opens it and builds its context for a request.

```rust
use siros_credman::{Base, Registration};
use siros_i18n::{Bidi, Context, Functions, LocaleTag};
use siros_syntax::{AllOf, ISO, Keyed, Schemas};

let english = LocaleTag::parse("en")?;
// The wallet's builder: its formatters, here none, and its schemas.
let builder = Context::builder().schemas(Schemas::new().source(ISO)?);
// The wallet loads its sources, then writes the registration (feature `register`), holding the
// texts of its cards' statements, here none.
let base = Base::load(
    english.clone(),
    AllOf::one(english),
    Bidi::Default,
    builder,
    AllOf::one("@locale en\n---\n[app]\ntitle = Wallet\n".to_owned()),
)?;
let blob = siros_credman::register::write(&base, &Keyed::empty(), &[])?;

// The matcher opens it over its builder's formatters, the wallet's, in their order.
let registration = Registration::open(&blob, Functions::new())?;
assert_eq!(registration.priority(), base.priority());
assert_eq!(registration.transactions().len(), 0);
# Ok::<(), Box<dyn std::error::Error>>(())
```

The wallet gives `write` the statements of `siros_openid4vp::matching::statements` over its
credentials and its formats (feature `register` of siros-openid4vp and of each format). For a
request, the matcher passes `registration.context(&request)` to `Match::run` and `Views::of`, with
an `Env` of the registration's priority tags, and hands the display and the same context to
[`emit`]. A text resolves alike from the registration and from the wallet's own context.

## Features

| Feature | Default | Enables |
|---|---|---|
| `register` | off | `Base`, `ContextError`, `register::write` and `register::RegisterError`: the wallet's writer, over siros-i18n's `write`. A matcher build turns it off (`cargo xtask builds`). |

## Format

A registration is one blob: a header, a directory, then the entries' bytes. Every integer is
unsigned and little-endian. Offsets count bytes from the blob's start.

### Header

| Offset | Bytes | Field |
|---|---|---|
| 0 | 8 | The magic: `89 53 43 4D 0D 0A 1A 0A` |
| 8 | 4 | The version: `1` |
| 12 | 4 | The directory's length in bytes |

### Directory

The directory starts at offset 16 and holds the entries' records back to back, in the directory's
order. A record:

| Bytes | Field |
|---|---|
| 1 | The kind's code |
| 4 | The offset of the entry's bytes |
| 4 | The length of the entry's bytes |
| 2 | The name's length, `n` |
| `n` | The name, UTF-8 |

The entries' bytes follow the directory in the same order, back to back: the first starts where
the directory ends, each next one where the previous one ends, and the last one ends at the blob's
end.

### Kinds

The directory lists the kinds in ascending code order, and the transaction entries ascending by
their names' UTF-8 bytes.

| Code | Kind | Entries | Name | Bytes |
|---|---|---|---|---|
| 1 | priority | exactly 1 | empty | The End-User's ranked tags, at least one, a comma (`0x2C`) between two |
| 2 | wording | exactly 1 | empty | The matcher's wording: a base catalog of siros-i18n's format |
| 3 | transaction | 0 or more | The transaction data type (OpenID4VP §5.1), each once | The type's converted View source, compiled to a layer of siros-i18n's format over the wording |

A tag is RFC 4647 §2.1's `1*8ALPHA *("-" 1*8alphanum)` in RFC 5646 §2.1.1's case, as
`siros_i18n::LocaleTag` writes it: the first subtag and every subtag after a one-character
subtag in lowercase; before that, a two-character subtag in uppercase, a four-letter subtag with
its first letter in uppercase and the rest in lowercase, any other in lowercase.

The wording holds the locale, the bidi choice, each formatter's state, the schemas, the formats
and the messages of the wallet's sources, and the text of each statement the writer was given
that its messages word. A layer holds its source's messages and the texts of those that name no
argument.

### Limits

- A registration holds at most 4,294,967,295 bytes.
- A name holds at most 65,535 bytes.

### Reading

A reader refuses a registration at the first rule it breaks, checked in this order; the
[`Malformed`] variant names the rule.

1. `Size`: the blob holds at most 4,294,967,295 bytes.
2. `Header`: the blob holds the 16 bytes of the header.
3. `Magic`: the blob starts with the magic.
4. `Version`: the version is 1. A reader of version 1 reads no other.
5. `Directory`: the directory ends within the blob.
6. For each record, in order:
   1. `Entry`: the directory holds the record whole, its name included.
   2. `Kind`: the kind's code is one of the table's.
   3. `Name`: the name is UTF-8.
   4. `Named`: only a transaction entry has a name; every other name is empty.
   5. `Span`: the entry's bytes end within the blob.
   6. `Tiling`: the entry's bytes start where the bytes before them end, or are the exact bytes of
      an earlier transaction entry: types whose metadata is one object convert to one source,
      which one layer holds.
   7. `Order`: the kind's code is at least the previous record's, and a transaction's name is at
      least the previous transaction's name, compared by UTF-8 bytes.
   8. `Repeated`: no second priority or wording entry, and no transaction type twice.
   9. `Name`: a transaction's name is a transaction data type.
7. `Trailing`: the last entry ends at the blob's end.
8. `Missing`: the directory lists a priority and a wording entry, checked in that order.
9. `Priority`: the priority entry is UTF-8 tags in the tag rule's case, a comma between two.
10. The catalogs, each opened when it is needed ([`ReadError::Catalog`] naming the entry and the
    `siros_i18n::CatalogError`): the wording, a base catalog over the matcher's formatters, when
    the registration opens; a transaction's layer, compiled over the wording, when a request
    names its type. A layer's head holds the wording's identity, and a layer words no id the
    wording or an earlier layer words (`CatalogError::Layer`, `CatalogError::Repeated`).

[`Registration::open`] reads the header, the directory and the priority list, checks every rule
of the directory, and opens the wording over the matcher's formatters, the wallet's builder's in
its order (`siros_i18n::Functions`): it reads the catalog's header and head, each table's
records, the keys of the tables searched by key and the index of each table the schemas and
formats read, and each formatter restores its state from the head. [`Registration::context`]
opens the layer of each registered type a request's `transaction_data` names, ascending by type,
a layer two types share once, and reads each one's header, head, records and keys. A resolution
then reads the bytes its records point to, in the layers before the wording: a held text, or a
message and the formats it calls, each with the schemas it reads and the text of each table
entry they look up. A reader of values reads the schema it asks for. The matcher reads no other
byte.

### Writing

`register::write(&Base, &Keyed<TransactionType, String>, &[&dyn Message])` compiles the base's
context into the wording (`siros_i18n::Context::compile`), holding the text of every message that
names no argument and of each given statement the wallet's sources word. It loads each transaction
source into a context over the base's, alone and after the sources of the types before it, and
compiles the first into the type's layer. A source byte-equal to an earlier type's gives that
type's layer, which both directory entries point to. It refuses the first transaction source that
does not load (`RegisterError::Transaction`): a source that configures a formatter
(`LoadError::Configured`), and a distinct source that words an id of an earlier type's source
(`LoadError::Repeated`). Every request's context then opens from what it writes, and equal inputs
write equal bytes. The writer keeps every check of the load; the wallet's `Context::check` test
checks its wording's NFC. A reader checks the structure of a blob it opens, whoever wrote it.
