# siros-credman

Android Credential Manager's side of the SIROS wallet core's matcher: the registration the matcher
builds its wording from, the sets that show the core's consent plans, their entries, and the
delegation of each set (A9, K4).

- `Base::load` (feature `register`): the wallet's side of a registration. It loads the wallet's
  MF2 sources into one `siros_i18n::Context` in the registration's locale, built by the wallet's
  `siros_i18n::Builder`: its formatters and its schemas. It holds the wallet's offer shape and
  preselection.
- `register::write` (feature `register`): the wallet's writer of the registration. It compiles
  the base's context into the wording, a `siros_i18n` catalog that holds the text of every
  statement the wallet's cards show before any request.
- [`Registration`]: the matcher's reader of the registration, through `siros_i18n::ReadAt`. It
  reads the header, the directory and the priority list, and opens the wording in place
  ([`Registration::context`]), the context of every request. It reads the wallet's offer shape
  and preselection, which the matcher's `Env` takes. Every offset and length is checked against
  the blob's size; a registration that breaks a rule of its format is a [`Malformed`] naming the
  rule.
- [`display()`]: the core's `ConsentPlans` as Credential Manager's sets of slots, in the wallet's
  offer shape (`Choice`). The first set opens on the default plan's selection (PaSO Core §7.4.1).
  It counts the sets before it builds a way or a set. Past the plans' bound `MAX_PLANS`, LetChoose
  takes First's shape, and First's shape past it is [`TooManySets`]. Both shapes offer every
  selection. [`DisplaySet::select`] reads the ids that Credential Manager returns into a
  [`Selection`], and it refuses ids that do not fit the set ([`SelectionError`]).
- [`emit`]: each choice of a [`Display`] as Credential Manager draws it, a Standard or a
  Payment entry ([`CredmanEntry`]), each item a [`Field`] of at most [`FIELD_MAX`] characters, and
  the empty choice's title. A transaction with a payment header becomes a Payment entry. The first
  choice that does not emit fails the emission ([`NotEmitted`]).
- [`WalletDisplay::of`] (A9) and [`Delegation::of`] (K4): whether a set needs the wallet's
  display, and the delegation the matcher sends for its entries. [`SetFacts::of`] reads a set's
  facts. [`Fulfilment::check`]: the wallet refuses a background fulfilment of a set that needs its
  display with `access_denied`.

## Usage

The wallet writes the registration; the matcher opens it and builds its context for a request.

```rust
use siros_credman::{Base, Registration};
use siros_i18n::{Bidi, Context, Functions, LocaleTag};
use siros_openid4vp::rows::{Choice, Env, Preselection};
use siros_syntax::{AllOf, ISO, Schemas};

let english = LocaleTag::parse("en")?;
// The wallet's builder: its formatters, here none, and its schemas.
let builder = Context::builder().schemas(Schemas::new().source(ISO)?);
// The wallet loads its sources, then writes the registration (feature `register`), holding its
// settings and the texts of its cards' statements, here none.
let base = Base::load(
    english.clone(),
    AllOf::one(english),
    Choice::First,
    Preselection::All,
    Bidi::Default,
    builder,
    AllOf::one("@locale en\n---\n[app]\ntitle = Wallet\n".to_owned()),
)?;
let blob = siros_credman::register::write(&base, &[])?;

// The matcher opens it over its builder's formatters, the wallet's, in their order.
let registration = Registration::open(&blob, Functions::new())?;
assert_eq!(registration.priority(), base.priority());
// The matcher's configuration is the wallet's: its priority list, offer shape and preselection.
let env = Env::new(registration.priority().items().to_vec(), Vec::new(), registration.choice())?
    .with_preselection(registration.preselection());
assert_eq!(env.preselection(), Preselection::All);
# Ok::<(), Box<dyn std::error::Error>>(())
```

The wallet gives `write` the statements of `siros_openid4vp::matching::statements` over its
credentials and its formats (feature `register` of siros-openid4vp and of each format). For a
request, the matcher passes `registration.context()` to `Match::run` and `Views::of`, with an
`Env` of the registration's priority tags, offer shape ([`Registration::choice`]) and preselection
([`Registration::preselection`]). It builds the [`display()`] over `ConsentPlans::of` in that offer
shape, and hands it with the same context to [`emit`]. A transaction type's labels come from
its metadata, which siros-paso renders through this context. A text resolves alike from the
registration and from the wallet's own context.

The count of plans and the count of sets depend on what the wallet holds. So the matcher meets
`Unplanned::TooMany` and [`TooManySets`] as a request the wallet cannot meet: it emits no entry,
and the Verifier learns nothing of the wallet's holdings. The wallet meets `Unplanned::TooMany` on
its own display. It tells the End-User, then answers `access_denied` through `Route::unmet`
(`TooManyPlans::unmet`).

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
| 8 | 4 | The version: `2` |
| 12 | 4 | The directory's length in bytes |
| 16 | 1 | The offer shape (`Choice`): `1` First, `2` LetChoose |
| 17 | 1 | What a `multiple` slot preselects (`Preselection`): `1` Nothing, `2` First, `3` All |

### Directory

The directory starts at offset 18 and holds the entries' records back to back, in the directory's
order. A record:

| Bytes | Field |
|---|---|
| 1 | The kind's code |
| 4 | The offset of the entry's bytes |
| 4 | The length of the entry's bytes |

The entries' bytes follow the directory in the same order, back to back: the first starts where
the directory ends, each next one where the previous one ends, and the last one ends at the blob's
end.

### Kinds

The directory lists the kinds in ascending code order.

| Code | Kind | Entries | Bytes |
|---|---|---|---|
| 1 | priority | exactly 1 | The End-User's ranked tags, at least one, a comma (`0x2C`) between two |
| 2 | wording | exactly 1 | The matcher's wording: a catalog of siros-i18n's format |

A tag is RFC 4647 §2.1's `1*8ALPHA *("-" 1*8alphanum)` in RFC 5646 §2.1.1's case, as
`siros_i18n::LocaleTag` writes it: the first subtag and every subtag after a one-character
subtag in lowercase; before that, a two-character subtag in uppercase, a four-letter subtag with
its first letter in uppercase and the rest in lowercase, any other in lowercase.

The wording holds the locale, the bidi choice, each formatter's state, the schemas, the formats
and the messages of the wallet's sources, and the text of each statement the writer was given
that its messages word.

### Limits

A registration holds at most 4,294,967,295 bytes.

### Reading

A reader refuses a registration at the first rule it breaks, checked in this order; the
[`Malformed`] variant names the rule.

1. `Size`: the blob holds at most 4,294,967,295 bytes.
2. `Header`: the blob holds the 18 bytes of the header.
3. `Magic`: the blob starts with the magic.
4. `Version`: the version is 2. A reader of version 2 reads no other.
5. `Choice`: the offer shape's code is one of the header's.
6. `Preselection`: the preselection's code is one of the header's.
7. `Directory`: the directory ends within the blob.
8. For each record, in order:
   1. `Entry`: the directory holds the record whole.
   2. `Kind`: the kind's code is one of the table's.
   3. `Span`: the entry's bytes end within the blob.
   4. `Tiling`: the entry's bytes start where the bytes before them end.
   5. `Order`: the kind's code is at least the previous record's.
   6. `Repeated`: no second priority or wording entry.
9. `Trailing`: the last entry ends at the blob's end.
10. `Missing`: the directory lists a priority and a wording entry, checked in that order.
11. `Priority`: the priority entry is UTF-8 tags in the tag rule's case, a comma between two.
12. The wording, a catalog over the matcher's formatters, opened with the registration
    ([`ReadError::Catalog`] naming the entry and the `siros_i18n::CatalogError`).

[`Registration::open`] reads the header, the directory and the priority list, checks every rule
of the directory, and opens the wording over the matcher's formatters, the wallet's builder's in
its order (`siros_i18n::Functions`): it reads the catalog's header and head, each table's
records and the keys of the tables searched by key, and each formatter restores its state from
the head. A resolution then reads the bytes its records point to: a held text, or a message and
the formats it calls, each with the schemas it reads and the index and texts of each table their
rules and schemas read. A reader of values reads the schema it asks for. Each part is read into
one buffer and walked where its bytes lie. The matcher reads no other byte.

### Writing

`register::write(&Base, &[&dyn Message])` compiles the base's context into the wording
(`siros_i18n::Context::compile`), holding the text of every message that names no argument and of
each given statement the wallet's sources word. Every request's context then opens from what it
writes, and equal inputs write equal bytes. The writer keeps every check of the load, and
refuses a wording that `siros_i18n::Context::verify` refuses (`RegisterError::Compile` with
`CompileError::Catalog`): keys and table numbers that ascend, names tables that name each part
once, and each part of the shape its source gives it: a message's declarations, options,
variables read, selectors and markup, and a held text's spans among them. The wallet's
`Context::check` test checks its wording's NFC. The reader trusts what the writer checks, and
refuses whatever would take a read past the blob, whoever wrote it.

## Android matcher and wallet

Enable the `android` feature for the typed entry-set API. The matcher uses
[the SIROS Android ABI](https://github.com/sirosfoundation/siros-dc-matcher/tree/baefbfc419a1a01b275afee05d20906fd2e06ead/crates/android-credman)
through `siros_credman::android::abi`. The wallet keeps the same request, origin, locale and
registration settings when rebuilding the consent plans. It supplies current key eligibility.

```rust,ignore
// Matcher on Wasm. Resolve icons from the registration.
use siros_credman::android::{Picker, abi::Host};
let picker = Picker { display: &display, context, request: &request, presentable };
picker.send(&Host::connect(), |icon| assets.get(icon))?;

// Wallet inside Android's full-delegation service. Preserve the platform's
// (entry ID, metadata JSON) pair for every slot, in order.
let set = rebuilt_display.set(set_index)?;
let selected = set.select_background(&request, current_presentable, &pairs)?;
let record_ids = selected.ids();
```

With no background service, pass `Presentable(&[])` and open the wallet for consent.
Use the platform's trusted invocation mode to distinguish the service from the Activity.
In the Activity use `DisplaySet::select` for preselection and collect consent in the wallet.
Keep the opaque record IDs intact. A stored credential number cannot identify a consent option.

- The ABI supplies `host_level` and `display_skipped` for text a host level cannot show.
- `data.display_complete` also covers clipping before the ABI, including images represented
  as text fields. `data.set` and `data.slot` are zero-based positions.
- `data.wallet_ui_required` applies to the whole set. Full delegation requires level 7 or
  higher, settled choices, presentable credentials, complete display and no transaction data.
- The flags describe what the matcher could send. Only a trusted platform selection can
  supply consent. The wallet rechecks the IDs, metadata and local facts. Reject a failed
  background check with `access_denied` and require foreground review before signing.
