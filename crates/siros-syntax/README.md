# siros-syntax

Value kinds as schemas, and the lists that hold values.

A schema reads a text into named fields, computes further fields and checks them. A source text
defines schemas, so a rulebook's value kind is configuration: [`Schemas::source`] loads it, and
the load refuses a source that breaks a rule ([`SchemaError`]). [`ISO`] is the source of the ISO
8601, RFC 3339 and ISO 4217 kinds. A text outside a schema's form is [`Malformed`], with the
byte where it leaves the form.

```rust
use siros_syntax::{ISO, Malformed, Schemas};

let schemas = Schemas::new().source(ISO)?;
let amount = schemas.schema("amount").ok_or("no amount")?;
let fields = amount.read("42.50 EUR")?;
let field = |name| amount.slot(name).and_then(|slot| fields.get(slot));
assert_eq!(field("number").map(|number| number.to_string()), Some("42.50".to_owned()));
assert_eq!(field("currency").map(|code| code.to_string()), Some("EUR".to_owned()));

let date = schemas.schema("date").ok_or("no date")?;
let refused = Malformed { of: "date".to_owned(), at: 8 };
assert_eq!(date.read("2026-02-29").err(), Some(refused));
# Ok::<(), Box<dyn std::error::Error>>(())
```

[`Keyed`] holds values under distinct keys, [`AllOf`] one or more values, and [`checked!`] makes
a value of a type whose rule a `const fn` holds when the crate builds.

## Compiled schemas

`Schema::encode` (feature `write`) writes a schema as bytes, its name apart and its tables named
by number, and [`Schema::decode`] reads them back without the source parser, over the
[`Lookups`] that hold its tables: a wallet compiles its schemas once, and its matcher reads each
one it uses from the registration. A table is an [`Index`], which a reader holds in memory and
which finds an entry by bisection or by its counted key, and its texts, which [`Lookups`] reads
where they lie, an entry's text at a time; [`Tables`] holds both in memory. `Rules` name the
tables they read by number, and `Conditions` hold theirs, which `Conditions::first` reads through
the lookups its caller gives them; both encode and decode alike. Each
decoder refuses a shape the parser never gives, naming the rule (`code::Undecoded`): a table
number past those the lookups hold (`Number`), a slot past its count, a field given twice, a let
before the fields it reads, an expression that is no tree or nests past 64 levels, an index whose
keys do not ascend. The [`code`] module gives the encoding: LEB128 varints, length-prefixed texts
and lists, and option and tag bytes.

## Features

| Feature | Default | Enables |
|---|---|---|
| `write` | off | The `encode` methods of `Schema`, `Index`, `Rules` and `Conditions`: the wallet's side |

## Sources

A source is in the message resource syntax [`source`] reads: `---`, then `[section]` heads with
`key = text` settings, an indented line continuing a setting's text.

```text
---
[tables]
calendar.days =
  1 31
  2 28

[schemas.date]
read = {year:4}-{month:2}-{day:2}
let =
  leap = year % 4 = 0 and (year % 100 != 0 or year % 400 = 0)
  month_days = calendar.days[month] + (month = 2) * leap
check =
  month: month >= 1 and month <= 12
  day: day >= 1 and day <= month_days
```

| Section | Setting | Meaning |
| :-- | :-- | :-- |
| `[tables]` | `<name>` | A table: each line a key and its text. |
| `[schemas.<name>]` | `read` (required) | One pattern per line. The first that reads the whole text gives the value its fields. |
| | `let` | `field = expression` lines, in order. A field whose expression is absent is absent. |
| | `check` | `field: expression` lines. A check applies to a value that has the field, which must make the expression 1. |

A source names only what stands before the name: a schema reads the schemas and tables defined
before it, in its source or in one loaded earlier.

### Patterns

```text
pattern     = *(text / "\{" / "\}" / "\\" / placeholder)
placeholder = "{" field ":" (digits / chars) "}" / "{:" schema "}"
digits      = ["-"] ("*" / count) ["." count]
chars       = "[" 1*(char ["-" char]) "]" [count]
count       = int ["-" [int]]
```

`{year:4}` reads four digits. `{number:-*.0-}` reads a decimal of any length: `*` is `0` or
digits that start with another digit, `-` admits a minus sign before a number other than zero,
and `.0-` a fraction of any length. `{currency:[A-Z]3}` reads three characters of the ranges.
`{:date}` reads what the schema `date` reads and gives the value its fields, lets and checks.

### Expressions

```text
expr     = either *("else" either)
either   = both *("or" both)
both     = negated *("and" negated)
negated  = "not" negated / compared
compared = sum [("=" / "!=" / "<" / "<=" / ">" / ">=") sum / "@" table]
sum      = product *(("+" / "-") product)
product  = signed *(("*" / "/" / "%") signed)
signed   = "-" signed / atom
atom     = int / "'" text "'" / field ["?"] / table "[" expr "]" / "(" expr ")"
         / "if" "(" expr "," expr "," expr ")" / "scale" "(" field ")"
         / "key" "(" table "," expr ")"
```

An operation on an absent operand is absent; `a else b` is `b` where `a` is absent. A
comparison gives 1 or 0 and compares numbers of any length exactly. Arithmetic is on integers;
`/` and `%` are the floored quotient and its remainder. `field?` is 1 for a field the value has,
`key @ table` is 1 for a key of the table, `table[key]` is the entry's text, `scale(field)` is a
number's count of fraction digits, and `key(table, text)` is the one key of the table that writes
`text` in either case of its ASCII letters.

[`Schemas::rules`] loads `let` lines over a schema's fields and a caller's own, and
[`Schemas::conditions`] `name: expression` lines: siros-i18n's formats and plural rules are such
lines. A `let` line that names a field the schema reads replaces it; such lines stand in one
block, and the schema's own `let` fields are computed again after it, then its checks apply.
[`Rules::checked`] adds `check` lines, and [`Rules::derive`] computes the fields over the
[`Lookups`] that hold the tables they read, a failed check giving [`Refused`] with the slots of
the given fields the check reads through the rules.
[`Rules::constant`] refuses a check that reads no given field and refuses every value.

## The ISO schemas

| Schema | Reads | Fields |
| :-- | :-- | :-- |
| `count` | `1234` | `number` |
| `digits` | `007` | `digits` |
| `decimal` | `-1234.50` | `number` |
| `currency` | `EUR` | `currency` |
| `currency_code` | `eur`, `EUR` | `code` as written, `currency` as List One writes it |
| `amount` | `42.50 EUR` | `number`, `currency` |
| `date` | `2026-09-02` | `year`, `month`, `day`, `weekday` (1 for Monday), `era`, `era_year` |
| `seconds_clock` | `12:30:15.5`, `12:30:15.1234567890` | `hour`, `minute`, `second` with every fraction digit, `h12` (1 to 12), `h11` (0 to 11), `h24` (1 to 24), `period` |
| `clock` | `12:30`, `12:30:15.5` | those of `seconds_clock` |
| `time` | `12:30`, `12:30:15.5` | those of `clock` |
| `offset` | `Z`, `+05:30` | `offset` (minutes east), `offset_sign`, `offset_hours`, `offset_minutes` |
| `rfc3339_offset` | `z`, `Z`, `+05:30`, `-00:00` | those of `offset`, `utc_offset`, `unknown_offset` |
| `offset_time` | `12:30`, `12:30:15.5+02:00`, `12:30:15z`, `12:30:15-00:00` | those of `time` and `rfc3339_offset` |
| `date_time` | `2026-09-02T12:30`, `2026-09-02T12:30:15.5Z`, `2026-09-02t12:30:00z` | those of `date`, `time` and `rfc3339_offset`, `utc_minute` |
| `time_zone` | `input`, `UTC`, `+05:30`, `-00:00` | `to_input`; `to_utc`, `to_unknown`, `to_sign`, `to_hours`, `to_minutes`, `to_offset` (minutes east) |

ISO 8601 writes a zero offset `+00:00`, and `offset` refuses `-00:00`. RFC 3339's `-00:00` places
an instant in UTC and leaves its local offset unknown (§4.3): `rfc3339_offset` gives it
`unknown_offset` and `utc_offset` 0, and no `offset`. RFC 3339's `-00:00` and its lowercase `t`
and `z` (§5.6) stand in its `date-time` and `full-time`, which hold seconds and an offset. A
second's fraction keeps every digit written (RFC 3339 `time-secfrac`). A `date_time` holds second 60
at a leap second: 23:59:60 UTC on a month's last day (RFC 3339 §5.7).

## Currencies

`currency` takes the alphabetic codes of ISO 4217 List One, the table of current currencies and
funds, and the table `iso4217` gives each code its minor units. `list-one.xml` is the file SIX
publishes for the ISO 4217 Maintenance Agency, published 2026-09-17 (its `Pblshd` attribute),
SHA-256 `33139b438657d1cee116ba737807ea71d19d6de4b90f799a09c56f0cc6a1b0ff`. The build script
writes the table's rows into [`ISO`]; an entry outside List One's form fails the build.

To take a new edition, replace `list-one.xml` with the file at
<https://www.six-group.com/dam/download/financial-information/data-center/iso-currrency/lists/list-one.xml>
and update the date and hash above.
