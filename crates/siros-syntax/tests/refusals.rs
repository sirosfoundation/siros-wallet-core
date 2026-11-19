//! One source per rule a schema source breaks, and one encoding per shape the decoders of
//! compiled schemas, rules, conditions and table indexes refuse.

use siros_syntax::code::{Reader, Undecoded, Writer};
use siros_syntax::source::SourceRule;
use siros_syntax::{Conditions, Index, Rules, Schema, SchemaError, Schemas, Tables};

#[test]
fn each_rule_refuses_its_source() {
    let schema = || "a".to_owned();
    let section = |section: &str| SchemaError::Section {
        section: section.to_owned(),
    };
    let table = |table: &str| SchemaError::Table {
        table: table.to_owned(),
    };
    let setting = |key: &str| SchemaError::Setting {
        schema: schema(),
        key: key.to_owned(),
    };
    let syntax = |line: &str| SchemaError::Syntax {
        schema: schema(),
        line: line.to_owned(),
    };
    let unknown = |name: &str| SchemaError::Unknown {
        schema: schema(),
        name: name.to_owned(),
    };
    let repeated = |field: &str| SchemaError::Repeated {
        schema: schema(),
        field: field.to_owned(),
    };
    let sources = [
        (
            "[schemas.a]\nread = {n:2}\n",
            SchemaError::Source {
                line: 1,
                rule: SourceRule::Order,
            },
        ),
        ("@locale en\n---\n", section("locale")),
        ("---\nread = {n:2}\n", section("read")),
        ("---\n[formats.a]\nread = {n:2}\n", section("formats.a")),
        (
            "---\n[schemas.a]\nread = {n:2}\n[schemas.a]\nread = {n:2}\n",
            section("schemas.a"),
        ),
        ("---\n[tables]\nt = entry\n", table("t")),
        ("---\n[tables]\nt = k 1\n[tables]\nt = k 2\n", table("t")),
        ("---\n[tables]\nt =\n  k 1\n  j 2\n  k 3\n", table("t")),
        ("---\n[schemas.a]\nwrite = {n:2}\n", setting("write")),
        ("---\n[schemas.a]\nlet = m = 1\n", setting("read")),
        (
            "---\n[schemas.a]\nread = {n:2}\nread = {n:3}\n",
            setting("read"),
        ),
        ("---\n[schemas.a]\nread = {n}\n", syntax("{n}")),
        ("---\n[schemas.a]\nread = {n:2-1}\n", syntax("{n:2-1}")),
        ("---\n[schemas.a]\nread = {n:2}\nlet = m 1\n", syntax("m 1")),
        (
            "---\n[schemas.a]\nread = {n:2}\ncheck = n: n <\n",
            syntax("n: n <"),
        ),
        ("---\n[schemas.a]\nread = {:b}\n", unknown("b")),
        (
            "---\n[schemas.a]\nread = {n:2}\ncheck = n: m > 0\n",
            unknown("m"),
        ),
        (
            "---\n[schemas.a]\nread = {n:2}\nlet = m = t[n]\n",
            unknown("t"),
        ),
        (
            "---\n[schemas.a]\nread = {n:2}\nlet = m = k + 1\n  k = n\n",
            unknown("k"),
        ),
        (
            "---\n[schemas.a]\nread = {n:2}\nlet = m = n\ncheck = m: m > 0\n",
            unknown("m"),
        ),
        ("---\n[schemas.a]\nread = {n:2}{n:2}\n", repeated("n")),
        (
            "---\n[schemas.a]\nread = {n:2}\nlet = n = 1\n",
            repeated("n"),
        ),
    ];
    for (source, rule) in sources {
        assert_eq!(Schemas::new().source(source).err(), Some(rule), "{source}");
    }
}

/// The bytes `write` writes.
fn bytes(write: impl FnOnce(&mut Writer)) -> Vec<u8> {
    let mut out = Writer::new();
    write(&mut out);
    out.into_bytes()
}

/// A list of the encoded items `items`.
fn list(items: &[Vec<u8>]) -> Vec<u8> {
    bytes(|out| {
        out.usize(items.len());
        items.iter().for_each(|item| out.raw(item));
    })
}

/// A number leaf of the slot `slot`: unsigned, natural, without a fraction.
fn number(slot: u16) -> Vec<u8> {
    bytes(|out| {
        out.byte(1);
        out.u16(slot);
        out.bool(false);
        out.byte(0);
        out.bool(false);
    })
}

/// A number leaf of the slot `slot` of at least `least` integer digits and at most 2.
fn digits(slot: u16, least: usize) -> Vec<u8> {
    bytes(|out| {
        out.byte(1);
        out.u16(slot);
        out.bool(false);
        out.byte(1);
        out.usize(least);
        out.option(Some(&2), |out, most| out.usize(*most));
        out.bool(false);
    })
}

/// A leaf of one byte of the slot `slot` among the ranges `set`.
fn chars(slot: u16, set: &[(u8, u8)]) -> Vec<u8> {
    bytes(|out| {
        out.byte(2);
        out.u16(slot);
        out.list(set, |out, (low, high)| {
            out.byte(*low);
            out.byte(*high);
        });
        out.usize(1);
        out.option(Some(&1), |out, most| out.usize(*most));
    })
}

/// A text leaf.
fn text(text: &str) -> Vec<u8> {
    bytes(|out| {
        out.byte(0);
        out.str(text);
    })
}

/// An expression node: the field of a slot, its negation, and a binary operator of code 0
/// whose left operand is the node at `left`.
fn field(slot: u16) -> Vec<u8> {
    bytes(|out| {
        out.byte(2);
        out.u16(slot);
    })
}

fn negate() -> Vec<u8> {
    vec![9]
}

fn binary(left: usize) -> Vec<u8> {
    bytes(|out| {
        out.byte(10);
        out.byte(0);
        out.usize(left);
    })
}

/// A lookup in the table numbered `table`.
fn lookup(table: u16) -> Vec<u8> {
    bytes(|out| {
        out.byte(5);
        out.u16(table);
    })
}

/// A line of the slot `slot`.
fn line(slot: u16, nodes: &[Vec<u8>]) -> Vec<u8> {
    bytes(|out| {
        out.u16(slot);
        out.raw(&list(nodes));
    })
}

/// A schema's encoding, part by part, each part's list written whole, and its name, which
/// stands apart.
struct Encoded {
    name: &'static str,
    fields: Vec<u8>,
    patterns: Vec<u8>,
    lets: Vec<u8>,
    checks: Vec<u8>,
}

impl Encoded {
    /// The schema `a` of the fields `n` and `m`: a pattern of `n`, and `m = -n`.
    fn honest() -> Self {
        Self {
            name: "a",
            fields: names(&["n", "m"]),
            patterns: list(&[list(&[number(0)])]),
            lets: list(&[line(1, &[field(0), negate()])]),
            checks: list(&[]),
        }
    }

    fn bytes(&self) -> Vec<u8> {
        bytes(|out| {
            out.raw(&self.fields);
            out.raw(&self.patterns);
            out.raw(&self.lets);
            out.raw(&self.checks);
        })
    }
}

/// A list of texts.
fn names(names: &[&str]) -> Vec<u8> {
    bytes(|out| out.list(names, |out, name| out.str(name)))
}

/// `bytes` decoded whole by `decode`.
fn decoded<T>(
    bytes: &[u8],
    decode: impl FnOnce(&mut Reader<'_>) -> Result<T, Undecoded>,
) -> Result<T, Undecoded> {
    let mut input = Reader::new(bytes);
    let value = decode(&mut input)?;
    input.finish()?;
    Ok(value)
}

/// Who refuses an encoding: the reader, as it decodes, or the writer, which checks what the
/// reader trusts (feature `write`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum By {
    Reader,
    Writer,
}

/// A row of a table of encodings: its shape, its encoding, and who refuses it with the rule it
/// breaks, if any.
type Row<T> = (&'static str, T, Option<(By, Undecoded)>);

/// Who refuses a decode with its rule: the reader for `decoded`'s failure, the writer for
/// `check`'s of what it decoded.
fn refused<T>(
    decoded: Result<T, Undecoded>,
    check: impl FnOnce(&T) -> Result<(), Undecoded>,
) -> Option<(By, Undecoded)> {
    match decoded {
        Err(rule) => Some((By::Reader, rule)),
        Ok(value) => check(&value).err().map(|rule| (By::Writer, rule)),
    }
}

/// An index of `count` entries of the kind `kind` and the width `width`, then `rest`.
fn index(count: u32, kind: u8, width: u8, rest: &[u8]) -> Vec<u8> {
    let mut out = count.to_le_bytes().to_vec();
    out.extend_from_slice(&[kind, width]);
    out.extend_from_slice(rest);
    out
}

/// The 2-byte ends `ends`, then `tail`.
fn ends(ends: &[u16], tail: &[u8]) -> Vec<u8> {
    let mut out: Vec<u8> = ends.iter().flat_map(|end| end.to_le_bytes()).collect();
    out.extend_from_slice(tail);
    out
}

/// Each shape the parser never gives refuses its encoding with its rule: the reader one it
/// cannot read past, the writer's check one the reader trusts. The honest encoding each row
/// changes decodes and passes the check.
#[test]
fn each_shape_refuses_its_encoding() {
    use Undecoded::{Depth, End, Number, Order, Tag, Text, Trailing, Value};
    let schema = |change: &dyn Fn(&mut Encoded)| {
        let mut encoded = Encoded::honest();
        change(&mut encoded);
        (encoded.name, encoded.bytes())
    };
    let pattern = |leaves: &[Vec<u8>]| list(&[list(leaves)]);
    let lets = |lines: &[Vec<u8>]| list(lines);
    let deep: Vec<Vec<u8>> = [field(0)]
        .into_iter()
        .chain(std::iter::repeat_n(negate(), 64))
        .collect();
    let schemas: [Row<(&str, Vec<u8>)>; 18] = [
        ("honest", schema(&|_| {}), None),
        (
            "a name that is no name",
            schema(&|e| e.name = "1a"),
            Some((By::Writer, Value)),
        ),
        (
            "a field given twice",
            schema(&|e| e.fields = names(&["n", "n"])),
            Some((By::Writer, Value)),
        ),
        (
            "a leaf past the fields",
            schema(&|e| e.patterns = pattern(&[number(2)])),
            Some((By::Reader, Value)),
        ),
        (
            "a pattern that reads a slot twice",
            schema(&|e| e.patterns = pattern(&[number(0), text("-"), number(0)])),
            Some((By::Writer, Value)),
        ),
        (
            "integer digits of 0 or more",
            schema(&|e| e.patterns = pattern(&[digits(0, 0)])),
            Some((By::Reader, Value)),
        ),
        (
            "an empty text",
            schema(&|e| e.patterns = pattern(&[number(0), text("")])),
            Some((By::Reader, Value)),
        ),
        (
            "a byte past ASCII",
            schema(&|e| e.patterns = pattern(&[chars(0, &[(0x41, 0xc0)])])),
            Some((By::Reader, Value)),
        ),
        (
            "an empty set",
            schema(&|e| e.patterns = pattern(&[chars(0, &[])])),
            Some((By::Reader, Value)),
        ),
        (
            "a let of a field a pattern reads",
            schema(&|e| e.lets = lets(&[line(0, &[field(0)])])),
            Some((By::Writer, Value)),
        ),
        (
            "a let that reads a field no pattern or earlier let gives",
            schema(&|e| e.lets = lets(&[line(1, &[field(1), negate()])])),
            Some((By::Writer, Value)),
        ),
        (
            "a check of a field no pattern reads",
            schema(&|e| e.checks = list(&[line(1, &[field(0)])])),
            Some((By::Writer, Value)),
        ),
        (
            "a field neither read nor given",
            schema(&|e| e.lets = list(&[])),
            Some((By::Writer, Value)),
        ),
        (
            "a line of a slot past the fields",
            schema(&|e| e.lets = lets(&[line(2, &[field(0)])])),
            Some((By::Reader, Value)),
        ),
        (
            "an expression of a slot past the fields",
            schema(&|e| e.lets = lets(&[line(1, &[field(7)])])),
            Some((By::Reader, Value)),
        ),
        (
            "a table number past the tables",
            schema(&|e| e.lets = lets(&[line(1, &[field(0), lookup(0)])])),
            Some((By::Reader, Number)),
        ),
        (
            "an operand two nodes share",
            schema(&|e| e.lets = lets(&[line(1, &[field(0), binary(0)])])),
            Some((By::Writer, Order)),
        ),
        (
            "an expression past 64 levels",
            schema(&|e| e.lets = lets(&[line(1, &deep)])),
            Some((By::Writer, Depth)),
        ),
    ];
    let tables = Tables::new();
    let schema_of = |name: &str, encoded: &[u8]| {
        refused(
            decoded(encoded, |input| Schema::decode(input, name, &tables)),
            Schema::check,
        )
    };
    for (shape, (name, encoded), want) in schemas {
        assert_eq!(schema_of(name, &encoded), want, "{shape}");
    }
    let shallow: Vec<Vec<u8>> = deep.into_iter().take(64).collect();
    let (name, fits) = schema(&|e| e.lets = lets(&[line(1, &shallow)]));
    assert_eq!(schema_of(name, &fits), None, "64 levels");

    // Rules over the given fields `n` and `m`, adding `x = -n`.
    let rules = |names: &[&str], given: usize, replacing: Option<Vec<u8>>, after: &[Vec<u8>]| {
        bytes(|out| {
            out.raw(&self::names(names));
            out.usize(given);
            out.raw(&list(&[]));
            out.option(replacing.as_ref(), |out, replacing| out.raw(replacing));
            out.raw(&list(after));
            out.raw(&list(&[]));
        })
    };
    let negated = |slot| list(&[field(slot), negate()]);
    let replacing = |lines: &[(u16, Vec<u8>)]| {
        bytes(|out| {
            out.usize(lines.len());
            for (slot, expr) in lines {
                out.u16(*slot);
                out.raw(expr);
            }
            out.raw(&list(&[]));
            out.raw(&list(&[]));
        })
    };
    let ruled: [Row<Vec<u8>>; 8] = [
        (
            "honest",
            rules(&["n", "m", "x"], 2, None, &[negated(0)]),
            None,
        ),
        (
            "a name given twice",
            rules(&["n", "n", "x"], 2, None, &[negated(0)]),
            Some((By::Reader, Value)),
        ),
        (
            "more given fields than names",
            rules(&["n", "m", "x"], 4, None, &[negated(0)]),
            Some((By::Reader, Value)),
        ),
        (
            "a line that reads its own field",
            rules(&["n", "m", "x"], 2, None, &[negated(2)]),
            Some((By::Reader, Value)),
        ),
        (
            "a replacing line of a slot past the given fields",
            rules(
                &["n", "m", "x"],
                2,
                Some(replacing(&[(2, negated(0))])),
                &[negated(0)],
            ),
            Some((By::Reader, Value)),
        ),
        (
            "no replacing line where they stand",
            rules(&["n", "m", "x"], 2, Some(replacing(&[])), &[negated(0)]),
            Some((By::Reader, Value)),
        ),
        (
            "another count of names than of given fields and lines",
            rules(&["n", "m", "x", "y"], 2, None, &[negated(0)]),
            Some((By::Reader, Value)),
        ),
        (
            "a table number past the tables",
            rules(&["n", "m", "x"], 2, None, &[list(&[field(0), lookup(0)])]),
            Some((By::Reader, Number)),
        ),
    ];
    for (shape, encoded, want) in ruled {
        assert_eq!(
            refused(
                decoded(&encoded, |input| Rules::decode(input, &|_| false)),
                Rules::check
            ),
            want,
            "{shape}"
        );
    }

    // Conditions over one known field.
    let conditions = |slot| {
        bytes(|out| {
            out.raw(&list(&[]));
            out.usize(1);
            out.usize(1);
            out.str("one");
            out.raw(&list(&[field(slot)]));
        })
    };
    assert_eq!(
        decoded(&conditions(0), Conditions::decode).map(drop),
        Ok(())
    );
    assert_eq!(
        decoded(&conditions(1), Conditions::decode).map(drop),
        Err(Value),
        "a slot past the known fields"
    );

    // Indexes: keys `a` and `b` with the texts `x` and `yy`, and counted keys from 5.
    let keyed = |ends_of: &[u16], keys: &[u8]| index(2, 0, 2, &ends(ends_of, keys));
    let indexes: [Row<Vec<u8>>; 13] = [
        ("honest keyed", keyed(&[1, 1, 2, 3], b"ab"), None),
        (
            "honest counted",
            index(
                2,
                1,
                2,
                &[&5_i64.to_le_bytes()[..], &ends(&[1, 3], b"")].concat(),
            ),
            None,
        ),
        ("no entry", index(0, 0, 2, b""), Some((By::Reader, Value))),
        (
            "an unknown kind",
            index(2, 2, 2, b""),
            Some((By::Reader, Tag { tag: 2 })),
        ),
        (
            "a width of 3",
            index(2, 0, 3, b""),
            Some((By::Reader, Value)),
        ),
        (
            "bytes that end inside it",
            index(2, 0, 2, &[1, 0]),
            Some((By::Reader, End)),
        ),
        (
            "keys out of order",
            keyed(&[1, 1, 2, 3], b"ba"),
            Some((By::Writer, Order)),
        ),
        (
            "text ends that do not ascend",
            keyed(&[1, 2, 2, 2], b"ab"),
            Some((By::Writer, Value)),
        ),
        (
            "key ends past the keys",
            keyed(&[1, 1, 3, 3], b"ab"),
            Some((By::Writer, Value)),
        ),
        (
            "a key that holds a space",
            keyed(&[1, 1, 3, 3], b"a c"),
            Some((By::Writer, Value)),
        ),
        (
            "keys that are no UTF-8",
            keyed(&[1, 1, 2, 3], &[b'a', 0xff]),
            Some((By::Writer, Text)),
        ),
        (
            "counted keys past an i64",
            index(
                2,
                1,
                2,
                &[&i64::MAX.to_le_bytes()[..], &ends(&[1, 3], b"")].concat(),
            ),
            Some((By::Reader, Value)),
        ),
        (
            "bytes after counted ends",
            index(
                2,
                1,
                2,
                &[&5_i64.to_le_bytes()[..], &ends(&[1, 3], b"!")].concat(),
            ),
            Some((By::Reader, Trailing)),
        ),
    ];
    for (shape, encoded, want) in indexes {
        assert_eq!(
            refused(Index::decode(encoded.as_slice()), Index::check),
            want,
            "{shape}"
        );
    }
}
