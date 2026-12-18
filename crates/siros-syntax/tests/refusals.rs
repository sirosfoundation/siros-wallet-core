//! One source per rule a schema source breaks, and one encoding per shape the writer's checks of
//! compiled schemas, rules, conditions and table indexes refuse, with the bounds their readers
//! keep.

use siros_syntax::code::{Undecoded, Writer};
use siros_syntax::source::SourceRule;
use siros_syntax::{
    Conditions, Field, Fields, Index, RuleSet, Rules, Schema, SchemaError, Schemas, Tables,
};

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

/// A list of the encoded items `items`, as a byte string.
fn part(items: &[Vec<u8>]) -> Vec<u8> {
    bytes(|out| out.bytes(&list(items)))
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

/// An expression node: its tag and its two words.
type Node = (u8, u16, u16);

/// The field of a slot, its negation, a binary operator of code 0 whose left operand is the
/// node at `left`, a lookup in the table numbered `table`, and a node of the tag `tag`.
const fn field(slot: u16) -> Node {
    (2, slot, 0)
}

const fn negate() -> Node {
    (9, 0, 0)
}

const fn binary(left: u16) -> Node {
    (10, 0, left)
}

const fn lookup(table: u16) -> Node {
    (5, table, 0)
}

/// The expression of `nodes`, without literals.
fn expr(nodes: &[Node]) -> Vec<u8> {
    let count = u16::try_from(nodes.len()).expect("a u16");
    let mut out = [count.to_le_bytes(), [0, 0]].concat();
    for (tag, a, b) in nodes {
        out.push(*tag);
        out.extend_from_slice(&a.to_le_bytes());
        out.extend_from_slice(&b.to_le_bytes());
    }
    out
}

/// A line of the slot `slot`.
fn line(slot: u16, nodes: &[Node]) -> Vec<u8> {
    bytes(|out| {
        out.u16(slot);
        out.raw(&expr(nodes));
    })
}

/// A pattern of the leaves `leaves`, as a byte string.
fn pattern(leaves: &[Vec<u8>]) -> Vec<u8> {
    bytes(|out| out.bytes(&list(leaves)))
}

/// The table numbers `tables`, each a little-endian `u16`, as a byte string.
fn tables(tables: &[u16]) -> Vec<u8> {
    let numbers: Vec<u8> = tables
        .iter()
        .flat_map(|table| table.to_le_bytes())
        .collect();
    bytes(|out| out.bytes(&numbers))
}

/// Names, each followed by a space, as a text.
fn names(names: &[&str]) -> Vec<u8> {
    let spaced: String = names.iter().flat_map(|name| [*name, " "]).collect();
    bytes(|out| out.str(&spaced))
}

/// A schema's encoding, part by part, each part a byte string, and its name, which stands
/// apart.
struct Encoded {
    name: &'static str,
    tables: Vec<u8>,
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
            tables: tables(&[]),
            fields: names(&["n", "m"]),
            patterns: part(&[pattern(&[number(0)])]),
            lets: part(&[line(1, &[field(0), negate()])]),
            checks: part(&[]),
        }
    }

    fn bytes(&self) -> Vec<u8> {
        [
            &self.tables[..],
            &self.fields,
            &self.patterns,
            &self.lets,
            &self.checks,
        ]
        .concat()
    }
}

/// The index of the keys `a` and `b`, whose texts end at 1 and 3.
fn keyed_index() -> Vec<u8> {
    index(2, 0, 2, &ends(&[1, 1, 2, 3], b"ab"))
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

/// A row of a table of encodings: its shape, its encoding, the rule the writer's check refuses
/// it with, and the rule its reader refuses it with as it reads, if any.
type Row<T> = (&'static str, T, Option<Undecoded>, Option<Undecoded>);

/// Each shape the parser never gives refuses its encoding with its rule at the writer's check,
/// and each bound and range the reader keeps refuses it as it reads. The honest encoding each
/// row changes passes the check and reads.
#[test]
fn each_shape_refuses_its_encoding() {
    use Undecoded::{Depth, End, Number, Order, Tag, Text, Trailing, Value};
    let schema = |change: &dyn Fn(&mut Encoded)| {
        let mut encoded = Encoded::honest();
        change(&mut encoded);
        (encoded.name, encoded.bytes())
    };
    let pattern = |leaves: &[Vec<u8>]| part(&[self::pattern(leaves)]);
    let lets = |lines: &[Vec<u8>]| part(lines);
    let deep: Vec<Node> = [field(0)]
        .into_iter()
        .chain(std::iter::repeat_n(negate(), 64))
        .collect();
    let schemas: [Row<(&str, Vec<u8>)>; 22] = [
        ("honest", schema(&|_| {}), None, None),
        (
            "field names whose last lacks its space",
            schema(&|e| e.fields = bytes(|out| out.str("n m"))),
            Some(Value),
            None,
        ),
        (
            "table numbers of an odd count of bytes",
            schema(&|e| e.tables = bytes(|out| out.bytes(&[0]))),
            Some(Value),
            None,
        ),
        (
            "a name that is no name",
            schema(&|e| e.name = "1a"),
            Some(Value),
            None,
        ),
        (
            "a field given twice",
            schema(&|e| e.fields = names(&["n", "n"])),
            Some(Value),
            None,
        ),
        (
            "a leaf past the fields",
            schema(&|e| e.patterns = pattern(&[number(2)])),
            Some(Value),
            Some(Value),
        ),
        (
            "a pattern that reads a slot twice",
            schema(&|e| e.patterns = pattern(&[number(0), text("-"), number(0)])),
            Some(Value),
            None,
        ),
        (
            "integer digits of 0 or more",
            schema(&|e| e.patterns = pattern(&[digits(0, 0)])),
            Some(Value),
            None,
        ),
        (
            "an empty text",
            schema(&|e| e.patterns = pattern(&[number(0), text("")])),
            Some(Value),
            None,
        ),
        (
            "a byte past ASCII",
            schema(&|e| e.patterns = pattern(&[chars(0, &[(0x41, 0xc0)])])),
            Some(Value),
            None,
        ),
        (
            "an empty set",
            schema(&|e| e.patterns = pattern(&[chars(0, &[])])),
            Some(Value),
            None,
        ),
        (
            "a let of a field a pattern reads",
            schema(&|e| e.lets = lets(&[line(0, &[field(0)])])),
            Some(Value),
            None,
        ),
        (
            "a let that reads a field no pattern or earlier let gives",
            schema(&|e| e.lets = lets(&[line(1, &[field(1), negate()])])),
            Some(Value),
            None,
        ),
        (
            "a check of a field no pattern reads",
            schema(&|e| e.checks = part(&[line(1, &[field(0)])])),
            Some(Value),
            None,
        ),
        (
            "a field neither read nor given",
            schema(&|e| e.lets = part(&[])),
            Some(Value),
            None,
        ),
        (
            "a line of a slot past the fields",
            schema(&|e| e.lets = lets(&[line(2, &[field(0)])])),
            Some(Value),
            Some(Value),
        ),
        (
            "an expression of a slot past the fields",
            schema(&|e| e.lets = lets(&[line(1, &[field(7)])])),
            Some(Value),
            Some(Value),
        ),
        (
            "a table number past the tables",
            schema(&|e| {
                e.tables = tables(&[0]);
                e.lets = lets(&[line(1, &[field(0), lookup(0)])]);
            }),
            Some(Number),
            Some(Number),
        ),
        (
            "a table its expressions read left out of its list",
            schema(&|e| e.lets = lets(&[line(1, &[field(0), lookup(0)])])),
            Some(Value),
            Some(Number),
        ),
        (
            "a table listed that no expression reads",
            schema(&|e| e.tables = tables(&[0])),
            Some(Number),
            None,
        ),
        (
            "an operand two nodes share",
            schema(&|e| e.lets = lets(&[line(1, &[field(0), binary(0)])])),
            Some(Order),
            None,
        ),
        (
            "an expression past 64 levels",
            schema(&|e| e.lets = lets(&[line(1, &deep)])),
            Some(Depth),
            None,
        ),
    ];
    let held = Tables::default();
    let schema_of = |name: &str, encoded: &[u8]| {
        let read = Schema::new(name, encoded, held)
            .and_then(|schema| schema.try_read("12").map(drop))
            .err();
        (Schema::check(name, encoded, held).err(), read)
    };
    for (shape, (name, encoded), writer, reader) in schemas {
        assert_eq!(schema_of(name, &encoded), (writer, reader), "{shape}");
    }
    let shallow: Vec<Node> = deep.into_iter().take(64).collect();
    let (name, fits) = schema(&|e| e.lets = lets(&[line(1, &shallow)]));
    assert_eq!(schema_of(name, &fits), (None, None), "64 levels");

    // Rules over the given fields `n` and `m`, adding `x = -n`.
    let rules = |names: &[&str], given: usize, replacing: Option<Vec<u8>>, after: &[Vec<u8>]| {
        let read = if after.iter().any(|tree| tree.contains(&5)) {
            tables(&[0])
        } else {
            tables(&[])
        };
        bytes(|out| {
            out.raw(&read);
            out.raw(&self::names(names));
            out.usize(given);
            out.raw(&part(&[]));
            out.option(replacing.as_ref(), |out, replacing| out.raw(replacing));
            out.raw(&part(after));
            out.raw(&part(&[]));
        })
    };
    let negated = |slot| expr(&[field(slot), negate()]);
    let replacing = |lines: &[Vec<u8>]| {
        bytes(|out| {
            out.raw(&part(lines));
            out.raw(&part(&[]));
            out.raw(&part(&[]));
        })
    };
    let ruled: [Row<Vec<u8>>; 8] = [
        (
            "honest",
            rules(&["n", "m", "x"], 2, None, &[negated(0)]),
            None,
            None,
        ),
        (
            "a name given twice",
            rules(&["n", "n", "x"], 2, None, &[negated(0)]),
            Some(Value),
            None,
        ),
        (
            "more given fields than names",
            rules(&["n", "m", "x"], 4, None, &[negated(0)]),
            Some(Value),
            None,
        ),
        (
            "a line that reads its own field",
            rules(&["n", "m", "x"], 2, None, &[negated(2)]),
            Some(Value),
            Some(Value),
        ),
        (
            "a replacing line of a slot past the given fields",
            rules(
                &["n", "m", "x"],
                2,
                Some(replacing(&[line(2, &[field(0), negate()])])),
                &[negated(0)],
            ),
            Some(Value),
            Some(Value),
        ),
        (
            "no replacing line where they stand",
            rules(&["n", "m", "x"], 2, Some(replacing(&[])), &[negated(0)]),
            Some(Value),
            None,
        ),
        (
            "another count of names than of given fields and lines",
            rules(&["n", "m", "x", "y"], 2, None, &[negated(0)]),
            Some(Value),
            None,
        ),
        (
            "a table number past the tables",
            rules(&["n", "m", "x"], 2, None, &[expr(&[field(0), lookup(0)])]),
            Some(Number),
            Some(Number),
        ),
    ];
    for (shape, encoded, writer, reader) in ruled {
        let checked = RuleSet::decode(&encoded).and_then(|rules| rules.check(&encoded, held));
        let read = Rules::new(&encoded).and_then(|rules| {
            let mut fields = Fields::with_capacity(rules.size());
            fields.push(Some(Field::Int(1)));
            fields.push(Some(Field::Int(2)));
            rules.derive(&mut fields, held).map(drop)
        });
        assert_eq!((checked.err(), read.err()), (writer, reader), "{shape}");
    }

    // Conditions over one known field.
    let conditions = |slot| {
        bytes(|out| {
            out.usize(0);
            out.usize(1);
            out.bytes(&bytes(|out| {
                out.usize(1);
                out.str("one");
                out.raw(&expr(&[field(slot)]));
            }));
        })
    };
    let first = |encoded: &[u8]| {
        let mut fields = Fields::with_capacity(1);
        fields.push(Some(Field::Int(1)));
        Conditions::new(encoded)
            .and_then(|conditions| conditions.first(&fields).map(drop))
            .err()
    };
    let honest = conditions(0);
    assert_eq!(
        (Conditions::check(&honest).err(), first(&honest)),
        (None, None)
    );
    let past = conditions(1);
    assert_eq!(
        (Conditions::check(&past).err(), first(&past)),
        (Some(Value), Some(Value)),
        "a slot past the known fields"
    );
    let held = keyed_index();
    let unordered = bytes(|out| {
        let length = |bytes: &[u8]| u32::try_from(bytes.len()).expect("a length");
        let mut records = Vec::new();
        for number in [1, 0] {
            records.extend(Tables::record(number, length(&held), length(b"xyy")));
            records.extend(&held);
            records.extend(b"xyy");
        }
        out.bytes(&records);
        out.usize(1);
        out.bytes(&bytes(|out| {
            out.usize(1);
            out.str("one");
            out.raw(&expr(&[field(0)]));
        }));
    });
    assert_eq!(
        (Conditions::check(&unordered).err(), first(&unordered)),
        (Some(Order), None),
        "table numbers that do not ascend"
    );

    // Indexes: keys `a` and `b` with the texts `x` and `yy`, and counted keys from 5.
    let keyed = |ends_of: &[u16], keys: &[u8]| index(2, 0, 2, &ends(ends_of, keys));
    // Who refuses an index: the reader as it decodes it, or the writer's check of what the
    // reader trusts.
    let indexes: [Refusal; 13] = [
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
            Some((By::Writer, Trailing)),
        ),
    ];
    for (shape, encoded, want) in indexes {
        let refused = match Index::decode(&encoded) {
            Err(rule) => Some((By::Reader, rule)),
            Ok(index) => index.check().err().map(|rule| (By::Writer, rule)),
        };
        assert_eq!(refused, want, "{shape}");
    }
}

/// An index's shape, its bytes, and who refuses it with the rule it breaks, if any.
type Refusal = (&'static str, Vec<u8>, Option<(By, Undecoded)>);

/// Who refuses an index.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum By {
    Reader,
    Writer,
}

/// An evaluation reads any node list in time and stack bounded by its nodes, on a 1 MiB stack:
/// 64 nodes that each read the node before them twice, 65,535 nodes nested one in the next,
/// and a writer-accepted chain of 60 comparisons of a comparison with a text.
#[test]
fn an_evaluation_is_bounded_on_any_nodes() {
    let read = || {
        let held = Tables::default();
        let schema = |nodes: &[Node]| {
            let mut encoded = Encoded::honest();
            encoded.lets = part(&[line(1, nodes)]);
            encoded.bytes()
        };
        // `+` of the node before, twice.
        let shared: Vec<Node> = [field(0)]
            .into_iter()
            .chain((0..63).map(|left| (10, 8, left)))
            .collect();
        let nested: Vec<Node> = [field(0)]
            .into_iter()
            .chain(std::iter::repeat_n(negate(), 65_534))
            .collect();
        for nodes in [shared, nested] {
            let bytes = schema(&nodes);
            let read = Schema::new("a", &bytes, held).and_then(|schema| schema.try_read("12"));
            assert!(matches!(read, Ok(Ok(_))), "{} nodes", nodes.len());
        }
        let chain = format!(
            "---\n[schemas.a]\nread = {{n:2}}\nlet = m = {}n{}\n",
            "(".repeat(59),
            " = 'a')".repeat(59) + " = 'a'"
        );
        let schemas = Schemas::new()
            .source(&chain)
            .expect("the writer accepts the chain");
        let schema = schemas.schema("a").expect("read").expect("held");
        let fields = schema.try_read("12").expect("read").expect("a value");
        // 12 = 'a' compares a number with a text that writes none: absent, as each comparison
        // of an absent side is.
        assert_eq!(fields.get(1), None);
    };
    std::thread::Builder::new()
        .stack_size(1 << 20)
        .spawn(read)
        .expect("a thread")
        .join()
        .expect("bounded stack");
}
