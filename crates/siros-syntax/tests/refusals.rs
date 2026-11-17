//! One source per rule a schema source breaks.

use siros_syntax::source::SourceRule;
use siros_syntax::{SchemaError, Schemas};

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
