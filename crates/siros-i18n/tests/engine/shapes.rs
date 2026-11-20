//! The writer's rules of a compiled message's shape and of a held text's, which a resolution
//! trusts: one fixture per rule, a change of a few bytes to a catalog of one module, which
//! `Context::verify` refuses with the rule's part and error.

use siros_i18n::{CatalogError, Context, Functions, Part, Undecoded};

/// The module: one message per rule, each naming an argument but `held`, whose text the
/// catalog holds.
const MODULE: &str = "@locale en\n---\n\
    keys = {$alpha} {$bravo}\n\
    twice = .local $d = {1 :string} .local $e = {2 :string} {{{$d}{$e}{$x}}}\n\
    order = .local $f = {1 :string} .local $g = {$f :string} {{{$f}{$g}{$x}}}\n\
    option = .local $h = {1 :string p=1 q=2} {{{$h}{$x}}}\n\
    read = .local $i = {1 :string} .local $j = {2 :string o=$i} .local $k = {3 :string o=$j} \
    {{{$k}{$x}}}\n\
    select = .input {$sel :string} .match $sel x {{a}} * {{b}}\n\
    held = {#strong}a{/strong}b\n";

/// `catalog` with the one occurrence of `from` replaced by `to`, of its length.
fn replaced(catalog: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
    let at: Vec<usize> = catalog
        .windows(from.len())
        .enumerate()
        .filter(|(_, window)| *window == from)
        .map(|(at, _)| at)
        .collect();
    assert_eq!(at.len(), 1, "one occurrence of {from:?}");
    let mut changed = catalog.to_vec();
    changed[at[0]..at[0] + to.len()].copy_from_slice(to);
    changed
}

#[test]
fn each_message_shape_rule_refuses_its_fixture() {
    let context = Context::new().module(MODULE).expect("the module loads");
    let catalog = context.compile(&[]).expect("the context compiles");
    assert_eq!(
        Context::verify(&catalog, Functions::new()),
        Ok(()),
        "the honest catalog"
    );
    let message = |rule| CatalogError::Undecoded {
        part: Part::Message,
        rule,
    };
    let held = |rule| CatalogError::Undecoded {
        part: Part::Held,
        rule,
    };
    let rows: [(&[u8], &[u8], CatalogError, &str); 12] = [
        (
            b"\x0calpha bravo ",
            b"\x0calpha alpha ",
            message(Undecoded::Value),
            "an argument key given twice",
        ),
        (
            b"\x0calpha bravo ",
            b"\x0calpha  ravo ",
            message(Undecoded::Value),
            "an empty argument key",
        ),
        (
            b"\x01e\x01\x012",
            b"\x01d\x01\x012",
            message(Undecoded::Value),
            "a variable declared twice",
        ),
        (
            b"\x01g\x03\x00",
            b"\x01g\x03\x01",
            message(Undecoded::Order),
            "an operand that names its own call or one declared after it",
        ),
        (
            b"\x01q\x00\x012",
            b"\x01p\x00\x012",
            message(Undecoded::Value),
            "an option named twice in a call",
        ),
        (
            b"\x02\x01i\x01j",
            b"\x02\x01i\x01i",
            message(Undecoded::Value),
            "a variable read twice",
        ),
        (
            b"\x02\x01i\x01j",
            b"\x02\x01i\x01z",
            message(Undecoded::Value),
            "a variable read that no call declares",
        ),
        (
            b"\x02\x01i\x01j",
            b"\x02\x01k\x01j",
            message(Undecoded::Value),
            "a variable an option names that the variables read lack",
        ),
        (
            b"\x02\x01i\x01j",
            b"\x02\x01j\x01i",
            message(Undecoded::Order),
            "a variable read before one its chain's options name",
        ),
        (
            b"\x01\x01\x03sel",
            b"\x01\x01\x03zzz",
            message(Undecoded::Value),
            "a selector of a variable no call declares",
        ),
        (
            b"\x02\x01a\x01\x01b\x00",
            b"\x02\x00\x01\x02ab\x00",
            held(Undecoded::Value),
            "an empty span of a held text",
        ),
        (
            b"\x02\x01a\x01\x01b\x00",
            b"\x02\x01a\x01\x01b\x01",
            held(Undecoded::Value),
            "two adjacent spans of a held text with the same styles",
        ),
    ];
    for (from, to, want, rule) in rows {
        let broken = replaced(&catalog, from, to);
        assert_eq!(
            Context::verify(&broken, Functions::new()),
            Err(want),
            "{rule}"
        );
    }
}

/// The schemas of the format fixtures: `pair`, and `other`, whose values a format also reads.
const SCHEMAS: &str = "---\n[schemas.pair]\nread = {n:*}\n\n[schemas.other]\nread = {m:*}\n";

#[test]
fn each_format_shape_rule_refuses_its_fixture() {
    let schemas = siros_syntax::Schemas::new()
        .source(SCHEMAS)
        .expect("the schemas load");
    let context = Context::builder()
        .schemas(schemas)
        .build()
        .module("@locale en\n---\n[formats.f]\nof = pair\nreads = other\nmessage = {$n}\n")
        .expect("the module loads");
    let catalog = context.compile(&[]).expect("the context compiles");
    assert_eq!(
        Context::verify(&catalog, Functions::new()),
        Ok(()),
        "the honest catalog"
    );
    let format = |rule| CatalogError::Undecoded {
        part: Part::Format,
        rule,
    };
    // The format's body begins with its schema `pair` (0), the other schema it reads, `other`
    // (1, a little-endian `u16`), and its rules, 12 bytes.
    let rows: [(&[u8], CatalogError, &str); 2] = [
        (
            b"\x00\x02\x00\x00\x0c",
            format(Undecoded::Value),
            "other bytes than the writer writes of the format they give",
        ),
        (
            b"\x00\x02\x05\x00\x0c",
            format(Undecoded::Number),
            "a schema number past the schemas",
        ),
    ];
    for (to, want, rule) in rows {
        let broken = replaced(&catalog, b"\x00\x02\x01\x00\x0c", to);
        assert_eq!(
            Context::verify(&broken, Functions::new()),
            Err(want),
            "{rule}"
        );
    }
}
