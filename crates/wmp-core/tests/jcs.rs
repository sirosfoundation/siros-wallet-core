//! `jcs::canonical_bytes` against the examples of RFC 8785 itself.

use serde::ser::{Serialize, SerializeMap, Serializer};
use wmp_core::jcs::canonical_bytes;

/// RFC 8785 §3.2.3: the sorting test data, and the order of its values
/// after the sort. The property names sort by UTF-16 code units, so the
/// emoji (a surrogate pair from U+D83D) precedes U+FB33. U+000D keeps its
/// short escape, and every other name stays raw (§3.2.2.2).
#[test]
fn object_properties_sort_by_utf16_code_units() {
    let input: serde_json::Value = serde_json::from_str(
        r#"{
            "€": "Euro Sign",
            "\r": "Carriage Return",
            "דּ": "Hebrew Letter Dalet With Dagesh",
            "1": "One",
            "😀": "Emoji: Grinning Face",
            "\u0080": "Control",
            "ö": "Latin Small Letter O With Diaeresis"
        }"#,
    )
    .expect("the RFC's test data");
    let expected = concat!(
        r#"{"\r":"Carriage Return","#,
        r#""1":"One","#,
        "\"\u{80}\":\"Control\",",
        "\"\u{f6}\":\"Latin Small Letter O With Diaeresis\",",
        "\"\u{20ac}\":\"Euro Sign\",",
        "\"\u{1f600}\":\"Emoji: Grinning Face\",",
        "\"\u{fb33}\":\"Hebrew Letter Dalet With Dagesh\"}",
    );
    let canonical = canonical_bytes(&input).expect("the canonical form");
    assert_eq!(String::from_utf8(canonical).expect("UTF-8"), expected);
}

/// RFC 8785 Appendix B, Table 1: each IEEE 754 double and its JSON form.
/// NaN and Infinity have none (§3.2.2.3), so the form refuses them.
#[test]
fn numbers_serialize_as_appendix_b_lists() {
    let table: [(u64, Option<&str>); 26] = [
        (0x0000000000000000, Some("0")),
        (0x8000000000000000, Some("0")),
        (0x0000000000000001, Some("5e-324")),
        (0x8000000000000001, Some("-5e-324")),
        (0x7fefffffffffffff, Some("1.7976931348623157e+308")),
        (0xffefffffffffffff, Some("-1.7976931348623157e+308")),
        (0x4340000000000000, Some("9007199254740992")),
        (0xc340000000000000, Some("-9007199254740992")),
        (0x4430000000000000, Some("295147905179352830000")),
        (0x7fffffffffffffff, None),
        (0x7ff0000000000000, None),
        (0x44b52d02c7e14af5, Some("9.999999999999997e+22")),
        (0x44b52d02c7e14af6, Some("1e+23")),
        (0x44b52d02c7e14af7, Some("1.0000000000000001e+23")),
        (0x444b1ae4d6e2ef4e, Some("999999999999999700000")),
        (0x444b1ae4d6e2ef4f, Some("999999999999999900000")),
        (0x444b1ae4d6e2ef50, Some("1e+21")),
        (0x3eb0c6f7a0b5ed8c, Some("9.999999999999997e-7")),
        (0x3eb0c6f7a0b5ed8d, Some("0.000001")),
        (0x41b3de4355555553, Some("333333333.3333332")),
        (0x41b3de4355555554, Some("333333333.33333325")),
        (0x41b3de4355555555, Some("333333333.3333333")),
        (0x41b3de4355555556, Some("333333333.3333334")),
        (0x41b3de4355555557, Some("333333333.33333343")),
        (0xbecbf647612f3696, Some("-0.0000033333333333333333")),
        (0x43143ff3c1cb0959, Some("1424953923781206.2")),
    ];
    for (bits, expected) in table {
        let form = canonical_bytes(&f64::from_bits(bits))
            .ok()
            .map(|bytes| String::from_utf8(bytes).expect("UTF-8"));
        assert_eq!(form.as_deref(), expected, "{bits:016x}");
    }
}

/// A map that writes the key `a` twice.
struct DuplicateKey;

impl Serialize for DuplicateKey {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(2))?;
        map.serialize_entry("a", &1)?;
        map.serialize_entry("a", &2)?;
        map.end()
    }
}

/// The form refuses a duplicate key (wmp-core §5.4), and an integer that
/// a double does not hold exactly (RFC 8785 §3.2.2.3).
#[test]
fn the_form_refuses_what_has_no_canonical_form() {
    assert!(canonical_bytes(&DuplicateKey).is_err(), "a duplicate key");
    assert!(
        canonical_bytes(&((1_u64 << 53) + 1)).is_err(),
        "2^53 + 1 has no double"
    );
}
