//! RFC 8949 §5.6.1's distinct keys at every depth, through both readers, the byte range of each
//! written part (RFC 8949 §3), RFC 9052 §3's header buckets, RFC 8949 §6's conversions between
//! JSON and CBOR over export_formats.py's `json_value` grammar, and RFC 8949 §4.2.1's
//! deterministic encoding.

use siros_openid4vp::cbor::cose::{CoseShape, coset, read_sign1};
use siros_openid4vp::cbor::{
    CborError, Content, MAX_DEPTH, Value, Written, decode, encode, encode_deterministic, of_json,
    to_json,
};
use siros_openid4vp::json::Node;
use siros_testkit::reading::model_value;

fn unhex(text: &str) -> Vec<u8> {
    let digits: Vec<u8> = text.bytes().filter(u8::is_ascii_hexdigit).collect();
    digits
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn embedded(bytes: Vec<u8>) -> Value {
    Value::Tag(24, Box::new(Value::Bytes(bytes)))
}

#[test]
fn a_key_twice_is_refused_at_every_depth() {
    let repeated = |e: &CborError| matches!(e, CborError::RepeatedKey(_));
    let deep = format!("{}00", "81".repeat(300));
    let keyed = format!("{}00{}", "a1".repeat(MAX_DEPTH), "00".repeat(MAX_DEPTH));
    // (name, CBOR, the refusal expected, if any).
    type Fixture<'a> = (&'a str, &'a str, Option<fn(&CborError) -> bool>);
    let cases: [Fixture<'_>; 20] = [
        ("one key", "a1616101", None),
        ("a key twice", "a2616101616102", Some(repeated)),
        (
            "twice one level down",
            "a16161a2616201616202",
            Some(repeated),
        ),
        ("twice inside an array", "81a201000100", Some(repeated)),
        ("twice inside a tag", "c1a201000100", Some(repeated)),
        (
            "twice inside an indefinite map",
            "bf616101616102ff",
            Some(repeated),
        ),
        ("1 and 1.0 are distinct", "a20100f93c0000", None),
        (
            "0.0 and -0.0 are one key",
            "a2f9000000f9800000",
            Some(repeated),
        ),
        ("text and bytes are distinct", "a2616100416100", None),
        ("equal map keys", "a2a1010200a1010201", Some(repeated)),
        ("equal array keys", "a28201020082010201", Some(repeated)),
        (
            "a tagged key and its content are distinct",
            "a2c101000100",
            None,
        ),
        (
            "a bignum and its integer are distinct",
            "a20101c2410102",
            None,
        ),
        (
            "undefined has no value",
            "a2f601f702",
            Some(|e| matches!(e, CborError::Simple { value: 23 })),
        ),
        ("32 maps nested in keys", keyed.as_str(), None),
        ("a repeat inside a key", "a1a2010001000a", Some(repeated)),
        (
            "a byte after the item",
            "a161610100",
            Some(|e| matches!(e, CborError::Trailing { bytes: 1 })),
        ),
        (
            "a cut item",
            "a2616101",
            Some(|e| matches!(e, CborError::Truncated)),
        ),
        ("indefinite text", "7f61616162ff", None),
        (
            "300 nested arrays",
            deep.as_str(),
            Some(|e| matches!(e, CborError::Depth { levels: MAX_DEPTH })),
        ),
    ];
    // `Written::read` reads as `decode` does.
    for (name, text, refused) in cases {
        let bytes = unhex(text);
        let result = decode(&bytes);
        let written = Written::read(&bytes);
        match (refused, &result, &written) {
            (None, Ok(value), Ok(written)) if written.to_value() == *value => {}
            (Some(expected), Err(error), Err(again)) if expected(error) && expected(again) => {}
            _ => panic!("{name}: {result:?}, {written:?}"),
        }
    }
    // An embedded item is a byte string to the outer reading; its own reading refuses the repeat.
    let inner = unhex("a2616101616102");
    let outer = encode(&embedded(inner.clone())).unwrap();
    assert!(decode(&outer).is_ok());
    assert!(matches!(decode(&inner), Err(CborError::RepeatedKey(_))));
}

/// A step from a written item to one of its parts.
#[derive(Debug, Clone, Copy)]
enum Step {
    /// An array's item.
    Item(usize),
    /// A map pair's key.
    Key(usize),
    /// A map pair's value.
    Value(usize),
    /// A tag's content.
    Inner,
}

/// Each part's encoding is the byte range its head starts and its content, or its break, ends
/// (RFC 8949 §3, §3.2.1, §3.2.3, §3.4). The ranges are worked out by hand.
#[test]
fn each_part_spans_its_bytes_as_written() {
    use Step::{Inner, Item, Key, Value as Val};
    // (name, CBOR, [(path, start, end)]).
    type Row<'a> = (&'a str, &'a str, &'a [(&'a [Step], usize, usize)]);
    let rows: [Row<'_>; 5] = [
        (
            "an indefinite array in an indefinite array",
            "9f 9f 01 ff 02 ff",
            &[
                (&[], 0, 6),
                (&[Item(0)], 1, 4),
                (&[Item(0), Item(0)], 2, 3),
                (&[Item(1)], 4, 5),
            ],
        ),
        (
            "an indefinite array in an indefinite map",
            "bf 61 61 9f 01 ff ff",
            &[
                (&[], 0, 7),
                (&[Key(0)], 1, 3),
                (&[Val(0)], 3, 6),
                (&[Val(0), Item(0)], 4, 5),
            ],
        ),
        (
            "tag 1 inside tag 55799, a uint with a five-byte head inside both",
            "d9 d9 f7 c1 1a 00 00 00 01",
            &[(&[], 0, 9), (&[Inner], 3, 9), (&[Inner, Inner], 4, 9)],
        ),
        (
            "long length heads inside an indefinite array",
            "9f 59 00 02 aa bb 78 01 61 ff",
            &[(&[], 0, 10), (&[Item(0)], 1, 6), (&[Item(1)], 6, 9)],
        ),
        (
            "an indefinite byte string of long chunk heads, then an item",
            "82 5f 58 01 aa 59 00 01 bb ff 00",
            &[(&[], 0, 11), (&[Item(0)], 1, 10), (&[Item(1)], 10, 11)],
        ),
    ];
    for (name, text, spans) in rows {
        let bytes = unhex(text);
        let written = Written::read(&bytes).unwrap_or_else(|e| panic!("{name}: {e}"));
        for (path, start, end) in spans {
            let mut part = &written;
            for step in *path {
                part = match (step, part.content()) {
                    (Item(k), Content::Array(items)) => &items[*k],
                    (Key(k), Content::Map(pairs)) => &pairs[*k].0,
                    (Val(k), Content::Map(pairs)) => &pairs[*k].1,
                    (Inner, Content::Tag(_, inner)) => inner,
                    _ => panic!("{name}: no part at {path:?}"),
                };
            }
            let encoding = part.encoding();
            let at = encoding.as_ptr() as usize - bytes.as_ptr() as usize;
            assert_eq!((at, at + encoding.len()), (*start, *end), "{name} {path:?}");
        }
    }
}

#[test]
fn a_bignum_keeps_its_tag() {
    // RFC 8949 §3.4.3: 2(h'01') is 1 and 3(h'00') is -1; §6.1 writes them as base64url text.
    for (text, json) in [("c24101", r#""AQ""#), ("c34100", r#""~AA""#)] {
        let bytes = unhex(text);
        let item = decode(&bytes).unwrap();
        assert!(
            matches!(&item, Value::Tag(2 | 3, inner) if inner.is_bytes()),
            "{text}"
        );
        assert_eq!(encode(&item).unwrap(), bytes, "{text}");
        assert_eq!(
            to_json(&item).unwrap(),
            Node::parse(json).unwrap(),
            "{text}"
        );
    }
}

#[test]
fn a_cose_label_sits_in_one_bucket_once() {
    let alg = |value: i64| (Value::Integer(1.into()), Value::Integer(value.into()));
    let kid = |byte: u8| (Value::Integer(4.into()), Value::Bytes(vec![byte]));
    let sign1 = |protected: Vec<(Value, Value)>, unprotected: Vec<(Value, Value)>| {
        Value::Array(vec![
            Value::Bytes(if protected.is_empty() {
                Vec::new()
            } else {
                encode(&Value::Map(protected)).unwrap()
            }),
            Value::Map(unprotected),
            Value::Bytes(b"payload".to_vec()),
            Value::Bytes(b"signature".to_vec()),
        ])
    };
    // A label in both buckets (RFC 9052 §3).
    let both = sign1(vec![alg(-7)], vec![alg(-7)]);
    assert!(matches!(read_sign1(both), Err(CoseShape::BothBuckets(_))));
    // A label twice in the unprotected bucket.
    let twice = sign1(vec![alg(-7)], vec![kid(1), kid(2)]);
    assert!(matches!(
        read_sign1(twice),
        Err(CoseShape::Cose(coset::CoseError::DuplicateMapKey))
    ));
    // A label twice in the protected bucket's bytes: the decoder refuses it first.
    let twice = Value::Array(vec![
        Value::Bytes(unhex("a201260126")),
        Value::Map(vec![]),
        Value::Null,
        Value::Bytes(vec![]),
    ]);
    assert!(matches!(
        read_sign1(twice),
        Err(CoseShape::Protected(CborError::RepeatedKey(_)))
    ));
    // Disjoint buckets, and an empty protected bucket, read.
    assert!(read_sign1(sign1(vec![alg(-7)], vec![kid(1)])).is_ok());
    assert!(read_sign1(sign1(vec![], vec![alg(-7)])).is_ok());
}

/// A linear congruential draw in `0..n`.
fn draw(seed: &mut u64, n: usize) -> usize {
    *seed = seed
        .wrapping_mul(6_364_136_223_846_793_005)
        .wrapping_add(1_442_695_040_888_963_407);
    usize::try_from((*seed >> 33) % n as u64).unwrap()
}

/// export_formats.py's `json_value`, seeded: its scalars, arrays and objects to depth 2.
fn json_value(seed: &mut u64, depth: u32) -> String {
    let texts = [
        r#""plain""#,
        r#""Grüße""#,
        r#""a\"quote'""#,
        r#""back\\slash""#,
        r#""tab\there""#,
        r#""line\nbreak""#,
        "\"\u{202e}\"",
        "\"😀\"",
        r#""""#,
        r#""\u007f\u0001""#,
    ];
    let doubles = ["0.5", "-1.25", "1e+16", "1e-05", "3.0", "49.99"];
    if depth > 2 || draw(seed, 2) == 0 {
        return match draw(seed, 6) {
            0 => texts[draw(seed, texts.len())].to_owned(),
            1 => (i64::try_from(draw(seed, 1 << 41)).unwrap() - (1 << 40)).to_string(),
            2 => doubles[draw(seed, doubles.len())].to_owned(),
            3 => "true".into(),
            4 => "false".into(),
            _ => "null".into(),
        };
    }
    if draw(seed, 2) == 0 {
        let items: Vec<String> = (0..draw(seed, 4))
            .map(|_| json_value(seed, depth + 1))
            .collect();
        return format!("[{}]", items.join(","));
    }
    let mut names = vec!["a", "b", "c", "type", "value", "ü"];
    let mut members = Vec::new();
    for _ in 0..draw(seed, 4) {
        let name = names.remove(draw(seed, names.len()));
        members.push(format!("\"{name}\":{}", json_value(seed, depth + 1)));
    }
    format!("{{{}}}", members.join(","))
}

#[test]
fn json_converts_to_cbor_and_back() {
    let mut seed = 7u64;
    for _ in 0..10_000 {
        let text = json_value(&mut seed, 0);
        let node = Node::parse(&text).unwrap();
        let item = of_json(&node).unwrap();
        assert_eq!(decode(&encode(&item).unwrap()).unwrap(), item, "{text}");
        // The reading writes the item as the model's Python writes the JSON.
        assert_eq!(
            model_value(&item).unwrap().json_compact().to_string(),
            node.json_compact().to_string(),
            "{text}"
        );
        assert_eq!(to_json(&item).unwrap(), node, "{text}");
    }
}

/// RFC 8949 §4.2.1's example key order (10, 100, -1, "z", "aa", [100], [-1], false), given
/// scrambled, and Appendix A's shortest float for 1.5.
#[test]
fn the_deterministic_encoding_is_rfc_8949_s4_2_1() {
    let int = |n: i64| Value::Integer(n.into());
    let keys = [
        Value::Bool(false),
        Value::Text("aa".into()),
        int(-1),
        Value::Array(vec![int(-1)]),
        int(100),
        Value::Text("z".into()),
        Value::Array(vec![int(100)]),
        int(10),
    ];
    let map = Value::Map(keys.into_iter().map(|key| (key, int(0))).collect());
    assert_eq!(
        encode_deterministic(&map).unwrap(),
        unhex("a8 0a00 186400 2000 617a00 62616100 81186400 812000 f400")
    );
    assert_eq!(
        encode_deterministic(&Value::Float(1.5)).unwrap(),
        unhex("f93e00")
    );
}
