//! RFC 8949 §5.6.1's distinct keys at every depth, through both readers, the byte range of each
//! written part (RFC 8949 §3), RFC 9052's COSE_Sign1 rules and COSE_Encrypt's bucket check, RFC
//! 8949 §6's conversions between
//! JSON and CBOR over export_formats.py's `json_value` grammar, and RFC 8949 §4.2.1's
//! deterministic encoding.

use siros_openid4vp::cbor::cose::coset::{self, AsCborValue as _};
use siros_openid4vp::cbor::cose::{
    Bucket, CoseShape, Label, LayoutRule, ParameterRule, Sign1Fault, read_encrypt, read_sign1,
};
use siros_openid4vp::cbor::{
    CborError, Content, MAX_DEPTH, Value, Written, decode, decode_definite, encode,
    encode_deterministic, of_json, to_json,
};
use siros_openid4vp::json::Node;
use siros_testkit::alloc::measured;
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
    let cases: [Fixture<'_>; 22] = [
        ("one key", "a1616101", None),
        ("a key twice", "a2616101616102", Some(repeated)),
        ("different heads for 1", "a20102180103", Some(repeated)),
        (
            "separated text keys",
            "a361610261620378016104",
            Some(repeated),
        ),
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

/// RFC 8949 §4.2.1 requires the shortest heads for the strict reader. The general
/// reader must preserve non-preferred mdoc bytes (ISO/IEC 18013-5:2021 §8.1).
#[test]
fn strict_heads_preserve_unordered_maps() {
    for (hex, offset) in [
        ("1801", 0),
        ("3800", 0),
        ("1900ff", 0),
        ("1a0000ffff", 0),
        ("1b00000000ffffffff", 0),
        ("580100", 0),
        ("780161", 0),
        ("980100", 0),
        ("b800", 0),
        ("81d80100", 1),
    ] {
        let bytes = unhex(hex);
        assert!(
            matches!(
                decode_definite(&bytes, MAX_DEPTH),
                Err(CborError::Malformed { at }) if at == offset
            ),
            "{hex}"
        );
        assert_eq!(Written::read(&bytes).unwrap().encoding(), bytes);
    }
    for hex in [
        "1818",
        "190100",
        "1a00010000",
        "1b0000000100000000",
        "a201020003",
    ] {
        let bytes = unhex(hex);
        let item = decode_definite(&bytes, MAX_DEPTH).unwrap();
        assert_eq!(encode(&item).unwrap(), bytes);
    }
    assert!(matches!(
        decode_definite(&unhex("f814"), MAX_DEPTH),
        Err(CborError::Malformed { at: 0 })
    ));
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

/// The refusal a COSE_Sign1 fixture expects.
#[derive(Debug)]
enum Refused {
    Layout(LayoutRule),
    RepeatedProtectedKey,
    Label(Bucket),
    BothBuckets(Label),
    Parameter(Bucket, i64, ParameterRule),
    Critical(Label),
    IvAndPartialIv,
}

impl Refused {
    fn matches(&self, fault: &Sign1Fault) -> bool {
        match (self, fault) {
            (Self::Layout(want), Sign1Fault::Layout { rule }) => want == rule,
            (Self::RepeatedProtectedKey, Sign1Fault::Protected(CborError::RepeatedKey(_)))
            | (Self::IvAndPartialIv, Sign1Fault::IvAndPartialIv) => true,
            (Self::Label(want), Sign1Fault::Label { bucket }) => want == bucket,
            (Self::BothBuckets(want), Sign1Fault::BothBuckets { label })
            | (Self::Critical(want), Sign1Fault::Critical { label }) => want == label,
            (
                Self::Parameter(want, wanted, broken),
                Sign1Fault::Parameter {
                    bucket,
                    label,
                    rule,
                },
            ) => (want, wanted, broken) == (bucket, label, rule),
            _ => false,
        }
    }
}

/// One COSE_Sign1 per rule of RFC 9052 §3, §3.1 and §4.2, and of RFC 8152 §3.1 and §4.1 for the
/// counter signature. The admitted rows hold headers that RFC 9052 admits and coset 0.4.2
/// refuses.
#[test]
fn each_cose_sign1_rule_refuses_its_fixture() {
    use Bucket::{Protected, Unprotected};
    use Refused::{Layout, Parameter};
    let int = |n: i128| Value::Integer(n.try_into().unwrap());
    let pair = |label: i128, value: Value| (int(label), value);
    let bstr = |bytes: &[u8]| Value::Bytes(bytes.to_vec());
    let text = |text: &str| Value::Text(text.to_owned());
    let array = |items: Vec<Value>| Value::Array(items);
    let map = |pairs: Vec<(Value, Value)>| Value::Map(pairs);
    let sign1 = |protected: Value, unprotected: Value| {
        array(vec![protected, unprotected, bstr(b"p"), bstr(b"s")])
    };
    let serialized = |pairs: Vec<(Value, Value)>| Value::Bytes(encode(&map(pairs)).unwrap());
    let with = |protected: Vec<(Value, Value)>, unprotected: Vec<(Value, Value)>| {
        let mut both = vec![pair(1, int(-7))];
        both.extend(protected);
        sign1(serialized(both), map(unprotected))
    };
    let unprotected = |pairs: Vec<(Value, Value)>| with(Vec::new(), pairs);
    // `crit` naming `label`, with the parameter `label` beside it.
    let critical = |label: i128| {
        with(
            vec![pair(2, array(vec![int(label)])), pair(label, bstr(b""))],
            Vec::new(),
        )
    };
    let rows: [(&str, Value, Refused); 22] = [
        (
            "tag 18",
            Value::Tag(18, Box::new(unprotected(Vec::new()))),
            Layout(LayoutRule::Sign1),
        ),
        (
            "three items",
            array(vec![bstr(b""), map(Vec::new()), bstr(b"")]),
            Layout(LayoutRule::Sign1),
        ),
        (
            "a protected map",
            sign1(map(Vec::new()), map(Vec::new())),
            Layout(LayoutRule::ProtectedBucket),
        ),
        (
            "an unprotected bstr",
            sign1(bstr(b""), bstr(b"")),
            Layout(LayoutRule::UnprotectedBucket),
        ),
        (
            "a text payload",
            array(vec![bstr(b""), map(Vec::new()), text("p"), bstr(b"")]),
            Layout(LayoutRule::Payload),
        ),
        (
            "a text signature",
            array(vec![bstr(b""), map(Vec::new()), Value::Null, text("s")]),
            Layout(LayoutRule::Signature),
        ),
        (
            "protected bytes of an array",
            sign1(Value::Bytes(unhex("80")), map(Vec::new())),
            Layout(LayoutRule::ProtectedMap),
        ),
        (
            "a protected label twice: the decoder refuses it",
            sign1(Value::Bytes(unhex("a201260126")), map(Vec::new())),
            Refused::RepeatedProtectedKey,
        ),
        (
            "a float key",
            unprotected(vec![(Value::Float(1.0), bstr(b""))]),
            Refused::Label(Unprotected),
        ),
        (
            "alg in both buckets",
            unprotected(vec![pair(1, int(-7))]),
            Refused::BothBuckets(Label::Int(1)),
        ),
        (
            "alg -65536, outside the registry and its private range",
            sign1(serialized(vec![pair(1, int(-65536))]), map(Vec::new())),
            Parameter(Protected, 1, ParameterRule::Algorithm),
        ),
        (
            "crit in the unprotected bucket",
            unprotected(vec![pair(2, array(vec![int(1)]))]),
            Parameter(Unprotected, 2, ParameterRule::CritBucket),
        ),
        (
            "an empty crit",
            with(vec![pair(2, array(Vec::new()))], Vec::new()),
            Parameter(Protected, 2, ParameterRule::CritArray),
        ),
        (
            "crit of 100, a label the registry leaves unassigned",
            critical(100),
            Parameter(Protected, 2, ParameterRule::CritLabel),
        ),
        (
            "crit of -1, which the protected bucket lacks",
            with(vec![pair(2, array(vec![int(-1)]))], Vec::new()),
            Refused::Critical(Label::Int(-1)),
        ),
        (
            "content type -1",
            unprotected(vec![pair(3, int(-1))]),
            Parameter(Unprotected, 3, ParameterRule::ContentFormat),
        ),
        (
            "content type without a slash",
            unprotected(vec![pair(3, text("cbor"))]),
            Parameter(Unprotected, 3, ParameterRule::MediaType),
        ),
        (
            "an integer kid",
            unprotected(vec![pair(4, int(1))]),
            Parameter(Unprotected, 4, ParameterRule::Bstr),
        ),
        (
            "IV and Partial IV in one layer, apart in its buckets",
            with(vec![pair(5, bstr(b"i"))], vec![pair(6, bstr(b"i"))]),
            Refused::IvAndPartialIv,
        ),
        (
            "a text counter signature",
            unprotected(vec![pair(7, text("x"))]),
            Parameter(Unprotected, 7, ParameterRule::CounterSignatureArray),
        ),
        (
            "a counter signature of two items",
            unprotected(vec![pair(7, array(vec![bstr(b""), map(Vec::new())]))]),
            Layout(LayoutRule::CounterSignatureParts),
        ),
        (
            "crit in a counter signature's unprotected bucket",
            unprotected(vec![pair(
                7,
                array(vec![
                    bstr(b""),
                    map(vec![pair(2, array(vec![int(1)]))]),
                    bstr(b"s"),
                ]),
            )]),
            Parameter(Unprotected, 2, ParameterRule::CritBucket),
        ),
    ];
    for (name, value, expected) in rows {
        match read_sign1(value) {
            Err(fault) if expected.matches(&fault) => {}
            other => panic!("{name}: {other:?}, want {expected:?}"),
        }
    }
    let empty_kid = map(vec![pair(4, bstr(b""))]);
    let admitted = [
        ("an empty kid", unprotected(vec![pair(4, bstr(b""))])),
        (
            "an empty protected kid",
            with(vec![pair(4, bstr(b""))], Vec::new()),
        ),
        ("an empty IV", unprotected(vec![pair(5, bstr(b""))])),
        (
            "the label -2^64",
            unprotected(vec![pair(-(1 << 64), bstr(b""))]),
        ),
        (
            "a counter signature with an empty kid",
            unprotected(vec![pair(7, array(vec![bstr(b""), empty_kid, bstr(b"s")]))]),
        ),
        // RFC 8152 §16.2 delegates -1 to -65536 and keeps the labels below for private use.
        ("crit of -1, a delegated label", critical(-1)),
        ("crit of -2^64, outside i64", critical(-(1 << 64))),
    ];
    for (name, value) in admitted {
        assert!(
            coset::CoseSign1::from_cbor_value(value.clone()).is_err(),
            "{name}"
        );
        assert!(read_sign1(value).is_ok(), "{name}");
    }
    // An empty protected bucket, and alg in the unprotected one.
    assert!(read_sign1(sign1(bstr(b""), map(vec![pair(1, int(-7))]))).is_ok());
}

#[global_allocator]
static A: siros_testkit::alloc::Counting = siros_testkit::alloc::Counting::new();

/// RFC 8949 §10 has a decoder bound nesting. A counter signature's protected bucket is a byte
/// string the reader decodes, so 300 counter signatures, each in the protected bucket of the one
/// before, nest 600 levels across the decodes. The reader refuses them at its bound. At most
/// `levels / 2` buckets decode, each copying less than the input, so the reading asks for less
/// than `levels` times the input's bytes.
#[test]
fn nested_counter_signatures_share_one_depth_bound() {
    let int = |n: i64| Value::Integer(n.into());
    let counter = |protected: Vec<u8>| {
        Value::Array(vec![
            Value::Bytes(protected),
            Value::Map(Vec::new()),
            Value::Bytes(Vec::new()),
        ])
    };
    let mut protected = Vec::new();
    for _ in 0..299 {
        protected = encode(&Value::Map(vec![(int(7), counter(protected))])).unwrap();
    }
    let protected = encode(&Value::Map(vec![
        (int(1), int(-7)),
        (int(7), counter(protected)),
    ]))
    .unwrap();
    let input = protected.len();
    let sign1 = Value::Array(vec![
        Value::Bytes(protected),
        Value::Map(Vec::new()),
        Value::Bytes(b"p".to_vec()),
        Value::Bytes(b"s".to_vec()),
    ]);
    let (read, heap) = measured(|| read_sign1(sign1));
    let bytes = heap.bytes;
    let Err(Sign1Fault::Protected(CborError::Depth { levels })) = read else {
        panic!("{read:?}");
    };
    assert!(bytes < levels * input, "{bytes} bytes for {input}");
}

/// RFC 9052 §3: "Applications SHOULD verify that the same label does not occur in both the
/// protected and unprotected header parameters." `read_encrypt` refuses a COSE_Encrypt whose
/// label 1 sits in both buckets. Its protected bucket holds two labels, so the label's search among
/// them decides.
#[test]
fn a_cose_encrypt_label_in_both_buckets_is_refused() {
    let int = |n: i64| Value::Integer(n.into());
    // alg A256GCM (RFC 9053 §4.1) and a kid, then an IV and alg again.
    let protected = encode(&Value::Map(vec![
        (int(1), int(3)),
        (int(4), Value::Bytes(b"k".to_vec())),
    ]))
    .unwrap();
    let encrypt = Value::Array(vec![
        Value::Bytes(protected),
        Value::Map(vec![(int(5), Value::Bytes(vec![0; 12])), (int(1), int(3))]),
        Value::Null,
        Value::Array(Vec::new()),
    ]);
    let read = read_encrypt(encrypt);
    assert!(
        matches!(&read, Err(CoseShape::BothBuckets(label)) if *label == int(1)),
        "{read:?}"
    );
}

/// RFC 9052 §1.5 makes a header label an `int` or a `tstr`. A COSE_Encrypt whose protected bucket
/// holds 4,097 labels, each a map nested 29 levels, is refused before two labels are compared, and
/// the check asks for no heap beyond the bucket's decoding. A check that writes each label's
/// encoding asks for 161.6 bytes more per byte of the bucket.
#[test]
fn a_header_key_that_is_no_label_is_refused_before_labels_compare() {
    let int = |n: i64| Value::Integer(n.into());
    let label = |i: i64| {
        (0..28).fold(Value::Map(vec![(int(i), int(0))]), |inner, _| {
            Value::Map(vec![(inner, int(0))])
        })
    };
    let bucket = encode(&Value::Map((0..4097).map(|i| (label(i), int(0))).collect())).unwrap();
    let (decoded, decoding) = measured(|| decode(&bucket).map(drop));
    assert!(decoded.is_ok(), "{decoded:?}");
    let encrypt = Value::Array(vec![
        Value::Bytes(bucket),
        Value::Map(Vec::new()),
        Value::Null,
        Value::Array(Vec::new()),
    ]);
    let (read, reading) = measured(|| read_encrypt(encrypt).map(drop));
    assert!(matches!(read, Err(CoseShape::Layout { .. })), "{read:?}");
    assert!(
        reading.bytes <= decoding.bytes,
        "{} bytes, {} to decode",
        reading.bytes,
        decoding.bytes
    );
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
