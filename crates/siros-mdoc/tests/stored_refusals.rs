//! One refusal per construction rule of `StoredMdoc::parse` (ISO/IEC 18013-5, 8.3.2.1.2.2 and
//! 9.1.2). The honest credential the fixtures edit is accepted: each fixture breaks only its rule.
//! The validity's known answers edit the same credential.

use base64::DecodeError;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest, Sha256};
use siros_mdoc::registration::{Registered, RegistrationError, Resolved};
use siros_mdoc::stored::{
    AlgorithmFault, CborError, CoseFault, Curve, DeviceKeyFault, DigestId, DocTypeFault,
    ElementIdentifier, EnvelopeFault, IssuerAuthFault, ItemFault, ItemMember,
    KeyAuthorizationsFault, MdocError, MemberFault, NameFault, NameSpace, NameSpacesFault,
    PayloadFault, StoredMdoc, ValidityFault, ValueDigestsFault,
};
use siros_openid4vp::cbor::cose::LayoutRule;
use siros_openid4vp::cbor::{self, Value};
use siros_openid4vp::claims::kit::{IssuedMetadata, MergeError};
use siros_openid4vp::json::Node;

const DOC_TYPE: &str = "org.example.doc.1";
const NAME_SPACE: &str = "org.example.1";
/// Authorized whole for `DeviceSigned`.
const SIGNED: &str = "org.example.signed.1";
/// Authorized for `tx_hash` alone.
const PARTLY: &str = "org.example.partly.1";

fn text(s: &str) -> Value {
    Value::Text(s.to_owned())
}

/// Puts the fixture's device key on the curve `crv` of key type `kty`, with `x` and `y` of the
/// curve's size (SEC 2 §2.4, §2.5; RFC 5639 §3; RFC 7748 §5; RFC 8032 §5.1.5, §5.2.5).
fn on_curve(parts: &mut Parts, kty: i64, crv: i64) {
    let size = match crv {
        1 | 4 | 6 | 256 => 32,
        257 => 40,
        2 | 258 => 48,
        5 => 56,
        7 => 57,
        259 => 64,
        3 => 66,
        other => panic!("crv {other} is no curve of Table 22"),
    };
    parts.device_key[0].1 = int(kty);
    parts.device_key[1].1 = int(crv);
    parts.device_key[2].1 = Value::Bytes(vec![0x01; size]);
    parts.device_key[3].1 = Value::Bytes(vec![0x02; size]);
}

fn int(n: i64) -> Value {
    Value::Integer(n.into())
}

fn map(entries: Vec<(&str, Value)>) -> Value {
    Value::Map(entries.into_iter().map(|(k, v)| (text(k), v)).collect())
}

fn tdate(t: &str) -> Value {
    Value::Tag(0, Box::new(text(t)))
}

fn encode(value: &Value) -> Vec<u8> {
    cbor::encode(value).unwrap()
}

fn item_bytes(item: &Value) -> Value {
    Value::Tag(24, Box::new(Value::Bytes(encode(item))))
}

fn item(digest_id: i64, identifier: &str, value: Value) -> Value {
    item_bytes(&map(vec![
        ("digestID", int(digest_id)),
        ("random", Value::Bytes(vec![0x11; 16])),
        ("elementIdentifier", text(identifier)),
        ("elementValue", value),
    ]))
}

/// The members of the honest credential's first `IssuerSignedItem`.
fn given_name() -> Vec<(Value, Value)> {
    vec![
        (text("digestID"), int(0)),
        (text("random"), Value::Bytes(vec![0x11; 16])),
        (text("elementIdentifier"), text("given_name")),
        (text("elementValue"), text("Ada")),
    ]
}

/// SHA-256 over the encoded `IssuerSignedItemBytes`, tag included (9.1.2.5).
fn digest(item: &Value) -> Value {
    Value::Bytes(Sha256::digest(encode(item)).to_vec())
}

/// An honest credential in parts, for the fixtures to edit.
struct Parts {
    items: Vec<Value>,
    digests: Vec<(Value, Value)>,
    digest_algorithm: &'static str,
    device_key: Vec<(Value, Value)>,
    key_authorizations: Value,
    validity: [&'static str; 3],
    protected: Value,
    unprotected: Value,
    payload: Option<Value>,
    detached: bool,
    signature: Value,
    /// The key of a member `IssuerSigned` holds beside its two, with a null value.
    extra_member: Option<Value>,
    document_doc_type: &'static str,
    documents: usize,
}

fn honest() -> Parts {
    let items = vec![
        item(0, "given_name", text("Ada")),
        item(1, "family_name", text("Lovelace")),
    ];
    let digests = items
        .iter()
        .zip(0..)
        .map(|(item, id)| (int(id), digest(item)))
        .collect();
    Parts {
        items,
        digests,
        digest_algorithm: "SHA-256",
        device_key: vec![
            (int(1), int(2)),
            (int(-1), int(1)),
            (int(-2), Value::Bytes(vec![0x01; 32])),
            (int(-3), Value::Bytes(vec![0x02; 32])),
        ],
        key_authorizations: map(vec![
            ("nameSpaces", Value::Array(vec![text(SIGNED)])),
            (
                "dataElements",
                Value::Map(vec![(text(PARTLY), Value::Array(vec![text("tx_hash")]))]),
            ),
        ]),
        validity: [
            "2026-01-01T00:00:00Z",
            "2026-01-01T00:00:00Z",
            "2027-01-01T00:00:00Z",
        ],
        protected: Value::Bytes(vec![0xa1, 0x01, 0x26]),
        unprotected: Value::Map(vec![(int(33), Value::Bytes(vec![0x30, 0x00]))]),
        payload: None,
        detached: false,
        signature: Value::Bytes(vec![0; 64]),
        extra_member: None,
        document_doc_type: DOC_TYPE,
        documents: 1,
    }
}

/// A `DeviceResponse` of `parts.documents` copies of the document, base64url.
fn assemble(parts: &Parts) -> String {
    let [signed, valid_from, valid_until] = parts.validity;
    let mso = map(vec![
        ("version", text("1.0")),
        ("digestAlgorithm", text(parts.digest_algorithm)),
        (
            "valueDigests",
            Value::Map(vec![(text(NAME_SPACE), Value::Map(parts.digests.clone()))]),
        ),
        (
            "deviceKeyInfo",
            map(vec![
                ("deviceKey", Value::Map(parts.device_key.clone())),
                ("keyAuthorizations", parts.key_authorizations.clone()),
            ]),
        ),
        ("docType", text(DOC_TYPE)),
        (
            "validityInfo",
            map(vec![
                ("signed", tdate(signed)),
                ("validFrom", tdate(valid_from)),
                ("validUntil", tdate(valid_until)),
            ]),
        ),
    ]);
    let payload = parts.payload.clone().unwrap_or_else(|| item_bytes(&mso));
    let issuer_auth = Value::Array(vec![
        parts.protected.clone(),
        parts.unprotected.clone(),
        if parts.detached {
            Value::Null
        } else {
            Value::Bytes(encode(&payload))
        },
        parts.signature.clone(),
    ]);
    let mut members = vec![
        (
            text("nameSpaces"),
            Value::Map(vec![(text(NAME_SPACE), Value::Array(parts.items.clone()))]),
        ),
        (text("issuerAuth"), issuer_auth),
    ];
    members.extend(parts.extra_member.clone().map(|key| (key, Value::Null)));
    let issuer_signed = Value::Map(members);
    let document = map(vec![
        ("docType", text(parts.document_doc_type)),
        ("issuerSigned", issuer_signed),
    ]);
    let response = map(vec![
        ("version", text("1.0")),
        ("documents", Value::Array(vec![document; parts.documents])),
        ("status", int(0)),
    ]);
    URL_SAFE_NO_PAD.encode(encode(&response))
}

fn read(data: &str) -> Result<(), MdocError> {
    StoredMdoc::parse(data).map(|_| ())
}

fn edited(edit: impl FnOnce(&mut Parts)) -> Result<(), MdocError> {
    let mut parts = honest();
    edit(&mut parts);
    read(&assemble(&parts))
}

#[test]
fn each_rule_refuses_its_fixture() {
    let cases: Vec<(&str, Result<(), MdocError>, MdocError)> = vec![
        (
            "encoding",
            read("not base64url!"),
            MdocError::Encoding(DecodeError::InvalidByte(3, b' ')),
        ),
        (
            "cbor",
            // Additional information 28 is reserved: no well-formed item (RFC 8949, 3).
            read(&URL_SAFE_NO_PAD.encode([0x1c])),
            MdocError::Cbor(CborError::Malformed),
        ),
        (
            "envelope",
            edited(|p| p.documents = 2),
            MdocError::Envelope(EnvelopeFault::Documents { count: 2 }),
        ),
        (
            "envelope_not_map",
            read(&URL_SAFE_NO_PAD.encode(encode(&map(vec![
                ("docType", text(DOC_TYPE)),
                ("issuerSigned", int(0)),
            ])))),
            MdocError::Envelope(EnvelopeFault::NotMap),
        ),
        (
            // ISO/IEC 18013-5:2021 §8.3.2.1.2.2 and the DIS's §10.3.3 key each member by a tstr.
            "envelope_key",
            edited(|p| p.extra_member = Some(int(1))),
            MdocError::Envelope(EnvelopeFault::Key),
        ),
        (
            "issuer_auth",
            edited(|p| p.signature = text("r and s")),
            MdocError::IssuerAuth(IssuerAuthFault::Cose(CoseFault::Layout {
                rule: LayoutRule::Signature,
            })),
        ),
        (
            "issuer_auth_detached",
            edited(|p| p.detached = true),
            MdocError::IssuerAuth(IssuerAuthFault::Detached),
        ),
        (
            "algorithm",
            edited(|p| p.protected = Value::Bytes(vec![0xa0])),
            MdocError::Algorithm(AlgorithmFault::Absent),
        ),
        (
            // {1: "ES256"}: RFC 9052 Table 3 admits a tstr `alg`, and ISO/IEC 18013-5:2021
            // §9.1.2.4's algorithms are integers.
            "algorithm_not_i64",
            edited(|p| {
                p.protected = Value::Bytes(encode(&Value::Map(vec![(int(1), text("ES256"))])))
            }),
            MdocError::Algorithm(AlgorithmFault::NotI64),
        ),
        (
            "x5chain",
            edited(|p| p.unprotected = Value::Map(Vec::new())),
            MdocError::X5chain(MemberFault::Absent),
        ),
        (
            "payload",
            edited(|p| p.payload = Some(map(vec![("docType", text(DOC_TYPE))]))),
            MdocError::Payload(PayloadFault::NotTagged),
        ),
        (
            "doc_type",
            edited(|p| p.document_doc_type = "org.example.other.1"),
            MdocError::DocType(DocTypeFault::Mismatch),
        ),
        (
            "digest_algorithm",
            edited(|p| p.digest_algorithm = "MD5"),
            MdocError::DigestAlgorithm(NameFault::Unknown),
        ),
        (
            "value_digests",
            edited(|p| p.digests[0].1 = Value::Bytes(vec![0; 31])),
            MdocError::ValueDigests(ValueDigestsFault::DigestLength {
                namespace: NameSpace::new(NAME_SPACE),
                digest_id: DigestId::new(0),
                length: 31,
            }),
        ),
        (
            "device_key",
            edited(|p| p.device_key[1].1 = int(99)),
            MdocError::DeviceKey(DeviceKeyFault::Curve),
        ),
        (
            "device_key_type",
            edited(|p| p.device_key[0].1 = int(1)),
            MdocError::DeviceKey(DeviceKeyFault::KeyType),
        ),
        (
            "device_key_coordinate",
            edited(|p| p.device_key[3].1 = Value::Bytes(vec![0x02; 31])),
            MdocError::DeviceKey(DeviceKeyFault::Coordinate),
        ),
        (
            // RFC 8032 §5.2.5: an Ed448 public key is 57 bytes.
            "device_key_okp_size",
            edited(|p| {
                p.device_key = vec![
                    (int(1), int(1)),
                    (int(-1), int(7)),
                    (int(-2), Value::Bytes(vec![0; 32])),
                ];
            }),
            MdocError::DeviceKey(DeviceKeyFault::Coordinate),
        ),
        (
            // SEC 2 §2.5.1: a P-384 coordinate is 48 bytes.
            "device_key_ec2_size",
            edited(|p| p.device_key[1].1 = int(2)),
            MdocError::DeviceKey(DeviceKeyFault::Coordinate),
        ),
        (
            // RFC 9964 §8.1.1: -47 is no ML-DSA parameter set.
            "device_key_akp_alg",
            edited(|p| {
                p.device_key = vec![
                    (int(1), int(7)),
                    (int(3), int(-47)),
                    (int(-1), Value::Bytes(vec![0; 1312])),
                ];
            }),
            MdocError::DeviceKey(DeviceKeyFault::Algorithm),
        ),
        (
            // RFC 9964 §8.1.1: an AKP key states its algorithm.
            "device_key_akp_no_alg",
            edited(|p| {
                p.device_key = vec![(int(1), int(7)), (int(-1), Value::Bytes(vec![0; 1312]))];
            }),
            MdocError::DeviceKey(DeviceKeyFault::Algorithm),
        ),
        (
            // RFC 9964 §5, Table 1: an ML-DSA-44 public key is 1312 bytes.
            "device_key_akp_size",
            edited(|p| {
                p.device_key = vec![
                    (int(1), int(7)),
                    (int(3), int(-48)),
                    (int(-1), Value::Bytes(vec![0; 32])),
                ];
            }),
            MdocError::DeviceKey(DeviceKeyFault::Public),
        ),
        (
            "key_authorizations",
            edited(|p| {
                p.key_authorizations = map(vec![
                    ("nameSpaces", Value::Array(vec![text(SIGNED)])),
                    (
                        "dataElements",
                        Value::Map(vec![(text(SIGNED), Value::Array(vec![text("tx_hash")]))]),
                    ),
                ]);
            }),
            MdocError::KeyAuthorizations(KeyAuthorizationsFault::Overlap {
                namespace: NameSpace::new(SIGNED),
            }),
        ),
        (
            "validity",
            edited(|p| p.validity[2] = p.validity[1]),
            MdocError::Validity(ValidityFault::Order),
        ),
        (
            "name_spaces",
            edited(|p| p.items.clear()),
            MdocError::NameSpaces(NameSpacesFault::Items {
                namespace: NameSpace::new(NAME_SPACE),
                cause: MemberFault::Empty,
            }),
        ),
        (
            "item",
            edited(|p| {
                p.items[0] = item_bytes(&map(vec![
                    ("digestID", int(0)),
                    ("elementIdentifier", text("given_name")),
                    ("elementValue", text("Ada")),
                ]));
            }),
            MdocError::Item(ItemFault::Member {
                member: ItemMember::Random,
            }),
        ),
        (
            "item_not_map",
            edited(|p| p.items[0] = item_bytes(&int(0))),
            MdocError::Item(ItemFault::NotMap),
        ),
        (
            // ISO/IEC 18013-5:2021 §8.3.2.1.2.2 and the DIS's §10.3.3 key each member by a tstr.
            "item_key",
            edited(|p| {
                let mut members = given_name();
                members.push((int(1), Value::Null));
                p.items[0] = item_bytes(&Value::Map(members));
            }),
            MdocError::Item(ItemFault::Key),
        ),
        (
            "repeated_element",
            edited(|p| {
                let again = item(2, "given_name", text("Augusta"));
                p.digests.push((int(2), digest(&again)));
                p.items.push(again);
            }),
            MdocError::RepeatedElement {
                namespace: NameSpace::new(NAME_SPACE),
                element: ElementIdentifier::new("given_name"),
            },
        ),
        (
            "item_digest",
            edited(|p| p.digests[1].1 = Value::Bytes(vec![0; 32])),
            MdocError::ItemDigest,
        ),
    ];
    assert_eq!(edited(|_| {}), Ok(()));
    let failures: Vec<String> = cases
        .into_iter()
        .filter(|(_, got, want)| got.as_ref().err() != Some(want))
        .map(|(name, got, want)| format!("{name}: got {got:?}, want {want:?}"))
        .collect();
    assert!(failures.is_empty(), "\n{}", failures.join("\n"));
}

/// ISO/IEC 18013-5's second edition opens IssuerSigned and IssuerSignedItem with `* tstr => RFU`,
/// and a reader "shall not give an error" for one (DIS §8.3, §10.3.3). A member under a text key
/// the reader does not know reads, and the item's digest covers it as written.
#[test]
fn a_member_under_another_text_key_reads() {
    let mut parts = honest();
    parts.extra_member = Some(text("rfu"));
    let mut members = given_name();
    members.push((text("rfu"), Value::Null));
    parts.items[0] = item_bytes(&Value::Map(members));
    parts.digests[0].1 = digest(&parts.items[0]);
    let mdoc = StoredMdoc::parse(&assemble(&parts)).unwrap();
    assert_eq!(
        mdoc.name_spaces()[0].items()[0].bytes(),
        encode(&parts.items[0])
    );
}

/// RFC 9864 §2.2 assigns Ed448 its own identifier. RFC 9053 §4.1 assigns -12
/// to direct+HKDF-AES-128, which cannot authorize a signature.
#[test]
fn ed448_and_direct_key_agreement_have_distinct_cose_identifiers() {
    use siros_mdoc::stored::SignatureAlgorithm;
    assert_eq!(
        SignatureAlgorithm::parse(-53),
        Some(SignatureAlgorithm::Ed448)
    );
    assert_eq!(SignatureAlgorithm::parse(-12), None);
}

/// K1/R-G6. Varying a claim changes both the view and the signed document, while
/// the registration and its byte wrappers must stay indistinguishable in diagnostics.
#[test]
fn registration_diagnostics_are_independent_of_mdoc_values() {
    let diagnostic = |name| {
        let mut parts = honest();
        parts.items[0] = item(0, "given_name", text(name));
        parts.digests[0].1 = digest(&parts.items[0]);
        let registered = Registered::of(&assemble(&parts), &Resolved::default()).unwrap();
        format!(
            "{registered:?} {:?} {:?}",
            registered.view(),
            registered.document()
        )
    };
    assert_eq!(diagnostic("Ada"), diagnostic("Grace"));
}

/// The curves of ISO/IEC 18013-5 Table 22, by their labels and key types in RFC 9053 §7.1 and
/// IANA's COSE Elliptic Curves registry, with the signature algorithm of Multipaz's `EcCurve`
/// (RFC 9053 §2.1 and §2.2 for the NIST and Edwards curves). X25519 and X448 are for ECDH only
/// (RFC 9053 §7.1), so they sign with nothing. A stated `alg` (label 3) comes first.
#[test]
fn each_table_22_curve_reads_with_its_algorithm() {
    // (crv, kty, name, signature alg).
    let rows = [
        (1, 2, "P-256", Some(-7)),
        (2, 2, "P-384", Some(-35)),
        (3, 2, "P-521", Some(-36)),
        (4, 1, "X25519", None),
        (5, 1, "X448", None),
        (6, 1, "Ed25519", Some(-8)),
        (7, 1, "Ed448", Some(-8)),
        (256, 2, "brainpoolP256r1", Some(-7)),
        (257, 2, "brainpoolP320r1", Some(-35)),
        (258, 2, "brainpoolP384r1", Some(-35)),
        (259, 2, "brainpoolP512r1", Some(-36)),
    ];
    for (crv, kty, name, alg) in rows {
        let mut parts = honest();
        on_curve(&mut parts, kty, crv);
        let data = assemble(&parts);
        let mdoc = StoredMdoc::parse(&data).unwrap_or_else(|e| panic!("{name}: {e}"));
        let key = mdoc.mso().device_key();
        assert_eq!(
            (
                key.curve().map(Curve::name),
                key.algorithm().map(|a| a.value())
            ),
            (Some(name), alg)
        );
        // RFC 9053 §7.2: an OKP key's public key is `x`; §7.1.1: an EC2 key's is its SEC 1
        // point. A P-256 key gives its point through `p256`.
        let (Value::Bytes(x), Value::Bytes(y)) = (&parts.device_key[2].1, &parts.device_key[3].1)
        else {
            panic!("{name}: the coordinates")
        };
        let (x, y) = (x.clone(), y.clone());
        let public = match (kty, crv) {
            (_, 1) => None,
            (1, _) => Some(x),
            _ => Some([vec![0x04], x, y].concat()),
        };
        assert_eq!(key.public_bytes().map(<[u8]>::to_vec), public, "{name}");
        let registered = Registered::of(&data, &Resolved::default()).unwrap();
        let view = Node::parse(std::str::from_utf8(registered.view().as_bytes()).unwrap()).unwrap();
        let stated = view
            .get("device_alg")
            .map(|alg| alg.json_compact().to_string());
        assert_eq!(stated, alg.map(|alg: i64| alg.to_string()), "{name}");
    }
    // A label 3 restricts the key (RFC 9052 §7.1). -9 is ESP256 (RFC 9864 §2); -25 and -29 are
    // ECDH-ES (RFC 9053 §6.3.1), 5 is HMAC 256/256 (§3.1), 1 is A128GCM (§4.1).
    for (crv, kty, label, alg) in [
        (1, 2, -9, Some(-9)),
        (1, 2, -25, None),
        (1, 2, -29, None),
        (1, 2, 5, None),
        (1, 2, 1, None),
        (4, 1, -25, None),
    ] {
        let mut parts = honest();
        on_curve(&mut parts, kty, crv);
        parts.device_key.push((int(3), int(label)));
        let data = assemble(&parts);
        let mdoc = StoredMdoc::parse(&data).unwrap();
        let stated = mdoc.mso().device_key().algorithm().map(|alg| alg.value());
        assert_eq!(stated, alg, "{label}");
        let registered = Registered::of(&data, &Resolved::default()).unwrap();
        let view = Node::parse(std::str::from_utf8(registered.view().as_bytes()).unwrap()).unwrap();
        assert_eq!(view.get("device_alg").is_some(), alg.is_some(), "{label}");
    }
}

/// RFC 9964 §8.1: an AKP device key `{1: 7, 3: alg, -1: pub}` reads with its ML-DSA parameter set
/// and no curve, its `pub` of the set's size (§5, Table 1). Its view states `device_alg` and no
/// `device_curve`.
#[test]
fn an_akp_device_key_reads_with_its_parameter_set() {
    for (alg, size) in [(-48, 1312), (-49, 1952), (-50, 2592)] {
        let mut parts = honest();
        parts.device_key = vec![
            (int(1), int(7)),
            (int(3), int(alg)),
            (int(-1), Value::Bytes(vec![0x37; size])),
        ];
        let data = assemble(&parts);
        let mdoc = StoredMdoc::parse(&data).unwrap_or_else(|e| panic!("{alg}: {e}"));
        let key = mdoc.mso().device_key();
        assert_eq!(
            key.public_bytes(),
            Some(&[0x37; 2592][..size]),
            "{alg}: pub"
        );
        assert_eq!(
            (key.curve(), key.algorithm().map(|a| a.value())),
            (None, Some(alg))
        );
        let registered = Registered::of(&data, &Resolved::default()).unwrap();
        let view = Node::parse(std::str::from_utf8(registered.view().as_bytes()).unwrap()).unwrap();
        assert_eq!(
            view.get("device_alg")
                .map(|alg| alg.json_compact().to_string()),
            Some(alg.to_string())
        );
        assert_eq!(view.get("device_curve"), None, "{alg}");
    }
}

/// RFC 9053 §2.1 (ECDSA needs `kty` EC2, each hash on any curve), §2.2 (EdDSA needs OKP and an EdDSA
/// curve), §7.1 (X25519 for ECDH only), RFC 9864 §2.1 (ESP384, -51, is ECDSA on P-384 alone), and
/// RFC 9052 §7.1: a stated `alg` reads only on a curve that makes it.
#[test]
fn a_stated_signature_algorithm_reads_only_on_a_curve_that_makes_it() {
    // (crv, kty, label 3, the algorithm read or `None` for a refusal).
    let rows = [
        (4, 1, Some(-7), None),
        (6, 1, Some(-7), None),
        (1, 2, Some(-8), None),
        (1, 2, Some(-51), None),
        (2, 2, Some(-7), Some(Some(-7))),
        (6, 1, Some(-8), Some(Some(-8))),
        (4, 1, None, Some(None)),
    ];
    for (crv, kty, stated, read) in rows {
        let mut parts = honest();
        on_curve(&mut parts, kty, crv);
        parts
            .device_key
            .extend(stated.map(|alg| (int(3), int(alg))));
        let data = assemble(&parts);
        let row = (crv, stated);
        match read {
            Some(alg) => assert_eq!(
                StoredMdoc::parse(&data)
                    .unwrap_or_else(|e| panic!("{row:?}: {e}"))
                    .mso()
                    .device_key()
                    .algorithm()
                    .map(|alg| alg.value()),
                alg,
                "{row:?}"
            ),
            None => {
                let refusal = MdocError::DeviceKey(DeviceKeyFault::Algorithm);
                assert_eq!(
                    StoredMdoc::parse(&data).err(),
                    Some(refusal.clone()),
                    "{row:?}"
                );
                assert!(
                    matches!(
                        Registered::of(&data, &Resolved::default()),
                        Err(RegistrationError::Stored(found)) if found == refusal
                    ),
                    "{row:?}"
                );
            }
        }
    }
}

/// What makes no view: a text of no stored mdoc, display metadata the merge refuses, an element whose
/// value has no JSON form (RFC 8949 §6.1), a value under a date's tag (ISO/IEC 18013-5 §7.2.1) that
/// its form does not read.
#[test]
fn registration_refusals() {
    let none = Resolved::default();
    assert!(matches!(
        Registered::of("not base64url!", &none),
        Err(RegistrationError::Stored(MdocError::Encoding(_)))
    ));
    let published = Resolved {
        issued: IssuedMetadata {
            configuration: Node::parse(r#"{"auxiliary_data": []}"#)
                .unwrap()
                .as_object()
                .cloned(),
            ..IssuedMetadata::default()
        },
        ..Resolved::default()
    };
    assert!(matches!(
        Registered::of(&assemble(&honest()), &published),
        Err(RegistrationError::Metadata {
            cause: MergeError::AuxiliaryDataPublished
        })
    ));
    let mut parts = honest();
    parts.items[0] = item(0, "given_name", Value::Map(vec![(int(1), int(2))]));
    parts.digests[0].1 = digest(&parts.items[0]);
    assert!(matches!(
        Registered::of(&assemble(&parts), &none),
        Err(RegistrationError::Value(cbor::CborError::Key(_)))
    ));
    let dated = |value: Value| {
        let mut parts = honest();
        parts.items[0] = item(0, "given_name", value);
        parts.digests[0].1 = digest(&parts.items[0]);
        Registered::of(&assemble(&parts), &none)
    };
    assert!(matches!(
        dated(Value::Tag(1004, Box::new(text("2026-02-30")))),
        Err(RegistrationError::FullDate { .. })
    ));
    assert!(matches!(
        dated(tdate("2026-09-02T10:15:30+01:00")),
        Err(RegistrationError::Tdate { .. })
    ));
}

/// `validityInfo`'s `tdate`s read to their seconds from 1970-01-01T00:00:00Z, negative before it
/// (RFC 8949 §3.4.1 and §3.4.2, RFC 3339 §5.6). Python's `datetime` gives each answer; year 0000
/// is 0001-01-01 less the 366 days of a leap year.
#[test]
fn validity_reads_each_tdate_to_its_second() {
    const LAST: &str = "9999-12-31T23:59:59Z";
    let answers = [
        ("1969-12-31T00:00:00Z", -86_400),
        ("0000-01-01T00:00:00Z", -62_167_219_200),
        ("1900-03-01T00:00:00Z", -2_203_891_200),
        ("2000-02-29T12:34:56Z", 951_827_696),
    ];
    for (written, seconds) in answers {
        let mut parts = honest();
        parts.validity = [written, written, LAST];
        let mdoc = StoredMdoc::parse(&assemble(&parts)).unwrap();
        let validity = mdoc.mso().validity();
        assert_eq!(validity.signed().seconds(), seconds, "{written}");
        assert_eq!(validity.valid_from().seconds(), seconds, "{written}");
        assert_eq!(validity.valid_until().seconds(), 253_402_300_799, "{LAST}");
    }
}
