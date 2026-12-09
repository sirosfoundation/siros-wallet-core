//! ES384 (RFC 9053, Section 2.1) in an mdoc: `issuerAuth` signed with it, the algorithm read
//! from its protected header and the message hash its signature is checked over; and a P-384
//! `deviceKey`, whose `deviceSignature` is ES384 (ISO/IEC 18013-5, 9.1.3.6).
//!
//! The key and the protected header are those of the COSE WG example ECDSA-sig-02 ("ECDSA -
//! P-384 - sign1", <https://github.com/cose-wg/Examples>, `ecdsa-examples/ecdsa-sig-02.json`);
//! the `p384` crate is the independent oracle that signs and verifies.

use p384::ecdsa::signature::hazmat::PrehashVerifier;
use p384::ecdsa::signature::Signer;
use p384::ecdsa::{Signature, SigningKey};
use sha2::{Digest, Sha256};
use siros_codec::base64url;
use siros_codec::cbor::decode;
use siros_codec::cbor::Value;
use siros_codec::key::{EcCurve, MlDsa, OkpCurve};
use siros_codec::signature::{Signature as HostSignature, SignatureAlgorithm};
use siros_mdoc::{signature_verifies, CoseAlgorithm, ElementId, Mdoc, SessionTranscript};

/// `d` of the example's P-384 key.
const EXAMPLE_D: &str = "ok3Nq97AXlpEusO7jIy1FZATlBP9PNReMU7DWbkLQ5dU90snHuuHVDjEPmtV0fTo";
/// The example's protected header, `{1: -35}`.
const EXAMPLE_PROTECTED: [u8; 4] = [0xa1, 0x01, 0x38, 0x22];

fn text(s: &str) -> Value {
    Value::text(s)
}

fn map(entries: Vec<(&str, Value)>) -> Value {
    Value::Map(entries.into_iter().map(|(k, v)| (text(k), v)).collect())
}

fn tdate(t: &str) -> Value {
    Value::Tag(0, Box::new(text(t)))
}

fn item_bytes(item: Value) -> Value {
    Value::Tag(24, Box::new(Value::Bytes(item.encode())))
}

/// An mdoc of one item whose `issuerAuth` the example key signs under the example's protected
/// header, and the `Sig_structure` it signed (RFC 9052, Section 4.4).
fn es384_mdoc() -> (Mdoc, Vec<u8>, Signature) {
    es384_mdoc_with(Value::Map(vec![
        (Value::Unsigned(1), Value::Unsigned(2)),
        (Value::Negative(0), Value::Unsigned(1)),
        (Value::Negative(1), Value::Bytes(vec![0x01; 32])),
        (Value::Negative(2), Value::Bytes(vec![0x02; 32])),
    ]))
}

/// [`es384_mdoc`] with the `deviceKey` `device_key`.
fn es384_mdoc_with(device_key: Value) -> (Mdoc, Vec<u8>, Signature) {
    let item = item_bytes(map(vec![
        ("digestID", Value::Unsigned(0)),
        ("random", Value::Bytes(vec![0x11; 16])),
        ("elementIdentifier", text("given_name")),
        ("elementValue", text("Ada")),
    ]));
    let mso = map(vec![
        ("version", text("1.0")),
        ("digestAlgorithm", text("SHA-256")),
        (
            "valueDigests",
            Value::Map(vec![(
                text("org.example.1"),
                Value::Map(vec![(
                    Value::Unsigned(0),
                    Value::Bytes(Sha256::digest(item.encode()).to_vec()),
                )]),
            )]),
        ),
        ("deviceKeyInfo", map(vec![("deviceKey", device_key)])),
        ("docType", text("org.example.doc.1")),
        (
            "validityInfo",
            map(vec![
                ("signed", tdate("2026-01-01T00:00:00Z")),
                ("validFrom", tdate("2026-01-01T00:00:00Z")),
                ("validUntil", tdate("2027-01-01T00:00:00Z")),
            ]),
        ),
    ]);
    let payload = item_bytes(mso).encode();
    // RFC 9052, Section 4.4: ["Signature1", protected, external_aad = h'', payload].
    let sig_structure = Value::Array(vec![
        text("Signature1"),
        Value::Bytes(EXAMPLE_PROTECTED.to_vec()),
        Value::Bytes(Vec::new()),
        Value::Bytes(payload.clone()),
    ])
    .encode();
    let key = SigningKey::from_slice(&base64url::decode(EXAMPLE_D).unwrap()).unwrap();
    let signature: Signature = key.sign(&sig_structure);
    let issuer_auth = Value::Array(vec![
        Value::Bytes(EXAMPLE_PROTECTED.to_vec()),
        Value::Map(vec![(Value::Unsigned(33), Value::Bytes(vec![0x30, 0x00]))]),
        Value::Bytes(payload),
        Value::Bytes(signature.to_bytes().to_vec()),
    ]);
    let document = map(vec![
        ("docType", text("org.example.doc.1")),
        (
            "issuerSigned",
            map(vec![
                (
                    "nameSpaces",
                    Value::Map(vec![(text("org.example.1"), Value::Array(vec![item]))]),
                ),
                ("issuerAuth", issuer_auth),
            ]),
        ),
    ]);
    let response = map(vec![
        ("version", text("1.0")),
        ("documents", Value::Array(vec![document])),
        ("status", Value::Unsigned(0)),
    ]);
    let mdoc = Mdoc::parse(&base64url::encode(&response.encode()).into_string()).unwrap();
    (mdoc, sig_structure, signature)
}

/// RFC 9053, Section 2.1: `-35` is ES384, whose message hash is SHA-384. The `Sig_structure`
/// the crate reads is the one signed, and the signature verifies over its ES384 digest only.
#[test]
fn es384_issuer_auth_is_checked_over_sha384() {
    let (mdoc, sig_structure, signature) = es384_mdoc();
    let auth = mdoc.issuer_auth();
    assert_eq!(auth.algorithm().value(), -35);
    assert_eq!(auth.algorithm(), CoseAlgorithm::ES384);
    assert_eq!(auth.sig_structure().as_bytes(), sig_structure);
    assert_eq!(auth.signature(), signature.to_bytes().as_slice());

    let key = SigningKey::from_slice(&base64url::decode(EXAMPLE_D).unwrap()).unwrap();
    let verifying = key.verifying_key();
    let digest = auth.sig_structure().digest_for(auth.algorithm()).unwrap();
    assert_eq!(digest.as_bytes().len(), 48);
    verifying
        .verify_prehash(digest.as_bytes(), &signature)
        .unwrap();

    // The ES256 hash of the same structure is another message: the signature is not over it.
    let sha256 = auth
        .sig_structure()
        .digest_for(CoseAlgorithm::ES256)
        .unwrap();
    assert!(verifying
        .verify_prehash(sha256.as_bytes(), &signature)
        .is_err());
}

/// An algorithm with no known hash has no digest: it is refused, never checked over SHA-256.
#[test]
fn an_unknown_algorithm_has_no_digest() {
    let (mdoc, _, _) = es384_mdoc();
    // -36 is ES512 (RFC 9053, Section 2.1), which this crate does not take.
    assert!(mdoc
        .issuer_auth()
        .sig_structure()
        .digest_for(CoseAlgorithm::new(-36))
        .is_none());
}

/// The example key's public point as a COSE_Key of P-384 (RFC 9053, Section 7.1.1: `kty` 2,
/// `crv` 2, `x` and `y` of 48 bytes).
fn example_device_key() -> Value {
    let key = SigningKey::from_slice(&base64url::decode(EXAMPLE_D).unwrap()).unwrap();
    let point = key.verifying_key().to_encoded_point(false);
    Value::Map(vec![
        (Value::Unsigned(1), Value::Unsigned(2)),
        (Value::Negative(0), Value::Unsigned(2)),
        (
            Value::Negative(1),
            Value::Bytes(point.x().unwrap().to_vec()),
        ),
        (
            Value::Negative(2),
            Value::Bytes(point.y().unwrap().to_vec()),
        ),
    ])
}

/// An OKP `deviceKey` (RFC 9053, Section 13.2: `kty` 1, Ed448's `crv` 7) and an AKP
/// `deviceKey` (RFC 9964, Section 8.1.2: `kty` 7, ML-DSA-65's `alg` -49, `pub` at -1) read
/// as keys of their own algorithms: the key type is data, and an MSO may carry any key this
/// crate reads (#351). No Ed448 or ML-DSA verifier is in this crate, so the reading and the
/// algorithm are what is asserted — their device signatures verify nowhere, by
/// `signature_verifies`' EC-only gate.
#[test]
fn okp_and_akp_device_keys_read_with_their_algorithms() {
    let ed448: Vec<u8> = (0..57).collect();
    let (mdoc, _, _) = es384_mdoc_with(Value::Map(vec![
        (Value::Unsigned(1), Value::Unsigned(1)),
        (Value::Negative(0), Value::Unsigned(7)),
        (Value::Negative(1), Value::Bytes(ed448.clone())),
    ]));
    let okp = mdoc.mso().device_key();
    assert_eq!(okp.algorithm(), SignatureAlgorithm::Ed448);
    assert_eq!(
        okp.as_okp().map(|key| (key.curve(), key.x())),
        Some((OkpCurve::Ed448, ed448.as_slice()))
    );

    let (mdoc, _, _) = es384_mdoc_with(Value::Map(vec![
        (Value::Unsigned(1), Value::Unsigned(7)),
        (Value::Unsigned(3), Value::Negative(48)),
        (Value::Negative(0), Value::Bytes(vec![0x37; 1952])),
    ]));
    let akp = mdoc.mso().device_key();
    assert_eq!(akp.algorithm(), SignatureAlgorithm::MlDsa65);
    assert_eq!(
        akp.as_akp().map(|key| (key.algorithm(), key.public())),
        Some((MlDsa::MlDsa65, &[0x37; 1952][..]))
    );
}

/// A P-384 `deviceKey` signs `deviceSignature` with ES384: the signing input and the
/// `COSE_Sign1` carry the protected header `{1: -35}`, the example's `h'A1013822'`, and the
/// 96-byte `r ‖ s` verifies under the key only as ES384.
#[test]
fn a_p384_device_key_signs_es384() {
    let (mdoc, _, _) = es384_mdoc_with(example_device_key());
    let device_key = mdoc.mso().device_key();
    assert_eq!(device_key.as_ec().unwrap().curve(), EcCurve::P384);
    assert_eq!(device_key.algorithm(), SignatureAlgorithm::Es384);

    let selection = [ElementId {
        name_space: "org.example.1",
        identifier: "given_name",
    }];
    let disclosure = mdoc.disclose(&selection, Vec::new()).unwrap();
    assert_eq!(disclosure.algorithm(), SignatureAlgorithm::Es384);
    let session = SessionTranscript::new(Value::Array(vec![Value::Null; 3]).encode());
    let input = disclosure.signing_input(&session);
    let structure = decode(input.as_bytes()).unwrap();
    let structure = structure.as_array().unwrap();
    assert_eq!(structure[0].as_text(), Some("Signature1"));
    assert_eq!(structure[1].as_bytes(), Some(EXAMPLE_PROTECTED.as_slice()));

    let key = SigningKey::from_slice(&base64url::decode(EXAMPLE_D).unwrap()).unwrap();
    let signed: Signature = key.sign(input.as_bytes());
    let signature = HostSignature::parse(SignatureAlgorithm::Es384, &signed.to_bytes()).unwrap();
    assert!(signature_verifies(device_key, input.as_bytes(), &signature));
    // A signature of another algorithm than the key's verifies nothing.
    let es256 = HostSignature::parse(SignatureAlgorithm::Es256, &signed.to_bytes()[..64]).unwrap();
    assert!(!signature_verifies(device_key, input.as_bytes(), &es256));

    let response = disclosure.device_response(&signature);
    let response = decode(&response).unwrap();
    let document = &response.get("documents").unwrap().as_array().unwrap()[0];
    let device_signature = document
        .get("deviceSigned")
        .and_then(|d| d.get("deviceAuth"))
        .and_then(|d| d.get("deviceSignature"))
        .and_then(|d| d.as_array())
        .unwrap();
    assert_eq!(
        device_signature[0].as_bytes(),
        Some(EXAMPLE_PROTECTED.as_slice())
    );
    assert_eq!(device_signature[3].as_bytes().unwrap().len(), 96);
}
