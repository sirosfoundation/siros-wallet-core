//! `issuerAuth` signed with ES384 (RFC 9053, Section 2.1): the algorithm read from its protected
//! header, and the message hash its signature is checked over.
//!
//! The key and the protected header are those of the COSE WG example ECDSA-sig-02 ("ECDSA -
//! P-384 - sign1", <https://github.com/cose-wg/Examples>, `ecdsa-examples/ecdsa-sig-02.json`);
//! the `p384` crate is the independent oracle that signs and verifies.

use p384::ecdsa::signature::hazmat::PrehashVerifier;
use p384::ecdsa::signature::Signer;
use p384::ecdsa::{Signature, SigningKey};
use sha2::{Digest, Sha256};
use siros_codec::base64url;
use siros_codec::cbor::Value;
use siros_mdoc::{CoseAlgorithm, Mdoc};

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
        (
            "deviceKeyInfo",
            map(vec![(
                "deviceKey",
                Value::Map(vec![
                    (Value::Unsigned(1), Value::Unsigned(2)),
                    (Value::Negative(0), Value::Unsigned(1)),
                    (Value::Negative(1), Value::Bytes(vec![0x01; 32])),
                    (Value::Negative(2), Value::Bytes(vec![0x02; 32])),
                ]),
            )]),
        ),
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
