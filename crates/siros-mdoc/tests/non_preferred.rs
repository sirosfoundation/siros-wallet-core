//! An mdoc in another serialization than RFC 8949 §4.1's preferred one, written byte by byte by
//! `scripts/gen_mdoc_non_preferred_vector.py` (`vectors/SOURCE`). ISO/IEC 18013-5:2021 §8.1 has the
//! wallet use its signed bytes "as they were sent or received, without attempting to re-create
//! them".

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::Value as Json;
use siros_mdoc::stored::{MdocError, StoredMdoc};

const VECTOR: &str = include_str!("vectors/non_preferred.json");

/// A member of the vector: a text, or bytes in hexadecimal.
fn member<'v>(vector: &'v Json, name: &str) -> &'v str {
    vector[name].as_str().unwrap_or_else(|| panic!("{name}"))
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|k| u8::from_str_radix(&text[k..k + 2], 16).unwrap())
        .collect()
}

/// Each IssuerSignedItemBytes as written: its element identifier and its bytes.
fn items(vector: &Json) -> Vec<(String, Vec<u8>)> {
    vector["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| {
            (
                member(item, "element").to_owned(),
                unhex(member(item, "bytes")),
            )
        })
        .collect()
}

/// The stored mdoc holds the issuer's bytes: the items the MSO digests (§9.1.2.5), issuerAuth,
/// and the Sig_structure over the protected header and the payload as written (RFC 9052 §4.4).
/// One flipped byte of an item fails its digest.
#[test]
fn the_stored_mdoc_holds_the_bytes_the_issuer_signed() {
    let vector: Json = serde_json::from_str(VECTOR).unwrap();
    let written = member(&vector, "issuer_signed");
    let mdoc = StoredMdoc::parse(written).unwrap();
    assert_eq!(
        mdoc.issuer_signed(),
        URL_SAFE_NO_PAD.decode(written).unwrap()
    );
    let [space] = mdoc.name_spaces() else {
        panic!("one name space")
    };
    let read: Vec<(String, Vec<u8>)> = space
        .items()
        .iter()
        .map(|item| (item.identifier().as_str().to_owned(), item.bytes().to_vec()))
        .collect();
    assert_eq!(read, items(&vector));
    let auth = mdoc.issuer_auth();
    assert_eq!(auth.as_cbor(), unhex(member(&vector, "issuer_auth")));
    assert_eq!(
        auth.sig_structure().as_bytes(),
        unhex(member(&vector, "sig_structure"))
    );
    assert_eq!(
        StoredMdoc::parse(member(&vector, "flipped")).unwrap_err(),
        MdocError::ItemDigest
    );
}

/// RFC 9053 §2.1: an ES384 signature is over the SHA-384 of its `Sig_structure`, an ES256 one over
/// its SHA-256. An algorithm the crate knows no hash for has no digest, so its signature is
/// refused, never checked over another hash. The oracle hashes the structure's bytes with sha2.
#[test]
fn an_issuer_signature_is_checked_over_its_algorithms_hash() {
    use sha2::Digest as _;
    use siros_mdoc::stored::CoseAlgorithm;
    let view = siros_openid4vp::json::Node::parse(
        r#"{"type": "org.example.doc.1", "values": {"org.example.1": {"given_name": "Ada"}},
            "issuer_alg": -35, "device_alg": -7, "device_curve": "P-256"}"#,
    )
    .unwrap();
    let issued = siros_testkit::issuer::issue(&view).unwrap();
    let mdoc = StoredMdoc::parse(&URL_SAFE_NO_PAD.encode(issued)).unwrap();
    let auth = mdoc.issuer_auth();
    assert_eq!(auth.algorithm(), CoseAlgorithm::ES384);
    let structure = auth.sig_structure();
    let digest = |algorithm| {
        structure
            .digest_for(algorithm)
            .map(|digest| digest.as_bytes().to_vec())
    };
    assert_eq!(
        digest(auth.algorithm()),
        Some(sha2::Sha384::digest(structure.as_bytes()).to_vec())
    );
    assert_eq!(
        digest(CoseAlgorithm::ES256),
        Some(sha2::Sha256::digest(structure.as_bytes()).to_vec())
    );
    // -36 is ES512 (RFC 9053 §2.1), whose hash the crate does not take.
    assert_eq!(digest(CoseAlgorithm::new(-36)), None);
}
