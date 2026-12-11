//! The issuer's bytes in a presentation (ISO/IEC 18013-5:2021 §8.1): KA25's items and issuerAuth,
//! and issuerAuth under headers RFC 9052 admits, as `scripts/gen_mdoc_non_preferred_vector.py`
//! wrote them.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::Value as Json;
use siros_mdoc::registration::{Registered, Resolved};
use siros_openid4vp::cbor::{Content, Value, Written};
use siros_testkit::fixtures::Held;

use super::present;

const NON_PREFERRED: &str = include_str!("../vectors/non_preferred.json");
const ADMITTED: &str = include_str!("../vectors/admitted_headers.json");

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|k| u8::from_str_radix(&text[k..k + 2], 16).unwrap())
        .collect()
}

/// The registration of a stored mdoc: its view, and its IssuerSigned under `mso_mdoc`.
fn registered(stored: &str) -> Held {
    let registered = Registered::of(stored, &Resolved::default()).expect("registered");
    let view = std::str::from_utf8(registered.view().as_bytes()).expect("UTF-8");
    let mut held = Held::new("c", "mso_mdoc", view);
    held.documents = vec![(
        "mso_mdoc".to_owned(),
        registered.document().as_bytes().to_vec(),
    )];
    held
}

/// A map member by its text key.
fn get<'w, 'b>(map: &'w Written<'b>, name: &str) -> &'w Written<'b> {
    let Content::Map(pairs) = map.content() else {
        panic!("{name}: no map")
    };
    pairs
        .iter()
        .find(|(key, _)| key.to_value() == Value::Text(name.to_owned()))
        .map(|(_, item)| item)
        .unwrap_or_else(|| panic!("no {name}"))
}

/// The IssuerSigned of a DeviceResponse's one document.
fn issuer_signed<'w, 'b>(response: &'w Written<'b>) -> &'w Written<'b> {
    let Content::Array(documents) = get(response, "documents").content() else {
        panic!("documents")
    };
    let [document] = documents.as_slice() else {
        panic!("one document")
    };
    get(document, "issuerSigned")
}

/// The presentation's bytes for a query of the elements `paths` of `doctype`.
fn presented(held: &Held, doctype: &str, paths: &[[&str; 2]]) -> Vec<u8> {
    let claims: Vec<String> = paths
        .iter()
        .map(|[space, element]| format!(r#"{{"path": ["{space}", "{element}"]}}"#))
        .collect();
    let query = format!(
        r#"{{"id": "q", "format": "mso_mdoc", "meta": {{"doctype_value": "{doctype}"}}, "claims": [{}]}}"#,
        claims.join(", ")
    );
    let presentation = present(&query, "{}", held, Vec::new(), false).expect("presented");
    URL_SAFE_NO_PAD
        .decode(presentation.as_str().expect("text"))
        .expect("base64url")
}

/// KA25: each IssuerSignedItemBytes and issuerAuth go out as the generator wrote them, their
/// heads longer than RFC 8949 §4.1's shortest.
#[test]
fn the_presentation_carries_the_issuers_bytes() {
    let vector: Json = serde_json::from_str(NON_PREFERRED).unwrap();
    let space = vector["name_space"].as_str().unwrap();
    let held = registered(vector["issuer_signed"].as_str().unwrap());
    let bytes = presented(
        &held,
        vector["doc_type"].as_str().unwrap(),
        &[[space, "family_name"], [space, "given_name"]],
    );
    let response = Written::read(&bytes).unwrap();
    let issuer_signed = issuer_signed(&response);
    let Content::Array(items) = get(get(issuer_signed, "nameSpaces"), space).content() else {
        panic!("items")
    };
    let mut presented: Vec<Vec<u8>> = items.iter().map(|item| item.encoding().to_vec()).collect();
    let mut issued: Vec<Vec<u8>> = vector["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| unhex(item["bytes"].as_str().unwrap()))
        .collect();
    presented.sort();
    issued.sort();
    assert_eq!(presented, issued);
    assert_eq!(
        get(issuer_signed, "issuerAuth").encoding(),
        unhex(vector["issuer_auth"].as_str().unwrap())
    );
}

/// An unprotected bucket that RFC 9052 admits and coset 0.4.2 refuses: an empty `kid` (§3.1), and
/// the label -2^64 (§3). The registration reads each mdoc, and its presentation carries issuerAuth
/// as written.
#[test]
fn an_admitted_header_goes_out_as_written() {
    let vector: Json = serde_json::from_str(ADMITTED).unwrap();
    let space = vector["name_space"].as_str().unwrap();
    for case in vector["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let held = registered(case["issuer_signed"].as_str().unwrap());
        let bytes = presented(
            &held,
            vector["doc_type"].as_str().unwrap(),
            &[[space, "family_name"]],
        );
        let response = Written::read(&bytes).unwrap();
        assert_eq!(
            get(issuer_signed(&response), "issuerAuth").encoding(),
            unhex(case["issuer_auth"].as_str().unwrap()),
            "{name}"
        );
    }
}
