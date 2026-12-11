//! `reviewZkpReqRequest` as a JavaScript host reads it, run with `wasm-pack test --node`.
//!
//! siros-zkp-req's request vectors pin each verdict natively. These cases pin the boundary:
//! - the host passes plain objects, as `JSON.parse` makes them;
//! - `JSON.stringify` writes the answer in the vectors' shape, so the host reads plain objects,
//!   arrays and numbers;
//! - a refused request is an answer that names its position;
//! - `null` and `undefined` inputs are answered;
//! - an input that does not read as JSON throws.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use js_sys::{Function, Reflect, JSON};
use serde_json::{json, Value};
use wasm_bindgen::JsValue;
use wasm_bindgen_test::wasm_bindgen_test;

use siros_zkp_req_wasm::review_zkp_req_request;

/// The metadata of Section 1.2: both of the Verifier's lists.
fn client_metadata() -> JsValue {
    js(&json!({
        "vp_formats_supported": {
            "zkp_req": {
                "proof_backend_values": ["longfellow-libzk-v1"],
                "system_id_values": ["urn:circuits:longfellow:nym_auth:v1"],
            }
        }
    }))
}

/// A query for a nym_auth attestation with these `_req` items and, when given, `_req_sets`.
fn query(req: Value, req_sets: Option<Value>) -> JsValue {
    let mut query = json!({
        "id": "nym_attestation",
        "format": "zkp_req",
        "meta": {"source_format": "mso_mdoc", "doctype_value": "eu.europa.ec.eudi.nym_auth.1"},
        "_req": req,
    });
    if let Some(sets) = req_sets {
        query["_req_sets"] = sets;
    }
    js(&query)
}

/// The value a host holds for `value`: the plain objects of `JSON.parse`.
fn js(value: &Value) -> JsValue {
    JSON::parse(&value.to_string()).expect("JSON.parse reads serde_json's text")
}

/// The answer as `JSON.stringify` writes it.
fn written(answer: &JsValue) -> Value {
    let text = JSON::stringify(answer)
        .expect("the answer stringifies")
        .as_string()
        .expect("JSON.stringify writes a string");
    serde_json::from_str(&text).expect("JSON.stringify writes JSON")
}

/// Known answers of `zkp_req`, Sections 1.2, 2 and 2.1, and of DCQL's rule that a Credential
/// Query is an object (OpenID4VP 1.0, Section 6.1).
#[wasm_bindgen_test]
fn the_host_reads_each_answer_as_the_vectors_state_it() {
    let pseudonym = json!({"fn_id": "pseudonym", "return": "nym",
        "params": {"config": "known-offender-matching-ssc", "ver": 1, "prf": "sha-256"}});
    let age = json!({"fn_id": "age_check", "params": {"range": "13-17"}});
    let cases = [
        (
            "the options of _req_sets, in the Verifier's order",
            query(json!([pseudonym, age]), Some(json!([[0, 1], [0]]))),
            client_metadata(),
            json!({"valid": {"options": [[0, 1], [0]], "req_sets": true}}),
        ),
        (
            "an item with a member other than fn_id, params and return",
            query(json!([{"id": "pseudonym", "return": "nym"}]), None),
            client_metadata(),
            json!({"error": "item_member_unknown", "item": 0}),
        ),
        (
            "an option that names no _req index",
            query(json!([pseudonym]), Some(json!([[0], [1]]))),
            client_metadata(),
            json!({"error": "option_invalid", "option": 1}),
        ),
        (
            "a null query",
            JsValue::NULL,
            client_metadata(),
            json!({"error": "dcql_malformed"}),
        ),
        (
            "a request without client_metadata",
            query(json!([age]), None),
            JsValue::UNDEFINED,
            json!({"error": "formats_missing"}),
        ),
    ];
    for (case, query, metadata, expected) in cases {
        let answer = review_zkp_req_request(query, metadata)
            .unwrap_or_else(|thrown| panic!("{case}: threw {thrown:?}"));
        assert_eq!(written(&answer), expected, "{case}");
    }
}

/// A value that does not read as JSON is the host's fault: it throws with the input it names.
#[wasm_bindgen_test]
fn an_input_that_is_no_json_throws() {
    let function: JsValue = Function::new_no_args("").into();
    let cases = [
        ("query_not_json", function.clone(), client_metadata()),
        (
            "client_metadata_not_json",
            query(json!([{"fn_id": "age_check"}]), None),
            function,
        ),
    ];
    for (code, query, metadata) in cases {
        let Err(thrown) = review_zkp_req_request(query, metadata) else {
            panic!("{code}: answered");
        };
        assert_eq!(
            Reflect::get(&thrown, &JsValue::from_str("code"))
                .unwrap()
                .as_string(),
            Some(code.to_owned())
        );
    }
}
