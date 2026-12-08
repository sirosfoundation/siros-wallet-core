//! The `reviewZkpReqRequest` surface — a wasm-bindgen test, run with
//! `wasm-pack test --node`.
//!
//! What the review answers for every case lives in `siros-zkp-req`'s own
//! request vectors, which run natively; these cases pin the boundary: that
//! the JS shape is the vectors' shape, that a refusal is a value and not a
//! throw, and that a position rides it.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use serde_json::{json, Value};
use wasm_bindgen::JsValue;
use wasm_bindgen_test::wasm_bindgen_test;

use siros_zkp_req_wasm::review_zkp_req_request;

/// The metadata of Section 1.2, which every valid case needs.
fn client_metadata() -> Value {
    json!({
        "vp_formats_supported": {
            "zkp_req": {
                "proof_backend_values": ["longfellow-libzk-v1"],
                "system_id_values": ["nym_auth-longfellow-mdoc-1"],
            }
        }
    })
}

fn review(query: &Value, metadata: &Value) -> Value {
    let answer = review_zkp_req_request(to_js(query), to_js(metadata))
        .expect("the review serializes");
    serde_wasm_bindgen::from_value(answer).expect("the answer is JSON")
}

fn to_js(value: &Value) -> JsValue {
    serde_wasm_bindgen::to_value(value).expect("the input serializes")
}

#[wasm_bindgen_test]
fn answers_the_options_in_the_verifiers_order() {
    let query = json!({
        "id": "nym_attestation",
        "format": "zkp_req",
        "meta": {"source_format": "mso_mdoc", "doctype_value": "eu.europa.ec.eudi.nym_auth.1"},
        "_req": [
            {"fn_id": "pseudonym", "return": "nym",
             "params": {"config": "known-offender-matching-ssc", "ver": 1, "prf": "sha-256"}},
            {"fn_id": "age_check", "params": {"range": "13-17"}}
        ],
        "_req_sets": [[0, 1], [0]]
    });

    assert_eq!(
        review(&query, &client_metadata()),
        json!({"valid": {"options": [[0, 1], [0]], "req_sets": true}})
    );
}

#[wasm_bindgen_test]
fn a_refusal_is_an_answer_and_carries_its_position() {
    let query = json!({
        "id": "nym_attestation",
        "format": "zkp_req",
        "meta": {"source_format": "mso_mdoc", "doctype_value": "eu.europa.ec.eudi.nym_auth.1"},
        // The pre-v0.4 member name: `id` is not `fn_id` (Section 2).
        "_req": [{"id": "pseudonym", "return": "nym"}]
    });

    assert_eq!(
        review(&query, &client_metadata()),
        json!({"error": "item_member_unknown", "item": 0})
    );
}

#[wasm_bindgen_test]
fn an_input_that_is_no_json_is_answered_for() {
    assert_eq!(
        review(&Value::Null, &client_metadata()),
        json!({"error": "dcql_malformed"})
    );
}

#[wasm_bindgen_test]
fn the_verifiers_lists_are_required() {
    let query = json!({
        "id": "q",
        "format": "zkp_req",
        "meta": {"source_format": "mso_mdoc", "doctype_value": "d"},
        "_req": [{"fn_id": "age_check", "params": {"range": "13-17"}}]
    });

    assert_eq!(
        review(&query, &Value::Null),
        json!({"error": "formats_missing"})
    );
}
