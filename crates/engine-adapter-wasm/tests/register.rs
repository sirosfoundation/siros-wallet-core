//! `registerCredential` in the page: engine-host-match's registration over the JS boundary. The
//! oracle is engine-host-match's `register` on the same input.

#![cfg(target_arch = "wasm32")]

use engine_host_match::{register, Provisioned, Registration, Resolved, StoreCredential};
use siros_openid4vp::host::Timestamp;
use siros_openid4vp::json::Node;
use siros_trust::TrustStore;
use wasm_bindgen::prelude::*;
use wasm_bindgen_test::*;

/// 2026-12-10T00:00:00Z.
const NOW: f64 = 1_796_860_800.0;

/// Catches the page's registration diverging from the host's: the credential's members, the
/// time or the trust store read otherwise at the JS boundary, or the answer reshaped there.
#[wasm_bindgen_test]
fn the_page_registers_as_the_host_projection_does() {
    let view = Node::parse(
        r#"{"type": "https://credentials.example.com/identity_credential", "metadata": {}, "values": {"given_name": "Jane"}, "alg": "ES256", "key_alg": "ES256"}"#,
    )
    .expect("a view");
    let data = siros_testkit::sd_jwt_issuer::issue(&view).expect("an SD-JWT");
    let type_metadata = r#"{"display": [{"locale": "en", "name": "Identity"}]}"#;
    let stored = serde_json::json!({
        "id": "held",
        "format": "dc+sd-jwt",
        "data": data,
        "key_id": "key-1",
        "type_metadata": type_metadata,
    });
    let stored = js_sys::JSON::parse(&stored.to_string()).expect("a JS object");
    let registered =
        engine_adapter_wasm::register::register_credential(stored, None, NOW).expect("registers");
    let registered: serde_json::Value = serde_json::from_str(
        &js_sys::JSON::stringify(&registered)
            .expect("stringifies")
            .as_string()
            .expect("a string"),
    )
    .expect("JSON");

    let trust = TrustStore::parse("[]").expect("the empty store");
    let host = match register(
        &StoreCredential {
            store_id: "held".to_owned(),
            format: "dc+sd-jwt".to_owned(),
            data,
            binding_kid: Some("key-1".to_owned()),
        },
        &Resolved {
            type_metadata: Some(type_metadata),
            ..Resolved::default()
        },
        Provisioned {
            trust: &trust,
            now: Timestamp(1_796_860_800),
        },
    ) {
        Some(Registration::Registered(forms)) => forms.into_iter().collect::<Vec<_>>(),
        other => panic!("the host registers, got {other:?}"),
    };
    assert_eq!(
        registered,
        serde_json::json!({"registered": serde_json::to_value(&host).expect("JSON")}),
        "the host's registration"
    );

    // Every member `StoredCredential` declares: the page's object reads whole.
    let declared = serde_json::json!({
        "id": "held",
        "format": "dc+sd-jwt",
        "data": siros_testkit::sd_jwt_issuer::issue(&view).expect("an SD-JWT"),
        "key_id": "key-1",
        "type_metadata": type_metadata,
        "extends": ["https://credentials.example.com/base"],
        "issuer_display": r#"[{"locale": "en", "name": "Issuer"}]"#,
        "configuration": r#"{"display": [{"locale": "en", "name": "Identity"}]}"#,
        "response": r#"{"display": [{"locale": "en", "name": "Identity"}]}"#,
    });
    let declared = js_sys::JSON::parse(&declared.to_string()).expect("a JS object");
    engine_adapter_wasm::register::register_credential(declared, None, NOW)
        .expect("every declared member reads");

    // A member `StoredCredential` does not declare is refused: `keyId` for `key_id` would
    // register the credential unbound.
    let misnamed = serde_json::json!({
        "id": "held",
        "format": "dc+sd-jwt",
        "data": siros_testkit::sd_jwt_issuer::issue(&view).expect("an SD-JWT"),
        "keyId": "key-1",
    });
    let misnamed = js_sys::JSON::parse(&misnamed.to_string()).expect("a JS object");
    let refusal = engine_adapter_wasm::register::register_credential(misnamed, None, NOW)
        .expect_err("an unknown member");
    let refusal = refusal.as_string().expect("a reason");
    // The refusal names the member, whatever the parser's wording.
    assert!(refusal.contains("keyId"), "{refusal}");

    let unread = serde_json::json!({"id": "held", "format": "jwt_vc_json", "data": "e30"});
    let unread = js_sys::JSON::parse(&unread.to_string()).expect("a JS object");
    assert_eq!(
        engine_adapter_wasm::register::register_credential(unread, None, NOW),
        Ok(JsValue::NULL),
        "a format without a plug-in registers nothing"
    );
}

/// A mixed snapshot keeps its slots even when a format is missing or a credential fails.
#[wasm_bindgen_test]
fn a_batch_preserves_order_metadata_and_per_credential_failures() {
    let view = Node::parse(
        r#"{"type":"https://credentials.example.com/identity_credential","metadata":{},"values":{"given_name":"Jane"},"alg":"ES256","key_alg":"ES256"}"#,
    ).unwrap();
    let data = siros_testkit::sd_jwt_issuer::issue(&view).unwrap();
    let inputs = serde_json::json!([
        {"id":"unsupported","format":"example","data":""},
        {"id":"bad","format":"dc+sd-jwt","data":"invalid"},
        {"id":"valid","format":"dc+sd-jwt","data":data,"key_id":"key",
          "type_metadata":r#"{"display":[{"locale":"en","name":"Identity"}]}"#}
    ]);
    let js = js_sys::JSON::parse(&inputs.to_string()).unwrap();
    let result = engine_adapter_wasm::register::register_credentials(js, None, NOW).unwrap();
    let rows: serde_json::Value = serde_json::from_str(
        &js_sys::JSON::stringify(&result)
            .unwrap()
            .as_string()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(rows.as_array().unwrap().len(), 3);
    assert!(rows[0].is_null());
    assert!(rows[1]["unusable"].is_string());
    let form = &rows[2]["registered"][0];
    assert_eq!(form["id"], "valid");
    assert_eq!(form["bound"], true);
    assert_eq!(form["usable"], true);
    assert!(form["view"].as_str().unwrap().contains("Identity"));
}
