//! The verifier's authorization request composed with the engine's
//! parse: the entries reach the wallet byte-identical — §3.2.5's premise
//! ("the entry exactly as the verifier sent it"), on which the whole
//! hash binding stands.

use engine_oid4vp_legacy::request::parse_request;
use engine_oid4vp_legacy::types::{ClientIdScheme, ResponseMode};

use super::context::{ScriptedHttp, NONCE, RESPONSE_URI};
use super::verifier::{
    owf_payment_entry, sca_dcql_query, ts12_payment_entry, verifier_hash, verifier_request_object,
    SPEC_EXAMPLE_ENTRY,
};

/// siros-verifier-core's request object — the `x509_hash` client_id, the
/// SD-JWT VC query for the SCA attestation, the transaction data beside
/// its request-level `transaction_data_hashes_alg` — parses, and the
/// entries ride it byte-identical (wmp-openid4x §3.2.5: "the entry
/// exactly as the verifier sent it: the base64url string from the
/// request's `transaction_data` array").
#[tokio::test]
async fn the_verifiers_ts12_request_carries_its_entries_verbatim() {
    let http = ScriptedHttp::new(Vec::new());
    let entries = vec![ts12_payment_entry(), SPEC_EXAMPLE_ENTRY.to_owned()];
    let params = serde_json::json!({
        "request": verifier_request_object(&entries, &sca_dcql_query())
    });
    let request = parse_request(&http, &params)
        .await
        .expect("the request parses");

    // The entries, in the verifier's order, each string byte-identical —
    // the bytes the verifier hashed are the bytes the wallet holds.
    assert_eq!(request.transaction_data_raw, entries);
    // The x509_hash scheme (OpenID4VP 1.0 §5.2.3), the verifier's
    // client_id, the direct_post mode, the nonce and the response URI —
    // the members the engine binds its answer to.
    assert_eq!(request.client_id_scheme, ClientIdScheme::X509Hash);
    assert_eq!(request.client_id, format!("x509_hash:{}", verifier_hash()));
    assert_eq!(request.response_mode, ResponseMode::DirectPost);
    assert_eq!(request.nonce, NONCE);
    assert_eq!(request.response_uri, RESPONSE_URI);
    // The request object was signed, and the engine kept it — the trust
    // evaluation's and the wallet's own verified-request input.
    assert!(request.request_jwt.is_some());
}

/// The engine's admit path over the verifier's request: the entry of the
/// type the engine's allow-list names validates against the query the
/// verifier sent (the flow module drives the same entry end to end).
#[tokio::test]
async fn the_allow_listed_payment_entry_parses_and_validates() {
    let http = ScriptedHttp::new(Vec::new());
    let entries = vec![owf_payment_entry()];
    let params = serde_json::json!({
        "request": verifier_request_object(&entries, &sca_dcql_query())
    });
    let request = parse_request(&http, &params)
        .await
        .expect("the request parses");
    assert_eq!(request.transaction_data_raw, entries);
    engine_oid4vp_legacy::transaction_data::validate_transaction_data(
        &request.transaction_data_raw,
        &request.dcql_query,
    )
    .expect("the allow-listed entry validates");
}

/// The published wire example of wmp-openid4x §3.2.5 — the
/// `urn:eudi:sca:payment:1` entry string, exactly as its example request
/// carried it — rides the verifier's request verbatim: the published
/// vector for the raw string, before any gate.
#[tokio::test]
async fn the_published_entry_string_rides_the_request_verbatim() {
    let http = ScriptedHttp::new(Vec::new());
    let entries = vec![SPEC_EXAMPLE_ENTRY.to_owned()];
    let params = serde_json::json!({
        "request": verifier_request_object(&entries, &sca_dcql_query())
    });
    let request = parse_request(&http, &params)
        .await
        .expect("the request parses");
    assert_eq!(request.transaction_data_raw, vec![SPEC_EXAMPLE_ENTRY]);
}
