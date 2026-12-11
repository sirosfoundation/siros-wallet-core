//! The engine's transaction-data gate: the fail-closed refusals
//! (wmp-openid4x §3.2.5 requirement 3 — the wallet fails the sub-flow on
//! an entry it cannot validate), and the type allow-list's finding.

use std::sync::Arc;

use wmp_core::handler::HandlerError;

use super::context::{start, test_context, ScriptedHttp, WalletHost};
use super::verifier::{
    flow_params, sca_dcql_query, verifier_request_object_with_transaction_data, TS12_TYPES,
};

/// A base64url entry of `json`.
fn entry(json: serde_json::Value) -> String {
    jose_rs::base64url::encode(json.to_string().as_bytes())
}

/// The flow over a request whose `transaction_data` array is `entries`:
/// what the orchestrator observes when the wallet refuses.
async fn flow_error_of(entries: Vec<String>) -> String {
    let host = Arc::new(WalletHost::binding());
    let http = Arc::new(ScriptedHttp::new(Vec::new()));
    let ctx = test_context(host, http);
    let params = flow_params(&entries, &sca_dcql_query());
    let error = start(&ctx, &params).await.expect_err("the flow refuses");
    let HandlerError::Rpc(rpc) = error else {
        panic!("a flow error, not a transport fault: {error:?}");
    };
    rpc.data
        .as_deref()
        .and_then(|data| serde_json::from_str::<serde_json::Value>(data.get()).ok())
        .and_then(|data| {
            data.get("reason")
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned)
        })
        .unwrap_or_default()
}

/// §3.2.5 requirement 3: the wallet fails the sub-flow on an entry it
/// cannot decode — the refusal names the entry's position
/// (`InvalidEncoding`).
#[tokio::test]
async fn an_entry_that_is_not_base64url_fails_the_sub_flow() {
    let reason = flow_error_of(vec!["not-base64!!!".to_owned()]).await;
    assert!(reason.contains("not valid base64url"), "{reason}");
}

/// §3.2.5 requirement 3: an entry whose bytes are not a JSON object with
/// a `type` fails the sub-flow (`InvalidJson`).
#[tokio::test]
async fn an_entry_without_a_type_fails_the_sub_flow() {
    let reason = flow_error_of(vec![entry(serde_json::json!({
        "credential_ids": ["pay"]
    }))])
    .await;
    assert!(reason.contains("not a JSON object with a type"), "{reason}");
}

/// The wallet-side guard of the credential binding (§3.2.5's
/// `credential_ids`: "the DCQL credential query ids the entry is bound
/// to"): an entry naming a query the verifier's request does not carry
/// fails the sub-flow — the engine checks it against the DCQL query the
/// same request object carried.
#[tokio::test]
async fn an_entry_naming_a_query_the_request_does_not_carry_fails_the_sub_flow() {
    let reason = flow_error_of(vec![entry(serde_json::json!({
        "type": "owf_payment_initiation",
        "credential_ids": ["absent-query"]
    }))])
    .await;
    assert!(reason.contains("not a JSON object with a type"), "{reason}");
}

/// §3.2.5 requirement 3 and OID4VP's rule for one unrecognized type: an
/// entry of a type no allow-list names fails the sub-flow, and the
/// refusal names the type (`UnsupportedType`) — the verifier is then
/// answered `invalid_transaction_data`, never a presentation that binds
/// nothing.
#[tokio::test]
async fn an_entry_of_an_unlisted_type_fails_the_sub_flow() {
    let reason = flow_error_of(vec![entry(serde_json::json!({
        "type": "https://standardsbody.org/eudiw-trx/not-a-type",
        "credential_ids": ["pay"]
    }))])
    .await;
    assert!(reason.contains("unsupported type"), "{reason}");
    assert!(
        reason.contains("https://standardsbody.org/eudiw-trx/not-a-type"),
        "{reason}"
    );
}

/// The four types of EC TS12 v1.0.1 §4.3 — the types the verifier's
/// TS12 deployments arms and this wallet's own rulebooks implement
/// (`siros-transaction-data`, `Ts12Type::ALL`) — pass the engine's
/// `KNOWN_TRANSACTION_DATA_TYPES` allow-list, and the flow presents:
/// the composition between siros-verifier-core's request and this
/// wallet's engine reaches the wallet's TS12 stack for every
/// TS12-typed entry (the finding this test pinned is fixed: the
/// allow-list carried no EC TS12 type).
#[tokio::test]
async fn the_ts12_types_pass_the_engines_type_gate() {
    for ty in TS12_TYPES {
        let entry = jose_rs::base64url::encode(
            serde_json::json!({
                "type": ty,
                "credential_ids": ["pay"],
                "transaction_data_hashes_alg": ["sha-256"],
                "payload": {"transaction_id": "tx-0001"}
            })
            .to_string()
            .as_bytes(),
        );
        let host = Arc::new(WalletHost::binding());
        // The verifier's §14.2-style completion answer, as the flow
        // module's success paths script it: the gate's focus is the
        // type allow-list, but the flow runs to the submission once the
        // gate passes, so the response_uri must answer.
        let http = Arc::new(ScriptedHttp::new(vec![(
            "https://verifier.example/response".to_owned(),
            engine_ports::HttpResponse {
                status: 200,
                headers: Vec::new(),
                body: br#"{"redirect_uri":"https://verifier.example/done"}"#.to_vec(),
            },
        )]));
        let ctx = test_context(host, http);
        let params = flow_params(&[entry], &sca_dcql_query());
        start(&ctx, &params)
            .await
            .unwrap_or_else(|error| panic!("the {ty} entry presents: {error:?}"));
    }
}

/// The engine's own fail-closed rule — "JSON `null` is a type error
/// (the fail-closed rule), not an absent value"
/// (engine-core/src/oid4vp/transaction_data.rs, the P0.6-verified
/// behaviour; `TransactionDataError::Null`) — is wired into the
/// request parse: a request object carrying `"transaction_data": null`
/// is refused, never read as an empty array and presented without
/// binding anything (the finding this test pinned is fixed: the parse
/// calls the rule).
#[tokio::test]
async fn a_transaction_data_null_fails_the_sub_flow() {
    let host = Arc::new(WalletHost::binding());
    let http = Arc::new(ScriptedHttp::new(vec![(
        "https://verifier.example/response".to_owned(),
        engine_ports::HttpResponse {
            status: 200,
            headers: Vec::new(),
            body: br#"{"redirect_uri":"https://verifier.example/done"}"#.to_vec(),
        },
    )]));
    let ctx = test_context(host, http);
    let request =
        verifier_request_object_with_transaction_data(serde_json::Value::Null, &sca_dcql_query());
    let params = serde_json::value::RawValue::from_string(
        serde_json::json!({ "request": request }).to_string(),
    )
    .map(|raw| wmp_core::methods::FlowStartParams {
        wmp: wmp_core::types::Metadata::default(),
        flow_id: "flow-ts12-1".to_owned(),
        flow_type: "oid4vp".to_owned(),
        params: Some(raw),
        timeout: None,
    })
    .expect("the flow params serialize");
    start(&ctx, &params)
        .await
        .expect_err("null transaction_data is a type error, not an absent member (P0.6)");
}
