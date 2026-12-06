//! The engine's presentation flow over the verifier's request: the host
//! asks carry the served entries verbatim, the wallet's bound KB passes
//! the verifier's check, and the sign-stage refusal answers the verifier
//! `invalid_transaction_data` (wmp-openid4x §2.3).

use std::sync::Arc;

use super::context::{
    start, submitted_kb_claims, test_context, ScriptedHttp, WalletHost, NONCE, RESPONSE_URI,
};
use super::verifier::{
    flow_params, owf_payment_entry, sca_dcql_query, ts12_payment_entry, verifier_transaction_check,
};

/// The verifier's answer to the wallet's submission: the §14.2-style
/// completion redirect.
fn verifier_answer() -> (String, engine_ports::HttpResponse) {
    (
        RESPONSE_URI.to_owned(),
        engine_ports::HttpResponse {
            status: 200,
            headers: Vec::new(),
            body: br#"{"redirect_uri":"https://verifier.example/done"}"#.to_vec(),
        },
    )
}

/// The happy path through both implementations (wmp-openid4x §3.2.5; EC
/// TS12 v1.0.1 §3.6): the verifier serves its entries in the signed
/// request, the engine's flow validates them, every host ask carries them
/// byte-identical, the wallet binds their digests into the KB, and the
/// verifier's transaction-data check — the rule its `sdjwt.rs`
/// verification applies to the presentation — accepts the KB.
///
/// The entry is the engine's allow-listed payment type
/// (`owf_payment_initiation`): the one transaction type the gate admits
/// today. The TS12-typed happy path is the finding the gate module
/// carries.
#[tokio::test]
async fn the_verifiers_transaction_data_request_presents_and_binds() {
    let entries = vec![owf_payment_entry()];
    let host = Arc::new(WalletHost::binding());
    let http = Arc::new(ScriptedHttp::new(vec![verifier_answer()]));
    let ctx = test_context(host.clone(), http.clone());
    let params = flow_params(&entries, &sca_dcql_query());

    start(&ctx, &params)
        .await
        .expect("the presentation completes");

    // §3.2.5's premise through the engine: the match, consent and sign
    // asks each carry the entries exactly as the verifier sent them —
    // the bytes the wallet hashes are the bytes the verifier hashed.
    let matches = host.matches.lock().expect("the match asks");
    assert_eq!(matches.len(), 1);
    assert_eq!(matches[0].transaction_data, entries);
    drop(matches);
    let consents = host.consents.lock().expect("the consent asks");
    assert_eq!(consents.len(), 1);
    assert_eq!(consents[0].transaction_data, entries);
    drop(consents);
    let vps = host.vps.lock().expect("the sign asks");
    assert_eq!(vps.len(), 1);
    assert_eq!(vps[0].transaction_data, entries);
    assert_eq!(vps[0].nonce, NONCE);
    // The request's response_mode reaches the wallet's presenter —
    // EC TS12 §3.6 puts it in the KB.
    assert_eq!(
        vps[0]
            .verified_request
            .as_ref()
            .expect("the verified request")
            .response_mode,
        "direct_post"
    );
    drop(vps);

    // The verifier's check over the submitted presentation's KB passes:
    // the wallet bound exactly the served entries' digests.
    let kb = submitted_kb_claims(&http);
    verifier_transaction_check(&kb, &entries)
        .unwrap_or_else(|refused| panic!("the verifier accepts the bound KB: {refused}"));
}

/// The TS12 happy path — the verifier's `urn:eudi:sca:payment:1` entry
/// (EC TS12 v1.0.1 §4.3.1) presented and bound.
///
/// FINDING (reported, not forced): the engine's type gate refuses the
/// entry today — `KNOWN_TRANSACTION_DATA_TYPES` names only
/// `owf_payment_initiation` — so the flow ends in a refusal before the
/// wallet's TS12 stack (which implements all four §4.3 rulebooks) ever
/// runs. Un-ignored, this passes the day the allow-list carries the TS12
/// types; the binding modules already prove the hash composition for
/// these entries.
#[ignore = "the engine's KNOWN_TRANSACTION_DATA_TYPES lists no EC TS12 type — see the PR's report"]
#[tokio::test]
async fn the_verifiers_ts12_payment_request_presents_and_binds() {
    let entries = vec![ts12_payment_entry()];
    let host = Arc::new(WalletHost::binding());
    let http = Arc::new(ScriptedHttp::new(vec![verifier_answer()]));
    let ctx = test_context(host, http.clone());
    let params = flow_params(&entries, &sca_dcql_query());

    start(&ctx, &params)
        .await
        .expect("the TS12 presentation completes");
    let kb = submitted_kb_claims(&http);
    // The verifier's check passes, and the KB carries §3.6's claims: the
    // hashes, the chosen alg, the fresh `jti`, the request's
    // `response_mode`, and the `amr` factors.
    verifier_transaction_check(&kb, &entries)
        .unwrap_or_else(|refused| panic!("the verifier accepts the TS12 KB: {refused}"));
    assert_eq!(
        kb["transaction_data_hashes_alg"], "sha-256",
        "the entry carried its hashes_alg (EC TS12 §4.2)"
    );
    assert!(kb.get("jti").is_some_and(serde_json::Value::is_string));
    assert_eq!(kb["response_mode"], "direct_post");
    assert!(kb.get("amr").is_some_and(serde_json::Value::is_array));
}

/// §2.3's verifier-facing report and the engine's mapping: when the
/// wallet's presenter refuses the presentation ask with the allowlisted
/// `UNSUPPORTED_TRANSACTION_DATA` code — the client's judgement of a
/// transaction type only it can judge (the P0.6 nuance; the engine's
/// gate passed, the presenter refused) — the verifier is answered
/// `invalid_transaction_data`, never `access_denied` and never a
/// presentation without the binding.
#[tokio::test]
async fn the_presenters_transaction_type_refusal_answers_invalid_transaction_data() {
    let entries = vec![owf_payment_entry()];
    let host = Arc::new(WalletHost::with_unsupported_transaction_data());
    let http = Arc::new(ScriptedHttp::new(vec![verifier_answer()]));
    let ctx = test_context(host, http.clone());
    let params = flow_params(&entries, &sca_dcql_query());

    start(&ctx, &params)
        .await
        .expect("the refusal completes the flow");
    let body = super::context::form_member(&http, "error");
    assert_eq!(
        body, "invalid_transaction_data",
        "the verifier is told invalid_transaction_data, not access_denied"
    );
    let seen = http.seen.lock().expect("the requests record");
    assert_eq!(seen.len(), 1, "one error POST, no presentation");
    assert!(
        !String::from_utf8_lossy(&seen[0].body).contains("vp_token="),
        "no presentation without the binding"
    );
}

/// The format constraint (EC TS12 v1.0.1 §1.2: this version covers
/// SD-JWT VC only; wmp-openid4x §3.2.5 requirement 4): an entry bound
/// to a query of another format fails the sub-flow — the wallet's own
/// rule (`siros-transaction-data` select.rs, `Incompatibility::Format`:
/// "transaction data binds into an SD-JWT VC's KB-JWT only") refuses the
/// match, the engine never presents, and the verifier is left waiting on
/// no presentation that would bind nothing.
#[tokio::test]
async fn an_entry_for_a_non_sd_jwt_format_fails_the_sub_flow() {
    let entry = super::verifier::ts12_entry(
        "owf_payment_initiation",
        &["mdoc-pay"],
        None,
        serde_json::json!({"transaction_id": "tx-0003"}),
    );
    // The verifier's query for an mdoc attestation, the entry naming it.
    let query = serde_json::json!({
        "credentials": [{
            "id": "mdoc-pay",
            "format": "mso_mdoc",
            "meta": {"doctype_values": ["org.example.sca"]}
        }]
    });
    let host = Arc::new(WalletHost::with_match_refusal(
        "transaction_data_format_unsupported: transaction data binds into an SD-JWT VC's KB-JWT only",
    ));
    let http = Arc::new(ScriptedHttp::new(Vec::new()));
    let ctx = test_context(host, http);
    let params = flow_params(&[entry], &query);

    // The sub-flow fails — the wallet presents nothing.
    start(&ctx, &params)
        .await
        .expect_err("a non-SD-JWT-VC binding fails the sub-flow (EC TS12 §1.2)");
}
