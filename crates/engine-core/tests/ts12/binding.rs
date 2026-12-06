//! The hash cross-check: the wallet's binding digest is the digest the
//! verifier verifies (wmp-openid4x §3.2.5 requirement 1; OpenID4VP 1.0
//! B.3.3.1), and every refusal on either side pins — the composition
//! mirrored from siros-verifier-core's own `tests/sdjwt.rs` battery,
//! driven from the wallet's side.

use std::sync::Arc;

use super::context::{start, submitted_kb_claims, test_context, Bind, ScriptedHttp, WalletHost};
use super::verifier::{
    flow_params, owf_payment_entry, owf_payment_entry_of_tx, sca_dcql_query, sha256_b64u,
    ts12_payment_entry, verifier_transaction_check, wallet_binding_claims, SPEC_EXAMPLE_ENTRY,
};

/// The wallet's binding digest equals the verifier's expected digest:
/// both hash the entry's raw ASCII bytes — the base64url string exactly
/// as the verifier's array carried it, never a decode of it — and both
/// encode the sha-256 without padding. The two sides reach the same
/// bytes by different crates (the wallet's kryptering path, the
/// verifier's sha2), so the equality is the composition, not a tautology
/// (§3.2.5 requirement 1; B.3.3.1).
#[test]
fn the_wallets_binding_digest_is_the_digest_the_verifier_verifies() {
    let served = vec![ts12_payment_entry(), SPEC_EXAMPLE_ENTRY.to_owned()];
    let claims = wallet_binding_claims(&served, "direct_post");
    let hashes = claims["transaction_data_hashes"]
        .as_array()
        .expect("the hashes ride an array");
    assert_eq!(hashes.len(), served.len(), "one hash per entry, in order");
    for (hash, entry) in hashes.iter().zip(&served) {
        assert_eq!(
            hash.as_str().expect("the hash is a string"),
            sha256_b64u(entry.as_bytes()),
            "the wallet's digest of the raw entry"
        );
    }
    // The verifier's expected set holds exactly these digests.
    verifier_transaction_check(&claims, &served)
        .unwrap_or_else(|refused| panic!("the digests agree: {refused}"));
}

/// §3.2.5 requirement 1's reason: the wallet MUST NOT hash a
/// re-serialization of the decoded entry — key order, whitespace,
/// character escapes and number formatting do not survive it — so a
/// re-serialized entry's digest is not the digest the verifier expects,
/// and the verifier's check refuses it. This is why the engine's
/// verbatim pass-through of the raw strings is the binding's premise.
#[test]
fn a_reserialization_of_an_entry_does_not_satisfy_the_verifier() {
    let served = vec![ts12_payment_entry()];
    let decoded: serde_json::Value =
        serde_json::from_slice(&jose_rs::base64url::decode(&served[0]).expect("the entry decodes"))
            .expect("the entry is JSON");
    // A re-serialization with the members in another order (the writer
    // that emits `payload` first), built by hand: serde_json's own map
    // is key-sorted, so its round trip alone would not move the bytes.
    let text = format!(
        "{{\"payload\":{},\"type\":{},\"credential_ids\":{},\"transaction_data_hashes_alg\":{}}}",
        decoded["payload"],
        decoded["type"],
        decoded["credential_ids"],
        decoded["transaction_data_hashes_alg"],
    );
    let other = jose_rs::base64url::encode(text.as_bytes());
    assert_ne!(other, served[0], "the wire bytes differ");
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&text).expect("the same members"),
        decoded,
        "the same JSON value, other bytes"
    );

    // The wallet binds the RAW entry; the verifier checks against the
    // raw's digest — the re-serialization's digest is not among them.
    let claims = wallet_binding_claims(&served, "direct_post");
    verifier_transaction_check(&claims, &served).expect("the raw bytes bind");
    let rebind = wallet_binding_claims(&[other], "direct_post");
    let refused = verifier_transaction_check(&rebind, &served)
        .expect_err("a re-serialization does not satisfy the verifier");
    assert_eq!(
        refused,
        "the KB-JWT's transaction_data_hashes do not match the served transaction data"
    );
}

/// The flow binds the raw entries end to end: the KB the engine submits
/// carries exactly the served entries' digests, one per entry in the
/// verifier's order, and the verifier's check accepts it — the binding
/// leg of the flow composition, over two served entries of the engine's
/// allow-listed type (neither carrying a per-entry
/// `transaction_data_hashes_alg`: B.3.3.1's default sha-256 governs, and
/// the verifier verifies sha-256 — the alg agreement both sides reach
/// without the member).
#[tokio::test]
async fn the_bound_kb_of_the_flow_passes_the_verifiers_check() {
    let entries = vec![owf_payment_entry(), owf_payment_entry_of_tx("tx-0003")];
    let host = Arc::new(WalletHost::binding());
    let http = Arc::new(ScriptedHttp::new(vec![(
        "https://verifier.example/response".to_owned(),
        engine_ports::HttpResponse {
            status: 200,
            headers: Vec::new(),
            body: br#"{"redirect_uri":"https://verifier.example/done"}"#.to_vec(),
        },
    )]));
    let ctx = test_context(host, http.clone());
    let params = flow_params(&entries, &sca_dcql_query());
    start(&ctx, &params)
        .await
        .expect("the presentation completes");

    let kb = submitted_kb_claims(&http);
    verifier_transaction_check(&kb, &entries)
        .unwrap_or_else(|refused| panic!("the verifier accepts the flow's KB: {refused}"));
    // B.3.3.1: the entries carried no per-entry alg, so the KB carries
    // the hashes under the default sha-256 and names no other alg.
    assert!(kb.get("transaction_data_hashes_alg").is_none());
}

/// The verifier's fail-closed for the wallet that ignored the served
/// entries (siros-verifier-core src/sdjwt.rs: a KB without
/// `transaction_data_hashes` when the request served entries — "the
/// wallet did not bind the served transaction data"): the flow presents
/// anyway, and the verifier's check refuses the presentation. The
/// composition gap this pins is concrete in this repo: the headless
/// adapter's `request_vp` binds no transaction hashes today (see the PR's
/// report), so its presentations die at exactly this check.
#[tokio::test]
async fn a_wallet_that_bound_nothing_is_refused_by_the_verifier() {
    let entries = vec![owf_payment_entry()];
    let host = Arc::new(WalletHost {
        bind: Bind::Nothing,
        ..WalletHost::binding()
    });
    let http = Arc::new(ScriptedHttp::new(vec![(
        "https://verifier.example/response".to_owned(),
        engine_ports::HttpResponse {
            status: 200,
            headers: Vec::new(),
            body: Vec::new(),
        },
    )]));
    let ctx = test_context(host, http.clone());
    let params = flow_params(&entries, &sca_dcql_query());
    start(&ctx, &params)
        .await
        .expect("the presentation completes — the refusal is the verifier's");

    let kb = submitted_kb_claims(&http);
    let refused = verifier_transaction_check(&kb, &entries).expect_err("no hashes are bound");
    assert_eq!(
        refused,
        "the KB-JWT carries no transaction_data_hashes — the wallet did not bind the served transaction data"
    );
}

/// The verifier's refusal for a wallet that bound another transaction:
/// a hash of an entry the verifier never served is not in its expected
/// set (siros-verifier-core's `a_wrong_transaction_hash_refuses`).
#[test]
fn a_wallet_that_bound_another_transaction_is_refused() {
    let served = vec![ts12_payment_entry()];
    let other = wallet_binding_claims(&[owf_payment_entry()], "direct_post");
    let refused =
        verifier_transaction_check(&other, &served).expect_err("a different entry's hash");
    assert_eq!(
        refused,
        "the KB-JWT's transaction_data_hashes do not match the served transaction data"
    );
}

/// The verifier's refusal for a wallet that bound entries the verifier
/// never sent: a request that served no transaction data must not be
/// answered with hashes (siros-verifier-core's
/// `a_kb_hashing_transaction_the_verifier_never_served_refuses`).
#[test]
fn a_wallet_that_bound_unserved_transaction_is_refused() {
    let unserved = wallet_binding_claims(&[ts12_payment_entry()], "direct_post");
    let refused =
        verifier_transaction_check(&unserved, &[]).expect_err("hashes with no served entries");
    assert_eq!(
        refused,
        "the KB-JWT carries transaction_data_hashes but the request served no transaction data"
    );
}

/// EC TS12 v1.0.1 §3.6's claim set composes with the verifier's check:
/// the KB of a TS12 presentation carries `transaction_data_hashes`, the
/// chosen `transaction_data_hashes_alg`, the fresh `jti`, the request's
/// `response_mode` and the `amr` factors — and the verifier's
/// transaction-data check (which reads the hashes) accepts it. The
/// verifier verifies none of §3.6's extra claims today (see the PR's
/// report), so the composition holds: nothing the wallet adds breaks
/// the verifier's rule.
#[test]
fn a_ts12_kb_with_its_section_3_6_claims_passes_the_verifiers_check() {
    let served = vec![ts12_payment_entry()];
    let claims = wallet_binding_claims(&served, "direct_post");
    // §3.6's REQUIRED claims for a TS12 KB, in its example's shape.
    assert_eq!(claims["transaction_data_hashes_alg"], "sha-256");
    assert!(claims.get("jti").is_some_and(serde_json::Value::is_string));
    assert_eq!(claims["response_mode"], "direct_post");
    let amr = claims["amr"].as_array().expect("the amr factors");
    assert!(amr.len() >= 2, "two authentication categories (PSD2)");
    verifier_transaction_check(&claims, &served)
        .unwrap_or_else(|refused| panic!("the §3.6 claim set composes: {refused}"));
}
