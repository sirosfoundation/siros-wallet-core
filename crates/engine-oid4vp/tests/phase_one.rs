//! Phase 1 on the engine: what the consent offers, and the request rules that run before checking host capabilities.

mod common;

use std::sync::Arc;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use common::zkp::{nym_host, zkp_metadata, zkp_query};
use common::{
    context, context_at, flow, link, ok, payload, pid, pid_query, signed_object, start,
    verifier_key, wallet, Acts, Http, Log, Permitting, Sink, Trust, WalletHost, NONCE, REQUEST_URI,
    RESPONSE_URI, SAN, STATE,
};
use engine_core::runtime::FlowHandler;
use serde_json::{json, Value};
use siros_zkp_catalogues::testing::v07::vectors;

/// Catches an offer of a credential the wallet found unusable, such as an expired one. `main`'s
/// matcher left such a credential out before matching (`engine-host-match`'s `match_request`:
/// "an expired or not-yet-valid credential matches nothing").
#[tokio::test]
async fn the_consent_offers_no_credential_the_wallet_found_unusable() {
    let log = Arc::new(Log::default());
    let object = signed_object(&payload(
        SAN,
        "direct_post",
        &verifier_key(),
        &pid_query(),
        "",
    ));
    let http = Arc::new(Http::new(
        Arc::clone(&log),
        vec![
            (
                REQUEST_URI.to_owned(),
                ok("application/oauth-authz-req+jwt", object),
            ),
            (RESPONSE_URI.to_owned(), ok("application/json", "{}")),
        ],
    ));
    let mut expired = pid("1990-01-01");
    expired.id = "expired".to_owned();
    let mut held = wallet(&[expired, pid("1990-01-01")]);
    held.credentials[0].usable = false;
    let host = Arc::new(WalletHost::new(Arc::clone(&log), Some(held), Acts::Return));
    let ctx = context(Arc::clone(&host), http, Arc::new(Sink::default()));
    flow(Arc::new(Trust::permitting(Arc::clone(&log))))
        .start_flow(&ctx, &start(json!(link(SAN))))
        .await
        .expect("the flow ends");
    let consents = host.consents.lock().expect("consents").clone();
    let [screens] = consents.as_slice() else {
        panic!("one consent: {:?}", log.lines())
    };
    let offered: Vec<String> = options(screens)
        .iter()
        .map(|id| {
            let record: Value = serde_json::from_str(id).expect("a record id");
            record[1].as_str().expect("the credential").to_owned()
        })
        .collect();
    assert_eq!(offered, ["pid"], "{screens}");
}

/// Every option id of the consent screens.
fn options(screens: &Value) -> Vec<String> {
    screens["plans"]
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(|plan| plan["slots"].as_array().into_iter().flatten())
        .flat_map(|slot| slot["options"].as_array().into_iter().flatten())
        .map(|option| option["id"].as_str().expect("an id").to_owned())
        .collect()
}

/// Phase 1 refuses invalid requests even on a host without a prover. The
/// oracles: the nym_auth rulebook's "Non-disclosure" ("A query that asks for either is invalid"),
/// and OpenID4VP 1.0 §5.1's transaction data, whose `type` the wallet must support and whose
/// `credential_ids` reference requested Credentials.
#[tokio::test]
async fn phase_one_checks_requests_before_host_proof_capabilities() {
    let vector = &vectors()[0];
    let bsc = json!({"id": "mdoc", "format": "mso_mdoc",
        "meta": {"doctype_value": "eu.europa.ec.eudi.pid.1"},
        "claims": [{"path": ["eu.nym_auth.v1", "bsc"]}]});
    let entry =
        URL_SAFE_NO_PAD.encode(r#"{"type":"urn:example:unknown:1","credential_ids":["missing"]}"#);
    let rows: [(&str, Vec<Value>, Option<Value>); 2] = [
        (
            "an mso_mdoc query for bsc",
            vec![zkp_query(vector), bsc],
            None,
        ),
        (
            "an unknown type, its credential_ids naming no query",
            vec![zkp_query(vector)],
            Some(json!([entry])),
        ),
    ];
    for (row, queries, transaction_data) in rows {
        let mut payload = json!({
            "client_id": SAN,
            "response_type": "vp_token",
            "response_mode": "direct_post.jwt",
            "nonce": NONCE,
            "response_uri": RESPONSE_URI,
            "state": STATE,
            "client_metadata": zkp_metadata(vector),
            "dcql_query": {"credentials": queries},
        });
        if let Some(entries) = transaction_data {
            payload["transaction_data"] = entries;
        }
        let log = Arc::new(Log::default());
        let http = Arc::new(Http::new(
            Arc::clone(&log),
            vec![
                (
                    REQUEST_URI.to_owned(),
                    ok(
                        "application/oauth-authz-req+jwt",
                        signed_object(&payload.to_string()),
                    ),
                ),
                (RESPONSE_URI.to_owned(), ok("application/json", "{}")),
            ],
        ));
        let sink = Arc::new(Sink::default());
        let ctx = context_at(
            Arc::new(nym_host(&log, vector, None)),
            http,
            Arc::clone(&sink),
            Arc::new(Permitting),
            engine_ports::RegistrationPolicyMode::Notify,
            vector.proof_time().unix(),
        );
        flow(Arc::new(Trust::permitting(Arc::clone(&log))))
            .start_flow(&ctx, &start(json!(link(SAN))))
            .await
            .unwrap_or_else(|e| panic!("{row}: {e:?}"));
        let completion = sink.completion().unwrap_or(Value::Null);
        assert_eq!(completion["refused"], json!(true), "{row}: {completion}");
        assert_eq!(log.posts(), 1, "{row}: {:?}", log.lines());
    }
}

/// A signed request, through the real flow with a scripted wallet and verifier.
async fn exercise(host: WalletHost, query: &Value, bad_name: bool) -> (Arc<WalletHost>, Arc<Http>) {
    let log = host.log.clone();
    let mut request: Value =
        serde_json::from_str(&payload(SAN, "direct_post", &verifier_key(), query, ""))
            .expect("request");
    if bad_name {
        request["client_metadata"]["client_name"] = json!(123);
    }
    let http = Arc::new(Http::new(
        log.clone(),
        vec![
            (
                REQUEST_URI.to_owned(),
                ok(
                    "application/oauth-authz-req+jwt",
                    signed_object(&request.to_string()),
                ),
            ),
            (RESPONSE_URI.to_owned(), ok("application/json", "{}")),
        ],
    ));
    let host = Arc::new(host);
    let ctx = context(host.clone(), http.clone(), Arc::new(Sink::default()));
    flow(Arc::new(Trust::permitting(log)))
        .start_flow(&ctx, &start(json!(link(SAN))))
        .await
        .expect("flow ends");
    (host, http)
}

fn post_error(http: &Http) -> String {
    let posts = http.posted();
    assert_eq!(posts.len(), 1);
    posts
        .iter()
        .flatten()
        .find(|(k, _)| k == "error")
        .expect("error")
        .1
        .clone()
}

fn app() -> WalletHost {
    WalletHost::new(
        Arc::new(Log::default()),
        Some(wallet(&[pid("1990-01-01")])),
        Acts::Return,
    )
}

#[tokio::test]
async fn declining_the_first_signature_stops_the_round() {
    let mut query = pid_query();
    let mut second = query["credentials"][0].clone();
    second["id"] = json!("second");
    query["credentials"]
        .as_array_mut()
        .expect("queries")
        .push(second);
    let (host, http) = exercise(
        app().failing("sign", common::Fails::Declined),
        &query,
        false,
    )
    .await;
    assert_eq!(post_error(&http), "access_denied");
    assert_eq!(host.signed.lock().expect("asks").len(), 1);
}

#[tokio::test]
async fn a_credential_withdrawn_during_consent_is_never_signed() {
    let mut host = app();
    let mut updated = host.wallet.clone().expect("wallet");
    updated.credentials[0].usable = false;
    host.refreshed = Some(updated);
    let (host, http) = exercise(host, &pid_query(), false).await;
    assert!(host.signed.lock().expect("asks").is_empty());
    assert_eq!(post_error(&http), "access_denied");
}

#[tokio::test]
async fn a_changed_disclosure_under_the_same_id_needs_fresh_consent() {
    let mut host = app();
    host.refreshed = Some(wallet(&[pid("2001-02-03")]));
    let mut query = pid_query();
    query["credentials"][0]["claims"][0]["path"] = json!(["birthdate"]);
    let (host, _) = exercise(host, &query, false).await;
    let consents = host.consents.lock().expect("consents");
    assert_eq!(consents.len(), 2);
    assert_ne!(options(&consents[0]), options(&consents[1]));
    assert_eq!(host.signed.lock().expect("asks").len(), 1);
    assert_eq!(
        host.log
            .lines()
            .iter()
            .filter(|l| l.ends_with(REQUEST_URI))
            .count(),
        1
    );
}

#[tokio::test]
async fn invalid_verifier_display_is_independent_of_wallet_contents() {
    for held in [vec![pid("1990-01-01")], vec![]] {
        let host = WalletHost::new(Arc::new(Log::default()), Some(wallet(&held)), Acts::Return);
        let (host, http) = exercise(host, &pid_query(), true).await;
        assert_eq!(post_error(&http), "invalid_request");
        assert!(host.consents.lock().expect("consents").is_empty());
        assert!(host.signed.lock().expect("asks").is_empty());
    }
}

#[tokio::test]
async fn an_available_sibling_format_cannot_authorize_a_withdrawn_form() {
    let mut host = app();
    let mut updated = host.wallet.clone().expect("wallet");
    let mut sibling = updated.credentials[0].clone();
    sibling.format = "other_format".to_owned();
    updated.credentials[0].usable = false;
    updated.credentials.push(sibling);
    host.refreshed = Some(updated);
    let (host, http) = exercise(host, &pid_query(), false).await;
    assert!(host.signed.lock().expect("asks").is_empty());
    assert_eq!(post_error(&http), "access_denied");
}

#[tokio::test]
async fn a_new_unselected_credential_does_not_repeat_the_prompt() {
    let mut host = app();
    let mut updated = host.wallet.clone().expect("wallet");
    let mut additional = updated.credentials[0].clone();
    additional.id = "additional".to_owned();
    updated.credentials.insert(0, additional);
    host.refreshed = Some(updated);
    let (host, _) = exercise(host, &pid_query(), false).await;
    assert_eq!(host.consents.lock().expect("consents").len(), 1);
    let signed = host.signed.lock().expect("asks");
    assert_eq!(signed.len(), 1);
    assert_eq!(signed[0].key_id.as_deref(), Some("pid"));
}
