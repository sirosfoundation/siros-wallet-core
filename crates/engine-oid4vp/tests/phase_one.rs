#![cfg(feature = "present")]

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
use engine_oid4vp::local::{Delivery, LocalWallet, PresentationOutcome};
use engine_oid4vp::{LocalPresentation, PickerSelection};
use serde_json::{json, Value};
use siros_zkp_catalogues::testing::v07::vectors;

/// OpenID4VP §5.2. The host reviews disclosure to the authenticated client, prefix included.
#[tokio::test]
async fn consent_names_the_verified_client() {
    let (host, _) = exercise(app(), &pid_query(), false).await;
    let consents = host.consents.lock().expect("consents");
    let [screen] = consents.as_slice() else {
        panic!("one consent for the signed request");
    };
    assert_eq!(screen["verifier"]["id"], SAN);
    assert_eq!(screen["verifier"]["type"], "x509_san_dns");
}

/// Catches an offer of a credential the wallet found unusable, such as an expired one. `main`'s
/// matcher left such a credential out before matching (`engine-host-match`'s `match_request`:
/// "an expired or not-yet-valid credential matches nothing").
#[tokio::test]
async fn the_consent_offers_no_credential_the_wallet_found_unusable() {
    let mut expired = pid("1990-01-01");
    expired.id = "expired".to_owned();
    let mut held = wallet(&[expired, pid("1990-01-01")]);
    held.credentials[0].usable = false;
    let host = WalletHost::new(Arc::new(Log::default()), Some(held), Acts::Return);
    let (host, _) = exercise(host, &pid_query(), false).await;
    let consents = host.consents.lock().expect("consents");
    assert_eq!(consents.len(), 1);
    assert_eq!(options(&consents[0]).len(), 1);
    assert_eq!(
        host.signed.lock().expect("asks")[0].key_id.as_deref(),
        Some("pid")
    );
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
async fn run(
    host: WalletHost,
    query: &Value,
    bad_name: bool,
) -> (
    Arc<WalletHost>,
    Arc<Http>,
    Result<(), wmp_core::handler::HandlerError>,
) {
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
    let outcome = flow(Arc::new(Trust::permitting(log)))
        .start_flow(&ctx, &start(json!(link(SAN))))
        .await;
    (host, http, outcome.map(drop))
}

async fn exercise(host: WalletHost, query: &Value, bad_name: bool) -> (Arc<WalletHost>, Arc<Http>) {
    let (host, http, outcome) = run(host, query, bad_name).await;
    outcome.expect("flow ends");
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
async fn a_decline_or_invalid_signature_stops_the_round() {
    let mut query = pid_query();
    let mut second = query["credentials"][0].clone();
    second["id"] = json!("second");
    query["credentials"]
        .as_array_mut()
        .expect("queries")
        .push(second);
    // Both records can use the same registration. An unrelated addition
    // during the prompt leaves that selection and its disclosure intact.
    let mut wallet = app();
    let mut updated = wallet.wallet.clone().expect("wallet");
    let mut other = updated.credentials[0].clone();
    other.id = "unrelated".to_owned();
    updated.credentials.push(other);
    wallet.refreshed = Some(updated);
    let (host, _) = exercise(wallet, &query, false).await;
    assert_eq!(host.consents.lock().expect("consents").len(), 1);
    assert_eq!(host.signed.lock().expect("asks").len(), 2);

    // A withdrawal during the first key operation invalidates the entire response.
    let mut withdrawn = app();
    let mut live = withdrawn.wallet.clone().expect("wallet");
    live.credentials[0].usable = false;
    withdrawn.after_sign = Some(live);
    let (host, http) = exercise(withdrawn, &query, false).await;
    assert_eq!(host.signed.lock().expect("asks").len(), 1);
    assert_eq!(post_error(&http), "access_denied");

    let (host, http) = exercise(
        app().failing("sign", common::Fails::Declined),
        &query,
        false,
    )
    .await;
    assert_eq!(post_error(&http), "access_denied");
    assert_eq!(host.signed.lock().expect("asks").len(), 1);

    let (host, http, outcome) = run(app().forging(), &query, false).await;
    assert!(outcome.is_err());
    assert!(http.posted().is_empty());
    assert_eq!(host.signed.lock().expect("asks").len(), 1);
}

#[tokio::test]
async fn a_credential_withdrawn_during_consent_is_never_signed() {
    let mut host = app();
    let mut updated = host.wallet.clone().expect("wallet");
    // A second registration under the same id must not grant access to the first.
    let mut other = updated.credentials[0].clone();
    other.format = "other".to_owned();
    updated.credentials.push(other);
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
        let mut host = WalletHost::new(Arc::new(Log::default()), Some(wallet(&held)), Acts::Return);
        host.prospective = app().wallet;
        let (host, http) = exercise(host, &pid_query(), true).await;
        assert!(host.status_ids.lock().expect("status").is_empty());
        assert_eq!(post_error(&http), "invalid_request");
        assert!(host.consents.lock().expect("consents").is_empty());
        assert!(host.signed.lock().expect("asks").is_empty());
    }
}

fn picker_wallet() -> WalletHost {
    let mut second = pid("1985-01-02");
    second.id = "second".to_owned();
    WalletHost::new(
        Arc::new(Log::default()),
        Some(wallet(&[pid("1990-01-01"), second])),
        Acts::Return,
    )
}

#[tokio::test]
async fn status_checks_cover_only_viable_options_once_and_review_only_verified_results() {
    let mut host = app();
    let mut candidates = picker_wallet().wallet.expect("candidates");
    let mut other = pid("1975-06-07");
    other.id = "unrelated".to_owned();
    candidates.credentials.extend(wallet(&[other]).credentials);
    host.prospective = Some(candidates);
    // The verified snapshot changes from pid to second. Neither the old
    // snapshot nor the prospective one may reach the review.
    let mut live = picker_wallet().wallet.expect("wallet");
    live.credentials
        .retain(|credential| credential.id == "second");
    host.after_status = Some(live);
    let mut query = pid_query();
    query["credentials"][0]["claims"] = json!([{
        "path": ["birthdate"], "values": ["1990-01-01", "1985-01-02"]
    }]);
    let mut second = query["credentials"][0].clone();
    second["id"] = json!("again");
    let query = json!({"credentials": [query["credentials"][0], second]});
    let (host, _) = exercise(host, &query, false).await;
    assert_eq!(
        *host.status_ids.lock().expect("status"),
        [["pid", "second"]]
    );
    let reviews = host.consents.lock().expect("reviews");
    assert_eq!(reviews.len(), 1);
    assert_eq!(options(&reviews[0]).len(), 2);
    let signatures = host.signed.lock().expect("signatures");
    assert_eq!(signatures.len(), 2);
    assert!(signatures
        .iter()
        .all(|ask| ask.key_id.as_deref() == Some("second")));
}

#[tokio::test]
async fn an_incomplete_set_never_triggers_a_partial_status_check() {
    let mut host = app();
    host.prospective = picker_wallet().wallet;
    let query = pid_query();
    let mut missing = query["credentials"][0].clone();
    missing["id"] = json!("other");
    missing["meta"]["vct_values"] = json!(["urn:other"]);
    let query = json!({"credentials": [query["credentials"][0], missing]});
    let (host, _) = exercise(host, &query, false).await;
    assert!(host.status_ids.lock().expect("status").is_empty());
    assert!(host.consents.lock().expect("reviews").is_empty());
}

#[tokio::test]
async fn failed_status_refresh_or_changed_policy_stops_before_review() {
    let mut changed = app();
    let mut live = changed.wallet.clone().expect("wallet");
    live.wording.locales.push("fr".to_owned());
    changed.after_status = Some(live);
    for mut host in [app().failing("status", common::Fails::Unsupported), changed] {
        host.prospective = host.wallet.clone();
        let (host, http, result) = run(host, &pid_query(), false).await;
        assert!(result.is_err());
        assert_eq!(*host.status_ids.lock().expect("status"), [["pid"]]);
        assert!(host.consents.lock().expect("reviews").is_empty());
        assert!(host.signed.lock().expect("signatures").is_empty());
        assert!(http.posted().is_empty());
    }
}

#[tokio::test]
async fn an_unverified_pick_cannot_reach_review_or_be_substituted() {
    let mut host = app();
    host.prospective = picker_wallet().wallet;
    let picked = PickerSelection::Entries(vec![(0, "second".to_owned())]);
    let (host, result) = present_local(host, &pid_query(), picked).await;
    assert_eq!(*host.status_ids.lock().expect("status"), [["second"]]);
    assert!(matches!(result, PresentationOutcome::Refused { .. }));
    assert!(host.consents.lock().expect("reviews").is_empty());
    assert!(host.signed.lock().expect("signatures").is_empty());
}

async fn present_local(
    host: WalletHost,
    query: &Value,
    selection: PickerSelection,
) -> (Arc<WalletHost>, PresentationOutcome) {
    // Whitespace is part of the original request digest. A JSON round trip changes it.
    let data = serde_json::to_string_pretty(&json!({
        "response_type": "vp_token",
        "response_mode": "dc_api",
        "nonce": NONCE,
        "dcql_query": query,
    }))
    .expect("request");
    let request = LocalPresentation::dc_api(
        "openid4vp-v1-unsigned",
        data,
        "https://client.example.org",
        selection,
    )
    .expect("local request");
    run_local(host, request).await
}

async fn run_local(
    host: WalletHost,
    request: LocalPresentation,
) -> (Arc<WalletHost>, PresentationOutcome) {
    let host = Arc::new(host);
    let ports = context(
        host.clone(),
        Arc::new(Http::new(host.log.clone(), vec![])),
        Arc::new(Sink::default()),
    )
    .ports;
    let wallet = LocalWallet::new(ports, "account".to_owned()).expect("wallet");
    (
        host,
        wallet.present(request).await.expect("local presentation"),
    )
}

#[tokio::test]
async fn only_an_explicit_pick_narrows_the_wallet_review() {
    let picked = PickerSelection::Entries(vec![(0, "second".to_owned())]);
    let (host, result) = present_local(picker_wallet(), &pid_query(), picked).await;
    assert!(
        matches!(result, PresentationOutcome::Presented { credential_ids, delivery: Delivery::DcApi { .. } } if credential_ids == ["second"])
    );
    assert_eq!(
        host.signed.lock().expect("signatures")[0].key_id.as_deref(),
        Some("second")
    );
    assert_eq!(options(&host.consents.lock().expect("reviews")[0]).len(), 1);

    let (host, _) = present_local(picker_wallet(), &pid_query(), PickerSelection::Wallet).await;
    assert_eq!(options(&host.consents.lock().expect("reviews")[0]).len(), 2);
}

#[tokio::test]
async fn a_pick_in_the_wrong_slot_order_never_reaches_consent() {
    let query = pid_query();
    let mut second = query["credentials"][0].clone();
    second["id"] = json!("second");
    let query = json!({"credentials": [query["credentials"][0], second]});
    let ordered = PickerSelection::Entries(vec![(0, "pid".to_owned()), (1, "second".to_owned())]);
    let (_, result) = present_local(picker_wallet(), &query, ordered).await;
    assert!(
        matches!(result, PresentationOutcome::Presented { credential_ids, .. } if credential_ids == ["pid", "second"])
    );

    let reversed = PickerSelection::Entries(vec![(1, "second".to_owned()), (0, "pid".to_owned())]);
    let (host, result) = present_local(picker_wallet(), &query, reversed).await;
    assert!(
        matches!(result, PresentationOutcome::Refused { reason: Some(reason), .. } if reason == "access_denied")
    );
    assert!(host.consents.lock().expect("reviews").is_empty());
    assert!(host.signed.lock().expect("signatures").is_empty());
}

#[tokio::test]
async fn a_withdrawn_pick_after_authentication_cannot_be_substituted() {
    let mut host = picker_wallet();
    host.refreshed = Some(wallet(&[pid("1990-01-01")]));
    let picked = PickerSelection::Entries(vec![(0, "second".to_owned())]);
    let (host, result) = present_local(host, &pid_query(), picked).await;
    let PresentationOutcome::Refused {
        delivery: Delivery::DcApi { response },
        ..
    } = result
    else {
        panic!("no refusal returned to the platform");
    };
    assert_eq!(
        serde_json::from_str::<Value>(response.get()).expect("error")["error"],
        "access_denied"
    );
    assert_eq!(host.consents.lock().expect("reviews").len(), 1);
    assert!(host.signed.lock().expect("signatures").is_empty());
}

#[tokio::test]
async fn the_signed_request_must_name_the_platform_origin() {
    let payload = payload(
        SAN,
        "dc_api",
        &verifier_key(),
        &pid_query(),
        r#","expected_origins":["https://client.example.org"]"#,
    );
    let data = json!({"request": signed_object(&payload)}).to_string();
    let request = |origin: &str| {
        LocalPresentation::dc_api(
            "openid4vp-v1-signed",
            data.clone(),
            origin,
            PickerSelection::Entries(vec![(0, "pid".to_owned())]),
        )
        .expect("signed request")
    };
    let (_, accepted) = run_local(app(), request("https://client.example.org")).await;
    assert!(matches!(accepted, PresentationOutcome::Presented { .. }));
    let (host, denied) = run_local(app(), request("https://other.example.org")).await;
    assert!(matches!(denied, PresentationOutcome::Refused { .. }));
    assert!(host.consents.lock().expect("reviews").is_empty());
    assert!(host.signed.lock().expect("signatures").is_empty());
}
