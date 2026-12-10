//! Phase 1 on the engine: what the consent offers, and the request rules that run before any
//! restart on `main`'s path.

mod common;

use std::sync::Arc;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use common::zkp::{nym_host, zkp_metadata, zkp_query};
use common::{
    context, context_at, flow, link, ok, payload, pid, pid_query, signed_object, start,
    verifier_key, wallet, Acts, Http, Legacy, Log, Permitting, Sink, Trust, WalletHost, NONCE,
    REQUEST_URI, RESPONSE_URI, SAN, STATE,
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
    flow(
        Arc::new(Trust::permitting(Arc::clone(&log))),
        Arc::new(Legacy::default()),
    )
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

/// Catches a `zkp_req` request that reaches `main`'s path past a rule phase 1 refuses it under. A
/// host that does not prove keeps `main`'s path for such a request; the core's request rules run
/// before the restart, so each refusal stays final, as on a host that proves (design §10.4). The
/// oracles: the nym_auth rulebook's "Non-disclosure" ("A query that asks for either is invalid"),
/// and OpenID4VP 1.0 §5.1's transaction data, whose `type` the wallet must support and whose
/// `credential_ids` reference requested Credentials.
#[tokio::test]
async fn phase_ones_request_rules_run_before_the_zkp_req_restart() {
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
        let legacy = Arc::new(Legacy::default());
        let sink = Arc::new(Sink::default());
        let ctx = context_at(
            Arc::new(nym_host(&log, vector, None)),
            http,
            Arc::clone(&sink),
            Arc::new(Permitting),
            engine_ports::RegistrationPolicyMode::Notify,
            vector.proof_time().unix(),
        );
        flow(
            Arc::new(Trust::permitting(Arc::clone(&log))),
            Arc::clone(&legacy),
        )
        .start_flow(&ctx, &start(json!(link(SAN))))
        .await
        .unwrap_or_else(|e| panic!("{row}: {e:?}"));
        assert_eq!(
            *legacy.starts.lock().expect("starts"),
            0,
            "{row}: {:?}",
            log.lines()
        );
        let completion = sink.completion().unwrap_or(Value::Null);
        assert_eq!(completion["refused"], json!(true), "{row}: {completion}");
        assert_eq!(log.posts(), 1, "{row}: {:?}", log.lines());
    }
}
