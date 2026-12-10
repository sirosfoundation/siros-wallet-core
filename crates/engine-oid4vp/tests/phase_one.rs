//! Phase 1 on the engine: what the consent offers, and the request rules that run before any
//! restart on `main`'s path.

mod common;

use std::sync::Arc;

use common::{
    context, flow, link, ok, payload, pid, pid_query, signed_object, start, verifier_key, wallet,
    Acts, Http, Legacy, Log, Sink, Trust, WalletHost, REQUEST_URI, RESPONSE_URI, SAN,
};
use engine_core::runtime::FlowHandler;
use serde_json::{json, Value};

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
