#![cfg(feature = "present")]

//! Exercise the captured GDC link and signed Request Object at the time of issuance.
//! All HTTP runs against the scripted transport, including the response to the verifier.

mod common;

use std::sync::Arc;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use common::{
    context_at, flow, ok, start, wallet, Acts, Http, Log, Permitting, Sink, Trust, WalletHost,
};
use engine_core::runtime::FlowHandler;
use engine_ports::RegistrationPolicyMode;
use serde_json::{json, Value};
use siros_testkit::fixtures::Held;

const LINK: &str = include_str!("fixtures/gdc-repro/link.txt");
const OBJECT: &str = include_str!("fixtures/gdc-repro/reqobj");

fn part(text: &str, index: usize) -> Value {
    let encoded = text.split('.').nth(index).expect("JOSE segment");
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(encoded).expect("base64url")).expect("JSON")
}

#[tokio::test]
async fn the_gdc_link_authenticates_and_presents_to_its_bound_endpoint() {
    let (_, query) = LINK.trim().split_once('?').expect("GDC link");
    let link: Value = serde_urlencoded::from_str(query).expect("GDC parameters");
    let request_uri = link["request_uri"].as_str().expect("Request URI");
    let request = part(OBJECT, 1);
    let response_uri = request["response_uri"].as_str().expect("Response URI");
    let log = Arc::new(Log::default());
    let http = Arc::new(Http::new(
        log.clone(),
        vec![
            (
                request_uri.to_owned(),
                ok("application/oauth-authz-req+jwt", OBJECT.trim()),
            ),
            (response_uri.to_owned(), ok("application/json", "{}")),
        ],
    ));
    let pid = Held::new(
        "pid",
        "dc+sd-jwt",
        json!({
            "type":"urn:eudi:pid:1", "metadata":{},
            "values":{"given_name":"Erika","family_name":"Mustermann","birthdate":"1990-01-01"},
            "alg":"ES256","curve":"P-256","key_alg":"ES256","key_curve":"P-256"
        })
        .to_string(),
    )
    .with_issued()
    .expect("an issued, holder-bound PID");
    let host = Arc::new(WalletHost::new(
        log.clone(),
        Some(wallet(&[pid])),
        Acts::Dismiss,
    ));
    let sink = Arc::new(Sink::default());
    let ctx = context_at(
        host.clone(),
        http.clone(),
        sink.clone(),
        Arc::new(Permitting),
        RegistrationPolicyMode::Notify,
        request["iat"].as_i64().expect("issuance time"),
    );
    flow(Arc::new(Trust::permitting(log)))
        .start_flow(&ctx, &start(json!(LINK.trim())))
        .await
        .expect("the flow completes");
    let result = sink.completion().expect("completion");
    assert_eq!(result["presented"], json!(true));
    assert_eq!(result["credential_ids"], json!(["pid"]));

    // OpenID4VP B.3.6 binds the holder signature to the verifier and the request.
    let signed = host.signed.lock().expect("signed");
    let [ask] = signed.as_slice() else {
        panic!("one key binding signature")
    };
    let claims = part(std::str::from_utf8(&ask.to_sign).expect("JWS input"), 1);
    assert_eq!(claims["aud"], link["client_id"]);
    assert_eq!(claims["nonce"], request["nonce"]);

    let requests = http.requests.lock().expect("requests");
    let [get, post] = requests.as_slice() else {
        panic!("one fetch and one submission");
    };
    assert_eq!(
        (get.method.as_str(), get.url.as_str()),
        ("GET", request_uri)
    );
    assert_eq!(
        (post.method.as_str(), post.url.as_str()),
        ("POST", response_uri)
    );
    let form: Vec<(String, String)> = serde_urlencoded::from_bytes(&post.body).expect("form");
    let [(name, jwe)] = form.as_slice() else {
        panic!("OpenID4VP §8.3.1 response only")
    };
    assert_eq!(name, "response");
    let header = part(jwe, 0);
    let key = &request["client_metadata"]["jwks"]["keys"][0];
    assert_eq!(header["kid"], key["kid"], "GDC recipient");
    assert_eq!(header["alg"], key["alg"]);
}
