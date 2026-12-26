#![cfg(feature = "present")]

//! T5: design §5.4's F5 through the engine over scripted ports, its expected values the
//! specification's: one POST of `response=<JWE>` to the bound Response URI (§8.3.1), the JWE sealed
//! to the Verifier's key (§8.3; HAIP §5), its plaintext `vp_token` and `state` (§8.3.1, §5.2), the
//! Key Binding JWT's `aud` the full Client Identifier and its `nonce` the request's (B.3.6), and the
//! `response_code` of the Response URI's answer (§13.3).
//!
//! X1: the same request in plain `direct_post` answers on the core path, one POST of §8.2's form.

#[cfg(feature = "wmp")]
#[path = "common/approval.rs"]
mod approval;
#[cfg(feature = "wmp")]
#[path = "common/channel.rs"]
mod channel;
mod common;

use std::sync::Arc;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use common::{
    context, flow, link, ok, payload, pid, pid_query, signed_object, start, verifier_key, wallet,
    Acts, Http, Log, Sink, Trust, WalletHost, NONCE, REQUEST_URI, RESPONSE_URI, SAN, STATE,
};
use engine_core::runtime::FlowHandler;
use serde_json::{json, Value};
use siros_openid4vp::host::RequestDecryption;
use siros_openid4vp::jose::CompactJwe;
use siros_testkit::TestRequestDecryption;

fn sealed_request() -> String {
    signed_object(&payload(
        SAN,
        "direct_post.jwt",
        &verifier_key(),
        &pid_query(),
        "",
    ))
}

fn decrypt(posted: &[Vec<(String, String)>], content_type: Option<&str>) -> Value {
    let [form] = posted else {
        panic!("§8.3.1: one POST to the Response URI, got {posted:?}")
    };
    let [(name, jwe)] = form.as_slice() else {
        panic!("§8.3.1: response alone, got {form:?}")
    };
    assert_eq!(name, "response");
    let jwe = CompactJwe::parse(jwe.as_str(), &TestRequestDecryption.decrypts()).expect("a JWE");
    assert_eq!(
        jwe.header().get("cty").and_then(|v| v.as_str()),
        content_type
    );
    let key = TestRequestDecryption
        .ephemeral_key()
        .expect("the Verifier's key");
    let plaintext = TestRequestDecryption
        .decrypt(key, &jwe)
        .expect("sealed to the Verifier's key");
    let response: Value = serde_json::from_slice(&plaintext).expect("JSON");
    assert_eq!(response["state"], json!(STATE), "§5.2: state as received");
    response
}

#[cfg(feature = "wmp")]
#[tokio::test]
async fn wmp_wallet_seals_the_jarm_claims_for_the_verifier() {
    let posted = channel::run(wallet(&[pid("1990-01-01")]), sealed_request(), "pid", None).await;
    let response = decrypt(&posted, Some("JWT"));
    assert_eq!(response["iss"], "https://self-issued.me/v2");
    assert_eq!(response["aud"], SAN);
    assert_eq!(response["iat"], common::NOW);
    assert_eq!(response["exp"], common::NOW + 300);
    assert!(response["vp_token"]["pid"][0].is_string());
}

#[tokio::test]
async fn f5_a_request_by_uri_posts_its_sealed_answer_to_the_bound_response_uri() {
    let log = Arc::new(Log::default());
    let object = sealed_request();
    let http = Arc::new(Http::new(
        Arc::clone(&log),
        vec![
            (
                REQUEST_URI.to_owned(),
                ok("application/oauth-authz-req+jwt", object),
            ),
            (
                RESPONSE_URI.to_owned(),
                ok(
                    "application/json",
                    r#"{"redirect_uri":"https://client.example.org/cb#response_code=091535f699ea575c7937fa5f0f454aee"}"#,
                ),
            ),
        ],
    ));
    let host = Arc::new(WalletHost::new(
        Arc::clone(&log),
        Some(wallet(&[pid("1990-01-01")])),
        Acts::Return,
    ));
    let sink = Arc::new(Sink::default());
    let ctx = context(Arc::clone(&host), Arc::clone(&http), Arc::clone(&sink));
    flow(Arc::new(Trust::permitting(Arc::clone(&log))))
        .start_flow(&ctx, &start(json!(link(SAN))))
        .await
        .expect("the flow completes");

    let response = decrypt(&http.posted(), None);
    assert!(response.get("iss").is_none());
    let presentation = response["vp_token"]["pid"][0]
        .as_str()
        .expect("§8.1: the PID query's presentation");
    let kb_jwt = presentation
        .rsplit('~')
        .next()
        .expect("RFC 9901 §4: the Key Binding JWT last");
    let claims = kb_jwt.split('.').nth(1).expect("the payload part");
    let claims: Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(claims).expect("base64url")).expect("JSON");
    assert_eq!(
        claims["aud"],
        json!(SAN),
        "B.3.6: the full Client Identifier"
    );
    assert_eq!(claims["nonce"], json!(NONCE), "B.3.6: the request's nonce");

    let completion = sink.completion().expect("the completion");
    assert_eq!(completion["presented"], json!(true));
    assert_eq!(completion["credential_ids"], json!(["pid"]));
    assert_eq!(
        completion["response_code"],
        json!("091535f699ea575c7937fa5f0f454aee"),
        "§13.3: the code of the answer's redirect_uri"
    );
    assert_eq!(
        host.opened.lock().expect("opened").as_slice(),
        ["https://client.example.org/cb#response_code=091535f699ea575c7937fa5f0f454aee"],
        "§8.2: the host opens the answer's redirect_uri"
    );
}

#[tokio::test]
async fn x1_a_direct_post_request_posts_its_answer_in_the_clear_on_the_core_path() {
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
    let host = Arc::new(WalletHost::new(
        Arc::clone(&log),
        Some(wallet(&[pid("1990-01-01")])),
        Acts::Return,
    ));
    let sink = Arc::new(Sink::default());
    let ctx = context(Arc::clone(&host), Arc::clone(&http), Arc::clone(&sink));
    flow(Arc::new(Trust::permitting(Arc::clone(&log))))
        .start_flow(&ctx, &start(json!(link(SAN))))
        .await
        .expect("the flow completes");

    let posted = http.posted();
    let [form] = posted.as_slice() else {
        panic!("§8.2: one POST to the Response URI, got {posted:?}")
    };
    let names: Vec<&str> = form.iter().map(|(name, _)| name.as_str()).collect();
    assert_eq!(names, ["vp_token", "state"], "§8.2: the form's parameters");
    assert_eq!(form[1].1, STATE, "§5.2: state as received");
    let vp_token: Value = serde_json::from_str(&form[0].1).expect("§8.1: vp_token is JSON");
    assert!(
        vp_token["pid"][0].is_string(),
        "§8.1: the PID query's presentation"
    );
    let completion = sink.completion().expect("the completion");
    assert_eq!(completion["presented"], json!(true));
}
