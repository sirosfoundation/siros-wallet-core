#![cfg(feature = "present")]

//! X4: a credential's signed PaSO metadata (PaSO Proof Metadata §4), held by the app and
//! verified by the core path at each read (§6, §7). The oracles are §7's text, Core §6.1's
//! `metadata_integrity` and W3C SRI's SHA-256.

#[cfg(feature = "wmp")]
#[path = "common/approval.rs"]
mod approval;
#[cfg(feature = "wmp")]
#[path = "common/channel.rs"]
mod channel;
mod common;

use std::sync::Arc;

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use common::{
    context, flow, link, ok, payload, pid, signed_object, start, verifier_key, wallet_of, Acts,
    Http, Log, Sink, Trust, WalletHost, NOW, REQUEST_URI, RESPONSE_URI, SAN,
};
use engine_core::runtime::FlowHandler;
use engine_ports::{PasoState, SignalMeasurement, SignalReading};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use siros_testkit::jose::{compact_jws, key_jwk};
use siros_testkit::verifier::{secret_key, spaced_json};

/// PaSO's payment type, and the issuer of the card.
const PAY: &str = "urn:paso:sca:global:payment:1";
const ISS: &str = "https://issuer.bank.example";
const URI: &str = "https://issuer.bank.example/credential-metadata/card";

/// The card's payment metadata: the amount and payee shown, the rest internal (Payment §1).
const METADATA: &str = r#"{"claims": [
  {"path": ["transaction_id"], "mandatory": true},
  {"path": ["amount"], "mandatory": true, "value_type": "iso_currency_amount", "display": [{"locale": "en", "name": "Amount"}]},
  {"path": ["payee", "name"], "mandatory": true, "display": [{"locale": "en", "name": "Payee"}]},
  {"path": ["payee", "id"], "mandatory": true}
], "ui_labels": {"affirmative_action_label": [{"locale": "en", "value": "Pay"}]}}"#;

/// The claims of the card type's signed credential metadata, `exp` past `NOW` by `ttl` (§4).
fn metadata_claims(card_type: &str, ttl: i64) -> String {
    let claims = format!(
        r#"{{"iss": "{ISS}", "sub": "{card_type}", "format": "dc+sd-jwt", "iat": {}, "exp": {}, "credential_metadata_uri": "{URI}", "credential_metadata": {{"transaction_data_types": {{"{PAY}": {METADATA}}}}}}}"#,
        NOW - 60,
        NOW + ttl
    );
    spaced_json(&claims).expect("claims")
}

/// The signed credential metadata JWT of the card's type, ES256 under `issuer-key-1`.
fn metadata_jwt(card_type: &str, ttl: i64) -> String {
    compact_jws(
        &secret_key("issuer-secret-1"),
        r#"{"alg": "ES256", "typ": "credential-metadata+jwt", "kid": "issuer-key-1"}"#,
        &metadata_claims(card_type, ttl),
    )
    .expect("a JWT")
}

/// The signed credential metadata JWT of the card's type, ES384 under `issuer-key-384`,
/// siros-testkit's P-384 key (RFC 7518 §3.4).
fn metadata_jwt_es384(card_type: &str, ttl: i64) -> String {
    let input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(
            r#"{"alg": "ES384", "typ": "credential-metadata+jwt", "kid": "issuer-key-384"}"#
        ),
        URL_SAFE_NO_PAD.encode(metadata_claims(card_type, ttl))
    );
    let signature = siros_testkit::holder::sign("ES384", input.as_bytes()).expect("signs");
    format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature))
}

/// The app's wallet: the card, an SD-JWT VC of PID type stand-in issued by siros-testkit, holding
/// its signed metadata as the app keeps it, under `paso.jwt`; and the wallet's PaSO state.
fn card_wallet(jwt: &str) -> engine_ports::WalletResult {
    let card = pid("1990-01-01");
    let mut inventory = engine_host_match::Inventory::default();
    let record = serde_json::from_value(json!({
        "id": card.id, "format": card.format, "key_id":"key",
        "data": std::str::from_utf8(&card.documents[0].1).unwrap()
    }))
    .unwrap();
    inventory
        .update(&record, &engine_host_match::Documents::default())
        .unwrap();
    let issuer_key = key_jwk(&secret_key("issuer-secret-1")).expect("a JWK");
    let p384 = siros_testkit::holder::coordinates("P-384")
        .expect("the key reads")
        .expect("a P-384 key");
    let held = json!({
        "id":card.id, "jwt": jwt,
        "served_from": URI,
        "iss": ISS,
        "keys": {
            "issuer-key-1": serde_json::from_str::<Value>(&issuer_key.json_compact().to_string()).expect("JSON"),
            "issuer-key-384": {"kty": "EC", "crv": "P-384",
                "x": URL_SAFE_NO_PAD.encode(p384.x), "y": URL_SAFE_NO_PAD.encode(p384.y)},
        },
    });
    let settings = engine_oid4vp::matcher::Settings {
        payment_metadata: vec![serde_json::from_value(held).unwrap()],
        wording: wallet_of(Vec::new()).wording,
        paso: Some(PasoState {
            version: "1.0.0".to_owned(),
            signals: Vec::new(),
        }),
        ..Default::default()
    };
    engine_oid4vp::matcher::Snapshot::read(&inventory, NOW, settings, |_, _| Ok(()))
        .unwrap()
        .into_wallet()
}

/// What a flow over the card's wallet left: the log, the sink, the POSTs.
struct Ran {
    log: Vec<String>,
    sink: Arc<Sink>,
    posted: Vec<Vec<(String, String)>>,
}

/// A PaSO payment for the card's query, by URI, in plain `direct_post`.
fn payment_request() -> String {
    let entry = format!(
        r#"{{"type":"{PAY}","credential_ids":["pid"],"payload":{{"transaction_id":"t-1","amount":"49.99 EUR","payee":{{"name":"Shop Inc.","id":"DE98ZZZ09999999999"}}}}}}"#
    );
    let query = json!({"credentials": [{"id": "pid", "format": "dc+sd-jwt",
        "meta": {"vct_values": ["urn:eudi:pid:1"]}}]});
    signed_object(&payload(
        SAN,
        "direct_post",
        &verifier_key(),
        &query,
        &format!(
            r#","transaction_data":["{}"]"#,
            URL_SAFE_NO_PAD.encode(&entry)
        ),
    ))
}

async fn run(jwt: &str) -> Ran {
    let object = payment_request();
    let log = Arc::new(Log::default());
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
        Some(card_wallet(jwt)),
        Acts::Return,
    ));
    let sink = Arc::new(Sink::default());
    let ctx = context(host, Arc::clone(&http), Arc::clone(&sink));
    flow(Arc::new(Trust::permitting(Arc::clone(&log))))
        .start_flow(&ctx, &start(json!(link(SAN))))
        .await
        .expect("the flow ends");
    Ran {
        log: log.lines(),
        sink,
        posted: http.posted(),
    }
}

/// §7 at the read: the held JWT verifies, the PaSO payment presents, and the Key Binding JWT's
/// `metadata_integrity` is W3C SRI's SHA-256 of the JWT as served (Core §6.1). An ES256 and an
/// ES384 JWT each verify, as `main`'s siros-transaction-data verified both.
#[tokio::test]
async fn a_held_signed_metadata_jwt_that_verifies_presents_its_types() {
    for jwt in [
        metadata_jwt("urn:eudi:pid:1", 600),
        metadata_jwt_es384("urn:eudi:pid:1", 600),
    ] {
        presents(&jwt).await;
    }
}

/// The card's PaSO payment presents under the held JWT `jwt`.
async fn presents(jwt: &str) {
    let ran = run(jwt).await;
    assert_eq!(
        ran.sink.completion().expect("the completion")["presented"],
        json!(true),
        "{:?}",
        ran.log
    );
    let [form] = ran.posted.as_slice() else {
        panic!("one POST, got {:?}", ran.posted);
    };
    let claims = binding_claims(form);
    assert_eq!(
        claims["metadata_integrity"],
        json!(format!(
            "sha256-{}",
            STANDARD.encode(Sha256::digest(jwt.as_bytes()))
        )),
        "Core §6.1"
    );
    assert!(ran.sink.progress("credential_excluded").is_empty());
}

fn binding_claims(form: &[(String, String)]) -> Value {
    let vp_token: Value = serde_json::from_str(
        &form
            .iter()
            .find(|(name, _)| name == "vp_token")
            .expect("vp_token")
            .1,
    )
    .expect("JSON");
    let kb = vp_token["pid"][0]
        .as_str()
        .expect("the presentation")
        .rsplit('~')
        .next()
        .expect("the KB-JWT");
    serde_json::from_slice(
        &URL_SAFE_NO_PAD
            .decode(kb.split('.').nth(1).expect("the payload"))
            .expect("base64url"),
    )
    .expect("JSON")
}

/// The current PaSO profile binds the original compact JWS, including its signature.
#[cfg(feature = "wmp")]
#[tokio::test]
async fn remote_payment_binds_the_original_request() {
    let jwt = metadata_jwt("urn:eudi:pid:1", 600);
    let request = payment_request();
    let expected = format!(
        "sha256-{}",
        STANDARD.encode(Sha256::digest(request.as_bytes()))
    );
    let posts = channel::run(card_wallet(&jwt), request, "pid", None).await;
    assert_eq!(binding_claims(&posts[0])["request_integrity"], expected);
}

/// §7: a held JWT that fails a step excludes the credential, whose metadata the core never
/// reads: the flow reports the step, asks no consent, and presents nothing.
#[tokio::test]
async fn a_held_signed_metadata_jwt_that_fails_a_step_excludes_its_credential() {
    for (jwt, step) in [
        (metadata_jwt("urn:eudi:pid:1", -1), "expired"),
        (
            metadata_jwt("https://bank.example/other", 600),
            "sub and format",
        ),
    ] {
        let ran = run(&jwt).await;
        let excluded = ran.sink.progress("credential_excluded");
        let [note] = excluded.as_slice() else {
            panic!("one exclusion, got {excluded:?}");
        };
        assert_eq!(note["payload"]["credential"], json!("pid"), "{note}");
        assert!(
            note["payload"]["reason"]
                .as_str()
                .is_some_and(|reason| reason.contains(step)),
            "{step}: {note}"
        );
        assert!(
            !ran.log.iter().any(|line| line == "ask consent"),
            "{step}: no consent over the excluded credential: {:?}",
            ran.log
        );
        assert_ne!(
            ran.sink.completion().expect("the completion")["presented"],
            json!(true),
            "{step}"
        );
    }
}

/// Risk Signals §2.3: a measurement the app dates after the engine's time has no age a bound can
/// judge. The flow ends at the wallet's read, naming the signal, and nothing reaches the
/// Verifier.
#[tokio::test]
async fn a_signal_measured_after_now_ends_the_flow_at_the_read() {
    let mut wallet = card_wallet(&metadata_jwt("urn:eudi:pid:1", 600));
    wallet.paso = Some(PasoState {
        version: "1.0.0".to_owned(),
        signals: vec![SignalMeasurement {
            kind: "urn:paso:risk:global:geolocation:1".to_owned(),
            collected_at: u64::try_from(NOW + 60).expect("after the epoch"),
            reading: SignalReading::Ok(json!({"lat": 1.5})),
        }],
    });
    let log = Arc::new(Log::default());
    let http = Arc::new(Http::new(Arc::clone(&log), Vec::new()));
    let host = Arc::new(WalletHost::new(
        Arc::clone(&log),
        Some(wallet),
        Acts::Return,
    ));
    let ctx = context(host, Arc::clone(&http), Arc::new(Sink::default()));
    let ended = flow(Arc::new(Trust::permitting(Arc::clone(&log))))
        .start_flow(&ctx, &start(json!(link(SAN))))
        .await;
    let error = format!("{:?}", ended.expect_err("the read refuses the wallet"));
    assert!(error.contains("geolocation"), "{error}");
    assert!(http.posted().is_empty(), "{:?}", log.lines());
}
