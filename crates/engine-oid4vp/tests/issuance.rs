// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
//! OpenID4VCI §§8.2–8.3. Storage pairs returned copies with their actual proof keys.
#![cfg(feature = "present")]

mod common;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use common::{context, ok, Acts, Http, Log, Sink, WalletHost};
use engine_oid4vp::issuance::verify_issuance_batch;
use serde_json::{json, Value};
use siros_mdoc::Thumbprint;
use siros_testkit::jose::{compact_jws, scalar_jwk, P256Scalar};
use std::sync::Arc;

const ISSUER: &str = "https://issuer.example";
const VCT: &str = "urn:example:pid";

fn key(octet: u8) -> Value {
    serde_json::from_str(&scalar_jwk(octet).unwrap().written_compact()).unwrap()
}

fn issued(holder: u8, handle: &str) -> (String, Value) {
    let jwk = key(holder);
    let digest = Thumbprint::of_text(&jwk.to_string()).unwrap();
    let jwt = compact_jws(
        &P256Scalar::new([7; 32]).unwrap(),
        r#"{"alg":"ES256","typ":"dc+sd-jwt"}"#,
        &json!({"iss":ISSUER,"vct":VCT,"cnf":{"jwk":jwk}}).to_string(),
    )
    .unwrap();
    (
        format!("{jwt}~"),
        json!({"key_id":handle,"thumbprint":URL_SAFE_NO_PAD.encode(digest.as_bytes())}),
    )
}

#[tokio::test]
async fn storage_preserves_issuer_order_and_metadata_when_proof_order_differs() {
    let log = Arc::new(Log::default());
    let metadata = json!({"issuer":ISSUER,"jwks":{"keys":[key(7)]}});
    let http = Arc::new(Http::new(
        log.clone(),
        vec![(
            format!("{ISSUER}/.well-known/jwt-vc-issuer"),
            ok("application/json", metadata.to_string()),
        )],
    ));
    let ports = context(
        Arc::new(WalletHost::new(log, None, Acts::Return)),
        http,
        Arc::new(Sink::default()),
    )
    .ports;
    let approved =
        serde_json::from_value(json!({"id":"pid","format":"dc+sd-jwt","vct":VCT})).unwrap();
    let check = |batch: Value| {
        verify_issuance_batch(
            ISSUER,
            &approved,
            serde_json::from_value(batch).unwrap(),
            ports.http.as_ref(),
            ports.pdp.as_ref(),
            ports.clock.as_ref(),
        )
    };
    let (a, first) = issued(1, "first");
    let (b, second) = issued(2, "second");
    let batch = json!({
        "credential_configuration_id":"pid","format":"dc+sd-jwt",
        "configuration":r#"{"display":[{"name":"ID"}]}"#,
        "response":r#"{"display":[{"name":"Personal ID"}]}"#,
        "credentials":[{"data":b},{"data":a}],
        "proof_keys":[first,second],"protected":{"encrypted":false}
    });
    let checked = check(batch.clone()).await.expect("verified SD-JWT batch");
    assert_eq!(
        serde_json::to_value(checked).unwrap(),
        json!({
            "credential_configuration_id":"pid","format":"dc+sd-jwt",
            "configuration":batch["configuration"],"response":batch["response"],
            "credentials":[{"data":b,"key_id":"second"},{"data":a,"key_id":"first"}]
        })
    );

    // Any invalid delivery rejects both copies, including the valid first one.
    for (field, value) in [
        ("/credential_configuration_id", json!("different")),
        ("/format", json!("mso_mdoc")),
        ("/credentials/1/data", json!(b)),
        ("/proof_keys/0/thumbprint", json!("unknown")),
        ("/proof_keys/0/key_id", Value::Null),
        ("/response", json!(r#"{"display":[{"auxiliary_data":[]}]}"#)),
        ("/protected", json!({"encrypted":true,"secret_seed":null})),
        (
            "/protected",
            json!({"encrypted":true,"auxiliary_data":null}),
        ),
    ] {
        let mut rejected = batch.clone();
        *rejected.pointer_mut(field).unwrap() = value;
        assert!(check(rejected).await.is_none(), "{field}");
    }
}
