//! The host's signature is checked under the holder key before phase 2 reads it, as `main` checked
//! it (siros-presentation's `Sign::verified`, a426d3fc): a keystore's signature over another input
//! ends the flow with an error, and no presentation leaves. The keys `main` checked, ES256 on P-256
//! and ES384 on P-384, present.

mod common;

use std::sync::Arc;

use common::{
    context, link, ok, payload, pid_query, signed_object, start, verifier_key, wallet, Acts, Http,
    Legacy, Log, Sink, Trust, WalletHost, REQUEST_URI, RESPONSE_URI, SAN,
};
use engine_core::runtime::FlowHandler;
use serde_json::{json, Value};
use siros_testkit::fixtures::Held;

/// The PID, an SD-JWT VC bound to a key of `alg` on `curve`.
fn pid(alg: &str, curve: &str) -> Held {
    Held::new(
        "pid",
        "dc+sd-jwt",
        format!(
            r#"{{"type": "urn:eudi:pid:1", "metadata": {{}}, "values": {{"given_name": "Erika"}}, "alg": "ES256", "curve": "P-256", "key_alg": "{alg}", "key_curve": "{curve}"}}"#
        ),
    )
    .with_issued()
    .expect("the issued SD-JWT")
}

/// The PID's presentation on the core path over a host that forges when `forges` holds: the
/// forms the Verifier received, and the completion or the flow's error.
async fn presented(
    alg: &str,
    curve: &str,
    forges: bool,
) -> (Vec<Vec<(String, String)>>, Result<Value, String>) {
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
    let host = WalletHost::new(
        Arc::clone(&log),
        Some(wallet(&[pid(alg, curve)])),
        Acts::Return,
    );
    let host = Arc::new(if forges { host.forging() } else { host });
    let sink = Arc::new(Sink::default());
    let legacy = Arc::new(Legacy::default());
    let ctx = context(host, Arc::clone(&http), Arc::clone(&sink));
    let ended = common::flow(
        Arc::new(Trust::permitting(Arc::clone(&log))),
        Arc::clone(&legacy),
    )
    .start_flow(&ctx, &start(json!(link(SAN))))
    .await;
    assert_eq!(*legacy.starts.lock().expect("starts"), 0, "the core path");
    let outcome = match ended {
        Ok(_) => sink
            .completion()
            .ok_or_else(|| format!("no completion: {:?}", log.lines())),
        Err(error) => Err(format!("{error:?}")),
    };
    (http.posted(), outcome)
}

#[tokio::test]
async fn a_signature_the_holder_key_does_not_verify_ends_the_flow() {
    for (alg, curve) in [("ES256", "P-256"), ("ES384", "P-384")] {
        let (posted, outcome) = presented(alg, curve, false).await;
        assert_eq!(
            posted.len(),
            1,
            "{alg}: the honest keystore's presentation leaves"
        );
        assert_eq!(
            outcome.map(|completion| completion["presented"].clone()),
            Ok(json!(true)),
            "{alg}"
        );

        let (posted, outcome) = presented(alg, curve, true).await;
        assert!(
            posted.is_empty(),
            "{alg}: no presentation leaves: {posted:?}"
        );
        let error = outcome.expect_err("a forged signature ends the flow");
        assert!(
            error.contains("does not verify under the holder key"),
            "{alg}: the flow's error names the check: {error}"
        );
    }
}
