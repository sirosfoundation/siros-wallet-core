//! The End-User's decline (OpenID4VP 1.0 §8.5: `access_denied`, "the End-User or Wallet declined"),
//! on both paths. A decline is the End-User's act, so its error leaves at once, and the flow asks
//! nothing after it. engine-ports' contract names the decline: `HostError::Declined` on any ask.

mod common;

use std::sync::Arc;

use common::zkp::{nym_host, run as zkp_run};
use common::{
    context, link, ok, payload, pid, signed_object, start, verifier_key, wallet, Acts, Fails, Http,
    Legacy, Log, Sink, Trust, WalletHost, REQUEST_URI, RESPONSE_URI, SAN,
};
use engine_core::runtime::FlowHandler;
use engine_oid4vp::Oid4vpFlow;
use serde_json::{json, Value};
use siros_zkp_catalogues::testing::v07::vectors;

/// The PID query whose `birthdate` the legacy host's PID holds.
fn birthdate_query() -> Value {
    json!({"credentials": [{"id": "pid", "format": "dc+sd-jwt",
        "meta": {"vct_values": ["urn:eudi:pid:1"]},
        "claims": [{"path": ["birthdate"], "values": ["1990-01-01"]}]}]})
}

/// `main`'s path over a host that gives no wallet and fails the ask `kind` with a decline: the
/// asks, the forms the Verifier received, and the completion.
async fn legacy_decline(kind: &'static str) -> (Vec<String>, Vec<Vec<(String, String)>>, Value) {
    let log = Arc::new(Log::default());
    let object = signed_object(&payload(
        SAN,
        "direct_post",
        &verifier_key(),
        &birthdate_query(),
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
    let host = Arc::new(
        WalletHost::legacy(Arc::clone(&log), "1990-01-01", Acts::Return)
            .failing(kind, Fails::Declined),
    );
    let sink = Arc::new(Sink::default());
    let ctx = context(host, Arc::clone(&http), Arc::clone(&sink));
    Oid4vpFlow::new(Some(Arc::new(Trust::permitting(Arc::clone(&log)))))
        .start_flow(&ctx, &start(json!(link(SAN))))
        .await
        .unwrap_or_else(|e| panic!("{kind}: a decline ends the flow: {e:?}"));
    let asks = log
        .lines()
        .into_iter()
        .filter(|line| (line.starts_with("ask ") && line != "ask wallet") || line == "match")
        .collect();
    (
        asks,
        http.posted(),
        sink.completion().unwrap_or(Value::Null),
    )
}

#[tokio::test]
async fn a_declined_selection_or_consent_answers_access_denied_on_mains_path() {
    for (kind, asks) in [
        ("match", vec!["match"]),
        ("consent", vec!["match", "ask consent"]),
    ] {
        let (seen, posted, completion) = legacy_decline(kind).await;
        assert_eq!(seen, asks, "{kind}: nothing is asked after the decline");
        let [form] = posted.as_slice() else {
            panic!("{kind}: one reply, got {posted:?}")
        };
        assert!(
            form.contains(&("error".to_owned(), "access_denied".to_owned())),
            "{kind}: {form:?}"
        );
        assert_eq!(completion["declined"], json!(true), "{kind}: {completion}");
    }
}

#[tokio::test]
async fn a_declined_authentication_ends_the_core_path_before_the_seed() {
    let vector = &vectors()[0];
    let log = Arc::new(Log::default());
    let prove: common::Prove = Box::new(|_| panic!("nothing is proved after the decline"));
    let host = nym_host(&log, vector, Some(prove)).failing("authentication", Fails::Declined);
    let run = zkp_run(log, host, vector).await;
    assert_eq!(
        run.asks(),
        ["ask consent", "ask authentication Presence"],
        "no seed, signature or proof after the decline"
    );
    assert_eq!(run.response()["error"], json!("access_denied"));
}

/// Catches a restart after the End-User consented: `main`'s path would ask the consent again. A
/// host that answers the core consent and no `request_authentication` broke the core path's
/// contract, and the flow ends with an error.
#[tokio::test]
async fn an_ask_unanswered_after_the_consent_ends_with_an_error() {
    let log = Arc::new(Log::default());
    let object = signed_object(&payload(
        SAN,
        "direct_post",
        &verifier_key(),
        &birthdate_query(),
        "",
    ));
    let http = Arc::new(Http::new(
        Arc::clone(&log),
        vec![(
            REQUEST_URI.to_owned(),
            ok("application/oauth-authz-req+jwt", object),
        )],
    ));
    let host = Arc::new(
        WalletHost::new(
            Arc::clone(&log),
            Some(wallet(&[pid("1990-01-01")])),
            Acts::Return,
        )
        .failing("authentication", Fails::Unsupported),
    );
    let legacy = Arc::new(Legacy::default());
    let ctx = context(host, http, Arc::new(Sink::default()));
    let ended = common::flow(
        Arc::new(Trust::permitting(Arc::clone(&log))),
        Arc::clone(&legacy),
    )
    .start_flow(&ctx, &start(json!(link(SAN))))
    .await;
    assert!(ended.is_err(), "{:?}", log.lines());
    assert_eq!(*legacy.starts.lock().expect("starts"), 0, "no restart");
    assert_eq!(log.posts(), 0, "{:?}", log.lines());
}
