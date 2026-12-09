//! T4, the hold point (issue #336): two wallets differ only in a `birthdate` that matches or misses
//! the DCQL query's `values`. Until the End-User's ask is answered, both worlds show the Verifier
//! the same calls and no reply. After it, a dismissal sends nothing, and "return" sends one POST to
//! the route's target. The oracle is OpenID4VP 1.0 §15.4.1: "some form of End-User interaction"
//! before a response, "even if no response can be sent by the Wallet due to a values mismatch".
//! The test counts requests; it measures no clock.

mod common;

use std::sync::Arc;

use common::{
    context, flow, link, ok, payload, pid, signed_object, start, verifier_key, wallet, Acts, Http,
    Legacy, Log, Sink, Trust, WalletHost, REQUEST_URI, RESPONSE_URI, SAN,
};
use engine_core::runtime::FlowHandler;
use serde_json::json;

/// What a world's flow left: its log and the Verifier-bound POSTs at each End-User ask.
struct World {
    log: Vec<String>,
    asks: Vec<(String, usize)>,
}

/// The core path for a wallet whose PID holds `birthdate`, the End-User acting as `acts`.
async fn world(birthdate: &str, acts: Acts) -> World {
    let log = Arc::new(Log::default());
    let dcql = json!({"credentials": [{"id": "pid", "format": "dc+sd-jwt",
        "meta": {"vct_values": ["urn:eudi:pid:1"]},
        "claims": [{"path": ["birthdate"], "values": ["1990-01-01"]}]}]});
    let object = signed_object(&payload(SAN, "direct_post.jwt", &verifier_key(), &dcql, ""));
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
        Some(wallet(&[pid(birthdate)])),
        acts,
    ));
    let sink = Arc::new(Sink::default());
    let ctx = context(Arc::clone(&host), http, sink);
    flow(
        Arc::new(Trust::permitting(Arc::clone(&log))),
        Arc::new(Legacy::default()),
    )
    .start_flow(&ctx, &start(json!(link(SAN))))
    .await
    .expect("the flow ends");
    let asks = host.posts_at_ask.lock().expect("asks").clone();
    World {
        log: log.lines(),
        asks,
    }
}

/// The calls before the first End-User ask.
fn before_the_ask(log: &[String]) -> Vec<String> {
    log.iter()
        .take_while(|line| !line.starts_with("ask ") || *line == "ask wallet")
        .cloned()
        .collect()
}

/// The POSTs to the Response URI.
fn posts(log: &[String]) -> usize {
    log.iter()
        .filter(|line| line.starts_with(&format!("http POST {RESPONSE_URI}")))
        .count()
}

#[tokio::test]
async fn a_values_mismatch_waits_for_the_end_user_as_a_match_does() {
    let matching = world("1990-01-01", Acts::Dismiss).await;
    let missing = world("1985-05-05", Acts::Dismiss).await;
    // The End-User's first ask: the consent in one world, the act on the held error in the
    // other; neither world has sent the Verifier anything.
    assert_eq!(
        matching
            .asks
            .first()
            .map(|(kind, posts)| (kind.as_str(), *posts)),
        Some(("consent", 0))
    );
    assert_eq!(
        missing
            .asks
            .first()
            .map(|(kind, posts)| (kind.as_str(), *posts)),
        Some(("act access_denied", 0))
    );
    assert_eq!(
        before_the_ask(&matching.log),
        before_the_ask(&missing.log),
        "the same calls until the End-User's ask"
    );
    // A dismissal sends nothing.
    assert_eq!(posts(&missing.log), 0, "{:?}", missing.log);
    // "Return" sends the error once, to the route's target.
    let returned = world("1985-05-05", Acts::Return).await;
    assert_eq!(posts(&returned.log), 1, "{:?}", returned.log);
}
