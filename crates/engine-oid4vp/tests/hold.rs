//! T4, the hold point (issue #336): two wallets differ only in a `birthdate` that matches or misses
//! the DCQL query's `values`. Until the End-User's ask is answered, both worlds show the Verifier
//! the same calls and no reply. After it, a dismissal sends nothing, and "return" sends one POST to
//! the route's target. The oracle is OpenID4VP 1.0 §15.4.1: "some form of End-User interaction"
//! before a response, "even if no response can be sent by the Wallet due to a values mismatch".
//! The test counts requests; it measures no clock. It runs on both paths: `main`'s path takes a
//! host that gives no wallet.

mod common;

use std::sync::Arc;

use common::{
    context, flow, link, ok, payload, pid, signed_object, start, verifier_key, wallet, Acts, Http,
    Legacy, Log, Sink, Trust, WalletHost, REQUEST_URI, RESPONSE_URI, SAN,
};
use engine_core::runtime::FlowHandler;
use engine_oid4vp::Oid4vpFlow;
use serde_json::json;

/// What a world's flow left: its log, the Verifier-bound POSTs at each End-User ask, and whether
/// the flow ended without an error.
struct World {
    log: Vec<String>,
    asks: Vec<(String, usize)>,
    ended: bool,
}

/// The path a flow takes.
#[derive(Clone, Copy, Debug)]
enum Path {
    Core,
    Legacy,
}

/// The flow on `path` for a wallet whose PID holds `birthdate`, the End-User acting as `acts`.
async fn world(path: Path, birthdate: &str, acts: Acts) -> World {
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
    let host = Arc::new(match path {
        Path::Core => WalletHost::new(Arc::clone(&log), Some(wallet(&[pid(birthdate)])), acts),
        Path::Legacy => WalletHost::legacy(Arc::clone(&log), birthdate, acts),
    });
    let sink = Arc::new(Sink::default());
    let ctx = context(Arc::clone(&host), http, sink);
    let trust = Arc::new(Trust::permitting(Arc::clone(&log)));
    let start = start(json!(link(SAN)));
    let ended = match path {
        Path::Core => flow(trust, Arc::new(Legacy::default()))
            .start_flow(&ctx, &start)
            .await
            .is_ok(),
        Path::Legacy => Oid4vpFlow::new(Some(trust))
            .start_flow(&ctx, &start)
            .await
            .is_ok(),
    };
    let asks = host.posts_at_ask.lock().expect("asks").clone();
    World {
        log: log.lines(),
        asks,
        ended,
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
    for path in [Path::Core, Path::Legacy] {
        let matching = world(path, "1990-01-01", Acts::Dismiss).await;
        let missing = world(path, "1985-05-05", Acts::Dismiss).await;
        assert!(matching.ended && missing.ended, "{path:?}");
        // The End-User's first ask: the consent in one world, the act on the held error in the
        // other; neither world has sent the Verifier anything.
        let first = |world: &World| {
            world
                .asks
                .first()
                .map(|(kind, posts)| (kind.clone(), *posts))
        };
        assert_eq!(
            first(&matching),
            Some(("consent".to_owned(), 0)),
            "{path:?}"
        );
        assert_eq!(
            first(&missing),
            Some(("act access_denied".to_owned(), 0)),
            "{path:?}"
        );
        assert_eq!(
            before_the_ask(&matching.log),
            before_the_ask(&missing.log),
            "{path:?}: the same calls until the End-User's ask"
        );
        // A dismissal sends nothing.
        assert_eq!(posts(&missing.log), 0, "{path:?}: {:?}", missing.log);
        // "Return" sends the error once, to the route's target.
        let returned = world(path, "1985-05-05", Acts::Return).await;
        assert_eq!(posts(&returned.log), 1, "{path:?}: {:?}", returned.log);
    }
}

/// Catches the two paths reading the act ask's errors apart. engine-ports' contract: `Declined`
/// is the End-User's decline, which dismisses the held error (§15.9.2: nothing without the
/// End-User's act); `Cannot` is a host that cannot ask, an error.
#[tokio::test]
async fn a_declined_act_dismisses_and_a_failed_ask_is_an_error_on_both_paths() {
    for path in [Path::Core, Path::Legacy] {
        let declined = world(path, "1985-05-05", Acts::Declined).await;
        assert!(declined.ended, "{path:?}: a decline is a dismissal");
        assert_eq!(posts(&declined.log), 0, "{path:?}: {:?}", declined.log);
        let failed = world(path, "1985-05-05", Acts::Cannot).await;
        assert!(
            !failed.ended,
            "{path:?}: a host that cannot ask fails the flow"
        );
        assert_eq!(posts(&failed.log), 0, "{path:?}: {:?}", failed.log);
    }
}

/// Catches a held error that leaves without the End-User's act (§15.4.1): on `main`'s path an
/// endpoint without a host names no recipient the End-User can act on, so the flow ends with an
/// error and sends nothing.
#[tokio::test]
async fn an_endpoint_without_a_host_ends_mains_path_with_an_error() {
    let log = Arc::new(Log::default());
    let http = Arc::new(Http::new(Arc::clone(&log), Vec::new()));
    let host = Arc::new(WalletHost::legacy(
        Arc::clone(&log),
        "1985-05-05",
        Acts::Return,
    ));
    let ctx = context(Arc::clone(&host), http, Arc::new(Sink::default()));
    let params = json!({
        "client_id": "https://verifier.example",
        "response_type": "vp_token",
        "response_mode": "direct_post",
        "response_uri": "urn:example:post",
        "nonce": "n-1",
        "dcql_query": {"credentials": [{"id": "pid", "format": "dc+sd-jwt",
            "meta": {"vct_values": ["urn:eudi:pid:1"]},
            "claims": [{"path": ["birthdate"], "values": ["1990-01-01"]}]}]},
    });
    let ended = Oid4vpFlow::new(Some(Arc::new(Trust::permitting(Arc::clone(&log)))))
        .start_flow(&ctx, &start(params))
        .await;
    let lines = log.lines();
    assert!(ended.is_err(), "{lines:?}");
    assert!(lines.contains(&"match".to_owned()), "{lines:?}");
    assert!(
        !lines.iter().any(|line| line.starts_with("http POST")),
        "{lines:?}"
    );
}
