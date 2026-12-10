//! The invitation mint limit (#283): `POST /wmp/invitation` caps the
//! mints per principal per 60-second window (wmp-core §8.6: "Implementa-
//! tions SHOULD enforce rate limits per participant"), refusing past the
//! cap with `-31007` Rate limited (§3.8's code set) over HTTP `429` and
//! the window reset as `Retry-After`. The counter is bounded twice: the
//! per-principal cap, and the tracked-principal table's own bound.

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use engine_adapter_server::config::Config;
use engine_adapter_server::ratelimit::MintLimiter;
use engine_adapter_server::transport::router;
use tower::ServiceExt;

/// `POST /wmp/invitation` under `bearer`, answering the status, the
/// parsed body, and the `Retry-After` header when the answer carries
/// one.
async fn mint(app: &axum::Router, bearer: &str) -> (StatusCode, serde_json::Value, Option<String>) {
    let request = Request::builder()
        .method("POST")
        .uri("/wmp/invitation")
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {bearer}"))
        .body(Body::from(serde_json::json!({}).to_string()))
        .expect("build request");
    let response = app.clone().oneshot(request).await.expect("serve");
    let status = response.status();
    let retry_after = response
        .headers()
        .get("retry-after")
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .expect("read");
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null),
        retry_after,
    )
}

/// The route: the cap refuses the mint past the limit with `-31007`
/// over `429`, per principal — one caller's flood never spends
/// another's window.
#[tokio::test]
async fn the_mint_refuses_past_the_cap_per_principal() {
    let server = Arc::new(engine_adapter_server::EngineServer::new(Config {
        // The explicit no-AS dev mode (#281): the cap is per principal,
        // and this suite rides raw bearers as its minting principals.
        dev_no_as_trust_raw_bearer: true,
        listen_addr: "127.0.0.1:0".to_owned(),
        allow_plaintext: true,
        public_url: "https://wallet.example.com".to_owned(),
        invitation_mint_limit: 3,
        ..Config::default()
    }));
    let app = router(server);

    // The cap: three mints for the principal.
    for i in 1..=3 {
        let (status, answer, _) = mint(&app, "e2e-minter").await;
        assert_eq!(
            status,
            StatusCode::OK,
            "mint {i} is under the cap: {answer}"
        );
        assert!(
            answer["invitation"]["nonce"].is_string(),
            "mint {i} answers the invitation: {answer}"
        );
    }

    // The fourth: `-31007` (§3.8's Rate limited) over `429`, with the
    // window reset as `Retry-After`.
    let (status, answer, retry_after) = mint(&app, "e2e-minter").await;
    assert_eq!(
        status,
        StatusCode::TOO_MANY_REQUESTS,
        "the refusal: {answer}"
    );
    assert_eq!(
        answer
            .pointer("/error/code")
            .and_then(serde_json::Value::as_i64),
        Some(-31007),
        "the refusal carries wmp-core §3.8's rate-limit code: {answer}"
    );
    assert_eq!(
        answer
            .pointer("/error/message")
            .and_then(serde_json::Value::as_str),
        Some("Rate limited"),
        "the refusal carries the code's standard message: {answer}"
    );
    let retry_after = retry_after.unwrap_or_default();
    assert!(
        !retry_after.is_empty() && retry_after.parse::<i64>().is_ok_and(|secs| secs >= 1),
        "the refusal carries the window reset as Retry-After: {retry_after:?}"
    );

    // The other principal: its own window, untouched.
    let (status, answer, _) = mint(&app, "e2e-other-minter").await;
    assert_eq!(
        status,
        StatusCode::OK,
        "one principal's flood never spends another's window: {answer}"
    );
}

/// The counter: the window rotates and the cap resets with it; the
/// `Retry-After` answer is the seconds to the window's end.
#[test]
fn the_window_rotates_and_reports_its_reset() {
    let limiter = MintLimiter::new(2);
    assert!(limiter.allow(1000, "acme/alice"), "the first mint");
    assert!(limiter.allow(1000, "acme/alice"), "the second mint");
    assert!(!limiter.allow(1000, "acme/alice"), "the cap refuses");
    // now=1000 sits in the window [960, 1020): twenty seconds remain.
    assert_eq!(limiter.retry_after(1000, "acme/alice"), 20);
    // The window rotated at 1020: the cap resets.
    assert!(
        limiter.allow(1020, "acme/alice"),
        "the rotated window resets the cap"
    );
    assert_eq!(limiter.retry_after(1020, "acme/alice"), 60);
}

/// The table's own bound: at the tracked-principal limit the oldest
/// window evicts (stale ones prune first), so a flood of distinct
/// principals cannot grow the table without end — the evicted
/// principal's next mint starts a fresh window.
#[test]
fn the_tracked_table_stays_bounded() {
    let limiter = MintLimiter::new(1);
    let now = 1000;
    assert!(limiter.allow(now, "acme/first"), "the first principal");

    // The flood: distinct principals to the bound.
    for i in 0..engine_adapter_server::ratelimit::MAX_TRACKED_PRINCIPALS {
        assert!(
            limiter.allow(now, &format!("acme/flood-{i}")),
            "flood principal {i} mints (within its own cap)"
        );
    }

    // The bound held: the evicted window (the earliest inserted — the
    // first principal's) released, so its next mint starts fresh
    // rather than being refused on a bucket it cannot see.
    assert!(
        limiter.allow(now, "acme/first"),
        "the evicted principal mints again on a fresh window"
    );
}

/// The honest shape: a zero cap refuses every mint — no constructor
/// call can silently mean unlimited.
#[test]
fn a_zero_cap_refuses_every_mint() {
    let limiter = MintLimiter::new(0);
    assert!(!limiter.allow(1000, "acme/alice"), "the first mint refuses");
    assert!(
        !limiter.allow(1020, "acme/alice"),
        "the rotated window refuses too"
    );
}
