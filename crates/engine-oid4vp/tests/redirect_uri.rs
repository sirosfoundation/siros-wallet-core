//! The `redirect_uri` Client Identifier Prefix on the core path. The oracle is OpenID4VP 1.0
//! §5.9.3: "the original Client Identifier part (without the prefix redirect_uri:) is the
//! Verifier's Redirect URI (or Response URI when Response Mode direct_post is used)", the Verifier
//! "MAY omit" `response_uri`, and "Requests using the redirect_uri Client Identifier Prefix cannot
//! be signed". B.3.6 makes the Key Binding JWT's `aud` the full Client Identifier.

mod common;

use std::sync::Arc;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use common::{
    context, flow, link, ok, payload, pid, pid_query, signed_object, start, verifier_key, wallet,
    Acts, Http, Legacy, Log, Sink, Trust, WalletHost, NONCE, REQUEST_URI, RESPONSE_URI, STATE,
};
use engine_core::runtime::FlowHandler;
use engine_ports::HttpResponse;
use serde_json::{json, Value};

/// The Client Identifier whose original part is the test Verifier's Response URI.
fn client() -> String {
    format!("redirect_uri:{RESPONSE_URI}")
}

/// A query value as RFC 6749 Appendix B writes it.
fn encoded(value: &str) -> String {
    serde_urlencoded::to_string([("v", value)])
        .expect("a form")
        .split_off(2)
}

/// §5.9.3's request by value, in `direct_post`, with `extra` query members.
fn by_value(extra: &str) -> String {
    format!(
        "openid4vp://?client_id={}&response_type=vp_token&response_mode=direct_post&nonce={NONCE}&state={STATE}&dcql_query={}{extra}",
        encoded(&client()),
        encoded(&pid_query().to_string()),
    )
}

/// The Unsecured JWS of `payload` (RFC 7519 §6.1): `alg` `none` and an empty signature.
fn unsecured(payload: &str) -> String {
    let header = URL_SAFE_NO_PAD.encode(r#"{"alg":"none","typ":"oauth-authz-req+jwt"}"#);
    format!("{header}.{}.", URL_SAFE_NO_PAD.encode(payload))
}

/// What a flow left: `main`'s starts, the log, the POSTs to the Response URI, the completion.
struct Ran {
    legacy: usize,
    log: Vec<String>,
    posted: Vec<Vec<(String, String)>>,
    completion: Value,
}

/// The flow of the start `params`, its `request_uri` answered by `object`.
async fn run(params: Value, object: Option<HttpResponse>) -> Ran {
    let log = Arc::new(Log::default());
    let mut answers = vec![(RESPONSE_URI.to_owned(), ok("application/json", "{}"))];
    answers.extend(object.map(|object| (REQUEST_URI.to_owned(), object)));
    let http = Arc::new(Http::new(Arc::clone(&log), answers));
    let host = Arc::new(WalletHost::new(
        Arc::clone(&log),
        Some(wallet(&[pid("1990-01-01")])),
        Acts::Dismiss,
    ));
    let legacy = Arc::new(Legacy::default());
    let sink = Arc::new(Sink::default());
    let ctx = context(host, Arc::clone(&http), Arc::clone(&sink));
    flow(
        Arc::new(Trust::permitting(Arc::clone(&log))),
        Arc::clone(&legacy),
    )
    .start_flow(&ctx, &start(params))
    .await
    .expect("the flow ends");
    let legacy = *legacy.starts.lock().expect("starts");
    Ran {
        legacy,
        log: log.lines(),
        posted: http.posted(),
        completion: sink.completion().unwrap_or(Value::Null),
    }
}

/// An unsigned Request Object by URI.
fn object(text: String) -> Option<HttpResponse> {
    Some(ok("application/oauth-authz-req+jwt", text))
}

/// Catches a `redirect_uri` request the core path does not present at the Client Identifier's
/// original part. Two forms: §5.9.3's example by value, which omits `response_uri`; and an
/// Unsecured JWS Request Object by reference, which names it.
#[tokio::test]
async fn a_redirect_uri_request_presents_at_its_client_identifiers_uri() {
    let rows = [
        ("by value, response_uri omitted", by_value(""), None),
        (
            "an Unsecured JWS by reference",
            link(&client()),
            object(unsecured(&payload(
                &client(),
                "direct_post",
                &verifier_key(),
                &pid_query(),
                "",
            ))),
        ),
    ];
    for (row, link, object) in rows {
        let ran = run(json!(link), object).await;
        assert_eq!(ran.legacy, 0, "{row}: the core path: {:?}", ran.log);
        assert_eq!(
            ran.completion["presented"],
            json!(true),
            "{row}: {:?}",
            ran.completion
        );
        assert!(
            ran.log.contains(&format!("trust decide {}", client())),
            "{row}: the Client Identifier is the Verifier's evaluation: {:?}",
            ran.log
        );
        let [form] = ran.posted.as_slice() else {
            panic!("{row}: one POST to the original part, got {:?}", ran.posted)
        };
        let token = form
            .iter()
            .find(|(name, _)| name == "vp_token")
            .map(|(_, value)| value)
            .expect("§8.2: vp_token");
        let token: Value = serde_json::from_str(token).expect("JSON");
        let presentation = token["pid"][0].as_str().expect("the PID's presentation");
        let kb_jwt = presentation
            .rsplit('~')
            .next()
            .expect("the Key Binding JWT");
        let claims = kb_jwt.split('.').nth(1).expect("the payload part");
        let claims: Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(claims).expect("base64url"))
                .expect("JSON");
        assert_eq!(
            claims["aud"],
            json!(client()),
            "{row}: B.3.6: the full Client Identifier"
        );
    }
}

/// Catches a signed `redirect_uri` request the wallet authenticates or hands to `main`'s path:
/// §5.9.3 keeps such a request unsigned, and the refusal is final. Three forms: by reference, and
/// by value in `request`, from the link and from `main`'s parameter form.
#[tokio::test]
async fn a_signed_redirect_uri_request_is_refused() {
    let signed = signed_object(&payload(
        &client(),
        "direct_post",
        &verifier_key(),
        &pid_query(),
        "",
    ));
    let rows = [
        (
            "by reference",
            json!(link(&client())),
            object(signed.clone()),
        ),
        (
            "by value, the link",
            json!(format!(
                "openid4vp://?client_id={}&request={signed}",
                encoded(&client())
            )),
            None,
        ),
        (
            "by value, the parameter form",
            json!({"client_id": client(), "request": signed}),
            None,
        ),
    ];
    for (row, start, object) in rows {
        let ran = run(start, object).await;
        assert_eq!(ran.legacy, 0, "{row}: final: {:?}", ran.log);
        assert_eq!(
            ran.completion["rule"],
            json!("err.openid4vp.authenticate.a15"),
            "{row}: {:?}",
            ran.completion
        );
        assert!(ran.posted.is_empty(), "{row}: {:?}", ran.posted);
        assert!(
            !ran.log.contains(&"match".to_owned()),
            "{row}: {:?}",
            ran.log
        );
    }
}

/// Catches an answer sent to an endpoint other than the Client Identifier's original part.
#[tokio::test]
async fn a_redirect_uri_request_naming_another_endpoint_is_refused() {
    let other = "https://other.example.org/post";
    let ran = run(
        json!(by_value(&format!("&response_uri={}", encoded(other)))),
        None,
    )
    .await;
    assert_eq!(ran.legacy, 0, "final: {:?}", ran.log);
    assert_eq!(
        ran.completion["rule"],
        json!("err.openid4vp.authenticate.a12_redirect_uri"),
        "{:?}",
        ran.completion
    );
    assert!(
        !ran.log.iter().any(|line| line.starts_with("http POST")),
        "{:?}",
        ran.log
    );
    assert!(!ran.log.contains(&"match".to_owned()), "{:?}", ran.log);
}
