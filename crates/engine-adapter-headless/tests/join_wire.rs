// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
//! The join on the wire — the two live findings of the acceptance
//! round (2026-12-04), guarded against their returns:
//!
//! 1. The path double-append: the invitation's `relay` field IS the
//!    full endpoint URL (wmp-invitation 2.2); appending `/wmp` to it
//!    posted `/wmp/wmp` and the engine answered a 404 the holder then
//!    failed to parse.
//! 2. The bare-default create: the join's `SessionCreateParams`
//!    carried no `wmp.version` (not a MAJOR.MINOR the engine can
//!    negotiate — `-32602`), no participant, no capability, and no
//!    security mode. The proven reference is the relay's own joiner:
//!    the version, the participant, the `flows` capability, `tls`.

mod support;

use std::sync::{Arc, Mutex};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use serde_json::{json, Value};

/// The stub relay: captures the one request the join sends — its exact
/// path (the double-append guard) and its body (the create contract) —
/// and answers the session the round's engine shape returns.
struct RelaySpy {
    path: Mutex<Option<String>>,
    body: Mutex<Option<Value>>,
}

#[tokio::test]
async fn the_join_posts_the_endpoint_as_named_and_the_negotiable_create() {
    let spy = Arc::new(RelaySpy {
        path: Mutex::new(None),
        body: Mutex::new(None),
    });

    let relay = {
        let spy = spy.clone();
        #[allow(clippy::needless_return)]
        let router =
            axum::Router::new().fallback(move |request: axum::http::Request<axum::body::Body>| {
                let spy = spy.clone();
                async move {
                    let (parts, body) = request.into_parts();
                    let bytes = axum::body::to_bytes(body, 64 * 1024)
                        .await
                        .unwrap_or_default();
                    let text = String::from_utf8_lossy(&bytes).to_string();
                    *spy.path.lock().unwrap_or_else(|p| p.into_inner()) =
                        Some(parts.uri.path().to_owned());
                    let parsed: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
                    *spy.body.lock().unwrap_or_else(|p| p.into_inner()) = Some(parsed);
                    axum::Json(json!({
                        "jsonrpc": "2.0",
                        "id": 1,
                        "result": {
                            "wmp": {"version": "0.1", "session_id": "ses-stub-round"},
                            "capabilities": {"flows": {}},
                            "security": {"mode": "tls"},
                            "resumption_token": "tok-stub"
                        }
                    }))
                }
            });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("an ephemeral port");
        let addr = listener.local_addr().expect("the address");
        tokio::spawn(async move {
            if let Err(err) = axum::serve(listener, router).await {
                eprintln!("the stub relay ended: {err}");
            }
        });
        format!("http://{addr}/wmp")
    };

    // The invitation names the stub's FULL endpoint URL — the field's
    // own contract (wmp-invitation 2.2).
    let invite = format!(
        "wmp://invite?data={}",
        URL_SAFE_NO_PAD.encode(
            json!({
                "provider": "the-round-relay",
                "sender": "x509:san:dns:relay.example",
                "nonce": "the-round-nonce",
                "relay": relay,
            })
            .to_string()
            .as_bytes(),
        )
    );

    let base = support::serve_admin_api().await;
    let joined: Value = reqwest::Client::new()
        .post(format!("{base}/join"))
        .json(&json!({ "invitation_uri": invite }))
        .send()
        .await
        .expect("the join answers")
        .json()
        .await
        .expect("the join answer is JSON");
    assert_eq!(
        joined["session"]["wmp"]["session_id"], "ses-stub-round",
        "the join carries the session: {joined}"
    );

    // Guard 1 — the path: exactly what the invitation named, no append.
    let path = spy.path.lock().unwrap_or_else(|p| p.into_inner()).clone();
    assert_eq!(path.as_deref(), Some("/wmp"), "the endpoint as named");

    // Guard 2 — the create contract: the negotiable version, the
    // participant, the flows capability, the tls security, the nonce.
    let body = spy
        .body
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .clone()
        .expect("the create was sent");
    assert_eq!(body["params"]["wmp"]["version"], "0.1");
    assert_eq!(body["params"]["invitation_nonce"], "the-round-nonce");
    assert!(
        body["params"]["participants"]
            .as_array()
            .is_some_and(|list| !list.is_empty()),
        "the create names the participant: {body}"
    );
    assert!(
        body["params"]["capabilities_offered"]["flows"].is_object(),
        "the create offers the flows capability: {body}"
    );
    assert_eq!(body["params"]["security"]["mode"], "tls");
}
