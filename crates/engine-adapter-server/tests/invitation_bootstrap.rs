//! The invitation bootstrap (wmp-invitation §5.2): "the nonce validation
//! replaces or supplements normal authentication." This test covers the
//! server's invited session-create path and the transport's sender binding.

use std::sync::Arc;

use axum::body::Body;
use axum::http::Request;
use engine_adapter_server::config::Config;
use engine_adapter_server::transport::router;
use tower::ServiceExt;

#[tokio::test(flavor = "multi_thread")]
async fn invitation_bootstrap_no_auth() {
    // The engine with the invitation endpoint configured and a test
    // issuer that accepts any bearer for the INVITER (the test config's
    // no-AS mode for the inviter's setup calls).
    let server = Arc::new(engine_adapter_server::EngineServer::new(Config {
        // The explicit no-AS dev mode (#281): this suite rides
        // raw bearers as distinct principals.
        dev_no_as_trust_raw_bearer: true,
        listen_addr: "127.0.0.1:0".to_owned(),
        allow_plaintext: true,
        public_url: "https://relay.example.com".to_owned(),
        ..Config::default()
    }));
    let app = router(server.clone());

    // 1. The INVITER: authenticated (any bearer in the test config),
    //    creates a session.
    let inviter_body = serde_json::json!({
        "jsonrpc": "2.0", "id": 1, "method": "wmp.session.create",
        "params": {"wmp": {"version": "0.1", "sender": "test-inviter"}}
    });
    let create_req = Request::builder()
        .method("POST")
        .uri("/wmp")
        .header("content-type", "application/json")
        .header("authorization", "Bearer test-inviter")
        .body(Body::from(inviter_body.to_string()))
        .unwrap();
    let response = app.clone().oneshot(create_req).await.unwrap();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    let create: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert!(
        create["result"]["wmp"]["session_id"].is_string(),
        "the inviter's session create failed: {create}"
    );

    // 2. The INVITER mints an invitation (authenticated).
    let mint_body = serde_json::json!({
        "jsonrpc": "2.0", "id": 2, "method": "wmp.invitation.create",
        "params": {"purpose": "session"}
    });
    let mint_req = Request::builder()
        .method("POST")
        .uri("/wmp/invitation")
        .header("content-type", "application/json")
        .header("authorization", "Bearer test-inviter")
        .body(Body::from(mint_body.to_string()))
        .unwrap();
    let response = app.clone().oneshot(mint_req).await.unwrap();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    let mint: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let nonce = mint["invitation"]["nonce"]
        .as_str()
        .expect("the invitation mint answers a nonce")
        .to_owned();

    // 3. The INVITEE: NO Authorization header, carrying the nonce.
    let invite_body = serde_json::json!({
        "jsonrpc": "2.0", "id": 3, "method": "wmp.session.create",
        "params": {
            "wmp": {"version": "0.1", "sender": "wallet-from-foreign-domain"},
            "invitation_nonce": nonce
        }
    });
    let invite_req = Request::builder()
        .method("POST")
        .uri("/wmp")
        .header("content-type", "application/json")
        // NO authorization header — the wallet from a foreign domain
        .body(Body::from(invite_body.to_string()))
        .unwrap();
    let response = app.clone().oneshot(invite_req).await.unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    let answer: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert!(
        answer["result"]["wmp"]["session_id"].is_string(),
        "the invitation bootstrap (no auth) failed: {status} {answer}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn invitation_bootstrap_foreign_token() {
    let server = Arc::new(engine_adapter_server::EngineServer::new(Config {
        // The explicit no-AS dev mode (#281): this suite rides
        // raw bearers as distinct principals.
        dev_no_as_trust_raw_bearer: true,
        listen_addr: "127.0.0.1:0".to_owned(),
        allow_plaintext: true,
        public_url: "https://relay.example.com".to_owned(),
        ..Config::default()
    }));
    let app = router(server.clone());

    // 1. The inviter: authenticated, creates a session.
    let inviter_body = serde_json::json!({
        "jsonrpc": "2.0", "id": 1, "method": "wmp.session.create",
        "params": {"wmp": {"version": "0.1", "sender": "test-inviter"}}
    });
    let create_req = Request::builder()
        .method("POST")
        .uri("/wmp")
        .header("content-type", "application/json")
        .header("authorization", "Bearer test-inviter")
        .body(Body::from(inviter_body.to_string()))
        .unwrap();
    let response = app.clone().oneshot(create_req).await.unwrap();
    let _ = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();

    // 2. The inviter mints an invitation.
    let mint_body = serde_json::json!({
        "jsonrpc": "2.0", "id": 2, "method": "wmp.invitation.create",
        "params": {"purpose": "session"}
    });
    let mint_req = Request::builder()
        .method("POST")
        .uri("/wmp/invitation")
        .header("content-type", "application/json")
        .header("authorization", "Bearer test-inviter")
        .body(Body::from(mint_body.to_string()))
        .unwrap();
    let response = app.clone().oneshot(mint_req).await.unwrap();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    let mint: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let nonce = mint["invitation"]["nonce"]
        .as_str()
        .expect("the invitation mint answers a nonce")
        .to_owned();

    // 3. The invitee: a FOREIGN token (a JWT from a different issuer),
    //    carrying the nonce. In the explicit raw-bearer development mode its
    //    subject is the token text, so sender names that same identity.
    let invite_body = serde_json::json!({
        "jsonrpc": "2.0", "id": 3, "method": "wmp.session.create",
        "params": {
            "wmp": {"version": "0.1", "sender": "eyJhbGciOiJFUzI1NiJ9.eyJpc3MiOiJodHRwczovL2ZvcmVpZ24tZXhhbXBsZS5jb20ifQ.AAAA"},
            "invitation_nonce": nonce
        }
    });
    let invite_req = Request::builder()
        .method("POST")
        .uri("/wmp")
        .header("content-type", "application/json")
        .header(
            "authorization",
            "Bearer eyJhbGciOiJFUzI1NiJ9.eyJpc3MiOiJodHRwczovL2ZvcmVpZ24tZXhhbXBsZS5jb20ifQ.AAAA",
        )
        .body(Body::from(invite_body.to_string()))
        .unwrap();
    let response = app.clone().oneshot(invite_req).await.unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    let answer: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert!(
        answer["result"]["wmp"]["session_id"].is_string(),
        "the invitation bootstrap (foreign token) failed: {status} {answer}"
    );
}

/// wmp-transport §4.3.1: a `wmp.session.create` MUST NOT carry a session
/// id — in the `Wmp-Session-Id` header or in the `wmp` metadata object;
/// the server assigns it, and one that arrives anyway is refused with
/// `-32602` and creates nothing (wmp-invitation §5.3 names its join
/// session by `join_session_id` only).
#[tokio::test(flavor = "multi_thread")]
async fn a_session_create_with_a_session_id_refuses() {
    for (name, header, member) in [
        ("the Wmp-Session-Id header", true, false),
        ("the wmp metadata", false, true),
    ] {
        let server = Arc::new(engine_adapter_server::EngineServer::new(Config {
            dev_no_as_trust_raw_bearer: true,
            listen_addr: "127.0.0.1:0".to_owned(),
            allow_plaintext: true,
            public_url: "https://relay.example.com".to_owned(),
            ..Config::default()
        }));
        let app = router(server.clone());
        let metadata = if member {
            serde_json::json!({"version": "0.1", "session_id": "ses-smuggled"})
        } else {
            serde_json::json!({"version": "0.1"})
        };
        let body = serde_json::json!({
            "jsonrpc": "2.0", "id": "c1", "method": "wmp.session.create",
            "params": {"wmp": metadata, "security": {"mode": "tls"}},
        });
        let mut request = Request::builder()
            .method("POST")
            .uri("/wmp")
            .header("content-type", "application/json")
            .header("authorization", "Bearer test-inviter")
            .body(Body::from(body.to_string()))
            .unwrap();
        if header {
            request.headers_mut().insert(
                "Wmp-Session-Id",
                axum::http::HeaderValue::from_static("ses-smuggled"),
            );
        }
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(
            response.status(),
            axum::http::StatusCode::BAD_REQUEST,
            "{name}"
        );
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        let answer: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            answer.pointer("/error/code"),
            Some(&serde_json::json!(-32602)),
            "{name}: the server assigns the session id"
        );
        // And nothing was created: no session exists under the
        // smuggled id.
        assert!(
            server
                .store
                .get("ses-smuggled")
                .expect("the store answers")
                .is_none(),
            "{name}: the smuggled id created nothing"
        );
    }
}
