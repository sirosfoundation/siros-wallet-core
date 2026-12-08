//! The invitation bootstrap (wmp-invitation §5.2): "the nonce validation
//! replaces or supplements normal authentication." This test proves the
//! engine's session create handler implements the rule: an UNAUTHENTICATED
//! caller (no bearer token, or a foreign token from a different issuer)
//! with a VALID invitation_nonce creates the session — the invitation
//! IS the identity for the join. Without a nonce, the normal auth check
//! applies (the unauthenticated caller is refused).
//!
//! This is the cross-domain case: a wallet from a foreign domain scans
//! an invitation from this relay and joins with no pre-existing trust.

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
        "params": {"wmp": {"version": "0.1", "sender": "x509:san:dns:relay.example.com"}}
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
    //    The invitation IS the authorization (§5.2).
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
    let session = answer["result"]["wmp"]["session_id"]
        .as_str()
        .unwrap_or_else(|| panic!("the invitation bootstrap (no auth) failed: {status} {answer}"));

    // 4. The invitee holds no credential, so its next request carries
    //    none. The peer's owner gate admits it on the invited session.
    let poll_body = serde_json::json!({
        "jsonrpc": "2.0", "id": 4, "method": "wmp.message.poll",
        "params": {"wmp": {"version": "0.1", "session_id": session}}
    });
    let poll_req = Request::builder()
        .method("POST")
        .uri("/wmp")
        .header("content-type", "application/json")
        .body(Body::from(poll_body.to_string()))
        .unwrap();
    let response = app.clone().oneshot(poll_req).await.unwrap();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    let polled: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert!(
        polled["result"]["messages"].is_array(),
        "the invitee reaches its invited session: {polled}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn invitation_bootstrap_foreign_token() {
    let server = Arc::new(engine_adapter_server::EngineServer::new(Config {
        listen_addr: "127.0.0.1:0".to_owned(),
        allow_plaintext: true,
        public_url: "https://relay.example.com".to_owned(),
        ..Config::default()
    }));
    let app = router(server.clone());

    // 1. The inviter: authenticated, creates a session.
    let inviter_body = serde_json::json!({
        "jsonrpc": "2.0", "id": 1, "method": "wmp.session.create",
        "params": {"wmp": {"version": "0.1", "sender": "x509:san:dns:relay.example.com"}}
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

    // 3. The invitee: a FOREIGN token (a JWT from a different issuer —
    //    the wallet's own backend's AS), carrying the nonce.
    //    The invitation IS the authorization; the foreign token is
    //    irrelevant (cross-domain by design).
    let invite_body = serde_json::json!({
        "jsonrpc": "2.0", "id": 3, "method": "wmp.session.create",
        "params": {
            "wmp": {"version": "0.1", "sender": "wallet-from-gdc"},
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

/// With an AS configured, a bearer token that fails validation answers
/// HTTP 401 (wmp-transport §4.3.1). On a create that carries an invitation
/// nonce, the nonce authenticates the invitee (wmp-invitation §4.2 step 6).
/// The failed token then leaves that create anonymous.
#[tokio::test(flavor = "multi_thread")]
async fn an_invited_create_outlives_a_foreign_bearer_token() {
    let server = Arc::new(engine_adapter_server::EngineServer::new(Config {
        listen_addr: "127.0.0.1:0".to_owned(),
        allow_plaintext: true,
        public_url: "https://relay.example.com".to_owned(),
        as_external_url: "https://as.example.com".to_owned(),
        ..Config::default()
    }));
    let key = server
        .invitation_key
        .as_ref()
        .expect("a public URL gives the engine an invitation key");
    let entropy: wmp_core::sessionservice::EntropyFn = Arc::new(|bytes: &mut [u8]| {
        for (index, byte) in bytes.iter_mut().enumerate() {
            *byte = (index as u8) ^ 0x5a;
        }
        true
    });
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("the clock is past the epoch")
        .as_secs() as i64;
    let mut invitation = wmp_core::invitation::new_invitation(
        "https://relay.example.com",
        "inviter",
        300,
        now,
        &entropy,
    )
    .expect("the invitation mints");
    key.sign(&mut invitation).expect("the invitation signs");
    server
        .invitations
        .put(&invitation.nonce, &invitation)
        .expect("the store holds the invitation");
    let app = router(server.clone());
    // The validator refuses the unsigned token's `none` algorithm before
    // it asks the AS for keys.
    let foreign = "Bearer eyJhbGciOiJub25lIn0.e30.";
    let create = |params: serde_json::Value| {
        Request::builder()
            .method("POST")
            .uri("/wmp")
            .header("content-type", "application/json")
            .header("authorization", foreign)
            .body(Body::from(
                serde_json::json!({
                    "jsonrpc": "2.0", "id": 1, "method": "wmp.session.create",
                    "params": params
                })
                .to_string(),
            ))
            .unwrap()
    };

    let refused = app
        .clone()
        .oneshot(create(serde_json::json!({"wmp": {"version": "0.1"}})))
        .await
        .unwrap();
    assert_eq!(refused.status(), axum::http::StatusCode::UNAUTHORIZED);

    let invited = app
        .clone()
        .oneshot(create(serde_json::json!({
            "wmp": {"version": "0.1"},
            "invitation_nonce": invitation.nonce
        })))
        .await
        .unwrap();
    assert_eq!(
        invited.status(),
        axum::http::StatusCode::OK,
        "the nonce authenticates the invited create"
    );
    let bytes = axum::body::to_bytes(invited.into_body(), 1 << 20)
        .await
        .unwrap();
    let answer: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert!(
        answer["result"]["wmp"]["session_id"].is_string(),
        "the nonce creates the invitee's session: {answer}"
    );
}
