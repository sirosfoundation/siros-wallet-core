//! The DPoP transport authentication stack, end to end (#274, #279,
//! #280, #281, #297): the per-request proof verified for real — the
//! x5c leaf's key and SAN URI, the signature over the actual signing
//! input, the `sid` binding, the `htm`/`htu` request binding, the
//! `iat` window, the `jti` replay cache — the RFC 9449 access-token
//! form with its `ath` and `cnf.jkt` checks, the 401 the failed
//! credentials answer, and the events route's indistinguishable 404.
//!
//! Every fixture here is real: a CA-signed P-256 certificate whose SAN URI
//! is the identity, a key that actually signs, and — where an
//! AS is needed — a local JWKS server and an ES256 access token. The
//! oracle for the `ath` computation is RFC 9449's own published
//! example (§7.1, Figures 13–14).

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use engine_adapter_server::config::Config;
use engine_adapter_server::dpop;
use engine_adapter_server::transport::router;
use tower::ServiceExt;

/// The unix now, the same source the server's clock reads.
fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or_default()
}

/// A participant identity: a real CA-signed P-256 certificate carrying one
/// SAN URI, its root, and the private key that signs its proofs —
/// the material a WMP proof's `x5c` names (wmp-core §4.4.8).
struct Identity {
    /// The private key, JWK form, `alg` pinned to ES256.
    key: jose_rs::jwk::Jwk,
    /// The leaf certificate, DER — the proof's `x5c[0]`.
    cert_der: Vec<u8>,
    /// The CA root that signs the leaf and anchors its identity scope.
    root_der: Vec<u8>,
    /// The SAN URI: the identity the proof establishes.
    subject: String,
}

fn identity(uri: &str) -> Identity {
    let mut ca_params = rcgen::CertificateParams::new(Vec::new()).expect("the CA params");
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_key = rcgen::KeyPair::generate().expect("the CA key");
    let root = ca_params.self_signed(&ca_key).expect("the root CA");
    let issuer = rcgen::Issuer::from_params(&ca_params, &ca_key);

    let mut params = rcgen::CertificateParams::new(Vec::new()).expect("the certificate params");
    params.subject_alt_names = vec![rcgen::SanType::URI(
        uri.try_into().expect("the SAN URI is IA5"),
    )];
    let key_pair = rcgen::KeyPair::generate().expect("the P-256 key");
    let cert = params
        .signed_by(&key_pair, &issuer)
        .expect("the CA signs the certificate");
    let mut key =
        jose_rs::jwk::pem::jwk_from_pem(&key_pair.serialize_pem()).expect("the key imports");
    key.alg = Some("ES256".to_owned());
    Identity {
        key,
        cert_der: cert.der().to_vec(),
        root_der: root.der().to_vec(),
        subject: uri.to_owned(),
    }
}

fn anchored_server(identities: &[&Identity]) -> engine_adapter_server::EngineServer {
    let anchors = identities
        .iter()
        .map(|identity| wmp_core::anchor::Anchor {
            roots: vec![identity.root_der.clone()],
            identifiers: wmp_core::anchor::IdentifierEntries(vec![format!(
                "x509:san:uri:{}",
                identity.subject
            )]),
        })
        .collect();
    engine_adapter_server::EngineServer::new(Config::default()).with_dpop_anchors(anchors)
}

/// Signs one DPoP proof: the payload in the WMP/RFC 9449 shape, the
/// header carrying `typ` and the identity's certificate in `x5c`.
fn proof(identity: &Identity, typ: &str, payload: &wmp_core::proof::ProofPayload) -> String {
    let mut header = jose_rs::header::JoseHeader::new("ES256");
    header.typ = Some(typ.to_owned());
    header.x5c = Some(vec![
        BASE64_STANDARD.encode(&identity.cert_der),
        BASE64_STANDARD.encode(&identity.root_der),
    ]);
    let payload_bytes = payload.canonical_bytes().expect("the canonical payload");
    let mut options = jose_rs::jws::compact::SignOptions::default();
    // x5c is a key-reference header member — jose-rs signs it on the
    // caller's say-so.
    options.allow_key_reference_headers = true;
    jose_rs::jws::compact::sign_with_jwk_options(&identity.key, &payload_bytes, &header, &options)
        .expect("the proof signs")
}

/// A `POST /wmp` carrying the given Authorization (and `DPoP` header
/// when named), answering the status and the parsed body.
async fn post_wmp(
    app: &axum::Router,
    authorization: Option<(&str, &str)>,
    dpop_header: Option<&str>,
    body: &str,
) -> (StatusCode, serde_json::Value) {
    let mut request = Request::builder()
        .method("POST")
        .uri("/wmp")
        .header("content-type", "application/json")
        .header("host", "engine.test");
    if let Some((scheme, credential)) = authorization {
        request = request.header("authorization", format!("{scheme} {credential}"));
    }
    if let Some(proof) = dpop_header {
        request = request.header("dpop", proof);
    }
    let response = app
        .clone()
        .oneshot(request.body(Body::from(body.to_owned())).expect("build"))
        .await
        .expect("serve");
    let status = response.status();
    if status == StatusCode::NO_CONTENT {
        return (status, serde_json::Value::Null);
    }
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .expect("read");
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null),
    )
}

/// `GET /wmp/events?session_id=…` with the given Authorization and
/// `DPoP` header, answering the status and body.
async fn get_events(
    app: &axum::Router,
    session: &str,
    authorization: Option<(&str, &str)>,
    dpop_header: Option<&str>,
) -> (StatusCode, String) {
    let mut request = Request::builder()
        .method("GET")
        .uri(format!("/wmp/events?session_id={session}"))
        .header("host", "engine.test");
    if let Some((scheme, credential)) = authorization {
        request = request.header("authorization", format!("{scheme} {credential}"));
    }
    if let Some(proof) = dpop_header {
        request = request.header("dpop", proof);
    }
    let response = app
        .clone()
        .oneshot(request.body(Body::empty()).expect("build"))
        .await
        .expect("serve");
    let status = response.status();
    let challenge = response
        .headers()
        .get("www-authenticate")
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    // An OPEN stream (200) is never drained — it is alive by design
    // (§4.3.5's keep-alives); only its status is asserted. The refusal
    // bodies are finite and read whole.
    if status == StatusCode::OK {
        drop(response.into_body());
        return (status, challenge.unwrap_or_default());
    }
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .expect("read");
    let mut body = String::from_utf8_lossy(&bytes).into_owned();
    if let Some(challenge) = challenge {
        body = format!("{challenge}|{body}");
    }
    (status, body)
}

/// A `wmp.session.create` body.
fn create_body() -> String {
    serde_json::json!({
        "jsonrpc": "2.0",
        "id": "req-create",
        "method": "wmp.session.create",
        "params": {
            "wmp": { "version": "0.1" },
            "security": { "mode": "tls" }
        }
    })
    .to_string()
}

// ─── #274: the proof itself ─────────────────────────────────────────────────

/// Production construction has no implicit trust anchor: a caller-created
/// self-signed certificate cannot choose the principal it authenticates as.
#[tokio::test(flavor = "multi_thread")]
async fn the_default_server_refuses_a_self_signed_dpop_identity() {
    let uri = "ebcore:iso6523:0007:attacker-chosen-victim";
    let mut params = rcgen::CertificateParams::new(Vec::new()).expect("params");
    params.subject_alt_names = vec![rcgen::SanType::URI(uri.try_into().expect("SAN URI is IA5"))];
    let pair = rcgen::KeyPair::generate().expect("key");
    let certificate = params.self_signed(&pair).expect("self-signed certificate");
    let mut key = jose_rs::jwk::pem::jwk_from_pem(&pair.serialize_pem()).expect("key imports");
    key.alg = Some("ES256".to_owned());
    let payload = wmp_core::proof::ProofPayload::for_session_create(
        "POST",
        "https://engine.test/wmp",
        now(),
        "jti-self-signed-production",
    );
    let mut header = jose_rs::header::JoseHeader::new("ES256");
    header.typ = Some("wmp-proof+jwt".to_owned());
    header.x5c = Some(vec![BASE64_STANDARD.encode(certificate.der())]);
    let mut options = jose_rs::jws::compact::SignOptions::default();
    options.allow_key_reference_headers = true;
    let jws = jose_rs::jws::compact::sign_with_jwk_options(
        &key,
        &payload.canonical_bytes().expect("canonical payload"),
        &header,
        &options,
    )
    .expect("proof signs");
    let server = Arc::new(engine_adapter_server::EngineServer::new(Config::default()));
    let app = router(server);
    let (status, answer) = post_wmp(&app, Some(("DPoP", &jws)), None, &create_body()).await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "an unanchored SAN URI is not an authenticated identity: {answer}"
    );
}

/// A proof-armed session create under the WMP form succeeds and the
/// session is owned by the certificate's SAN URI — the identity the
/// stub never read (it answered a fixed participant for any bytes).
#[tokio::test(flavor = "multi_thread")]
async fn a_wmp_proof_creates_a_session_owned_by_the_certificate_s_san() {
    let alice = identity("ebcore:iso6523:0007:5595421925");
    let bob = identity("ebcore:iso6523:0007:5595421926");
    let server = Arc::new(anchored_server(&[&alice, &bob]));
    let app = router(server.clone());

    // The create: `sid` omitted is PR #46's allowance.
    let payload = wmp_core::proof::ProofPayload::for_session_create(
        "POST",
        "https://engine.test/wmp",
        now(),
        "jti-create-1",
    );
    let jws = proof(&alice, "wmp-proof+jwt", &payload);
    let (status, answer) = post_wmp(&app, Some(("DPoP", &jws)), None, &create_body()).await;
    assert_eq!(status, StatusCode::OK, "the proof-armed create: {answer}");
    let session_id = answer
        .pointer("/result/wmp/session_id")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default()
        .to_owned();
    assert!(!session_id.is_empty(), "the session: {answer}");
    // The session's stored owner IS the SAN URI's principal — the
    // identity the #274 stub invented instead of reading.
    let stored = wmp_core::session::SessionStore::get(&*server.store, &session_id)
        .expect("the store answers")
        .expect("the session is in the store");
    let san_principal = wmp_core::principal::Principal::new(&alice.subject, "")
        .in_mode(server.config.principal_mode);
    assert_eq!(
        stored.owner,
        san_principal.key(),
        "the session is owned by the certificate's SAN URI principal"
    );

    // The owner is the SAN URI principal: the same identity's
    // sid-bound proof reaches the session where another identity's
    // verifiable proof is refused as for an unknown session (#88).
    let bob_payload = wmp_core::proof::ProofPayload::for_request(
        "POST",
        "https://engine.test/wmp",
        &session_id,
        now(),
        "jti-create-2",
    );
    let bob_proof = proof(&bob, "wmp-proof+jwt", &bob_payload);
    let resume = serde_json::json!({
        "jsonrpc": "2.0",
        "id": "req-resume-b",
        "method": "wmp.session.resume",
        "params": {
            "wmp": { "version": "0.1" },
            "session_id": session_id,
            "resumption_token": "not-alices"
        }
    })
    .to_string();
    let (status, foreign) = post_wmp(&app, Some(("DPoP", &bob_proof)), None, &resume).await;
    assert_eq!(status, StatusCode::OK);
    // wmp-transport §4.3.1 / #88: the foreign refusal IS the unknown
    // refusal, `-31000` — never a 401, never a different code.
    assert_eq!(
        foreign
            .pointer("/error/code")
            .and_then(serde_json::Value::as_i64),
        Some(-31000),
        "the foreign session is refused as an unknown one: {foreign}"
    );

    // The indistinguishable twin: the same request against a session
    // nobody created answers the same body.
    let unknown_payload = wmp_core::proof::ProofPayload::for_request(
        "POST",
        "https://engine.test/wmp",
        "ses-never-created",
        now(),
        "jti-create-3",
    );
    let unknown_proof = proof(&bob, "wmp-proof+jwt", &unknown_payload);
    let resume_unknown = serde_json::json!({
        "jsonrpc": "2.0",
        "id": "req-resume-u",
        "method": "wmp.session.resume",
        "params": {
            "wmp": { "version": "0.1" },
            "session_id": "ses-never-created",
            "resumption_token": "nothing"
        }
    })
    .to_string();
    let (_, unknown) = post_wmp(&app, Some(("DPoP", &unknown_proof)), None, &resume_unknown).await;
    assert_eq!(
        unknown.get("error"),
        foreign.get("error"),
        "the unknown and the foreign session answer identically: {unknown} vs {foreign}"
    );
}

/// The #274 stub's own defects, each refused now: a signature by
/// another key, a certificate with no SAN URI, an algorithm outside
/// the implemented registry set, a missing sid on a non-create
/// request, a request the proof does not name, a stale `iat`, and a
/// replayed `jti`.
#[tokio::test(flavor = "multi_thread")]
async fn the_proof_s_own_failures_each_refuse() {
    let alice = identity("ebcore:iso6523:0007:5595421925");
    let mallory = identity("ebcore:iso6523:0007:6666666666");
    let server = Arc::new(anchored_server(&[&alice, &mallory]));
    let app = router(server.clone());

    // A working create first, so a real session exists to bind to.
    let payload = wmp_core::proof::ProofPayload::for_session_create(
        "POST",
        "https://engine.test/wmp",
        now(),
        "jti-ok-1",
    );
    let jws = proof(&alice, "wmp-proof+jwt", &payload);
    let (status, answer) = post_wmp(&app, Some(("DPoP", &jws)), None, &create_body()).await;
    assert_eq!(status, StatusCode::OK, "the good create: {answer}");
    let session_id = answer
        .pointer("/result/wmp/session_id")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default()
        .to_owned();

    let deliver = || {
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": "req-deliver",
            "method": "wmp.message.deliver",
            "params": {
                "wmp": { "version": "0.1", "session_id": session_id },
                "to": [session_id],
                "content_type": "text/plain",
                "body": { "text": "hi" }
            }
        })
        .to_string()
    };

    // A signature under the WRONG key — the stub's core defect: any
    // 64-byte signature authenticated. The proof claims alice's
    // certificate but mallory's key signed it.
    let bound = wmp_core::proof::ProofPayload::for_request(
        "POST",
        "https://engine.test/wmp",
        &session_id,
        now(),
        "jti-forged",
    );
    let mut forged_header = jose_rs::header::JoseHeader::new("ES256");
    forged_header.typ = Some("wmp-proof+jwt".to_owned());
    forged_header.x5c = Some(vec![
        BASE64_STANDARD.encode(&alice.cert_der),
        BASE64_STANDARD.encode(&alice.root_der),
    ]);
    let forged_bytes = bound.canonical_bytes().expect("canonical");
    let mut forged_options = jose_rs::jws::compact::SignOptions::default();
    forged_options.allow_key_reference_headers = true;
    let forged = jose_rs::jws::compact::sign_with_jwk_options(
        &mallory.key,
        &forged_bytes,
        &forged_header,
        &forged_options,
    )
    .expect("mallory signs");
    let (status, body) = post_wmp(&app, Some(("DPoP", &forged)), None, &deliver()).await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "the forged signature: {body}"
    );

    // A certificate with no SAN URI establishes no identity.
    let mut no_san_params = rcgen::CertificateParams::new(Vec::new()).expect("params");
    no_san_params.subject_alt_names = Vec::new();
    let no_san_pair = rcgen::KeyPair::generate().expect("the key");
    let no_san_cert = no_san_params
        .self_signed(&no_san_pair)
        .expect("the certificate");
    let mut no_san_key =
        jose_rs::jwk::pem::jwk_from_pem(&no_san_pair.serialize_pem()).expect("key");
    no_san_key.alg = Some("ES256".to_owned());
    let no_san_bound = wmp_core::proof::ProofPayload::for_request(
        "POST",
        "https://engine.test/wmp",
        &session_id,
        now(),
        "jti-nosan",
    );
    let mut no_san_header = jose_rs::header::JoseHeader::new("ES256");
    no_san_header.typ = Some("wmp-proof+jwt".to_owned());
    no_san_header.x5c = Some(vec![BASE64_STANDARD.encode(no_san_cert.der())]);
    let no_san_bytes = no_san_bound.canonical_bytes().expect("canonical");
    let mut no_san_options = jose_rs::jws::compact::SignOptions::default();
    no_san_options.allow_key_reference_headers = true;
    let no_san = jose_rs::jws::compact::sign_with_jwk_options(
        &no_san_key,
        &no_san_bytes,
        &no_san_header,
        &no_san_options,
    )
    .expect("the no-SAN proof signs");
    let (status, body) = post_wmp(&app, Some(("DPoP", &no_san)), None, &deliver()).await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "the SAN-less certificate: {body}"
    );

    // An algorithm outside the implemented registry set (wmp-core
    // §5.4a: an identifier the implementation does not support fails
    // closed) — ES512, which no P-256/P-384 path verifies here.
    let es512 = wmp_core::proof::ProofPayload::for_request(
        "POST",
        "https://engine.test/wmp",
        &session_id,
        now(),
        "jti-es512",
    );
    let mut es512_header = jose_rs::header::JoseHeader::new("ES512");
    es512_header.typ = Some("wmp-proof+jwt".to_owned());
    es512_header.x5c = Some(vec![BASE64_STANDARD.encode(&alice.cert_der)]);
    let es512_bytes = es512.canonical_bytes().expect("canonical");
    let mut es512_options = jose_rs::jws::compact::SignOptions::default();
    es512_options.allow_key_reference_headers = true;
    // jose-rs cannot sign ES512 with a P-256 key — build the wire form
    // by hand: the alg gate refuses before any signature is examined.
    let header_b64 = {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
        let header_json = serde_json::json!({
            "alg": "ES512",
            "typ": "wmp-proof+jwt",
            "x5c": [BASE64_STANDARD.encode(&alice.cert_der)],
        });
        B64URL.encode(serde_json::to_vec(&header_json).expect("the header serializes"))
    };
    let es512_wire = format!(
        "{header_b64}.{}.{}",
        {
            use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
            B64URL.encode(&es512_bytes)
        },
        // A signature of the right length — the gate must refuse the
        // ALGORITHM, whatever the signature says.
        "A".repeat(96)
    );
    let _ = es512; // the payload above was used through es512_bytes
    let (status, body) = post_wmp(&app, Some(("DPoP", &es512_wire)), None, &deliver()).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "the ES512 proof: {body}");

    // A `sid` that names another session — wmp-core §4.4.8: sid is
    // mandatory and exact off-create.
    let wrong_sid = wmp_core::proof::ProofPayload::for_request(
        "POST",
        "https://engine.test/wmp",
        "ses-someone-elses",
        now(),
        "jti-sid",
    );
    let wrong_sid_proof = proof(&alice, "wmp-proof+jwt", &wrong_sid);
    let (status, body) = post_wmp(&app, Some(("DPoP", &wrong_sid_proof)), None, &deliver()).await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "the mismatched sid: {body}"
    );

    // A proof for another route (htu) — RFC 9449 §4.3 step 9.
    let other_route = wmp_core::proof::ProofPayload::for_request(
        "POST",
        "https://engine.test/wmp/invitation",
        &session_id,
        now(),
        "jti-htu",
    );
    let other_route_proof = proof(&alice, "wmp-proof+jwt", &other_route);
    let (status, body) = post_wmp(&app, Some(("DPoP", &other_route_proof)), None, &deliver()).await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "the other route's proof: {body}"
    );

    // A stale `iat` — wmp-core §8.5.1's window is 30 seconds.
    let stale = wmp_core::proof::ProofPayload::for_request(
        "POST",
        "https://engine.test/wmp",
        &session_id,
        now() - dpop::CLOCK_SKEW_SECS - 5,
        "jti-stale",
    );
    let stale_proof = proof(&alice, "wmp-proof+jwt", &stale);
    let (status, body) = post_wmp(&app, Some(("DPoP", &stale_proof)), None, &deliver()).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "the stale proof: {body}");

    // A replayed `jti`: the identical proof twice — RFC 9449 §11.1.
    let fresh = wmp_core::proof::ProofPayload::for_request(
        "POST",
        "https://engine.test/wmp",
        &session_id,
        now(),
        "jti-replay",
    );
    let fresh_proof = proof(&alice, "wmp-proof+jwt", &fresh);
    let (status, _) = post_wmp(&app, Some(("DPoP", &fresh_proof)), None, &deliver()).await;
    assert_eq!(status, StatusCode::OK, "the first spend of the proof");
    let (status, body) = post_wmp(&app, Some(("DPoP", &fresh_proof)), None, &deliver()).await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "the replayed proof: {body}"
    );
}

/// The Wmp-Session-Id binding the stub dropped (#274): the header and
/// the params must name the same session, and the proof must name it
/// too (wmp-transport §4.5's -32602 agreement).
#[tokio::test(flavor = "multi_thread")]
async fn the_header_and_the_params_must_agree_and_the_proof_binds_them() {
    let alice = identity("ebcore:iso6523:0007:5595421925");
    let server = Arc::new(anchored_server(&[&alice]));
    let app = router(server.clone());

    let payload = wmp_core::proof::ProofPayload::for_session_create(
        "POST",
        "https://engine.test/wmp",
        now(),
        "jti-agree-1",
    );
    let jws = proof(&alice, "wmp-proof+jwt", &payload);
    let (status, answer) = post_wmp(&app, Some(("DPoP", &jws)), None, &create_body()).await;
    assert_eq!(status, StatusCode::OK);
    let session_id = answer
        .pointer("/result/wmp/session_id")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default()
        .to_owned();

    // The proof names the session; the header names another — §4.5's
    // refusal.
    let bound = wmp_core::proof::ProofPayload::for_request(
        "POST",
        "https://engine.test/wmp",
        &session_id,
        now(),
        "jti-agree-2",
    );
    let bound_proof = proof(&alice, "wmp-proof+jwt", &bound);
    let body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": "req-poll",
        "method": "wmp.message.poll",
        "params": {
            "wmp": { "version": "0.1", "session_id": session_id }
        }
    })
    .to_string();
    let request = Request::builder()
        .method("POST")
        .uri("/wmp")
        .header("content-type", "application/json")
        .header("host", "engine.test")
        .header("authorization", format!("DPoP {bound_proof}"))
        .header("wmp-session-id", "ses-not-this-one")
        .body(Body::from(body))
        .expect("build");
    let response = app.clone().oneshot(request).await.expect("serve");
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .expect("read");
    let answer: serde_json::Value = serde_json::from_slice(&bytes).expect("parse");
    assert_eq!(
        answer
            .pointer("/error/code")
            .and_then(serde_json::Value::as_i64),
        Some(-32602),
        "the disagreeing ids: {answer}"
    );
}

// ─── #280: the events route ────────────────────────────────────────────────

/// The events route demands a credential (#280, wmp-transport §4.3.1:
/// "Every POST and every GET of this binding MUST be authenticated"),
/// and an unknown session and a foreign session answer the same
/// indistinguishable 404 (#88).
#[tokio::test(flavor = "multi_thread")]
async fn the_events_route_is_authenticated_and_the_unknown_and_foreign_404_match() {
    let alice = identity("ebcore:iso6523:0007:5595421925");
    let bob = identity("ebcore:iso6523:0007:5595421926");
    let server = Arc::new(anchored_server(&[&alice, &bob]));
    let app = router(server.clone());

    // No credential: 401, with the challenge naming both schemes and
    // no error parameter (RFC 9449 §7.2's unauthenticated shape).
    let (status, body) = get_events(&app, "ses-any", None, None).await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "the credentialless GET: {body}"
    );
    assert!(
        body.starts_with("Bearer, DPoP algs="),
        "the challenge names both schemes: {body}"
    );

    // Alice's session.
    let payload = wmp_core::proof::ProofPayload::for_session_create(
        "POST",
        "https://engine.test/wmp",
        now(),
        "jti-events-1",
    );
    let jws = proof(&alice, "wmp-proof+jwt", &payload);
    let (status, answer) = post_wmp(&app, Some(("DPoP", &jws)), None, &create_body()).await;
    assert_eq!(status, StatusCode::OK, "the create: {answer}");
    let session_id = answer
        .pointer("/result/wmp/session_id")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default()
        .to_owned();

    // Alice's own proof opens her stream.
    let stream_payload = wmp_core::proof::ProofPayload::for_request(
        "GET",
        "https://engine.test/wmp/events",
        &session_id,
        now(),
        "jti-events-2",
    );
    let stream_proof = proof(&alice, "wmp-proof+jwt", &stream_payload);
    let (status, body) = get_events(&app, &session_id, Some(("DPoP", &stream_proof)), None).await;
    assert_eq!(status, StatusCode::OK, "the owner's stream: {body}");

    // Bob's proof — valid, his own identity, bound to alice's session
    // id as the route names it: the proof VERIFIES (possession is
    // real), the session is foreign — wmp-core §4.4.8's exception:
    // the refusal is the session's, the 404 of an unknown session,
    // never a 401.
    let bob_payload = wmp_core::proof::ProofPayload::for_request(
        "GET",
        "https://engine.test/wmp/events",
        &session_id,
        now(),
        "jti-events-3",
    );
    let bob_proof = proof(&bob, "wmp-proof+jwt", &bob_payload);
    let (foreign_status, foreign_body) =
        get_events(&app, &session_id, Some(("DPoP", &bob_proof)), None).await;
    assert_eq!(
        foreign_status,
        StatusCode::NOT_FOUND,
        "the foreign session: {foreign_body}"
    );

    // The unknown session under bob's valid proof: the same status and
    // the same body — indistinguishable (#88, wmp-transport §4.3.1).
    let unknown_payload = wmp_core::proof::ProofPayload::for_request(
        "GET",
        "https://engine.test/wmp/events",
        "ses-never-created",
        now(),
        "jti-events-4",
    );
    let unknown_proof = proof(&bob, "wmp-proof+jwt", &unknown_payload);
    let (unknown_status, unknown_body) = get_events(
        &app,
        "ses-never-created",
        Some(("DPoP", &unknown_proof)),
        None,
    )
    .await;
    assert_eq!(unknown_status, StatusCode::NOT_FOUND);
    assert_eq!(unknown_body, foreign_body, "same body, same status — #88");
}

// ─── #279 + #281: the bearer posture ────────────────────────────────────────

/// #281's fail-closed default: with no AS configured and no explicit
/// dev mode, a bearer is a presented credential that cannot verify —
/// 401 (#279), never an anonymous dispatch.
#[tokio::test(flavor = "multi_thread")]
async fn without_an_as_or_the_dev_flag_every_bearer_refuses() {
    let server = Arc::new(engine_adapter_server::EngineServer::new(Config::default()));
    let app = router(server.clone());
    let (status, body) = post_wmp(
        &app,
        Some(("Bearer", "anything-at-all")),
        None,
        &create_body(),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "the unconfigurable bearer: {body}"
    );
    assert!(
        body.pointer("/error/code").is_some(),
        "the 401 carries the JSON-RPC error body: {body}"
    );
}

/// #281's loud dev mode: the explicit flag restores the raw
/// acceptance — a deployment that CHOOSES it gets distinct bearers as
/// distinct principals; the default does not.
#[tokio::test(flavor = "multi_thread")]
async fn the_explicit_no_as_dev_mode_keeps_the_raw_acceptance() {
    let server = Arc::new(engine_adapter_server::EngineServer::new(Config {
        dev_no_as_trust_raw_bearer: true,
        ..Config::default()
    }));
    let app = router(server.clone());
    let (status, answer) =
        post_wmp(&app, Some(("Bearer", "dev-bearer-1")), None, &create_body()).await;
    assert_eq!(status, StatusCode::OK, "the dev-mode bearer: {answer}");
}

// ─── #297: the RFC 9449 access-token form ──────────────────────────────────

/// Serves a JWKS document on a local port, every path answering it
/// (the token_config suite's shape).
async fn serve_jwks(jwks: &'static str) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buffer = [0u8; 4096];
                let n = socket.read(&mut buffer).await.unwrap_or(0);
                let _head = String::from_utf8_lossy(&buffer[..n]).into_owned();
                let response = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{}",
                    jwks.len(),
                    jwks
                );
                let _ = socket.write_all(response.as_bytes()).await;
            });
        }
    });
    format!("http://{addr}")
}

/// The RFC 9449 §4.2 `ath` construction against the RFC's own
/// published example (§7.1, Figures 13–14: the `ath` of the token
/// `Kz~8mXK1EalYznwH-LC-1fBAo.4Ljp~zsPE_NeO.gxU`).
#[test]
fn the_ath_claim_matches_rfc9449_s_own_example() {
    assert_eq!(
        dpop::ath_of("Kz~8mXK1EalYznwH-LC-1fBAo.4Ljp~zsPE_NeO.gxU"),
        "fUHyO2r2Z3DZ53EsNrWBb0xWXoaNy59IiKCAqksmQEo"
    );
}

/// The access-token form, end to end: `Authorization: DPoP
/// <access_token>` + the proof in the `DPoP` header, the proof
/// carrying the token's `ath` and the token carrying the proof key's
/// `cnf.jkt` (RFC 9449 §4.3 step 12). The principal this form
/// establishes is the TOKEN's subject.
#[tokio::test(flavor = "multi_thread")]
async fn the_rfc9449_access_token_form_serves_the_token_s_principal() {
    // The AS: a local JWKS server; the client: a key pair whose
    // public JWK the proof's header carries.
    let as_key = jose_rs::jwk::generate::generate_ec("P-256").expect("the AS key");
    let as_public = as_key.to_public_jwk().to_json().expect("the public JWK");
    let jwks: &'static str = Box::leak(
        serde_json::json!({ "keys": [serde_json::from_str::<serde_json::Value>(&as_public).expect("the public JWK parses")] })
            .to_string()
            .into_boxed_str(),
    );
    let base = serve_jwks(jwks).await;

    let client = identity("ebcore:iso6523:0007:5595421925");
    let client_public = client.key.to_public_jwk().to_json().expect("the JWK");
    let client_jkt = jose_rs::jwk::thumbprint::thumbprint_sha256(
        &jose_rs::jwk::Jwk::from_json(&client_public).expect("the JWK parses"),
    )
    .expect("the thumbprint");

    // The DPoP-bound access token: a JWT whose `cnf.jkt` names the
    // proof key's thumbprint (RFC 9449 §6.1).
    let exp = now() + 3600;
    let claims = serde_json::json!({
        "iss": base,
        "sub": "user-1",
        "aud": "wallet-engine",
        "exp": exp,
        "iat": now(),
        "cnf": { "jkt": client_jkt },
    });
    let mut token_header = jose_rs::header::JoseHeader::new("ES256");
    token_header.typ = Some("at+jwt".to_owned());
    let mut signing_key = as_key.clone();
    signing_key.alg = Some("ES256".to_owned());
    let claims: jose_rs::jwt::Claims = serde_json::from_value(claims).expect("the claims parse");
    let token = jose_rs::jwt::encode_with_jwk(&signing_key, &token_header, &claims)
        .expect("the token signs");

    // The proof: typ dpop+jwt, the public key in the `jwk` header
    // member (RFC 9449 §4.2), the token's hash in `ath`.
    let payload = wmp_core::proof::ProofPayload {
        htm: "POST".to_owned(),
        htu: "https://engine.test/wmp".to_owned(),
        iat: now(),
        jti: "jti-at-1".to_owned(),
        sid: None,
        ath: Some(dpop::ath_of(&token)),
    };
    let mut proof_header = jose_rs::header::JoseHeader::new("ES256");
    proof_header.typ = Some("dpop+jwt".to_owned());
    proof_header.jwk =
        Some(serde_json::from_str::<serde_json::Value>(&client_public).expect("the JWK parses"));
    let payload_bytes = payload.canonical_bytes().expect("the canonical payload");
    let mut options = jose_rs::jws::compact::SignOptions::default();
    options.allow_key_reference_headers = true;
    let proof_jws = jose_rs::jws::compact::sign_with_jwk_options(
        &client.key,
        &payload_bytes,
        &proof_header,
        &options,
    )
    .expect("the proof signs");

    let server = Arc::new(engine_adapter_server::EngineServer::new(Config {
        as_external_url: base.clone(),
        ..Config::default()
    }));
    let app = router(server.clone());

    // The create rides the token's principal (sub "user-1"), proven
    // by the resumption the token's owner can do and another cannot.
    let (status, answer) = post_wmp(
        &app,
        Some(("DPoP", &token)),
        Some(&proof_jws),
        &create_body(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "the access-token create: {answer}");
    let session_id = answer
        .pointer("/result/wmp/session_id")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default()
        .to_owned();
    assert!(!session_id.is_empty(), "the session: {answer}");
    let resumption = answer
        .pointer("/result/resumption_token")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default()
        .to_owned();
    assert!(!resumption.is_empty(), "the resumption token: {answer}");

    // The same form again for the resume — a fresh proof (fresh jti),
    // the same token.
    let resume_payload = wmp_core::proof::ProofPayload {
        htm: "POST".to_owned(),
        htu: "https://engine.test/wmp".to_owned(),
        iat: now(),
        jti: "jti-at-2".to_owned(),
        sid: Some(session_id.clone()),
        ath: Some(dpop::ath_of(&token)),
    };
    let resume_bytes = resume_payload.canonical_bytes().expect("canonical");
    let resume_proof = jose_rs::jws::compact::sign_with_jwk_options(
        &client.key,
        &resume_bytes,
        &proof_header_no_x5c(&client_public),
        &options,
    )
    .expect("the resume proof signs");
    let resume_body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": "req-resume",
        "method": "wmp.session.resume",
        "params": {
            "wmp": { "version": "0.1" },
            "session_id": session_id,
            "resumption_token": resumption
        }
    })
    .to_string();
    let (status, answer) = post_wmp(
        &app,
        Some(("DPoP", &token)),
        Some(&resume_proof),
        &resume_body,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "the token's resume: {answer}");
    assert_eq!(
        answer
            .pointer("/result/resumed")
            .and_then(serde_json::Value::as_bool),
        Some(true),
        "the token's principal owns the session: {answer}"
    );

    // The failures of §4.3 step 12:
    // (a) the proof's `ath` names another token's hash;
    let bad_ath_payload = wmp_core::proof::ProofPayload {
        htm: "POST".to_owned(),
        htu: "https://engine.test/wmp".to_owned(),
        iat: now(),
        jti: "jti-at-3".to_owned(),
        sid: Some(session_id.clone()),
        ath: Some(dpop::ath_of("a-different-token")),
    };
    let bad_ath_proof = jose_rs::jws::compact::sign_with_jwk_options(
        &client.key,
        &bad_ath_payload.canonical_bytes().expect("canonical"),
        &proof_header_no_x5c(&client_public),
        &options,
    )
    .expect("signs");
    let (status, body) = post_wmp(
        &app,
        Some(("DPoP", &token)),
        Some(&bad_ath_proof),
        &resume_body,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "the wrong ath: {body}");

    // (b) a token the AS did not DPoP-bind — no `cnf.jkt`, the §7.2
    // downgrade refusal.
    let unbound_claims = serde_json::json!({
        "iss": base,
        "sub": "user-1",
        "aud": "wallet-engine",
        "exp": exp,
        "iat": now(),
    });
    let unbound: jose_rs::jwt::Claims = serde_json::from_value(unbound_claims).expect("parse");
    let unbound_token =
        jose_rs::jwt::encode_with_jwk(&signing_key, &token_header, &unbound).expect("signs");
    let unbound_payload = wmp_core::proof::ProofPayload {
        htm: "POST".to_owned(),
        htu: "https://engine.test/wmp".to_owned(),
        iat: now(),
        jti: "jti-at-4".to_owned(),
        sid: Some(session_id.clone()),
        ath: Some(dpop::ath_of(&unbound_token)),
    };
    let unbound_proof = jose_rs::jws::compact::sign_with_jwk_options(
        &client.key,
        &unbound_payload.canonical_bytes().expect("canonical"),
        &proof_header_no_x5c(&client_public),
        &options,
    )
    .expect("signs");
    let (status, body) = post_wmp(
        &app,
        Some(("DPoP", &unbound_token)),
        Some(&unbound_proof),
        &create_body(),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "the unbound token: {body}"
    );

    // (c) a DPoP-bound token presented as a BEARER — RFC 9449 §7.2's
    // MUST: rejected.
    let (status, body) = post_wmp(&app, Some(("Bearer", &token)), None, &create_body()).await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "the bound token as bearer: {body}"
    );
}

/// The RFC 9449 proof header: `typ dpop+jwt` with the public key in
/// the `jwk` member.
fn proof_header_no_x5c(public_jwk_json: &str) -> jose_rs::header::JoseHeader {
    let mut header = jose_rs::header::JoseHeader::new("ES256");
    header.typ = Some("dpop+jwt".to_owned());
    header.jwk =
        Some(serde_json::from_str::<serde_json::Value>(public_jwk_json).expect("the JWK parses"));
    header
}
