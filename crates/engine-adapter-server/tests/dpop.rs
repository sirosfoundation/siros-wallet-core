//! The DPoP per-request proof (wmp-core §4.4.8). The server verifies the
//! signature under the leaf certificate and the leaf's path to a configured
//! anchor. It checks each claim against the request. The principal is the
//! leaf's SAN URI. A failed check answers `401` (wmp-core §4.4.8), and the
//! RFC 9449 §7.1 challenge names the check.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use engine_adapter_server::{config::Config, EngineServer};
use tower::ServiceExt;
use wmp_core::principal::Principal;

const PUBLIC_URL: &str = "https://engine.example/wmp-engine";
const SUBJECT: &str = "ebcore:iso6523:0106:12345678";
const OTHER_SUBJECT: &str = "ebcore:iso6523:0088:4000001000004";
const CREATE: &str = r#"{"jsonrpc":"2.0","id":"c","method":"wmp.session.create","params":{"wmp":{"version":"0.1"},"security":{"mode":"tls"}}}"#;

/// A certificate authority: its parameters and key sign the leaves.
struct Authority {
    params: rcgen::CertificateParams,
    key: rcgen::KeyPair,
    pem: String,
    der: Vec<u8>,
}

fn authority(name: &str) -> Authority {
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).expect("params");
    params.distinguished_name = rcgen::DistinguishedName::new();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, name);
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign];
    let key = rcgen::KeyPair::generate().expect("the P-256 key");
    let certificate = params.self_signed(&key).expect("the CA certificate");
    Authority {
        pem: certificate.pem(),
        der: certificate.der().to_vec(),
        params,
        key,
    }
}

/// A proof signer: the chain, leaf first, and the leaf's private key.
struct Holder {
    chain: Vec<Vec<u8>>,
    jwk: jose_rs::jwk::Jwk,
}

/// A leaf under `ca` with the SAN URIs `uris`. Its DER length is not a
/// multiple of 3, so its RFC 4648 §4 encoding ends in padding.
fn holder(ca: &Authority, uris: &[&str]) -> Holder {
    holder_with(ca, uris, |_| {})
}

/// [`holder`], with `edit` applied to the leaf's parameters.
fn holder_with(
    ca: &Authority,
    uris: &[&str],
    edit: impl Fn(&mut rcgen::CertificateParams),
) -> Holder {
    let issuer = rcgen::Issuer::from_params(&ca.params, &ca.key);
    loop {
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).expect("params");
        params.distinguished_name = rcgen::DistinguishedName::new();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "participant");
        params.subject_alt_names = uris
            .iter()
            .map(|uri| rcgen::SanType::URI((*uri).try_into().expect("an IA5 URI")))
            .collect();
        edit(&mut params);
        let key = rcgen::KeyPair::generate().expect("the P-256 key");
        let leaf = params.signed_by(&key, &issuer).expect("the leaf");
        if leaf.der().len().is_multiple_of(3) {
            continue;
        }
        let mut jwk = jose_rs::jwk::pem::jwk_from_pem(&key.serialize_pem()).expect("the JWK");
        jwk.alg = Some("ES256".to_owned());
        return Holder {
            chain: vec![leaf.der().to_vec(), ca.der.clone()],
            jwk,
        };
    }
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs() as i64)
        .expect("the clock")
}

fn fresh_jti() -> String {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    format!("proof-{}-{}", now(), NEXT.fetch_add(1, Ordering::Relaxed))
}

/// The header §4.4.8 shows: ES256, `wmp-proof+jwt`, the chain in `x5c`.
fn header(holder: &Holder) -> jose_rs::header::JoseHeader {
    let mut header = jose_rs::header::JoseHeader::new("ES256");
    header.typ = Some("wmp-proof+jwt".to_owned());
    header.x5c = Some(
        holder
            .chain
            .iter()
            .map(|der| STANDARD.encode(der))
            .collect(),
    );
    header
}

/// The claims of a proof for `htm` on `path`, issued now.
fn claims(htm: &str, path: &str, sid: Option<&str>) -> serde_json::Value {
    let mut claims = serde_json::json!({
        "htm": htm,
        "htu": format!("{PUBLIC_URL}{path}"),
        "iat": now(),
        "jti": fresh_jti(),
    });
    if let Some(sid) = sid {
        claims["sid"] = serde_json::json!(sid);
    }
    claims
}

fn sign(
    holder: &Holder,
    header: &jose_rs::header::JoseHeader,
    claims: &serde_json::Value,
) -> String {
    let payload = serde_json::to_vec(claims).expect("the claims");
    let options = jose_rs::jws::compact::SignOptions::new().with_key_reference_headers(true);
    jose_rs::jws::compact::sign_with_jwk_options(&holder.jwk, &payload, header, &options)
        .expect("the proof")
}

/// `proof` with the last bit of its signature flipped.
fn flip_signature_bit(proof: &str) -> String {
    let (signed, signature) = proof.rsplit_once('.').expect("three segments");
    let mut bytes = URL_SAFE_NO_PAD.decode(signature).expect("the signature");
    let last = bytes.last_mut().expect("a signature byte");
    *last ^= 1;
    format!("{signed}.{}", URL_SAFE_NO_PAD.encode(bytes))
}

fn server(anchors: &[&Authority], public_url: &str) -> Arc<EngineServer> {
    Arc::new(EngineServer::new(Config {
        listen_addr: "127.0.0.1:0".to_owned(),
        public_url: public_url.to_owned(),
        dpop_trust_anchors_pem: anchors.iter().map(|ca| ca.pem.as_str()).collect(),
        ..Config::default()
    }))
}

struct Answer {
    status: StatusCode,
    challenge: Option<String>,
    body: serde_json::Value,
}

impl Answer {
    /// The check the RFC 9449 §7.1 challenge names.
    fn refused_check(&self) -> Option<&str> {
        let challenge = self.challenge.as_deref()?;
        let rest = challenge.split("error_description=\"").nth(1)?;
        rest.split('"').next()
    }
}

async fn post(
    server: &Arc<EngineServer>,
    path: &str,
    proof: &str,
    session: Option<&str>,
    body: &str,
) -> Answer {
    let app = engine_adapter_server::transport::router(server.clone());
    let mut request = Request::builder()
        .method("POST")
        .uri(path)
        .header("content-type", "application/json")
        .header("authorization", format!("DPoP {proof}"));
    if let Some(session) = session {
        request = request.header("wmp-session-id", session);
    }
    let response = app
        .oneshot(request.body(Body::from(body.to_owned())).expect("request"))
        .await
        .expect("serve");
    let status = response.status();
    let challenge = response
        .headers()
        .get("www-authenticate")
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .expect("body");
    let body = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
    Answer {
        status,
        challenge,
        body,
    }
}

/// Creates a session under `holder`'s proof, answering its id.
async fn create(server: &Arc<EngineServer>, holder: &Holder) -> String {
    let proof = sign(holder, &header(holder), &claims("POST", "/wmp", None));
    let answer = post(server, "/wmp", &proof, None, CREATE).await;
    assert_eq!(answer.status, StatusCode::OK, "{:?}", answer.challenge);
    answer.body["result"]["wmp"]["session_id"]
        .as_str()
        .unwrap_or_else(|| panic!("a session: {}", answer.body))
        .to_owned()
}

/// The `wmp.message.poll` of `session`, named in the body.
fn poll(session: &str) -> String {
    format!(
        r#"{{"jsonrpc":"2.0","id":"p","method":"wmp.message.poll","params":{{"wmp":{{"version":"0.1","session_id":"{session}"}}}}}}"#
    )
}

/// Opens the WebSocket upgrade on a live listener, answering the
/// handshake's status and challenge.
async fn upgrade(
    server: &Arc<EngineServer>,
    proof: &str,
    session: &str,
) -> (StatusCode, Option<String>) {
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    let app = engine_adapter_server::transport::router(server.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let address = listener.local_addr().expect("address");
    let serving = tokio::spawn(async move { axum::serve(listener, app).await });
    let mut request = format!("ws://{address}/wmp")
        .into_client_request()
        .expect("the upgrade request");
    let headers = request.headers_mut();
    headers.insert(
        "authorization",
        format!("DPoP {proof}").parse().expect("header"),
    );
    headers.insert("wmp-session-id", session.parse().expect("header"));
    let stream = tokio::net::TcpStream::connect(address)
        .await
        .expect("connect");
    let outcome = match tokio_tungstenite::client_async(request, stream).await {
        Ok((_, response)) => (response.status(), None),
        Err(tokio_tungstenite::tungstenite::Error::Http(response)) => (
            response.status(),
            response
                .headers()
                .get("www-authenticate")
                .and_then(|value| value.to_str().ok())
                .map(str::to_owned),
        ),
        Err(other) => panic!("the handshake: {other}"),
    };
    serving.abort();
    outcome
}

/// An anchored proof authenticates the leaf's SAN URI on each DPoP route.
/// The leaf's `x5c` entry carries RFC 4648 §4 padding (RFC 7515 §4.1.6).
#[tokio::test(flavor = "multi_thread")]
async fn an_anchored_proof_authenticates_the_san_uri_of_its_leaf() {
    let ca = authority("DPoP test anchor");
    let server = server(&[&ca], PUBLIC_URL);
    for subject in [SUBJECT, OTHER_SUBJECT] {
        let holder = holder(&ca, &[subject]);
        let x5c = header(&holder).x5c.expect("x5c");
        assert!(
            x5c[0].ends_with('='),
            "the leaf entry is padded: {}",
            x5c[0]
        );

        let session = create(&server, &holder).await;
        let owner = server
            .store
            .get(&session)
            .expect("the store answers")
            .expect("the session")
            .owner;
        assert_eq!(owner, Principal::new(subject, "").key());

        let proof = sign(
            &holder,
            &header(&holder),
            &claims("POST", "/wmp", Some(&session)),
        );
        let answer = post(&server, "/wmp", &proof, Some(&session), &poll(&session)).await;
        assert_eq!(answer.status, StatusCode::OK);
        assert!(answer.body.get("result").is_some(), "{}", answer.body);

        // The body alone names the session (wmp-transport §4.5).
        let proof = sign(
            &holder,
            &header(&holder),
            &claims("POST", "/wmp", Some(&session)),
        );
        let answer = post(&server, "/wmp", &proof, None, &poll(&session)).await;
        assert_eq!(answer.status, StatusCode::OK, "{:?}", answer.challenge);
        assert!(answer.body.get("result").is_some(), "{}", answer.body);

        let proof = sign(
            &holder,
            &header(&holder),
            &claims("POST", "/wmp/invitation", Some(&session)),
        );
        let answer = post(&server, "/wmp/invitation", &proof, Some(&session), "{}").await;
        assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
        assert!(answer.body.get("uri").is_some(), "{}", answer.body);

        let proof = sign(
            &holder,
            &header(&holder),
            &claims("GET", "/wmp", Some(&session)),
        );
        let (status, _) = upgrade(&server, &proof, &session).await;
        assert_eq!(status, StatusCode::SWITCHING_PROTOCOLS);
    }
}

/// Each check of wmp-core §4.4.8 refuses with `401` and its own cause.
#[tokio::test(flavor = "multi_thread")]
async fn each_failed_check_refuses_the_request_with_its_cause() {
    let ca = authority("DPoP test anchor");
    let stranger = authority("DPoP unconfigured CA");
    let server = server(&[&ca], PUBLIC_URL);
    let alice = holder(&ca, &[SUBJECT]);
    let mallory = holder(&ca, &[OTHER_SUBJECT]);
    let unanchored = holder(&stranger, &[SUBJECT]);
    let nameless = holder(&ca, &[]);
    let ambiguous = holder(&ca, &[SUBJECT, OTHER_SUBJECT]);
    let tls_server = holder_with(&ca, &[SUBJECT], |params| {
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    });
    let certificate_signer = holder_with(&ca, &[SUBJECT], |params| {
        params.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign];
    });
    let session = create(&server, &alice).await;

    let create_proof =
        |holder: &Holder| sign(holder, &header(holder), &claims("POST", "/wmp", None));
    let with_header = |edit: &dyn Fn(&mut jose_rs::header::JoseHeader)| {
        let mut header = header(&alice);
        edit(&mut header);
        sign(&alice, &header, &claims("POST", "/wmp", None))
    };
    let with_claims = |edit: &dyn Fn(&mut serde_json::Value)| {
        let mut claims = claims("POST", "/wmp", None);
        edit(&mut claims);
        sign(&alice, &header(&alice), &claims)
    };
    let es384 = {
        let header = serde_json::json!({
            "alg": "ES384",
            "typ": "wmp-proof+jwt",
            "x5c": header(&alice).x5c,
        });
        let segment = |value: &serde_json::Value| {
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(value).expect("json"))
        };
        let signed = create_proof(&alice);
        let signature = signed.rsplit('.').next().expect("signature");
        format!(
            "{}.{}.{signature}",
            segment(&header),
            segment(&claims("POST", "/wmp", None))
        )
    };
    let replayed = create_proof(&alice);
    assert_eq!(
        post(&server, "/wmp", &replayed, None, CREATE).await.status,
        StatusCode::OK
    );

    let refusals: Vec<(&str, String, Option<&str>, String, &str)> = vec![
        (
            "a flipped signature bit",
            "/wmp".into(),
            None,
            flip_signature_bit(&create_proof(&alice)),
            "invalid_signature",
        ),
        (
            "a flipped bit on the invitation route",
            "/wmp/invitation".into(),
            Some(session.as_str()),
            flip_signature_bit(&sign(
                &alice,
                &header(&alice),
                &claims("POST", "/wmp/invitation", Some(&session)),
            )),
            "invalid_signature",
        ),
        (
            "a leaf under an unconfigured CA",
            "/wmp".into(),
            None,
            create_proof(&unanchored),
            "untrusted_chain",
        ),
        (
            "a leaf without a SAN URI",
            "/wmp".into(),
            None,
            create_proof(&nameless),
            "no_subject",
        ),
        (
            "a leaf with two SAN URIs",
            "/wmp".into(),
            None,
            create_proof(&ambiguous),
            "no_subject",
        ),
        (
            "a leaf whose extKeyUsage names serverAuth alone",
            "/wmp".into(),
            None,
            create_proof(&tls_server),
            "leaf_purpose",
        ),
        (
            "a leaf whose keyUsage lacks digitalSignature",
            "/wmp".into(),
            None,
            create_proof(&certificate_signer),
            "leaf_purpose",
        ),
        (
            "an x5c of five certificates",
            "/wmp".into(),
            None,
            with_header(&|header| {
                let mut chain = alice.chain.clone();
                chain.extend(std::iter::repeat_n(ca.der.clone(), 3));
                header.x5c = Some(chain.iter().map(|der| STANDARD.encode(der)).collect());
            }),
            "chain_too_long",
        ),
        (
            "the typ of RFC 9449",
            "/wmp".into(),
            None,
            with_header(&|header| header.typ = Some("dpop+jwt".to_owned())),
            "proof_type",
        ),
        (
            "an ES384 header",
            "/wmp".into(),
            None,
            es384,
            "unsupported_algorithm",
        ),
        (
            "a kid in place of x5c",
            "/wmp".into(),
            None,
            with_header(&|header| {
                header.x5c = None;
                header.kid = Some("did:web:participant.example#key-1".to_owned());
            }),
            "no_certificate_chain",
        ),
        (
            "an x5c entry in base64url",
            "/wmp".into(),
            None,
            with_header(&|header| {
                header.x5c = Some(
                    alice
                        .chain
                        .iter()
                        .map(|der| URL_SAFE_NO_PAD.encode(der))
                        .collect(),
                );
            }),
            "malformed_chain",
        ),
        (
            "another method",
            "/wmp".into(),
            None,
            with_claims(&|claims| claims["htm"] = serde_json::json!("PUT")),
            "request_mismatch",
        ),
        (
            "another URI",
            "/wmp".into(),
            None,
            with_claims(&|claims| {
                claims["htu"] = serde_json::json!("https://other.example/wmp-engine/wmp")
            }),
            "request_mismatch",
        ),
        (
            "a /wmp proof on the invitation route",
            "/wmp/invitation".into(),
            Some(session.as_str()),
            sign(
                &alice,
                &header(&alice),
                &claims("POST", "/wmp", Some(&session)),
            ),
            "request_mismatch",
        ),
        (
            "an iat beyond the skew",
            "/wmp".into(),
            None,
            with_claims(&|claims| claims["iat"] = serde_json::json!(now() - 120)),
            "timestamp_invalid",
        ),
        ("a replayed jti", "/wmp".into(), None, replayed, "replay"),
        (
            "a sid on a create",
            "/wmp".into(),
            None,
            sign(
                &alice,
                &header(&alice),
                &claims("POST", "/wmp", Some("ses-other")),
            ),
            "session_mismatch",
        ),
        (
            "a sid for another session",
            "/wmp".into(),
            Some(session.as_str()),
            sign(
                &alice,
                &header(&alice),
                &claims("POST", "/wmp", Some("ses-other")),
            ),
            "session_mismatch",
        ),
    ];
    for (case, path, session_header, proof, cause) in refusals {
        let body = if session_header.is_some() {
            poll(&session)
        } else {
            CREATE.to_owned()
        };
        let answer = post(&server, &path, &proof, session_header, &body).await;
        assert_eq!(
            answer.status,
            StatusCode::UNAUTHORIZED,
            "{case}: {}",
            answer.body
        );
        assert_eq!(
            answer.refused_check(),
            Some(cause),
            "{case}: {:?}",
            answer.challenge
        );
    }

    // A sound proof for another principal's session authenticates its own
    // principal. The peer's owner gate then refuses the poll.
    let foreign = sign(
        &mallory,
        &header(&mallory),
        &claims("POST", "/wmp", Some(&session)),
    );
    let answer = post(&server, "/wmp", &foreign, Some(&session), &poll(&session)).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_eq!(
        answer.body["error"]["code"],
        wmp_core::error::ERR_SESSION_NOT_FOUND,
        "{}",
        answer.body
    );

    // Mallory's proof binds her own session. Each body names Alice's.
    let mallory_session = create(&server, &mallory).await;
    let positional = format!(
        r#"{{"jsonrpc":"2.0","id":"p","method":"wmp.message.poll","params":[{{"version":"0.1","session_id":"{session}"}}]}}"#
    );
    for (case, body) in [
        ("a body that names another session", poll(&session)),
        ("params by position", positional),
    ] {
        let proof = sign(
            &mallory,
            &header(&mallory),
            &claims("POST", "/wmp", Some(&mallory_session)),
        );
        let answer = post(&server, "/wmp", &proof, Some(&mallory_session), &body).await;
        assert_eq!(answer.status, StatusCode::OK, "{case}");
        assert_eq!(
            answer.body["error"]["code"],
            serde_json::json!(-32602),
            "{case}: {}",
            answer.body
        );
    }

    let proof = flip_signature_bit(&sign(
        &alice,
        &header(&alice),
        &claims("GET", "/wmp", Some(&session)),
    ));
    let (status, challenge) = upgrade(&server, &proof, &session).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(
        challenge
            .is_some_and(|challenge| challenge.contains("error_description=\"invalid_signature\"")),
        "the upgrade names the signature check"
    );
}

/// A server that cannot check the anchor or the `htu` refuses every proof.
#[tokio::test(flavor = "multi_thread")]
async fn a_server_without_anchors_or_public_url_refuses_every_proof() {
    let ca = authority("DPoP test anchor");
    let alice = holder(&ca, &[SUBJECT]);
    for server in [server(&[], PUBLIC_URL), server(&[&ca], "")] {
        let proof = sign(&alice, &header(&alice), &claims("POST", "/wmp", None));
        let answer = post(&server, "/wmp", &proof, None, CREATE).await;
        assert_eq!(answer.status, StatusCode::UNAUTHORIZED);
        assert_eq!(answer.refused_check(), Some("unconfigured"));
    }
}
