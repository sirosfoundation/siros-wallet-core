// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
//! Signed requests through the deployment's OpenID4VP flow, sealed store,
//! AuthZEN consent and WSCD. Check direct_post and DC API responses.

use std::sync::{Arc, Mutex};

use axum::{routing::post, Json, Router};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use serde_json::{json, Value};
use sha2::{Digest as _, Sha256, Sha384};

use engine_adapter_headless::host::{parse_amr_factors, Amr, HeadlessHost};
use engine_adapter_headless::policy::ConsentPolicy;
use engine_adapter_headless::store::{Metadata, SealedStore, StoredRecord};
use engine_adapter_headless::wscd::Wscd;
use engine_adapter_headless::JweSeal;
use engine_adapter_server::{config::Config, ports::SystemClock, EngineServer};
use engine_core::runtime::{FlowContext, FlowHandler as _};
use engine_oid4vp::{Oid4vpFlow, PdpTrust};
use engine_ports::{
    Clock, Host, HttpClient, HttpError, HttpRequest, HttpResponse, SigningKeyParams,
};
use siros_testkit::jose::{compact_jws, VERIFIER_SECRET};
use siros_testkit::x509::{certificate, header, point, x5c, Leaf};
use siros_ts12::AmrMethod;
use siros_wscd_manager::Algorithm;
use wmp_core::invitation::MemoryInvitationStore;
use wmp_core::methods::FlowStartParams;
use wmp_core::session::{MemorySessionStore, Session};

const AMR: &str = "possession:key_in_remote_wscd,knowledge:pin_6_or_more_digits";

/// The issuer's TS12 metadata (CS-12 §7.2). Only an SCA attestation
/// carries this category. Other payment accounts may answer ordinary DCQL.
fn sca_metadata() -> Metadata {
    // At issuance the response provides this account's payment definition
    // over the configuration's empty defaults (OpenID4VCI §8.3, §12.2.4).
    let response = json!({
        "transaction_data_types": {
            "urn:eudi:sca:payment:1": {
                "claims": [
                    {"path": ["payload","amount"], "display":[{"lang":"en","label":"Amount"}]},
                    {"path": ["payload","payee","name"], "display":[{"lang":"en","label":"Payee"}]}
                ],
                "ui_labels": {"affirmative_action_label":[{"lang":"en","value":"Confirm"}]}
            }
        }
    });
    Metadata {
        type_metadata: Some(
            json!({
                "vct": SCA_VCT,
                "category":"urn:eu:europa:ec:eudi:sua:sca"
            })
            .to_string(),
        ),
        configuration: Some(json!({"transaction_data_types":{}}).to_string()),
        response: Some(response.to_string()),
        ..Default::default()
    }
}

/// The base64url of `value`'s JSON text — a `transaction_data` entry the
/// verifier's array carried (EC TS12 v1.0.1 §4.2).
fn entry(value: Value) -> String {
    jose_rs::base64url::encode(value.to_string().as_bytes())
}

/// The payment entry of EC TS12 v1.0.1 §4.3.1 — the four §4.2 members,
/// carrying its `transaction_data_hashes_alg`.
fn payment(query: &str, alg: Value) -> String {
    entry(json!({
        "type": "urn:eudi:sca:payment:1",
        "credential_ids": [query],
        "transaction_data_hashes_alg": alg,
        "payload": {
            "transaction_id": "tx-0001",
            "payee": {"name": "Example Shop AB", "id": "SE1234567890"},
            "currency": "EUR",
            "amount": 49.99
        }
    }))
}

/// The engine's other allow-listed type (`owf_payment_initiation`), in
/// the §4.2 shape without the per-entry alg (OpenID4VP B.3.3.1's
/// default sha-256 then governs the hash).
fn owf_payment_entry() -> String {
    entry(json!({
        "type": "owf_payment_initiation",
        "credential_ids": ["pay"],
        "payload": {
            "transaction_id": "tx-0002",
            "payee": {"name": "Example Shop AB", "id": "SE1234567890"},
            "currency": "EUR",
            "amount": 19.99
        }
    }))
}

async fn holder(
    dir: &std::path::Path,
    policy: Arc<ConsentPolicy>,
    amr: Option<Amr>,
    algorithm: Algorithm,
    sca: bool,
) -> (HeadlessHost, String, Value) {
    let wscd = Arc::new(Wscd::softkey(dir.join("wscd.json")).expect("the wscd"));
    let (kid, holder_public) = wscd
        .generate_key(algorithm)
        .await
        .expect("the binding key mints");
    // The SCA attestation's stand-in: an issuer JWT holder-bound to the
    // WSCD's key, in the key-binding form (the trailing `~`, RFC 9901
    // §4.1). The issuer signature leg is each side's own tested surface;
    // this suite pins the transaction binding.
    let mut issuer_key = jose_rs::jwk::generate_ec("P-256").expect("the issuer key mints");
    issuer_key.alg = Some("ES256".to_owned());
    let mut header = jose_rs::header::JoseHeader::new("ES256");
    header.typ = Some("dc+sd-jwt".to_owned());
    // RFC 9901 §4.2.1: only one of these two disclosures is requested.
    let iban = URL_SAFE_NO_PAD.encode(br#"["Sl4a9HRsF0fJMb5dUYHbsw","iban","NL91ABNA0417164300"]"#);
    let account = URL_SAFE_NO_PAD.encode(br#"["qxg8gEL4c3PW9Fg6eX8hTg","balance",12345]"#);
    let digest = |text: &str| URL_SAFE_NO_PAD.encode(Sha256::digest(text.as_bytes()));
    let payload = json!({
        "iss": "https://psd2.issuer.example",
        "iat": 1_000,
        "vct": SCA_VCT,
        "cnf": {"jwk": holder_public},
        "_sd_alg": "sha-256",
        "_sd": [digest(&iban), digest(&account)],
    });
    let mut options = jose_rs::jws::compact::SignOptions::default();
    options.allow_key_reference_headers = false;
    let issuer_jwt = jose_rs::jws::compact::sign_with_jwk_options(
        &issuer_key,
        payload.to_string().as_bytes(),
        &header,
        &options,
    )
    .expect("the issuer signs");
    let seal = JweSeal::open(&dir.join("store.seal")).expect("the seal");
    let store =
        Arc::new(SealedStore::open(&dir.join("store.json"), Arc::new(seal)).expect("the store"));
    store
        .put(StoredRecord {
            id: String::new(),
            format: "dc+sd-jwt".to_owned(),
            credential: format!("{issuer_jwt}~{iban}~{account}~"),
            credential_type: SCA_VCT.to_owned(),
            metadata: sca.then(sca_metadata).unwrap_or_default(),
            display_name: Some("SCA Attestation".to_owned()),
            binding_kid: kid.clone(),
            stored_at: 0,
        })
        .expect("the record stores");

    (
        HeadlessHost::with_amr(
            store,
            wscd,
            policy,
            amr,
            engine_ports::Wording {
                locales: vec!["en".into()],
                // Exercise the same deployment resources as Dockerfile.headless.
                sources: vec![
                    include_str!("../../siros-testkit/locales/cldr/en.mf2").to_owned(),
                    include_str!("../../../deploy/headless/wallet.mf2").to_owned(),
                ],
            },
        ),
        kid,
        holder_public,
    )
}

/// The policy's signed-in user completed both factors. Its decision
/// and evidence are separate inputs to the holder.
fn authenticated() -> Value {
    json!({
        "decision": true,
        "authentication": {
            "factors": [
                {"category":"possession","holder":"remote_wscd"},
                {"category":"knowledge","method":"pin","length":6}
            ]
        }
    })
}

/// The policy endpoint exercises ConsentPolicy's actual request and reply.
async fn policy(mut response: Value, sca: bool, raw: Option<&str>) -> String {
    let transaction_data = raw.into_iter().map(str::to_owned).collect::<Vec<_>>();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("loopback");
    let url = format!("http://{}", listener.local_addr().expect("address"));
    let app = Router::new().route(
        "/v1/evaluate",
        post(move |Json(request): Json<Value>| async move {
            if request["action"]["name"] == "credential-verifier" {
                assert_eq!(request["subject"]["id"], SAN);
                return Json(json!({
                    "decision": true,
                    "context": {"verifier_ids":["registry-entry-1"]}
                }));
            }
            assert_eq!(request["action"]["name"], "disclose");
            // Headless design §5.2. The policy must receive the verifier that
            // passed trust, and the original transaction strings (§8.4) alongside
            // the selected disclosures, even when the PDP evaluates both roles.
            for side in ["subject", "resource"] {
                let verifier = &request[side]["verifier"];
                assert_eq!(verifier["id"], SAN);
                assert_eq!(verifier["client_id"], SAN);
                assert_eq!(verifier["client_id_scheme"], "x509_san_dns");
                assert_eq!(verifier["trusted"], true);
                assert_eq!(
                    verifier["trust_context"]["verifier_ids"][0],
                    "registry-entry-1"
                );
            }
            assert_eq!(
                request["resource"]["transaction_data"],
                json!(transaction_data)
            );
            assert_eq!(request["resource"]["purpose"], "");
            if sca {
                let transaction = &request["resource"]["disclosures"][0]["transaction"];
                assert_eq!(transaction["type"], "urn:eudi:sca:payment:1");
                assert!(transaction["payment"]["counterparty"]
                    .to_string()
                    .contains("Example Shop AB"));
                assert!(transaction["payment"]["amount"]
                    .to_string()
                    .contains("49.99"));
            }
            assert_eq!(request["resource"]["claims"], json!([r#"["iban"]"#]));
            assert!(!request.to_string().contains("NL91ABNA0417164300"));
            assert!(!request.to_string().contains("balance"));
            if let Some(evidence) = response.get_mut("authentication") {
                if evidence.get("completed_at").is_none() {
                    evidence["completed_at"] = json!(SystemClock.now_unix());
                }
            }
            assert_eq!(request["subject"]["id"], "headless-holder:flow-vp-1");
            assert_eq!(request["resource"]["id"], request["subject"]["id"]);
            Json(response)
        }),
    );
    tokio::spawn(async move {
        axum::serve(listener, app).await.expect("policy endpoint");
    });
    url
}

struct Run {
    verifier: Arc<Verifier>,
    result: Value,
    holder_key: Value,
}

impl Run {
    /// RFC 9901 §7.3, RFC 7515 §5.2: verify the KB signature using
    /// the binding key before checking the claims the verifier receives.
    fn verified_kb(&self, algorithm: &str) -> Value {
        assert_eq!(self.result["presented"], true, "{}", self.result);
        let (token, audience) =
            if let Some(token) = self.result.pointer("/dc_api_response/vp_token") {
                (token.clone(), format!("origin:{ORIGIN}"))
            } else {
                assert_eq!(
                    self.verifier.requested(),
                    [format!("GET {REQUEST_URI}"), format!("POST {RESPONSE_URI}")]
                );
                let posted = self.verifier.posted();
                let [form] = posted.as_slice() else {
                    panic!("§8.2: one POST, got {posted:?}")
                };
                let token = &form
                    .iter()
                    .find(|(name, _)| name == "vp_token")
                    .expect("§8.2: vp_token")
                    .1;
                (
                    serde_json::from_str(token).expect("§8.1: JSON"),
                    SAN.to_owned(),
                )
            };
        let vp = token["pay"][0].as_str().expect("the query's presentation");
        let (presentation, kb) = vp.rsplit_once('~').expect("the KB-JWT last");
        let decode = |part: &str| -> Value {
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(part).expect("base64url")).expect("JSON")
        };
        let (issuer, disclosure) = presentation
            .split_once('~')
            .expect("one requested disclosure");
        assert_eq!(decode(disclosure)[1], "iban");
        let jwt = decode(issuer.split('.').nth(1).expect("issuer payload"));
        assert_eq!(jwt["cnf"]["jwk"], self.holder_key);
        let jwk: jose_rs::jwk::Jwk =
            serde_json::from_value(self.holder_key.clone()).expect("the holder JWK");
        jose_rs::jws::compact::verify_with_jwk(&jwk, kb).expect("valid KB signature");
        assert_eq!(
            decode(kb.split('.').next().expect("header"))["alg"],
            algorithm
        );
        let claims = decode(kb.split('.').nth(1).expect("claims"));
        assert_eq!(
            claims["sd_hash"],
            URL_SAFE_NO_PAD.encode(Sha256::digest(format!("{presentation}~").as_bytes()))
        );
        assert_eq!(claims["aud"], audience);
        assert_eq!(claims["nonce"], NONCE);
        claims
    }
}

async fn run(
    raw: Option<&str>,
    sca: bool,
    amr: &str,
    response: Value,
    algorithm: Algorithm,
) -> Run {
    let verifier = Arc::new(Verifier {
        object: request_object(raw),
        requests: Mutex::default(),
    });
    let dir = tempfile::tempdir().expect("a temp dir");
    let pdp_url = policy(response, sca, raw).await;
    let (host, _, holder_key) = holder(
        dir.path(),
        Arc::new(ConsentPolicy::new(&pdp_url, "")),
        parse_amr_factors(amr).expect("valid policy"),
        algorithm,
        sca,
    )
    .await;
    let server = EngineServer::with_stores_and_host(
        Config {
            pdp_url,
            ..Default::default()
        },
        Arc::new(MemorySessionStore::new()),
        Arc::new(MemoryInvitationStore::new()),
        Arc::new(host),
    );
    let session = Session {
        id: "session".to_owned(),
        capabilities: serde_json::from_str(r#"{"flows":{}}"#).expect("flow capability"),
        ..Default::default()
    };
    let request_context = wmp_core::context::RequestContext {
        session: Some(session.clone()),
        ..Default::default()
    };

    let invocation = if raw.is_none() {
        json!({"origin":ORIGIN,"protocol":"openid4vp-v1-signed","data":{"request":verifier.object}})
    } else {
        json!({"client_id": SAN, "request_uri": REQUEST_URI})
    };
    let start = FlowStartParams {
        wmp: wmp_core::types::Metadata {
            session_id: session.id.clone(),
            ..Default::default()
        },
        flow_id: "flow-vp-1".to_owned(),
        flow_type: "oid4vp".to_owned(),
        params: Some(serde_json::value::to_raw_value(&invocation).expect("start params")),
        timeout: None,
    };

    if raw.is_none() {
        // The signed Digital Credentials API path uses exactly the handler
        // registered by the deployed holder, including its policy and runtime.
        server
            .runtime
            .start_flow(&request_context, &start)
            .await
            .expect("server flow");
    } else {
        // For direct_post by URI, substitute only the verifier's HTTP port.
        let ctx = FlowContext {
            flow_id: start.flow_id.clone(),
            flow_type: start.flow_type.clone(),
            session: Some(session.clone()),
            request_context,
            events: server.peer.clone(),
            ports: Arc::new(engine_core::Ports {
                http: verifier.clone(),
                ..server.runtime.ports().as_ref().clone()
            }),
        };
        Oid4vpFlow::new(Some(Arc::new(PdpTrust)))
            .start_flow(&ctx, &start)
            .await
            .expect("flow runs");
    }
    let result = server
        .outbox
        .replay(&session.id, 0)
        .expect("outbox")
        .into_iter()
        .map(|event| serde_json::from_slice::<Value>(&event.data).expect("event"))
        .find(|message| message["method"] == "wmp.flow.complete")
        .expect("flow completion")["params"]["result"]
        .clone();
    Run {
        verifier,
        result,
        holder_key,
    }
}

/// EC TS12 §3.6 and CS-12 §8.1. Compare both algorithm spellings and
/// digest sizes against an independent hash of the exact request bytes.
#[tokio::test]
async fn the_headless_server_binds_the_original_payment_and_authenticated_factors() {
    for alg in ["sha-256", "sha-384"] {
        let raw = payment(
            "pay",
            if alg == "sha-384" {
                json!(alg)
            } else {
                json!([alg])
            },
        );
        let result = run(Some(&raw), true, AMR, authenticated(), Algorithm::ES256).await;
        let kb = result.verified_kb("ES256");
        let expected = if alg == "sha-384" {
            URL_SAFE_NO_PAD.encode(Sha384::digest(raw.as_bytes()))
        } else {
            URL_SAFE_NO_PAD.encode(Sha256::digest(raw.as_bytes()))
        };
        assert_eq!(kb["transaction_data_hashes"], json!([expected]));
        assert_eq!(kb["transaction_data_hashes_alg"], alg);
        assert!(!kb["jti"].as_str().unwrap_or_default().is_empty());
        assert_eq!(kb["response_mode"], "direct_post");
        assert_eq!(
            kb["amr"],
            json!([{"possession":"key_in_remote_wscd"},{"knowledge":"pin_6_or_more_digits"}])
        );
    }
}

/// OpenID4VP §8.4 and B.3.3.1. With no per-entry algorithm the default
/// SHA-256 governs. Only a TS12 transaction adds its §3.6 claims.
#[tokio::test]
async fn a_generic_entry_binds_its_digest_only() {
    let raw = owf_payment_entry();
    let result = run(
        Some(&raw),
        false,
        "",
        json!({"decision":true}),
        Algorithm::ES256,
    )
    .await;
    let kb = result.verified_kb("ES256");
    assert_eq!(
        kb["transaction_data_hashes"],
        json!([URL_SAFE_NO_PAD.encode(Sha256::digest(raw.as_bytes()))])
    );
    for claim in ["transaction_data_hashes_alg", "jti", "response_mode", "amr"] {
        assert!(kb.get(claim).is_none(), "{claim}");
    }
}

/// RFC 9901 §4.3. An ordinary presentation keeps the standard KB claims,
/// including for a key other than ES256.
#[tokio::test]
async fn an_es384_binding_key_signs_the_standard_kb_without_transaction_data() {
    let result = run(None, false, "", json!({"decision":true}), Algorithm::ES384).await;
    let kb = result.verified_kb("ES384");
    let mut names: Vec<_> = kb
        .as_object()
        .expect("claims")
        .keys()
        .map(String::as_str)
        .collect();
    names.sort_unstable();
    assert_eq!(names, ["aud", "iat", "nonce", "sd_hash"]);
}

/// Neither a standing configuration nor a permit by itself demonstrates
/// two applied factors (EC TS12 §3.6).
#[tokio::test]
async fn a_ts12_present_requires_consent_and_the_configured_authentication() {
    let raw = payment("pay", json!(["sha-256"]));
    let mut stale = authenticated();
    stale["authentication"]["completed_at"] = json!(1);
    for (amr, response) in [
        (AMR, stale),
        ("", authenticated()),
        (AMR, json!({"decision":true})),
        (AMR, json!({"decision":false})),
        ("inherence:face_device,possession:other", authenticated()),
    ] {
        let result = run(Some(&raw), true, amr, response, Algorithm::ES256).await;
        assert_eq!(
            result.result["reason"], "access_denied",
            "{}",
            result.result
        );
        assert!(result
            .verifier
            .posted()
            .iter()
            .flatten()
            .all(|(name, _)| name != "vp_token"));
    }
}

/// The WMP hash_alg_string fixture is a hash vector. It omits the
/// payee that PaSO Payment §1 requires. A digest match must never
/// authorize a missing counterparty or an entry naming another query.
#[tokio::test]
async fn the_payment_requires_a_payee_a_matching_query_and_an_sca_attestation() {
    use siros_openid4vp::hash::{HashAlgorithm as _, Sha2};
    let case = wmp_case("hash_alg_string");
    let raw = case["raw"].as_str().expect("the case's raw entry");
    assert_eq!(
        URL_SAFE_NO_PAD.encode(Sha2::Sha384.digest(raw.as_bytes())),
        case["hashes"]["sha-384"]
    );
    for (entry, sca) in [
        (raw.to_owned(), true),
        (payment("other", json!(["sha-256"])), true),
        (payment("pay", json!(["sha-256"])), false),
    ] {
        let result = run(Some(&entry), sca, AMR, authenticated(), Algorithm::ES256).await;
        assert_eq!(result.result["refused"], true, "{}", result.result);
        assert!(
            result.verifier.posted().is_empty(),
            "no End-User act to release a reply"
        );
    }
}

/// The standing amr policy's configuration text (EC TS12 v1.0.1 §3.6)
/// parses at load — known answers in one table: the factors it names,
/// the unconfigured empty text, and every refusal.
#[test]
fn the_standing_amr_policy_parses_at_load() {
    let policy = parse_amr_factors(AMR)
        .expect("the policy parses")
        .expect("configured");
    assert_eq!(
        policy.factors(),
        &[AmrMethod::KeyInRemoteWscd, AmrMethod::Pin6OrMoreDigits],
        "the factors in the text's order"
    );
    assert_eq!(
        parse_amr_factors("  ").expect("the empty text parses"),
        None,
        "the unconfigured state"
    );
    assert!(
        parse_amr_factors("possession:key_in_remote_wscd").is_err(),
        "one category is no SCA policy (§3.6: at least two)"
    );
    assert!(
        parse_amr_factors("possession:key_in_remote_wscd,biometrics:face").is_err(),
        "an unknown category refuses the load"
    );
    assert!(
        parse_amr_factors("possession:key_in_your_pocket").is_err(),
        "an unknown method refuses the load"
    );
    assert!(
        parse_amr_factors("possession key_in_remote_wscd").is_err(),
        "a pair without its colon refuses the load"
    );
    assert!(
        parse_amr_factors("inherence:face_device,inherence:fingerprint_device").is_err(),
        "two factors of one category refuse the load (Amr: two categories)"
    );
    let inherence = parse_amr_factors("inherence:face_device,knowledge:other")
        .expect("the inherence policy parses")
        .expect("configured");
    assert_eq!(
        inherence.factors(),
        &[AmrMethod::FaceDevice, AmrMethod::OtherKnowledge],
    );
}

fn signing_key_ask(kid: &str, algorithm: &str) -> SigningKeyParams {
    SigningKeyParams {
        flow_id: "flow-key".to_owned(),
        credential_configuration_id: None,
        key_id: Some(kid.to_owned()),
        fresh: false,
        algorithm: algorithm.to_owned(),
    }
}

/// The signing-key ask answers the named key only when it is of the
/// requested algorithm; another algorithm, or an unknown name, is
/// refused.
#[tokio::test]
async fn the_signing_key_answers_only_its_own_algorithm() {
    let dir = tempfile::tempdir().expect("a temp dir");
    let (host, kid, holder_public) = holder(
        dir.path(),
        Arc::new(ConsentPolicy::new("", "")),
        None,
        Algorithm::ES384,
        false,
    )
    .await;
    let answer = host
        .request_signing_key(signing_key_ask(&kid, "ES384"))
        .await
        .expect("the ES384 key answers");
    assert_eq!(answer.jwk, holder_public);
    assert_eq!(answer.jwk["crv"], "P-384");
    for refused in ["ES256", "RS256"] {
        assert!(
            host.request_signing_key(signing_key_ask(&kid, refused))
                .await
                .is_err(),
            "an {refused} ask for an ES384 key is refused"
        );
    }
}

/// The type of the SCA attestation that the `pay` query names.
const SCA_VCT: &str = "https://psd2.standard.org/payment_account";
/// The test Verifier: its DNS name, its Client Identifier (B.3.6), its endpoints, `state` and
/// `nonce`.
const ORIGIN: &str = "https://client.example.org";
const DNS: &str = "client.example.org";
const SAN: &str = "x509_san_dns:client.example.org";
const REQUEST_URI: &str = "https://client.example.org/request/1";
const RESPONSE_URI: &str = "https://client.example.org/post";
const STATE: &str = "eyJhb-6-sVA";
const NONCE: &str = "n-0S6_WzA2Mj";

/// The case `name` of the WMP repository's `openid4x/transaction-data-hashes.json`, read under
/// `WMP_VECTORS_DIR`, else under the sibling checkout.
fn wmp_case(name: &str) -> Value {
    let dir = match std::env::var_os("WMP_VECTORS_DIR") {
        Some(dir) => std::path::PathBuf::from(dir),
        None => std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../wmp/vectors"),
    };
    let path = dir.join("openid4x/transaction-data-hashes.json");
    let text = std::fs::read_to_string(&path).unwrap_or_else(|err| {
        panic!(
            "{}: {err}: checkout the wmp repository as a sibling, or set WMP_VECTORS_DIR",
            path.display()
        )
    });
    let file: Value =
        serde_json::from_str(&text).unwrap_or_else(|err| panic!("{}: {err}", path.display()));
    let named: Vec<&Value> = file["vectors"]
        .as_array()
        .unwrap_or_else(|| panic!("{}: no vectors array", path.display()))
        .iter()
        .filter(|case| case["name"] == name)
        .collect();
    let [case] = named.as_slice() else {
        panic!("{}: {} cases named {name}", path.display(), named.len());
    };
    (*case).clone()
}

/// The test Verifier's HTTP: each answer by URL, each request kept.
struct Verifier {
    object: String,
    requests: Mutex<Vec<HttpRequest>>,
}

impl Verifier {
    /// Each request's method and URL, in order.
    fn requested(&self) -> Vec<String> {
        self.requests
            .lock()
            .expect("requests")
            .iter()
            .map(|request| format!("{} {}", request.method, request.url))
            .collect()
    }

    /// The forms posted to the Response URI.
    fn posted(&self) -> Vec<Vec<(String, String)>> {
        self.requests
            .lock()
            .expect("requests")
            .iter()
            .filter(|request| request.method == "POST" && request.url == RESPONSE_URI)
            .map(|request| serde_urlencoded::from_bytes(&request.body).expect("a form"))
            .collect()
    }
}

#[async_trait::async_trait]
impl HttpClient for Verifier {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, HttpError> {
        let (media, body) = match (request.method.as_str(), request.url.as_str()) {
            ("GET", REQUEST_URI) => (
                "application/oauth-authz-req+jwt",
                self.object.as_bytes().to_vec(),
            ),
            ("POST", RESPONSE_URI) => ("application/json", b"{}".to_vec()),
            _ => panic!("unexpected fetch to {}", request.url),
        };
        self.requests.lock().expect("requests").push(request);
        Ok(HttpResponse {
            status: 200,
            headers: vec![("Content-Type".to_owned(), media.to_owned())],
            body,
        })
    }
}

/// Signed Request Object (OpenID4VP §5.10 and Appendix A.3).
fn request_object(raw: Option<&str>) -> String {
    let leaf = certificate(&Leaf {
        subject: DNS,
        point: point(VERIFIER_SECRET.octets()).expect("a point"),
        dns: &[DNS],
        uris: &[],
    })
    .expect("the root signs");

    let mut payload = json!({
        "client_id":SAN, "response_type":"vp_token", "nonce":NONCE,
        "dcql_query":{"credentials":[{
            "id":"pay", "format":"dc+sd-jwt", "meta":{"vct_values":[SCA_VCT]},
            "claims":[{"path":["iban"]}]
        }]}
    });
    if let Some(raw) = raw {
        payload["transaction_data"] = json!([raw]);
        payload["response_uri"] = json!(RESPONSE_URI);
        payload["response_mode"] = json!("direct_post");
        payload["state"] = json!(STATE);
    } else {
        payload["response_mode"] = json!("dc_api");
        payload["expected_origins"] = json!([ORIGIN]);
    }
    compact_jws(
        &VERIFIER_SECRET,
        &header(&x5c(&leaf).expect("the chain")),
        &payload.to_string(),
    )
    .expect("signs")
}
