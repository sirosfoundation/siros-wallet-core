//! WMP OpenID4x §§3.2 and 3.3, from the wallet's messages through the
//! server's actual WMP peer and outbox to the verifier's direct POST.

use std::{path::PathBuf, sync::Arc, time::Duration};

use engine_adapter_server::{config::Config, outbox::LoggedEvent, EngineServer};
use engine_ports::{FetchPurpose, HttpClient, HttpError, HttpRequest, HttpResponse};
use serde_json::{json, Value};
use tokio::sync::{broadcast, mpsc};
use wmp_core::{context::RequestContext, principal::Principal};

const RESPONSE: &str = "https://verifier.example/response";
const CLIENT: &str = "redirect_uri:https://verifier.example/response";
const EXTENSION: &str = "org.siros.wallet.presentation";
const NONCE: &str = "n-0S6_WzA2Mj";

struct Verifier(mpsc::UnboundedSender<HttpRequest>, Value);

#[async_trait::async_trait]
impl HttpClient for Verifier {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, HttpError> {
        let fetch = request.purpose == FetchPurpose::RequestObject;
        self.0.send(request).expect("record the verifier request");
        if fetch {
            return Ok(HttpResponse {
                status: 200,
                headers: vec![(
                    "Content-Type".into(),
                    "application/oauth-authz-req+jwt".into(),
                )],
                body: self.1.as_str().unwrap().as_bytes().to_vec(),
            });
        }
        Ok(HttpResponse {
            status: 200,
            headers: vec![],
            body: serde_json::to_vec(&self.1).unwrap(),
        })
    }
}

/// A session with a permitting AuthZEN endpoint. Each invocation gets a
/// fresh parent id. All child ids come from the server.
struct Wallet {
    server: EngineServer,
    events: broadcast::Receiver<LoggedEvent>,
    posts: mpsc::UnboundedReceiver<HttpRequest>,
    wmp: Value,
    flow: String,
}

fn send(server: &EngineServer, request: Value) -> Option<Value> {
    let ctx = RequestContext {
        principal: Some(Principal::new("wallet", "tenant")),
        ..RequestContext::default()
    };
    server
        .peer
        .handle_request_sync(&ctx, &serde_json::to_vec(&request).unwrap())
        .expect("WMP dispatch")
        .map(|wire| serde_json::from_slice(&wire).expect("JSON-RPC response"))
}

fn session(server: &EngineServer) -> Value {
    offer(server, json!({"flows": {}, "oid4vp": {}}))
}

fn offer(server: &EngineServer, capabilities: Value) -> Value {
    let reply = send(
        server,
        json!({
            "jsonrpc": "2.0", "id": "session", "method": "wmp.session.create",
            "params": {"wmp": {"version":"0.1"}, "security": {"mode": "tls"},
                "capabilities_offered": capabilities}
        }),
    )
    .unwrap();
    assert!(
        reply["result"]["capabilities"]["oid4vp"].is_object(),
        "{reply}"
    );
    json!({"version":"0.1", "session_id":reply["result"]["wmp"]["session_id"]})
}

impl Wallet {
    async fn new() -> Self {
        Self::with_response(json!({})).await
    }

    async fn with_response(response: Value) -> Self {
        Self::with_offer(response, json!({"flows": {}, "oid4vp": {}})).await
    }

    async fn with_offer(response: Value, capabilities: Value) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let pdp_url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            let app = axum::Router::new().route(
                "/v1/evaluate",
                axum::routing::post(|| async { axum::Json(json!({"decision":true, "context":{
              "display_name":"Example Verifier", "reason":"internal", "trust_metadata":{"label":"private"},
              "verifier_ids":[{"verifier_id_type":"semantic","verifier_id":"semantic_id:1","basis":"verified","unrelated":12}, {"malformed":true}]
            }})) }),
            );
            axum::serve(listener, app).await.unwrap();
        });
        let (tx, posts) = mpsc::unbounded_channel();
        let server = EngineServer::new(
            Config {
                pdp_url,
                ..Config::default()
            }
            .with_http(Arc::new(Verifier(tx, response))),
        );
        let wmp = offer(&server, capabilities);
        let events = server
            .outbox
            .subscribe(wmp["session_id"].as_str().unwrap())
            .unwrap();
        Self {
            server,
            events,
            posts,
            wmp,
            flow: String::new(),
        }
    }

    /// No intervening ask or terminal event may go unnoticed.
    async fn next(&mut self, method: &str) -> Value {
        let mut steps = Vec::new();
        loop {
            let event = tokio::time::timeout(Duration::from_secs(5), self.events.recv())
                .await
                .expect("wallet event timed out")
                .unwrap();
            let message: Value = serde_json::from_slice(&event.data).unwrap();
            let p = &message["params"];
            assert_eq!(p["wmp"]["session_id"], self.wmp["session_id"]);
            assert_eq!(p["wmp"]["version"], self.wmp["version"]);
            if message["method"] == "wmp.flow.progress" && p["step"] != "awaiting_consent" {
                assert_eq!(p["flow_id"], self.flow);
                if p["step"] == "trust_evaluated" {
                    assert_eq!(
                        p["payload"]["context"],
                        json!({
                            "verifier_ids":[{"verifier_id_type":"semantic", "verifier_id":"semantic_id:1", "basis":"verified"}]
                        })
                    );
                }
                steps.push(p["step"].as_str().unwrap().to_owned());
                continue;
            }
            assert_eq!(message["method"], method, "{}: {message}", self.flow);
            // OpenID4x §3.2.2 places trust before matching and generation
            // after the wallet's separate awaiting_consent step.
            match p["flow_type"].as_str() {
                Some("match") => assert_eq!(
                    steps,
                    [
                        "parsing_request",
                        "request_parsed",
                        "evaluating_trust",
                        "trust_evaluated",
                        "matching_credentials"
                    ]
                ),
                Some("sign") => assert_eq!(steps, ["generating_presentation"]),
                _ => {}
            }
            return p.clone();
        }
    }

    async fn start(&mut self, flow: &str) -> Value {
        self.start_with_key(flow, None).await
    }

    async fn start_with_key(&mut self, flow: &str, jwk: Option<&Value>) -> Value {
        self.flow = flow.to_owned();
        let query = json!({"credentials":[{"id":"pid","format":"dc+sd-jwt",
            "meta":{"vct_values":["urn:eudi:pid:1"]},"claims":[{"path":["given_name"]}]}]});
        let mut link = reqwest::Url::parse("openid4vp://?").unwrap();
        link.query_pairs_mut().extend_pairs([
            ("client_id", CLIENT),
            ("nonce", NONCE),
            ("response_type", "vp_token"),
            ("state", "st-1"),
            ("dcql_query", &query.to_string()),
            (
                "response_mode",
                if jwk.is_some() {
                    "direct_post.jwt"
                } else {
                    "direct_post"
                },
            ),
        ]);
        if let Some(key) = jwk {
            let metadata = json!({"jwks":{"keys":[key]}});
            link.query_pairs_mut()
                .append_pair("client_metadata", &metadata.to_string());
        }
        self.start_link(link.as_str());
        let m = self.next("wmp.flow.start").await;
        assert_eq!(m["flow_type"], "match");
        assert_eq!(m["params"]["parent_flow_id"], self.flow);
        assert_eq!(m["params"]["dcql_query"], query);
        m
    }

    fn start_link(&self, link: &str) {
        let flow = self.flow.as_str();
        let reply = send(
            &self.server,
            json!({
                "jsonrpc":"2.0", "id":flow, "method":"wmp.flow.start",
                "params":{"wmp":self.wmp, "flow_id":flow, "flow_type":"oid4vp",
                    "params":{"request_uri":link}}
            }),
        )
        .unwrap();
        assert_eq!(reply["result"]["flow_id"], flow, "{reply}");
        assert_eq!(reply["result"]["wmp"], self.wmp);
    }

    fn complete(&self, child: &Value, result: Value) {
        assert!(send(
            &self.server,
            json!({
                "jsonrpc":"2.0", "method":"wmp.flow.complete",
                "params":{"wmp":self.wmp,"flow_id":child["flow_id"],"result":result}
            })
        )
        .is_none());
    }

    async fn matched(&mut self, child: &Value) {
        self.complete(
            child,
            json!({"satisfiable":true,"satisfiable_query_ids":["pid"]}),
        );
        let progress = self.next("wmp.flow.progress").await;
        assert_eq!(progress["flow_id"], self.flow);
        assert_eq!(progress["step"], "awaiting_consent");
        for key in ["matched_credentials", "requested_claims"] {
            assert!(progress["payload"].get(key).is_none());
        }
    }

    fn select(&self, wmp: &Value, params: Value) -> Value {
        let response = send(&self.server, json!({
            "jsonrpc":"2.0", "id":"selection", "method":"wmp.flow.action",
            "params":{"wmp":wmp,"flow_id":self.flow,"action":"select_credentials","params":params}
        })).unwrap();
        assert_eq!(response["id"], "selection");
        if let Some(result) = response.get("result") {
            assert_eq!(result["wmp"], self.wmp);
            assert_eq!(result["action"], "select_credentials");
        }
        response
    }

    async fn signing(&mut self, flow: &str, jwk: Option<&Value>) -> Value {
        let m = self.start_with_key(flow, jwk).await;
        self.matched(&m).await;
        assert!(self.select(&self.wmp, accept())["result"].is_object());
        let sign = self.next("wmp.flow.start").await;
        assert_eq!(sign["flow_type"], "sign");
        assert_eq!(
            sign["params"]["verified_request"],
            m["params"]["verified_request"]
        );
        sign
    }

    fn post(&mut self) -> Vec<(String, String)> {
        let request = self.posts.try_recv().expect("one verifier request");
        assert!(self.posts.is_empty());
        assert_eq!(request.purpose, FetchPurpose::DirectPost);
        assert_eq!(request.method, "POST");
        assert_eq!(request.url, RESPONSE);
        let mut uri = reqwest::Url::parse(RESPONSE).unwrap();
        uri.set_query(Some(std::str::from_utf8(&request.body).unwrap()));
        let mut form: Vec<_> = uri.query_pairs().into_owned().collect();
        form.sort();
        form
    }

    /// §§3.2.6 and 3.3.3. The verifier only sees access_denied and state.
    async fn refusal(&mut self, code: i64) {
        let event = self.next("wmp.flow.error").await;
        assert_eq!(event["flow_id"], self.flow);
        assert_eq!(event["code"], code, "{event}");
        assert!(event.get("data").is_none());
        assert_eq!(
            self.post(),
            [
                ("error".into(), "access_denied".into()),
                ("state".into(), "st-1".into())
            ]
        );
    }
}

fn accept() -> Value {
    json!({"consent":true,"selections":[{"query_id":"pid"}]})
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fetched_redirect_request_reaches_the_wallet_without_a_signature_claim() {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD as b64, Engine as _};
    let body = json!({
        "client_id":CLIENT, "nonce":NONCE, "response_type":"vp_token","response_mode":"direct_post",
        "dcql_query":{"credentials":[{"id":"pid","format":"dc+sd-jwt",
            "meta":{"vct_values":["urn:eudi:pid:1"]},"claims":[{"path":["given_name"]}]}]}
    });
    let head = b64.encode(br#"{"alg":"none","typ":"oauth-authz-req+jwt"}"#);
    let jwt = format!("{head}.{}.", b64.encode(body.to_string()));
    let offer = json!({"flows": {}, "oid4vp": {}, (EXTENSION): {"versions":[1]}});
    let mut wallet = Wallet::with_offer(json!(jwt), offer).await;
    wallet.flow = "fetched".into();
    wallet.start_link(&format!(
        "openid4vp://?client_id={CLIENT}&request_uri=https://verifier.example/request"
    ));
    let message = wallet.next("wmp.flow.start").await;
    let ask = &message["params"];
    assert_eq!(ask[EXTENSION]["request_object"], jwt);
    assert_eq!(ask["verified_request"]["signed"], false);
    assert_eq!(ask["verified_request"]["signature_verification"], "none");
}

/// WMP Core §9.5, OpenID4x §§2.3 and 3.2.5. Only an opted-in wallet
/// receives the signed object. Show the exact entries before consent and keep
/// the object out of progress replay and the later signing prompt.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn signed_transaction_evidence_is_negotiated_and_delivered_once() {
    use base64::{
        engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
        Engine as _,
    };
    use sha2::{Digest, Sha256};
    let pair = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertificateParams::new(Vec::new())
        .unwrap()
        .self_signed(&pair)
        .unwrap();
    let client = format!(
        "x509_hash:{}",
        URL_SAFE_NO_PAD.encode(Sha256::digest(cert.der()))
    );
    let raw = URL_SAFE_NO_PAD.encode(json!({
        "type":"urn:eudi:sca:account_access:1","credential_ids":["pid"],
        "transaction_data_hashes_alg":"sha-256",
        "payload":{"transaction_id":"a-0001","aisp":{"legal_name":"Example Ltd",
            "brand_name":"Example","domain_name":"aisp.example.com"},"description":"Read balances"}
    }).to_string());
    let params = json!({
        "client_id":client,"response_type":"vp_token","response_mode":"direct_post",
        "response_uri":RESPONSE,"nonce":NONCE,"aud":"https://self-issued.me/v2",
        "dcql_query":{"credentials":[{"id":"pid","format":"dc+sd-jwt",
            "meta":{"vct_values":["urn:eudi:pid:1"]}}]},
        "transaction_data":[raw]
    });
    let mut key = jose_rs::jwk::pem::jwk_from_pem(&pair.serialize_pem()).unwrap();
    key.alg = Some("ES256".into());
    let mut header = jose_rs::header::JoseHeader::new("ES256");
    header.typ = Some("oauth-authz-req+jwt".into());
    header.x5c = Some(vec![STANDARD.encode(cert.der())]);
    let mut options = jose_rs::jws::compact::SignOptions::default();
    options.allow_key_reference_headers = true;
    let jws = jose_rs::jws::compact::sign_with_jwk_options(
        &key,
        &serde_json::to_vec_pretty(&params).unwrap(),
        &header,
        &options,
    )
    .unwrap();
    let link =
        format!("openid4vp://?client_id={client}&request_uri=https://verifier.example/request");
    for (extension, tx, extended) in [
        (json!({"versions":[1]}), false, false),
        (json!({"versions":[2]}), true, false),
        (json!([[1]]), true, false),
        (json!({"versions":[2,1]}), true, true),
    ] {
        let mut offer = json!({"flows": {}, "oid4vp": {}, (EXTENSION): extension});
        if tx {
            offer["transaction_data"] = json!({"versions":[1]});
        }
        let mut wallet = Wallet::with_offer(json!(jws), offer).await;
        wallet.flow = "payment".into();
        wallet.start_link(&link);
        if !tx {
            let error = wallet.next("wmp.flow.error").await;
            assert_eq!(error["code"], -31005);
            assert_eq!(error["data"]["unsupported"], "transaction_data");
            assert!(!error.to_string().contains(&jws));
            continue;
        }
        let m = wallet.next("wmp.flow.start").await;
        assert_eq!(m["flow_type"], "match");
        let ask = &m["params"];
        assert_eq!(
            wallet.posts.try_recv().unwrap().purpose,
            FetchPurpose::RequestObject
        );
        if extended {
            assert_eq!(ask[EXTENSION]["request_object"], jws);
            assert_eq!(ask["transaction_data"][0]["raw"], raw);
            assert_eq!(ask["nonce"], NONCE);
            assert_eq!(ask["verifier_trust"], "permit");
        } else {
            assert!(ask.get(EXTENSION).is_none());
            assert!(ask.get("transaction_data").is_none());
        }
        wallet.complete(&m, json!({"satisfiable":true}));
        let consent = wallet.next("wmp.flow.progress").await;
        assert_eq!(consent["step"], "awaiting_consent");
        let review = &consent["payload"];
        assert_eq!(review["transaction_data"], ask["transaction_data"]);
        assert_eq!(review["verifier_trust"], ask["verifier_trust"]);
        assert!(!review.to_string().contains(&jws));
        assert!(wallet.select(&wallet.wmp, accept())["result"].is_object());
        let sign = wallet.next("wmp.flow.start").await;
        assert_eq!(sign["params"]["transaction_data"][0]["raw"], raw);
        assert!(!sign.to_string().contains(&jws));
        assert!(wallet.posts.is_empty());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_the_matching_wallet_session_can_consent_once_and_supply_the_token() {
    let mut wallet = Wallet::new().await;
    let m = wallet.start("accepted").await;
    // A forged completion for the correct child and session has no authority.
    let forged = json!({"jsonrpc":"2.0","method":"wmp.flow.complete",
        "params":{"wmp":wallet.wmp,"flow_id":m["flow_id"],
            "result":{"satisfiable":false,"code":"no_match"}}});
    let stranger = RequestContext {
        principal: Some(Principal::new("other", "tenant")),
        ..RequestContext::default()
    };
    wallet
        .server
        .peer
        .handle_request_sync(&stranger, &serde_json::to_vec(&forged).unwrap())
        .unwrap();
    wallet.matched(&m).await;
    let legacy = send(
        &wallet.server,
        json!({
            "jsonrpc":"2.0", "id":"old", "method":"wmp.flow.action",
            "params":{"wmp":wallet.wmp,"flow_id":wallet.flow,"action":"consent","params":accept()}
        }),
    )
    .unwrap();
    assert_eq!(legacy["error"]["code"], -31006);
    let other = session(&wallet.server);
    assert!(wallet.select(&other, accept())["error"].is_object());
    assert!(wallet.select(&wallet.wmp, accept())["result"].is_object());
    let sign = wallet.next("wmp.flow.start").await;
    assert_eq!(sign["flow_type"], "sign");
    let p = &sign["params"];
    assert_eq!(p["action"], "sign_presentation");
    assert_eq!(p["parent_flow_id"], wallet.flow);
    assert_eq!(p["nonce"], NONCE);
    assert_eq!(p["audience"], CLIENT);
    assert_eq!(p["verified_request"], m["params"]["verified_request"]);
    assert_eq!(p["verified_request"]["signed"], false);
    assert_eq!(p["verified_request"]["signature_verification"], "none");
    assert_eq!(p["verified_request"]["response_uri"], RESPONSE);
    for name in ["selections", "credential_id", "disclosed_claims"] {
        assert!(p.get(name).is_none());
    }
    assert!(wallet.select(&wallet.wmp, accept())["error"].is_object());
    let token = json!({"pid":["vp-token"]});
    wallet.complete(&sign, json!({"vp_token":token}));
    assert_eq!(
        wallet.next("wmp.flow.complete").await["flow_id"],
        wallet.flow
    );
    assert_eq!(
        wallet.post(),
        [
            ("state".into(), "st-1".into()),
            ("vp_token".into(), token.to_string())
        ]
    );
    assert!(wallet.select(&wallet.wmp, accept())["error"].is_object());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn refusal_at_match_selection_or_signing_never_explains_why_to_the_verifier() {
    let mut wallet = Wallet::new().await;
    for stage in ["match", "selection", "sign"] {
        let m = wallet.start(stage).await;
        let child = if stage == "match" {
            m
        } else {
            wallet.matched(&m).await;
            let response = wallet.select(
                &wallet.wmp,
                if stage == "sign" {
                    accept()
                } else {
                    json!({"consent":false})
                },
            );
            assert!(response["result"].is_object(), "{response}");
            if stage == "selection" {
                wallet.refusal(-31006).await;
                continue;
            }
            wallet.next("wmp.flow.start").await
        };
        assert!(send(
            &wallet.server,
            json!({
                "jsonrpc":"2.0","method":"wmp.flow.error",
                "params":{"wmp":wallet.wmp,"flow_id":child["flow_id"],"code":-31006,
                    "message":"private reason","data":{"reason":"rejected","detail":"private"}}
            })
        )
        .is_none());
        wallet.refusal(-31006).await;
    }
}

/// WMP Core §6.2. A late answer from the cancelled signing prompt
/// cannot release an authorization response.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelling_the_parent_releases_the_signing_prompt() {
    let mut wallet = Wallet::new().await;
    let sign = wallet.signing("cancelled", None).await;
    let reply = send(
        &wallet.server,
        json!({
            "jsonrpc":"2.0", "id":"cancel", "method":"wmp.flow.cancel",
            "params":{"wmp":wallet.wmp, "flow_id":wallet.flow}
        }),
    )
    .unwrap();
    assert_eq!(reply["result"]["status"], "cancelled", "{reply}");
    assert_eq!(
        wallet.next("wmp.flow.cancel").await["flow_id"],
        sign["flow_id"]
    );
    wallet.complete(&sign, json!({"vp_token":{"pid":["too-late"]}}));
    assert!(wallet.select(&wallet.wmp, accept())["error"].is_object());
    assert!(wallet.posts.is_empty());
}

fn lifecycle() -> Vec<Value> {
    let root = std::env::var_os("WMP_VECTORS_DIR").map_or_else(
        || PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../wmp/vectors"),
        PathBuf::from,
    );
    serde_json::from_slice(
        &std::fs::read(root.join("flow-lifecycle.json")).expect("sibling WMP vectors"),
    )
    .unwrap()
}

/// Replay each published negative through the operation it targets.
fn negatives(prefix: &str, key: &str) -> Vec<Value> {
    let rows: Vec<_> = lifecycle()
        .into_iter()
        .filter(|v| {
            v["must_refuse"] == true && v["id"].as_str().is_some_and(|id| id.starts_with(prefix))
        })
        .map(|v| v["input"]["params"][key].clone())
        .collect();
    assert!(!rows.is_empty(), "missing {prefix} negatives");
    rows
}

/// OpenID4x §§3.2.3.1, 3.3.3. Include membership and uniqueness checks
/// that depend on the active verifier query.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn closed_match_and_selection_violations_end_the_parent_and_refuse_the_action() {
    let mut wallet = Wallet::new().await;
    let mut results = negatives("flow-match-result-", "result");
    results.extend([
        json!({"satisfiable":true,"satisfiable_query_ids":["other"]}),
        json!({"satisfiable":true,"satisfiable_query_ids":["pid","pid"]}),
        json!({"satisfiable":true,"code":null}),
        json!({"satisfiable":false,"code":{"no_match":null}}),
        json!([true]),
        json!({"satisfiable":true,"satisfiable_query_ids":null}),
        json!({"selections":[]}),
    ]);
    for (i, payload) in results.into_iter().enumerate() {
        let child = wallet.start(&format!("match-{i}")).await;
        wallet.complete(&child, payload);
        wallet.refusal(-32602).await;
    }

    let mut actions = negatives("flow-select-credentials-", "params");
    actions.extend([
        json!({"consent":true,"selections":[{"query_id":"other"}]}),
        json!({"consent":true,"selections":[{"query_id":"pid"},{"query_id":"pid"}]}),
        json!({"consent":true}),
        json!({"consent":true,"selections":[["pid"]]}),
        json!({"consent":false,"selections":null}),
    ]);
    for (i, payload) in actions.into_iter().enumerate() {
        let child = wallet.start(&format!("select-{i}")).await;
        wallet.matched(&child).await;
        let reply = wallet.select(&wallet.wmp, payload);
        assert_eq!(reply["error"]["code"], -32602, "{}: {reply}", wallet.flow);
        assert!(reply["error"].get("data").is_none());
        wallet.refusal(-32602).await;
    }
}

/// OpenID4x §3.2.4 and OpenID4VP §8.1. The DCQL result answers exactly
/// the selected query, which permits one presentation here.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_verifier_receives_no_malformed_or_unselected_answer() {
    let mut wallet = Wallet::new().await;
    let mut results = negatives("flow-sign-result-vp-token-", "result");
    results.extend([
        json!({"vp_token":{"pid":["one","two"]}}),
        json!({"vp_token":{"other":["one"]}}),
        json!({"vp_token":{"pid":["one"],"other":["two"]}}),
    ]);
    for (i, result) in results.into_iter().enumerate() {
        let sign = wallet.signing(&format!("invalid-{i}"), None).await;
        wallet.complete(&sign, result);
        wallet.refusal(-31006).await;
    }
}

/// OpenID4x §7.7. Encrypt to the vector's public key: its illustrative
/// response_jwe omits epk and has a placeholder IV and tag. Use a real
/// compact JWE for the positive case and for the mixed-result refusal.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn direct_post_jwt_is_encrypted_by_the_wallet() {
    use jose_rs::{
        algorithm::{JweAlgorithm, JweEncryption},
        header::JoseHeader,
        jwe::compact::encrypt_with_jwk_header,
    };
    let rows = lifecycle();
    let params = |id: &str| &rows.iter().find(|r| r["id"] == id).unwrap()["input"]["params"];
    let profile = &params("flow-sign-presentation-response-encryption")["params"];
    let mut key = profile["response_encryption"]["jwk"].clone();
    // OpenID4VP §8.3 additionally requires alg in the request JWK.
    key["alg"] = profile["response_encryption"]["alg"].clone();
    let mut header = JoseHeader::for_jwe(JweAlgorithm::EcdhEs, JweEncryption::A128GCM);
    header.kid = Some(key["kid"].as_str().unwrap().to_owned());
    header.cty = Some("JWT".into());
    let recipient = serde_json::from_value(key.clone()).unwrap();
    let claims = json!({"iss":"https://self-issued.me/v2", "aud":CLIENT, "iat":1700000000,
        "exp":1700000300, "state":"st-1", "vp_token":{"pid":["vp-token"]}});
    let jwe = encrypt_with_jwk_header(
        &recipient,
        header,
        &serde_json::to_vec(&claims).unwrap(),
        JweEncryption::A128GCM,
    )
    .unwrap();
    let mut wallet = Wallet::new().await;
    let sign = wallet.signing("encrypted", Some(&key)).await;
    let ask = &sign["params"];
    for member in ["verifier_jwk_thumbprint", "state", "response_mode"] {
        assert_eq!(ask[member], profile[member]);
    }
    let encryption = &ask["response_encryption"];
    assert_eq!(encryption["jwk"]["kid"], key["kid"]);
    for name in ["alg", "enc"] {
        assert_eq!(encryption[name], profile["response_encryption"][name]);
    }
    wallet.complete(&sign, json!({"response_jwe":jwe}));
    assert_eq!(
        wallet.next("wmp.flow.complete").await["flow_id"],
        "encrypted"
    );
    assert_eq!(wallet.post(), [("response".into(), jwe.clone())]);

    for (id, result) in [
        (
            "malformed",
            params("flow-sign-result-response-jwe-malformed-refused")["result"].clone(),
        ),
        (
            "mixed",
            json!({"response_jwe":jwe,"vp_token":{"pid":["cleartext"]}}),
        ),
        ("downgrade", json!({"vp_token":{"pid":["cleartext"]}})),
    ] {
        let sign = wallet.signing(id, Some(&key)).await;
        wallet.complete(&sign, result.clone());
        assert_eq!(wallet.next("wmp.flow.error").await["flow_id"], id);
        let form = wallet.post();
        assert_eq!(form.len(), 1);
        assert_eq!(form[0].0, "response");
        assert_ne!(form[0].1, result["response_jwe"]);
    }
}

/// No selection and no verifier-visible distinction between empty wallets
/// and other causes for withholding a presentation (OpenID4VP §15.4.1).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unsatisfied_matching_ends_locally() {
    let mut wallet = Wallet::new().await;
    let child = wallet.start("unmet").await;
    wallet.complete(&child, json!({"satisfiable":false,"code":"no_match"}));
    let event = wallet.next("wmp.flow.error").await;
    assert_eq!(event["flow_id"], wallet.flow);
    assert_eq!(event["code"], -31006);
    assert!(wallet.posts.is_empty());
}

/// OpenID4x §§3.2.6 and 7.7. Navigation belongs to the remote wallet.
/// No separate authorization child may interrupt the terminal reply.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn verifier_redirects_ride_the_terminal_reply() {
    let uri = "https://verifier.example/cb#response_code=091535f699ea575c7937fa5f0f454aee";
    let mut wallet = Wallet::with_response(json!({"redirect_uri":uri})).await;
    let sign = wallet.signing("accepted", None).await;
    wallet.complete(&sign, json!({"vp_token":{"pid":["token"]}}));
    let event = wallet.next("wmp.flow.complete").await;
    assert_eq!(event["result"]["redirect_uri"], uri);
    assert_eq!(
        event["result"]["response_code"],
        "091535f699ea575c7937fa5f0f454aee"
    );
    let child = wallet.start("refused").await;
    wallet.matched(&child).await;
    assert!(wallet.select(&wallet.wmp, json!({"consent":false}))["result"].is_object());
    let event = wallet.next("wmp.flow.error").await;
    assert_eq!(event["code"], -31006);
    assert_eq!(event["data"], json!({"redirect_uri": uri}));
}

/// A caller-specified deadline is terminal even before the first prompt
/// (WMP Core §6.2). No credential request or verifier POST is made.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn expired_parent_ends_with_the_protocol_timeout_reason() {
    let mut wallet = Wallet::new().await;
    let reply = send(
        &wallet.server,
        json!({
            "jsonrpc":"2.0", "id":"timed", "method":"wmp.flow.start",
            "params":{"wmp":wallet.wmp, "flow_id":"timed", "flow_type":"oid4vp",
                "timeout":0, "params":{"request_uri":"openid4vp://"}}
        }),
    )
    .unwrap();
    assert_eq!(reply["result"]["flow_id"], "timed");
    let event = wallet.next("wmp.flow.error").await;
    assert_eq!(event["flow_id"], "timed");
    assert_eq!(event["code"], -31006);
    assert_eq!(event["data"]["reason"], "timeout");
    assert!(wallet.posts.is_empty());
}
