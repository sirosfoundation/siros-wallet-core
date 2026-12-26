//! The browser smoke: the engine built over mock JS callbacks — the
//! page's fetch, the wallet's sign callback, the PDP — driving the
//! pre-authorized issuance end to end through `WasmEngine::request`,
//! under Node (the same JS event loop the browser runs).

use serde_json::{json, Value};
use wasm_bindgen::prelude::*;
use wasm_bindgen_test::*;

use engine_adapter_wasm::WasmEngine;

/// The page's fetch: scripted per URL, answering the engine's shape.
fn scripted_fetch() -> js_sys::Function {
    js_sys::Function::new_with_args(
        "request",
        r#"
        const issuer = {
            credential_issuer: "https://issuer.example",
            authorization_servers: ["https://as.example"],
            credential_configurations_supported: { UniversityDegree: { scope: "openid", format: "dc+sd-jwt" } }
        };
        const as = { issuer: "https://as.example", token_endpoint: "https://as.example/token" };
        const bytes = (text) => Array.from(new TextEncoder().encode(text));
        if (request.url === "https://issuer.example/.well-known/openid-credential-issuer") {
            return Promise.resolve({ status: 200, headers: [], body: bytes(JSON.stringify(issuer)) });
        }
        if (request.url === "https://as.example/.well-known/oauth-authorization-server") {
            return Promise.resolve({ status: 200, headers: [], body: bytes(JSON.stringify(as)) });
        }
        if (request.url === "https://as.example/token") {
            const form = new TextDecoder().decode(new Uint8Array(request.body));
            if (!form.includes("grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Apre-authorized_code")) {
                return Promise.reject(new Error("unexpected grant: " + form));
            }
            const token = {
                access_token: "at-js-1", token_type: "Bearer",
                c_nonce: "n-js-1", refresh_token: "rt-js-1"
            };
            return Promise.resolve({ status: 200, headers: [], body: bytes(JSON.stringify(token)) });
        }
        if (request.url === "https://issuer.example/credential") {
            return Promise.resolve({
                status: 200, headers: [], body: bytes(JSON.stringify({ credential: "credential-js-1" }))
            });
        }
        if (request.url === "https://issuer.example/notification") {
            return Promise.resolve({ status: 200, headers: [], body: bytes("{}") });
        }
        return Promise.reject(new Error("unexpected fetch: " + request.url));
        "#,
    )
}

/// Builds the engine over the mock page.
fn engine() -> WasmEngine {
    WasmEngine::new(config().into()).expect("the engine builds over the mock page")
}

/// The mock page's config: the fetch, the host, the PDP and the clock.
fn config() -> js_sys::Object {
    let host = js_sys::Object::new();
    js_sys::Reflect::set(
        &host,
        &JsValue::from_str("sign"),
        &js_sys::Function::new_with_args(
            "",
            "return Promise.resolve({ signature: [1, 2, 3, 4] });",
        ),
    )
    .expect("set the sign callback");

    let pdp = js_sys::Object::new();
    js_sys::Reflect::set(
        &pdp,
        &JsValue::from_str("evaluate"),
        &js_sys::Function::new_with_args(
            "",
            "return Promise.resolve({ trusted: true, decision: 'the js smoke' });",
        ),
    )
    .expect("set the evaluate callback");

    let config = js_sys::Object::new();
    js_sys::Reflect::set(&config, &JsValue::from_str("fetch"), &scripted_fetch())
        .expect("set the fetch");
    js_sys::Reflect::set(&config, &JsValue::from_str("host"), &host).expect("set the host");
    js_sys::Reflect::set(&config, &JsValue::from_str("pdp"), &pdp).expect("set the pdp");
    js_sys::Reflect::set(
        &config,
        &JsValue::from_str("now"),
        &js_sys::Function::new_with_args("", "return 1700000000;"),
    )
    .expect("set the clock");
    config
}

/// The mock page's config with the `policy` member `policy`, JSON text.
fn config_with_policy(policy: &str) -> JsValue {
    let config = config();
    let policy = js_sys::JSON::parse(policy).expect("the test policy is JSON");
    js_sys::Reflect::set(&config, &JsValue::from_str("policy"), &policy).expect("set the policy");
    config.into()
}

async fn call(engine: &WasmEngine, method: &str, params: Value) -> Result<JsValue, JsValue> {
    let params = js_sys::JSON::parse(&params.to_string()).expect("request parameters");
    engine.request(method.to_owned(), params).await
}

fn session_id_of(result: JsValue) -> String {
    let session: Value = serde_wasm_bindgen::from_value(result).expect("session response");
    session["wmp"]["session_id"]
        .as_str()
        .expect("session id")
        .to_owned()
}

async fn flow_session(engine: &WasmEngine) -> Result<String, JsValue> {
    call(
        engine,
        "wmp.session.create",
        json!({
            "wmp": {"version": "0.1", "sender": "js-smoke"},
            "capabilities_offered": {"flows": {"max_concurrent": 16}},
            "security": {"mode": "tls"}
        }),
    )
    .await
    .map(session_id_of)
}

/// Start a pre-authorized offer on a fresh session with optional proof preferences.
async fn start_issuance(
    engine: &WasmEngine,
    case: &str,
    configurations: &[&str],
    proof_types: Option<&[&str]>,
) -> Result<JsValue, JsValue> {
    let session_id = flow_session(engine).await.expect("the session creates");
    let mut offer = json!({
        "credential_issuer": "https://issuer.example",
        "credential_configuration_ids": configurations,
        "grants": {"urn:ietf:params:oauth:grant-type:pre-authorized_code": {
            "pre-authorized_code": format!("preauth-js-{case}")
        }}
    });
    if let Some(types) = proof_types {
        offer["proof_types"] = json!(types);
    }
    call(
        engine,
        "wmp.flow.start",
        json!({
            "wmp": {"session_id": session_id, "version": "0.1"},
            "flow_id": format!("flow-js-{case}"), "flow_type": "oid4vci",
            "params": offer
        }),
    )
    .await
}

fn rpc_error(error: JsValue, code: i32) -> Value {
    let detail: Value = serde_wasm_bindgen::from_value(error).expect("JSON-RPC error object");
    assert_eq!(detail["code"], code, "{detail}");
    detail
}

/// WMP flow errors expose a diagnostic to the page. Its wording may change.
fn assert_flow_error(error: JsValue) {
    let detail = rpc_error(error, -31006);
    assert!(
        detail["data"]["reason"]
            .as_str()
            .is_some_and(|s| !s.is_empty()),
        "{detail}"
    );
}

#[wasm_bindgen_test]
async fn the_pre_authorized_issuance_runs_in_the_browser() {
    let start = start_issuance(&engine(), "smoke-1", &["UniversityDegree"], None)
        .await
        .expect("the flow completes");
    let detail: Value = serde_wasm_bindgen::from_value(start).expect("flow start result");
    assert_eq!(detail["flow_id"], "flow-js-smoke-1", "{detail}");
}

#[wasm_bindgen_test]
async fn a_configured_network_keeps_its_receiver_and_cannot_be_overridden() {
    let config = js_sys::Function::new_with_args(
        "config",
        r#"
        const { fetch, pdp, ...options } = config;
        const network = {
            send: fetch,
            fetch(request) { return this.send(request); },
            pdp: { decide: pdp.evaluate, evaluate(request) { return this.decide(request); } },
        };
        return { ...options, network };
    "#,
    )
    .call1(&JsValue::NULL, &config())
    .unwrap();
    let wallet = WasmEngine::new(config.clone()).unwrap();
    start_issuance(&wallet, "network", &["UniversityDegree"], None)
        .await
        .unwrap();
    js_sys::Reflect::set(&config, &"fetch".into(), &scripted_fetch()).unwrap();
    assert!(WasmEngine::new(config).is_err());
}

/// Catches a page's `now` that dates the WMP sessions alone. The key proof's `iat` is the time of
/// its issuance (OpenID4VCI 1.0 Appendix F.1), so the page's fixed `now` gives it.
#[wasm_bindgen_test]
async fn the_pages_clock_dates_the_key_proof() {
    use base64::Engine;

    let config = config();
    let host = js_sys::Reflect::get(&config, &JsValue::from_str("host")).expect("the host");
    js_sys::Reflect::set(
        &host,
        &JsValue::from_str("sign"),
        &js_sys::Function::new_with_args(
            "ask",
            "globalThis.__clock_signed = ask.to_sign; \
             return Promise.resolve({ signature: [1, 2, 3, 4] });",
        ),
    )
    .expect("set the sign callback");
    let engine = WasmEngine::new(config.into()).expect("the engine builds");
    start_issuance(&engine, "clock-1", &["UniversityDegree"], None)
        .await
        .expect("the flow completes");

    let signed = js_sys::Reflect::get(&js_sys::global(), &JsValue::from_str("__clock_signed"))
        .expect("the sign ask's input");
    let signed: Vec<u8> = serde_wasm_bindgen::from_value(signed).expect("bytes");
    let signed = String::from_utf8(signed).expect("a JWS Signing Input");
    let payload = signed.split('.').nth(1).expect("the payload segment");
    let claims: serde_json::Value = serde_json::from_slice(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(payload)
            .expect("base64url"),
    )
    .expect("JSON claims");
    assert_eq!(claims["iat"], 1_700_000_000, "{claims}");
}

#[wasm_bindgen_test]
async fn a_flow_without_the_capability_refuses_with_the_wmp_error() {
    let engine = engine();

    // WMP Core §10.3. Omit capabilities entirely to exercise the gate.
    let session = call(
        &engine,
        "wmp.session.create",
        json!({
            "wmp": {"version": "0.1", "sender": "js-smoke"},
            "security": {"mode": "tls"}
        }),
    )
    .await
    .expect("the session creates");

    let err = call(
        &engine,
        "wmp.flow.start",
        json!({
            "wmp": {"session_id": session_id_of(session), "version": "0.1"},
            "flow_id": "flow-gate-js-1", "flow_type": "oid4vci",
            "params": {}
        }),
    )
    .await
    .expect_err("the gate refuses");
    rpc_error(err, -31005);
}

/// The host-ask boundary: the raw-JSON members of an ask cross into
/// JavaScript as PLAIN OBJECTS, never `Map`s. The default
/// `serde_wasm_bindgen::to_value` keeps the Map (to preserve round-trips
/// for Rust hosts); the wasm engine's hosts are JS pages — a page reading
/// `params.dcql_query.credentials` sees `undefined` against a `Map`, and
/// `JSON.stringify(Map)` answers `{}`, so every raw-JSON member read as
/// empty (found live in the realeyes demo: the match ask's DCQL was
/// `{}`, every zkp query empty, the presentation refused).
#[wasm_bindgen_test]
async fn the_host_asks_cross_as_plain_objects_never_maps() {
    use engine_adapter_wasm::ports::{JsHost, PresentationCallbacks};
    use engine_ports::{ClientIdScheme, Host, MatchParams, VerifierInfo};

    // The JS side records what it saw: the dcql root's constructor, the
    // credentials read, and the number member's shape. A plain object
    // stringifies itself; a Map answers "{}".
    let noop =
        js_sys::Function::new_with_args("params", "return Promise.resolve({ selections: [] })");
    let r#match = js_sys::Function::new_with_args(
        "params",
        r#"
        globalThis.__ask_ctor = params.dcql_query.constructor.name;
        globalThis.__ask_credentials = params.dcql_query.credentials
            ? JSON.stringify(params.dcql_query.credentials)
            : "(undefined)";
        globalThis.__ask_ver = JSON.stringify(
            params.dcql_query.credentials && params.dcql_query.credentials[0].params.ver,
        );
        return Promise.resolve({ selections: [] });
        "#,
    );
    let host = JsHost {
        sign: noop.clone(),
        r#match: Some(r#match),
        consent: Some(noop.clone()),
        tx_code: Some(noop.clone()),
        open_authorization: Some(noop.clone()),
        vp: Some(noop.clone()),
        dpop_proof: Some(noop.clone()),
        attestation: Some(noop),
        progress: None,
        signing_key: None,
        credential_selection: None,
        key_attestation: None,
        holder_commitment: None,
        auxiliary_data: None,
        receive_issuance: None,
        response_encryption_key: None,
        decrypt_credential_response: None,
        presentation: PresentationCallbacks::default(),
    };
    let dcql = serde_json::json!({
        "credentials": [ { "id": "q1", "params": { "ver": 1 } } ]
    });
    let params = MatchParams {
        flow_id: "flow-1".to_owned(),
        dcql_query: Some(dcql.clone()),
        scope: String::new(),
        verifier: VerifierInfo {
            name: "verifier".to_owned(),
            client_id: "x509_san_dns:verifier.example".to_owned(),
            client_id_scheme: ClientIdScheme::X509SanDns,
            domain: String::new(),
            logo_uri: String::new(),
            trusted: true,
            framework: String::new(),
            reason: String::new(),
            trust_context: None,
            registration: None,
        },
        transaction_data: Vec::new(),
        client_metadata: None,
    };
    let _ = host.request_match(params).await;

    let global = js_sys::global();
    let ctor: String = js_sys::Reflect::get(&global, &JsValue::from_str("__ask_ctor"))
        .ok()
        .and_then(|v| v.as_string())
        .unwrap_or_default();
    let credentials: String =
        js_sys::Reflect::get(&global, &JsValue::from_str("__ask_credentials"))
            .ok()
            .and_then(|v| v.as_string())
            .unwrap_or_default();
    let ver: String = js_sys::Reflect::get(&global, &JsValue::from_str("__ask_ver"))
        .ok()
        .and_then(|v| v.as_string())
        .unwrap_or_default();
    assert_eq!(
        ctor, "Object",
        "the raw-JSON members cross as plain objects, never Maps"
    );
    assert_eq!(
        credentials, r#"[{"id":"q1","params":{"ver":1}}]"#,
        "a JS host reads the credentials array (a Map would stringify to {{}})"
    );
    // RFC 8259 §6: a JSON number reads as a JavaScript number.
    assert_eq!(ver, "1", "the raw number crosses as a JavaScript number");
}

fn presentation_callbacks(
    consent: &str,
    zkp: Option<engine_adapter_wasm::ports::ZkpAsks>,
) -> engine_adapter_wasm::ports::JsHost {
    use engine_adapter_wasm::ports::{CoreAsks, JsHost, PresentationCallbacks};
    let noop =
        js_sys::Function::new_with_args("params", "return Promise.resolve({ selections: [] })");
    JsHost {
        sign: noop.clone(),
        r#match: Some(noop.clone()),
        consent: Some(noop.clone()),
        tx_code: Some(noop.clone()),
        open_authorization: Some(noop.clone()),
        vp: Some(noop.clone()),
        dpop_proof: Some(noop.clone()),
        attestation: Some(noop.clone()),
        progress: None,
        signing_key: None,
        response_encryption_key: None,
        decrypt_credential_response: None,
        credential_selection: None,
        key_attestation: None,
        holder_commitment: None,
        auxiliary_data: None,
        receive_issuance: None,
        presentation: PresentationCallbacks {
            core: Some(CoreAsks {
                wallet: noop.clone(),
                status: None,
                review: js_sys::Function::new_with_args("params", consent),
                authentication: noop.clone(),
                act: noop.clone(),
                zkp,
            }),
        },
    }
}

/// The prover package's answer(job) expects and returns raw bytes, including zero and
/// non-UTF-8 values. Only the engine side carries the CBOR as base64url.
#[wasm_bindgen_test]
async fn proof_worker_receives_bytes_and_the_seed_stays_out_of_diagnostics() {
    use engine_adapter_wasm::ports::ZkpAsks;
    use engine_ports::{Host, ProofParams, SeedParams};
    let callbacks = ZkpAsks {
        systems: Some(vec!["configured".into()]),
        seed: js_sys::Function::new_with_args("id", "return id === 'pid' ? Promise.resolve(new Uint8Array(16)) : Promise.reject('private-detail')"),
        prove: js_sys::Function::new_with_args("job", "if (!(job instanceof Uint8Array)) throw Error('job'); return Promise.resolve(job.reverse())"),
    };
    let host = presentation_callbacks("", Some(callbacks));
    assert_eq!(host.proof_systems().unwrap(), ["configured"]);
    let seed = |id: &str| SeedParams {
        flow_id: "1".into(),
        credential_id: id.into(),
    };
    assert_eq!(
        host.request_seed(seed("pid")).await.unwrap().secret_seed,
        "AAAAAAAAAAAAAAAAAAAAAA"
    );
    let refusal = host.request_seed(seed("missing")).await.unwrap_err();
    assert!(!format!("{refusal:?}").contains("private-detail"));
    let answer = host
        .request_proof(ProofParams {
            flow_id: "1".into(),
            credential_id: "pid".into(),
            job: "AP8".into(),
        })
        .await
        .unwrap();
    assert_eq!(answer.answer, "_wA");
}

/// Catches a page's decline read as a failure: a callback that rejects with `{declined: true}`
/// is the End-User's decline (`HostError::Declined`), which the core path answers the Verifier
/// as `access_denied` (OpenID4VP 1.0 §8.5). Any other rejection is a failure of the ask.
#[wasm_bindgen_test]
async fn a_rejection_marked_declined_is_the_end_users_decline() {
    use engine_ports::{CoreConsentParams, Host, HostError};

    let host = |consent: &str| presentation_callbacks(consent, None);
    let ask = || CoreConsentParams {
        flow_id: "flow-1".to_owned(),
        consents: serde_json::json!({ "plans": [] }),
    };
    let declined = host("return Promise.reject({ declined: true })")
        .request_core_consent(ask())
        .await;
    assert!(matches!(declined, Err(HostError::Declined)), "{declined:?}");
    let failed = host("return Promise.reject(new Error('the screen crashed'))")
        .request_core_consent(ask())
        .await;
    assert!(matches!(failed, Err(HostError::Cannot(_))), "{failed:?}");
}

/// Catches a constructor that evaluates code for a missing host callback, and a missing callback
/// whose ask no longer fails. A Content Security Policy without 'unsafe-eval' makes `new Function`
/// and `eval` throw an `EvalError` (CSP Level 3 §4.4; HTML's HostEnsureCanCompileStrings). Under it,
/// a page whose host gives `sign` alone builds the engine. Each missing callback's ask then fails
/// with `HostError::Cannot`, as a callback's rejection does.
#[wasm_bindgen_test]
async fn a_host_without_the_optional_callbacks_builds_under_a_strict_csp() {
    use engine_adapter_wasm::ports::{JsHost, PresentationCallbacks};
    use engine_ports::{
        AttestationParams, ClientIdScheme, ConsentParams, DpopProofParams, Host, HostError,
        MatchParams, VerifierInfo, VpParams,
    };

    // The page's config, built before the policy applies: its callbacks are code from strings.
    let config = config();
    // The policy's refusal of code from strings. The policy lifts at its first refusal, so a
    // failing construction leaves the other tests their `Function`.
    let enforce = js_sys::Function::new_with_args(
        "",
        r#"
        const original = { Function: globalThis.Function, eval: globalThis.eval };
        const lift = () => {
            globalThis.Function = original.Function;
            globalThis.eval = original.eval;
        };
        const refuse = () => {
            lift();
            throw new EvalError("'unsafe-eval' is not an allowed source of script");
        };
        globalThis.Function = new Proxy(original.Function, { construct: refuse, apply: refuse });
        globalThis.eval = refuse;
        return lift;
        "#,
    );
    let lift: js_sys::Function = enforce
        .call0(&JsValue::NULL)
        .expect("the policy applies")
        .dyn_into()
        .expect("the policy's lift");
    let built = WasmEngine::new(config.into());
    lift.call0(&JsValue::NULL).expect("the policy lifts");
    assert!(built.is_ok(), "{:?}", built.err());

    let host = JsHost {
        sign: js_sys::Function::new_with_args("", "return Promise.resolve({ signature: [] });"),
        r#match: None,
        consent: None,
        tx_code: None,
        open_authorization: None,
        vp: None,
        dpop_proof: None,
        attestation: None,
        progress: None,
        signing_key: None,
        credential_selection: None,
        key_attestation: None,
        holder_commitment: None,
        auxiliary_data: None,
        receive_issuance: None,
        response_encryption_key: None,
        decrypt_credential_response: None,
        presentation: PresentationCallbacks::default(),
    };
    fn ask<T: serde::de::DeserializeOwned>(value: serde_json::Value) -> T {
        serde_json::from_value(value).expect("the ask's shape")
    }
    let verifier = VerifierInfo {
        name: "verifier".to_owned(),
        client_id: "x509_san_dns:verifier.example".to_owned(),
        client_id_scheme: ClientIdScheme::X509SanDns,
        domain: String::new(),
        logo_uri: String::new(),
        trusted: true,
        framework: String::new(),
        reason: String::new(),
        trust_context: None,
        registration: None,
    };
    let answers = [
        (
            "match",
            host.request_match(MatchParams {
                flow_id: "flow-1".to_owned(),
                dcql_query: None,
                scope: String::new(),
                verifier: verifier.clone(),
                transaction_data: Vec::new(),
                client_metadata: None,
            })
            .await
            .map(drop),
        ),
        (
            "consent",
            host.request_consent(ConsentParams {
                flow_id: "flow-1".to_owned(),
                verifier,
                purpose: String::new(),
                requested_claims: Vec::new(),
                transaction_data: Vec::new(),
            })
            .await
            .map(drop),
        ),
        ("txCode", host.request_tx_code("flow-1").await.map(drop)),
        (
            "openAuthorization",
            host.open_authorization("flow-1", "https://as.example/authorize")
                .await,
        ),
        (
            "vp",
            host.request_vp(ask::<VpParams>(serde_json::json!({
                "flow_id": "flow-1", "audience": "", "nonce": "", "selections": [],
                "response_uri": ""
            })))
            .await
            .map(drop),
        ),
        (
            "dpopProof",
            host.request_dpop_proof(ask::<DpopProofParams>(serde_json::json!({
                "flow_id": "flow-1", "htm": "POST", "htu": "https://as.example/token"
            })))
            .await
            .map(drop),
        ),
        (
            "attestation",
            host.request_attestation(ask::<AttestationParams>(serde_json::json!({
                "flow_id": "flow-1", "audience": "https://as.example", "client_id": "wallet"
            })))
            .await
            .map(drop),
        ),
    ];
    for (name, answer) in answers {
        assert!(
            matches!(answer, Err(HostError::Cannot(_))),
            "{name}: {answer:?}"
        );
    }
}

/// Catches a fetch request whose members differ from the declared contract (`EngineHttpRequest`):
/// `purpose` the variant's name, and `redirects` `"none"` or `"max:N"`.
#[wasm_bindgen_test]
async fn the_fetch_request_names_its_purpose_and_redirects_as_declared() {
    use engine_adapter_wasm::ports::JsFetchHttp;
    use engine_ports::{FetchPurpose, HttpClient, HttpRequest, RedirectPolicy};

    let fetch = js_sys::Function::new_with_args(
        "request",
        r#"
        globalThis.__fetch_seen = (globalThis.__fetch_seen || []).concat(
            [request.purpose + " " + request.redirects]);
        return Promise.resolve({ status: 200, headers: [], body: [] });
        "#,
    );
    let http = JsFetchHttp::new(fetch);
    for (purpose, redirects) in [
        (FetchPurpose::RequestObject, RedirectPolicy::None),
        (FetchPurpose::Token, RedirectPolicy::Max(3)),
    ] {
        http.send(HttpRequest {
            method: "GET".to_owned(),
            url: "https://verifier.example/r".to_owned(),
            headers: Vec::new(),
            body: Vec::new(),
            purpose,
            max_response_bytes: 1024,
            redirects,
            allow_plaintext: false,
            timeout_ms: 1000,
        })
        .await
        .expect("the page answers");
    }
    let seen = js_sys::Reflect::get(&js_sys::global(), &JsValue::from_str("__fetch_seen"))
        .expect("recorded");
    let seen: Vec<String> = serde_wasm_bindgen::from_value(seen).expect("strings");
    assert_eq!(seen, ["RequestObject none", "Token max:3"]);
}

/// The page's policy reaches the engine: under `require-signed` the flow refuses the mock
/// issuer's unsigned metadata (the Go engine's `http_client.metadata_type`), and the default
/// policy issues from the same issuer (the test above).
#[wasm_bindgen_test]
async fn the_pages_metadata_policy_refuses_unsigned_metadata() {
    let config = config_with_policy(r#"{"metadataType": "require-signed"}"#);
    let urls = js_sys::Array::new();
    let fetch = js_sys::Function::new_with_args(
        "fetch, urls",
        "return request => { urls.push(request.url); return fetch(request); };",
    )
    .call2(&JsValue::NULL, &scripted_fetch(), &urls)
    .expect("record fetches");
    js_sys::Reflect::set(&config, &"fetch".into(), &fetch).expect("set fetch");
    let engine = WasmEngine::new(config).expect("the engine builds over the policy");
    let err = start_issuance(&engine, "policy-1", &["UniversityDegree"], None)
        .await
        .expect_err("require-signed refuses unsigned metadata");
    assert_flow_error(err);
    let fetched: Vec<String> = serde_wasm_bindgen::from_value(urls.into()).expect("request URLs");
    assert_eq!(
        fetched,
        ["https://issuer.example/.well-known/openid-credential-issuer"]
    );
}

/// Constructor failures identify the offending fields. Their order and
/// formatting are immaterial to the page.
fn assert_config_refused(config: JsValue, fields: &[&str]) {
    let Err(error) = WasmEngine::new(config) else {
        panic!("accepted invalid config for {fields:?}");
    };
    let reason = error.as_string().expect("config diagnostic");
    for &field in fields {
        assert!(
            reason
                .split(|ch: char| !ch.is_ascii_alphanumeric() && ch != '_' && ch != '.')
                .any(|token| token == field),
            "missing {field} in {reason:?}"
        );
    }
}

/// The Go engine refuses an unknown policy value at startup; the page's engine refuses it at
/// construction.
#[wasm_bindgen_test]
fn an_unknown_policy_value_fails_the_construction() {
    assert_config_refused(
        config_with_policy(r#"{"consentCheck": "strict"}"#),
        &["policy.consentCheck"],
    );
}

/// Catches a partial set of the core path's callbacks, which the core path would meet only after
/// the End-User consented (design §10.4): the construction refuses it and names what it lacks.
#[wasm_bindgen_test]
fn a_partial_set_of_the_core_paths_callbacks_fails_the_construction() {
    let core = ["wallet", "review", "authentication", "act"];
    for (given, lacking) in [
        (&core[..2], &core[2..]),
        (&[core.as_slice(), &["seed"]].concat()[..], &["prove"][..]),
        (&["seed", "prove"][..], &core[..]),
    ] {
        let config = config();
        let host = js_sys::Reflect::get(&config, &JsValue::from_str("host")).expect("the host");
        for name in given {
            js_sys::Reflect::set(
                &host,
                &JsValue::from_str(name),
                &js_sys::Function::new_with_args("", "return Promise.resolve({});"),
            )
            .expect("set the callback");
        }
        assert_config_refused(config.into(), lacking);
    }
}

/// Catches a partial `kv`, whose missing callbacks would keep their records in memory alone: a
/// `kv` without `del` deletes a closed session's record in memory, and a reload restores it.
#[wasm_bindgen_test]
fn a_partial_kv_fails_the_construction() {
    let config = config();
    let kv = js_sys::Object::new();
    for name in ["get", "put"] {
        js_sys::Reflect::set(
            &kv,
            &JsValue::from_str(name),
            &js_sys::Function::new_with_args("", "return Promise.resolve(null);"),
        )
        .expect("set the kv callback");
    }
    js_sys::Reflect::set(&config, &JsValue::from_str("kv"), &kv).expect("set the kv");
    assert_config_refused(config.into(), &["del"]);
}

/// A page whose issuer offers two configurations, `Degree` and `Diploma`. The fetch records
/// each credential request's configuration in `globalThis[record]`.
fn two_configuration_config(record: &str, selection: Option<&str>) -> JsValue {
    let fetch = js_sys::Function::new_with_args(
        "request",
        &format!(
            r#"
        const record = globalThis["{record}"] = globalThis["{record}"] || [];
        const issuer = {{
            credential_issuer: "https://issuer.example",
            authorization_servers: ["https://as.example"],
            credential_configurations_supported: {{
                Degree: {{ scope: "degree", format: "dc+sd-jwt" }},
                Diploma: {{ scope: "diploma", format: "dc+sd-jwt" }}
            }}
        }};
        const as = {{ issuer: "https://as.example", token_endpoint: "https://as.example/token" }};
        const bytes = (text) => Array.from(new TextEncoder().encode(text));
        const json = (value) => Promise.resolve({{ status: 200, headers: [], body: bytes(JSON.stringify(value)) }});
        if (request.url === "https://issuer.example/.well-known/openid-credential-issuer") return json(issuer);
        if (request.url === "https://as.example/.well-known/oauth-authorization-server") return json(as);
        if (request.url === "https://as.example/token") {{
            return json({{ access_token: "at-sel", token_type: "Bearer", c_nonce: "n-sel" }});
        }}
        if (request.url === "https://issuer.example/credential") {{
            const body = JSON.parse(new TextDecoder().decode(new Uint8Array(request.body)));
            record.push(body.credential_configuration_id);
            return json({{ credential: "credential-" + body.credential_configuration_id }});
        }}
        return Promise.reject(new Error("unexpected fetch: " + request.url));
        "#
        ),
    );
    let config = config();
    js_sys::Reflect::set(&config, &JsValue::from_str("fetch"), &fetch).expect("set the fetch");
    let policy = js_sys::JSON::parse(r#"{"issuanceSelection": "user_selects"}"#)
        .expect("the policy is JSON");
    js_sys::Reflect::set(&config, &JsValue::from_str("policy"), &policy).expect("set the policy");
    if let Some(answer) = selection {
        let host = js_sys::Reflect::get(&config, &JsValue::from_str("host")).expect("the host");
        let callback = js_sys::Function::new_with_args(
            "params",
            &format!(
                r#"globalThis["{record}-offered"] = params.available.map((entry) => entry.id);
                return Promise.resolve({answer});"#
            ),
        );
        js_sys::Reflect::set(&host, &JsValue::from_str("credentialSelection"), &callback)
            .expect("set the selection callback");
    }
    config.into()
}

/// Starts the two-configuration offer's pre-authorized flow on a fresh session.
async fn start_two_configuration_flow(engine: &WasmEngine) -> Result<JsValue, JsValue> {
    start_issuance(engine, "selection", &["Degree", "Diploma"], None).await
}

/// The global array `name` as strings.
fn recorded(name: &str) -> Vec<String> {
    js_sys::Reflect::get(&js_sys::global(), &JsValue::from_str(name))
        .ok()
        .and_then(|value| serde_wasm_bindgen::from_value(value).ok())
        .unwrap_or_default()
}

/// Under `user_selects`, the page's `credentialSelection` callback sees the offer's
/// configurations in the offer's order, and the engine requests the subset it answers (the Go
/// engine's `awaiting_selection` and `select_credential`, go-wallet-backend `oid4vci.go:2039-2184`).
#[wasm_bindgen_test]
async fn the_page_chooses_among_the_offered_credentials() {
    let engine = WasmEngine::new(two_configuration_config(
        "__selection_chosen",
        Some(r#"{ credential_configuration_ids: ["Diploma"] }"#),
    ))
    .expect("the engine builds");
    start_two_configuration_flow(&engine)
        .await
        .expect("the chosen configuration issues");
    assert_eq!(
        recorded("__selection_chosen-offered"),
        ["Degree", "Diploma"]
    );
    assert_eq!(recorded("__selection_chosen"), ["Diploma"]);
}

/// A page without the callback cannot answer the choice: the flow fails closed before any
/// credential request.
#[wasm_bindgen_test]
async fn a_page_without_the_selection_callback_issues_nothing() {
    let engine = WasmEngine::new(two_configuration_config("__selection_absent", None))
        .expect("the engine builds");
    let err = start_two_configuration_flow(&engine)
        .await
        .expect_err("no choice, no issuance");
    assert_flow_error(err);
    assert!(recorded("__selection_absent").is_empty());
}

/// The DID-identified Verifier of the G2 rows: its DID, its key's method, its endpoints.
const VERIFIER_DID: &str = "did:web:verifier.example";
const VERIFIER_KID: &str = "did:web:verifier.example#key-1";
const VERIFIER_REQUEST: &str = "https://verifier.example/request";
const VERIFIER_RESPONSE: &str = "https://verifier.example/response";

/// A Request Object of the DID-identified Verifier (OpenID4VP 1.0 §5.9.3: signed under the key
/// its `kid` names), and the key's public JWK.
fn did_request_object() -> (String, serde_json::Value) {
    let private = jose_rs::jwk::generate::generate_ec("P-256").expect("a P-256 key");
    let public: serde_json::Value =
        serde_json::from_str(&private.to_public_jwk().to_json().expect("the public JWK"))
            .expect("the public JWK is JSON");
    let payload = serde_json::json!({
        "client_id": format!("decentralized_identifier:{VERIFIER_DID}"),
        "response_type": "vp_token",
        "response_mode": "direct_post",
        "response_uri": VERIFIER_RESPONSE,
        "nonce": "nonce-did-1",
        "state": "state-did-1",
        "dcql_query": {"credentials": [{
            "id": "pid", "format": "dc+sd-jwt", "meta": {"vct_values": ["urn:eudi:pid:1"]}
        }]}
    });
    let mut header = jose_rs::header::JoseHeader::new("ES256");
    header.typ = Some("oauth-authz-req+jwt".to_owned());
    header.kid = Some(VERIFIER_KID.to_owned());
    let mut signing = private.clone();
    signing.alg = Some("ES256".to_owned());
    let mut options = jose_rs::jws::compact::SignOptions::default();
    options.allow_key_reference_headers = true;
    let body = serde_json::to_vec(&payload).expect("the payload serializes");
    let jwt = jose_rs::jws::compact::sign_with_jwk_options(&signing, &body, &header, &options)
        .expect("the Request Object signs");
    (jwt, public)
}

/// The page has an empty wallet and dismisses any held reply. The PDP answers
/// `resolution` through the page's `resolve` callback. Record the completion and each effect.
fn did_config(record: &str, jwt: &str, resolution: Option<&str>) -> JsValue {
    let fetch = js_sys::Function::new_with_args(
        "request",
        &format!(
            r#"
        const bytes = (text) => Array.from(new TextEncoder().encode(text));
        if (request.url === "{VERIFIER_REQUEST}") {{
            globalThis["{record}-fetch"] = request.url;
            return Promise.resolve({{ status: 200,
                headers: ["content-type", "application/oauth-authz-req+jwt"], body: bytes("{jwt}") }});
        }}
        if (request.url === "{VERIFIER_RESPONSE}") {{
            globalThis["{record}-posted"] = new TextDecoder().decode(new Uint8Array(request.body));
            return Promise.resolve({{ status: 200, headers: [], body: bytes("{{}}") }});
        }}
        return Promise.reject(new Error("unexpected fetch: " + request.url));
        "#
        ),
    );
    let config = config();
    js_sys::Reflect::set(&config, &JsValue::from_str("fetch"), &fetch).expect("set the fetch");
    let host = js_sys::Reflect::get(&config, &JsValue::from_str("host")).expect("the host");
    let wallet = serde_json::json!({
        "credentials": [],
        "wording":{"locales":["en"],"sources":siros_testkit::render::Language::English.sources()}
    });
    let callbacks = [
        ("wallet", format!("return Promise.resolve({wallet});")),
        (
            "act",
            format!(
                r#"globalThis["{record}-act"] = ask.error; return Promise.resolve({{act:"dismiss"}});"#
            ),
        ),
        (
            "authentication",
            "throw Error('unexpected authentication');".to_owned(),
        ),
        ("review", "throw Error('unexpected consent');".to_owned()),
        (
            "match",
            format!(
                r#"globalThis["{record}-matched"] = "match"; throw Error('unexpected match');"#
            ),
        ),
    ];
    for (name, body) in callbacks {
        js_sys::Reflect::set(
            &host,
            &JsValue::from_str(name),
            &js_sys::Function::new_with_args("ask", &body),
        )
        .expect("set callback");
    }
    let notification = js_sys::Function::new_with_args(
        "text",
        &format!(
            r#"
        const message = JSON.parse(text);
        if (message.method === "wmp.flow.complete") {{
            globalThis["{record}-completion"] = JSON.stringify(message.params.result);
        }}"#
        ),
    );
    js_sys::Reflect::set(&config, &JsValue::from_str("onNotification"), &notification)
        .expect("set notification");
    let pdp = js_sys::Reflect::get(&config, &JsValue::from_str("pdp")).expect("the PDP");
    // The evaluating PDP vouches for the document in its granting decision. A
    // resolution alone cannot authorise the method (DID Core §5.3, design §10.4).
    let answer = resolution.unwrap_or("{}");
    let evaluate = js_sys::Function::new_with_args(
        "request",
        &format!(
            r#"globalThis["{record}-key"] = new TextDecoder().decode(new Uint8Array(request.key_material));
            return Promise.resolve({{ trusted: true, context: {{trust_metadata: ({answer}).metadata}} }});"#
        ),
    );
    js_sys::Reflect::set(&pdp, &JsValue::from_str("evaluate"), &evaluate).expect("set evaluate");
    if let Some(resolution) = resolution {
        let resolve = js_sys::Function::new_with_args(
            "request",
            &format!(
                r#"globalThis["{record}-resolved"] = request.uri;
                return Promise.resolve({resolution});"#
            ),
        );
        js_sys::Reflect::set(&pdp, &JsValue::from_str("resolve"), &resolve).expect("set resolve");
    }
    config.into()
}

/// The global `name` as a string, empty when unset.
fn recorded_text(name: &str) -> String {
    js_sys::Reflect::get(&js_sys::global(), &JsValue::from_str(name))
        .ok()
        .and_then(|value| value.as_string())
        .unwrap_or_default()
}

/// Starts the DID-identified Verifier's request by reference on a fresh session.
async fn start_did_flow(engine: &WasmEngine) -> Result<JsValue, JsValue> {
    let session_id = flow_session(engine).await.expect("the session creates");
    let start = serde_json::json!({
        "wmp": {"session_id": session_id, "version": "0.1"},
        "flow_id": "flow-js-did", "flow_type": "oid4vp",
        "params": format!(
            "openid4vp://?client_id=decentralized_identifier:{VERIFIER_DID}&request_uri={VERIFIER_REQUEST}"
        ),
    });
    call(engine, "wmp.flow.start", start).await
}

/// Without the four wallet callbacks the engine can create sessions and issue
/// credentials, but it must refuse a presentation before any fetch (design §10.4).
#[wasm_bindgen_test]
async fn a_page_without_a_wallet_cannot_present_through_match() {
    let config = did_config("__no_wallet", "", None);
    let host = js_sys::Reflect::get(&config, &JsValue::from_str("host")).expect("host");
    for name in ["wallet", "review", "authentication", "act"] {
        js_sys::Reflect::set(&host, &JsValue::from_str(name), &JsValue::UNDEFINED).expect("unset");
    }
    let engine = WasmEngine::new(config).expect("session host");
    let err = start_did_flow(&engine)
        .await
        .expect_err("the wallet is required");
    // The WasmEngine host contract explicitly documents this reason.
    let detail = rpc_error(err, -31006);
    assert_eq!(detail["data"]["reason"], "request_wallet unavailable");
    assert_eq!(recorded_text("__no_wallet-fetch"), "");
    assert_eq!(recorded_text("__no_wallet-matched"), "");
}

/// A signed request and its verifier's DID document, vouched for by the PDP.
fn signed_request_config(record: &str) -> JsValue {
    let (jwt, public) = did_request_object();
    let document = serde_json::json!({
        "id": VERIFIER_DID,
        "verificationMethod": [{"id": VERIFIER_KID, "type": "JsonWebKey", "controller": VERIFIER_DID, "publicKeyJwk": public}],
        "authentication": [VERIFIER_KID]
    });
    let resolution = serde_json::json!({ "metadata": document }).to_string();
    did_config(record, &jwt, Some(&resolution))
}

/// Run the OIDF mini host over the bundled wording. The verifier must receive
/// the VP by direct_post (OpenID4VP §8.2) and the original state (§8.1).
#[wasm_bindgen_test]
async fn the_mini_host_presents_through_the_core() {
    let config = signed_request_config("__mini_did");
    js_sys::Reflect::set(&config, &"host".into(), &"mini".into()).expect("mini host");
    let wording = serde_json::json!({
        "locales": ["en"],
        "sources": [
            include_str!("../../siros-testkit/locales/cldr/en.mf2"),
            siros_testkit::render::ENGLISH_OPENID4VP
        ]
    });
    js_sys::Reflect::set(
        &config,
        &"wording".into(),
        &js_sys::JSON::parse(&wording.to_string()).expect("wording object"),
    )
    .expect("consent wording");
    let engine = WasmEngine::new(config).expect("mini host");
    start_did_flow(&engine).await.expect("presentation");
    let result: serde_json::Value =
        serde_json::from_str(&recorded_text("__mini_did-completion")).expect("completion");
    let post = recorded_text("__mini_did-posted");
    assert_eq!(result["presented"], true, "{result}");
    assert_eq!(result["credential_ids"], serde_json::json!(["mini-pid"]));
    assert!(post.split('&').any(|kv| kv == "state=state-did-1"));
    assert!(post.split('&').any(|kv| kv.starts_with("vp_token=")));
}

/// A DID-identified Verifier is served in the browser (design §10.4: `Resolve` goes to
/// `Pdp::resolve`, which the page's `resolve` callback answers). The engine resolves the DID
/// through the page, verifies the Request Object under the key the `kid` names (OpenID4VP 1.0
/// §5.9.3), evaluates the verifier and holds the empty wallet's denial for the user's act.
#[wasm_bindgen_test]
async fn the_page_resolves_a_did_identified_verifier() {
    let engine = WasmEngine::new(signed_request_config("__did_served")).expect("the engine builds");
    let outcome = start_did_flow(&engine).await;
    assert_eq!(
        recorded_text("__did_served-resolved"),
        VERIFIER_DID,
        "{outcome:?}"
    );
    assert!(outcome.is_ok(), "{outcome:?}");
    let result = recorded_text("__did_served-completion");
    let completion: serde_json::Value = serde_json::from_str(&result).expect("a completion");
    assert_eq!(completion["rule"], "unmet", "{result}");
    let key = recorded_text("__did_served-key");
    assert_eq!(key, format!(r#""{VERIFIER_KID}""#), "{result}");
    assert_eq!(
        recorded_text("__did_served-act"),
        "access_denied",
        "{result}"
    );
    assert_eq!(recorded_text("__did_served-matched"), "");
    assert_eq!(recorded_text("__did_served-posted"), "");
}

/// Without a DID document no key can bind to the request (#332). The core
/// refuses both a missing resolver and a response without metadata at A6.
#[wasm_bindgen_test]
async fn a_did_without_a_resolved_key_is_refused() {
    let (jwt, _) = did_request_object();
    for (record, resolution) in [
        ("__did_unresolved", None),
        ("__did_no_document", Some(r#"{ "trust_metadata": {} }"#)),
    ] {
        let engine = WasmEngine::new(did_config(record, &jwt, resolution)).expect("engine");
        start_did_flow(&engine).await.expect("held refusal");
        let text = recorded_text(&format!("{record}-completion"));
        let result: serde_json::Value = serde_json::from_str(&text).expect("completion");
        assert_eq!(result["rule"], "err.openid4vp.authenticate.a6", "{result}");
        assert_eq!(result["refused"], true);
        assert_eq!(result["dismissed"], true);
        assert_eq!(recorded_text(&format!("{record}-matched")), "");
        // The independent evaluation asks about the DID URL (design §10.4). A
        // granting answer cannot repair a missing document.
        assert_eq!(
            recorded_text(&format!("{record}-key")),
            format!(r#""{VERIFIER_KID}""#)
        );
        assert_eq!(recorded_text(&format!("{record}-posted")), "");
    }
}

/// The page's `kv` receives each entry's time to live, so it drops the entry once it passes
/// (the auth-code stash, a session's record): `put(key, value, ttlSecs)`, with `undefined` for
/// an entry that lives on.
#[wasm_bindgen_test]
async fn the_pages_kv_receives_each_entrys_time_to_live() {
    use engine_adapter_wasm::ports::JsKeyValue;
    use engine_ports::{KeyValue, KeyValueEntry};
    let put = js_sys::Function::new_with_args(
        "key, value, ttl",
        r#"(globalThis.__kv_ttls = globalThis.__kv_ttls || []).push(key + "=" + String(ttl));
        return Promise.resolve();"#,
    );
    let unused = || js_sys::Function::new_with_args("", "return Promise.resolve(null);");
    let kv = JsKeyValue::Page {
        get: unused(),
        put,
        del: unused(),
    };
    kv.put(
        "lives",
        KeyValueEntry {
            value: b"1".to_vec(),
            ttl_secs: Some(600),
        },
    )
    .await
    .expect("the page stores it");
    kv.put(
        "stays",
        KeyValueEntry {
            value: b"2".to_vec(),
            ttl_secs: None,
        },
    )
    .await
    .expect("the page stores it");
    assert_eq!(recorded("__kv_ttls"), ["lives=600", "stays=undefined"]);
}

/// A page whose issuer lists the `attestation` proof type, and whose `keyAttestation` callback
/// attests `count` keys with the nonce `nonce` (JS text: `params.nonce` for the issuer's). The
/// fetch records each credential request's `proofs` in `globalThis[record]`.
fn attestation_config(record: &str, nonce: &str) -> JsValue {
    let fetch = js_sys::Function::new_with_args(
        "request",
        &format!(
            r#"
        const record = globalThis["{record}"] = globalThis["{record}"] || [];
        const issuer = {{
            credential_issuer: "https://issuer.example",
            authorization_servers: ["https://as.example"],
            credential_configurations_supported: {{ Pid: {{
                format: "dc+sd-jwt", vct: "urn:eudi:pid:1",
                proof_types_supported: {{ attestation: {{ proof_signing_alg_values_supported: ["ES256"] }} }}
            }} }}
        }};
        const as = {{ issuer: "https://as.example", token_endpoint: "https://as.example/token" }};
        const bytes = (text) => Array.from(new TextEncoder().encode(text));
        const json = (value) => Promise.resolve({{ status: 200, headers: [], body: bytes(JSON.stringify(value)) }});
        if (request.url === "https://issuer.example/.well-known/openid-credential-issuer") return json(issuer);
        if (request.url === "https://as.example/.well-known/oauth-authorization-server") return json(as);
        if (request.url === "https://as.example/token") {{
            return json({{ access_token: "at-att", token_type: "Bearer", c_nonce: "n-att" }});
        }}
        if (request.url === "https://issuer.example/credential") {{
            const body = JSON.parse(new TextDecoder().decode(new Uint8Array(request.body)));
            record.push(JSON.stringify(body.proofs));
            return json({{ credential: "attested-pid" }});
        }}
        return Promise.reject(new Error("unexpected fetch: " + request.url));
        "#
        ),
    );
    let config = config();
    js_sys::Reflect::set(&config, &JsValue::from_str("fetch"), &fetch).expect("set the fetch");
    let host = js_sys::Reflect::get(&config, &JsValue::from_str("host")).expect("the host");
    let attest = js_sys::Function::new_with_args(
        "params",
        &format!(
            r#"
        const segment = (value) => btoa(JSON.stringify(value))
            .replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
        const key = {{ kty: "EC", crv: "P-256",
            x: "PrFW9c4Y65Xu5lpKLRCpWs09L-0Ncls6CzjsbLphBeE",
            y: "pwtQj6DVTT2vH87uqzLmRBhGlVVeK7Pk9iu5liBzttw" }};
        const attestation = segment({{ alg: "ES256", typ: "key-attestation+jwt" }}) + "." +
            segment({{ iat: 1700000000, nonce: {nonce},
                attested_keys: Array.from({{ length: params.count }}, () => key) }}) + ".c2ln";
        globalThis["{record}-attested"] = attestation;
        globalThis["{record}-nonce"] = params.nonce;
        return Promise.resolve({{ key_attestation: attestation }});
        "#
        ),
    );
    js_sys::Reflect::set(&host, &JsValue::from_str("keyAttestation"), &attest)
        .expect("set the attestation callback");
    let store = js_sys::Function::new_with_args(
        "receipt",
        &format!(
            r#"globalThis["{record}-receipt"] = JSON.stringify(receipt); return Promise.resolve();"#
        ),
    );
    js_sys::Reflect::set(&host, &JsValue::from_str("receiveIssuance"), &store).unwrap();
    config.into()
}

/// Starts the attestation issuer's pre-authorized flow, the wallet preferring `attestation`.
async fn start_attestation_flow(engine: &WasmEngine) -> Result<JsValue, JsValue> {
    start_issuance(
        engine,
        "attestation",
        &["Pid"],
        Some(&["attestation", "jwt"]),
    )
    .await
}

/// The page attests the credential's key, and the engine sends that Key Attestation as the
/// request's one proof (OpenID4VCI 1.0 Appendix F.3), carrying the issuer's `c_nonce`.
#[wasm_bindgen_test]
async fn the_page_attests_the_credentials_key() {
    let engine = WasmEngine::new(attestation_config("__attested", "params.nonce"))
        .expect("the engine builds");
    start_attestation_flow(&engine)
        .await
        .expect("the attested credential issues");
    assert_eq!(recorded_text("__attested-nonce"), "n-att");
    let receipt: serde_json::Value =
        serde_json::from_str(&recorded_text("__attested-receipt")).unwrap();
    let batch = &receipt["batches"][0];
    assert_eq!(batch["credentials"][0]["data"], "attested-pid");
    assert_eq!(batch["credential_configuration_id"], "Pid");
    assert!(batch["proof_keys"][0]["thumbprint"].is_string());
    let attestation = recorded_text("__attested-attested");
    assert_eq!(
        recorded("__attested"),
        [serde_json::json!({ "attestation": [attestation] }).to_string()]
    );
}

/// A failed write must stop completion without forwarding storage diagnostics to the page.
#[wasm_bindgen_test]
async fn the_wallet_refuses_a_receipt_that_cannot_be_staged() {
    let config = config();
    let host = js_sys::Reflect::get(&config, &JsValue::from_str("host")).unwrap();
    let reject =
        js_sys::Function::new_no_args("return Promise.reject(new Error('private-detail'));");
    js_sys::Reflect::set(&host, &JsValue::from_str("receiveIssuance"), &reject).unwrap();
    let engine = WasmEngine::new(config.into()).unwrap();
    let error = start_issuance(&engine, "failed-store", &["UniversityDegree"], None)
        .await
        .unwrap_err();
    let rpc = rpc_error(error, -31006);
    assert_eq!(rpc["data"]["code"], "ISSUANCE_RECEIPT_FAILED");
    assert!(!rpc.to_string().contains("private-detail"));
}

/// An attestation without the issuer's `c_nonce` is refused before the credential request.
#[wasm_bindgen_test]
async fn an_attestation_without_the_nonce_is_never_sent() {
    let engine = WasmEngine::new(attestation_config("__unbound", r#""another""#))
        .expect("the engine builds");
    let err = start_attestation_flow(&engine)
        .await
        .expect_err("the stale attestation is refused");
    assert_flow_error(err);
    assert_eq!(recorded_text("__unbound-nonce"), "n-att");
    assert!(recorded("__unbound").is_empty());
}

/// A page whose issuer offers `configuration` (JSON text) as `Card`, and whose fetch records the
/// payload of each credential request's `jwt` proof in `globalThis[record]`. `callbacks` names
/// the host's extra callbacks: `[name, JS body over params]` pairs.
fn proof_payload_config(record: &str, configuration: &str, callbacks: &[(&str, &str)]) -> JsValue {
    let fetch = js_sys::Function::new_with_args(
        "request",
        &format!(
            r#"
        const record = globalThis["{record}"] = globalThis["{record}"] || [];
        const issuer = {{
            credential_issuer: "https://issuer.example",
            authorization_servers: ["https://as.example"],
            credential_configurations_supported: {{ Card: {configuration} }}
        }};
        const as = {{ issuer: "https://as.example", token_endpoint: "https://as.example/token" }};
        const bytes = (text) => Array.from(new TextEncoder().encode(text));
        const json = (value) => Promise.resolve({{ status: 200, headers: [], body: bytes(JSON.stringify(value)) }});
        if (request.url === "https://issuer.example/.well-known/openid-credential-issuer") return json(issuer);
        if (request.url === "https://as.example/.well-known/oauth-authorization-server") return json(as);
        if (request.url === "https://as.example/token") {{
            return json({{ access_token: "at-card", token_type: "Bearer", c_nonce: "n-card" }});
        }}
        if (request.url === "https://issuer.example/credential") {{
            const body = JSON.parse(new TextDecoder().decode(new Uint8Array(request.body)));
            const segment = body.proofs.jwt[0].split(".")[1].replace(/-/g, "+").replace(/_/g, "/");
            record.push(atob(segment));
            return json({{ credential: "card" }});
        }}
        return Promise.reject(new Error("unexpected fetch: " + request.url));
        "#
        ),
    );
    let config = config();
    js_sys::Reflect::set(&config, &JsValue::from_str("fetch"), &fetch).expect("set the fetch");
    let host = js_sys::Reflect::get(&config, &JsValue::from_str("host")).expect("the host");
    for (name, body) in callbacks {
        let callback = js_sys::Function::new_with_args("params", body);
        js_sys::Reflect::set(&host, &JsValue::from_str(name), &callback).expect("set a callback");
    }
    config.into()
}

/// Starts the `Card` issuance on a fresh session.
async fn start_card_flow(engine: &WasmEngine) -> Result<JsValue, JsValue> {
    start_issuance(engine, "card", &["Card"], None).await
}

/// The page's commitments reach the proof: the SIROS `psc` as `org.siros.psc`
/// (go-wallet-backend `oid4vci.go:3016-3028`), and a `to_issuer` commitment entry with its value
/// in `auxiliary_data` (Credential Auxiliary Data §6.1).
#[wasm_bindgen_test]
async fn the_pages_commitments_ride_the_proof() {
    let psc = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc";
    let engine = WasmEngine::new(proof_payload_config(
        "__psc",
        r#"{ format: "dc+sd-jwt", vct: "urn:card",
            proof_types_supported: { jwt: { proof_signing_alg_values_supported: ["ES256"] } },
            credential_metadata: { "org.siros.holder_commitments": { commitments: ["psc"] } } }"#,
        &[(
            "holderCommitment",
            &format!(r#"return Promise.resolve({{ psc: "{psc}" }});"#),
        )],
    ))
    .expect("the engine builds");
    start_card_flow(&engine).await.expect("the card issues");
    let payloads = recorded("__psc");
    let payload: serde_json::Value =
        serde_json::from_str(payloads.first().map(String::as_str).unwrap_or_default())
            .unwrap_or_default();
    assert_eq!(payload["org.siros.psc"], serde_json::json!(psc));

    let entry = r#"{ type: "commitment", alg: "sha-256", path: ["member_commitment"] }"#;
    let engine = WasmEngine::new(proof_payload_config(
        "__aux",
        &format!(
            r#"{{ format: "dc+sd-jwt", vct: "urn:card",
            proof_types_supported: {{ jwt: {{ proof_signing_alg_values_supported: ["ES256"] }} }},
            auxiliary_data_supported: {{ to_issuer: [{entry}] }} }}"#
        ),
        &[(
            "auxiliaryData",
            &format!(
                r#"return Promise.resolve({{ values: params.entries.map((entry) => ({{ entry, value: "{psc}" }})) }});"#
            ),
        )],
    ))
    .expect("the engine builds");
    start_card_flow(&engine).await.expect("the card issues");
    let payloads = recorded("__aux");
    let payload: serde_json::Value =
        serde_json::from_str(payloads.first().map(String::as_str).unwrap_or_default())
            .unwrap_or_default();
    assert_eq!(
        payload["auxiliary_data"],
        serde_json::json!([{"type": "commitment", "alg": "sha-256",
            "path": ["member_commitment"], "commitment": psc}])
    );
}

/// The engine's `now` documentation: "A call that throws or answers no finite number fails the
/// request with -32603." wmp-core's session clock would otherwise read unix time 0, at which no
/// session expires.
#[wasm_bindgen_test]
async fn a_clock_that_fails_answers_an_internal_error() {
    for body in ["throw new Error('no clock');", "return 'soon';"] {
        let config = config();
        js_sys::Reflect::set(
            &config,
            &JsValue::from_str("now"),
            &js_sys::Function::new_with_args("", body),
        )
        .expect("set the clock");
        let engine = WasmEngine::new(config.into()).expect("the engine builds");
        let refused = flow_session(&engine).await.expect_err(body);
        rpc_error(refused, -32603);
    }
}

/// A config member of the wrong type is refused: a page whose callback is misshapen must not run
/// as one that gave none, whose ask the engine reads as unanswered.
#[wasm_bindgen_test]
fn a_member_that_is_no_function_is_refused() {
    let config = config();
    let host = js_sys::Reflect::get(&config, &JsValue::from_str("host")).expect("the host");
    js_sys::Reflect::set(
        &host,
        &JsValue::from_str("wallet"),
        &JsValue::from_str("not a callback"),
    )
    .expect("set the wallet member");
    assert_config_refused(config.into(), &["wallet"]);
}

/// A page `kv` that fails to store the session's record: the session create answers `-32603`.
/// The record lets `wmp.session.resume` restore the session after a reload, so a write the page
/// refused would otherwise leave a session that cannot resume, unannounced.
#[wasm_bindgen_test]
async fn a_kv_that_fails_to_store_answers_an_internal_error() {
    let config = config();
    let kv = js_sys::Object::new();
    for (name, body) in [
        ("get", "return Promise.resolve(null);"),
        ("put", "return Promise.reject(new Error('quota exceeded'));"),
        ("del", "return Promise.resolve();"),
    ] {
        js_sys::Reflect::set(
            &kv,
            &JsValue::from_str(name),
            &js_sys::Function::new_with_args("", body),
        )
        .expect("set the kv callback");
    }
    js_sys::Reflect::set(&config, &JsValue::from_str("kv"), &kv).expect("set the kv");
    let engine = WasmEngine::new(config.into()).expect("the engine builds");
    let refused = flow_session(&engine).await.expect_err("the request fails");
    rpc_error(refused, -32603);
}

#[wasm_bindgen_test]
async fn the_browsers_memory_store_honours_the_flow_clock() {
    use engine_adapter_wasm::ports::JsKeyValue;
    use engine_ports::{KeyValue, KeyValueEntry};
    use std::sync::{
        atomic::{AtomicI64, Ordering},
        Arc,
    };
    struct Clock(AtomicI64);
    #[async_trait::async_trait]
    impl engine_ports::Clock for Clock {
        fn now_unix(&self) -> i64 {
            self.0.load(Ordering::SeqCst)
        }
        async fn sleep(&self, _: u64) {
            panic!("no sleeps")
        }
    }
    let time = Arc::new(Clock(AtomicI64::new(15)));
    let store = JsKeyValue::with_clock(time.clone());
    store
        .put(
            "demo",
            KeyValueEntry {
                value: vec![1],
                ttl_secs: Some(1),
            },
        )
        .await
        .unwrap();
    assert!(store.get("demo").await.unwrap().is_some());
    time.0.store(16, Ordering::SeqCst);
    assert!(store.get("demo").await.unwrap().is_none());
}

/// Check the declared callback names against real property reads in the
/// constructor. The mini host and the page host read different config keys.
#[wasm_bindgen_test]
fn the_constructor_reads_the_declared_callbacks() {
    let probe = js_sys::Function::new_no_args(
        r#"
        const reads = {};
        const watch = (name, value) => new Proxy(value, {
            get(target, key) {
                if (typeof key === 'string') (reads[name] ??= new Set()).add(key);
                return target[key];
            },
        });
        const callback = () => {};
        const config = host => watch("WasmEngineConfig", {
            host, fetch: callback, pdp: watch("TrustPdp", {evaluate: callback}),
            kv: watch("FlowStash", {get: callback, put: callback, del: callback}),
        });
        return {
            page: config(watch("WalletHost", {
                sign: callback, wallet: callback, review: callback, authentication: callback,
                act: callback, seed: callback, prove: callback, proofSystems: [],
            })),
            mini: config("mini"),
            keys() {
                // Older hosts can still supply this unused callback.
                reads.WalletHost.delete("progress");
                return Object.fromEntries(Object.entries(reads).map(([k, v]) => [k, [...v]]));
            }
        };
        "#,
    )
    .call0(&JsValue::NULL)
    .unwrap();
    for host in ["page", "mini"] {
        let config = js_sys::Reflect::get(&probe, &host.into()).unwrap();
        WasmEngine::new(config).expect("complete callback set");
    }
    let keys: js_sys::Function = js_sys::Reflect::get(&probe, &"keys".into())
        .unwrap()
        .unchecked_into();
    type Members = rustc_hash::FxHashMap<String, rustc_hash::FxHashSet<String>>;
    let read: Members = serde_wasm_bindgen::from_value(keys.call0(&probe).unwrap()).unwrap();
    let declared: Members = serde_json::from_str(include_str!("callbacks.json")).unwrap();
    assert_eq!(read, declared);
}

/// A choice in the offer, but outside what the wallet put up for review, cannot issue.
#[wasm_bindgen_test]
async fn local_review_cannot_expand_a_preselection() {
    let config = two_configuration_config(
        "__review_limit",
        Some(r#"{credential_configuration_id: "Diploma"}"#),
    );
    let host = js_sys::Reflect::get(&config, &"host".into()).unwrap();
    js_sys::Reflect::set(
        &host,
        &"receiveIssuance".into(),
        &js_sys::Function::new_with_args("", "return Promise.resolve()"),
    )
    .unwrap();
    let wallet = WasmEngine::new(config)
        .unwrap()
        .wallet("account".into())
        .unwrap();
    let offer = json!({
        "credential_issuer": "https://issuer.example",
        "credential_configuration_ids": ["Degree", "Diploma"],
        "grants": {"urn:ietf:params:oauth:grant-type:pre-authorized_code": {
            "pre-authorized_code": "preauth-local"
        }}
    });
    let encoded = js_sys::encode_uri_component(&offer.to_string());
    let input = json!({
        "uri": format!("openid-credential-offer:?credential_offer={encoded}"),
        "configurations": ["Degree"],
    });
    let request = js_sys::JSON::parse(&input.to_string()).unwrap();
    assert_eq!(wallet.issue(request).await.unwrap_err(), "issuance_failed");
    assert_eq!(recorded("__review_limit-offered"), ["Degree"]);
    assert!(recorded("__review_limit").is_empty());
}

/// A direct OpenID4VCI call hands the issued instance to protected storage and returns a
/// summary. A missing storage callback must fail before consuming a pre-authorized code.
#[wasm_bindgen_test]
async fn local_issuance_requires_a_protected_receiver() {
    let offer = json!({
        "credential_issuer": "https://issuer.example",
        "credential_configuration_ids": ["UniversityDegree"],
        "grants": {"urn:ietf:params:oauth:grant-type:pre-authorized_code": {
            "pre-authorized_code": "preauth-local", "tx_code": { "length": 6 }
        }}
    });
    let encoded = js_sys::encode_uri_component(&offer.to_string());
    let uri = JsValue::from_str(&format!(
        "openid-credential-offer:?credential_offer={encoded}"
    ));
    let wallet = engine().wallet("account".into()).unwrap();
    assert_eq!(
        wallet.issue(uri.clone()).await.unwrap_err(),
        "issuance_storage_unavailable"
    );

    let config = config();
    let host = js_sys::Reflect::get(&config, &"host".into()).unwrap();
    js_sys::Reflect::set(
        &host,
        &"receiveIssuance".into(),
        &js_sys::Function::new_with_args("receipt",
            "globalThis.__stored = receipt.batches[0].credentials[0].data; return Promise.resolve();"),
    ).unwrap();
    js_sys::Reflect::set(
        &host,
        &"credentialSelection".into(),
        &js_sys::Function::new_with_args(
            "ask",
            r#"if (ask.credential_issuer !== "https://issuer.example" ||
                     ask.tx_code.input_mode !== "numeric" || ask.tx_code.length !== 6 ||
                     JSON.stringify(ask).includes("preauth-local")) throw Error("unsafe offer");
               if (!globalThis.__allowOffer) return Promise.reject({declined: true});
               return Promise.resolve({credential_configuration_ids: [ask.available[0].id]});"#,
        ),
    )
    .unwrap();
    js_sys::Reflect::set(
        &host,
        &"txCode".into(),
        &js_sys::Function::new_with_args(
            "",
            "globalThis.__codeAsked = true; return Promise.resolve('123456');",
        ),
    )
    .unwrap();
    let wallet = WasmEngine::new(config.into())
        .unwrap()
        .wallet("account".into())
        .unwrap();
    let declined: Value =
        serde_wasm_bindgen::from_value(wallet.issue(uri.clone()).await.unwrap()).unwrap();
    assert_eq!(declined["status"], "cancelled");
    assert!(
        js_sys::Reflect::get(&js_sys::global(), &"__codeAsked".into())
            .unwrap()
            .is_undefined()
    );
    js_sys::Reflect::set(&js_sys::global(), &"__allowOffer".into(), &JsValue::TRUE).unwrap();
    let summary: Value = serde_wasm_bindgen::from_value(wallet.issue(uri).await.unwrap()).unwrap();
    assert_eq!(
        js_sys::Reflect::get(&js_sys::global(), &"__codeAsked".into()).unwrap(),
        JsValue::TRUE
    );
    assert_eq!(recorded_text("__stored"), "credential-js-1");
    assert_eq!(summary["status"], "issued");
    assert_eq!(
        summary["credentials"][0]["credential_configuration_id"],
        "UniversityDegree"
    );
    assert!(!summary.to_string().contains("credential-js-1"));
    assert!(!summary.to_string().contains("rt-js-1"));
    assert_eq!(
        wallet
            .resume("https://wallet.example/cb?code=other&state=unknown".into())
            .await
            .unwrap_err(),
        "invalid_redirect"
    );
}

/// The local caller can stop a pending host callback. The result belongs to this caller
/// alone, even when the engine also has a WMP notification sink (design §10.4).
#[wasm_bindgen_test]
async fn local_cancel_stops_a_pending_wallet_read() {
    let config = signed_request_config("__local_cancel");
    let host = js_sys::Reflect::get(&config, &"host".into()).unwrap();
    js_sys::Reflect::set(
        &host,
        &"wallet".into(),
        &js_sys::Function::new_with_args("", "return new Promise(() => {});"),
    )
    .unwrap();
    let wallet = WasmEngine::new(config)
        .unwrap()
        .wallet("account".into())
        .unwrap();
    let request = JsValue::from_str(&format!(
        "openid4vp://?client_id=decentralized_identifier:{VERIFIER_DID}&request_uri={VERIFIER_REQUEST}"
    ));
    let cancel = async {
        assert!(wallet.cancel().await.unwrap());
    };
    let (answer, ()) = futures::join!(wallet.present(request), cancel);
    let summary: Value = serde_wasm_bindgen::from_value(answer.unwrap()).unwrap();
    assert_eq!(summary["status"], "cancelled");
    assert_eq!(summary["delivery"]["channel"], "unavailable");
    assert_eq!(recorded_text("__local_cancel-posted"), "");
    assert_eq!(recorded_text("__local_cancel-completion"), "");
}

/// Cancellation must stop the WMP exchange. Never consume a one-use request URI
/// locally while waiting for the orchestrator (design §10.4).
#[wasm_bindgen_test]
async fn remote_cancel_stops_the_pending_session_without_a_local_fetch() {
    let wallet = WasmEngine::new(signed_request_config("__remote_cancel"))
        .unwrap()
        .wallet("account".into())
        .unwrap();
    let link = format!(
        "openid4vp://?client_id=decentralized_identifier:{VERIFIER_DID}&request_uri={VERIFIER_REQUEST}"
    );
    let channel = js_sys::Function::new_no_args(
        r#"
        const channel = {
            start(link) {
                this.opened(link);
                return new Promise((_, reject) => this.stop = reject);
            },
            async cancel() { this.stop(); this.closed = true; },
            matched() {}, unmatched() {}, decline() {}, select() {}, submit() {}
        };
        channel.ready = new Promise(resolve => channel.opened = resolve);
        return channel;
        "#,
    )
    .call0(&JsValue::UNDEFINED)
    .unwrap();
    let cancel = async {
        let ready = js_sys::Reflect::get(&channel, &"ready".into()).unwrap();
        let started = wasm_bindgen_futures::JsFuture::from(js_sys::Promise::from(ready));
        assert_eq!(started.await.unwrap(), link);
        assert!(wallet.cancel().await.unwrap());
    };
    let (answer, ()) = futures::join!(wallet.present_remote(link.clone(), channel.clone()), cancel);
    let summary: Value = serde_wasm_bindgen::from_value(answer.unwrap()).unwrap();
    assert_eq!(summary["status"], "cancelled");
    assert_eq!(
        js_sys::Reflect::get(&channel, &"closed".into()).unwrap(),
        JsValue::TRUE
    );
    assert_eq!(recorded_text("__remote_cancel-fetch"), "");
}

/// A picker choice must survive the JS boundary through wallet consent and signing
/// (OpenID4VP §6.4 and Annex A). Invalid explicit selections never open the chooser.
#[wasm_bindgen_test]
async fn local_dc_api_binds_the_chosen_credential_and_requires_review() {
    let config = did_config("__local_dc", "", None);
    let host = js_sys::Reflect::get(&config, &"host".into()).unwrap();
    let data = siros_testkit::sd_jwt_issuer::issue(&siros_openid4vp::json::Node::parse(
        r#"{"type":"urn:eudi:pid:1","metadata":{},"values":{"given_name":"Erika"},"alg":"ES256","key_alg":"ES256"}"#
    ).unwrap()).unwrap();
    let js = |value: Value| js_sys::JSON::parse(&value.to_string()).unwrap();
    let mut matcher = engine_adapter_wasm::matcher::create_matcher();
    let ids = ["first", "picked"];
    let stored = ids.map(|id| json!({"id":id, "format":"dc+sd-jwt", "data":data, "key_id":"key"}));
    matcher
        .register(js(json!(stored)), JsValue::UNDEFINED)
        .unwrap();
    assert!(!matcher
        .update(js(stored[0].clone()), JsValue::UNDEFINED)
        .unwrap());
    let current = js(json!({
        "instances":ids.map(|id| json!({"id":id, "status":"signature","key_id":"key","algorithm":"ES256"})),
        "settings":{"wording":{"locales":["en"],"sources":siros_testkit::render::Language::English.sources()}}
    }));
    let reading: Value =
        serde_wasm_bindgen::from_value(matcher.read(current.clone()).unwrap()).unwrap();
    let callbacks = [
        ("wallet", format!("return Promise.resolve({reading});")),
        ("review", r#"
          const slot = ask.plans[0].slots[0];
          if (slot.options.some(option => "id" in option)) throw new Error("record id leaked");
          globalThis.__local_review = "reviewed";
          return Promise.resolve({plan: 0, slots: [slot.selected]});"#.to_owned()),
        ("authentication", r#"return Promise.resolve({completed_at:1700000000, factors:[
          {category:"knowledge",method:"pin",length:6},{category:"possession",holder:"local_native_wscd"}]});"#.to_owned())
    ];
    for (name, body) in callbacks {
        js_sys::Reflect::set(
            &host,
            &name.into(),
            &js_sys::Function::new_with_args("ask", &body),
        )
        .unwrap();
    }
    let sign = Closure::wrap(Box::new(|ask: JsValue| {
        let params: engine_ports::SignParams = serde_wasm_bindgen::from_value(ask).unwrap();
        let signature = siros_testkit::holder::sign(&params.algorithm, &params.to_sign).unwrap();
        js_sys::Promise::resolve(
            &serde_wasm_bindgen::to_value(&engine_ports::SignResult { signature }).unwrap(),
        )
    }) as Box<dyn Fn(JsValue) -> js_sys::Promise>);
    js_sys::Reflect::set(&host, &"sign".into(), sign.as_ref()).unwrap();
    let wallet = WasmEngine::new(config)
        .unwrap()
        .wallet("account".into())
        .unwrap();

    let data = serde_json::to_string_pretty(&json!({
        "response_type":"vp_token","response_mode":"dc_api","nonce":"nonce",
        "dcql_query":{"credentials":[{"id":"pid","format":"dc+sd-jwt",
            "meta":{"vct_values":["urn:eudi:pid:1"]},"claims":[{"path":["given_name"]}]}]}
    }))
    .unwrap();
    let matches: Value = serde_wasm_bindgen::from_value(
        matcher
            .match_dc_api(
                "openid4vp-v1-unsigned",
                &data,
                "https://verifier.example",
                current.clone(),
            )
            .unwrap(),
    )
    .unwrap();
    assert_eq!(matches["candidates"][0]["ids"], json!(ids));
    assert!(matcher.remove("first"));
    let query = serde_json::from_str::<Value>(&data).unwrap()["dcql_query"].clone();
    let matches: Value =
        serde_wasm_bindgen::from_value(matcher.match_dcql(js(query), current).unwrap()).unwrap();
    assert_eq!(matches["candidates"][0]["ids"], json!(["picked"]));
    let request = |selection: Value| {
        js(json!({"protocol":"openid4vp-v1-unsigned","data":data,
        "verifiedOrigin":"https://verifier.example","selection":selection}))
    };
    for invalid in [Value::Null, json!([])] {
        assert!(wallet.present(request(invalid)).await.is_err());
    }
    assert_eq!(recorded_text("__local_review"), "");
    let reply = wallet
        .present(request(json!([{"queryIndex":0,"credentialId":"picked"}])))
        .await
        .unwrap();
    let summary: Value = serde_wasm_bindgen::from_value(reply).unwrap();
    assert_eq!(summary["status"], "presented", "{summary}");
    assert_eq!(recorded_text("__local_review"), "reviewed");
    assert_eq!(summary["credential_ids"], json!(["picked"]));
    assert!(summary["delivery"]["response"]["vp_token"]["pid"][0].is_string());
    assert_eq!(recorded_text("__local_dc-completion"), "");
}
