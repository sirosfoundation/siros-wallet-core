//! #51: the auxiliary-data delivery plan — not the issuer's
//! `encryption_required` flag alone — decides whether the credential
//! request offers response encryption.
//!
//! A `to_wallet` `hash_commitment` entry carries a Secret Value
//! (auxiliary.rs §7.1), so the response that delivers it MUST be
//! encrypted. The response-side gate has always refused a plain
//! response carrying `auxiliary_data` (`CredentialError::PlainSecret`)
//! — but the request side keyed only on the issuer's
//! `credential_response_encryption`, so an issuer advertising
//! `encryption_required: false` alongside a `to_wallet` plan received
//! a request with NO `credential_response_encryption` member, answered
//! plain, and hit the gate mid-flight: the engine had built the very
//! refusal it then raised (the realeyes repro, captured verbatim on
//! the issuer machine).
//!
//! The fix ports the WS engine's decision shape (`negotiateResponseEncryption`:
//! `Required: seedAdvertised || encCfg.EncryptionRequired`): the
//! delivery-driven requirement is decided in the issuance loop, per
//! configuration, BEFORE any request is made — the offer is mandatory
//! when the plan carries a `to_wallet` secret, and an issuer that
//! yields no pair (or advertises no `credential_response_encryption`
//! at all) fails that configuration's issuance up front, never the
//! plain request the gate would refuse.
//!
//! Key custody is unchanged — deliberately. The engine runs in the
//! frontend (the wasm adapter in the wallet-frontend's page, the SDKs'
//! LOCAL mode in-process), where engine-held key material IS
//! client-held; the two engines converge on the RULE, each keeps its
//! own custody model (the WS engine's sign/relay actions on its side,
//! engine-core's ephemeral key on its own).

use std::sync::{Arc, Mutex};

use engine_core::oid4vci::Oid4vciFlow;
use engine_core::runtime::{FlowContext, FlowHandler};
use engine_core::Ports;
use engine_ports::{
    Clock, ConsentParams, ConsentResult, EntitlementDecision, EvaluationRequest,
    EvaluationResponse, Host, HostError, HttpClient, HttpError, HttpRequest, HttpResponse,
    KeyValue, KeyValueEntry, MatchResult, Pdp, PdpError, ResolveRequest, ResolveResponse, Rng,
    SignParams, SignResult,
};
use wmp_core::methods::FlowStartParams;

// ─── The harness ──────────────────────────────────────────────────────────

/// The issuer metadata: one configuration whose advertisement carries a
/// `to_wallet` `hash_commitment` (a Secret Value, §7.1), with the
/// configuration's `credential_response_encryption` shaped by the caller.
/// (Engine-core reads the encryption config PER CONFIGURATION —
/// `encryption_config_for` iterates the configurations' values — where the
/// WS engine reads it at the issuer level; a parity divergence, not this
/// fix's scope.)
fn issuer_metadata(encryption: Option<serde_json::Value>) -> serde_json::Value {
    let mut configuration = serde_json::json!({
        "format": "dc+sd-jwt",
        "proof_types_supported": {"jwt": {}},
        "auxiliary_data_supported": {
            "to_wallet": [
                {
                    "type": "hash_commitment",
                    "alg": "sha-256",
                    "path": ["family_name"]
                }
            ]
        }
    });
    if let Some(encryption) = encryption {
        configuration["credential_response_encryption"] = encryption;
    }
    serde_json::json!({
        "credential_issuer": "https://issuer.example",
        "credential_endpoint": "https://issuer.example/credential",
        "authorization_servers": ["https://as.example"],
        "credential_configurations_supported": {
            "nym_auth.1": configuration
        }
    })
}

/// The issuer metadata with the encryption config at the ISSUER LEVEL —
/// the OpenID4VCI 1.0 **Final §12.2.4** shape, the one real issuers publish
/// (the per-credential placement is the draft-era form; the realeyes
/// issuer serves exactly this).
fn issuer_metadata_issuer_level(
    encryption: serde_json::Value,
    configuration: serde_json::Value,
) -> serde_json::Value {
    let mut metadata = serde_json::json!({
        "credential_issuer": "https://issuer.example",
        "credential_endpoint": "https://issuer.example/credential",
        "authorization_servers": ["https://as.example"],
        "credential_configurations_supported": {
            "nym_auth.1": configuration
        }
    });
    metadata["credential_response_encryption"] = encryption;
    metadata
}

/// The `to_wallet` plan (§7.1) without any encryption config attached.
fn to_wallet_configuration() -> serde_json::Value {
    serde_json::json!({
        "format": "dc+sd-jwt",
        "proof_types_supported": {"jwt": {}},
        "auxiliary_data_supported": {
            "to_wallet": [
                {
                    "type": "hash_commitment",
                    "alg": "sha-256",
                    "path": ["family_name"]
                }
            ]
        }
    })
}

/// The issuer metadata WITHOUT any auxiliary-data plan (the issuer-required
/// back-compat case: no delivery, `encryption_required: true`).
fn issuer_metadata_plain_config(encryption: serde_json::Value) -> serde_json::Value {
    serde_json::json!({
        "credential_issuer": "https://issuer.example",
        "credential_endpoint": "https://issuer.example/credential",
        "authorization_servers": ["https://as.example"],
        "credential_configurations_supported": {
            "nym_auth.1": {
                "format": "dc+sd-jwt",
                "proof_types_supported": {"jwt": {}},
                "credential_response_encryption": encryption
            }
        }
    })
}

/// The issuer's request-encryption key: the EC private key of RFC 7517, Appendix A.2.
fn request_key() -> jose_rs::jwk::Jwk {
    let mut key: jose_rs::jwk::Jwk = serde_json::from_value(serde_json::json!({
        "kty": "EC", "crv": "P-256",
        "x": "MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4",
        "y": "4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM",
        "d": "870MB6gfuTJ4HtUnUvYMyJpr5eUZNP4Bk43bVdj3eAE",
        "use": "enc", "kid": "1"
    }))
    .expect("RFC 7517's key");
    key.alg = Some("ECDH-ES".to_owned());
    key
}

/// The issuer's `credential_request_encryption` (OpenID4VCI 1.0 §12.2.4): the public half of
/// [`request_key`]. A request that offers a response key is encrypted to it (§8.2).
fn request_encryption() -> serde_json::Value {
    serde_json::json!({
        "jwks": {"keys": [{
            "kty": "EC", "crv": "P-256",
            "x": "MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4",
            "y": "4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM",
            "use": "enc", "kid": "1", "alg": "ECDH-ES"
        }]},
        "enc_values_supported": ["A256GCM"]
    })
}

/// The scripted HTTP: dispatches by URL, recording the credential requests.
struct ScriptedHttp {
    metadata: serde_json::Value,
    credential_requests: Mutex<Vec<Vec<u8>>>,
}

#[async_trait::async_trait]
impl HttpClient for ScriptedHttp {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, HttpError> {
        // The credential endpoint: the issuer's answer honours an
        // encryption offer (a JWE to the offered key, OID4VCI §7.3 —
        // "when the request carries credential_response_encryption, the
        // response MUST be encrypted"); no offer answers plain.
        if request.url == "https://issuer.example/credential" {
            return self.answer_credential(&request);
        }
        let body = match request.url.as_str() {
            "https://issuer.example/.well-known/openid-credential-issuer" => {
                let mut metadata = self.metadata.clone();
                metadata["credential_request_encryption"] = request_encryption();
                metadata.to_string()
            }
            "https://as.example/.well-known/oauth-authorization-server" => serde_json::json!({
                "issuer": "https://as.example",
                "authorization_endpoint": "https://as.example/authorize",
                "token_endpoint": "https://as.example/token",
                "pushed_authorization_request_endpoint": "https://as.example/par",
                "require_pushed_authorization_requests": false,
            })
            .to_string(),
            "https://as.example/par" => {
                serde_json::json!({ "request_uri": "urn:ietf:params:oauth:request_uri:par-1" })
                    .to_string()
            }
            "https://as.example/token" => {
                let form = String::from_utf8_lossy(&request.body).into_owned();
                // The pre-authorized grant.
                assert!(form.contains(
                    "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Apre-authorized_code"
                ));
                serde_json::json!({
                    "access_token": "at-1", "token_type": "Bearer", "expires_in": 3600,
                    "c_nonce": "nonce-1"
                })
                .to_string()
            }
            other => panic!("unexpected fetch: {other}"),
        };
        Ok(HttpResponse {
            status: 200,
            headers: Vec::new(),
            body: body.into_bytes(),
        })
    }
}

impl ScriptedHttp {
    /// The credential endpoint's answer: the request recorded, then a
    /// JWE to the offered key when the request carries
    /// `credential_response_encryption` (the offer obliges the issuer,
    /// §7.3), plain otherwise.
    fn answer_credential(&self, request: &HttpRequest) -> Result<HttpResponse, HttpError> {
        let form = String::from_utf8_lossy(&request.body).into_owned();
        // The request encrypted to the issuer's key (§8.2) opens with its private half.
        let form = match form.starts_with('{') {
            true => form,
            false => String::from_utf8(
                jose_rs::jwe::compact::decrypt_with_jwk(&request_key(), &form)
                    .expect("the request opens with the issuer's key"),
            )
            .expect("the request is UTF-8"),
        };
        self.credential_requests
            .lock()
            .expect("lock")
            .push(form.clone().into_bytes());
        let sent: serde_json::Value = serde_json::from_str(&form).expect("the request is JSON");
        let Some(encryption) = sent.get("credential_response_encryption") else {
            return Ok(HttpResponse {
                status: 200,
                headers: Vec::new(),
                body: serde_json::json!({ "credential": "credential-jwt-1" })
                    .to_string()
                    .into_bytes(),
            });
        };
        let recipient: jose_rs::jwk::Jwk =
            serde_json::from_value(encryption["jwk"].clone()).expect("the offered jwk");
        let mut recipient = recipient;
        recipient.alg = Some("ECDH-ES".to_owned());
        let response = if let Some(batch) = self.metadata.get("batch_credential_issuance") {
            serde_json::json!({
                "notification_id": batch.get("test_notification"),
                "credentials": [
                    {"credential":"first", "auxiliary_data":[{"type":"local","opening":"A"}]},
                    {"credential":"second","auxiliary_data":[{"type":"local","opening":"B"}]}
                ],
                "credential_metadata": {
                    "display":[{"name":"Card","org.siros.secret_seed":"never in the view"}],
                    "auxiliary_data":[{"type":"local","opening":"shared"}],
                    "org.siros.secret_seed":{"org.example":"00112233445566778899aabbccddeeff"}
                }
            })
        } else {
            serde_json::json!({ "credential": "credential-jwt-1" })
        };
        let plaintext = response.to_string().into_bytes();
        let jwe = jose_rs::jwe::compact::encrypt_with_jwk_header(
            &recipient,
            jose_rs::header::JoseHeader::for_jwe(
                jose_rs::algorithm::JweAlgorithm::EcdhEs,
                jose_rs::algorithm::JweEncryption::A256GCM,
            ),
            &plaintext,
            jose_rs::algorithm::JweEncryption::A256GCM,
        )
        .expect("the issuer encrypts to the offered key");
        Ok(HttpResponse {
            status: 200,
            headers: vec![("content-type".to_owned(), "application/jose".to_owned())],
            body: jwe.into_bytes(),
        })
    }
}

/// The host: answers the sign asks (the proofs); nothing else is asked
/// of it on this path (a single configuration auto-selects).
struct SigningHost;

#[async_trait::async_trait]
impl Host for SigningHost {
    async fn request_sign(&self, _p: SignParams) -> Result<SignResult, HostError> {
        Ok(SignResult {
            signature: vec![1, 2, 3, 4],
        })
    }
    async fn request_match(
        &self,
        _params: engine_ports::MatchParams,
    ) -> Result<MatchResult, HostError> {
        Ok(MatchResult::default())
    }
    async fn request_consent(&self, _p: ConsentParams) -> Result<ConsentResult, HostError> {
        Ok(ConsentResult { consented: true })
    }
    async fn request_tx_code(&self, _f: &str) -> Result<String, HostError> {
        Ok("1234".to_owned())
    }
    async fn open_authorization(&self, _f: &str, _url: &str) -> Result<(), HostError> {
        Ok(())
    }
    fn progress(&self, _f: &str, _s: &str, _d: Option<String>) {}
}

/// A PDP that trusts the issuer and answers no entitlement decision
/// (the check's NotImplemented path allows issuance).
struct TrustedPdp;

#[async_trait::async_trait]
impl Pdp for TrustedPdp {
    async fn evaluate(&self, _request: EvaluationRequest) -> Result<EvaluationResponse, PdpError> {
        Ok(EvaluationResponse {
            trusted: true,
            decision: None,
            context: None,
        })
    }
    async fn resolve(&self, _request: ResolveRequest) -> Result<ResolveResponse, PdpError> {
        Ok(ResolveResponse {
            metadata: Vec::new(),
            trust_info: None,
        })
    }
    async fn evaluate_entitlement(
        &self,
        _request: engine_ports::EntitlementRequest,
    ) -> Result<EntitlementDecision, PdpError> {
        Err(PdpError::NotImplemented)
    }
}

struct MemKv(Mutex<rustc_hash::FxHashMap<String, Vec<u8>>>);
#[async_trait::async_trait]
impl KeyValue for MemKv {
    async fn get(&self, key: &str) -> Result<Option<KeyValueEntry>, engine_ports::KeyValueError> {
        Ok({
            self.0
                .lock()
                .map_err(|e| engine_ports::KeyValueError(e.to_string()))?
                .get(key)
                .map(|value| KeyValueEntry {
                    value: value.clone(),
                    ttl_secs: None,
                })
        })
    }
    async fn put(
        &self,
        key: &str,
        entry: KeyValueEntry,
    ) -> Result<(), engine_ports::KeyValueError> {
        if let Ok(mut map) = self.0.lock() {
            map.insert(key.to_owned(), entry.value);
        }
        Ok(())
    }
    async fn delete(&self, key: &str) -> Result<(), engine_ports::KeyValueError> {
        if let Ok(mut map) = self.0.lock() {
            map.remove(key);
        }
        Ok(())
    }
}

struct FakeRng;
impl Rng for FakeRng {
    fn fill(&self, buf: &mut [u8]) -> bool {
        for (i, b) in buf.iter_mut().enumerate() {
            *b = i as u8;
        }
        true
    }
}

struct FakeClock;
#[async_trait::async_trait]
impl Clock for FakeClock {
    fn now_unix(&self) -> i64 {
        1_000
    }
    async fn sleep(&self, _duration_ms: u64) {}
}

struct NoopTelemetry;
impl engine_ports::Telemetry for NoopTelemetry {
    fn event(&self, _event: engine_ports::TelemetryEvent) {}
}

/// The flow context over the scripted ports.
fn test_context(metadata: serde_json::Value) -> (FlowContext, Arc<ScriptedHttp>) {
    test_context_with_host(metadata, Arc::new(SigningHost))
}

/// The flow context over the scripted ports, with the caller's host —
/// the key-ask recording host of the §3.1.5.1 tests.
fn test_context_with_host(
    metadata: serde_json::Value,
    host: Arc<dyn Host>,
) -> (FlowContext, Arc<ScriptedHttp>) {
    let store = Arc::new(wmp_core::session::MemorySessionStore::new());
    let handler = Arc::new(wmp_core::sessionservice::SessionHandler::new(
        Arc::new(
            wmp_core::sessionservice::SessionService::new(
                wmp_core::sessionservice::SessionServiceConfig {
                    store: Some(store.clone()),
                    entropy: Some(Arc::new(|bytes: &mut [u8]| {
                        for (i, b) in bytes.iter_mut().enumerate() {
                            *b = i as u8;
                        }
                        true
                    })),
                    ..wmp_core::sessionservice::SessionServiceConfig::default()
                },
            )
            .unwrap_or_else(|_| panic!("session service")),
        ),
        Arc::new(|| 0),
    ));
    let peer = wmp_core::peer::PeerBuilder::new(handler)
        .session_store(store)
        .build();
    let http = Arc::new(ScriptedHttp {
        metadata,
        credential_requests: Mutex::new(Vec::new()),
    });
    let ctx = FlowContext {
        flow_id: "flow-1".to_owned(),
        flow_type: "oid4vci".to_owned(),
        session: None,
        ports: Arc::new(Ports {
            http: http.clone(),
            clock: Arc::new(FakeClock),
            rng: Arc::new(FakeRng),
            host,
            pdp: Arc::new(TrustedPdp),
            kv: Arc::new(MemKv(Mutex::new(rustc_hash::FxHashMap::default()))),
            telemetry: Arc::new(NoopTelemetry),
            consent_check: engine_ports::ConsentCheckMode::Warn,
            registration_policy: engine_ports::RegistrationPolicyMode::Notify,
            require_authorization_response_issuer: false,
            metadata_type: engine_core::oid4vci::types::MetadataType::default(),
            request_encryption: engine_core::oid4vci::encryption::RequestEncryptionPolicy::default(
            ),
            issuance_selection: engine_core::oid4vci::selection::SelectionPolicy::default(),
            notifications: std::sync::Arc::new(
                engine_core::oid4vci::notification::NotificationContexts::default(),
            ),
        }),
        events: peer,
        request_context: wmp_core::context::RequestContext::default(),
    };
    (ctx, http)
}

/// The flow start params: the offer by value, the pre-authorized grant —
/// `key_algorithms` naming the wallet's key algorithms (#272) when the
/// start carries them (absent: the ES256-then-ES384 default).
fn start_params_of(key_algorithms: serde_json::Value) -> FlowStartParams {
    let mut params = serde_json::json!({
        "credential_issuer": "https://issuer.example",
        "credential_configuration_ids": ["nym_auth.1"],
        "grants": {
            "urn:ietf:params:oauth:grant-type:pre-authorized_code": {
                "pre-authorized_code": "code-1"
            }
        },
        "redirect_uri": "https://wallet.example/cb",
        "client_id": "client-1"
    });
    if !key_algorithms.is_null() {
        params["key_algorithms"] = key_algorithms;
    }
    FlowStartParams {
        wmp: wmp_core::types::Metadata::default(),
        flow_id: "flow-1".to_owned(),
        flow_type: "oid4vci".to_owned(),
        params: serde_json::value::RawValue::from_string(params.to_string()).ok(),
        timeout: None,
    }
}

/// The flow start params without `key_algorithms`: the ES256-then-ES384 default.
fn start_params() -> FlowStartParams {
    start_params_of(serde_json::Value::Null)
}

/// The one credential request the flow made, parsed.
fn the_credential_request(http: &ScriptedHttp) -> serde_json::Value {
    let requests = http.credential_requests.lock().expect("lock");
    assert_eq!(requests.len(), 1, "exactly one credential request");
    let body = String::from_utf8(requests[0].clone()).expect("the request body");
    serde_json::from_str(&body).expect("the request is JSON")
}

// ─── The guarantees ────────────────────────────────────────────────────────

/// #51's own case: a `to_wallet` plan forces the offer DESPITE the
/// issuer's `encryption_required: false`. The request carries the
/// `credential_response_encryption` member (the wallet's public JWK and
/// the negotiated pair), so the response that carries the Secret Value
/// is encrypted — never the plain request the §7.1 gate would have to
/// refuse mid-flight (the realeyes repro).
#[tokio::test]
async fn a_to_wallet_delivery_offers_encryption_despite_encryption_required_false() {
    let (ctx, http) = test_context(issuer_metadata(Some(serde_json::json!({
        "alg_values_supported": ["ECDH-ES"],
        "enc_values_supported": ["A256GCM"],
        "encryption_required": false,
    }))));
    let flow = Oid4vciFlow;

    flow.start_flow(&ctx, &start_params())
        .await
        .expect("the flow completes");

    let request = the_credential_request(&http);
    let encryption = request
        .get("credential_response_encryption")
        .expect("#51: the to_wallet delivery forces the encryption offer");
    assert_eq!(
        encryption["enc"], "A256GCM",
        "the negotiated pair (prefer the strongest)"
    );
    let jwk = encryption
        .get("jwk")
        .expect("the offer carries the wallet's public JWK");
    assert_eq!(jwk["kty"], "EC", "a P-256 EC key");
    assert!(
        jwk.get("d").is_none(),
        "the offered JWK is public — no private material"
    );
}

/// No pair at all (the issuer advertises no
/// `credential_response_encryption`): the delivery-driven requirement
/// fails the configuration's issuance BEFORE any request is made — the
/// flow errors with the dedicated reason, and nothing is ever sent to
/// the credential endpoint (the pre-#51 wall: the plain request, the
/// plain answer carrying `auxiliary_data`, the §7.1 refusal mid-flight).
#[tokio::test]
async fn a_to_wallet_delivery_without_any_pair_refuses_before_the_request() {
    let (ctx, http) = test_context(issuer_metadata(None));
    let flow = Oid4vciFlow;

    let refusal = flow
        .start_flow(&ctx, &start_params())
        .await
        .expect_err("the delivery forces the refusal before any request");

    let wmp_core::handler::HandlerError::Rpc(rpc) = &refusal else {
        panic!("the refusal is the flow's Rpc error, found: {refusal:?}");
    };
    let reason = rpc
        .data
        .as_ref()
        .and_then(|data| serde_json::from_str::<serde_json::Value>(data.get()).ok())
        .and_then(|data| {
            data.get("reason")
                .and_then(|value| value.as_str())
                .map(str::to_owned)
        })
        .unwrap_or_default();
    assert!(
        reason.contains("requires credential response encryption"),
        "the refusal names the delivery-driven requirement, found: {reason}"
    );
    assert!(
        http.credential_requests.lock().expect("lock").is_empty(),
        "nothing was sent to the credential endpoint"
    );
}

/// Back-compat, both sides: an issuer that requires encryption still
/// gets the offer with no delivery plan at all, and an issuer that
/// neither requires it nor carries a plan gets NO offer (the wire
/// behaviour for every plain credential stands unchanged).
#[tokio::test]
async fn the_issuers_flag_alone_still_decides_when_no_delivery_is_advertised() {
    // encryption_required: true, no plan: the offer stands.
    let (ctx, http) = test_context(issuer_metadata_plain_config(serde_json::json!({
        "alg_values_supported": ["ECDH-ES"],
        "enc_values_supported": ["A256GCM"],
        "encryption_required": true,
    })));
    let flow = Oid4vciFlow;
    flow.start_flow(&ctx, &start_params())
        .await
        .expect("the flow completes");
    let request = the_credential_request(&http);
    assert!(
        request.get("credential_response_encryption").is_some(),
        "the issuer's own requirement still drives the offer"
    );

    // encryption_required: false, no plan: the offer STILL stands —
    // engine-core offers whenever a pair overlaps, required or not (its
    // pre-#51 wire behaviour, unchanged by this fix: #51 makes the offer
    // MANDATORY for a to_wallet delivery; it does not suppress offers
    // nobody required).
    let (ctx, http) = test_context(issuer_metadata_plain_config(serde_json::json!({
        "alg_values_supported": ["ECDH-ES"],
        "enc_values_supported": ["A256GCM"],
        "encryption_required": false,
    })));
    let flow = Oid4vciFlow;
    flow.start_flow(&ctx, &start_params())
        .await
        .expect("the flow completes");
    let request = the_credential_request(&http);
    assert!(
        request.get("credential_response_encryption").is_some(),
        "an overlapping pair alone still drives the offer (the pre-#51 wire behaviour stands)"
    );
}

// ─── #53: the issuer-level member (the Final §12.2.4 shape) ───────────────

/// #53's own case, the realeyes repro verbatim: the issuer publishes
/// `credential_response_encryption` at the **issuer level** (beside
/// `credential_configurations_supported`, per OpenID4VCI 1.0 Final
/// §12.2.4 — the per-credential placement is the draft-era shape), with
/// the exact pair the realeyes issuer advertises (ECDH-ES × A128GCM). The
/// pre-#53 reader scanned only the configurations and found nothing, so
/// even with #51's delivery gate the negotiation refused — the pair is in
/// CANDIDATES, the issuer advertises it, the engine never saw it.
#[tokio::test]
async fn an_issuer_level_member_alone_drives_the_offer() {
    let (ctx, http) = test_context(issuer_metadata_issuer_level(
        serde_json::json!({
            "alg_values_supported": ["ECDH-ES"],
            "enc_values_supported": ["A128GCM"],
            "encryption_required": false,
        }),
        to_wallet_configuration(),
    ));
    let flow = Oid4vciFlow;

    flow.start_flow(&ctx, &start_params())
        .await
        .expect("the flow completes (the #51 gate passes: the pair exists)");

    let request = the_credential_request(&http);
    let encryption = request
        .get("credential_response_encryption")
        .expect("#53: the issuer-level member is read");
    assert_eq!(
        encryption["enc"], "A128GCM",
        "the pair the issuer-level member advertises"
    );
}

/// The per-credential member (the draft-era shape) OVERRIDES the
/// issuer-level one for its configuration: the issuer-level member says
/// A128GCM, the configuration says A256GCM — the negotiated pair is the
/// configuration's.
#[tokio::test]
async fn a_per_credential_member_overrides_the_issuer_level() {
    let mut configuration = to_wallet_configuration();
    configuration["credential_response_encryption"] = serde_json::json!({
        "alg_values_supported": ["ECDH-ES"],
        "enc_values_supported": ["A256GCM"],
        "encryption_required": false,
    });
    let (ctx, http) = test_context(issuer_metadata_issuer_level(
        serde_json::json!({
            "alg_values_supported": ["ECDH-ES"],
            "enc_values_supported": ["A128GCM"],
            "encryption_required": false,
        }),
        configuration,
    ));
    let flow = Oid4vciFlow;

    flow.start_flow(&ctx, &start_params())
        .await
        .expect("the flow completes");

    let request = the_credential_request(&http);
    assert_eq!(
        request["credential_response_encryption"]["enc"], "A256GCM",
        "the per-credential member wins for its configuration"
    );
}

// ─── The ask's `required` member (WMP OpenID4x 3.1.5.1, spec #32) ──────────

/// A host that answers the response-encryption key ask, recording the
/// asks' params — the `required` member the engine must carry: `true`
/// when the issuer requires encryption, or when the configuration's
/// `auxiliary_data_supported.to_wallet` lists a Secret Values type
/// (Credential Auxiliary Data 7.1); `false` otherwise, and the client
/// may decline the key. It holds the pair it generated, so the decrypt
/// ask (#59's client-held custody) opens the issuer's JWE on the host.
#[derive(Default)]
struct KeyAskHost {
    received: Mutex<Vec<engine_ports::IssuanceReceipt>>,
    asks: Mutex<Vec<bool>>,
    private: Mutex<Option<jose_rs::jwk::Jwk>>,
}

#[async_trait::async_trait]
impl Host for KeyAskHost {
    fn receives_issuance(&self) -> bool {
        true
    }

    async fn receive_issuance(
        &self,
        receipt: engine_ports::IssuanceReceipt,
    ) -> Result<(), HostError> {
        self.received.lock().unwrap().push(receipt);
        Ok(())
    }

    async fn request_sign(&self, _p: SignParams) -> Result<SignResult, HostError> {
        Ok(SignResult {
            signature: vec![1, 2, 3, 4],
        })
    }
    async fn request_response_encryption_key(
        &self,
        params: engine_ports::ResponseEncryptionKeyParams,
    ) -> Result<engine_ports::ResponseEncryptionKeyResult, HostError> {
        self.asks.lock().expect("lock").push(params.required);
        let private = jose_rs::jwk::generate::generate_ec("P-256")
            .map_err(|_| HostError::Cannot("the host cannot generate a pair".to_owned()))?;
        let public: serde_json::Value = serde_json::from_str(
            &private
                .to_public_jwk()
                .to_json()
                .map_err(|_| HostError::Cannot("the public JWK".to_owned()))?,
        )
        .map_err(|_| HostError::Cannot("the public JWK is not JSON".to_owned()))?;
        *self.private.lock().expect("lock") = Some(private);
        Ok(engine_ports::ResponseEncryptionKeyResult { public_jwk: public })
    }
    async fn request_decrypt_credential_response(
        &self,
        params: engine_ports::DecryptCredentialResponseParams,
    ) -> Result<engine_ports::DecryptCredentialResponseResult, HostError> {
        let private = self
            .private
            .lock()
            .expect("lock")
            .clone()
            .ok_or_else(|| HostError::Cannot("no pair was generated".to_owned()))?;
        let mut private = private;
        private.alg = Some("ECDH-ES".to_owned());
        let plaintext = jose_rs::jwe::compact::decrypt_with_jwk(&private, &params.jwe)
            .map_err(|err| HostError::Cannot(format!("the host decrypt failed: {err}")))?;
        let response: serde_json::Value = serde_json::from_slice(&plaintext)
            .map_err(|_| HostError::Cannot("the plaintext is not JSON".to_owned()))?;
        Ok(engine_ports::DecryptCredentialResponseResult { response })
    }
    async fn request_match(
        &self,
        _params: engine_ports::MatchParams,
    ) -> Result<MatchResult, HostError> {
        Ok(MatchResult::default())
    }
    async fn request_consent(&self, _p: ConsentParams) -> Result<ConsentResult, HostError> {
        Ok(ConsentResult { consented: true })
    }
    async fn request_tx_code(&self, _f: &str) -> Result<String, HostError> {
        Ok("1234".to_owned())
    }
    async fn open_authorization(&self, _f: &str, _url: &str) -> Result<(), HostError> {
        Ok(())
    }
    fn progress(&self, _f: &str, _s: &str, _d: Option<String>) {}
}

/// The key ask's `required` is the combined flag (WMP OpenID4x
/// §3.1.5.1, spec #32): the delivery plan forces it `true` despite the
/// issuer's `encryption_required: false` (#51's rule carried to the
/// host ask), the issuer's flag alone forces it too, and neither leaves
/// the client free to decline.
#[tokio::test]
async fn the_key_ask_carries_the_combined_required_flag() {
    struct Case {
        name: &'static str,
        configuration: serde_json::Value,
        encryption: serde_json::Value,
        required: bool,
    }
    let cases = [
        Case {
            name: "a to_wallet secret despite the issuer's false flag",
            configuration: to_wallet_configuration(),
            encryption: serde_json::json!({
                "alg_values_supported": ["ECDH-ES"],
                "enc_values_supported": ["A256GCM"],
                "encryption_required": false,
            }),
            required: true,
        },
        Case {
            name: "the issuer's flag alone",
            configuration: serde_json::json!({
                "format": "dc+sd-jwt",
                "proof_types_supported": {"jwt": {}},
            }),
            encryption: serde_json::json!({
                "alg_values_supported": ["ECDH-ES"],
                "enc_values_supported": ["A256GCM"],
                "encryption_required": true,
            }),
            required: true,
        },
        Case {
            name: "neither: the client may decline the key",
            configuration: serde_json::json!({
                "format": "dc+sd-jwt",
                "proof_types_supported": {"jwt": {}},
            }),
            encryption: serde_json::json!({
                "alg_values_supported": ["ECDH-ES"],
                "enc_values_supported": ["A256GCM"],
                "encryption_required": false,
            }),
            required: false,
        },
    ];
    for case in cases {
        let host = Arc::new(KeyAskHost::default());
        let (ctx, _http) = test_context_with_host(
            issuer_metadata_issuer_level(case.encryption, case.configuration),
            host.clone(),
        );
        let flow = Oid4vciFlow;
        flow.start_flow(&ctx, &start_params())
            .await
            .expect("the flow completes");
        let asks = host.asks.lock().expect("lock");
        assert_eq!(
            asks.as_slice(),
            [case.required],
            "{}: the key ask's required member",
            case.name
        );
    }
}

// ─── #270: the offered key's curve ─────────────────────────────────────────

/// The offered response key follows the wallet's curve: the curve of its
/// most-preferred key algorithm (#272's `key_algorithms`) — P-384 for a
/// wallet preferring ES384, P-256 for the ES256-first default. The issuer
/// publishes no curve (OpenID4VCI 1.0 §12.2.4's
/// `credential_response_encryption` carries `alg_values_supported` and
/// `enc_values_supported` alone): ECDH-ES agrees on any curve the offered
/// JWK names, so the issuer reads the curve from the offer — and the
/// scripted issuer (jose-rs) encrypts to it, the engine-held pair
/// decrypting the answer (the host refuses the key ask, so the pair is
/// engine-held on this path).
#[tokio::test]
async fn the_offered_response_key_follows_the_wallets_curve() {
    let encryption = serde_json::json!({
        "alg_values_supported": ["ECDH-ES"],
        "enc_values_supported": ["A256GCM"],
        "encryption_required": true,
    });
    for (name, start, crv) in [
        ("the ES256-first default", start_params(), "P-256"),
        (
            "an ES384-preferring wallet",
            start_params_of(serde_json::json!(["ES384"])),
            "P-384",
        ),
    ] {
        let (ctx, http) = test_context(issuer_metadata(Some(encryption.clone())));
        let flow = Oid4vciFlow;
        flow.start_flow(&ctx, &start)
            .await
            .expect("the flow completes");
        let request = the_credential_request(&http);
        let offered = request
            .get("credential_response_encryption")
            .expect("the issuer requires the offer")
            .get("jwk")
            .expect("the offer carries the wallet's public JWK");
        assert_eq!(offered["kty"], "EC", "{name}");
        assert_eq!(offered["crv"], crv, "{name}: the wallet's curve");
    }
}

/// OpenID4VCI §§8.3, E.1 and privatedata-spec §5A.2. A batch has one receipt, distinct
/// openings and shared display sources that never include secret delivery members.
#[tokio::test]
async fn local_issuance_keeps_each_opening_with_its_credential() {
    use serde_json::json;

    let mut metadata = issuer_metadata_issuer_level(
        json!({"alg_values_supported":["ECDH-ES"],"enc_values_supported":["A256GCM"],"encryption_required":true}),
        json!({"format":"dc+sd-jwt","proof_types_supported":{"jwt":{}},
            "credential_metadata":{"display":[{"name":"Degree","auxiliary_data":"private"}]}}),
    );
    metadata["batch_credential_issuance"] = json!({"batch_size":2});
    metadata["display"] = json!([{"name":"School","auxiliary_data":"private"}]);
    let missing = Arc::new(KeyAskHost::default());
    let (ctx, _) = test_context_with_host(metadata.clone(), missing.clone());
    assert!(Oid4vciFlow.start_flow(&ctx, &start_params()).await.is_err());
    assert!(missing.received.lock().unwrap().is_empty());

    metadata["batch_credential_issuance"]["test_notification"] = json!("receipt-id");
    let host = Arc::new(KeyAskHost::default());
    let (ctx, _) = test_context_with_host(metadata, host.clone());
    Oid4vciFlow.start_flow(&ctx, &start_params()).await.unwrap();
    let received = host.received.lock().unwrap();
    let [receipt] = received.as_slice() else {
        panic!("one delivery")
    };
    let [batch] = receipt.batches.as_slice() else {
        panic!("one configuration")
    };
    let [a, b] = batch.credentials.as_slice() else {
        panic!("both instances")
    };
    for (instance, data, opening) in [(a, "first", "A"), (b, "second", "B")] {
        assert_eq!(instance.data, data);
        assert_eq!(
            instance.auxiliary_data.as_ref().unwrap()[0]["opening"],
            opening
        );
    }
    assert!(batch.protected.encrypted);
    assert_eq!(
        batch.protected.auxiliary_data.as_ref().unwrap()[0]["opening"],
        "shared"
    );
    assert_eq!(
        batch.protected.secret_seed.as_ref().unwrap()["org.example"],
        "00112233445566778899aabbccddeeff"
    );
    let read = |source: &Option<String>| {
        serde_json::from_str::<serde_json::Value>(source.as_ref().unwrap()).unwrap()
    };
    assert_eq!(read(&receipt.issuer_display), json!([{"name":"School"}]));
    assert_eq!(
        read(&batch.configuration),
        json!({"display":[{"name":"Degree"}]})
    );
    assert_eq!(read(&batch.response), json!({"display":[{"name":"Card"}]}));
}
