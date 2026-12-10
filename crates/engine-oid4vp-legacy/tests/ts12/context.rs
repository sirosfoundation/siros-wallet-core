//! The flow scaffolding: the engine's scripted ports, and the host that
//! binds the served transaction data into its KB exactly as the wallet's
//! host stack does (wmp-openid4x §3.2.5; EC TS12 v1.0.1 §3.6) — the
//! seam where the engine hands the raw entries to the wallet's presenter.

use std::sync::{Arc, Mutex};

use engine_core::runtime::{FlowContext, FlowHandler};
use engine_core::Ports;
use engine_oid4vp_legacy::Oid4vpFlow;
use engine_ports::{
    AttestationParams, AttestationResult, ConsentParams, ConsentResult, DpopProofParams,
    DpopProofResult, EvaluationRequest, EvaluationResponse, Host, HostError, HttpRequest,
    HttpResponse, KeyValue, KeyValueEntry, MatchParams, MatchResult, Pdp, PdpError, ResolveRequest,
    ResolveResponse, Rng, SignParams, SignResult, VpParams, VpResult, VpSelection,
};
use serde_json::{json, Value};

use super::verifier::{sha256_b64u, wallet_binding_claims};

/// The verifier's `response_uri` — where the engine submits.
pub(crate) const RESPONSE_URI: &str = "https://verifier.example/response";

/// The nonce the verifier's request carried.
pub(crate) const NONCE: &str = "ts12-nonce-1";

// ─── The scripted ports ─────────────────────────────────────────────────────

pub(crate) struct TrustedPdp;
#[async_trait::async_trait]
impl Pdp for TrustedPdp {
    async fn evaluate(&self, _request: EvaluationRequest) -> Result<EvaluationResponse, PdpError> {
        Ok(EvaluationResponse {
            trusted: true,
            decision: Some("in the registry".to_owned()),
            context: None,
        })
    }
    async fn resolve(&self, _request: ResolveRequest) -> Result<ResolveResponse, PdpError> {
        Err(PdpError::NotImplemented)
    }
}

pub(crate) struct FixedClock;
#[async_trait::async_trait]
impl engine_ports::Clock for FixedClock {
    fn now_unix(&self) -> i64 {
        1_000
    }
    async fn sleep(&self, _duration_ms: u64) {}
}

pub(crate) struct FakeRng;
impl Rng for FakeRng {
    fn fill(&self, buf: &mut [u8]) -> bool {
        for (i, b) in buf.iter_mut().enumerate() {
            *b = i as u8;
        }
        true
    }
}

pub(crate) struct MemKv(pub(crate) Mutex<rustc_hash::FxHashMap<String, Vec<u8>>>);
#[async_trait::async_trait]
impl KeyValue for MemKv {
    async fn get(&self, key: &str) -> Result<Option<KeyValueEntry>, engine_ports::KeyValueError> {
        Ok({
            self.0
                .lock()
                .map_err(|e| engine_ports::KeyValueError(e.to_string()))?
                .get(key)
                .map(|v| KeyValueEntry {
                    value: v.clone(),
                    ttl_secs: None,
                })
        })
    }
    async fn put(
        &self,
        key: &str,
        entry: KeyValueEntry,
    ) -> Result<(), engine_ports::KeyValueError> {
        self.0
            .lock()
            .ok()
            .map(|mut m| m.insert(key.to_owned(), entry.value));
        Ok(())
    }
    async fn delete(&self, key: &str) -> Result<(), engine_ports::KeyValueError> {
        self.0.lock().ok().map(|mut m| m.remove(key));
        Ok(())
    }
}

pub(crate) struct NoTelemetry;
impl engine_ports::Telemetry for NoTelemetry {
    fn event(&self, _event: engine_ports::TelemetryEvent) {}
}

/// The scripted HTTP: one answer per URL, every request recorded.
pub(crate) struct ScriptedHttp {
    answers: Mutex<Vec<(String, HttpResponse)>>,
    pub(crate) seen: Mutex<Vec<HttpRequest>>,
}

impl ScriptedHttp {
    pub(crate) fn new(answers: Vec<(String, HttpResponse)>) -> Self {
        Self {
            answers: Mutex::new(answers),
            seen: Mutex::new(Vec::new()),
        }
    }
}

#[async_trait::async_trait]
impl engine_ports::HttpClient for ScriptedHttp {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, engine_ports::HttpError> {
        self.seen.lock().map(|mut s| s.push(request.clone())).ok();
        let answer = self.answers.lock().ok().and_then(|mut a| {
            a.iter()
                .position(|(url, _)| *url == request.url)
                .map(|index| a.remove(index).1)
        });
        Ok(answer.unwrap_or(HttpResponse {
            status: 404,
            headers: Vec::new(),
            body: Vec::new(),
        }))
    }
}

// ─── The wallet's host: the presenter that binds the transaction ────────────

/// How the scripted wallet answers the presentation ask.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Bind {
    /// Bind every served entry's digest into the KB
    /// (`wallet_binding_claims` — the wallet's §3.2.5 rule).
    Everything,
    /// Sign without any `transaction_data_hashes` — the presenter that
    /// ignored the transaction data.
    Nothing,
}

/// The wallet's host: answers the whole ask chain, records every ask, and
/// presents an SD-JWT VC whose KB binds the served entries the way the
/// wallet's presenter stack does (the `Binding::kb_jwt_claims` rule).
pub(crate) struct WalletHost {
    pub(crate) matches: Mutex<Vec<MatchParams>>,
    pub(crate) consents: Mutex<Vec<ConsentParams>>,
    pub(crate) vps: Mutex<Vec<VpParams>>,
    pub(crate) bind: Bind,
    /// The match refusal, when the wallet's stack refuses the request
    /// before any presentation (the transaction-data pipeline's refusal:
    /// the format incompatibility, the undeclared type).
    pub(crate) match_refusal: Option<&'static str>,
    /// The sign refusal, when the wallet's presenter refuses the ask
    /// (the `#472` contract: the allowlisted code crosses, never the
    /// wallet's free-form reason).
    pub(crate) sign_refusal: Option<engine_ports::SignRefusal>,
}

impl WalletHost {
    pub(crate) fn binding() -> Self {
        Self {
            matches: Mutex::new(Vec::new()),
            consents: Mutex::new(Vec::new()),
            vps: Mutex::new(Vec::new()),
            bind: Bind::Everything,
            match_refusal: None,
            sign_refusal: None,
        }
    }

    pub(crate) fn with_match_refusal(reason: &'static str) -> Self {
        Self {
            match_refusal: Some(reason),
            ..Self::binding()
        }
    }

    /// The host whose presenter refuses the ask with
    /// `UNSUPPORTED_TRANSACTION_DATA` (the Go engine's
    /// `ErrCodeUnsupportedTransactionData` — the client's judgement of a
    /// transaction type only it can judge).
    pub(crate) fn with_unsupported_transaction_data() -> Self {
        Self {
            sign_refusal: Some(engine_ports::SignRefusal::unsupported_transaction_data()),
            ..Self::binding()
        }
    }
}

#[async_trait::async_trait]
impl Host for WalletHost {
    async fn request_sign(&self, _params: SignParams) -> Result<SignResult, HostError> {
        Err(HostError::Cannot(
            "no plain sign in the ts12 suite".to_owned(),
        ))
    }
    async fn request_match(&self, params: MatchParams) -> Result<MatchResult, HostError> {
        self.matches.lock().map(|mut m| m.push(params)).ok();
        if let Some(reason) = self.match_refusal {
            return Err(HostError::Cannot(reason.to_owned()));
        }
        Ok(MatchResult {
            selections: vec![VpSelection {
                credential_query_id: "pay".to_owned(),
                credential_id: "cred-sca-1".to_owned(),
                disclosed_claims: Vec::new(),
            }],
            handle: None,
        })
    }
    async fn request_consent(&self, params: ConsentParams) -> Result<ConsentResult, HostError> {
        self.consents.lock().map(|mut c| c.push(params)).ok();
        Ok(ConsentResult { consented: true })
    }
    async fn request_tx_code(&self, _flow_id: &str) -> Result<String, HostError> {
        Err(HostError::Cannot("no tx code".to_owned()))
    }
    async fn open_authorization(&self, _flow_id: &str, _url: &str) -> Result<(), HostError> {
        Ok(())
    }
    async fn request_vp(&self, params: VpParams) -> Result<VpResult, HostError> {
        self.vps.lock().map(|mut v| v.push(params.clone())).ok();
        if let Some(refusal) = &self.sign_refusal {
            return Ok(VpResult {
                vp_token: String::new(),
                refusal: Some(refusal.clone()),
            });
        }
        Ok(VpResult {
            vp_token: self.presentation(&params),
            refusal: None,
        })
    }
    async fn request_dpop_proof(
        &self,
        _params: DpopProofParams,
    ) -> Result<DpopProofResult, HostError> {
        Err(HostError::Cannot("no client-held dpop".to_owned()))
    }
    async fn request_attestation(
        &self,
        _params: AttestationParams,
    ) -> Result<AttestationResult, HostError> {
        Err(HostError::Cannot("no attestation".to_owned()))
    }
    fn progress(&self, _flow_id: &str, _step: &str, _detail: Option<String>) {}
}

impl WalletHost {
    /// The SD-JWT VC presentation for the ask: the SCA attestation's
    /// stand-in issuer JWT and one disclosure, then the KB — the segment
    /// after the last `~` the verifier's `split` takes as the key binding
    /// (siros-verifier-core src/sdjwt.rs, `split`). The KB carries the
    /// standard claims (`aud` the client_id, `nonce`, `iat`, `sd_hash`
    /// over the presentation prefix) and the transaction binding the
    /// wallet's rule computes.
    fn presentation(&self, params: &VpParams) -> String {
        // The SCA attestation's stand-in: the issuer's compact JWT and a
        // disclosure. The issuer signature and disclosure legs are each
        // side's own tested surface; this suite pins the transaction
        // binding, so the stand-in keeps the wire shape only.
        const ISSUER_JWT: &str = "eyJhbGciOiJFUzI1NiIsImN0eSI6ImRjK3NkLWp3dCJ9.eyJ2Y3QiOiJodHRwczovL3BzZDIuc3RhbmRhcmQub3JnL3BheW1lbnRfYWNjb3VudCJ9.c2ln";
        const DISCLOSURE: &str = "eyJhbGciOiJub25lIn0.eyJfc2QiOiAiIn0";
        let prefix = format!("{ISSUER_JWT}~{DISCLOSURE}");
        // The verifier's sd_hash input: everything before the KB,
        // including the trailing `~` (its `split` keeps the
        // signed-prefix-for-sd_hash that way).
        let sd_hash = sha256_b64u(format!("{prefix}~").as_bytes());
        let mut claims = json!({
            "aud": params.audience,
            "nonce": params.nonce,
            "iat": 1_000,
            "sd_hash": sd_hash,
        });
        if !params.transaction_data.is_empty() {
            let binding = match self.bind {
                Bind::Everything => wallet_binding_claims(
                    &params.transaction_data,
                    params
                        .verified_request
                        .as_ref()
                        .map(|request| request.response_mode.as_str())
                        .unwrap_or("direct_post"),
                ),
                Bind::Nothing => json!({}),
            };
            if let (Value::Object(binding), Some(object)) = (binding, claims.as_object_mut()) {
                for (name, value) in binding {
                    object.insert(name, value);
                }
            }
        }
        // The holder's binding key (the SCA attestation's `cnf.jwk`):
        // minted per presentation, the way the wallet's WSCD holds one
        // per credential.
        let mut holder = jose_rs::jwk::generate_ec("P-256").expect("the holder key mints");
        holder.alg = Some("ES256".to_owned());
        let mut header = jose_rs::header::JoseHeader::new("ES256");
        header.typ = Some("kb+jwt".to_owned());
        let mut options = jose_rs::jws::compact::SignOptions::default();
        options.allow_key_reference_headers = false;
        let kb = jose_rs::jws::compact::sign_with_jwk_options(
            &holder,
            claims.to_string().as_bytes(),
            &header,
            &options,
        )
        .expect("the KB signs");
        format!("{prefix}~{kb}")
    }
}

// ─── The context ───────────────────────────────────────────────────────────

pub(crate) fn test_context(host: Arc<WalletHost>, http: Arc<ScriptedHttp>) -> FlowContext {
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
            .expect("session service"),
        ),
        Arc::new(|| 0),
    ));
    let peer = wmp_core::peer::PeerBuilder::new(handler)
        .session_store(store)
        .build();
    FlowContext {
        flow_id: "flow-ts12-1".to_owned(),
        flow_type: "oid4vp".to_owned(),
        session: None,
        ports: Arc::new(Ports {
            http,
            clock: Arc::new(FixedClock),
            rng: Arc::new(FakeRng),
            host,
            pdp: Arc::new(TrustedPdp),
            kv: Arc::new(MemKv(Mutex::new(rustc_hash::FxHashMap::default()))),
            telemetry: Arc::new(NoTelemetry),
            consent_check: engine_ports::ConsentCheckMode::Warn,
            registration_policy: engine_ports::RegistrationPolicyMode::Notify,
            require_authorization_response_issuer: false,
            metadata_type: engine_core::oid4vci::types::MetadataType::default(),
            request_encryption: engine_core::oid4vci::encryption::RequestEncryptionPolicy::default(
            ),
            issuance_selection: engine_core::oid4vci::selection::SelectionPolicy::default(),
            notifications: Arc::new(
                engine_core::oid4vci::notification::NotificationContexts::default(),
            ),
        }),
        peer,
        request_context: wmp_core::context::RequestContext::default(),
    }
}

/// Starts the flow and awaits its completion, the way the orchestrator
/// drives it.
pub(crate) async fn start(
    ctx: &FlowContext,
    params: &wmp_core::methods::FlowStartParams,
) -> Result<wmp_core::methods::FlowStartResult, wmp_core::handler::HandlerError> {
    Oid4vpFlow.start_flow(ctx, params).await
}

/// The first recorded submission to the verifier's response URI: the
/// percent-decoded form member `name`.
pub(crate) fn form_member(http: &ScriptedHttp, name: &str) -> String {
    let seen = http.seen.lock().expect("the requests record");
    let body = String::from_utf8_lossy(&seen[0].body).into_owned();
    let prefix = format!("{name}=");
    let raw = body
        .split('&')
        .find(|member| member.starts_with(&prefix))
        .map(|member| member.strip_prefix(&prefix).unwrap_or_default())
        .unwrap_or_default();
    percent_decode(raw)
}

/// Percent-decoding of a form value.
pub(crate) fn percent_decode(value: &str) -> String {
    let mut out = Vec::with_capacity(value.len());
    let mut chars = value.chars();
    while let Some(c) = chars.next() {
        if c != '%' {
            let mut buf = [0u8; 4];
            out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
            continue;
        }
        let hex: String = chars.by_ref().take(2).collect();
        let byte = u8::from_str_radix(&hex, 16).expect("a two-digit percent escape");
        out.push(byte);
    }
    String::from_utf8(out).expect("the decoded value is UTF-8")
}

/// The KB claims of the submitted DCQL `vp_token`: the presentation for
/// the query id `pay`, its last `~` segment decoded — the segment the
/// verifier's `split` takes as the key binding JWT
/// (siros-verifier-core src/sdjwt.rs), read the way its verification does.
pub(crate) fn submitted_kb_claims(http: &ScriptedHttp) -> Value {
    let vp_token = form_member(http, "vp_token");
    let parsed: Value = serde_json::from_str(&vp_token).expect("the DCQL vp_token is JSON");
    let presentation = parsed["pay"][0]
        .as_str()
        .expect("the answer for the pay query");
    let kb = presentation.rsplit('~').next().expect("the KB segment");
    let payload = kb.split('.').nth(1).expect("the KB payload segment");
    let decoded = jose_rs::base64url::decode(payload).expect("the KB payload decodes");
    serde_json::from_slice(&decoded).expect("the KB claims are JSON")
}
