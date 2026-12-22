//! The JS-backed ports: the page's fetch behind the HttpClient port,
//! the wallet's UI callbacks behind the Host port, the PDP callback,
//! the browser clock and entropy, and a JS-optional persistence for
//! the flow stash (the authorization-code resume must survive a
//! same-tab redirect reload).
//!
//! JS futures are single-threaded — `JsFuture` holds an `Rc` — while
//! the port traits demand `Send` futures (the native SDK runs them on
//! a multithreaded executor). Every JS await goes through
//! [`spawn_js`]: the non-Send work runs on the JS event loop
//! via `spawn_local`, and a thread-safe oneshot channel hands the
//! answer back to the engine's executor.

pub(crate) mod channel;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use wasm_bindgen::prelude::*;
use wasm_bindgen::JsCast;

use crate::dispatch::PageClock;
use zeroize::Zeroizing;

use engine_ports::{
    AttestationParams, AttestationResult, ConsentParams, ConsentResult, DpopProofParams,
    DpopProofResult, EvaluationRequest, EvaluationResponse, Host, HostError, HttpClient, HttpError,
    HttpRequest, HttpResponse, KeyValue, KeyValueEntry, KeyValueError, MatchParams, MatchResult,
    Pdp, PdpError, ProofParams, ProofResult, Rng, SeedParams, SeedResult, SignParams, SignResult,
    SigningKeyParams, SigningKeyResult, VpParams, VpResult,
};

/// Spawns a non-Send (JS) future on the JS event loop and hands its
/// answer back over a thread-safe channel. **A sync function, on
/// purpose**: the non-Send future is constructed in the caller's
/// frame, moved into the spawn, and gone before the caller's first
/// await — the caller's generator then holds only the Send receiver
/// across its awaits, which is what the Send-bounded port traits
/// demand. (An async wrapper would hold the JS future in its own
/// generator state and poison the whole chain.)
pub fn spawn_js<T: Send + 'static>(
    future: impl std::future::Future<Output = T> + 'static,
) -> futures::channel::oneshot::Receiver<T> {
    let (sender, receiver) = futures::channel::oneshot::channel();
    wasm_bindgen_futures::spawn_local(async move {
        let _ = sender.send(future.await);
    });
    receiver
}

/// Awaits a spawned JS task's answer.
pub async fn await_js<T: Send + 'static>(
    receiver: futures::channel::oneshot::Receiver<T>,
) -> Result<T, String> {
    receiver
        .await
        .map_err(|_| "the JS task was dropped".to_owned())
}

/// The JS shape of an engine HTTP request — the object the injected
/// fetch function receives.
#[derive(serde::Serialize)]
pub struct JsHttpRequest {
    /// The HTTP method.
    pub method: String,
    /// The URL.
    pub url: String,
    /// The headers, as a flat `[name, value, name, value, ...]` array.
    pub headers: Vec<String>,
    /// The body, as raw bytes.
    pub body: Vec<u8>,
    /// The fetch purpose the engine declared (for the page's
    /// logging and policy): its variant's name, such as
    /// `"RequestObject"`.
    pub purpose: engine_ports::FetchPurpose,
    /// The response size limit the engine declared.
    pub max_response_bytes: u64,
    /// The redirect policy the engine declared: `"none"`, or
    /// `"max:N"` for at most N hops.
    pub redirects: String,
    /// Whether the engine allows plaintext http.
    pub allow_plaintext: bool,
    /// The timeout, in milliseconds.
    pub timeout_ms: u64,
}

/// The JS shape of the fetch answer: `{status, headers, body}`.
#[derive(serde::Deserialize)]
pub struct JsHttpResponse {
    /// The HTTP status.
    pub status: u16,
    /// The response headers, as a flat `[name, value, ...]` array.
    pub headers: Vec<String>,
    /// The body, as raw bytes.
    pub body: Vec<u8>,
}

fn js_error(reason: String) -> HttpError {
    HttpError::Transport(reason)
}

fn host_error(reason: String) -> HostError {
    HostError::Cannot(reason)
}

/// The page's fetch behind the HttpClient port. The JS side owns the
/// network — proxies, credentials and CSP workarounds are the page's.
pub struct JsFetchHttp {
    fetch: js_sys::Function,
}

/// The serializer every value that crosses into JavaScript uses: JSON text, then `JSON.parse`,
/// as [`crate::WasmEngine::request`] answers its results. A map becomes a plain object, which a
/// JS host reads by property (`params.dcql_query.credentials`). A number becomes a JavaScript
/// number (RFC 8259 §6). serde_wasm_bindgen's serializer writes serde_json's arbitrary-precision
/// number as `{"$serde_json::private::Number": "0"}`, and jose-rs turns that feature on in this
/// build.
pub(crate) fn to_js_value<T: serde::Serialize + ?Sized>(value: &T) -> Result<JsValue, String> {
    let text = serde_json::to_string(value).map_err(|err| err.to_string())?;
    js_sys::JSON::parse(&text).map_err(|err| format!("JSON.parse refused the value: {err:?}"))
}

/// The value `value` holds, read through `JSON.stringify` and serde_json: a type that denies
/// unknown fields refuses a member it does not declare. serde_wasm_bindgen's struct reader
/// visits the declared members alone, so it reads an unknown member as absent. A member whose
/// value is `undefined` is absent (ECMA-262 §25.5.2.2).
pub(crate) fn from_js_value<T: serde::de::DeserializeOwned>(value: &JsValue) -> Result<T, String> {
    let text = js_sys::JSON::stringify(value)
        .map_err(|err| format!("JSON.stringify refused the value: {err:?}"))?
        .as_string()
        .ok_or_else(|| "the value has no JSON text".to_owned())?;
    serde_json::from_str(&text).map_err(|err| err.to_string())
}

/// The rejection of a callback for the End-User's decline or cancellation: `{declined: true}`.
/// The engine reads it as [`HostError::Declined`].
#[derive(serde::Serialize, serde::Deserialize)]
pub struct Declined {
    /// `true`.
    pub declined: bool,
}

/// The error of a callback that threw `thrown` or rejected with it: the End-User's decline when
/// it is an object whose `declined` member is `true` ([`Declined`]). Keep a rejected value
/// inside the host because it may contain private input.
fn rejection(thrown: &JsValue, what: &str) -> HostError {
    let declined = thrown.is_object()
        && from_js_value::<Declined>(thrown).is_ok_and(|declined| declined.declined);
    if declined {
        HostError::Declined
    } else {
        host_error(what.into())
    }
}

impl JsFetchHttp {
    /// The port over the page's fetch function:
    /// `fetch(request) -> Promise<{status, headers, body}>`.
    pub fn new(fetch: js_sys::Function) -> Self {
        Self { fetch }
    }
}

#[async_trait::async_trait]
impl HttpClient for JsFetchHttp {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, HttpError> {
        let mut headers = Vec::with_capacity(request.headers.len() * 2);
        for (name, value) in &request.headers {
            headers.push(name.clone());
            headers.push(value.clone());
        }
        let limit = request.max_response_bytes;
        let js_request = JsHttpRequest {
            method: request.method,
            url: request.url,
            headers,
            body: request.body,
            purpose: request.purpose,
            max_response_bytes: request.max_response_bytes as u64,
            redirects: match request.redirects {
                engine_ports::RedirectPolicy::None => "none".to_owned(),
                engine_ports::RedirectPolicy::Max(hops) => format!("max:{hops}"),
            },
            allow_plaintext: request.allow_plaintext,
            timeout_ms: request.timeout_ms,
        };
        let value = to_js_value(&js_request)
            .map_err(|err| js_error(format!("serialize the request: {err}")))?;

        let fetch = self.fetch.clone();
        await_js(spawn_js(async move {
            let promise = fetch
                .call1(&JsValue::NULL, &value)
                .map_err(|_| js_error("the HTTP client refused the request".into()))?;
            let answer = wasm_bindgen_futures::JsFuture::from(js_sys::Promise::from(promise))
                .await
                .map_err(|_| js_error("the HTTP request failed".into()))?;
            let response: JsHttpResponse =
                serde_wasm_bindgen::from_value(answer).map_err(|err| {
                    js_error(format!("the fetch answer is not the engine's shape: {err}"))
                })?;
            if !(200..=599).contains(&response.status) || response.body.len() > limit {
                return Err(HttpError::Refused);
            }
            let (pairs, rest) = response.headers.as_chunks::<2>();
            if !rest.is_empty() {
                return Err(js_error(format!(
                    "the fetch answer's headers hold {} items, where a flat [name, value, ...] \
                     array holds pairs",
                    response.headers.len()
                )));
            }
            let headers = pairs
                .iter()
                .map(|[name, value]| (name.clone(), value.clone()))
                .collect();
            Ok(HttpResponse {
                status: response.status,
                headers,
                body: response.body,
            })
        }))
        .await
        .map_err(js_error)?
    }
}

/// The wallet's UI callbacks behind the Host port. Every callback
/// returns a Promise; the ask's parameters are plain JS objects of
/// the same shape the serde types serialize to.
///
/// The engine asks `match`, `consent`, `txCode`, `openAuthorization`, `vp`, `dpopProof` and
/// `attestation` whether or not the page gave them. The ask of an absent one fails at once with
/// [`HostError::Cannot`], as a callback's rejection does.
pub struct JsHost {
    /// `sign(params) -> Promise<{signature}>`: the key proofs, the client assertion, and the core
    /// path's presentations.
    pub sign: js_sys::Function,
    /// `match(params) -> Promise<{selections}>` retained for host compatibility. The presentation core never calls it.
    pub r#match: Option<js_sys::Function>,
    /// `consent(params) -> Promise<{consented}>` retained for host compatibility. The presentation core never calls it.
    pub consent: Option<js_sys::Function>,
    /// `txCode({flow_id}) -> Promise<string>`: the pre-authorized grant's transaction code.
    pub tx_code: Option<js_sys::Function>,
    /// `openAuthorization({flow_id, url}) -> Promise<void>`: opens `url` in the user's browser.
    /// For an issuance flow, `url` is the authorization-code grant's authorization URL. For a
    /// presentation flow, it is the `redirect_uri` that the Verifier answered. `flow_id` names
    /// the flow.
    pub open_authorization: Option<js_sys::Function>,
    /// `vp(params) -> Promise<{vp_token, refusal?}>` retained for host compatibility. The presentation core never calls it.
    pub vp: Option<js_sys::Function>,
    /// `dpopProof(params) -> Promise<{proof}>`. Without an answer, the engine's DPoP key signs.
    pub dpop_proof: Option<js_sys::Function>,
    /// `attestation(params) -> Promise<{wia, pop}>`: the OAuth client attestation. Without an
    /// answer, the requests go without one.
    pub attestation: Option<js_sys::Function>,
    /// The optional `progress(payload)`, which the engine calls on no flow: each flow's
    /// progress reaches the page through the config's `onNotification`.
    pub progress: Option<js_sys::Function>,
    /// The optional `signingKey(params) -> Promise<{jwk}>`: the public
    /// JWK of the key the engine is about to sign with, for the proof
    /// header's `jwk` / `kid`. Absent, the engine falls back to the
    /// Host default (the proof goes out without key identification).
    pub signing_key: Option<js_sys::Function>,
    /// The optional `responseEncryptionKey(params) ->
    /// Promise<{public_jwk}>` (issue #59): the host generates the
    /// P-256 pair for one credential request's encryption offer and
    /// answers with the PUBLIC JWK, holding the private half. Absent,
    /// the engine falls back to the legacy engine-held ephemeral pair
    /// (this engine IS the client in the browser, so its custody is
    /// client-held in fact).
    pub response_encryption_key: Option<js_sys::Function>,
    /// The optional `decryptCredentialResponse(params) ->
    /// Promise<{response}>` (issue #59): the host opens a JWE-encrypted
    /// credential response with its held private key. Absent, the
    /// legacy engine-held decrypt.
    pub decrypt_credential_response: Option<js_sys::Function>,
    /// The optional `credentialSelection(params) -> Promise<{credential_configuration_ids}>`:
    /// the End-User's choice among the offered configurations under the `user_selects` policy
    /// (the Go engine's `awaiting_selection` and `select_credential`). Absent, a
    /// multi-configuration offer under that policy fails closed.
    pub credential_selection: Option<js_sys::Function>,
    /// The optional `keyAttestation(params) -> Promise<{key_attestation}>`: the Key Attestation
    /// of fresh WSCD keys that an `attestation` key proof sends (OpenID4VCI 1.0 Appendix F.3).
    /// The page draws the keys and obtains the attestation from its wallet provider. Absent, a
    /// flow whose `proof_types` names `attestation` fails at the proof.
    pub key_attestation: Option<js_sys::Function>,
    /// The optional `holderCommitment(params) -> Promise<{psc}>`: the `psc` commitment of the
    /// SIROS `org.siros.holder_commitments` extension, which the page derives for the credential
    /// type and the issuer. Absent, a configuration that advertises it fails.
    pub holder_commitment: Option<js_sys::Function>,
    /// The optional `auxiliaryData(params) -> Promise<{values}>`: the values of the `to_issuer`
    /// Credential Auxiliary Data entries, such as nym_auth's `psc` commitment. Absent, the
    /// wallet sends no optional entry, and a required one fails the configuration.
    pub auxiliary_data: Option<js_sys::Function>,
    /// Optional `receiveIssuance(receipt) -> Promise<void>` for local protected storage.
    pub receive_issuance: Option<js_sys::Function>,
    /// The callbacks required for OpenID4VP, each `(params) -> Promise<answer>`.
    /// An issuance-only page can omit the entire set.
    pub presentation: PresentationCallbacks,
}

/// The page's optional callbacks for the presentation core's asks: the core path's set, given
/// whole or not at all.
#[derive(Default)]
pub struct PresentationCallbacks {
    /// An absent set makes `request_wallet` return [`HostError::Unsupported`].
    pub core: Option<CoreAsks>,
}

/// The user's choices within the current screen.
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewChoice {
    /// Position of the approved plan.
    pub plan: u32,
    /// Positions of the options chosen in each slot.
    pub slots: Vec<Vec<u32>>,
}

/// The core path's asks. The core path asks each of the four once the End-User acts, so a page
/// gives all four or none (design §10.4: a host that answers the core consent answers the rest).
pub struct CoreAsks {
    /// `wallet(params) -> Promise<WalletResult>`: the held credentials and their wording.
    pub wallet: js_sys::Function,
    /// Optional per-operation status provider.
    pub status: Option<StatusAsks>,
    /// `review(screen) -> Promise<ReviewChoice>`: the End-User's consent on siros-consent-ui's
    /// screens.
    pub review: js_sys::Function,
    /// `authentication(params) -> Promise<AuthenticationResult>`: the End-User's
    /// authentication at the strength the presentation needs.
    pub authentication: js_sys::Function,
    /// `act(params) -> Promise<{act}>`: the End-User's act on a held error.
    pub act: js_sys::Function,
    /// The `zkp_req` format's asks; `None` runs a request with a `zkp_req` query on `main`'s
    /// path.
    pub zkp: Option<ZkpAsks>,
}

/// The candidate snapshot is only for planning. Refresh never supplies usable credentials.
pub struct StatusAsks {
    /// A snapshot including pending credentials, or null when none needs checking.
    pub candidates: js_sys::Function,
    /// Refresh matching IDs before the normal wallet read.
    pub refresh: js_sys::Function,
}

/// The `zkp_req` format's asks, given both or neither.
pub struct ZkpAsks {
    /// `seed(credentialId)` loads the 16-byte seed from protected storage.
    pub seed: js_sys::Function,
    /// `prove(job)` hands the worker opaque bytes and returns the answer bytes.
    pub prove: js_sys::Function,
    /// Circuits offered by this specific proof module.
    pub systems: Option<Vec<String>>,
}

impl PresentationCallbacks {
    /// The core path's ask `pick` names, when the page gave the core path's set.
    fn core(&self, pick: fn(&CoreAsks) -> &js_sys::Function) -> Option<&js_sys::Function> {
        self.core.as_ref().map(pick)
    }

    /// The `zkp_req` format's ask `pick` names, when the page gave both.
    fn zkp(&self, pick: fn(&ZkpAsks) -> &js_sys::Function) -> Option<&js_sys::Function> {
        self.core
            .as_ref()
            .and_then(|core| core.zkp.as_ref())
            .map(pick)
    }
}

/// How a callback's answer is read.
#[derive(Clone, Copy)]
enum Reader {
    /// serde_wasm_bindgen, which reads a typed array as bytes: the `main` asks, whose answers
    /// may carry a `Uint8Array`.
    Bindgen,
    /// JSON text ([`from_js_value`]), which refuses a member the answer's type does not declare:
    /// the presentation core's and the `zkp_req` format's asks, whose answers are JSON.
    Json,
}

impl JsHost {
    async fn invoke(function: &js_sys::Function, value: &JsValue) -> Result<JsValue, HostError> {
        let promise = function
            .call1(&JsValue::NULL, value)
            .map_err(|err| rejection(&err, "the callback threw"))?;
        wasm_bindgen_futures::JsFuture::from(js_sys::Promise::from(promise))
            .await
            .map_err(|err| rejection(&err, "the callback failed"))
    }

    /// Keep the witness out of JavaScript strings and the response off the JSON path.
    fn bytes(
        function: Option<&js_sys::Function>,
        input: JsValue,
    ) -> impl std::future::Future<Output = Result<Zeroizing<Vec<u8>>, HostError>> + Send {
        let function = function.cloned();
        let receiver = spawn_js(async move {
            let function = function.ok_or(HostError::Unsupported)?;
            let result = Self::invoke(&function, &input).await.and_then(|value| {
                value
                    .dyn_into::<js_sys::Uint8Array>()
                    .map_err(|_| host_error("expected a Uint8Array".into()))
            });
            // A prover may answer in-place or transfer the job to a worker.
            // Copy before clearing either buffer, even if they alias.
            let clear = |data: &js_sys::Uint8Array| {
                if data.length() > 0 {
                    let _ = data.fill(0, 0, data.length());
                }
            };
            let bytes = result.map(|data| {
                let copy = Zeroizing::new(data.to_vec());
                clear(&data);
                copy
            });
            if let Some(job) = input.dyn_ref::<js_sys::Uint8Array>() {
                clear(job);
            }
            bytes
        });
        async move { await_js(receiver).await.map_err(host_error)? }
    }

    /// Calls a callback with the serialized ask, awaits its Promise
    /// on the JS event loop, and deserializes the answer.
    async fn call<T: serde::de::DeserializeOwned + Send + 'static>(
        function: &js_sys::Function,
        ask: &impl serde::Serialize,
    ) -> Result<T, HostError> {
        Self::call_with(function, ask, Reader::Bindgen).await
    }

    /// Calls a callback as [`JsHost::call`] does, its answer read by `reader`. A callback that
    /// throws `{declined: true}` at once declines, as one that rejects with it.
    async fn call_with<T: serde::de::DeserializeOwned + Send + 'static>(
        function: &js_sys::Function,
        ask: &impl serde::Serialize,
        reader: Reader,
    ) -> Result<T, HostError> {
        let value =
            to_js_value(ask).map_err(|err| host_error(format!("serialize the ask: {err}")))?;
        let function = function.clone();
        await_js(spawn_js(async move {
            let answer = Self::invoke(&function, &value).await?;
            let read = match reader {
                Reader::Bindgen => {
                    serde_wasm_bindgen::from_value(answer).map_err(|err| err.to_string())
                }
                Reader::Json => from_js_value(&answer),
            };
            read.map_err(|err| {
                host_error(format!(
                    "the callback's answer is not the engine's shape: {err}"
                ))
            })
        }))
        .await
        .map_err(host_error)?
    }
}

impl JsHost {
    /// Calls a callback the engine asks whether or not the page gave it. The ask of an absent
    /// one, named `name`, fails at once with [`HostError::Cannot`], as a rejection does.
    async fn given<T: serde::de::DeserializeOwned + Send + 'static>(
        function: Option<&js_sys::Function>,
        name: &str,
        ask: &impl serde::Serialize,
    ) -> Result<T, HostError> {
        match function {
            Some(function) => Self::call(function, ask).await,
            None => Err(host_error(format!(
                "the page did not provide the {name} host callback"
            ))),
        }
    }

    /// Calls an optional callback; an absent one is an unanswered port.
    async fn optional<T: serde::de::DeserializeOwned + Send + 'static>(
        function: Option<&js_sys::Function>,
        ask: &impl serde::Serialize,
    ) -> Result<T, HostError> {
        Self::optional_with(function, ask, Reader::Bindgen).await
    }

    /// Calls an optional callback whose answer is JSON ([`Reader::Json`]).
    async fn optional_json<T: serde::de::DeserializeOwned + Send + 'static>(
        function: Option<&js_sys::Function>,
        ask: &impl serde::Serialize,
    ) -> Result<T, HostError> {
        Self::optional_with(function, ask, Reader::Json).await
    }

    async fn optional_with<T: serde::de::DeserializeOwned + Send + 'static>(
        function: Option<&js_sys::Function>,
        ask: &impl serde::Serialize,
        reader: Reader,
    ) -> Result<T, HostError> {
        match function {
            Some(function) => Self::call_with(function, ask, reader).await,
            None => Err(HostError::Unsupported),
        }
    }
}

#[async_trait::async_trait]
impl Host for JsHost {
    fn receives_issuance(&self) -> bool {
        self.receive_issuance.is_some()
    }

    async fn receive_issuance(
        &self,
        receipt: engine_ports::IssuanceReceipt,
    ) -> Result<(), HostError> {
        Self::optional(self.receive_issuance.as_ref(), &receipt).await
    }

    async fn request_sign(&self, params: SignParams) -> Result<SignResult, HostError> {
        Self::call(&self.sign, &params).await
    }

    async fn request_signing_key(
        &self,
        params: SigningKeyParams,
    ) -> Result<SigningKeyResult, HostError> {
        // A page without the callback exposes no signing key.
        match &self.signing_key {
            Some(signing_key) => Self::call(signing_key, &params).await,
            None => Err(HostError::Unsupported),
        }
    }

    async fn request_response_encryption_key(
        &self,
        params: engine_ports::ResponseEncryptionKeyParams,
    ) -> Result<engine_ports::ResponseEncryptionKeyResult, HostError> {
        // Issue #59: absent callback → the Host default (the legacy
        // engine-held ephemeral pair) — negotiate_with_host's fallback.
        match &self.response_encryption_key {
            Some(ask) => Self::call(ask, &params).await,
            None => Err(HostError::Cannot(
                "the page did not provide the responseEncryptionKey host callback".to_owned(),
            )),
        }
    }

    async fn request_decrypt_credential_response(
        &self,
        params: engine_ports::DecryptCredentialResponseParams,
    ) -> Result<engine_ports::DecryptCredentialResponseResult, HostError> {
        match &self.decrypt_credential_response {
            Some(ask) => Self::call(ask, &params).await,
            None => Err(HostError::Cannot(
                "the page did not provide the decryptCredentialResponse host callback".to_owned(),
            )),
        }
    }

    async fn request_match(&self, params: MatchParams) -> Result<MatchResult, HostError> {
        Self::given(self.r#match.as_ref(), "match", &params).await
    }

    async fn request_consent(&self, params: ConsentParams) -> Result<ConsentResult, HostError> {
        Self::given(self.consent.as_ref(), "consent", &params).await
    }

    async fn request_tx_code(&self, flow_id: &str) -> Result<String, HostError> {
        let ask = FlowAsk {
            flow_id: flow_id.to_owned(),
        };
        Self::given(self.tx_code.as_ref(), "txCode", &ask).await
    }

    async fn open_authorization(&self, flow_id: &str, url: &str) -> Result<(), HostError> {
        let ask = AuthorizationAsk {
            flow_id: flow_id.to_owned(),
            url: url.to_owned(),
        };
        Self::given(self.open_authorization.as_ref(), "openAuthorization", &ask).await
    }

    async fn request_vp(&self, params: VpParams) -> Result<VpResult, HostError> {
        Self::given(self.vp.as_ref(), "vp", &params).await
    }

    async fn request_dpop_proof(
        &self,
        params: DpopProofParams,
    ) -> Result<DpopProofResult, HostError> {
        Self::given(self.dpop_proof.as_ref(), "dpopProof", &params).await
    }

    async fn request_attestation(
        &self,
        params: AttestationParams,
    ) -> Result<AttestationResult, HostError> {
        Self::given(self.attestation.as_ref(), "attestation", &params).await
    }

    async fn request_holder_commitment(
        &self,
        params: engine_ports::HolderCommitmentParams,
    ) -> Result<engine_ports::HolderCommitmentResult, HostError> {
        Self::optional(self.holder_commitment.as_ref(), &params).await
    }

    async fn request_auxiliary_data(
        &self,
        params: engine_ports::AuxiliaryDataParams,
    ) -> Result<engine_ports::AuxiliaryDataResult, HostError> {
        Self::optional(self.auxiliary_data.as_ref(), &params).await
    }

    async fn request_key_attestation(
        &self,
        params: engine_ports::KeyAttestationParams,
    ) -> Result<engine_ports::KeyAttestationResult, HostError> {
        Self::optional(self.key_attestation.as_ref(), &params).await
    }

    async fn request_credential_selection(
        &self,
        params: engine_ports::CredentialSelectionParams,
    ) -> Result<engine_ports::CredentialSelectionResult, HostError> {
        Self::optional(self.credential_selection.as_ref(), &params).await
    }

    async fn request_wallet(
        &self,
        params: engine_ports::WalletParams,
    ) -> Result<engine_ports::WalletResult, HostError> {
        Self::optional_json(self.presentation.core(|asks| &asks.wallet), &params).await
    }

    async fn status_candidates(
        &self,
        params: engine_ports::WalletParams,
    ) -> Result<Option<engine_ports::WalletResult>, HostError> {
        match self
            .presentation
            .core
            .as_ref()
            .and_then(|asks| asks.status.as_ref())
        {
            Some(status) => Self::optional_json(Some(&status.candidates), &params).await,
            None => Ok(None),
        }
    }

    async fn refresh_status(&self, credential_ids: Vec<String>) -> Result<(), HostError> {
        let callback = self
            .presentation
            .core
            .as_ref()
            .and_then(|asks| asks.status.as_ref())
            .map(|status| &status.refresh);
        Self::optional(callback, &credential_ids).await
    }

    async fn request_core_consent(
        &self,
        params: engine_ports::CoreConsentParams,
    ) -> Result<engine_ports::CoreConsentResult, HostError> {
        let (screen, mapping) = params.into_review()?;
        let choice: ReviewChoice =
            Self::optional_json(self.presentation.core(|asks| &asks.review), &screen).await?;
        mapping.select(choice.plan, &choice.slots)
    }

    async fn request_authentication(
        &self,
        params: engine_ports::AuthenticationParams,
    ) -> Result<engine_ports::AuthenticationResult, HostError> {
        Self::optional_json(self.presentation.core(|asks| &asks.authentication), &params).await
    }

    async fn request_act(
        &self,
        params: engine_ports::ActParams,
    ) -> Result<engine_ports::ActResult, HostError> {
        Self::optional_json(self.presentation.core(|asks| &asks.act), &params).await
    }

    /// Whether the page gave both `seed` and `prove`, beside the core path's set.
    fn proves(&self) -> bool {
        self.presentation.zkp(|asks| &asks.seed).is_some()
    }

    fn proof_systems(&self) -> Option<&[String]> {
        self.presentation
            .core
            .as_ref()?
            .zkp
            .as_ref()?
            .systems
            .as_deref()
    }

    async fn request_seed(&self, params: SeedParams) -> Result<SeedResult, HostError> {
        let seed = Self::bytes(
            self.presentation.zkp(|asks| &asks.seed),
            params.credential_id.into(),
        )
        .await?;
        Ok(SeedResult {
            secret_seed: URL_SAFE_NO_PAD.encode(seed),
        })
    }

    async fn request_proof(&self, params: ProofParams) -> Result<ProofResult, HostError> {
        let job = Zeroizing::new(
            URL_SAFE_NO_PAD
                .decode(params.job)
                .map_err(|_| host_error("invalid proof job".into()))?,
        );
        let answer = Self::bytes(
            self.presentation.zkp(|asks| &asks.prove),
            js_sys::Uint8Array::from(job.as_slice()).into(),
        )
        .await?;
        Ok(ProofResult {
            answer: URL_SAFE_NO_PAD.encode(answer),
        })
    }

    fn progress(&self, flow_id: &str, step: &str, detail: Option<String>) {
        if let Some(progress) = &self.progress {
            let payload = serde_json::json!({ "flow_id": flow_id, "step": step, "detail": detail });
            if let Ok(value) = to_js_value(&payload) {
                let _ = progress.call1(&JsValue::NULL, &value);
            }
        }
    }
}

/// The PDP behind the page's callbacks: `evaluate(request) -> Promise<{trusted, decision?}>`,
/// and the optional `resolve(request) -> Promise<{metadata}>`. The page's trust proxy answers
/// both: `/v1/evaluate`, and `/v1/resolve` with the DID document it resolved.
pub struct JsPdp {
    evaluate: js_sys::Function,
    resolve: Option<js_sys::Function>,
}

impl JsPdp {
    /// The PDP over the page's `evaluate` callback and its optional `resolve` callback.
    pub fn new(evaluate: js_sys::Function, resolve: Option<js_sys::Function>) -> Self {
        Self { evaluate, resolve }
    }
}

/// The page's resolution: the resolved document, as `/v1/resolve` states it under
/// `context.trust_metadata`.
#[derive(serde::Serialize, serde::Deserialize)]
pub struct Resolution {
    /// The resolved document, a JSON value.
    pub metadata: serde_json::Value,
}

/// The ask of a callback that names its flow alone: `txCode`.
#[derive(serde::Serialize, serde::Deserialize)]
pub struct FlowAsk {
    /// The flow.
    pub flow_id: String,
}

/// The ask of `openAuthorization`: the authorization URL the host opens.
#[derive(serde::Serialize, serde::Deserialize)]
pub struct AuthorizationAsk {
    /// The flow.
    pub flow_id: String,
    /// The URL.
    pub url: String,
}

/// Calls a PDP callback with the serialized request and deserializes its answer.
async fn ask_pdp<T: serde::de::DeserializeOwned + Send + 'static>(
    callback: &js_sys::Function,
    request: &impl serde::Serialize,
) -> Result<T, PdpError> {
    let value = to_js_value(request)
        .map_err(|err| PdpError::Error(format!("serialize the PDP request: {err}")))?;
    let callback = callback.clone();
    await_js(spawn_js(async move {
        let promise = callback
            .call1(&JsValue::NULL, &value)
            .map_err(|err| PdpError::Error(format!("the PDP callback refused: {err:?}")))?;
        let answer = wasm_bindgen_futures::JsFuture::from(js_sys::Promise::from(promise))
            .await
            .map_err(|err| PdpError::Error(format!("the PDP callback failed: {err:?}")))?;
        serde_wasm_bindgen::from_value(answer)
            .map_err(|err| PdpError::Error(format!("the PDP answer is malformed: {err}")))
    }))
    .await
    .map_err(PdpError::Error)?
}

#[async_trait::async_trait]
impl Pdp for JsPdp {
    async fn evaluate(&self, request: EvaluationRequest) -> Result<EvaluationResponse, PdpError> {
        ask_pdp(&self.evaluate, &request).await
    }

    /// The DID resolution of a DID-identified Verifier (design §10.4, the trust questions:
    /// `Resolve` goes to `Pdp::resolve`). A page without the callback answers
    /// [`PdpError::NotImplemented`], and both paths refuse the request (#332).
    async fn resolve(
        &self,
        request: engine_ports::ResolveRequest,
    ) -> Result<engine_ports::ResolveResponse, PdpError> {
        let Some(resolve) = &self.resolve else {
            return Err(PdpError::NotImplemented);
        };
        let resolution: Resolution = ask_pdp(resolve, &request).await?;
        let metadata = serde_json::to_vec(&resolution.metadata)
            .map_err(|err| PdpError::Error(format!("the resolved document: {err}")))?;
        Ok(engine_ports::ResolveResponse {
            metadata,
            trust_info: None,
        })
    }
}

/// The browser entropy: `crypto.getRandomValues`, through the global
/// this (browsers and Node both).
pub struct JsRng;

impl Rng for JsRng {
    fn fill(&self, buf: &mut [u8]) -> bool {
        let crypto = js_sys::Reflect::get(&js_sys::global(), &"crypto".into());
        let Ok(crypto) = crypto else {
            return false;
        };
        if crypto.is_undefined() {
            return false;
        }
        let get_random_values = js_sys::Reflect::get(&crypto, &"getRandomValues".into()).ok();
        let Some(get_random_values) =
            get_random_values.and_then(|f| f.dyn_into::<js_sys::Function>().ok())
        else {
            return false;
        };
        let array = js_sys::Uint8Array::new_with_length(buf.len() as u32);
        // The receiver is the crypto object: getRandomValues is a
        // prototype method, and Node's webcrypto refuses a NULL this
        // ("Illegal invocation").
        let filled = get_random_values
            .call1(&crypto, &array)
            .map(|value| value.is_object());
        if filled.unwrap_or(false) {
            array.copy_to(buf);
            true
        } else {
            false
        }
    }
}

/// The browser clock: `Date.now`.
pub struct JsClock;

#[async_trait::async_trait]
impl engine_ports::Clock for JsClock {
    fn now_unix(&self) -> i64 {
        (js_sys::Date::now() / 1000.0) as i64
    }

    async fn sleep(&self, duration_ms: u64) {
        // A real sleep on the JS event loop.
        let mut resolve_later = move |resolve: js_sys::Function, _: js_sys::Function| {
            web_stub_set_timeout(&resolve, duration_ms);
        };
        let promise = js_sys::Promise::new(&mut resolve_later);
        let _ = await_js(spawn_js(wasm_bindgen_futures::JsFuture::from(promise))).await;
    }
}

/// The engine's clock when the page gives `now`: the time the latest request read from it
/// ([`PageClock::now`]). The flows then read the page's clock, as the WMP sessions do. A sleep runs
/// on the JS event loop, as [`JsClock`]'s does.
pub struct PageNow {
    clock: PageClock,
}

impl PageNow {
    /// The engine's clock over the page's.
    pub fn new(clock: PageClock) -> Self {
        Self { clock }
    }
}

#[async_trait::async_trait]
impl engine_ports::Clock for PageNow {
    fn now_unix(&self) -> i64 {
        self.clock.now()
    }

    async fn sleep(&self, duration_ms: u64) {
        engine_ports::Clock::sleep(&JsClock, duration_ms).await;
    }
}

/// The setTimeout dance without pulling in all of web-sys: the global
/// setTimeout, available in every browser and Node.
fn web_stub_set_timeout(resolve: &js_sys::Function, duration_ms: u64) {
    let global = js_sys::global();
    let set_timeout = js_sys::Reflect::get(&global, &"setTimeout".into());
    if let Ok(set_timeout) = set_timeout {
        if let Ok(set_timeout) = set_timeout.dyn_into::<js_sys::Function>() {
            let _ = set_timeout.call2(
                &JsValue::NULL,
                resolve,
                &JsValue::from_f64(duration_ms as f64),
            );
        }
    }
}

/// The flow stash: the authorization-code resume and the session records. They survive a page
/// reload when the page persists them through its `kv` callbacks.
pub enum JsKeyValue {
    /// The page's three callbacks: `get(key) -> Promise<string?>`, `put(key, value, ttlSecs)` and
    /// `del(key)`. `ttlSecs` is the entry's time to live in seconds, `undefined` for none: the
    /// page drops the entry once it passes.
    Page {
        #[allow(missing_docs)]
        get: js_sys::Function,
        #[allow(missing_docs)]
        put: js_sys::Function,
        #[allow(missing_docs)]
        del: js_sys::Function,
    },
    /// The engine's memory, for a page that gives no `kv`.
    Memory(engine_core::memory::InMemoryKv<dyn engine_ports::Clock>),
}

impl JsKeyValue {
    /// The stash in the engine's memory.
    #[must_use]
    pub fn memory() -> Self {
        Self::with_clock(std::sync::Arc::new(JsClock))
    }

    /// The same clock as the flow that owns this stash.
    pub fn with_clock(clock: std::sync::Arc<dyn engine_ports::Clock>) -> Self {
        Self::Memory(engine_core::memory::InMemoryKv::new(clock))
    }
}

/// A page `kv` callback's failure: `what` and the thrown or rejected value.
fn kv_error(what: &str, thrown: &JsValue) -> KeyValueError {
    KeyValueError(format!("the page's kv {what}: {thrown:?}"))
}

/// Calls the page's `kv` callback `callback` with `args` and awaits its Promise: the answer, or
/// the callback's failure.
async fn kv_call(
    what: &'static str,
    callback: &js_sys::Function,
    args: js_sys::Array,
) -> Result<JsValue, KeyValueError> {
    let callback = callback.clone();
    await_js(spawn_js(async move {
        let promise = callback
            .apply(&JsValue::NULL, &args)
            .map_err(|err| kv_error(what, &err))?;
        wasm_bindgen_futures::JsFuture::from(js_sys::Promise::from(promise))
            .await
            .map_err(|err| kv_error(what, &err))
    }))
    .await
    .map_err(KeyValueError)?
}

#[async_trait::async_trait]
impl KeyValue for JsKeyValue {
    /// `get(key)`: the stored string, or `null` or `undefined` for none. Any other answer, a
    /// throw or a rejection fails the read.
    async fn get(&self, key: &str) -> Result<Option<KeyValueEntry>, KeyValueError> {
        let get = match self {
            Self::Page { get, .. } => get,
            Self::Memory(memory) => return memory.get(key).await,
        };
        let answer = kv_call("get", get, js_sys::Array::of1(&JsValue::from_str(key))).await?;
        if answer.is_null() || answer.is_undefined() {
            return Ok(None);
        }
        let stored = answer
            .as_string()
            .ok_or_else(|| kv_error("get answered no string", &answer))?;
        Ok(Some(KeyValueEntry {
            value: stored.into_bytes(),
            ttl_secs: None,
        }))
    }

    /// `put(key, value, ttlSecs)`: the value is UTF-8 text, as `get` answers it.
    async fn put(&self, key: &str, entry: KeyValueEntry) -> Result<(), KeyValueError> {
        let put = match self {
            Self::Page { put, .. } => put,
            Self::Memory(memory) => return memory.put(key, entry).await,
        };
        let value = String::from_utf8(entry.value)
            .map_err(|err| KeyValueError(format!("the entry of {key} is no UTF-8: {err}")))?;
        let ttl = match entry.ttl_secs {
            Some(seconds) => JsValue::from_f64(seconds as f64),
            None => JsValue::UNDEFINED,
        };
        let args = js_sys::Array::of3(&JsValue::from_str(key), &JsValue::from_str(&value), &ttl);
        kv_call("put", put, args).await.map(drop)
    }

    async fn delete(&self, key: &str) -> Result<(), KeyValueError> {
        let del = match self {
            Self::Page { del, .. } => del,
            Self::Memory(memory) => return memory.delete(key).await,
        };
        kv_call("del", del, js_sys::Array::of1(&JsValue::from_str(key)))
            .await
            .map(drop)
    }
}

/// The no-op telemetry: the page observes the flows through the
/// config's `onNotification`.
pub struct NoTelemetry;

impl engine_ports::Telemetry for NoTelemetry {
    fn event(&self, _event: engine_ports::TelemetryEvent) {}
}
