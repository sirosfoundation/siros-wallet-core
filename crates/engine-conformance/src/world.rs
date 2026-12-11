//! The scripted world: the ports the engine runs against during one
//! vector — the HTTP the engine sends asserted and answered by the
//! `http_out` steps, the sub-flows it asks the host for by the
//! `host_ask` steps, the PDP and the wallet from `setup`, the fixed
//! clock and the seeded entropy, and the in-memory persistence. The
//! presentation core's asks script as the `host_ask` kinds
//! `core_consent`, `authentication` and `act`.
//!
//! The steps are consumed in script order: the engine's next HTTP
//! request must match the next expected `http_out` (or the vector
//! fails with the difference), and likewise for the host asks. A
//! `must_refuse` / `no_ask` step fails the vector the moment the engine
//! makes the request it forbids.

use std::sync::{Arc, Mutex, MutexGuard, OnceLock};

use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::matchers::{match_url, matches, parse_form, Bindings};
use crate::script::{HttpOut, Step};

/// The run state one vector's world carries.
pub struct World {
    /// The script steps, in order, each with its consumed flag.
    steps: Mutex<Vec<(Step, bool)>>,
    /// The wildcard bindings.
    bindings: Mutex<Bindings>,
    /// The first failure, when there is one: the vector id-less
    /// reason text.
    failure: OnceLock<String>,
    /// The setup the vector declared.
    setup: Value,
    /// The fixed time.
    now_unix: i64,
}

impl World {
    /// Builds the world for one script, with the setup's fixed time.
    pub fn new(script: Vec<Step>, setup: Value, now_unix: i64) -> Arc<Self> {
        Arc::new(Self {
            steps: Mutex::new(script.into_iter().map(|step| (step, false)).collect()),
            bindings: Mutex::new(Bindings::default()),
            failure: OnceLock::new(),
            setup,
            now_unix,
        })
    }

    /// The fixed time from `setup.time`.
    pub fn now_unix(&self) -> i64 {
        self.now_unix
    }

    /// The setup document.
    pub fn setup(&self) -> &Value {
        &self.setup
    }

    /// Records the first failure; later failures keep the first (a
    /// vector is triaged, never retried into green).
    pub fn fail(&self, reason: String) {
        self.failure.get_or_init(|| reason);
    }

    /// The first failure, when there is one.
    pub fn failure(&self) -> Option<String> {
        self.failure.get().cloned()
    }

    /// Runs `f` over the bindings, for the runner's later steps.
    ///
    /// # Errors
    ///
    /// The bindings lock is poisoned.
    pub fn with_bindings<R>(&self, f: impl FnOnce(&mut Bindings) -> R) -> Result<R, String> {
        let mut bindings = lock(&self.bindings, "bindings")?;
        Ok(f(&mut bindings))
    }

    /// Marks the step at script index consumed.
    ///
    /// # Errors
    ///
    /// The steps lock is poisoned, or the script holds no step at `index`.
    pub fn consume(&self, index: usize) -> Result<(), String> {
        let mut steps = lock(&self.steps, "steps")?;
        mark_consumed(&mut steps, index)
    }

    /// Whether every `http_out` and `host_ask` step before the given
    /// script index was consumed — the runner's check before it
    /// advances past a `wmp_in`/`wmp_out` step (a step that expects an
    /// event and does not see it before the next `wmp_in` fails).
    pub fn assert_interleaved_consumed(&self, before: usize) -> Result<(), String> {
        let steps = lock(&self.steps, "steps")?;
        for (index, (step, consumed)) in steps.iter().enumerate() {
            if index >= before {
                return Ok(());
            }
            match step {
                Step::HttpOut { http_out } => {
                    // A must_refuse step is satisfied by absence: the
                    // engine never making the forbidden request IS the
                    // expectation (a violation failed the run the
                    // moment it happened).
                    if !consumed && !http_out.expect.must_refuse {
                        return Err(format!(
                            "step {index} was not satisfied before the next wmp step: the engine \
                                 never made the request it expects"
                        ));
                    }
                }
                Step::HostAsk { host_ask } if !consumed && !host_ask.expect.no_ask => {
                    return Err(format!(
                        "step {index} was not satisfied before the next wmp step: the engine \
                                 never made the ask it expects"
                    ));
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// Every step consumed at the end of the script. A `no_ask` or
    /// `must_refuse` step counts as satisfied when it was never
    /// violated (a violation failed the run the moment it happened).
    pub fn assert_all_consumed(&self) -> Result<(), String> {
        let steps = lock(&self.steps, "steps")?;
        for (index, (step, consumed)) in steps.iter().enumerate() {
            match step {
                Step::HttpOut { http_out } => {
                    // A must_refuse step is satisfied by absence: the
                    // engine never making the forbidden request IS the
                    // expectation (a violation failed the run the
                    // moment it happened).
                    if !consumed && !http_out.expect.must_refuse {
                        return Err(format!("step {index} was never satisfied"));
                    }
                }
                Step::HostAsk { host_ask } => {
                    if !consumed && !host_ask.expect.no_ask {
                        return Err(format!("step {index} was never satisfied"));
                    }
                }
                Step::WmpOut { .. } => {
                    if !consumed {
                        return Err(format!("step {index} was never satisfied"));
                    }
                }
                Step::WmpIn { .. } => {}
            }
        }
        Ok(())
    }

    /// The engine's HTTP request: matched against the next expected
    /// `http_out` step, answered by its reply. `Err` is the refusal an
    /// exhausted or failing world gives the engine.
    pub fn http_request(
        &self,
        request: &engine_ports::HttpRequest,
    ) -> Result<engine_ports::HttpResponse, engine_ports::HttpError> {
        let mismatch = self.match_http(request);
        match mismatch {
            Ok(reply) => Ok(reply),
            Err(reason) => {
                self.fail(reason.clone());
                // The refusal carries the reason: the engine's flow
                // error then names what actually mismatched.
                Err(engine_ports::HttpError::Transport(reason))
            }
        }
    }

    fn match_http(
        &self,
        request: &engine_ports::HttpRequest,
    ) -> Result<engine_ports::HttpResponse, String> {
        let mut steps = lock(&self.steps, "steps")?;
        let mut bindings = lock(&self.bindings, "bindings")?;

        // The first unconsumed http_out step, in script order.
        let candidate = steps
            .iter()
            .position(|(step, consumed)| matches!(step, Step::HttpOut { .. }) && !consumed);

        let Some(index) = candidate else {
            return Err(format!(
                "unexpected HTTP request {} {} (no pending http_out step)",
                request.method, request.url
            ));
        };
        let Some(step) = steps.get(index) else {
            return Err("internal: the step index is out of range".to_owned());
        };
        let Step::HttpOut { http_out } = step.0.clone() else {
            return Err("internal: the step index is not an http_out".to_owned());
        };
        let consumed_index = index;

        // must_refuse: the engine made a request the vector forbids.
        if http_out.expect.must_refuse {
            return Err(format!(
                "the engine made a forbidden request: {} {}",
                request.method, request.url
            ));
        }

        // The expectation.
        if http_out.expect.method != request.method {
            return Err(format!(
                "http_out step {consumed_index}: expected method {}, found {}",
                http_out.expect.method, request.method
            ));
        }
        if let Err(mismatch) = match_url(&http_out.expect.url, &request.url, &mut bindings, "url") {
            return Err(format!("http_out step {consumed_index}: {mismatch}"));
        }
        if http_out.expect.purpose != format!("{:?}", request.purpose) {
            return Err(format!(
                "http_out step {consumed_index}: expected purpose {}, found {:?}",
                http_out.expect.purpose, request.purpose
            ));
        }
        if let Some(expected_bytes) = http_out.expect.max_response_bytes {
            let declared = i64::try_from(request.max_response_bytes).map_err(|_| {
                format!(
                    "http_out step {consumed_index}: the declared max_response_bytes {} \
                     exceeds a vector's integer",
                    request.max_response_bytes
                )
            })?;
            if expected_bytes != declared {
                return Err(format!(
                    "http_out step {consumed_index}: expected max_response_bytes \
                     {expected_bytes}, found {}",
                    request.max_response_bytes
                ));
            }
        }
        if let Some(expected_redirects) = &http_out.expect.redirects {
            let actual = format!("{:?}", request.redirects);
            if actual != *expected_redirects {
                return Err(format!(
                    "http_out step {consumed_index}: expected redirects \
                     {expected_redirects}, found {actual}"
                ));
            }
        }
        if let Some(headers) = &http_out.expect.headers {
            let Some(expected) = headers.as_object() else {
                return Err(format!(
                    "http_out step {consumed_index}: headers is {headers}, no object of header names"
                ));
            };
            // The request's value of each expected header. An absent header stays absent, so
            // the expectation fails on it, a `*` expectation too.
            let object: serde_json::Map<String, Value> = expected
                .keys()
                .filter_map(|name| {
                    request
                        .headers
                        .iter()
                        .find(|(n, _)| n.eq_ignore_ascii_case(name))
                        .map(|(_, v)| (name.clone(), Value::String(v.clone())))
                })
                .collect();
            let actual_headers = Value::Object(object);
            if let Err(mismatch) = matches(headers, &actual_headers, &mut bindings) {
                return Err(format!("http_out step {consumed_index}: {mismatch}"));
            }
        }
        if let Some(form) = &http_out.expect.form {
            let actual = parse_form(&request.body);
            if let Err(mismatch) = matches(form, &actual, &mut bindings) {
                return Err(format!(
                    "http_out step {consumed_index}: {mismatch} — the body was {:?}",
                    String::from_utf8_lossy(&request.body)
                ));
            }
        }
        // A request the engine encrypted to the issuer opens under the vector's key first.
        let body = match &http_out.expect.jwe_key {
            Some(key) => opened(key, &request.body)
                .map_err(|reason| format!("http_out step {consumed_index}: {reason}"))?,
            None => request.body.clone(),
        };
        if let Some(expected_json) = &http_out.expect.json {
            let actual: Value = serde_json::from_slice(&body).map_err(|err| {
                format!("http_out step {consumed_index}: json needs a JSON body: {err}")
            })?;
            if let Err(mismatch) = matches(expected_json, &actual, &mut bindings) {
                return Err(format!("http_out step {consumed_index}: {mismatch}"));
            }
        }
        // The members the request must leave out: each pointer resolves to nothing in a JSON
        // body (the runner contract's `json_absent`).
        if let Some(absent) = &http_out.expect.json_absent {
            let actual: Value = serde_json::from_slice(&body).map_err(|err| {
                format!("http_out step {consumed_index}: json_absent needs a JSON body: {err}")
            })?;
            if let Some((pointer, present)) = absent
                .iter()
                .find_map(|pointer| actual.pointer(pointer).map(|present| (pointer, present)))
            {
                return Err(format!(
                    "http_out step {consumed_index}: {pointer} must be absent, found {present}"
                ));
            }
        }

        // The answer, then the step consumed. The request's JSON body
        // feeds the encrypt-to-offer reply form.
        let reply = reply(&http_out, &body)
            .map_err(|reason| format!("http_out step {consumed_index}: {reason}"))?;
        mark_consumed(&mut steps, consumed_index)?;
        Ok(reply)
    }

    /// The engine's host ask: matched against the next expected
    /// `host_ask` step, answered by its answer value. `None` is the
    /// best-effort refusal: no step of the kind is pending, or the step
    /// carries no answer value. The flow then proceeds without, exactly
    /// as a host without the capability does (the Go rule). A pending
    /// `no_ask` step of the kind fails the vector instead.
    pub fn host_ask(&self, kind: &str, ask: Value) -> Result<Option<Value>, String> {
        let mut steps = lock(&self.steps, "steps")?;
        let mut bindings = lock(&self.bindings, "bindings")?;

        let candidate = steps.iter().position(|(step, consumed)| {
            matches!(step, Step::HostAsk { host_ask } if !consumed
                && host_ask.expect.kind == kind)
        });

        let Some(index) = candidate else {
            // A pending no_ask step of this kind: the violation.
            if steps.iter().any(|(step, consumed)| {
                matches!(step, Step::HostAsk { host_ask } if !consumed
                    && host_ask.expect.kind == kind
                    && host_ask.expect.no_ask)
            }) {
                return Err(format!("the engine made a forbidden host ask: {kind}"));
            }
            // No pending step, no prohibition: the best-effort refusal.
            return Ok(None);
        };
        let Some(step) = steps.get(index) else {
            return Err("internal: the step index is out of range".to_owned());
        };
        let Step::HostAsk { host_ask } = step.0.clone() else {
            return Err("internal: the step index is not a host_ask".to_owned());
        };

        // A kind mismatch: the ask the engine made is not the ask the
        // vector expected next.
        if host_ask.expect.kind != kind {
            return Err(format!(
                "host_ask step {index}: expected kind {}, the engine asked {kind}",
                host_ask.expect.kind
            ));
        }
        // no_ask: the engine asked what the vector forbids.
        if host_ask.expect.no_ask {
            return Err(format!("the engine made a forbidden host ask: {kind}"));
        }
        // The inputs.
        if let Some(inputs) = &host_ask.expect.inputs {
            if let Err(mismatch) = matches(inputs, &ask, &mut bindings) {
                return Err(format!("host_ask step {index}: {mismatch}"));
            }
        }

        mark_consumed(&mut steps, index)?;
        // A step without an answer value is the host's refusal.
        Ok(host_ask.answer.and_then(|answer| answer.value))
    }
}

/// The guard of a world lock. A poisoned lock fails the vector: a step
/// panicked while it held the lock, so the state it guards is unknown.
fn lock<'m, T>(mutex: &'m Mutex<T>, what: &str) -> Result<MutexGuard<'m, T>, String> {
    mutex
        .lock()
        .map_err(|_| format!("the world's {what} lock is poisoned by a panic"))
}

/// Marks the step at script index consumed.
fn mark_consumed(steps: &mut [(Step, bool)], index: usize) -> Result<(), String> {
    let state = steps
        .get_mut(index)
        .ok_or_else(|| format!("internal: the script holds no step {index}"))?;
    state.1 = true;
    Ok(())
}

/// The plaintext of a request body the engine encrypted to the issuer: a compact JWE that the
/// issuer's private JWK `key` opens (OpenID4VCI 1.0 §8.2).
///
/// # Errors
///
/// The reason: `key` is no JWK, or the body is no compact JWE that opens under it.
fn opened(key: &Value, body: &[u8]) -> Result<Vec<u8>, String> {
    let jwk = serde_json::from_value::<jose_rs::jwk::Jwk>(key.clone())
        .map_err(|err| format!("jwe_key is no JWK: {err}"))?;
    let text = std::str::from_utf8(body)
        .map_err(|err| format!("the request body is no compact JWE: {err}"))?;
    jose_rs::jwe::compact::decrypt_with_jwk(&jwk, text)
        .map_err(|err| format!("the request body does not open under jwe_key: {err}"))
}

/// The response a matched `http_out` step answers with: its status, its
/// content type and scripted headers, and its body.
///
/// # Errors
///
/// The reason: the status is no HTTP status, a scripted header is no
/// string, or the body does not build ([`reply_body`]).
fn reply(http_out: &HttpOut, request_body: &[u8]) -> Result<engine_ports::HttpResponse, String> {
    // RFC 9110 §15: "Values outside the range 100..599 are invalid."
    let status = u16::try_from(http_out.reply.status)
        .ok()
        .filter(|status| (100..=599).contains(status))
        .ok_or_else(|| format!("reply.status {} is no HTTP status", http_out.reply.status))?;
    let mut headers = Vec::new();
    if let Some(content_type) = &http_out.reply.content_type {
        headers.push(("content-type".to_owned(), content_type.clone()));
    }
    // The scripted response headers — e.g. the `DPoP-Nonce` of a
    // use_dpop_nonce demand (RFC 9449 §8): the engine captures
    // them for the retried proof.
    if let Some(scripted) = &http_out.reply.headers {
        for (name, value) in scripted {
            let Some(text) = value.as_str() else {
                return Err(format!("reply.headers.{name} is {value}, no string"));
            };
            headers.push((name.clone(), text.to_owned()));
        }
    }
    Ok(engine_ports::HttpResponse {
        status,
        headers,
        body: reply_body(http_out, request_body)?,
    })
}

/// The reply body: none when the step names none, a string as raw bytes,
/// a plain JSON value as its serialization, and the **encrypt-to-offer**
/// form as a JWE the engine can actually decrypt. The offer's JWK comes
/// from the request the step just matched, so an encrypted answer cannot
/// be pre-baked:
///
/// ```json
/// "body": {"encrypt_to_offer": true, "plaintext": {"credential": "..."}}
/// ```
///
/// The alg, the enc and the JWK are the request's
/// `credential_response_encryption` members.
///
/// # Errors
///
/// The reason: `encrypt_to_offer` is not `true`, the form carries no
/// `plaintext`, the request offers no complete key, or the encryption
/// fails.
fn reply_body(http_out: &HttpOut, request_body: &[u8]) -> Result<Vec<u8>, String> {
    let Some(value) = &http_out.reply.body else {
        return Ok(Vec::new());
    };
    if let Some(form) = value.get("encrypt_to_offer") {
        if form != &Value::Bool(true) {
            return Err(format!(
                "reply.body.encrypt_to_offer is {form}, and the form takes true"
            ));
        }
        let plaintext = value
            .get("plaintext")
            .ok_or_else(|| "reply.body names encrypt_to_offer without a plaintext".to_owned())?;
        let request: Value = serde_json::from_slice(request_body)
            .map_err(|err| format!("encrypt_to_offer needs a JSON request body: {err}"))?;
        let offer = request
            .get("credential_response_encryption")
            .ok_or_else(|| "the request offers no credential_response_encryption".to_owned())?;
        let member = |name: &str| {
            offer
                .get(name)
                .ok_or_else(|| format!("credential_response_encryption carries no {name}"))
        };
        let text = |name: &str| {
            member(name)?
                .as_str()
                .ok_or_else(|| format!("credential_response_encryption.{name} is no string"))
        };
        return encrypt_to_offer(
            &plaintext.to_string(),
            member("jwk")?,
            text("alg")?,
            text("enc")?,
        )
        .map(String::into_bytes);
    }
    Ok(match value {
        Value::String(text) => text.clone().into_bytes(),
        value => value.to_string().into_bytes(),
    })
}

/// The JWE an issuer would send: the declared key agreement to the
/// wallet's offered public JWK, the declared content encryption, the
/// plaintext as the JWE's payload.
///
/// # Errors
///
/// The reason the offer does not name a key and algorithms jose-rs
/// encrypts to, or the encryption's failure.
fn encrypt_to_offer(plaintext: &str, jwk: &Value, alg: &str, enc: &str) -> Result<String, String> {
    let jwk = serde_json::from_value::<jose_rs::jwk::Jwk>(jwk.clone())
        .map_err(|err| format!("the offered jwk is no JWK: {err}"))?;
    let alg = jose_rs::algorithm::JweAlgorithm::from_str(alg)
        .map_err(|err| format!("the offered alg {alg:?}: {err}"))?;
    let enc = jose_rs::algorithm::JweEncryption::from_str(enc)
        .map_err(|err| format!("the offered enc {enc:?}: {err}"))?;
    let mut recipient = jwk.clone();
    recipient.alg = Some(alg.as_str().to_owned());
    let header = jose_rs::header::JoseHeader::for_jwe(alg, enc);
    jose_rs::jwe::compact::encrypt_with_jwk_header(&recipient, header, plaintext.as_bytes(), enc)
        .map_err(|err| format!("the reply does not encrypt to the offer: {err}"))
}

// ─── The scripted ports ──────────────────────────────────────────────────

/// The scripted HttpClient.
pub struct ScriptedHttp {
    world: Arc<World>,
}

impl ScriptedHttp {
    /// The client over the given world.
    pub fn new(world: Arc<World>) -> Self {
        Self { world }
    }
}

#[async_trait::async_trait]
impl engine_ports::HttpClient for ScriptedHttp {
    async fn send(
        &self,
        request: engine_ports::HttpRequest,
    ) -> Result<engine_ports::HttpResponse, engine_ports::HttpError> {
        self.world.http_request(&request)
    }
}

/// The scripted Host.
pub struct ScriptedHost {
    world: Arc<World>,
}

impl ScriptedHost {
    /// The host over the given world.
    pub fn new(world: Arc<World>) -> Self {
        Self { world }
    }

    /// The scripted answer to the ask `kind`, read as `T`: `None` when no
    /// step answers it, the best-effort refusal. An ask that serializes to
    /// no JSON, a failing step, or an answer of another shape fails the
    /// vector.
    fn answered<T: DeserializeOwned>(
        &self,
        kind: &str,
        params: &impl serde::Serialize,
    ) -> Result<Option<T>, engine_ports::HostError> {
        let refused =
            || engine_ports::HostError::Cannot(format!("the scripted host refused {kind}"));
        let ask = serde_json::to_value(params).map_err(|err| {
            self.world
                .fail(format!("the {kind} ask serializes to no JSON: {err}"));
            refused()
        })?;
        let answer = self.world.host_ask(kind, ask).map_err(|reason| {
            self.world.fail(reason);
            refused()
        })?;
        answer
            .map(|value| {
                serde_json::from_value(value).map_err(|err| {
                    self.world.fail(format!(
                        "the scripted {kind} answer is not its shape: {err}"
                    ));
                    refused()
                })
            })
            .transpose()
    }

    /// The answer to the ask `kind`, read as `T`. A script without such a
    /// step describes a host without the port: the ask is `Unsupported`.
    /// For a presentation core ask, the legacy flow then sends a held
    /// error at once, as `main` does.
    fn scripted<T: DeserializeOwned>(
        &self,
        kind: &str,
        params: &impl serde::Serialize,
    ) -> Result<T, engine_ports::HostError> {
        self.answered(kind, params)?
            .ok_or(engine_ports::HostError::Unsupported)
    }
}

/// A `signing_key` answer: the public JWK.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SigningKeyAnswer {
    jwk: serde_json::Map<String, Value>,
}

/// A `sign` answer.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SignAnswer {
    signature: SignatureAnswer,
}

/// A signature: its byte values, or the bytes of a text.
#[derive(Deserialize)]
#[serde(untagged)]
enum SignatureAnswer {
    Bytes(Vec<u8>),
    Text(String),
}

/// A `match` answer: the selections.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MatchAnswer {
    selections: Vec<SelectionAnswer>,
}

/// One selection. Without `disclosed_claims`, it discloses none, as
/// engine-ports' `VpSelection` reads the member.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SelectionAnswer {
    credential_query_id: String,
    credential_id: String,
    #[serde(default)]
    disclosed_claims: Vec<String>,
}

/// A `consent` answer.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConsentAnswer {
    consented: bool,
}

/// An `open_authorization` answer, which carries nothing.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OpenedAnswer {}

/// A `presentation` answer: the VP token.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PresentationAnswer {
    vp_token: String,
}

/// A `dpop` answer: the proof.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DpopAnswer {
    proof: String,
}

/// An `attestation` answer: the (WIA, PoP) pair.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AttestationAnswer {
    wia: String,
    pop: String,
}

#[async_trait::async_trait]
impl engine_ports::Host for ScriptedHost {
    /// The signing-key ask: the vector's `signing_key` step answers
    /// with the public JWK; no scripted step is the best-effort
    /// refusal (the engine falls back to the bare proof header).
    async fn request_signing_key(
        &self,
        params: engine_ports::SigningKeyParams,
    ) -> Result<engine_ports::SigningKeyResult, engine_ports::HostError> {
        let answer: SigningKeyAnswer = self.scripted("signing_key", &params)?;
        Ok(engine_ports::SigningKeyResult {
            jwk: Value::Object(answer.jwk),
        })
    }

    async fn request_sign(
        &self,
        params: engine_ports::SignParams,
    ) -> Result<engine_ports::SignResult, engine_ports::HostError> {
        let answer: SignAnswer = self.scripted("sign", &params)?;
        Ok(engine_ports::SignResult {
            signature: match answer.signature {
                SignatureAnswer::Bytes(bytes) => bytes,
                SignatureAnswer::Text(text) => text.into_bytes(),
            },
        })
    }

    async fn request_match(
        &self,
        params: engine_ports::MatchParams,
    ) -> Result<engine_ports::MatchResult, engine_ports::HostError> {
        let answer: MatchAnswer = self.scripted("match", &params)?;
        Ok(engine_ports::MatchResult {
            selections: answer
                .selections
                .into_iter()
                .map(|selection| engine_ports::VpSelection {
                    credential_query_id: selection.credential_query_id,
                    credential_id: selection.credential_id,
                    disclosed_claims: selection.disclosed_claims,
                })
                .collect(),
        })
    }

    async fn request_consent(
        &self,
        params: engine_ports::ConsentParams,
    ) -> Result<engine_ports::ConsentResult, engine_ports::HostError> {
        let answer: ConsentAnswer = self.scripted("consent", &params)?;
        Ok(engine_ports::ConsentResult {
            consented: answer.consented,
        })
    }

    async fn request_tx_code(&self, flow_id: &str) -> Result<String, engine_ports::HostError> {
        self.scripted("tx_code", &json!({ "flow_id": flow_id }))
    }

    async fn open_authorization(
        &self,
        flow_id: &str,
        url: &str,
    ) -> Result<(), engine_ports::HostError> {
        let OpenedAnswer {} = self.scripted(
            "open_authorization",
            &json!({ "flow_id": flow_id, "url": url }),
        )?;
        Ok(())
    }

    /// No scripted answer is the refusal: an empty VP token submitted to a
    /// verifier would be worse.
    async fn request_vp(
        &self,
        params: engine_ports::VpParams,
    ) -> Result<engine_ports::VpResult, engine_ports::HostError> {
        let Some(PresentationAnswer { vp_token }) = self.answered("presentation", &params)? else {
            return Err(engine_ports::HostError::Cannot(
                "the scripted host refuses to present".to_owned(),
            ));
        };
        if vp_token.is_empty() {
            self.world
                .fail("the scripted presentation answer holds an empty vp_token".to_owned());
            return Err(engine_ports::HostError::Cannot(
                "the scripted host refused presentation".to_owned(),
            ));
        }
        Ok(engine_ports::VpResult {
            vp_token,
            refusal: None,
        })
    }

    async fn request_dpop_proof(
        &self,
        params: engine_ports::DpopProofParams,
    ) -> Result<engine_ports::DpopProofResult, engine_ports::HostError> {
        let answer: DpopAnswer = self.scripted("dpop", &params)?;
        Ok(engine_ports::DpopProofResult {
            proof: answer.proof,
        })
    }

    async fn request_attestation(
        &self,
        params: engine_ports::AttestationParams,
    ) -> Result<engine_ports::AttestationResult, engine_ports::HostError> {
        let answer: AttestationAnswer = self.scripted("attestation", &params)?;
        Ok(engine_ports::AttestationResult {
            wia: answer.wia,
            pop: answer.pop,
        })
    }

    /// The wallet `setup.wallet` holds, in engine-ports' serde shape. A vector without one gives no
    /// wallet, and its presentation runs on `main`'s path.
    async fn request_wallet(
        &self,
        _params: engine_ports::WalletParams,
    ) -> Result<engine_ports::WalletResult, engine_ports::HostError> {
        let Some(wallet) = self.world.setup().get("wallet") else {
            return Err(engine_ports::HostError::Unsupported);
        };
        serde_json::from_value(wallet.clone()).map_err(|err| {
            self.world
                .fail(format!("setup.wallet is not the engine's wallet: {err}"));
            engine_ports::HostError::Cannot("the scripted wallet is malformed".to_owned())
        })
    }

    /// The core consent: the script's `core_consent` step.
    async fn request_core_consent(
        &self,
        params: engine_ports::CoreConsentParams,
    ) -> Result<engine_ports::CoreConsentResult, engine_ports::HostError> {
        self.scripted("core_consent", &params)
    }

    /// The End-User's authentication: the script's `authentication` step.
    async fn request_authentication(
        &self,
        params: engine_ports::AuthenticationParams,
    ) -> Result<engine_ports::AuthenticationResult, engine_ports::HostError> {
        self.scripted("authentication", &params)
    }

    /// The act on a held error: the script's `act` step.
    async fn request_act(
        &self,
        params: engine_ports::ActParams,
    ) -> Result<engine_ports::ActResult, engine_ports::HostError> {
        self.scripted("act", &params)
    }

    fn progress(&self, _flow_id: &str, _step: &str, _detail: Option<String>) {}
}

/// The scripted PDP: `setup.pdp` decides by `trusted`, with its
/// `decision` text when present.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScriptedPdp {
    trusted: bool,
    decision: Option<String>,
}

impl ScriptedPdp {
    /// The PDP `setup.pdp` describes.
    ///
    /// # Errors
    ///
    /// `setup.pdp` is absent, or no object of `trusted` and `decision`.
    pub fn new(setup: &Value) -> Result<Self, String> {
        let pdp = setup
            .get("pdp")
            .ok_or_else(|| "setup.pdp is absent: the world holds no trust decision".to_owned())?;
        serde_json::from_value(pdp.clone()).map_err(|err| format!("setup.pdp: {err}"))
    }
}

#[async_trait::async_trait]
impl engine_ports::Pdp for ScriptedPdp {
    async fn evaluate(
        &self,
        _request: engine_ports::EvaluationRequest,
    ) -> Result<engine_ports::EvaluationResponse, engine_ports::PdpError> {
        Ok(engine_ports::EvaluationResponse {
            trusted: self.trusted,
            decision: self.decision.clone(),
            context: None,
        })
    }

    async fn resolve(
        &self,
        _request: engine_ports::ResolveRequest,
    ) -> Result<engine_ports::ResolveResponse, engine_ports::PdpError> {
        Err(engine_ports::PdpError::NotImplemented)
    }
}

/// The PDP of a world whose setup holds none, the JSON-RPC vectors'
/// (the runner contract names no PDP in their setup). An evaluation
/// fails the vector, as the vector does not model the trust decision.
pub struct AbsentPdp {
    world: Arc<World>,
}

impl AbsentPdp {
    /// The absent PDP of the given world.
    pub fn new(world: Arc<World>) -> Self {
        Self { world }
    }
}

#[async_trait::async_trait]
impl engine_ports::Pdp for AbsentPdp {
    async fn evaluate(
        &self,
        _request: engine_ports::EvaluationRequest,
    ) -> Result<engine_ports::EvaluationResponse, engine_ports::PdpError> {
        let reason = "the engine asked the PDP, and the world holds none".to_owned();
        self.world.fail(reason.clone());
        Err(engine_ports::PdpError::Error(reason))
    }

    async fn resolve(
        &self,
        _request: engine_ports::ResolveRequest,
    ) -> Result<engine_ports::ResolveResponse, engine_ports::PdpError> {
        Err(engine_ports::PdpError::NotImplemented)
    }
}

/// The fixed clock: `setup.time`, no sleeping.
pub struct FixedClock {
    now_unix: i64,
}

impl FixedClock {
    /// The clock at the setup's time.
    pub fn new(now_unix: i64) -> Self {
        Self { now_unix }
    }
}

#[async_trait::async_trait]
impl engine_ports::Clock for FixedClock {
    fn now_unix(&self) -> i64 {
        self.now_unix
    }

    async fn sleep(&self, _duration_ms: u64) {}
}

/// The seeded entropy: deterministic bytes derived from
/// `setup.entropy_seed`, so a scenario is reproducible.
pub struct SeededRng {
    seed: u64,
}

impl SeededRng {
    /// The entropy from the setup's seed.
    pub fn new(seed: u64) -> Self {
        Self { seed }
    }
}

impl engine_ports::Rng for SeededRng {
    fn fill(&self, buf: &mut [u8]) -> bool {
        // SplitMix64: one step per byte, deterministic and cheap.
        let mut state = self.seed.wrapping_add(buf.len() as u64);
        for byte in buf.iter_mut() {
            state = state.wrapping_add(0x9e3779b97f4a7c15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb);
            *byte = (z ^ (z >> 31)) as u8;
        }
        true
    }
}

/// The in-memory persistence.
pub struct MemoryKv {
    entries: Mutex<rustc_hash::FxHashMap<String, Vec<u8>>>,
}

impl MemoryKv {
    /// An empty store.
    pub fn new() -> Self {
        Self {
            entries: Mutex::new(rustc_hash::FxHashMap::default()),
        }
    }
}

impl Default for MemoryKv {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait::async_trait]
impl engine_ports::KeyValue for MemoryKv {
    async fn get(
        &self,
        key: &str,
    ) -> Result<Option<engine_ports::KeyValueEntry>, engine_ports::KeyValueError> {
        Ok(self
            .entries
            .lock()
            .map_err(|err| engine_ports::KeyValueError(err.to_string()))?
            .get(key)
            .map(|value| engine_ports::KeyValueEntry {
                value: value.clone(),
                ttl_secs: None,
            }))
    }

    async fn put(
        &self,
        key: &str,
        entry: engine_ports::KeyValueEntry,
    ) -> Result<(), engine_ports::KeyValueError> {
        self.entries
            .lock()
            .map_err(|err| engine_ports::KeyValueError(err.to_string()))?
            .insert(key.to_owned(), entry.value);
        Ok(())
    }

    async fn delete(&self, key: &str) -> Result<(), engine_ports::KeyValueError> {
        self.entries
            .lock()
            .map_err(|err| engine_ports::KeyValueError(err.to_string()))?
            .remove(key);
        Ok(())
    }
}

/// The no-op telemetry.
pub struct NoTelemetry;

impl engine_ports::Telemetry for NoTelemetry {
    fn event(&self, _event: engine_ports::TelemetryEvent) {}
}
