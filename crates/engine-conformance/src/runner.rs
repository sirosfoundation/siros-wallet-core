//! The step interpreter: one engine instance per vector, built from
//! `config`, running against the world built from `setup`; the script
//! of steps executes in order with the interleaving rules (the runner
//! contract).
//!
//! The engine is the real one — the runtime with both flow families
//! registered, the session service that grants the `flows` capability,
//! the peer with a recording transport — driven synchronously, exactly
//! as the in-process bridge drives it.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, OnceLock};

use engine_core::runtime::FlowHandler;
use serde::Deserialize;
use serde_json::{json, Map, Value};

use crate::matchers::{matches, Bindings};
use crate::script::{Step, VectorFile, VectorKind};
use crate::world::{
    AbsentPdp, FixedClock, MemoryKv, NoTelemetry, ScriptedHost, ScriptedHttp, ScriptedPdp,
    SeededRng, World,
};

/// The `setup` members a transcript's world builds.
const TRANSCRIPT_SETUP: [&str; 4] = ["time", "entropy_seed", "pdp", "wallet"];

/// The `setup` members a JSON-RPC vector's world builds.
const RPC_SETUP: [&str; 5] = ["time", "invitation_store", "session", "transport", "flows"];

/// The messages the engine sent, oldest first: each parsed, or the
/// reason it is no JSON.
type Outgoing = Arc<Mutex<VecDeque<Result<Value, String>>>>;

/// The result of one vector run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// The vector passed.
    Pass,
    /// The vector failed, with the failing step and the difference.
    Fail(String),
    /// The vector was skipped, with the reason.
    Skip(String),
    /// The runner lacks a required capability or fixture. The vector
    /// did not run. Each entry describes a missing requirement.
    Unsupported(Vec<String>),
}

/// The summary of a whole run.
#[derive(Debug, Default)]
pub struct Report {
    /// The vectors that passed.
    pub passed: Vec<String>,
    /// The vectors that failed, with the reasons.
    pub failed: Vec<(String, String)>,
    /// The vectors skipped, with the reasons.
    pub skipped: Vec<(String, String)>,
    /// The vectors that could not run, with each missing requirement.
    pub unsupported: Vec<(String, Vec<String>)>,
    /// The counts by provenance.
    pub by_provenance: Vec<(String, usize)>,
}

impl Report {
    /// Records one verdict.
    pub fn record(&mut self, id: &str, provenance: &str, verdict: Verdict) {
        #[expect(
            clippy::disallowed_types,
            reason = "the report lists provenances in order"
        )]
        let mut counts: std::collections::BTreeMap<String, usize> =
            self.by_provenance.iter().cloned().collect();
        *counts.entry(provenance.to_owned()).or_insert(0) += 1;
        self.by_provenance = counts.into_iter().collect();
        match verdict {
            Verdict::Pass => self.passed.push(id.to_owned()),
            Verdict::Fail(reason) => self.failed.push((id.to_owned(), reason)),
            Verdict::Skip(reason) => self.skipped.push((id.to_owned(), reason)),
            Verdict::Unsupported(missing) => self.unsupported.push((id.to_owned(), missing)),
        }
    }

    /// Outcome counts and the reasons for every unsupported vector.
    pub fn summary(&self) -> String {
        let mut out = format!(
            "engine-vectors: {} passed, {} failed, {} skipped, {} not run for missing capabilities or fixtures (runner supports: {})",
            self.passed.len(),
            self.failed.len(),
            self.skipped.len(),
            self.unsupported.len(),
            crate::capabilities::SUPPORTED.join(", "),
        );
        for (id, missing) in &self.unsupported {
            out.push_str(&format!(
                "\n  not run: {id} requires {}",
                missing.join(", ")
            ));
        }
        out
    }
}

/// Register the same presentation handler on the transcript and JSON-RPC paths.
fn presentation() -> Arc<dyn FlowHandler> {
    Arc::new(engine_oid4vp::Oid4vpFlow::new(Some(Arc::new(
        engine_oid4vp::PdpTrust,
    ))))
}

/// Runs one vector on a fresh peer with the scripted world's ports.
pub fn run_vector(vector: &VectorFile) -> Verdict {
    // The go-observed sunset, for both kinds: a vector past its review
    // date refuses to gate unless it carries a written reason. Every
    // go-observed vector carries `review_by` (the vectors repository's
    // README, provenance rule 3).
    if vector.provenance == "go-observed" {
        let Some(review_by) = &vector.review_by else {
            return Verdict::Fail("a go-observed vector without review_by".to_owned());
        };
        let expiry = match days_since_epoch(review_by) {
            Ok(expiry) => expiry,
            Err(reason) => return Verdict::Fail(format!("review_by: {reason}")),
        };
        let today = match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
            Ok(since_epoch) => since_epoch.as_secs() / 86_400,
            Err(err) => return Verdict::Fail(format!("the clock reads before the epoch: {err}")),
        };
        if expiry < today && vector.review_reason.is_none() {
            return Verdict::Skip(format!(
                "go-observed vector past its review_by {review_by} with no review_reason"
            ));
        }
    }

    // The JSON-RPC vectors (the `rpc` kind the bundle shares with the
    // `wmp` repository: one request in, one refusal out) run their own
    // shape — no script, the whole envelope dispatched once, the error
    // response asserted (the runner contract, §The JSON-RPC vectors).
    let script = match &vector.kind {
        VectorKind::Rpc {
            input,
            expected_error,
        } => return run_rpc_vector(vector, input, expected_error),
        VectorKind::Transcript { script } => script,
    };
    // Report missing capabilities before attempting to build the world.
    let missing = crate::capabilities::missing(&vector.requires);
    if !missing.is_empty() {
        return Verdict::Unsupported(
            missing
                .iter()
                .map(|capability| capability.as_str().to_owned())
                .collect(),
        );
    }

    // The world: `setup` names its clock, its entropy and its PDP. A
    // member or a step answer the runner does not build means the
    // vector does not run.
    let setup = match world_setup(vector) {
        Ok(setup) => setup,
        Err(reason) => return Verdict::Fail(reason),
    };
    let now_unix = match setup_integer(setup, "time", Value::as_i64) {
        Ok(time) => time,
        Err(reason) => return Verdict::Fail(reason),
    };
    let seed = match setup_integer(setup, "entropy_seed", Value::as_u64) {
        Ok(seed) => seed,
        Err(reason) => return Verdict::Fail(reason),
    };
    let pdp = match ScriptedPdp::new(setup) {
        Ok(pdp) => pdp,
        Err(reason) => return Verdict::Fail(reason),
    };
    let unbuilt: Vec<String> = unbuilt_members(setup, &TRANSCRIPT_SETUP, "setup")
        .into_iter()
        .chain(unbuilt_steps(script, setup))
        .collect();
    if !unbuilt.is_empty() {
        return Verdict::Unsupported(unbuilt);
    }

    let world = World::new(script.clone(), setup.clone(), now_unix);

    // The peer ↔ runtime cycle, broken with an interior-mutable slot:
    // the peer exists first (the runtime needs it for the flow
    // context), and its handler reaches the runtime once it exists —
    // the runtime the flows actually run on is the one holding the
    // REAL peer, so the flow notifications reach the recording
    // transport.
    let runtime_slot: Arc<RuntimeSlot> = Arc::new(RuntimeSlot::default());
    let store = Arc::new(wmp_core::session::MemorySessionStore::new());
    let service = match wmp_core::sessionservice::SessionService::new(
        wmp_core::sessionservice::SessionServiceConfig {
            store: Some(store.clone()),
            // The runner grants the flows capability the engine's
            // families gate on.
            supported: match flows_capability(16) {
                Ok(capabilities) => capabilities,
                Err(reason) => return Verdict::Fail(reason),
            },
            entropy: Some(Arc::new(|bytes: &mut [u8]| {
                for (i, b) in bytes.iter_mut().enumerate() {
                    *b = i as u8;
                }
                true
            })),
            ..wmp_core::sessionservice::SessionServiceConfig::default()
        },
    ) {
        Ok(service) => service,
        Err(err) => return Verdict::Fail(format!("session service config: {err}")),
    };
    let session_handler = Arc::new(wmp_core::sessionservice::SessionHandler::new(
        Arc::new(service),
        Arc::new(move || now_unix),
    ));

    let outgoing: Outgoing = Arc::new(Mutex::new(VecDeque::new()));
    let handler = Arc::new(EngineHandler {
        session: session_handler,
        runtime: runtime_slot.clone(),
    });
    let peer = wmp_core::peer::PeerBuilder::new(handler)
        .session_store(store)
        .transport(Arc::new(RecordingTransport {
            outgoing: outgoing.clone(),
        }))
        .build();

    // The ports and the runtime, over the real peer.
    let ports = Arc::new(engine_core::Ports {
        http: Arc::new(ScriptedHttp::new(world.clone())),
        clock: Arc::new(FixedClock::new(now_unix)),
        rng: Arc::new(SeededRng::new(seed)),
        host: Arc::new(ScriptedHost::new(world.clone())),
        pdp: Arc::new(pdp),
        kv: Arc::new(MemoryKv::new()),
        telemetry: Arc::new(NoTelemetry),
        consent_check: engine_ports::ConsentCheckMode::Warn,
        registration_policy: engine_ports::RegistrationPolicyMode::Notify,
        require_authorization_response_issuer: false,
        metadata_type: engine_core::oid4vci::types::MetadataType::default(),
        request_encryption: engine_core::oid4vci::encryption::RequestEncryptionPolicy::default(),
        issuance_selection: engine_core::oid4vci::selection::SelectionPolicy::default(),
        notifications: std::sync::Arc::new(
            engine_core::oid4vci::notification::NotificationContexts::default(),
        ),
    });
    let runtime = Arc::new(engine_core::runtime::FlowRuntime::new(ports, peer.clone()));
    if let Err(err) = runtime.register(Arc::new(engine_core::oid4vci::Oid4vciFlow)) {
        return Verdict::Fail(format!("register the oid4vci family: {err}"));
    }
    if let Err(err) = runtime.register(Arc::new(
        engine_core::oid4vci::notification::CredentialNotificationFlow,
    )) {
        return Verdict::Fail(format!(
            "register the credential_notification family: {err}"
        ));
    }
    if let Err(err) = runtime.register(presentation()) {
        return Verdict::Fail(format!("register the oid4vp family: {err}"));
    }
    if let Err(reason) = runtime_slot.set(runtime) {
        return Verdict::Fail(reason);
    }

    // The interpreter.
    let ctx = wmp_core::context::RequestContext {
        principal: Some(wmp_core::principal::Principal::new("vector-runner", "")),
        ..wmp_core::context::RequestContext::default()
    };

    // The session: the runner's own infrastructure step, offering the
    // capabilities the flow families gate on.
    let create_body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "wmp.session.create",
        "params": {
            "wmp": { "version": "0.1", "sender": "vector-runner" },
            "capabilities_offered": { "flows": { "max_concurrent": 16 } },
            "security": { "mode": "tls" }
        }
    });
    let create = match serde_json::to_vec(&create_body) {
        Ok(create) => create,
        Err(err) => return Verdict::Fail(format!("the session create does not serialize: {err}")),
    };
    let session_id = match peer.handle_request_sync(&ctx, &create) {
        Ok(Some(response)) => {
            let parsed: Value = match serde_json::from_slice(&response) {
                Ok(parsed) => parsed,
                Err(err) => {
                    return Verdict::Fail(format!(
                        "the session create's response is no JSON: {err}"
                    ))
                }
            };
            match parsed
                .pointer("/result/wmp/session_id")
                .and_then(Value::as_str)
            {
                Some(id) => id.to_owned(),
                None => {
                    return Verdict::Fail(format!(
                        "the session create answered no session: {}",
                        truncate(&parsed)
                    ))
                }
            }
        }
        Ok(None) => return Verdict::Fail("the session create answered nothing".to_owned()),
        Err(err) => return Verdict::Fail(format!("the session create failed: {err}")),
    };

    let mut request_id = 2u64;
    let mut last_response: Option<Value> = None;

    for (index, step) in script.iter().enumerate() {
        let at = format!("step {index} ({})", step_name(step));
        // A step that expects an event the engine never produced fails
        // before the next wmp step advances.
        if matches!(step, Step::WmpIn { .. } | Step::WmpOut { .. }) {
            if let Err(reason) = world.assert_interleaved_consumed(index) {
                return Verdict::Fail(format!("{at} — {reason}"));
            }
        }

        let outcome = match step {
            Step::WmpIn { wmp_in } => {
                let id = request_id;
                request_id += 1;
                deliver(&peer, &ctx, &world, wmp_in, &session_id, id)
                    .map(|response| last_response = response)
            }
            // Consumed by the engine during a wmp_in; nothing to do at
            // this position — the interleaving check above and the
            // world's matching do the work.
            Step::HttpOut { .. } | Step::HostAsk { .. } => Ok(()),
            Step::WmpOut { wmp_out } => match (wmp_out.must_refuse, wmp_out.error_code) {
                (true, Some(expected)) => refused(last_response.as_ref(), expected),
                (true, None) => Err("must_refuse names no error_code".to_owned()),
                (false, Some(code)) => Err(format!("error_code {code} without must_refuse")),
                (false, None) => sent(&outgoing, &world, &wmp_out.expect),
            }
            .and_then(|()| world.consume(index)),
        };
        if let Err(reason) = outcome {
            return Verdict::Fail(format!("{at}: {reason}"));
        }

        // The world's own failure (an unexpected request, a mismatched
        // expectation) surfaces as soon as it happened.
        if let Some(reason) = world.failure() {
            return Verdict::Fail(reason);
        }
    }

    // Every event step was satisfied.
    if let Err(reason) = world.assert_all_consumed() {
        return Verdict::Fail(reason);
    }
    Verdict::Pass
}

/// Delivers a `wmp_in` step's message with the correlation `id`, exactly
/// as the wallet host sends it: the params, with the session stamped
/// into their envelope and each binding reference substituted. Answers
/// the engine's response, `None` when it answers nothing. A refusal is a
/// response: the vector may expect it.
///
/// # Errors
///
/// The reason: the params are no object, a reference names no binding,
/// or the response is no JSON.
fn deliver(
    peer: &Arc<wmp_core::peer::Peer>,
    ctx: &wmp_core::context::RequestContext,
    world: &World,
    wmp_in: &crate::script::WmpIn,
    session_id: &str,
    id: u64,
) -> Result<Option<Value>, String> {
    // Without params, the message carries the envelope alone.
    let mut params = match &wmp_in.params {
        None => Map::new(),
        Some(Value::Object(params)) => params.clone(),
        Some(other) => {
            return Err(format!(
                "params is {}, no object to carry the envelope",
                truncate(other)
            ))
        }
    };
    // The envelope: the runner stamps the session the engine's messages
    // belong to, unless the vector names one.
    let envelope = params.entry("wmp".to_owned()).or_insert_with(|| json!({}));
    let Some(envelope) = envelope.as_object_mut() else {
        return Err(format!(
            "params.wmp is {}, no envelope object",
            truncate(envelope)
        ));
    };
    envelope
        .entry("session_id".to_owned())
        .or_insert_with(|| json!(session_id));
    // The binding references: a param value of "$path" names a binding
    // an earlier step captured (the engine-generated OAuth state, the
    // PKCE verifier), so a two-call transcript asserts the SAME value
    // recurred without predicting it.
    let mut params = Value::Object(params);
    world.with_bindings(|bindings| substitute_bindings(&mut params, bindings))??;
    let body = json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": wmp_in.method,
        "params": params,
    });
    let bytes = serde_json::to_vec(&body)
        .map_err(|err| format!("the message does not serialize: {err}"))?;
    match peer.handle_request_sync(ctx, &bytes) {
        Ok(Some(response)) => serde_json::from_slice(&response)
            .map(Some)
            .map_err(|err| format!("the response is no JSON: {err}")),
        Ok(None) => Ok(None),
        Err(err) => {
            let rpc = err.to_rpc();
            Ok(Some(json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": rpc.code, "message": rpc.message }
            })))
        }
    }
}

/// Whether the response to the last `wmp_in` carries the error code
/// `expected`.
///
/// # Errors
///
/// The reason: no response, or another one.
fn refused(response: Option<&Value>, expected: i64) -> Result<(), String> {
    let response =
        response.ok_or_else(|| "no response to assert the refusal against".to_owned())?;
    if response.pointer("/error/code").and_then(Value::as_i64) == Some(expected) {
        Ok(())
    } else {
        Err(format!(
            "expected the refusal {expected}, the response was {}",
            truncate(response)
        ))
    }
}

/// Whether the engine's oldest unasserted message out is the one
/// `expect` describes.
///
/// # Errors
///
/// The reason: no message, a message that is no JSON or names no
/// method, another method, absent params, or a params mismatch.
fn sent(
    outgoing: &Outgoing,
    world: &World,
    expect: &crate::script::WmpOutExpect,
) -> Result<(), String> {
    let next = outgoing
        .lock()
        .map_err(|_| "the outgoing lock is poisoned by a panic".to_owned())?
        .pop_front();
    let message = next
        .ok_or_else(|| format!("the engine sent no {} message", expect.method))?
        .map_err(|cause| format!("the engine's message is no JSON: {cause}"))?;
    let method = message
        .get("method")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            format!(
                "the engine's message names no method: {}",
                truncate(&message)
            )
        })?;
    if method != expect.method {
        return Err(format!(
            "expected {} the engine sent {method}",
            expect.method
        ));
    }
    let Some(expected_params) = &expect.params else {
        return Ok(());
    };
    let actual_params = message
        .get("params")
        .ok_or_else(|| format!("the engine's {method} message carries no params"))?;
    world
        .with_bindings(|bindings| matches(expected_params, actual_params, bindings))?
        .map_err(|mismatch| mismatch.to_string())
}

/// Replaces each `$path` reference with the binding it names.
///
/// # Errors
///
/// A reference names no binding.
fn substitute_bindings(value: &mut Value, bindings: &Bindings) -> Result<(), String> {
    match value {
        Value::Object(object) => {
            for member in object.values_mut() {
                substitute_bindings(member, bindings)?;
            }
        }
        Value::Array(array) => {
            for member in array.iter_mut() {
                substitute_bindings(member, bindings)?;
            }
        }
        Value::String(text) => {
            if let Some(name) = crate::matchers::reference(text) {
                let bound = bindings.get(name).cloned().ok_or_else(|| {
                    format!("params name the binding ${name}, which no earlier step captured")
                })?;
                *value = bound;
            }
        }
        _ => {}
    }
    Ok(())
}

/// The world's `setup` object.
///
/// # Errors
///
/// The vector carries no `setup`, or another value.
fn world_setup(vector: &VectorFile) -> Result<&Value, String> {
    let setup = vector
        .setup
        .as_ref()
        .ok_or_else(|| "setup is absent: the world needs its time".to_owned())?;
    if setup.is_object() {
        Ok(setup)
    } else {
        Err(format!("setup is {}, no object", truncate(setup)))
    }
}

/// The integer `setup.<member>`, read by `read`.
///
/// # Errors
///
/// The member is absent, or `read` reads no integer from it.
fn setup_integer<T>(
    setup: &Value,
    member: &str,
    read: fn(&Value) -> Option<T>,
) -> Result<T, String> {
    let value = setup
        .get(member)
        .ok_or_else(|| format!("setup.{member} is absent"))?;
    read(value).ok_or_else(|| {
        format!(
            "setup.{member} is {}, no integer of the runner's range",
            truncate(value)
        )
    })
}

/// The members of the object `value` outside `built`, each named under
/// `at` as a state the runner does not build.
fn unbuilt_members(value: &Value, built: &[&str], at: &str) -> Vec<String> {
    value
        .as_object()
        .into_iter()
        .flat_map(|object| object.keys())
        .filter(|member| !built.contains(&member.as_str()))
        .map(|member| format!("{at}.{member}: the runner does not build it"))
        .collect()
}

/// The step members the schema defines and the runner does not build:
/// reply latency, signature lists, and a presentation without a wallet.
/// An absent `setup.wallet` would fail before parsing the request and
/// accidentally satisfy any transcript expecting a generic flow error.
/// Older transcripts return credential identifiers from `match`, which
/// WMP OpenID4x §3.3 forbids.
fn unbuilt_steps(script: &[Step], setup: &Value) -> Vec<String> {
    script
        .iter()
        .enumerate()
        .filter_map(|(index, step)| match step {
            Step::HttpOut { http_out } => http_out.reply.delay_ms.map(|_| {
                format!("step {index} (http_out): reply.delay_ms: the runner answers at once")
            }),
            Step::HostAsk { host_ask } => host_ask
                .answer
                .as_ref()
                .and_then(|answer| answer.signatures.as_ref())
                .map(|_| {
                    format!(
                        "step {index} (host_ask): answer.signatures: the runner builds no such \
                         answer"
                    )
                }),
            Step::WmpIn { wmp_in }
                if wmp_in.method == "wmp.flow.start"
                    && wmp_in
                        .params
                        .as_ref()
                        .and_then(|params| params.get("flow_type"))
                        .and_then(Value::as_str)
                        == Some("oid4vp")
                    && setup.get("wallet").is_none() =>
            {
                Some(format!("step {index} (oid4vp): missing setup.wallet"))
            }
            Step::WmpIn { .. } | Step::WmpOut { .. } => None,
        })
        .collect()
}

/// The step's name, for failure messages.
fn step_name(step: &Step) -> &'static str {
    match step {
        Step::WmpIn { .. } => "wmp_in",
        Step::HttpOut { .. } => "http_out",
        Step::HostAsk { .. } => "host_ask",
        Step::WmpOut { .. } => "wmp_out",
    }
}

/// A short failure-safe view of a message: its first 300 characters.
fn truncate(value: &Value) -> String {
    let text = value.to_string();
    let mut short: String = text.chars().take(300).collect();
    if short.len() < text.len() {
        short.push('…');
    }
    short
}

/// Whole UTC days between the epoch and the fixture review date.
fn days_since_epoch(date: &str) -> Result<u64, String> {
    let day = crate::schema::full_date(date).ok_or_else(|| format!("{date:?} is not a date"))?;
    let days = (day - time::OffsetDateTime::UNIX_EPOCH.date()).whole_days();
    u64::try_from(days).map_err(|_| format!("{date:?} precedes the epoch"))
}

// ─── The JSON-RPC vectors (the `rpc` kind) ──────────────────────────────────

/// Runs one JSON-RPC vector (the runner contract, §The JSON-RPC
/// vectors): `setup` builds the world the engine answers from, `input`
/// is delivered whole — the envelope exactly as the wallet host sends
/// it — on `handle_request_sync`, and the engine answers the JSON-RPC
/// error response `expected_error`: the same correlation `id`, the same
/// `code`, the `message` of the code, and the `data` members compared by
/// presence and value (extra members allowed). A setup naming a state
/// this runner cannot build does not run the vector and reports what it
/// lacks (the contract's own sentence).
fn run_rpc_vector(vector: &VectorFile, input: &Value, expected: &Value) -> Verdict {
    match rpc_verdict(vector, input, expected) {
        Ok(verdict) => verdict,
        Err(reason) => Verdict::Fail(reason),
    }
}

/// The entropy of a JSON-RPC vector's world. The contract's `setup` of
/// that shape names no seed.
const RPC_SEED: u64 = 0x5eed;

/// A record of `setup.invitation_store`: the nonce's state, its expiry,
/// and the session a join invitation names (the §5.3 join shape).
#[derive(Deserialize)]
struct InvitationRecord {
    state: String,
    expires_at: i64,
    session_id: Option<String>,
    /// The members the runner does not build.
    #[serde(flatten)]
    unbuilt: Map<String, Value>,
}

/// A record of `setup.session`: the session the peer answers from, with
/// its version, the principal it is bound to (WMP Core §8.7.1), its
/// participants, its security and its negotiated capabilities.
#[derive(Deserialize)]
struct SessionRecord {
    version: String,
    principal: String,
    participants: Vec<String>,
    security: wmp_core::types::SecurityMode,
    capabilities_negotiated: Vec<String>,
    /// The members the runner does not build.
    #[serde(flatten)]
    unbuilt: Map<String, Value>,
}

/// The records of the object `setup.<member>`, by key; none when the
/// setup names no such member.
///
/// # Errors
///
/// The member is no object, or a record is not `T`'s shape.
fn records<T: serde::de::DeserializeOwned>(
    setup: &Value,
    member: &str,
) -> Result<Vec<(String, T)>, String> {
    let Some(value) = setup.get(member) else {
        return Ok(Vec::new());
    };
    let object = value.as_object().ok_or_else(|| {
        format!(
            "setup.{member} is {}, no object of records",
            truncate(value)
        )
    })?;
    object
        .iter()
        .map(|(key, record)| {
            serde_json::from_value(record.clone())
                .map(|record| (key.clone(), record))
                .map_err(|err| format!("setup.{member}.{key}: {err}"))
        })
        .collect()
}

/// The verdict of one JSON-RPC vector: `Ok` with the verdict the run
/// reached, `Err` with the reason the vector fails.
fn rpc_verdict(vector: &VectorFile, input: &Value, expected: &Value) -> Result<Verdict, String> {
    let setup = world_setup(vector)?;
    let now_unix = setup_integer(setup, "time", Value::as_i64)?;
    // The correlation: the engine answers only a request, which carries
    // an id.
    let id = input
        .get("id")
        .ok_or_else(|| "input carries no id: the engine answers only a request".to_owned())?;
    let expected_id = expected
        .get("id")
        .ok_or_else(|| "expected_error carries no id".to_owned())?;
    let expected_error = expected
        .get("error")
        .ok_or_else(|| "expected_error carries no error".to_owned())?;
    let invitation_records: Vec<(String, InvitationRecord)> = records(setup, "invitation_store")?;
    let session_records: Vec<(String, SessionRecord)> = records(setup, "session")?;

    // A start only needs the session's occupied flow ids (WMP Core §6.2).
    // An action needs the live handler's state, including the verifier's
    // query ids. A reservation cannot stand in for that state.
    let mut unbuilt = unbuilt_members(setup, &RPC_SETUP, "setup");
    let mut occupied = Vec::new();
    for (session, flows) in records::<Map<String, Value>>(setup, "flows")? {
        if !session_records.iter().any(|(id, _)| id == &session) {
            return Err(format!("setup.flows names absent session {session}"));
        }
        for (flow, record) in flows {
            if input.get("method").and_then(Value::as_str) == Some("wmp.flow.start")
                && record == json!({"flow_type":"oid4vp","state":"in_progress"})
            {
                occupied.push((session.clone(), flow));
            } else {
                unbuilt.push(format!(
                    "setup.flows.{session}.{flow}: needs live flow state"
                ));
            }
        }
    }
    if let Some(transport) = setup.get("transport") {
        if !transport.is_object() {
            return Err(format!(
                "setup.transport is {}, no object",
                truncate(transport)
            ));
        }
        unbuilt.extend(unbuilt_members(
            transport,
            &["client_certificate"],
            "setup.transport",
        ));
    }
    for (nonce, record) in &invitation_records {
        let at = format!("setup.invitation_store.{nonce}");
        unbuilt.extend(
            record
                .unbuilt
                .keys()
                .map(|member| format!("{at}.{member}: the runner does not build it")),
        );
        if !matches!(record.state.as_str(), "reserved" | "live" | "consumed") {
            unbuilt.push(format!("{at} names the unknown state {:?}", record.state));
        }
    }
    for (id, record) in &session_records {
        let at = format!("setup.session.{id}");
        unbuilt.extend(
            record
                .unbuilt
                .keys()
                .map(|member| format!("{at}.{member}: the runner does not build it")),
        );
        let version = record
            .version
            .parse::<wmp_core::version::Version>()
            .map_err(|_| format!("{at}.version {:?} is no WMP version", record.version))?;
        if !wmp_core::version::SUPPORTED_VERSIONS.contains(&version) {
            let spoken: Vec<String> = wmp_core::version::SUPPORTED_VERSIONS
                .iter()
                .map(ToString::to_string)
                .collect();
            unbuilt.push(format!(
                "{at}.version {version}: the engine speaks {}",
                spoken.join(", ")
            ));
        }
    }
    if !unbuilt.is_empty() {
        return Ok(Verdict::Unsupported(unbuilt));
    }

    // The invitation store: the nonces and their states — `reserved`
    // (issued, live) or `consumed` (the §2.4 tombstone) — and a
    // `session_id` the invitation names (the §5.3 join shape).
    let invitations = Arc::new(wmp_core::invitation::MemoryInvitationStore::new());
    for (nonce, record) in &invitation_records {
        use wmp_core::invitation::InvitationStore as _;
        let at = format!("setup.invitation_store.{nonce}");
        let mut invitation = wmp_core::invitation::Invitation {
            nonce: nonce.clone(),
            expires_at: Some(
                wmp_core::invitation::unix_to_rfc3339(record.expires_at)
                    .map_err(|err| format!("{at}: {err}"))?,
            ),
            ..wmp_core::invitation::Invitation::default()
        };
        if let Some(session_id) = &record.session_id {
            invitation.purpose = wmp_core::invitation::INVITATION_PURPOSE_JOIN.to_owned();
            invitation.session_id = session_id.clone();
        }
        invitations
            .put(now_unix, nonce, &invitation)
            .map_err(|err| format!("{at} does not seed: {err}"))?;
        // The §2.4 tombstone: consumed by an earlier create, kept until
        // expires_at.
        if record.state == "consumed" {
            match invitations
                .reserve(now_unix, nonce)
                .map_err(|err| format!("{at} does not reserve: {err}"))?
            {
                wmp_core::invitation::ReserveOutcome::Valid(_) => invitations
                    .consume(nonce)
                    .map_err(|err| format!("{at} does not consume: {err}"))?,
                other => {
                    return Err(format!(
                        "{at}: the store answers {other:?} to the reserve that consumes it"
                    ))
                }
            }
        }
    }

    // The session store the peer answers from, and the invitation gate's
    // join sessions. A negotiated capability is a name alone: its own
    // parameters are not the vector's business, and "{}" is the neutral
    // value the presence check reads.
    let store: Arc<wmp_core::session::MemorySessionStore> =
        Arc::new(wmp_core::session::MemorySessionStore::new());
    let neutral = serde_json::value::RawValue::from_string("{}".to_owned())
        .map_err(|err| format!("the neutral capability parameters: {err}"))?;
    for (id, record) in &session_records {
        use wmp_core::session::SessionStore as _;
        let session = wmp_core::session::Session {
            id: id.clone(),
            owner: wmp_core::principal::Principal::new(&record.principal, "").key(),
            participants: record.participants.clone(),
            security: record.security.clone(),
            capabilities: wmp_core::types::Capabilities(
                record
                    .capabilities_negotiated
                    .iter()
                    .map(|name| (name.clone(), neutral.clone()))
                    .collect(),
            ),
            ..wmp_core::session::Session::default()
        };
        store
            .create(session)
            .map_err(|err| format!("setup.session.{id} does not seed: {err}"))?;
    }

    // `input` is delivered with the principal `setup` names: the
    // `transport.client_certificate` is the TLS credential the
    // connection presented (null: none — §5.4's invitation-credential
    // case rides an anonymous context); else the session record's
    // `principal` — what the session is bound to (WMP Core §8.7.1), the
    // credential the responder's world holds. Of several records, the
    // input's envelope names the one.
    let principal = match setup.pointer("/transport/client_certificate") {
        Some(Value::String(principal)) => Some(principal.clone()),
        Some(Value::Null) => None,
        Some(other) => {
            return Err(format!(
                "setup.transport.client_certificate is {}, neither a principal nor null",
                truncate(other)
            ))
        }
        None => match session_records.as_slice() {
            [] => None,
            [(_, record)] => Some(record.principal.clone()),
            several => {
                let named = input
                    .pointer("/params/wmp/session_id")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        "setup.session holds several records, and the input's envelope names \
                         none"
                            .to_owned()
                    })?;
                let (_, record) = several.iter().find(|(id, _)| id == named).ok_or_else(|| {
                    format!("setup.session holds no record of the session {named}")
                })?;
                Some(record.principal.clone())
            }
        },
    };
    let ctx = wmp_core::context::RequestContext {
        principal: principal.map(|principal| wmp_core::principal::Principal::new(&principal, "")),
        ..wmp_core::context::RequestContext::default()
    };

    // The engine: the session handler over the seeded store, the flow
    // runtime's families registered (the engine's own surface), the
    // invitation gate wired as the §5.2 responder (the invitation
    // vectors reach it). One world answers the HTTP, the host and the
    // PDP; whatever it fails, fails the vector.
    let world = World::new(Vec::new(), setup.clone(), now_unix);
    let service = wmp_core::sessionservice::SessionService::new(
        wmp_core::sessionservice::SessionServiceConfig {
            store: Some(store.clone()),
            supported: flows_capability(16)?,
            entropy: Some(Arc::new(|bytes: &mut [u8]| {
                for (i, b) in bytes.iter_mut().enumerate() {
                    *b = i as u8;
                }
                true
            })),
            ..wmp_core::sessionservice::SessionServiceConfig::default()
        },
    )
    .map_err(|err| format!("session service config: {err}"))?;
    let session_handler = Arc::new(wmp_core::sessionservice::SessionHandler::new(
        Arc::new(service),
        Arc::new(move || now_unix),
    ));
    let runtime_slot: Arc<RuntimeSlot> = Arc::new(RuntimeSlot::default());
    let handler = Arc::new(EngineHandler {
        session: session_handler,
        runtime: runtime_slot.clone(),
    });
    let gate = wmp_core::invitation_gate::InvitationGate::new(
        wmp_core::invitation_gate::InvitationGateConfig {
            store: invitations,
            sessions: Some(store.clone()),
            clock: Arc::new(move || now_unix),
            entropy: Some(Arc::new(|bytes: &mut [u8]| {
                for (i, b) in bytes.iter_mut().enumerate() {
                    *b = i as u8;
                }
                true
            })),
            ..wmp_core::invitation_gate::InvitationGateConfig::new(Arc::new(
                wmp_core::invitation::MemoryInvitationStore::new(),
            ))
        },
    );
    let peer = wmp_core::peer::PeerBuilder::new(handler)
        .session_store(store)
        .build();
    peer.use_middleware(gate.middleware());
    for (session, flow) in occupied {
        // Restore a previously used id without manufacturing a replay
        // fingerprint for a start the transcript does not contain.
        let reserved = peer
            .reserve_flow_move(&session, &flow)
            .map_err(|error| format!("reserve {flow} in {session}: {error}"))?;
        if !reserved {
            return Err(format!("repeated flow {flow} in {session}"));
        }
        peer.finish_flow_start(&flow, true)
            .map_err(|error| format!("restore {flow} in {session}: {error}"))?;
    }
    let ports = Arc::new(engine_core::Ports {
        http: Arc::new(ScriptedHttp::new(world.clone())),
        clock: Arc::new(FixedClock::new(now_unix)),
        rng: Arc::new(SeededRng::new(RPC_SEED)),
        host: Arc::new(ScriptedHost::new(world.clone())),
        pdp: Arc::new(AbsentPdp::new(world.clone())),
        kv: Arc::new(MemoryKv::new()),
        telemetry: Arc::new(NoTelemetry),
        consent_check: engine_ports::ConsentCheckMode::Warn,
        registration_policy: engine_ports::RegistrationPolicyMode::Notify,
        require_authorization_response_issuer: false,
        metadata_type: engine_core::oid4vci::types::MetadataType::default(),
        request_encryption: engine_core::oid4vci::encryption::RequestEncryptionPolicy::default(),
        issuance_selection: engine_core::oid4vci::selection::SelectionPolicy::default(),
        notifications: std::sync::Arc::new(
            engine_core::oid4vci::notification::NotificationContexts::default(),
        ),
    });
    let runtime = Arc::new(engine_core::runtime::FlowRuntime::new(ports, peer.clone()));
    runtime
        .register(Arc::new(engine_core::oid4vci::Oid4vciFlow))
        .map_err(|err| format!("register the oid4vci family: {err}"))?;
    runtime
        .register(Arc::new(
            engine_core::oid4vci::notification::CredentialNotificationFlow,
        ))
        .map_err(|err| format!("register the credential_notification family: {err}"))?;
    runtime
        .register(presentation())
        .map_err(|err| format!("register the oid4vp family: {err}"))?;
    runtime_slot.set(runtime)?;

    let bytes =
        serde_json::to_vec(input).map_err(|err| format!("the input does not serialize: {err}"))?;
    let actual: Value = match peer.handle_request_sync(&ctx, &bytes) {
        Ok(Some(response)) => serde_json::from_slice(&response)
            .map_err(|err| format!("the response is no JSON: {err}"))?,
        Ok(None) => {
            return Err(format!(
                "the engine answered no response to a request: {}",
                truncate(input)
            ))
        }
        // The refusal rides the JSON-RPC error response the peer
        // builds; a HandlerError escapes only on a transport failure,
        // which a sync in-process dispatch does not hit.
        Err(err) => {
            let rpc = err.to_rpc();
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": rpc.code, "message": rpc.message }
            })
        }
    };
    if let Some(reason) = world.failure() {
        return Err(reason);
    }

    // The correlation: the answer carries the request's own `id`.
    let actual_id = actual
        .get("id")
        .ok_or_else(|| format!("the response carries no id: {}", truncate(&actual)))?;
    if actual_id != expected_id {
        return Err(format!(
            "the correlation id {} is not the request's {}",
            truncate(actual_id),
            truncate(expected_id)
        ));
    }
    // The error members: the code, the message of the code, and the
    // `data` members by presence and value (extra allowed).
    let actual_error = actual
        .get("error")
        .ok_or_else(|| format!("the response carries no error: {}", truncate(&actual)))?;
    let mut bindings = Bindings::default();
    matches(expected_error, actual_error, &mut bindings)
        .map_err(|mismatch| mismatch.to_string())?;
    Ok(Verdict::Pass)
}

/// The flows capability the runner grants.
fn flows_capability(max_concurrent: i64) -> Result<wmp_core::types::Capabilities, String> {
    serde_json::from_value(json!({ "flows": { "max_concurrent": max_concurrent } }))
        .map_err(|err| format!("the flows capability does not serialize: {err}"))
}

// ─── The engine's handler and plumbing ────────────────────────────────────

/// The runtime slot: the peer exists before the runtime does (the
/// runtime needs the peer), so the handler reaches the runtime through
/// this once it is built.
#[derive(Default)]
struct RuntimeSlot(OnceLock<Arc<engine_core::runtime::FlowRuntime>>);

impl RuntimeSlot {
    /// Holds the runtime.
    ///
    /// # Errors
    ///
    /// The slot holds a runtime already.
    fn set(&self, runtime: Arc<engine_core::runtime::FlowRuntime>) -> Result<(), String> {
        self.0
            .set(runtime)
            .map_err(|_| "internal: the runtime slot holds a runtime already".to_owned())
    }

    /// The runtime.
    ///
    /// # Errors
    ///
    /// The internal error: a flow method arrived before the runner built
    /// the runtime.
    fn get(
        &self,
    ) -> Result<Arc<engine_core::runtime::FlowRuntime>, wmp_core::handler::HandlerError> {
        self.0.get().cloned().ok_or_else(|| {
            wmp_core::error::RpcError::code(wmp_core::error::ERR_INTERNAL_ERROR).into()
        })
    }
}

/// The engine's handler: the session methods delegate to the
/// SessionHandler, the flow methods to the runtime.
struct EngineHandler {
    session: Arc<wmp_core::sessionservice::SessionHandler>,
    runtime: Arc<RuntimeSlot>,
}

impl wmp_core::handler::Handler for EngineHandler {
    fn session_store(&self) -> Option<Arc<dyn wmp_core::session::SessionStore>> {
        self.session.session_store()
    }

    fn session_create(
        &self,
        ctx: &wmp_core::context::RequestContext,
        params: &wmp_core::methods::SessionCreateParams,
    ) -> Result<wmp_core::methods::SessionCreateResult, wmp_core::handler::HandlerError> {
        self.session.session_create(ctx, params)
    }

    fn session_resume(
        &self,
        ctx: &wmp_core::context::RequestContext,
        params: &wmp_core::methods::SessionResumeParams,
    ) -> Result<wmp_core::methods::SessionResumeResult, wmp_core::handler::HandlerError> {
        self.session.session_resume(ctx, params)
    }

    fn session_close(
        &self,
        ctx: &wmp_core::context::RequestContext,
        params: &wmp_core::methods::SessionCloseParams,
    ) {
        self.session.session_close(ctx, params)
    }

    fn flow_start(
        &self,
        ctx: &wmp_core::context::RequestContext,
        params: &wmp_core::methods::FlowStartParams,
    ) -> Result<wmp_core::methods::FlowStartResult, wmp_core::handler::HandlerError> {
        let runtime = self.runtime.get()?;
        let ctx = ctx.clone();
        let params = params.clone();
        tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current()
                .block_on(async move { runtime.start_flow(&ctx, &params).await })
        })
    }

    fn flow_action(
        &self,
        ctx: &wmp_core::context::RequestContext,
        params: &wmp_core::methods::FlowActionParams,
    ) -> Result<wmp_core::methods::FlowActionResult, wmp_core::handler::HandlerError> {
        let runtime = self.runtime.get()?;
        let ctx = ctx.clone();
        let params = params.clone();
        tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current()
                .block_on(async move { runtime.handle_action(&ctx, &params).await })
        })
    }
}

/// The recording transport: every outgoing message is parsed and kept
/// for the wmp_out steps, with the reason when it is no JSON.
struct RecordingTransport {
    outgoing: Outgoing,
}

impl wmp_core::transport::Transport for RecordingTransport {
    /// The runner drives the engine synchronously, so no message comes in.
    fn read_message(&self) -> Result<Vec<u8>, wmp_core::transport::TransportError> {
        Err(wmp_core::transport::TransportError::Other(
            "the runner's transport carries no incoming message".to_owned(),
        ))
    }

    fn write_message(&self, data: &[u8]) -> Result<(), wmp_core::transport::TransportError> {
        let parsed = serde_json::from_slice::<Value>(data).map_err(|err| err.to_string());
        self.outgoing
            .lock()
            .map_err(|_| {
                wmp_core::transport::TransportError::Other(
                    "the outgoing lock is poisoned by a panic".to_owned(),
                )
            })?
            .push_back(parsed);
        Ok(())
    }

    fn close(&self) -> Result<(), wmp_core::transport::TransportError> {
        Ok(())
    }
}
