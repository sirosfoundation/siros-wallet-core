//! The vector referee: runs `wmp/vectors/*.json` against this crate, the
//! mirror of go-wmp's `conformance_test.go`, `interop_test.go` and
//! `sessionservice_vectors_test.go`.
//!
//! `WMP_VECTORS_DIR` overrides the search (to run the suite against a spec
//! branch that is not a sibling); the local default is the sibling checkout
//! `../../../wmp/vectors` (three levels up from `crates/wmp-core`).

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use serde::Deserialize;
use serde_json::{json, Value};

use wmp_core::context::RequestContext;
use wmp_core::error::RpcError;
use wmp_core::handler::{Handler, HandlerError};
use wmp_core::invitation::{
    new_invitation, Invitation, InvitationStore, MemoryInvitationStore, INVITATION_PURPOSE_JOIN,
};
use wmp_core::methods::*;
use wmp_core::peer::{Authorizer, OrchestratorMessageOptions, Peer, PeerBuilder, Validator};
use wmp_core::principal::Principal;
use wmp_core::session::{MemorySessionStore, Session, SessionStore};
use wmp_core::sessionservice::{SessionHandler, SessionService, SessionServiceConfig};
use wmp_core::types::Capabilities;
use wmp_core::version::Version;

/// Where the vectors live: the override, else the sibling checkout.
fn vectors_dir() -> PathBuf {
    match std::env::var_os("WMP_VECTORS_DIR") {
        Some(dir) => PathBuf::from(dir),
        None => PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../wmp/vectors"),
    }
}

/// One vector of the spec's `vector-schema.json`.
#[derive(Debug, Clone, Deserialize)]
struct TestVector {
    id: String,
    #[allow(dead_code)]
    description: String,
    #[allow(dead_code)]
    conformance_level: String,
    #[serde(default)]
    setup: Value,
    input: Value,
    #[serde(default)]
    expected_response: Option<Value>,
    #[serde(default)]
    expected_error: Option<Value>,
    #[serde(default)]
    handler_action: Option<HandlerAction>,
    #[serde(default)]
    peer_options: Option<PeerOptions>,
    #[serde(default)]
    #[allow(dead_code)]
    notes: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct HandlerAction {
    method: String,
    #[serde(default)]
    r#return: Option<Value>,
    #[serde(default)]
    error: Option<Value>,
}

#[derive(Debug, Clone, Deserialize)]
struct PeerOptions {
    #[serde(default)]
    authorize: Option<bool>,
    #[serde(default)]
    validate: Option<bool>,
}

fn load_vectors(file: &str) -> Vec<TestVector> {
    serde_json::from_str(&read_vector_file(file))
        .unwrap_or_else(|err| panic!("parse {file}: {err}"))
}

/// The text of the vector file `file`. A missing file fails the run.
fn read_vector_file(file: &str) -> String {
    let path = vectors_dir().join(file);
    std::fs::read_to_string(&path).unwrap_or_else(|err| {
        panic!(
            "{}: {err}: checkout the wmp repository as a sibling, or set WMP_VECTORS_DIR",
            path.display()
        )
    })
}

/// One file of the vectors' `manifest.json`, and how a harness runs it.
#[derive(Debug, Deserialize)]
struct ManifestEntry {
    file: String,
    kind: String,
}

#[derive(Debug, Deserialize)]
struct Manifest {
    files: Vec<ManifestEntry>,
}

/// The files that `manifest.json` lists. Each `.json` file of the
/// directory other than the manifest and the schema must be listed: the
/// vectors' README requires a harness to fail on a file that the
/// manifest does not list.
fn manifest() -> Vec<ManifestEntry> {
    let manifest: Manifest = serde_json::from_str(&read_vector_file("manifest.json"))
        .unwrap_or_else(|err| panic!("parse manifest.json: {err}"));
    let dir = vectors_dir();
    let entries = std::fs::read_dir(&dir).unwrap_or_else(|err| panic!("{}: {err}", dir.display()));
    for entry in entries {
        let path = entry
            .unwrap_or_else(|err| panic!("{}: {err}", dir.display()))
            .path();
        if path.extension() != Some(std::ffi::OsStr::new("json")) {
            continue;
        }
        let name = path
            .file_name()
            .and_then(std::ffi::OsStr::to_str)
            .unwrap_or_else(|| panic!("{}: the file name is no UTF-8", path.display()));
        if name == "manifest.json" || name == "vector-schema.json" {
            continue;
        }
        assert!(
            manifest.files.iter().any(|listed| listed.file == name),
            "{}: manifest.json does not list it, so no harness runs it",
            path.display()
        );
    }
    manifest.files
}

const KNOWN_METHODS: &[&str] = &[
    METHOD_SESSION_CREATE,
    METHOD_SESSION_RESUME,
    METHOD_SESSION_CLOSE,
    METHOD_SESSION_AUTHENTICATE,
    METHOD_MESSAGE_DELIVER,
    METHOD_MESSAGE_ACK,
    METHOD_MESSAGE_POLL,
    METHOD_MESSAGE_STATUS,
    METHOD_CAPABILITY_UPDATE,
    METHOD_CAPABILITY_LIST,
    METHOD_FLOW_START,
    METHOD_FLOW_PROGRESS,
    METHOD_FLOW_ACTION,
    METHOD_FLOW_COMPLETE,
    METHOD_FLOW_ERROR,
    METHOD_FLOW_CANCEL,
    METHOD_CREDENTIAL_NOTIFICATION,
    METHOD_RESOLVE,
    METHOD_RELAY_REGISTER,
];

fn known_error(code: i64) -> bool {
    const KNOWN: &[i64] = &[
        -32700, -32600, -32601, -32602, -32603, -31000, -31001, -31002, -31003, -31004, -31005,
        -31006, -31007, -31008, -31009, -31010, -31011, -31012, -31013, -31014, -31015, -31016,
        -31017, -31018, -31019, -31020, -31022,
    ];
    KNOWN.contains(&code)
}

/// Structural validity of an input request (go-wmp's `assertValidRequest`).
fn assert_valid_request(vector: &TestVector) {
    let jsonrpc = vector.input.get("jsonrpc").and_then(Value::as_str);
    assert_eq!(jsonrpc, Some("2.0"), "{}: jsonrpc must be 2.0", vector.id);
    let method = vector.input.get("method").and_then(Value::as_str);
    let Some(method) = method else {
        panic!("{}: method must not be empty", vector.id);
    };
    if !KNOWN_METHODS.contains(&method) {
        return; // some vectors deliberately use unknown methods
    }
    if let Some(params) = vector.input.get("params") {
        if let Some(map) = params.as_object() {
            assert!(
                map.contains_key("wmp"),
                "{}: params.wmp must exist for method {method}",
                vector.id
            );
        }
    }
}

/// Structural validity of an expected response (`assertValidResponse`).
fn assert_valid_response(vector: &TestVector, raw: &Value) {
    assert_eq!(
        raw.get("jsonrpc").and_then(Value::as_str),
        Some("2.0"),
        "{}: response jsonrpc must be 2.0",
        vector.id
    );
    if let Some(result) = raw.get("result") {
        assert!(
            result.get("wmp").is_some(),
            "{}: result.wmp must exist",
            vector.id
        );
    }
}

/// Structural validity of an expected error (`assertValidError`).
fn assert_valid_error(vector: &TestVector, raw: &Value) {
    assert_eq!(
        raw.get("jsonrpc").and_then(Value::as_str),
        Some("2.0"),
        "{}: error response jsonrpc must be 2.0",
        vector.id
    );
    let error = raw
        .get("error")
        .unwrap_or_else(|| panic!("{}: error member must exist", vector.id));
    let code = error.get("code").and_then(Value::as_i64);
    let Some(code) = code else {
        panic!("{}: error.code must exist", vector.id);
    };
    assert!(
        known_error(code),
        "{}: unknown error code {code}",
        vector.id
    );
    assert!(
        error
            .get("message")
            .and_then(Value::as_str)
            .is_some_and(|m| !m.is_empty()),
        "{}: error.message must not be empty",
        vector.id
    );
}

/// Each file of the manifest by its kind. `rpc` and `interop` files get
/// the structural checks of each message. The `transport-http` vectors
/// replay against an HTTPS/SSE server (WMP Transport §4). This
/// repository has none, so a line on stderr names them as not run.
#[test]
fn conformance_structural_validity() {
    use std::io::Write;
    for entry in manifest() {
        match entry.kind.as_str() {
            "rpc" | "interop" => structurally_valid(&entry.file),
            "transport-http" => {
                serde_json::from_str::<Value>(&read_vector_file(&entry.file))
                    .unwrap_or_else(|err| panic!("parse {}: {err}", entry.file));
                writeln!(
                    std::io::stderr(),
                    "wmp vectors: {} not run: this repository has no WMP HTTP/SSE transport server",
                    entry.file
                )
                .unwrap_or_else(|err| panic!("write to stderr: {err}"));
            }
            other => panic!(
                "{}: no harness here runs the manifest kind {other:?}",
                entry.file
            ),
        }
    }
}

/// The structural checks of each message of the file `file`.
fn structurally_valid(file: &str) {
    match file {
        // errors.json: the inputs use deliberately invalid methods, but
        // they are still JSON-RPC 2.0 messages.
        "errors.json" => {
            for vector in load_vectors(file) {
                let jsonrpc = vector.input.get("jsonrpc").and_then(Value::as_str);
                assert_eq!(jsonrpc, Some("2.0"), "{}: jsonrpc must be 2.0", vector.id);
                if let Some(error) = &vector.expected_error {
                    assert_valid_error(&vector, error);
                }
            }
        }
        // flow-lifecycle.json: a vector is a multi-step sequence (an array
        // of {step, message}) or a single message; every message is a
        // valid request. go-wmp also checks DCQL query-id consistency
        // here — that check returns with the openid4x profile, out of
        // this crate's scope.
        "flow-lifecycle.json" => {
            for vector in load_vectors(file) {
                match &vector.input {
                    Value::Array(steps) => {
                        for step in steps {
                            let message = step
                                .get("message")
                                .unwrap_or_else(|| panic!("{}: step without message", vector.id));
                            let step_vector = TestVector {
                                id: format!(
                                    "{}/{}",
                                    vector.id,
                                    step.get("step").and_then(Value::as_str).unwrap_or("?")
                                ),
                                input: message.clone(),
                                ..vector.clone()
                            };
                            assert_valid_request(&step_vector);
                        }
                    }
                    single => {
                        let single_vector = TestVector {
                            input: single.clone(),
                            ..vector.clone()
                        };
                        assert_valid_request(&single_vector);
                    }
                }
                if let Some(response) = &vector.expected_response {
                    if !response.is_null() {
                        assert_valid_response(&vector, response);
                    }
                }
            }
        }
        _ => {
            for vector in load_vectors(file) {
                if vector.input.is_object() {
                    assert_valid_request(&vector);
                }
                if let Some(response) = &vector.expected_response {
                    if !response.is_null() {
                        assert_valid_response(&vector, response);
                    }
                }
                if let Some(error) = &vector.expected_error {
                    assert_valid_error(&vector, error);
                }
            }
        }
    }
}

/// Every method a vector uses is a known WMP method constant
/// (`TestConformanceMethodCoverage`).
#[test]
fn conformance_method_coverage() {
    #[expect(
        clippy::disallowed_types,
        reason = "the coverage failure lists the methods in order"
    )]
    let mut vector_methods = std::collections::BTreeSet::new();
    for file in [
        "session-create.json",
        "session-lifecycle.json",
        "message-deliver.json",
        "resolve.json",
    ] {
        for vector in load_vectors(file) {
            if let Some(method) = vector.input.get("method").and_then(Value::as_str) {
                if !method.is_empty() {
                    vector_methods.insert(method.to_owned());
                }
            }
        }
    }
    for method in vector_methods {
        assert!(
            KNOWN_METHODS.contains(&method.as_str()),
            "vector method {method:?} not in known method constants"
        );
    }
}

// --- The interop execution harness (`interop_test.go`) ---

/// A handler whose `resolve` is driven by the vector's `handler_action`.
struct InteropHandler {
    action: Option<HandlerAction>,
}

impl Handler for InteropHandler {
    fn resolve(
        &self,
        _ctx: &RequestContext,
        _params: &ResolveParams,
    ) -> Result<ResolveResult, HandlerError> {
        let Some(action) = &self.action else {
            return Err(RpcError::code(-32601).into());
        };
        if action.method != METHOD_RESOLVE {
            return Err(RpcError::code(-32601).into());
        }
        if let Some(error) = &action.error {
            let error: RpcError = serde_json::from_value(error.clone())
                .unwrap_or_else(|e| panic!("parse handler action error: {e}"));
            return Err(error.into());
        }
        if let Some(result) = &action.r#return {
            return serde_json::from_value(result.clone())
                .map_err(|e| HandlerError::Internal(Box::new(e)));
        }
        Err(RpcError::code(-32601).into())
    }
}

/// Rejects every method when false.
struct StaticValidator {
    valid: bool,
}

impl Validator for StaticValidator {
    fn validate_method(&self, _method: &str, _data: &[u8]) -> Result<(), String> {
        self.valid
            .then_some(())
            .ok_or_else(|| "rejected by test validator".to_owned())
    }
}

/// Rejects every method when false.
struct StaticAuthorizer {
    allowed: bool,
}

impl Authorizer for StaticAuthorizer {
    fn authorize(&self, _ctx: &RequestContext, _method: &str, _params: &Value) -> bool {
        self.allowed
    }
}

/// Adds a session_id to a vector input that predates WMP Core §3.2's
/// no-session rule (spec #80): the live interop.json still holds entries
/// whose requests name no session, which a conforming responder now
/// refuses with `-32602` and does not run. The rule post-dates those
/// vectors; this names a session for them until the spec checkout
/// catches up — and is a no-op the day it does (a vector that carries
/// its own session id is left untouched), at which point it can be
/// deleted. The substitution is logged so the drift stays visible in
/// every run, not silent.
fn name_session_for_vector(vector_id: &str, input: &Value) -> Value {
    if input
        .pointer("/params/wmp/session_id")
        .and_then(Value::as_str)
        .is_some_and(|id| !id.is_empty())
    {
        return input.clone();
    }
    eprintln!(
        "vector {vector_id} predates core 3.2's no-session rule: naming a session for it (spec #80 vs interop.json)"
    );
    let mut named = input.clone();
    if let Some(wmp) = named
        .pointer_mut("/params/wmp")
        .and_then(Value::as_object_mut)
    {
        wmp.insert("session_id".to_owned(), json!("ses-interop"));
    }
    named
}

#[test]
fn interop_vectors() {
    for vector in load_vectors("interop.json") {
        let handler = Arc::new(InteropHandler {
            action: vector.handler_action.clone(),
        });
        let mut builder = PeerBuilder::new(handler).max_message_size(1 << 20);
        if let Some(options) = &vector.peer_options {
            if options.authorize == Some(false) {
                builder = builder.authorizer(Arc::new(StaticAuthorizer { allowed: false }));
            }
            if options.validate == Some(false) {
                builder = builder.validator(Arc::new(StaticValidator { valid: false }));
            }
        }
        let peer = builder.build();
        let input = name_session_for_vector(&vector.id, &vector.input);
        let data = serde_json::to_vec(&input).expect("serialize input");
        let response = peer
            .handle_request_sync(
                &RequestContext {
                    session_access: wmp_core::context::SessionAccess::TrustedInProcess,
                    ..RequestContext::default()
                },
                &data,
            )
            .unwrap_or_else(|err| panic!("{}: handle_request_sync failed: {err}", vector.id));

        // A notification-style vector expects no response.
        if vector
            .expected_response
            .as_ref()
            .is_some_and(Value::is_null)
        {
            assert!(response.is_none(), "{}: expected no response", vector.id);
            continue;
        }
        if let Some(expected) = &vector.expected_error {
            let Some(bytes) = &response else {
                panic!("{}: expected an error response, got none", vector.id);
            };
            let actual: Value =
                serde_json::from_slice(bytes).unwrap_or_else(|e| panic!("{}: {e}", vector.id));
            let actual_error = actual.get("error").cloned().unwrap_or_else(|| {
                panic!("{}: expected an error, got a success: {actual}", vector.id)
            });
            let actual_code = actual_error.get("code").and_then(Value::as_i64);
            let expected_code = expected
                .get("error")
                .and_then(|e| e.get("code"))
                .and_then(Value::as_i64);
            assert_eq!(
                actual_code, expected_code,
                "{}: error code mismatch",
                vector.id
            );
            assert!(
                actual_error
                    .get("message")
                    .and_then(Value::as_str)
                    .is_some_and(|m| !m.is_empty()),
                "{}: error message must not be empty",
                vector.id
            );
            continue;
        }
        if let Some(expected) = &vector.expected_response {
            let Some(bytes) = &response else {
                panic!("{}: expected a success response, got none", vector.id);
            };
            let actual: Value =
                serde_json::from_slice(bytes).unwrap_or_else(|e| panic!("{}: {e}", vector.id));
            assert_eq!(actual, *expected, "{}: response mismatch", vector.id);
            continue;
        }
        assert!(
            response.is_none(),
            "{}: expected no response, got {:?}",
            vector.id,
            String::from_utf8_lossy(response.as_deref().unwrap_or(&[]))
        );
    }
}

// --- The session-create execution harness (`sessionservice_vectors_test.go`) ---

/// A deterministic entropy source: a counter, so identifiers and tokens are
/// unguessable in shape but reproducible in tests.
fn counter_entropy() -> wmp_core::sessionservice::EntropyFn {
    let counter = Arc::new(AtomicU64::new(0));
    Arc::new(move |bytes: &mut [u8]| {
        let n = counter.fetch_add(1, Ordering::SeqCst);
        for (i, b) in bytes.iter_mut().enumerate() {
            *b = (n >> (i % 8)) as u8;
        }
        true
    })
}

/// A fixed clock: the service never reads the wall clock.
fn fixed_clock() -> wmp_core::sessionservice::Clock {
    Arc::new(|| 1_730_000_000)
}

/// The transport principal matching a create vector's declared sender.
fn create_context(input: &Value) -> RequestContext {
    let subject = input
        .pointer("/params/wmp/sender")
        .and_then(Value::as_str)
        .unwrap_or("alice");
    RequestContext {
        principal: Some(Principal::new(subject, "")),
        ..RequestContext::default()
    }
}

fn service_peer_with_versions(versions: Vec<Version>) -> (Arc<Peer>, Arc<dyn SessionStore>) {
    let store = Arc::new(MemorySessionStore::new());
    let supported = Capabilities(
        [(
            "messaging".to_owned(),
            serde_json::from_str::<Box<serde_json::value::RawValue>>(r#"{"max_size":65536}"#)
                .expect("parse capability"),
        )]
        .into_iter()
        .collect(),
    );
    let service = Arc::new(
        SessionService::new(SessionServiceConfig {
            store: Some(store.clone()),
            supported,
            versions,
            entropy: Some(counter_entropy()),
            ..SessionServiceConfig::default()
        })
        .expect("service"),
    );
    let handler = Arc::new(SessionHandler::new(service, fixed_clock()));
    let peer = PeerBuilder::new(handler)
        .session_store(store.clone())
        .build();
    (peer, store)
}

fn service_peer() -> (Arc<Peer>, Arc<dyn SessionStore>) {
    service_peer_with_versions(Vec::new())
}

/// The service's supported versions a vector's setup names, parsed as a
/// configuration parses them.
fn setup_versions(vector: &TestVector) -> Vec<Version> {
    let Some(values) = vector
        .setup
        .get("supported_versions")
        .and_then(Value::as_array)
    else {
        return Vec::new();
    };
    values
        .iter()
        .map(|value| {
            value
                .as_str()
                .and_then(|version| version.parse().ok())
                .unwrap_or_else(|| panic!("{}: setup version {value} is no version", vector.id))
        })
        .collect()
}

#[test]
fn session_create_vectors() {
    let mut peer: Option<Arc<Peer>> = None;
    let mut configured_for: Vec<Version> = Vec::new();
    for vector in load_vectors("session-create.json") {
        // The vector's setup names the service's supported versions;
        // the peer is rebuilt when they differ from the current one.
        let setup_versions = setup_versions(&vector);
        if peer.is_none() || configured_for != setup_versions {
            let (built, _store) = service_peer_with_versions(setup_versions.clone());
            peer = Some(built);
            configured_for = setup_versions;
        }
        let peer = peer.as_ref().expect("the peer is built");
        // Only tls-mode creates run; MLS vectors need an MLS-capable service.
        let mode = vector
            .input
            .get("params")
            .and_then(|p| p.get("security"))
            .and_then(|s| s.get("mode"))
            .and_then(Value::as_str);
        if mode != Some("tls") || vector.expected_response.is_none() {
            continue;
        }
        let data = serde_json::to_vec(&vector.input).expect("serialize input");
        let response = peer
            .handle_request_sync(&create_context(&vector.input), &data)
            .unwrap_or_else(|err| panic!("{}: {err}", vector.id))
            .unwrap_or_else(|| panic!("{}: expected a response", vector.id));
        let actual: Value =
            serde_json::from_slice(&response).unwrap_or_else(|e| panic!("{}: {e}", vector.id));
        let expected = vector.expected_response.clone().unwrap();

        // The session id is server-generated: match the metadata schema's
        // pattern rather than the literal.
        let session_id = actual
            .get("result")
            .and_then(|r| r.get("wmp"))
            .and_then(|w| w.get("session_id"))
            .and_then(Value::as_str)
            .unwrap_or_else(|| panic!("{}: result.wmp.session_id missing", vector.id));
        assert!(
            session_id.starts_with("ses-")
                && session_id.len() > 4
                && session_id
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-'),
            "{}: session_id {session_id:?} does not match ^ses-[a-zA-Z0-9]+$",
            vector.id
        );
        // challenge (the identity-assertion replay nonce) is a separate
        // feature; the harness does not assert it.
        let version = actual
            .get("result")
            .and_then(|r| r.get("wmp"))
            .and_then(|w| w.get("version"))
            .cloned()
            .unwrap_or_default();
        let expected_version = expected
            .get("result")
            .and_then(|r| r.get("wmp"))
            .and_then(|w| w.get("version"))
            .cloned()
            .unwrap_or_default();
        assert_eq!(version, expected_version, "{}: version", vector.id);
        for member in ["capabilities", "security"] {
            let got = actual
                .get("result")
                .and_then(|r| r.get(member))
                .cloned()
                .unwrap_or_default();
            let want = expected
                .get("result")
                .and_then(|r| r.get(member))
                .cloned()
                .unwrap_or_default();
            assert_eq!(got, want, "{}: {member}", vector.id);
        }
    }
}

/// The `wmp.session.create` vectors of errors.json: an offer no supported
/// version answers is `-31013` whose `data` lists every supported version,
/// and a malformed offer is `-32602` (core §2.2.2). The invitation
/// vectors run their §5.2/§5.4/§5.3 refusals against the gate's own
/// harness ([`invitation_vectors`]).
#[test]
fn session_create_version_errors() {
    let vectors: Vec<TestVector> = load_vectors("errors.json")
        .into_iter()
        .filter(|vector| {
            vector.input.get("method").and_then(Value::as_str) == Some(METHOD_SESSION_CREATE)
                && vector
                    .input
                    .pointer("/params/invitation_nonce")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .is_empty()
        })
        .collect();
    assert!(
        !vectors.is_empty(),
        "errors.json holds no wmp.session.create vector"
    );
    for vector in vectors {
        let expected = vector
            .expected_error
            .as_ref()
            .and_then(|expected| expected.get("error"))
            .unwrap_or_else(|| panic!("{}: expected_error.error missing", vector.id));
        let (peer, _store) = service_peer_with_versions(setup_versions(&vector));
        // The vectors-README contract for errors.json is the `rpc` kind:
        // "structural checks of each message today; an implementation
        // MAY also run the vector against a peer" — this harness chooses
        // to run them, and the choice makes each vector's precondition
        // (the state its notes describe, which no vector JSON carries)
        // the harness's to arrange.
        let data = serde_json::to_vec(&vector.input).expect("serialize input");
        let response = peer
            .handle_request_sync(&create_context(&vector.input), &data)
            .unwrap_or_else(|err| panic!("{}: handle_request_sync failed: {err}", vector.id))
            .unwrap_or_else(|| panic!("{}: expected a response", vector.id));
        let actual: Value =
            serde_json::from_slice(&response).unwrap_or_else(|e| panic!("{}: {e}", vector.id));
        let error = actual
            .get("error")
            .unwrap_or_else(|| panic!("{}: expected an error, got {actual}", vector.id));
        // The message is wording; the code and the data are the contract.
        for member in ["code", "data"] {
            assert_eq!(
                error.get(member),
                expected.get(member),
                "{}: error {member}",
                vector.id
            );
        }
    }
}

/// The invited-create vectors of errors.json (wmp-invitation §5.2, §5.3,
/// §5.4), run against the peer the gate serves — the reference
/// responder-side lifecycle, the mirror of go-wmp #85's harness: a
/// replayed nonce answers `invitation_consumed` (the §2.4 tombstone,
/// kept until `expires_at` so the replay is told from an unknown nonce);
/// a create whose inline credential is missing answers
/// `invitation_credential_invalid` and never runs anonymously; a join
/// create whose `join_session_id` differs from the session stored with
/// the invitation answers the nonce's own reason, spent.
///
/// Each vector's notes describe the responder state it needs, which the
/// harness seeds: a tombstone, a live nonce with no client certificate
/// on the connection, a live nonce naming `ses-join001` with the
/// invitee's certificate verified.
#[test]
fn invitation_vectors() {
    let mut ran = 0;
    for vector in load_vectors("errors.json") {
        if !vector.id.starts_with("error-invitation-") {
            continue;
        }
        let expected = vector
            .expected_error
            .as_ref()
            .and_then(|expected| expected.get("error"))
            .unwrap_or_else(|| panic!("{}: expected_error.error missing", vector.id));
        ran += 1;
        let nonce = vector
            .input
            .pointer("/params/invitation_nonce")
            .and_then(Value::as_str)
            .unwrap_or_else(|| panic!("{}: the vector names no nonce", vector.id))
            .to_owned();
        let sender = vector
            .input
            .pointer("/params/wmp/sender")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();

        // The state each vector's notes describe (the responder a real
        // transport would have established when the request arrived).
        let invitations: Arc<MemoryInvitationStore> = Arc::new(MemoryInvitationStore::new());
        let invitation;
        let mut ctx = RequestContext::default();
        match vector.id.as_str() {
            // "A nonce that an earlier create consumed": the tombstone is
            // kept until expires_at (§2.4, §5.2).
            "error-invitation-consumed" => {
                invitation = seeded_invitation(&nonce, None);
                invitations
                    .put(1_730_000_000, &nonce, &invitation)
                    .expect("the precondition seeds");
                use wmp_core::invitation::InvitationStore as _;
                assert!(matches!(
                    invitations.reserve(1_730_000_000, &nonce),
                    Ok(wmp_core::invitation::ReserveOutcome::Valid(_))
                ));
                invitations
                    .consume(&nonce)
                    .expect("the earlier create consumed");
            }
            // "The TLS connection presented no client certificate"
            // (§5.4): a live nonce, and no authenticated principal.
            "error-invitation-credential-invalid" => {
                invitation = seeded_invitation(&nonce, None);
                invitations
                    .put(1_730_000_000, &nonce, &invitation)
                    .expect("the precondition seeds");
            }
            // "The invitation stored with the nonce names session
            // ses-join001 and the TLS client certificate verifies"
            // (§5.3): a live join invitation naming that session, riding
            // the principal the verified certificate establishes.
            "error-invitation-join-session-mismatch" => {
                invitation = seeded_invitation(&nonce, Some("ses-join001"));
                invitations
                    .put(1_730_000_000, &nonce, &invitation)
                    .expect("the precondition seeds");
                ctx = RequestContext {
                    principal: Some(Principal::new(&sender, "")),
                    ..RequestContext::default()
                };
            }
            other => panic!("{other}: no precondition arranged for its invitation nonce"),
        }

        // The gate peer: the service's own session handler under the
        // reference invited-create lifecycle (the go #85 harness's
        // shape).
        let (peer, store) = service_peer();
        let gate = wmp_core::invitation_gate::InvitationGate::new(
            wmp_core::invitation_gate::InvitationGateConfig {
                store: invitations,
                sessions: Some(store),
                clock: fixed_clock(),
                ..wmp_core::invitation_gate::InvitationGateConfig::new(Arc::new(
                    MemoryInvitationStore::new(),
                ))
            },
        );
        peer.use_middleware(gate.middleware());

        let data = serde_json::to_vec(&vector.input).expect("serialize input");
        let response = peer
            .handle_request_sync(&ctx, &data)
            .unwrap_or_else(|err| panic!("{}: handle_request_sync failed: {err}", vector.id))
            .unwrap_or_else(|| panic!("{}: expected a response", vector.id));
        let actual: Value =
            serde_json::from_slice(&response).unwrap_or_else(|e| panic!("{}: {e}", vector.id));
        let error = actual
            .get("error")
            .unwrap_or_else(|| panic!("{}: expected an error, got {actual}", vector.id));
        for member in ["code", "data"] {
            assert_eq!(
                error.get(member),
                expected.get(member),
                "{}: error {member}",
                vector.id
            );
        }
    }
    assert!(ran >= 3, "errors.json holds no invitation vector");
}

/// A live invitation for `nonce`, valid at the fixed clock's instant —
/// naming `session_id` when the vector's notes say the stored invitation
/// names one (the §5.3 join shape, purpose `join` per §2.1).
fn seeded_invitation(nonce: &str, session_id: Option<&str>) -> Invitation {
    let mut invitation = new_invitation(
        "x509:san:dns:inviter.example.com",
        "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
        3600,
        1_730_000_000,
        &counter_entropy(),
    )
    .expect("the fixture mints");
    invitation.nonce = nonce.to_owned();
    if let Some(session_id) = session_id {
        invitation.purpose = INVITATION_PURPOSE_JOIN.to_owned();
        invitation.session_id = session_id.to_owned();
    }
    invitation
}

/// The orchestrator deliver vectors of errors.json (WMP Core §5.1,
/// spec #29): a `wmp.message.deliver` request to a responder that only
/// orchestrates flows is `-31005` with `data` `{"unsupported":
/// "messaging"}` when the session did not negotiate `messaging`
/// (§3.8.1, §10.3), and `-31008` when it did and has no recipient. The
/// sessions the vectors describe (Core §5.1, each vector's notes) are
/// pre-seeded in the store: `ses-orch001` negotiated flows and sign
/// only; `ses-orch002` negotiated messaging.
#[test]
fn orchestrator_deliver_vectors() {
    struct NoopHandler;
    impl Handler for NoopHandler {}

    let mut ran = 0;
    for vector in load_vectors("errors.json") {
        if !vector.id.starts_with("error-deliver-to-orchestrator-") {
            continue;
        }
        let Some(expected) = vector.expected_error.as_ref().and_then(|e| e.get("error")) else {
            panic!("{}: expected_error.error missing", vector.id);
        };
        ran += 1;
        let session_id = vector
            .input
            .pointer("/params/wmp/session_id")
            .and_then(Value::as_str)
            .unwrap_or_else(|| panic!("{}: the vector names no session", vector.id));
        let capabilities: Capabilities = if vector.id.ends_with("-no-recipient") {
            // The notes: ses-orch002 negotiated messaging and holds no
            // participant the message can be delivered to.
            serde_json::from_value(serde_json::json!({
                "messaging": {"max_size": 65536},
            }))
            .expect("the messaging capability parses")
        } else {
            // The notes: ses-orch001 is a tls session whose only
            // participant is the wallet; it negotiated flows and sign
            // but not messaging.
            serde_json::from_value(serde_json::json!({
                "flows": {"max_concurrent": 10},
                "sign": {"proof_types": ["jwt"]},
            }))
            .expect("the flows and sign capabilities parse")
        };
        let store = Arc::new(MemorySessionStore::new());
        store
            .create(Session {
                id: session_id.to_owned(),
                capabilities,
                security: serde_json::from_value(serde_json::json!({"mode": "tls"}))
                    .expect("the tls mode parses"),
                ..Session::default()
            })
            .expect("the precondition seeds");
        let peer = PeerBuilder::new(Arc::new(NoopHandler))
            .session_store(store)
            .orchestrator_messages(OrchestratorMessageOptions::default())
            .build();
        let data = serde_json::to_vec(&vector.input).expect("serialize input");
        let response = peer
            .handle_request_sync(
                &RequestContext {
                    session_access: wmp_core::context::SessionAccess::TrustedInProcess,
                    ..RequestContext::default()
                },
                &data,
            )
            .unwrap_or_else(|err| panic!("{}: handle_request_sync failed: {err}", vector.id))
            .unwrap_or_else(|| panic!("{}: expected an error response", vector.id));
        let actual: Value =
            serde_json::from_slice(&response).unwrap_or_else(|e| panic!("{}: {e}", vector.id));
        let error = actual
            .get("error")
            .unwrap_or_else(|| panic!("{}: expected an error, got {actual}", vector.id));
        // The code and the data are the contract; the message is the
        // code's fixed wording.
        assert_eq!(
            error.get("code"),
            expected.get("code"),
            "{}: error code",
            vector.id
        );
        assert_eq!(
            error.get("data"),
            expected.get("data"),
            "{}: error data",
            vector.id
        );
    }
    assert!(ran >= 2, "errors.json holds no orchestrator deliver vector");
}

/// The match flow's result is the closed set of WMP OpenID4x §3.3.2
/// (spec #30): `satisfiable` (boolean, required), `satisfiable_query_ids`
/// (strings, unique, each an id of the verifier's query) and `code`
/// (`no_match`, `insufficient`, `error`, required exactly when
/// `satisfiable` is false) — nothing else, "in any member or at any
/// depth" (§3.3.3). The vector referee picks the closed set by the flow
/// type the start step recorded for the `flow_id`, never by the
/// result's members: a result that omits `satisfiable` is refused like
/// any other, and a completion of another flow type that carries a
/// stray `satisfiable` is none of this rule's business.
#[test]
fn match_flow_results_are_the_closed_set() {
    /// What the referee knows about one flow: its recorded type, and
    /// the ids of the verifier's credential queries (OpenID4x §3.3.1:
    /// the start's `dcql_query` is validated by the orchestrator, so
    /// the wallet's result may only name its ids).
    #[derive(Default)]
    struct Seen {
        flow_type: String,
        query_ids: Vec<String>,
    }

    let mut violations: Vec<String> = Vec::new();
    let mut checked = 0;
    for vector in load_vectors("flow-lifecycle.json") {
        let steps = match &vector.input {
            Value::Array(steps) => steps.clone(),
            single => vec![single.clone()],
        };
        let mut flows: rustc_hash::FxHashMap<String, Seen> = Default::default();
        for step in &steps {
            // A step wraps its message; a single-message vector IS the
            // message (the harness's structural walk treats both).
            let message = step.get("message").unwrap_or(step);
            let method = message.get("method").and_then(Value::as_str);
            let params = message.get("params").cloned().unwrap_or_default();
            let flow_id = params
                .get("flow_id")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            match method {
                Some("wmp.flow.start") => {
                    let flow_type = params
                        .get("flow_type")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_owned();
                    let query_ids = params
                        .pointer("/params/dcql_query/credentials")
                        .and_then(Value::as_array)
                        .map(|queries| {
                            queries
                                .iter()
                                .filter_map(|q| q.get("id").and_then(Value::as_str))
                                .map(str::to_owned)
                                .collect()
                        })
                        .unwrap_or_default();
                    flows.insert(
                        flow_id,
                        Seen {
                            flow_type,
                            query_ids,
                        },
                    );
                }
                Some("wmp.flow.complete") => {
                    // The rule runs only for a flow whose RECORDED type
                    // is `match` (spec #30): never for a result that
                    // merely carries `satisfiable`.
                    let Some(seen) = flows.get(&flow_id) else {
                        continue;
                    };
                    if seen.flow_type != "match" {
                        continue;
                    }
                    checked += 1;
                    let result = params
                        .get("result")
                        .cloned()
                        .unwrap_or_else(|| serde_json::json!({}));
                    if let Err(reason) = check_match_result(&result, &seen.query_ids) {
                        violations.push(format!("{}: {reason}", vector.id));
                    }
                }
                _ => {}
            }
        }
    }
    assert!(checked > 0, "flow-lifecycle.json holds no match flow");
    assert!(
        violations.is_empty(),
        "match results that violate the closed set: {violations:#?}"
    );
}

/// Checks one match result against the closed set of WMP OpenID4x
/// §3.3.2/§3.3.3 (spec #30). `query_ids` are the ids of the verifier's
/// credential queries in the start: every `satisfiable_query_ids`
/// element must be one of them, at most once.
fn check_match_result(result: &Value, query_ids: &[String]) -> Result<(), String> {
    let Some(satisfiable) = result.get("satisfiable").and_then(Value::as_bool) else {
        return Err("a match result cannot omit satisfiable (it is required)".to_owned());
    };
    // §3.3.2: code is `no_match`, `insufficient` or `error`, required
    // exactly when satisfiable is false.
    let code = result.get("code").and_then(Value::as_str);
    match (code, satisfiable) {
        (None, false) => return Err("code is required when satisfiable is false".to_owned()),
        (Some(_), true) => return Err("code is present while satisfiable is true".to_owned()),
        (None, true) => {}
        (Some("no_match" | "insufficient" | "error"), false) => {}
        (Some(_), false) => return Err("code is not one of the listed values".to_owned()),
    }
    // §3.3.2: every satisfiable_query_ids element is a string, an id
    // of the query, at most once.
    if let Some(ids) = result.get("satisfiable_query_ids") {
        let Some(ids) = ids.as_array() else {
            return Err("satisfiable_query_ids is not an array".to_owned());
        };
        let mut seen = rustc_hash::FxHashSet::default();
        for id in ids {
            let Some(id) = id.as_str() else {
                return Err("a satisfiable_query_ids element is not a string".to_owned());
            };
            if !seen.insert(id.to_owned()) {
                return Err(format!("satisfiable_query_ids repeats {id:?}"));
            }
            if !query_ids.iter().any(|known| known == id) {
                return Err(format!(
                    "satisfiable_query_ids names {id:?}, which is not an id of the query"
                ));
            }
        }
    }
    // §3.3.3: the closed set — nothing but the three members may ride
    // along, "in any member or at any depth".
    const CLOSED: [&str; 3] = ["satisfiable", "satisfiable_query_ids", "code"];
    if let Some(map) = result.as_object() {
        for member in map.keys() {
            if !CLOSED.contains(&member.as_str()) {
                return Err(format!(
                    "a match result must not carry {member:?} (the closed set of Section 3.3.2)"
                ));
            }
        }
    }
    Ok(())
}

/// The refusal rules of the match closed set (WMP OpenID4x §3.3.2,
/// §3.3.3, spec #30), one fixture per rule; the passing shapes are the
/// vector `flow-match-satisfiable`'s own and the §3.3.2 table's.
#[test]
fn match_result_refusal_rules() {
    let pass = |result: Value, query_ids: &[&str]| {
        let query_ids: Vec<String> = query_ids.iter().map(|id| id.to_string()).collect();
        check_match_result(&result, &query_ids)
    };
    // §3.3.2's table: satisfiable required, code exactly when false.
    assert!(pass(json!({"satisfiable": true}), &[]).is_ok());
    assert!(pass(
        json!({"satisfiable": true, "satisfiable_query_ids": ["pid"]}),
        &["pid"]
    )
    .is_ok());
    assert!(pass(json!({"satisfiable": false, "code": "no_match"}), &[]).is_ok());
    assert!(pass(json!({"satisfiable": false, "code": "insufficient"}), &[]).is_ok());
    assert!(pass(json!({"satisfiable": false, "code": "error"}), &[]).is_ok());
    // A result that omits satisfiable is refused like any other — the
    // closed set is chosen by the flow type, never by the members.
    assert!(pass(json!({}), &[]).is_err());
    assert!(pass(json!({"credentials": []}), &[]).is_err());
    assert!(pass(json!({"satisfiable": "yes"}), &[]).is_err());
    // code: never with satisfiable true, never absent with false, and
    // only the listed values.
    assert!(pass(json!({"satisfiable": true, "code": "no_match"}), &[]).is_err());
    assert!(pass(json!({"satisfiable": false}), &[]).is_err());
    assert!(pass(json!({"satisfiable": false, "code": "not-a-code"}), &[]).is_err());
    // §3.3.3: nothing but the closed set rides along — no claim,
    // disclosure, credential, credential id, format, count or free
    // text, at any member.
    assert!(pass(json!({"satisfiable": true, "credentials": []}), &[]).is_err());
    assert!(pass(json!({"satisfiable": true, "text": "hi"}), &[]).is_err());
    assert!(pass(json!({"satisfiable": true, "matched": 1}), &[]).is_err());
    // §3.3.2: each satisfiable_query_ids element is an id of the
    // query, at most once.
    assert!(pass(
        json!({"satisfiable": true, "satisfiable_query_ids": ["nope"]}),
        &["pid"]
    )
    .is_err());
    assert!(pass(
        json!({"satisfiable": true, "satisfiable_query_ids": ["pid", "pid"]}),
        &["pid"]
    )
    .is_err());
    assert!(pass(
        json!({"satisfiable": true, "satisfiable_query_ids": "pid"}),
        &["pid"]
    )
    .is_err());
    assert!(pass(
        json!({"satisfiable": true, "satisfiable_query_ids": [1]}),
        &["pid"]
    )
    .is_err());
}

/// Generated ids and create results satisfy the shape the schema demands,
/// including a result with no negotiated capabilities (the `capabilities`
/// member is required, even empty).
#[test]
fn session_create_result_has_capabilities() {
    let (peer, _store) = service_peer();
    let ctx = RequestContext {
        principal: Some(Principal::new("alice", "")),
        ..RequestContext::default()
    };
    let request = br#"{"jsonrpc":"2.0","id":"1","method":"wmp.session.create","params":{"wmp":{"version":"0.1"},"capabilities_offered":{"messaging":{}},"security":{"mode":"tls"}}}"#;
    for _ in 0..50 {
        let response = peer
            .handle_request_sync(&ctx, request)
            .expect("handle")
            .expect("response");
        let actual: Value = serde_json::from_slice(&response).expect("parse");
        let capabilities = actual
            .get("result")
            .and_then(|r| r.get("capabilities"))
            .cloned()
            .unwrap_or_else(|| panic!("capabilities missing: {actual}"));
        assert!(capabilities.is_object(), "capabilities must be an object");
    }
}

/// The sender/flows vectors of errors.json (WMP Core §5.1 and §6.1, spec
/// #74 and #83), the mirror of go-wmp #86's harness:
///
/// - a deliver whose `wmp.sender` is not the participant identifier of
///   the authenticated principal the session is bound to (§8.7.1) is
///   refused `-31002` and neither stored nor forwarded;
/// - a `wmp.flow.start` whose flow_id the session already used — live or
///   ended — is refused `-31006`
///   `{"reason": "flow_id_in_use", "retryable": false}` and the flow
///   that holds the id is untouched.
#[test]
fn sender_and_flow_id_vectors() {
    /// A profile that starts any flow and keeps it live, recording the
    /// starts it was asked.
    struct LiveFlowProfile {
        starts: std::sync::atomic::AtomicUsize,
    }
    impl wmp_core::profile::Profile for LiveFlowProfile {
        fn name(&self) -> String {
            "live-flows".to_owned()
        }
        fn capabilities(&self) -> Vec<String> {
            Vec::new()
        }
        fn init(
            &self,
            _ctx: std::sync::Arc<dyn wmp_core::profile::PeerContext>,
        ) -> Result<(), HandlerError> {
            Ok(())
        }
        fn flow_types(&self) -> Vec<String> {
            vec!["oid4vp".to_owned()]
        }
        fn start_flow(
            &self,
            _ctx: &RequestContext,
            ps: &FlowStartParams,
        ) -> Result<FlowStartResult, HandlerError> {
            self.starts
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(FlowStartResult {
                wmp: wmp_core::types::Metadata {
                    version: wmp_core::version::VERSION.to_string(),
                    session_id: ps.wmp.session_id.clone(),
                    ..wmp_core::types::Metadata::default()
                },
                flow_id: ps.flow_id.clone(),
                flow_type: ps.flow_type.clone(),
            })
        }
    }

    let mut ran = 0;
    for vector in load_vectors("errors.json") {
        if !vector.id.starts_with("error-deliver-sender-")
            && !vector.id.starts_with("error-flow-start-id-")
        {
            continue;
        }
        let expected = vector
            .expected_error
            .as_ref()
            .and_then(|expected| expected.get("error"))
            .unwrap_or_else(|| panic!("{}: expected_error.error missing", vector.id));
        ran += 1;
        let session_id = vector
            .input
            .pointer("/params/wmp/session_id")
            .and_then(Value::as_str)
            .unwrap_or_else(|| panic!("{}: the vector names no session", vector.id))
            .to_owned();

        // Session ses-a1b2c3d4 of the vector's notes (core §8.7.1): the
        // principal it is bound to is alice, and bob is its other
        // participant.
        let (peer, store) = service_peer();
        store
            .create(Session {
                id: session_id.clone(),
                // The vector's notes: the session is BOUND to alice
                // (core 8.7.1) — the ownership key the deliver's sender
                // check reads the session by.
                owner: Principal::new("x509:san:dns:alice.example.com", "").key(),
                participants: vec![
                    "x509:san:dns:alice.example.com".to_owned(),
                    "x509:san:dns:bob.example.com".to_owned(),
                ],
                capabilities: serde_json::from_value(serde_json::json!({
                    "messaging": {"max_size": 65536},
                }))
                .expect("the messaging capability parses"),
                security: serde_json::from_value(serde_json::json!({"mode": "tls"}))
                    .expect("the tls mode parses"),
                ..Session::default()
            })
            .expect("the vector's session seeds");
        let ctx = RequestContext {
            principal: Some(Principal::new("x509:san:dns:alice.example.com", "")),
            ..RequestContext::default()
        };

        if vector.id.starts_with("error-flow-start-id-") {
            // flow-1 is live in the session: the profile starts any
            // oid4vp flow and stays live.
            let profile = Arc::new(LiveFlowProfile {
                starts: std::sync::atomic::AtomicUsize::new(0),
            });
            peer.use_profile(profile.clone())
                .expect("the profile registers");
            let first = serde_json::json!({
                "jsonrpc": "2.0",
                "id": "flow-1-first",
                "method": METHOD_FLOW_START,
                "params": {
                    "wmp": {
                        "version": "0.1",
                        "session_id": session_id,
                        "sender": "x509:san:dns:alice.example.com",
                    },
                    "flow_type": "oid4vp",
                    "flow_id": "flow-1",
                },
            });
            let data = serde_json::to_vec(&first).expect("serialize the first start");
            let _ = peer
                .handle_request_sync(&ctx, &data)
                .expect("the first start answers");
            let data = serde_json::to_vec(&vector.input).expect("serialize input");
            let response = peer
                .handle_request_sync(&ctx, &data)
                .unwrap_or_else(|err| panic!("{}: handle_request_sync failed: {err}", vector.id))
                .unwrap_or_else(|| panic!("{}: expected a response", vector.id));
            let actual: Value =
                serde_json::from_slice(&response).unwrap_or_else(|e| panic!("{}: {e}", vector.id));
            let error = actual
                .get("error")
                .unwrap_or_else(|| panic!("{}: expected an error, got {actual}", vector.id));
            for member in ["code", "data"] {
                assert_eq!(
                    error.get(member),
                    expected.get(member),
                    "{}: error {member}",
                    vector.id
                );
            }
            assert_eq!(
                profile.starts.load(std::sync::atomic::Ordering::SeqCst),
                1,
                "{}: the refused restart touched the flow",
                vector.id
            );
            continue;
        }

        // error-deliver-sender-not-principal: the deliver of a sender the
        // session's principal is not (core §5.1, spec #74).
        let data = serde_json::to_vec(&vector.input).expect("serialize input");
        let response = peer
            .handle_request_sync(&ctx, &data)
            .unwrap_or_else(|err| panic!("{}: handle_request_sync failed: {err}", vector.id))
            .unwrap_or_else(|| panic!("{}: expected a response", vector.id));
        let actual: Value =
            serde_json::from_slice(&response).unwrap_or_else(|e| panic!("{}: {e}", vector.id));
        let error = actual
            .get("error")
            .unwrap_or_else(|| panic!("{}: expected an error, got {actual}", vector.id));
        for member in ["code", "data"] {
            assert_eq!(
                error.get(member),
                expected.get(member),
                "{}: error {member}",
                vector.id
            );
        }
    }
    assert!(ran >= 2, "errors.json holds no sender or flow-id vector");
}
