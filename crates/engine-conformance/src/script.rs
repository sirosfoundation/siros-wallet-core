//! The vector-file model: the `engine-vectors` schema as serde types.
//! One JSON object per file; the script is an ordered array of steps
//! (the runner contract, docs/runner-contract.md in the vectors repo).

use serde::Deserialize;

/// One engine test vector, as `vector-schema.json` defines it.
#[derive(Debug, Clone, Deserialize)]
pub struct VectorFile {
    /// The vector's dotted identifier.
    pub id: String,
    /// What the vector tests.
    pub description: String,
    /// What backs the expected behaviour: spec, oidf, policy or
    /// go-observed.
    pub provenance: String,
    /// Where the vector was generated from, at which commit.
    pub generator: Generator,
    /// The latest date a go-observed vector may gate CI.
    #[serde(default)]
    pub review_by: Option<String>,
    /// Why an extended `review_by` is justified.
    #[serde(default)]
    pub review_reason: Option<String>,
    /// The clauses and decisions that demand this behaviour.
    #[serde(default)]
    pub spec_refs: Option<Vec<String>>,
    /// A recorded disagreement between the engines.
    #[serde(default)]
    pub known_divergence: Option<String>,
    /// The capabilities the vector needs from the runner, such as
    /// `alg:ES384` or `crv:P-384`. A runner that lacks one skips the
    /// vector and reports it; a vector without `requires` always runs.
    #[serde(default)]
    pub requires: Vec<Capability>,
    /// The engine configuration the scenario runs under.
    #[serde(default)]
    pub config: Option<serde_json::Value>,
    /// The world the scenario builds: endpoints, keys, wallet state,
    /// time.
    #[serde(default)]
    pub setup: Option<serde_json::Value>,
    /// What the vector runs: a script, or one JSON-RPC request and its
    /// refusal.
    #[serde(flatten)]
    pub kind: VectorKind,
    /// Free text carried forward with a run's report.
    #[serde(default)]
    pub notes: Option<String>,
}

/// The two kinds of vector, the branches of the schema's top-level
/// `oneOf`.
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum VectorKind {
    /// A JSON-RPC vector: the `rpc` kind the bundle shares with the `wmp`
    /// repository, one request in and one refusal out (the runner
    /// contract's §The JSON-RPC vectors).
    Rpc {
        /// The JSON-RPC envelope the wallet host sends into the engine,
        /// exactly as sent.
        input: serde_json::Value,
        /// The JSON-RPC error response the engine MUST answer `input`
        /// with: the same correlation `id`, the same `code`, the
        /// `message` of the code, and the `data` members compared by
        /// presence and value (extra members allowed).
        expected_error: serde_json::Value,
    },
    /// A transcript vector: one engine instance runs the script.
    Transcript {
        /// The steps, in order.
        script: Vec<Step>,
    },
}

/// Where a vector was generated from, at which commit.
#[derive(Debug, Clone, Deserialize)]
pub struct Generator {
    /// The repository.
    pub repo: String,
    /// The commit, full hexadecimal.
    pub commit: String,
    /// The generation date.
    pub date: String,
}

/// One script step. The kinds interleave: `http_out` and `host_ask`
/// steps are satisfied between the `wmp_in`/`wmp_out` steps, in
/// arrival order.
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum Step {
    /// A message from the wallet host into the engine.
    WmpIn {
        /// The step.
        wmp_in: WmpIn,
    },
    /// An outgoing HTTP request the engine makes. The payload is boxed:
    /// the expect/reply pair dwarfs the other steps, and a script is
    /// deserialized once, not held in bulk.
    HttpOut {
        /// The step.
        http_out: Box<HttpOut>,
    },
    /// A sub-flow the engine asks the wallet host for.
    HostAsk {
        /// The step.
        host_ask: HostAsk,
    },
    /// A message from the engine to the wallet host.
    WmpOut {
        /// The step.
        wmp_out: WmpOut,
    },
}

/// `wmp_in`: the message the wallet host sends.
#[derive(Debug, Clone, Deserialize)]
pub struct WmpIn {
    /// A WMP method, e.g. `wmp.flow.start`.
    pub method: String,
    /// The method params as the wallet host sends them.
    #[serde(default)]
    pub params: Option<serde_json::Value>,
}

/// `http_out`: the engine's request, asserted and answered.
#[derive(Debug, Clone, Deserialize)]
pub struct HttpOut {
    /// What the request must look like.
    pub expect: HttpExpect,
    /// The world's answer.
    pub reply: HttpReply,
}

/// The HTTP request expectation.
#[derive(Debug, Clone, Deserialize)]
pub struct HttpExpect {
    /// The method.
    pub method: String,
    /// The exact URL, with `*` wildcards, or a `re:` regular expression.
    pub url: String,
    /// Selected headers that must match.
    #[serde(default)]
    pub headers: Option<serde_json::Value>,
    /// Form members that must be present with these values.
    #[serde(default)]
    pub form: Option<serde_json::Value>,
    /// JSON members that must be present with these values.
    #[serde(default)]
    pub json: Option<serde_json::Value>,
    /// JSON Pointers (RFC 6901) that must resolve to nothing in the request's JSON body, opened
    /// under `jwe_key` when given.
    #[serde(default)]
    pub json_absent: Option<Vec<String>>,
    /// The fetch purpose the engine declared.
    pub purpose: String,
    /// The response size limit the engine declared.
    #[serde(default)]
    pub max_response_bytes: Option<i64>,
    /// The redirect policy the engine declared.
    #[serde(default)]
    pub redirects: Option<String>,
    /// The engine must NOT make this request. The flag is off when absent.
    #[serde(default)]
    pub must_refuse: bool,
    /// The issuer's private JWK that opens the request body: a compact JWE the engine encrypted
    /// to the issuer's `credential_request_encryption` key (OpenID4VCI 1.0 §8.2). `json`
    /// matches the plaintext, and the reply's encrypt-to-offer form reads the offer from it.
    #[serde(default)]
    pub jwe_key: Option<serde_json::Value>,
}

/// The world's answer to the engine's request.
#[derive(Debug, Clone, Deserialize)]
pub struct HttpReply {
    /// The status.
    pub status: i64,
    /// The content type, as a response header.
    #[serde(default)]
    pub content_type: Option<String>,
    /// The response headers the world answers with — e.g. the
    /// `DPoP-Nonce` header of a use_dpop_nonce demand (RFC 9449 §8).
    #[serde(default)]
    pub headers: Option<serde_json::Map<String, serde_json::Value>>,
    /// The body: a string is raw bytes, anything else is JSON.
    #[serde(default)]
    pub body: Option<serde_json::Value>,
    /// The world's answer latency.
    #[serde(default)]
    pub delay_ms: Option<i64>,
}

/// `host_ask`: the sub-flow request, asserted and answered.
#[derive(Debug, Clone, Deserialize)]
pub struct HostAsk {
    /// What the ask must look like (or, with `no_ask`, must not happen).
    pub expect: HostExpect,
    /// The host's answer.
    #[serde(default)]
    pub answer: Option<HostAnswer>,
    /// The engine must not ask at all. The flag is off when absent.
    #[serde(default)]
    pub no_ask: bool,
}

/// The host-ask expectation.
#[derive(Debug, Clone, Deserialize)]
pub struct HostExpect {
    /// The port the host must answer, e.g. `sign` or `core_consent`.
    pub kind: String,
    /// Selected members of the ask that must match.
    #[serde(default)]
    pub inputs: Option<serde_json::Value>,
}

/// A generated scenario can sign the engine's actual input and choose
/// from the actual consent options. External JSON cannot set a callback.
pub type ComputeAnswer = fn(&serde_json::Value) -> Result<serde_json::Value, String>;

/// The host's answer.
#[derive(Debug, Clone, Deserialize)]
pub struct HostAnswer {
    /// A generated answer for an in-process scenario, checked against
    /// the port's usual response type.
    #[serde(skip)]
    pub compute: Option<ComputeAnswer>,
    /// The answer: the tx_code text, the consent decision, the
    /// selection, the attestation pair.
    #[serde(default)]
    pub value: Option<serde_json::Value>,
    /// Signatures over the inputs the engine asked for. The runner builds no such answer, so a
    /// vector that names them does not run.
    #[serde(default)]
    pub signatures: Option<serde_json::Value>,
}

/// `wmp_out`: the engine's message, asserted.
#[derive(Debug, Clone, Deserialize)]
pub struct WmpOut {
    /// What the message must look like.
    pub expect: WmpOutExpect,
    /// The engine must answer with the WMP error named in `error_code`. The flag is off when
    /// absent.
    #[serde(default)]
    pub must_refuse: bool,
    /// The error code the refusal carries.
    #[serde(default)]
    pub error_code: Option<i64>,
}

/// The wmp_out expectation.
#[derive(Debug, Clone, Deserialize)]
pub struct WmpOutExpect {
    /// A WMP method, e.g. `wmp.flow.complete`.
    pub method: String,
    /// Selected members that must match, with `*` wildcards for
    /// engine-generated values.
    #[serde(default)]
    pub params: Option<serde_json::Value>,
}

/// A capability a vector requires from the runner: `<namespace>:<name>`
/// in the open vocabulary of the runner contract (`alg:ES384`,
/// `crv:P-384`). The schema checks the form; the runner only compares.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Deserialize)]
#[serde(transparent)]
pub struct Capability(String);

impl Capability {
    /// A capability with the given name.
    pub fn new(name: impl Into<String>) -> Self {
        Self(name.into())
    }

    /// The capability's name.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
