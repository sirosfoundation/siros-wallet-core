//! Browser bindings for the shared Rust holder and verifier. `make zkp` packages the
//! `createZkp` ES module with a single-threaded module worker, types and optional archives.
//! [`PreparedProof`] and [`PendingVerification`] expose the selected system before loading it.
//!
//! `reviewZkpReqRequest` reads a request before the host holds a credential.
//! `obtainProver` obtains a system's circuit artifact from the page's Cache Storage and mirrors,
//! and loads its prover (`circuits`). [`ZkpProvers`] wraps [`Zkp`] with the web wallet's
//! provider set and optional bundled circuits. Its `answer`
//! answers the engine's `prove` ask: a job on siros-zkp-catalogues' wire in, the answer on the
//! wire out. `jobSystem` names the system of such a job, so a page loads its prover first.
//! `vpTokenJson` writes the `vp_token` of the presentations `ZkpPresenter.assemble` writes. A
//! refusal throws an object `{error_code, kind, code}`: `error_code` is what the wallet sends the
//! verifier (`zkp_req`, Section 5).

#![deny(missing_docs)]
#![deny(unsafe_code)]
// Nothing panics outside the tests. scripts/check_panic_sites.py refuses an
// allow of these lints there and finds the panics they cannot see.
#![cfg_attr(
    not(test),
    deny(
        clippy::panic,
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::unreachable,
        clippy::todo,
        clippy::unimplemented,
        clippy::indexing_slicing,
        clippy::disallowed_methods
    )
)]

use serde::{Deserialize, Serialize};
use serde_bytes::ByteBuf;
use siros_openid4vp::cbor::Value as Cbor;
use siros_openid4vp::ids::QueryId;
use siros_zkp_catalogues::artifact::Pinned;
use siros_zkp_catalogues::prover::{ProofJob, ProofOutput, Prover, ProverFailure};
use siros_zkp_catalogues::providers::Provider;
use siros_zkp_catalogues::rulebook::NymAuthRulebook;
use siros_zkp_catalogues::system::NymAuthSystem;
use siros_zkp_catalogues::Zkp;
use siros_zkp_req::ErrorCode;

mod backends;
mod standalone;
pub use standalone::{PendingVerification, PreparedProof};

pub mod circuits;
pub mod presenter;

pub use circuits::obtain_prover;
pub use presenter::ZkpPresenter;

/// The proof job [`ZkpPresenter::job`] returns: opaque to JavaScript, the
/// value [`ZkpProvers::prove_job`] takes.
#[wasm_bindgen::prelude::wasm_bindgen]
pub struct JsProofJob(pub(crate) ProofJob<NymAuthRulebook>);

/// The proof output [`ZkpProvers::prove_job`] returns: the pseudonym and
/// the ZK proof, the value [`ZkpPresenter::assemble`] consumes. Opaque to
/// JavaScript beyond the accessors.
#[wasm_bindgen::prelude::wasm_bindgen]
pub struct JsProofOutput(pub(crate) ProofOutput);

#[wasm_bindgen::prelude::wasm_bindgen]
impl JsProofOutput {
    /// The pseudonym, absent for an assertion-only answer.
    #[wasm_bindgen(js_name = "pseudonym")]
    pub fn pseudonym(&self) -> Option<Vec<u8>> {
        self.0
            .pseudonym
            .as_ref()
            .map(|value| value.as_bytes().to_vec())
    }

    /// The proof as raw bytes (the `zk_proof` bstr).
    #[wasm_bindgen(js_name = "zkProof")]
    pub fn zk_proof(&self) -> Vec<u8> {
        self.0.zk_proof.as_bytes().to_vec()
    }
}
use wasm_bindgen::prelude::*;

/// A refusal, as thrown to JavaScript.
#[derive(Serialize)]
struct Thrown {
    error_code: &'static str,
    kind: &'static str,
    code: String,
    /// The host's reason for a failed source: a status or a JavaScript error. For a job that
    /// does not decode, the member or the check that fails.
    #[serde(skip_serializing_if = "Option::is_none")]
    detail: Option<String>,
    /// The job's system, on a prover's refusal of the job.
    #[serde(skip_serializing_if = "Option::is_none")]
    system: Option<String>,
}

impl Thrown {
    fn thrown(self) -> JsValue {
        self.serialize(&serde_wasm_bindgen::Serializer::new().serialize_maps_as_objects(true))
            .unwrap_or_else(|e| JsValue::from_str(&e.to_string()))
    }
}

fn host(code: &str) -> JsValue {
    Thrown {
        error_code: ErrorCode::AccessDenied.as_str(),
        kind: "host",
        code: code.to_owned(),
        detail: None,
        system: None,
    }
    .thrown()
}

/// A host refusal with the host's reason.
fn host_detail(code: &str, detail: String) -> JsValue {
    Thrown {
        error_code: ErrorCode::AccessDenied.as_str(),
        kind: "host",
        code: code.to_owned(),
        detail: Some(detail),
        system: None,
    }
    .thrown()
}

fn from_js<T: for<'de> Deserialize<'de>>(value: JsValue, what: &str) -> Result<T, JsValue> {
    serde_wasm_bindgen::from_value(value).map_err(|_| host(what))
}

/// Reviews a `zkp_req` Credential Query and the `client_metadata` of its request. A host calls it
/// before it looks for a credential, so it needs no credential, seed or key.
///
/// It answers `{valid: {options, req_sets}}` for a request that follows the rules. Each option
/// lists its `_req` indexes, in the Verifier's order of preference. A refused request answers
/// `{error, item?, option?}`. `error` is the code of the first rule it breaks, and `item` or
/// `option` names where. A refusal is an answer, because a matcher declines many requests.
/// `siros_zkp_req::review_request` reads the request, and its request vectors pin each case.
///
/// `null` and `undefined` read as JSON `null`. A `null` query breaks DCQL's rules, and `null`
/// metadata breaks `zkp_req`, Section 1.2.
///
/// # Errors
///
/// Throws `{kind: "host"}` with `query_not_json` or `client_metadata_not_json` for a value that
/// does not read as JSON, such as a function. It throws `answer_not_serialized` when the answer
/// does not serialize.
#[wasm_bindgen(js_name = reviewZkpReqRequest)]
pub fn review_zkp_req_request(
    query: JsValue,
    client_metadata: JsValue,
) -> Result<JsValue, JsValue> {
    let query: serde_json::Value = from_js(query, "query_not_json")?;
    let client_metadata: serde_json::Value = from_js(client_metadata, "client_metadata_not_json")?;
    siros_zkp_req::review_request(&query, &client_metadata)
        .to_json()
        .serialize(&serde_wasm_bindgen::Serializer::new().serialize_maps_as_objects(true))
        .map_err(|_| host("answer_not_serialized"))
}

/// System identifiers available in this build. The host may enable a subset.
#[wasm_bindgen(js_name = availablePlugins)]
pub fn available_plugins() -> Vec<String> {
    backends::plugins()
        .map(|entry| entry.system.id().to_string())
        .collect()
}

/// The systems enabled by default, excluding experimental profiles.
#[wasm_bindgen(js_name = defaultPlugins)]
pub fn default_plugins() -> Vec<String> {
    backends::plugins()
        .filter(|entry| NymAuthSystem::STABLE.contains(&entry.system))
        .map(|entry| entry.system.id().to_string())
        .collect()
}

/// Whether the package provides the archives itself.
#[wasm_bindgen(js_name = hasBundle)]
pub fn has_bundle() -> bool {
    cfg!(feature = "bundled")
}

fn plugin(id: &str) -> Result<Provider<NymAuthRulebook>, JsValue> {
    backends::plugins()
        .find(|p| p.system.id().as_str() == id)
        .ok_or_else(|| host("unknown_system"))
}

/// The distribution filename for an enabled system.
///
/// # Errors
/// The system is absent from this build.
#[wasm_bindgen(js_name = circuitFile)]
pub fn circuit_file(id: &str) -> Result<String, JsValue> {
    Ok(plugin(id)?.pin.name.to_owned())
}

/// Expected byte count before copying host data into Wasm.
///
/// # Errors
/// The system is absent from this build.
#[wasm_bindgen(js_name = circuitSize)]
pub fn circuit_size(id: &str) -> Result<usize, JsValue> {
    Ok(plugin(id)?.pin.len)
}

/// A system's checked archive obtained from the browser's circuit sources.
#[wasm_bindgen]
pub struct SystemProver {
    system: NymAuthSystem,
    file: Pinned,
}

#[wasm_bindgen]
impl SystemProver {
    /// The system identifier.
    pub fn system(&self) -> String {
        self.system.id().to_string()
    }
}

/// A web wallet instance of the native Rust holder and verifier.
#[wasm_bindgen]
pub struct ZkpProvers(Zkp);

#[wasm_bindgen]
impl ZkpProvers {
    /// Register the default systems. Circuits are read only when needed.
    ///
    /// # Errors
    /// The compiled provider set is inconsistent.
    #[wasm_bindgen(constructor)]
    pub fn new() -> Result<Self, JsValue> {
        Self::with_plugins(default_plugins())
    }

    /// Register exactly the systems requested by the wallet.
    ///
    /// # Errors
    /// An ID is unknown, repeated or the list is empty.
    #[wasm_bindgen(js_name = withPlugins)]
    pub fn with_plugins(ids: Vec<String>) -> Result<Self, JsValue> {
        Zkp::with_systems(backends::plugins(), &ids)
            .map(Self)
            .map_err(host)
    }

    /// Install a system obtained from a cache or mirror.
    ///
    /// # Errors
    /// The selected system is disabled or its archive is invalid.
    pub fn add(&mut self, prover: SystemProver) -> Result<(), JsValue> {
        self.0.load_pinned(prover.system, prover.file).map_err(host)
    }

    /// The file the caller must supply, or undefined for a loaded circuit.
    ///
    /// # Errors
    /// The requested system is disabled or unknown.
    #[wasm_bindgen(js_name = missingCircuit)]
    pub fn missing_circuit(&self, id: &str) -> Result<Option<String>, JsValue> {
        self.0
            .circuit(plugin(id)?.system)
            .map(|pin| pin.map(|pin| pin.name.to_owned()))
            .map_err(host)
    }

    /// Install a checked archive from the web wallet or its bundle.
    ///
    /// # Errors
    /// The system is unavailable or the bytes do not match its pin.
    #[wasm_bindgen(js_name = loadCircuit)]
    pub fn load_circuit(&mut self, id: &str, bytes: Option<Vec<u8>>) -> Result<(), JsValue> {
        let system = plugin(id)?.system;
        let bytes = bytes
            .or_else(|| backends::archive(system).map(<[u8]>::to_vec))
            .ok_or_else(|| host("circuit_loader_required"))?;
        self.0.load_circuit(system, bytes).map_err(host)
    }

    /// Loads `urn:circuits:longfellow:nym_auth:v1` from `circuits.zst`.
    ///
    /// # Errors
    ///
    /// Throws `{kind: "host"}` with `artifact_size` or `artifact_pin` for bytes that are not the
    /// pinned artifact, `artifact_decompress`, `artifact_content`, or `artifact_refused`.
    #[wasm_bindgen(js_name = loadLongfellow)]
    pub fn load_longfellow(&mut self, circuits_zst: &[u8]) -> Result<(), JsValue> {
        self.load_bytes(NymAuthSystem::LongfellowV1, circuits_zst)
    }

    /// Loads `urn:circuits:vega:nym_auth:v1` from `shapes.zst`.
    ///
    /// # Errors
    ///
    /// Throws `{kind: "host"}` with `artifact_size` or `artifact_pin` for bytes that are not the
    /// pinned artifact, `artifact_decompress`, `artifact_content`, or `artifact_refused`.
    #[wasm_bindgen(js_name = loadVega)]
    pub fn load_vega(&mut self, shapes_zst: &[u8]) -> Result<(), JsValue> {
        self.load_bytes(NymAuthSystem::VegaV1, shapes_zst)
    }

    /// Loads nym_auth 0.7's decoy-digest system from `nym_auth_mdoc_v07.lfa2.zst`
    /// (`systems/longfellow-nym_auth-0.7.md`, Section 8).
    ///
    /// # Errors
    ///
    /// Throws `{kind: "host"}` with `artifact_size` or `artifact_pin` for bytes that are not the
    /// pinned artifact, `artifact_decompress`, `artifact_content`, `artifact_archive`,
    /// `artifact_table`, or `artifact_refused`.
    #[wasm_bindgen(js_name = loadLongfellowV07)]
    pub fn load_longfellow_v07(&mut self, archive: &[u8]) -> Result<(), JsValue> {
        self.load_bytes(NymAuthSystem::LongfellowV07, archive)
    }

    /// Loads nym_auth 0.7's item-layout system from `nym_auth_mdoc_v07_item.lfa2.zst`
    /// (`systems/longfellow-nym_auth-0.7-item.md`, Section 8).
    ///
    /// # Errors
    ///
    /// Throws `{kind: "host"}` with `artifact_size` or `artifact_pin` for bytes that are not the
    /// pinned artifact, `artifact_decompress`, `artifact_content`, `artifact_archive`,
    /// `artifact_table`, or `artifact_refused`.
    #[wasm_bindgen(js_name = loadLongfellowV07Item)]
    pub fn load_longfellow_v07_item(&mut self, archive: &[u8]) -> Result<(), JsValue> {
        self.load_bytes(NymAuthSystem::LongfellowV07Item, archive)
    }

    /// The identifiers of the loaded systems.
    pub fn systems(&self) -> Vec<String> {
        self.0
            .systems()
            .filter(|&system| self.0.readers().contains(system))
            .map(|system| system.id().to_string())
            .collect()
    }

    /// Proves `job` (from [`ZkpPresenter::job`]) with the loaded system:
    /// the same native prover used by the standalone holder.
    ///
    /// # Errors
    ///
    /// Throws `{kind: "prover"}` with the `ProverFailure`'s code for a job
    /// the loaded artifacts cannot prove. `system` names the job's system:
    /// with `prover_unavailable`, the system whose prover is not loaded.
    #[wasm_bindgen(js_name = prove)]
    pub fn prove_job(&self, job: &JsProofJob) -> Result<JsProofOutput, JsValue> {
        let output = self
            .0
            .readers()
            .prove(&job.0)
            .map_err(|failure| thrown_prover(failure, job.0.statement().system))?;
        Ok(JsProofOutput(output))
    }

    /// The answer to the engine's `prove` ask: `job` is the job on siros-zkp-catalogues' wire,
    /// and the answer on the wire holds the proof of the loaded system or its refusal. A job
    /// that does not decode gets the refusal its decoder names. The page passes the bytes of the
    /// ask's base64url `job`, and answers the base64url of the result.
    ///
    /// # Errors
    ///
    /// Throws `{kind: "host"}` with `answer_unencodable` when the answer does not encode.
    #[wasm_bindgen(js_name = answer)]
    pub fn answer(&self, job: &[u8]) -> Result<Vec<u8>, JsValue> {
        self.0.answer(job).map_err(host)
    }
}

impl ZkpProvers {
    /// Loads `system` from the bytes the page gave. A refused file leaves the held provers.
    fn load_bytes(&mut self, system: NymAuthSystem, bytes: &[u8]) -> Result<(), JsValue> {
        self.0.load_circuit(system, bytes.to_vec()).map_err(host)
    }
}

/// A prover's refusal of a job for `system`, as thrown to JavaScript. It names the system, so a
/// page loads the prover that `prover_unavailable` lacks.
fn thrown_prover(failure: ProverFailure, system: NymAuthSystem) -> JsValue {
    Thrown {
        error_code: ErrorCode::AccessDenied.as_str(),
        kind: "prover",
        code: failure.code().to_owned(),
        detail: None,
        system: Some(system.id().as_str().to_owned()),
    }
    .thrown()
}

/// The identifier of the system that a job of the engine's `prove` ask is for. `job` holds the
/// bytes that [`ZkpProvers::answer`] takes. A page loads that system's prover, then answers.
///
/// The job decodes with siros-zkp-catalogues' `ProofJob::decode`, as the native SDK's
/// `decode_proof_job` decodes it.
///
/// # Errors
///
/// Throws `{kind: "prover"}` for a job that does not decode. `code` is the refusal that
/// [`ZkpProvers::answer`] answers for that job: `credential_form` or `prover_failed`. `detail`
/// names the first member that does not read, or the first check that fails.
#[wasm_bindgen(js_name = jobSystem)]
pub fn job_system(job: &[u8]) -> Result<String, JsValue> {
    ProofJob::<NymAuthRulebook>::decode(job)
        .map(|job| job.statement().system.id().as_str().to_owned())
        .map_err(|unread| {
            Thrown {
                error_code: ErrorCode::AccessDenied.as_str(),
                kind: "prover",
                code: unread.failure().code().to_owned(),
                detail: Some(unread.to_string()),
                system: None,
            }
            .thrown()
        })
}

#[derive(Deserialize)]
struct JsVpTokenEntry {
    query_id: String,
    presentations: Vec<ByteBuf>,
}

/// A presentation in the shape of the nym_auth rulebook's PR #12 (decision O7), which
/// [`ZkpPresenter::assemble`] writes. It holds the bytes as read, which the `vp_token` carries.
struct RulebookPresentation(Vec<u8>);

impl RulebookPresentation {
    /// Reads `bytes` as one CBOR map of these members, each once:
    /// - `system_id`, a text;
    /// - `proof`, a byte string;
    /// - `issuer_key_set`, an array of one or more byte strings;
    /// - `proof_time`, optional, a text under tag 0;
    /// - `results`, a map whose keys are texts.
    ///
    /// # Errors
    ///
    /// Throws `{kind: "host"}`: `presentation_not_cbor` for bytes that are no one CBOR item, and
    /// `presentation_member` for a member that is missing, unknown or of another type.
    fn read(bytes: Vec<u8>) -> Result<Self, JsValue> {
        let item = siros_zkp_req::read_item(&bytes).map_err(|_| host("presentation_not_cbor"))?;
        let member = || host("presentation_member");
        let entries = item.as_map().ok_or_else(member)?;
        let mut read = Vec::with_capacity(entries.len());
        for (key, value) in entries {
            let name = key.as_text().ok_or_else(member)?;
            let typed = match name {
                "system_id" => value.is_text(),
                "proof" => value.is_bytes(),
                "issuer_key_set" => value
                    .as_array()
                    .is_some_and(|keys| !keys.is_empty() && keys.iter().all(Cbor::is_bytes)),
                "proof_time" => matches!(value, Cbor::Tag(0, date) if date.is_text()),
                "results" => value
                    .as_map()
                    .is_some_and(|results| results.iter().all(|(key, _)| key.is_text())),
                _ => false,
            };
            if !typed {
                return Err(member());
            }
            read.push(name);
        }
        // `read_item` refuses a repeated key, so each member was read once.
        if ["system_id", "proof", "issuer_key_set", "results"]
            .iter()
            .all(|required| read.contains(required))
        {
            Ok(Self(bytes))
        } else {
            Err(member())
        }
    }
}

/// The `vp_token` of JSON Response Modes (`zkp_req`, Section 6.1), from `[{query_id,
/// presentations}]`. Each presentation is a [`ZkpPresenter::assemble`] answer, which the
/// `vp_token` carries unchanged.
///
/// # Errors
///
/// Throws `{kind: "host"}` for a `query_id` that is no DCQL identifier or that repeats, and for
/// bytes that are no presentation of that shape.
#[wasm_bindgen(js_name = vpTokenJson)]
pub fn vp_token_json(entries: JsValue) -> Result<String, JsValue> {
    let entries: Vec<JsVpTokenEntry> = from_js(entries, "vp_token_entries")?;
    let mut answers: Vec<(QueryId<'static>, Vec<Vec<u8>>)> = Vec::with_capacity(entries.len());
    for entry in entries {
        let query_id = QueryId::parse(entry.query_id.clone()).map_err(|_| {
            host(if entry.query_id.is_empty() {
                "query_id_empty"
            } else {
                "query_id_character"
            })
        })?;
        // A second entry of a query would replace the first in the token's object.
        if answers.iter().any(|(seen, _)| *seen == query_id) {
            return Err(host("query_id_repeated"));
        }
        let presentations = entry
            .presentations
            .into_iter()
            .map(|bytes| RulebookPresentation::read(bytes.into_vec()).map(|read| read.0))
            .collect::<Result<Vec<_>, _>>()?;
        answers.push((query_id, presentations));
    }
    Ok(siros_zkp_req::vp_token_json_encoded(&answers).to_string())
}
