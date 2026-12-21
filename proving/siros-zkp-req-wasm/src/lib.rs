//! The `zkp_req` parts of the browser presenter, with the Longfellow and Vega provers, built
//! with `wasm-pack build --target web` and run in a Web Worker. It proves on one thread.
//!
//! `reviewZkpReqRequest` reads a request before the host holds a credential.
//! `obtainProver` obtains a system's circuit artifact from the page's Cache Storage and mirrors,
//! and loads its prover (`circuits`). `ZkpProvers` holds the loaded systems: the v1 Longfellow
//! and Vega systems, and nym_auth 0.7's decoy-digest and item-layout systems. Its byte loaders
//! take an artifact the host fetched itself. Rust code proves through it as a
//! `Prover<NymAuthRulebook>` — the
//! generic prover interface (G4) instantiated at the default nym_auth rulebook. Its `answer`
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
use siros_zkp_backend_longfellow::v07;
#[cfg(feature = "v1")]
use siros_zkp_backend_longfellow::v07::{V07ItemProver, V07Prover};
#[cfg(feature = "v1")]
use siros_zkp_backend_longfellow::{self as longfellow, LongfellowProver};
#[cfg(feature = "v1")]
use siros_zkp_backend_vega::{self as vega, VegaNymAuth};
use siros_zkp_catalogues::artifact::Pinned;
use siros_zkp_catalogues::prover::{ProofJob, ProofOutput, Prover, ProverFailure};
use siros_zkp_catalogues::rulebook::NymAuthRulebook;
use siros_zkp_catalogues::system::NymAuthSystem;
use siros_zkp_catalogues::wire::ProofAnswer;
use siros_zkp_req::ErrorCode;

pub mod circuits;
pub mod presenter;

pub use circuits::obtain_prover;
pub use presenter::ZkpPresenter;

/// The proof job [`ZkpPresenter::job`] returns: opaque to JavaScript, the
/// value [`ZkpProvers::prove`] takes.
#[wasm_bindgen::prelude::wasm_bindgen]
pub struct JsProofJob(pub(crate) ProofJob<NymAuthRulebook>);

/// The proof output [`ZkpProvers::prove_job`] returns: the pseudonym and
/// the ZK proof, the value [`ZkpPresenter::assemble`] consumes. Opaque to
/// JavaScript beyond the accessors.
#[wasm_bindgen::prelude::wasm_bindgen]
pub struct JsProofOutput(pub(crate) ProofOutput);

#[wasm_bindgen::prelude::wasm_bindgen]
impl JsProofOutput {
    /// The `pseudonym` as raw bytes (32).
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

/// The bytes the page gave for `system`'s artifact, once they match its pin.
fn pinned(system: NymAuthSystem, bytes: &[u8]) -> Result<Pinned, JsValue> {
    Pinned::check(&system.circuit_artifact().compressed, bytes.to_vec()).map_err(|e| host(e.code()))
}

/// The code of a 0.7 loader's refusal.
fn v07_code(e: v07::ArtifactError) -> &'static str {
    match e {
        v07::ArtifactError::Pin(_) => "artifact_pin",
        v07::ArtifactError::Decompress(_) => "artifact_decompress",
        v07::ArtifactError::Content(_) => "artifact_content",
        v07::ArtifactError::Archive(_) => "artifact_archive",
        v07::ArtifactError::Table(_) => "artifact_table",
        v07::ArtifactError::Circuit { .. } => "artifact_refused",
    }
}

/// A system's prover, loaded from its pinned artifact.
#[wasm_bindgen]
pub struct SystemProver {
    system: NymAuthSystem,
    prover: Box<dyn Prover<NymAuthRulebook>>,
}

fn available(system: NymAuthSystem) -> bool {
    let enabled = [cfg!(feature = "v1"), cfg!(feature = "v2")];
    let [v1, v2] = enabled;
    if system.experimental() {
        v2
    } else {
        v1
    }
}

fn system_of(id: &str) -> Result<NymAuthSystem, JsValue> {
    NymAuthSystem::from_id(&siros_zkp_req::SystemId::new(id))
        .filter(|s| available(*s))
        .ok_or_else(|| host("unknown_system"))
}

/// The file the application should supply for this system.
///
/// # Errors
/// The system is unavailable in this build.
#[wasm_bindgen(js_name = circuitFile)]
pub fn circuit_file(id: &str) -> Result<String, JsValue> {
    Ok(system_of(id)?.circuit_artifact().compressed.name.to_owned())
}

/// Expected compressed size, for bounded application reads.
///
/// # Errors
/// The system is unavailable in this build.
#[wasm_bindgen(js_name = circuitSize)]
pub fn circuit_size(id: &str) -> Result<usize, JsValue> {
    Ok(system_of(id)?.circuit_artifact().compressed.len)
}

/// Load a prover from the application's compressed archive.
///
/// # Errors
/// The bytes must match the selected system's archive pin.
#[wasm_bindgen(js_name = loadProver)]
pub fn load_prover(id: &str, bytes: &[u8]) -> Result<SystemProver, JsValue> {
    let system = system_of(id)?;
    SystemProver::load(system, pinned(system, bytes)?)
}

impl SystemProver {
    /// The prover of `system`, loaded from `pinned`.
    ///
    /// # Errors
    ///
    /// Throws `{kind: "host"}` with the loader's code: `artifact_pin` for another system's file,
    /// `artifact_decompress`, `artifact_content`, `artifact_archive`, `artifact_table`, or
    /// `artifact_refused`.
    fn load(system: NymAuthSystem, pinned: Pinned) -> Result<Self, JsValue> {
        fn boxed(p: impl Prover<NymAuthRulebook> + 'static) -> Box<dyn Prover<NymAuthRulebook>> {
            Box::new(p)
        }
        let loaded: Result<Box<dyn Prover<NymAuthRulebook>>, &str> = match system {
            #[cfg(feature = "v1")]
            NymAuthSystem::LongfellowV1 => {
                LongfellowProver::load(&pinned)
                    .map(boxed)
                    .map_err(|e| match e {
                        longfellow::ArtifactError::Pin(_) => "artifact_pin",
                        longfellow::ArtifactError::Decompress(_) => "artifact_decompress",
                        longfellow::ArtifactError::Content(_) => "artifact_content",
                        longfellow::ArtifactError::Circuits(_) => "artifact_refused",
                    })
            }
            #[cfg(feature = "v1")]
            NymAuthSystem::VegaV1 => VegaNymAuth::load(&pinned).map(boxed).map_err(|e| match e {
                vega::ArtifactError::Pin(_) => "artifact_pin",
                vega::ArtifactError::Decompress(_) => "artifact_decompress",
                vega::ArtifactError::Content(_) => "artifact_content",
                vega::ArtifactError::Shapes(_) => "artifact_refused",
            }),
            #[cfg(feature = "v1")]
            NymAuthSystem::LongfellowV07 => V07Prover::load(&pinned).map(boxed).map_err(v07_code),
            #[cfg(feature = "v1")]
            NymAuthSystem::LongfellowV07Item => {
                V07ItemProver::load(&pinned).map(boxed).map_err(v07_code)
            }
            #[cfg(feature = "v2")]
            s if s.experimental() => siros_zkp_backend_longfellow::v2::V2::load(s, pinned)
                .map(boxed)
                .map_err(v07_code),
            _ => Err("unknown_system"),
        };
        loaded.map(|prover| Self { system, prover }).map_err(host)
    }
}

#[wasm_bindgen]
impl SystemProver {
    /// The system identifier.
    pub fn system(&self) -> String {
        self.system.id().as_str().to_owned()
    }
}

/// The provers of the systems whose artifacts the host loaded.
#[wasm_bindgen]
#[derive(Default)]
pub struct ZkpProvers {
    loaded: Vec<SystemProver>,
}

#[wasm_bindgen]
impl ZkpProvers {
    /// No system yet.
    #[wasm_bindgen(constructor)]
    pub fn new() -> Self {
        Self::default()
    }

    /// Holds `prover` for its system, in place of any prover of that system.
    pub fn add(&mut self, prover: SystemProver) {
        self.loaded.retain(|entry| entry.system != prover.system);
        self.loaded.push(prover);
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
        NymAuthSystem::ALL
            .into_iter()
            .filter(|system| self.loaded.iter().any(|entry| entry.system == *system))
            .map(|system| system.id().as_str().to_owned())
            .collect()
    }

    /// Proves `job` (from [`ZkpPresenter::job`]) with the loaded system:
    /// the JS-facing half of the presenter chain, the same proof the
    /// `NymAuthProver` impl serves to Rust hosts.
    ///
    /// # Errors
    ///
    /// Throws `{kind: "prover"}` with the `ProverFailure`'s code for a job
    /// the loaded artifacts cannot prove. `system` names the job's system:
    /// with `prover_unavailable`, the system whose prover is not loaded.
    #[wasm_bindgen(js_name = prove)]
    pub fn prove_job(&self, job: &JsProofJob) -> Result<JsProofOutput, JsValue> {
        let output = Prover::prove(self, &job.0)
            .map_err(|failure| thrown_prover(failure, job.0.statement().system()))?;
        Ok(JsProofOutput(output))
    }

    /// The answer to the engine's `prove` ask: `job` is the job on siros-zkp-catalogues' wire,
    /// and the answer on the wire holds the proof of the loaded system or its refusal. A job
    /// that does not decode gets the refusal its decoder names. The browser's `prove` callback
    /// passes the job bytes directly and returns the answer bytes.
    ///
    /// # Errors
    ///
    /// Throws `{kind: "host"}` with `answer_unencodable` when the answer does not encode.
    #[wasm_bindgen(js_name = answer)]
    pub fn answer(&self, job: &[u8]) -> Result<Vec<u8>, JsValue> {
        ProofAnswer::of(job, self)
            .encode()
            .map_err(|_| host("answer_unencodable"))
    }
}

impl ZkpProvers {
    /// Loads `system` from the bytes the page gave. A refused file leaves the held provers.
    fn load_bytes(&mut self, system: NymAuthSystem, bytes: &[u8]) -> Result<(), JsValue> {
        let prover = SystemProver::load(system, pinned(system, bytes)?)?;
        self.add(prover);
        Ok(())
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
        .map(|job| job.statement().system().id().as_str().to_owned())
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

impl Prover<NymAuthRulebook> for ZkpProvers {
    fn prove(&self, job: &ProofJob<NymAuthRulebook>) -> Result<ProofOutput, ProverFailure> {
        self.loaded
            .iter()
            .find(|entry| entry.system == job.statement().system())
            .ok_or(ProverFailure::Unavailable)?
            .prover
            .prove(job)
    }
}

#[derive(Deserialize)]
struct JsVpTokenEntry {
    query_id: String,
    presentations: Vec<ByteBuf>,
}

/// The exact bytes from [`ZkpPresenter::assemble`], checked before packing the token.
struct RulebookPresentation(Vec<u8>);

impl RulebookPresentation {
    /// Reads a standard v2 presentation or a v1 map of these members, each once:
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
        let system = entries.iter().find_map(|(key, value)| {
            (key.as_text() == Some("system_id"))
                .then(|| value.as_text())
                .flatten()
        });
        if let Some(system) = system
            .and_then(|id| system_of(id).ok())
            .filter(|s| s.experimental())
        {
            let presentation =
                siros_zkp_req::ZkpPresentation::decode(&bytes).map_err(|_| member())?;
            if !system.runs_on(&presentation.proof_backend) {
                return Err(member());
            }
            return Ok(Self(bytes));
        }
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
