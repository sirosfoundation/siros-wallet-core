//! The `zkp_req` parts of the browser presenter, with the Longfellow and Vega provers, built
//! with `wasm-pack build --target web` and run in a Web Worker. It proves on one thread.
//!
//! `ZkpProvers` loads the circuit artifacts the host fetched and names the loaded systems: the v1
//! Longfellow and Vega systems, and nym_auth 0.7's decoy-digest system; Rust
//! code proves through it as a `Prover<NymAuthRulebook>` — the generic prover interface (G4)
//! instantiated at the default nym_auth rulebook. `vpTokenJson` writes the `vp_token`. A refusal
//! throws an object `{error_code, kind, code}`: `error_code` is what the wallet sends the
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
use siros_openid4vp::ids::QueryId;
use siros_zkp_backend_longfellow::v07::{self, V07Prover};
use siros_zkp_backend_longfellow::{self as longfellow, LongfellowProver};
use siros_zkp_backend_vega::{self as vega, VegaNymAuth};
use siros_zkp_catalogues::artifact::Pinned;
use siros_zkp_catalogues::prover::{ProofJob, ProofOutput, Prover, ProverFailure};
use siros_zkp_catalogues::rulebook::NymAuthRulebook;
use siros_zkp_catalogues::system::NymAuthSystem;
use siros_zkp_req::{ErrorCode, ZkpPresentation};

pub mod presenter;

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
    pub fn pseudonym(&self) -> Vec<u8> {
        self.0.pseudonym.as_bytes().to_vec()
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
}

fn host(code: &str) -> JsValue {
    let thrown = Thrown {
        error_code: ErrorCode::AccessDenied.as_str(),
        kind: "host",
        code: code.to_owned(),
    };
    thrown
        .serialize(&serde_wasm_bindgen::Serializer::new().serialize_maps_as_objects(true))
        .unwrap_or_else(|e| JsValue::from_str(&e.to_string()))
}

fn from_js<T: for<'de> Deserialize<'de>>(value: JsValue, what: &str) -> Result<T, JsValue> {
    serde_wasm_bindgen::from_value(value).map_err(|_| host(what))
}

/// The bytes the page gave for `system`'s artifact, once they match its pin.
fn pinned(system: NymAuthSystem, bytes: &[u8]) -> Result<Pinned, JsValue> {
    Pinned::check(&system.circuit_artifact().compressed, bytes.to_vec()).map_err(|e| host(e.code()))
}

/// The provers of the systems whose artifacts the host loaded.
#[wasm_bindgen]
#[derive(Default)]
pub struct ZkpProvers {
    longfellow: Option<LongfellowProver>,
    vega: Option<VegaNymAuth>,
    v07: Option<V07Prover>,
}

#[wasm_bindgen]
impl ZkpProvers {
    /// No system yet.
    #[wasm_bindgen(constructor)]
    pub fn new() -> Self {
        Self::default()
    }

    /// Loads `urn:circuits:longfellow:nym_auth:v1` from `circuits.zst`.
    ///
    /// # Errors
    ///
    /// Throws `{kind: "host"}` with `artifact_size` or `artifact_pin` for bytes that are not the
    /// pinned artifact, `artifact_decompress`, `artifact_content`, or `artifact_refused`.
    #[wasm_bindgen(js_name = loadLongfellow)]
    pub fn load_longfellow(&mut self, circuits_zst: &[u8]) -> Result<(), JsValue> {
        let pinned = pinned(NymAuthSystem::LongfellowV1, circuits_zst)?;
        let prover = LongfellowProver::load(&pinned).map_err(|e| {
            host(match e {
                longfellow::ArtifactError::Pin(_) => "artifact_pin",
                longfellow::ArtifactError::Decompress(_) => "artifact_decompress",
                longfellow::ArtifactError::Content(_) => "artifact_content",
                longfellow::ArtifactError::Circuits(_) => "artifact_refused",
            })
        })?;
        self.longfellow = Some(prover);
        Ok(())
    }

    /// Loads `urn:circuits:vega:nym_auth:v1` from `shapes.zst`.
    ///
    /// # Errors
    ///
    /// Throws `{kind: "host"}` with `artifact_size` or `artifact_pin` for bytes that are not the
    /// pinned artifact, `artifact_decompress`, `artifact_content`, or `artifact_refused`.
    #[wasm_bindgen(js_name = loadVega)]
    pub fn load_vega(&mut self, shapes_zst: &[u8]) -> Result<(), JsValue> {
        let pinned = pinned(NymAuthSystem::VegaV1, shapes_zst)?;
        let keys = VegaNymAuth::load(&pinned).map_err(|e| {
            host(match e {
                vega::ArtifactError::Pin(_) => "artifact_pin",
                vega::ArtifactError::Decompress(_) => "artifact_decompress",
                vega::ArtifactError::Content(_) => "artifact_content",
                vega::ArtifactError::Shapes(_) => "artifact_refused",
            })
        })?;
        self.vega = Some(keys);
        Ok(())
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
        let pinned = pinned(NymAuthSystem::LongfellowV07, archive)?;
        let prover = V07Prover::load(&pinned).map_err(|e| {
            host(match e {
                v07::ArtifactError::Pin(_) => "artifact_pin",
                v07::ArtifactError::Decompress(_) => "artifact_decompress",
                v07::ArtifactError::Content(_) => "artifact_content",
                v07::ArtifactError::Archive(_) => "artifact_archive",
                v07::ArtifactError::Table(_) => "artifact_table",
                v07::ArtifactError::Circuit { .. } => "artifact_refused",
            })
        })?;
        self.v07 = Some(prover);
        Ok(())
    }

    /// The identifiers of the loaded systems.
    pub fn systems(&self) -> Vec<String> {
        [
            (NymAuthSystem::LongfellowV1, self.longfellow.is_some()),
            (NymAuthSystem::VegaV1, self.vega.is_some()),
            (NymAuthSystem::LongfellowV07, self.v07.is_some()),
        ]
        .into_iter()
        .filter(|(_, loaded)| *loaded)
        .map(|(system, _)| system.id().as_str().to_owned())
        .collect()
    }

    /// Proves `job` (from [`ZkpPresenter::job`]) with the loaded system:
    /// the JS-facing half of the presenter chain, the same proof the
    /// `NymAuthProver` impl serves to Rust hosts.
    ///
    /// # Errors
    ///
    /// Throws `{kind: "prover"}` with the `ProverFailure`'s code for a job
    /// the loaded artifacts cannot prove.
    #[wasm_bindgen(js_name = prove)]
    pub fn prove_job(&self, job: &JsProofJob) -> Result<JsProofOutput, JsValue> {
        let output = Prover::prove(self, &job.0).map_err(thrown_prover)?;
        Ok(JsProofOutput(output))
    }
}

/// A prover refusal, as thrown to JavaScript.
fn thrown_prover(e: ProverFailure) -> JsValue {
    let thrown = Thrown {
        error_code: ErrorCode::AccessDenied.as_str(),
        kind: "prover",
        code: e.code().to_owned(),
    };
    thrown
        .serialize(&serde_wasm_bindgen::Serializer::new().serialize_maps_as_objects(true))
        .unwrap_or_else(|e| JsValue::from_str(&e.to_string()))
}

impl Prover<NymAuthRulebook> for ZkpProvers {
    fn prove(&self, job: &ProofJob<NymAuthRulebook>) -> Result<ProofOutput, ProverFailure> {
        match job.statement().system {
            NymAuthSystem::LongfellowV1 => self.longfellow.as_ref().map(|p| p.prove(job)),
            NymAuthSystem::VegaV1 => self.vega.as_ref().map(|p| p.prove(job)),
            NymAuthSystem::LongfellowV07 => self.v07.as_ref().map(|p| p.prove(job)),
        }
        .unwrap_or(Err(ProverFailure::Unavailable))
    }
}

#[derive(Deserialize)]
struct JsVpTokenEntry {
    query_id: String,
    presentations: Vec<ByteBuf>,
}

/// The `vp_token` of JSON Response Modes (`zkp_req`, Section 6.1), from `[{query_id,
/// presentations}]`.
///
/// # Errors
///
/// Throws `{kind: "host"}` for bytes that are no presentation.
#[wasm_bindgen(js_name = vpTokenJson)]
pub fn vp_token_json(entries: JsValue) -> Result<String, JsValue> {
    let entries: Vec<JsVpTokenEntry> = from_js(entries, "vp_token_entries")?;
    let answers = entries
        .into_iter()
        .map(|e| {
            let query_id = QueryId::parse(e.query_id.clone()).map_err(|_| {
                host(if e.query_id.is_empty() {
                    "query_id_empty"
                } else {
                    "query_id_character"
                })
            })?;
            let presentations = e
                .presentations
                .iter()
                .map(|p| ZkpPresentation::decode(p).map_err(|_| host("presentation_not_cbor")))
                .collect::<Result<Vec<_>, _>>()?;
            Ok((query_id, presentations))
        })
        .collect::<Result<Vec<_>, JsValue>>()?;
    siros_zkp_req::vp_token_json(&answers)
        .map(|token| token.to_string())
        .map_err(|_| host("presentation_unencodable"))
}
