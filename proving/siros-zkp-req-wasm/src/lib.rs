//! The `zkp_req` parts of the browser presenter, with the Longfellow and Vega provers, built
//! with `wasm-pack build --target web` and run in a Web Worker. It proves on one thread.
//!
//! `reviewZkpReqRequest` reads a request on its own — the step before a credential is in hand.
//! `ZkpProvers` loads the circuit artifacts the host fetched and names the loaded systems; Rust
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
use siros_dcql::QueryId;
use siros_zkp_backend_longfellow::{self as longfellow, LongfellowProver};
use siros_zkp_backend_vega::{self as vega, VegaNymAuth};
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

/// Reads a `zkp_req` Credential Query and the Verifier's `client_metadata`: the step a host
/// takes BEFORE it looks for a credential, and the one a credential matcher needs on its own.
///
/// Answers `{valid: {options, req_sets}}` — each option's `_req` indexes in the Verifier's order
/// of preference — or `{error, item?, option?}` naming the first rule the request breaks and
/// where, with the code the Wallet sends the Verifier (`zkp_req`, Section 5). The whole reading
/// is `siros_zkp_req::review_request`, whose own vectors pin every case.
///
/// Unlike [`ZkpPresenter::prepare`] this needs no credential, no seed and no key, and a refused
/// request is an ordinary answer rather than a throw: a matcher asks about requests it will
/// often decline, and an exception is the wrong shape for that.
///
/// An input that is not JSON reads as `null`, which the review answers for: a query that is no
/// object breaks DCQL's rules, and absent metadata breaks Section 1.2.
#[wasm_bindgen(js_name = reviewZkpReqRequest)]
pub fn review_zkp_req_request(
    query: JsValue,
    client_metadata: JsValue,
) -> Result<JsValue, JsValue> {
    let review = siros_zkp_req::review_request(&as_json(query), &as_json(client_metadata));
    review
        .to_json()
        .serialize(&serde_wasm_bindgen::Serializer::new().serialize_maps_as_objects(true))
        .map_err(|e| JsValue::from_str(&e.to_string()))
}

/// A JS value as JSON. What does not read as JSON reads as `null`, the one input the review
/// answers for without a caller having to pre-check it.
fn as_json(value: JsValue) -> serde_json::Value {
    serde_wasm_bindgen::from_value(value).unwrap_or(serde_json::Value::Null)
}

/// The provers of the systems whose artifacts the host loaded.
#[wasm_bindgen]
#[derive(Default)]
pub struct ZkpProvers {
    longfellow: Option<LongfellowProver>,
    vega: Option<VegaNymAuth>,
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
    /// Throws `{kind: "host"}` with `artifact_pin` for bytes that are not the pinned artifact,
    /// `artifact_decompress`, or `artifact_refused`.
    #[wasm_bindgen(js_name = loadLongfellow)]
    pub fn load_longfellow(&mut self, circuits_zst: &[u8]) -> Result<(), JsValue> {
        let prover = LongfellowProver::load(circuits_zst).map_err(|e| {
            host(match e {
                longfellow::ArtifactError::Pin(_) => "artifact_pin",
                longfellow::ArtifactError::Decompress(_) => "artifact_decompress",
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
    /// Throws `{kind: "host"}` with `artifact_pin` for bytes that are not the pinned artifact,
    /// `artifact_decompress`, or `artifact_refused`.
    #[wasm_bindgen(js_name = loadVega)]
    pub fn load_vega(&mut self, shapes_zst: &[u8]) -> Result<(), JsValue> {
        let keys = VegaNymAuth::load(shapes_zst).map_err(|e| {
            host(match e {
                vega::ArtifactError::Pin(_) => "artifact_pin",
                vega::ArtifactError::Decompress(_) => "artifact_decompress",
                vega::ArtifactError::Shapes(_) => "artifact_refused",
            })
        })?;
        self.vega = Some(keys);
        Ok(())
    }

    /// The identifiers of the loaded systems.
    pub fn systems(&self) -> Vec<String> {
        [
            (NymAuthSystem::LongfellowV1, self.longfellow.is_some()),
            (NymAuthSystem::VegaV1, self.vega.is_some()),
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
            let query_id = QueryId::parse(&e.query_id).map_err(|e| host(e.code()))?;
            let presentations = e
                .presentations
                .iter()
                .map(|p| ZkpPresentation::decode(p).map_err(|_| host("presentation_not_cbor")))
                .collect::<Result<Vec<_>, _>>()?;
            Ok((query_id, presentations))
        })
        .collect::<Result<Vec<_>, JsValue>>()?;
    Ok(siros_zkp_req::vp_token_json(&answers).to_string())
}
