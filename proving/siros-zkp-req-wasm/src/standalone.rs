//! Thin browser bindings for approved `zkp_req` queries and their verification.
//! No private key crosses this interface. The engine can also supply jobs directly.

use js_sys::{Array, Object, Uint8Array};
use serde::{Deserialize, Serialize};
use serde_bytes::ByteBuf;
use serde_json::Value;
use siros_mdoc::Thumbprint;
use siros_openid4vp::{cbor::Value as Cbor, json::Node};
use siros_trust::{Certificate, TrustStore};
use siros_zkp_catalogues::{
    presenter::Session,
    prover::ProofOutput,
    registry::Prepared,
    signature::{Signature, SignatureAlgorithm},
    standalone::{session, Channel, Credential, Request},
    verifier_id::VerifierIdForm,
    verify::{CheckedPresentation, Tolerance},
    wire::ProofAnswer,
};
use wasm_bindgen::prelude::*;

use crate::{
    from_js, host,
    presenter::{now_unix, proof_job, secret_seed},
    thrown_prover, ZkpProvers,
};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ChannelInput {
    response_uri: Option<String>,
    origin: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RequestInput {
    query: Value,
    client_metadata: Value,
    client_id: String,
    nonce: String,
    channel: ChannelInput,
    response_key: Option<Value>,
    jwk_thumbprint: Option<String>,
    verifier_id_form: Option<String>,
    verifier_info: Option<Value>,
    verifier_facts: Option<Value>,
    option: Option<usize>,
}

fn node(value: Value) -> Result<Node<'static>, JsValue> {
    Node::parse(&value.to_string())
        .map(Node::into_owned)
        .map_err(|_| host("request_input"))
}

fn request_of(input: JsValue) -> Result<Request, JsValue> {
    let input: RequestInput = from_js(input, "request_input")?;
    let channel = match (&input.channel.response_uri, &input.channel.origin) {
        (Some(uri), None) => Channel::Redirect(uri),
        (None, Some(origin)) => Channel::DcApi(origin),
        _ => return Err(host("channel_invalid")),
    };
    let key = match (input.response_key, input.jwk_thumbprint) {
        (Some(key), None) => Thumbprint::of_jwk(&node(key)?),
        (None, Some(value)) => Thumbprint::parse(&value),
        (None, None) => return Err(host("response_key_required")),
        (Some(_), Some(_)) => return Err(host("ambiguous_response_key")),
    }
    .map_err(|e| host(e.code()))?;
    let form = match input.verifier_id_form {
        Some(name) => {
            VerifierIdForm::named(&name).ok_or_else(|| host("unknown_verifier_id_form"))?
        }
        None => VerifierIdForm::default(),
    };
    let info = input.verifier_info.map(node).transpose()?;
    let facts = match input.verifier_facts.map(node).transpose()? {
        Some(Node::Object(facts)) => Some(facts),
        Some(_) => return Err(host("verifier_facts_invalid")),
        None => None,
    };
    let session = session(
        &input.client_id,
        &input.nonce,
        channel,
        key,
        form,
        info.as_ref(),
        facts.as_ref(),
    )
    .map_err(host)?;
    Ok(Request {
        query: input.query,
        client_metadata: input.client_metadata,
        session,
        option: input.option,
    })
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CredentialInput {
    issuer_signed: String,
    seed: ByteBuf,
    #[serde(default)]
    issuer_trust_store: Vec<Value>,
}

// Keep the opening scoped to one native operation, including on failure.
fn with_credential<T>(
    input: JsValue,
    f: impl FnOnce(Credential<'_>) -> Result<T, JsValue>,
) -> Result<T, JsValue> {
    let input: CredentialInput = from_js(input, "credential_input")?;
    let seed = secret_seed(input.seed.into_vec())?;
    let store = TrustStore::parse(&Value::Array(input.issuer_trust_store).to_string())
        .map_err(|e| host(e.code()))?;
    f(Credential {
        issuer_signed: &input.issuer_signed,
        seed: &seed,
        issuer_trust_store: &store,
    })
}

#[derive(Serialize)]
struct Compatibility {
    compatible: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    system: Option<String>,
}

#[wasm_bindgen]
impl ZkpProvers {
    /// Local assertion check without a device signer, circuit source or proof.
    ///
    /// # Errors
    /// Malformed host inputs or clock. Incompatibility is returned as data.
    #[wasm_bindgen(js_name = canProve)]
    pub fn can_prove(&self, request: JsValue, credential: JsValue) -> Result<JsValue, JsValue> {
        let request = request_of(request)?;
        let now = now_unix().ok_or_else(|| host("clock_invalid"))?;
        with_credential(credential, |credential| {
            let result = self.0.can_prove(&request, credential, now);
            serde_wasm_bindgen::to_value(&Compatibility {
                compatible: result.is_ok(),
                reason: result.err(),
                system: result.ok().map(|s| s.id().to_string()),
            })
            .map_err(|_| host("answer_not_serialized"))
        })
    }

    /// Prepare an approved option using this instance's installed systems.
    ///
    /// # Errors
    /// Invalid request, issuer, credential or option.
    pub fn prepare(&self, request: JsValue, credential: JsValue) -> Result<PreparedProof, JsValue> {
        let request = request_of(request)?;
        let now = now_unix().ok_or_else(|| host("clock_invalid"))?;
        with_credential(credential, |credential| {
            self.0
                .prepare(&request, credential, now)
                .map(PreparedProof)
                .map_err(host)
        })
    }
}

/// A holder's approved statement. Free it when the operation ends.
#[wasm_bindgen]
pub struct PreparedProof(Prepared);

#[wasm_bindgen]
impl PreparedProof {
    /// Prepare outside a running worker. Prefer [`ZkpProvers::prepare`] for repeated calls.
    ///
    /// # Errors
    /// Invalid request, issuer, credential, system or option.
    pub fn prepare(
        request: JsValue,
        credential: JsValue,
        systems: Vec<String>,
    ) -> Result<Self, JsValue> {
        ZkpProvers::with_plugins(systems)?.prepare(request, credential)
    }

    /// The selected system's identifier.
    pub fn system(&self) -> String {
        self.0.statement().system.id().as_str().to_owned()
    }

    /// COSE signing input for the selected credential's device key.
    #[wasm_bindgen(js_name = dataToSign)]
    pub fn data_to_sign(&self) -> Vec<u8> {
        self.0.data_to_sign().as_bytes().to_vec()
    }

    /// Use the installed prover without copying the secret job out of Rust.
    ///
    /// # Errors
    /// The signature, selected prover, or resulting presentation is invalid.
    pub fn prove(&self, signature: &[u8], provers: &ZkpProvers) -> Result<Vec<u8>, JsValue> {
        let signature = Signature::parse(SignatureAlgorithm::Es256, signature)
            .map_err(|_| host("device_signature_invalid"))?;
        provers.0.finish(&self.0, &signature).map_err(host)
    }

    /// Build a local prover job. The bytes contain the holder's secret.
    ///
    /// # Errors
    ///
    /// The signature is malformed or fails under the credential's device key.
    pub fn job(&self, signature: &[u8]) -> Result<Vec<u8>, JsValue> {
        proof_job(&self.0, signature)?
            .encode()
            .map_err(|_| host("job_unencodable"))
    }

    /// Return the complete `zkp_req` CBOR presentation including its backend and option (§4).
    ///
    /// # Errors
    ///
    /// The prover refused, or its output does not match the prepared statement.
    pub fn assemble(&self, answer: &[u8]) -> Result<Vec<u8>, JsValue> {
        let output = match ProofAnswer::decode(answer).map_err(|_| host("answer_unread"))? {
            ProofAnswer::Proved(output) => output,
            ProofAnswer::Refused(failure) => {
                return Err(thrown_prover(failure, self.0.statement().system))
            }
        };
        self.presentation(&output)
    }
}

impl PreparedProof {
    fn presentation(&self, output: &ProofOutput) -> Result<Vec<u8>, JsValue> {
        self.0
            .assemble(output)
            .map_err(|e| host(e.code()))?
            .encode()
            .map_err(|_| host("presentation_encode"))
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct TrustInput {
    anchors: Vec<ByteBuf>,
    skew: u32,
    max_age: u32,
}

/// A structurally checked presentation bound to the verifier's own session and policy.
/// Before verification the only exposed value is the system needed for loading.
#[wasm_bindgen]
pub struct PendingVerification {
    checked: CheckedPresentation,
    session: Session,
    tolerance: Tolerance,
    anchors: Vec<Certificate>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct VerifiedResponse {
    system: String,
    proof_backend: String,
    proof_time: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    req_set: Option<usize>,
    age_check: bool,
    #[serde(with = "serde_wasm_bindgen::preserve")]
    results: JsValue,
}

#[wasm_bindgen]
impl PendingVerification {
    /// Check structure and capture trusted inputs before asynchronous circuit loading.
    ///
    /// # Errors
    ///
    /// Missing trust anchors or invalid request, policy, option or presentation.
    pub fn check(request: JsValue, presentation: &[u8], trust: JsValue) -> Result<Self, JsValue> {
        let request = request_of(request)?;
        let trust: TrustInput = from_js(trust, "trust_input")?;
        if trust.anchors.is_empty() || trust.max_age == 0 {
            return Err(host("trust_input"));
        }
        let anchors = trust
            .anchors
            .iter()
            .map(|der| Certificate::parse(der).map_err(|_| host("trust_anchor_invalid")))
            .collect::<Result<Vec<_>, _>>()?;
        let checked = request.check(presentation).map_err(host)?;
        Ok(Self {
            checked,
            session: request.session,
            tolerance: Tolerance::seconds(trust.skew, trust.max_age),
            anchors,
        })
    }

    /// The offered system claimed by this still unverified presentation.
    pub fn system(&self) -> String {
        self.checked.system().id().as_str().to_owned()
    }

    /// Consume the checked presentation and return only verified results.
    ///
    /// # Errors
    ///
    /// The issuer, proof, original session binding or freshness check failed.
    pub fn verify(self, provers: &ZkpProvers) -> Result<JsValue, JsValue> {
        let age_check = self.checked.asserts_age();
        let verified = provers
            .0
            .verify_checked(
                self.checked,
                &self.session,
                now_unix().ok_or_else(|| host("clock_invalid"))?,
                self.tolerance,
                &self.anchors,
            )
            .map_err(host)?;
        // Return handles are arbitrary DCQL identifiers, including "__proto__".
        // fromEntries defines own data properties without invoking inherited setters.
        let entries = Array::new();
        for (key, value) in verified.results {
            let value = match value {
                Cbor::Bytes(bytes) => Uint8Array::from(bytes.as_slice()).into(),
                Cbor::Bool(true) => JsValue::TRUE,
                _ => return Err(host("results")),
            };
            entries.push(&Array::of2(&JsValue::from_str(key.as_str()), &value));
        }
        serde_wasm_bindgen::to_value(&VerifiedResponse {
            system: verified.system.id().as_str().to_owned(),
            proof_backend: verified.proof_backend.as_str().to_owned(),
            proof_time: verified.proof_time.unix(),
            req_set: verified.req_set.map(|index| index.value()),
            age_check,
            results: Object::from_entries(&entries)?.into(),
        })
        .map_err(|_| host("answer_not_serialized"))
    }
}
