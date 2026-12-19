//! Compatibility adapter for the deployed nym_auth v0.4 presenter.
//! The engine authenticates the request and verifier, checks response mode
//! and origins, then supplies a verified handover and verifier identity.
//! The page holds the credential and signs `dataToSign` with its device key.
//! [`Request`] handles issuer admission and prepares the statement shared
//! with [`crate::PreparedProof`]. Only this adapter emits the legacy envelope.

use siros_mdoc::stored::StoredMdoc;
use siros_mdoc::SessionTranscript;
use siros_openid4vp::cbor::Value as Cbor;
use siros_openid4vp::ids::ClientId;
use siros_trust::TrustStore;
use siros_zkp_catalogues::attestation::{SecretSeed, TestedAttestation};
use siros_zkp_catalogues::date::DateTime;
use siros_zkp_catalogues::presenter::Session;
use siros_zkp_catalogues::prover::ProofJob;
use siros_zkp_catalogues::registry::{self, Shape};
use siros_zkp_catalogues::rulebook::NymAuthRulebook;
use siros_zkp_catalogues::semantic::SemanticIdentifier;
use siros_zkp_catalogues::signature::{Signature, SignatureAlgorithm};
use siros_zkp_catalogues::standalone::{Credential, Request};
use siros_zkp_catalogues::verifier_id::Intermediary as VerifierIdIntermediary;
use siros_zkp_catalogues::verifier_id::{VerifierId, VerifierIdForm};
use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

use crate::{from_js, host, JsProofJob, JsProofOutput};

/// The `prepare` call's input, as the host serializes it.
#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct JsPrepareInput {
    /// The system to prove with. Absent: the first of the request's `system_id_values` that
    /// reads the credential's layout (nym_auth 0.7, "Systems").
    system: Option<String>,
    /// The rulebook registry entry to compose through: `"config nym_auth"` (the default,
    /// also what an absent member selects) or `"native nym_auth"` — the native plugin (the
    /// hand-written chain). #198's registry: both shapes behind one entry.
    rulebook: Option<String>,
    /// The verifier's `zkp_req` credential query, as JSON text.
    query: String,
    /// The `client_metadata` the request carried, as JSON text — the
    /// `vp_formats_supported.zkp_req` facts the pair selection reads (the
    /// engine's match ask already delivered them to the host).
    client_metadata: String,
    /// The held `nym_auth` mdoc: the `IssuerSigned` CBOR, base64url (the
    /// string OID4VCI delivered).
    credential: String,
    /// The `secret_seed` that opens the attestation's `ssc` (16 bytes).
    seed: Vec<u8>,
    /// The `Handover` of the channel the request arrived on: its CBOR
    /// encoding (one of OpenID4VP 1.0 B.2.6's two arrays) — the engine's
    /// verified facts.
    handover: Vec<u8>,
    /// The `verifier_id`'s form: `"x509_san_dns"` or `"semantic"`.
    verifier_id_form: String,
    /// The `verifier_id`'s value, in that form.
    verifier_id: String,
}

/// A v0.4 presentation in progress. The statement and witness stay opaque to JavaScript.
#[wasm_bindgen]
pub struct ZkpPresenter {
    prepared: registry::Prepared,
}

#[wasm_bindgen]
impl ZkpPresenter {
    /// Prepare the first usable query option. The optional `rulebook` selects
    /// `config nym_auth` (default) or `native nym_auth`. Both shapes produce
    /// byte-identical presentations. Continue with
    /// [`Self::data_to_sign`], the host's ES256 signature,
    /// [`Self::job`], [`crate::ZkpProvers::prove_job`],
    /// [`Self::assemble`].
    ///
    /// # Errors
    ///
    /// Throws the crate's refusal shape (`{error_code, kind, code}`): the
    /// §5 `access_denied` for data-dependent failures — a seed that does
    /// not open `ssc`, an issuer the query's `trusted_authorities` do not
    /// admit, no usable pair for the system, a `rulebook` member the
    /// registry does not carry — and the host-kind codes for inputs that
    /// do not parse.
    #[wasm_bindgen(js_name = prepare)]
    pub fn prepare(input: JsValue) -> Result<ZkpPresenter, JsValue> {
        let (input, query, client_metadata, now) = parsed(input)?;
        // The registry entry the host selected: the default (config) for an
        // absent member, `unknown_rulebook` for one the registry does not carry.
        let rulebook = match input.rulebook.as_deref().map(Shape::of) {
            None => Shape::DEFAULT,
            Some(Some(shape)) => shape,
            Some(None) => return Err(host("unknown_rulebook")),
        };

        let request = Request {
            query,
            client_metadata,
            session: session_of(&input)?,
            option: None,
        };
        let seed = secret_seed(input.seed)?;
        let store = TrustStore::parse("[]").map_err(|_| host("trust_store"))?;
        let credential = Credential {
            issuer_signed: &input.credential,
            seed: &seed,
            issuer_trust_store: &store,
        };
        let system = input
            .system
            .as_deref()
            .map(crate::plugin)
            .transpose()?
            .map(|entry| entry.system);
        let prepared = request
            .prepare_legacy(credential, system, rulebook, now)
            .map_err(host)?;
        Ok(Self { prepared })
    }

    /// Legacy alias for [`Self::prepare`].
    ///
    /// # Errors
    ///
    /// Throws the same refusal shape as [`Self::prepare`].
    #[wasm_bindgen(js_name = prepareComposed)]
    pub fn prepare_composed(input: JsValue) -> Result<ZkpPresenter, JsValue> {
        Self::prepare(input)
    }

    /// The identifier of the system the statement proves with: the input's `system`, or the one
    /// `prepare` selected by the credential's layout (nym_auth 0.7, "Systems"). The host loads
    /// this system's prover before [`crate::ZkpProvers::prove_job`].
    #[wasm_bindgen(js_name = system)]
    pub fn system(&self) -> String {
        self.prepared.statement().system.id().as_str().to_owned()
    }

    /// The bytes the device key signs — ES256 over these, host-side (the
    /// page's `WscdManagerJs.sign`, or WebCrypto directly); the key never
    /// crosses the wasm boundary.
    #[wasm_bindgen(js_name = dataToSign)]
    pub fn data_to_sign(&self) -> Vec<u8> {
        self.prepared.data_to_sign().as_bytes().to_vec()
    }

    /// The proof job the loaded provers take, from the device signature
    /// (raw ES256 bytes, 64).
    ///
    /// # Errors
    ///
    /// Throws the crate's refusal shape for a signature the statement
    /// refuses.
    #[wasm_bindgen(js_name = job)]
    pub fn job(&self, device_signature: Vec<u8>) -> Result<JsProofJob, JsValue> {
        proof_job(&self.prepared, &device_signature).map(JsProofJob)
    }

    /// Assemble the nym_auth v0.4 CBOR consumed by `vpTokenJson`. The deployed
    /// parser expects raw proof bytes and top-level inputs, and rejects
    /// `proof_backend`. Use [`crate::PreparedProof`] for the `zkp_req` envelope.
    #[wasm_bindgen(js_name = assemble)]
    pub fn assemble(&self, output: &JsProofOutput) -> Result<Vec<u8>, JsValue> {
        use siros_zkp_req::presentation::ProofEnvelope;

        let presentation = self
            .prepared
            .assemble(&output.0)
            .map_err(|e| host(e.code()))?;
        // Decode the envelope to promote the verifier's top-level members.
        let envelope =
            ProofEnvelope::decode(&presentation.proof).map_err(|_| host("envelope_decode"))?;
        let mut members: Vec<(Cbor, Cbor)> = vec![
            (
                Cbor::Text("system_id".to_owned()),
                Cbor::Text(presentation.system_id.as_str().to_owned()),
            ),
            // The raw zk_proof (the JsProofOutput's accessor), not the
            // envelope's wrapper.
            (
                Cbor::Text("proof".to_owned()),
                Cbor::Bytes(output.0.zk_proof.as_bytes().to_vec()),
            ),
        ];
        for (name, value) in &envelope.inputs {
            match name.as_str() {
                "issuer_key_set" => {
                    members.push((Cbor::Text("issuer_key_set".to_owned()), value.clone()))
                }
                "proof_time" => members.push((Cbor::Text("proof_time".to_owned()), value.clone())),
                _ => {}
            }
        }
        let results: Vec<(Cbor, Cbor)> = presentation
            .results
            .iter()
            .map(|(key, value)| (Cbor::Text(key.as_str().to_owned()), value.clone()))
            .collect();
        members.push((Cbor::Text("results".to_owned()), Cbor::Map(results)));
        siros_openid4vp::cbor::encode_deterministic(&Cbor::Map(members))
            .map_err(|_| host("presentation_encode"))
    }
}

/// The host's now, as the proof date — the same clock the page's engine
/// instance reads (`js_sys::Date`), so the presenter and the engine agree
/// on "now" within one flow. `None` for a clock outside the codec's range
/// (the epoch fallback would silently mis-date the proof; refusing is the
/// honest answer — a broken clock is a broken flow).
pub(super) fn now_unix() -> Option<DateTime> {
    let seconds = js_sys::Date::now() / 1000.0;
    if !seconds.is_finite() {
        return None;
    }
    DateTime::from_unix(seconds as i64)
}

pub(super) fn secret_seed(bytes: Vec<u8>) -> Result<SecretSeed, JsValue> {
    let bytes = Zeroizing::new(bytes);
    let seed = bytes
        .as_slice()
        .try_into()
        .map_err(|_| host("seed_not_16"))?;
    Ok(SecretSeed::new(Zeroizing::new(seed)))
}

pub(super) fn proof_job(
    prepared: &registry::Prepared,
    device_signature: &[u8],
) -> Result<ProofJob<NymAuthRulebook>, JsValue> {
    let signature = Signature::parse(SignatureAlgorithm::Es256, device_signature)
        .map_err(|_| host("device_signature_invalid"))?;
    prepared.job(&signature).map_err(|e| host(e.code()))
}

/// The parsed prepare input, its query and `client_metadata` as JSON, and the host's now.
fn parsed(
    input: JsValue,
) -> Result<
    (
        JsPrepareInput,
        serde_json::Value,
        serde_json::Value,
        DateTime,
    ),
    JsValue,
> {
    let input: JsPrepareInput = from_js(input, "prepare_input")?;
    let query: serde_json::Value =
        serde_json::from_str(&input.query).map_err(|_| host("query_not_json"))?;
    let client_metadata: serde_json::Value = serde_json::from_str(&input.client_metadata)
        .map_err(|_| host("client_metadata_not_json"))?;
    let now = now_unix().ok_or_else(|| host("clock_invalid"))?;
    Ok((input, query, client_metadata, now))
}

/// The session, from the engine-verified facts the host passes: the `Handover` of the
/// channel the request arrived on, and the `verifier_id` in its form.
fn session_of(input: &JsPrepareInput) -> Result<Session, JsValue> {
    // The SessionTranscript of OpenID4VP 1.0, B.2.6: `[null, null, Handover]`.
    let handover =
        siros_openid4vp::cbor::decode(&input.handover).map_err(|_| host("handover_invalid"))?;
    let transcript = siros_openid4vp::cbor::encode_deterministic(&Cbor::Array(vec![
        Cbor::Null,
        Cbor::Null,
        handover,
    ]))
    .map_err(|_| host("handover_invalid"))?;
    let transcript = SessionTranscript::decode(transcript).map_err(|_| host("handover_invalid"))?;
    let form = VerifierIdForm::named(&input.verifier_id_form)
        .ok_or_else(|| host("unknown_verifier_id_form"))?;
    let verifier_id = match form {
        VerifierIdForm::X509SanDns => {
            let client_id = ClientId::parse(input.verifier_id.as_str())
                .map_err(|_| host("verifier_id_invalid"))?;
            VerifierId::x509_san_dns(&client_id, VerifierIdIntermediary::Absent)
                .map_err(|_| host("verifier_id_invalid"))?
        }
        VerifierIdForm::Semantic => {
            let identifier = SemanticIdentifier::parse_stated(&input.verifier_id)
                .map_err(|_| host("verifier_id_invalid"))?;
            VerifierId::semantic(&identifier)
        }
    };
    Ok(Session {
        transcript,
        verifier_id,
    })
}

/// Whether a credential can present at the current time (#161): the
/// match's filter, so an expired credential never reaches the consent
/// (the SDK's #451 parity). The same credential half `prepare` runs —
/// the form, the issuer signature, the validity — without a query or a
/// seed. Answers `{usable: true}` or `{usable: false, code}` with the
/// refusal's stable code (`credential`, the failed test's class); an
/// mdoc this crate cannot parse answers `code: "credential_form"` —
/// fail-closed for the mdoc path (the presenter could never prove it),
/// while the SEAM offers what it cannot judge (its rule, not this one).
#[wasm_bindgen(js_name = credentialUsable)]
pub fn credential_usable(credential_b64: &str) -> JsValue {
    let answer = |usable: bool, code: &str| -> JsValue {
        serde_wasm_bindgen::to_value(&UsableAnswer {
            usable,
            code: code.to_owned(),
        })
        .unwrap_or(JsValue::NULL)
    };
    let Some(now) = now_unix() else {
        return answer(false, "clock_invalid");
    };
    let mdoc = match StoredMdoc::parse(credential_b64) {
        Ok(mdoc) => mdoc,
        Err(_) => return answer(false, "credential_form"),
    };
    match TestedAttestation::of(&mdoc, now) {
        // The further half — the issuer admission — needs the query's
        // authorities; the match has none, and `prepare` runs it when
        // a real query arrives. The form, the signature and the
        // validity are the match's question: can THIS credential ever
        // present?
        Ok(_) => answer(true, ""),
        Err(siros_zkp_catalogues::attestation::Unusable::Fails(ref failures)) => {
            // The FIRST failed test's own code (validity, the signature) —
            // the diagnostic the host can show, not the collapsed class.
            answer(
                false,
                failures
                    .codes()
                    .first()
                    .map(|c| c.code())
                    .unwrap_or("credential"),
            )
        }
        Err(ref unusable) => answer(false, unusable.code()),
    }
}

/// `credentialUsable`'s answer, serialized to the host.
#[derive(serde::Serialize)]
struct UsableAnswer {
    usable: bool,
    #[serde(rename = "code")]
    code: String,
}

/// Whether the delivered `seed` opens the credential's own commitment: the
/// receipt-time check (#186's class) of `attestation::seed_opens`.
///
/// - A decoy-digest or item-layout credential: the seed opens `bsc` (nym_auth
///   0.7, "Issuance of the seeds").
/// - The v1 items: `SHA-256(seed)` equals the `ssc` row of the rulebook's
///   declared seed-path (G8, #198; privatedata v0.1 §7).
///
/// Answers `{commits: true}` or `{commits: false}`.
///
/// # Errors
///
/// Throws the crate's refusal shape when the check cannot judge the seed, and
/// the host stores nothing (privatedata-spec 5A.2: "The wallet MUST verify the
/// commitment … before storing the seed"):
/// - `seed_not_16`: the seed is no 16 bytes;
/// - the mdoc's parse code: the credential is no mdoc;
/// - the receipt check's code: the credential holds no nym_auth attestation, or
///   its reader refuses it (`attestation::SeedCheckError::code`).
#[wasm_bindgen(js_name = seedCommits)]
pub fn seed_commits(credential_b64: &str, seed: Vec<u8>) -> Result<JsValue, JsValue> {
    let seed = secret_seed(seed)?;
    let mdoc = StoredMdoc::parse(credential_b64).map_err(|e| host(e.code()))?;
    let commits =
        siros_zkp_catalogues::attestation::seed_opens(&mdoc, &seed).map_err(|e| host(e.code()))?;
    serde_wasm_bindgen::to_value(&SeedCommitsAnswer { commits })
        .map_err(|_| host("answer_not_serialized"))
}

/// `seedCommits`'s answer, serialized to the host.
#[derive(serde::Serialize)]
struct SeedCommitsAnswer {
    commits: bool,
}
