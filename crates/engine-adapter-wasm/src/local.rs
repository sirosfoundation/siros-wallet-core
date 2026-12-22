//! Local browser operations. Keep IDs, authorization state and protocol routing in Rust.

use engine_oid4vp::{
    local::{IssueOffer, LocalError, LocalWallet, PresentationOutcome},
    LocalPresentation, PickerSelection, StartError,
};
use serde::{Deserialize, Serialize};
use wasm_bindgen::prelude::*;

use crate::{
    dispatch::PageClock,
    ports::{channel::Channel, from_js_value, to_js_value},
    WasmEngine,
};

#[derive(Deserialize)]
#[serde(untagged, deny_unknown_fields)]
enum Request {
    Uri(String),
    #[serde(rename_all = "camelCase")]
    DcApi {
        protocol: String,
        data: String,
        verified_origin: String,
        #[serde(default, deserialize_with = "selection")]
        selection: Option<Vec<Slot>>,
    },
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Slot {
    query_index: usize,
    credential_id: String,
}

// Only an omitted selection opens an unrestricted chooser. An explicit null is malformed.
fn selection<'de, D: serde::Deserializer<'de>>(input: D) -> Result<Option<Vec<Slot>>, D::Error> {
    Vec::deserialize(input).map(Some)
}

impl Request {
    fn into_request(self) -> Result<LocalPresentation, JsValue> {
        match self {
            Self::Uri(uri) => Ok(LocalPresentation::uri(uri)),
            Self::DcApi {
                protocol,
                data,
                verified_origin,
                selection,
            } => {
                let picker = match selection {
                    None => PickerSelection::Wallet,
                    Some(slots) => PickerSelection::Entries(
                        slots
                            .into_iter()
                            .map(|slot| (slot.query_index, slot.credential_id))
                            .collect(),
                    ),
                };
                LocalPresentation::dc_api(&protocol, data, &verified_origin, picker).map_err(
                    |error| {
                        JsValue::from_str(match error {
                            StartError::Selection => "invalid_selection",
                            StartError::Origin => "invalid_origin",
                            _ => "invalid_request",
                        })
                    },
                )
            }
        }
    }
}

#[derive(Deserialize)]
#[serde(untagged, deny_unknown_fields)]
enum Offer {
    Uri(String),
    Configured {
        uri: String,
        authorization: Option<Authorization>,
        #[serde(default)]
        configurations: Vec<String>,
    },
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Authorization {
    redirect_uri: String,
    client_id: Option<String>,
}

impl From<Offer> for IssueOffer {
    fn from(offer: Offer) -> Self {
        match offer {
            Offer::Uri(uri) => Self::new(uri),
            Offer::Configured {
                uri,
                authorization,
                configurations,
            } => {
                let mut offer = Self::new(uri);
                if let Some(auth) = authorization {
                    offer = offer.with_authorization(auth.redirect_uri, auth.client_id);
                }
                configurations
                    .into_iter()
                    .fold(offer, Self::with_configuration)
            }
        }
    }
}

fn failure(error: LocalError) -> JsValue {
    JsValue::from_str(error.code())
}

fn outcome(result: Result<impl Serialize, LocalError>) -> Result<JsValue, JsValue> {
    to_js_value(&result.map_err(failure)?).map_err(|_| JsValue::from_str("incomplete_operation"))
}

/// One unlocked account. Retain the handle across calls. On logout, await `cancel()`
/// and the outstanding operation, then free the handle.
#[wasm_bindgen]
pub struct Wallet {
    inner: LocalWallet,
    clock: PageClock,
}

#[wasm_bindgen]
impl WasmEngine {
    /// Open a local wallet with a stable, opaque account reference and this engine's callbacks.
    /// Use the same account and protected store when returning from browser authorization.
    pub fn wallet(&self, account: String) -> Result<Wallet, JsValue> {
        if self.mini_public_jwk.is_some() {
            return Err(JsValue::from_str("wallet_host_required"));
        }
        let (ports, clock) = self.dispatcher.wallet_ports();
        Ok(Wallet {
            inner: LocalWallet::new(ports, account).map_err(failure)?,
            clock,
        })
    }
}

impl Wallet {
    fn start(&self) -> Result<(), JsValue> {
        self.clock
            .read()
            .map(|_| ())
            .map_err(|_| JsValue::from_str("clock_unavailable"))
    }
}

#[wasm_bindgen]
impl Wallet {
    /// Present a QR/link URI or the original DC API data with its platform-verified origin.
    /// Ordered selection hints still require wallet review and authentication.
    #[wasm_bindgen(unchecked_return_type = "PresentationOutcome")]
    pub async fn present(
        &self,
        #[wasm_bindgen(unchecked_param_type = "PresentationRequest")] request: JsValue,
    ) -> Result<JsValue, JsValue> {
        let request: Request =
            from_js_value(&request).map_err(|_| JsValue::from_str("invalid_request"))?;
        let request = request.into_request()?;
        self.start()?;
        outcome(self.inner.present(request).await)
    }

    /// Present a QR code or link through one authenticated WMP session. Review,
    /// authentication, holder keys, proof work and response sealing remain local.
    #[wasm_bindgen(js_name = presentRemote, unchecked_return_type = "PresentationOutcome")]
    pub async fn present_remote(
        &self,
        link: String,
        #[wasm_bindgen(unchecked_param_type = "PresentationChannel")] channel: JsValue,
    ) -> Result<JsValue, JsValue> {
        let channel = Channel::new(&channel)?;
        self.start()?;
        let result = self.inner.present_remote(link, &channel).await;
        // A busy handle did not start this operation. Leave its existing session alone.
        if !matches!(
            result,
            Ok(PresentationOutcome::Presented { .. }) | Err(LocalError::Busy)
        ) {
            channel.cancel().await;
        }
        outcome(result)
    }

    /// Issue from an offer URI. Store the credential instances through `host.receiveIssuance`.
    #[wasm_bindgen(unchecked_return_type = "IssuanceOutcome")]
    pub async fn issue(
        &self,
        #[wasm_bindgen(unchecked_param_type = "IssueOffer")] offer: JsValue,
    ) -> Result<JsValue, JsValue> {
        let offer: Offer = from_js_value(&offer).map_err(|_| JsValue::from_str("invalid_offer"))?;
        self.start()?;
        outcome(self.inner.issue(offer.into()).await)
    }

    /// Resume issuance with the complete browser authorization callback URI.
    #[wasm_bindgen(unchecked_return_type = "IssuanceOutcome")]
    pub async fn resume(&self, redirect: String) -> Result<JsValue, JsValue> {
        self.start()?;
        outcome(self.inner.resume(&redirect).await)
    }

    /// Stop the active operation or discard a pending authorization. A submitted
    /// response cannot be recalled.
    pub async fn cancel(&self) -> Result<bool, JsValue> {
        self.inner.cancel().await.map_err(failure)
    }
}

/// Reopen an issuer-delivered seed against this mdoc before storage and again
/// after wallet approval. Clear the returned buffer immediately after use.
///
/// # Errors
/// A missing, unsupported or mismatched opening always returns the same error.
#[wasm_bindgen(js_name = proofSeed)]
pub fn proof_seed(
    credential: &str,
    #[wasm_bindgen(js_name = auxiliaryData, unchecked_param_type = "JsonValue")] entries: JsValue,
) -> Result<js_sys::Uint8Array, JsValue> {
    let rejected = || JsValue::from_str("proof_seed_unavailable");
    let entries = from_js_value(&entries).map_err(|_| rejected())?;
    let seed =
        engine_core::oid4vci::seeds::proof_seed(credential, &entries).map_err(|_| rejected())?;
    Ok(js_sys::Uint8Array::from(seed.as_slice()))
}

/// Check issuer signatures, type, lifetime and holder bindings before storage.
/// The result follows the order of the delivered credentials.
///
/// # Errors
/// One unverified copy rejects the batch.
#[wasm_bindgen(js_name = verifyIssued, unchecked_return_type = "(ProofKey | null)[]")]
pub async fn verify_issued(
    #[wasm_bindgen(js_name = credentialIssuer)] credential_issuer: String,
    #[wasm_bindgen(unchecked_param_type = "AvailableCredential")] configuration: JsValue,
    #[wasm_bindgen(unchecked_param_type = "readonly string[]")] credentials: JsValue,
    #[wasm_bindgen(js_name = proofKeys, unchecked_param_type = "readonly ProofKey[]")]
    proof_keys: JsValue,
    #[wasm_bindgen(unchecked_param_type = "WalletNetwork")] network: JsValue,
) -> Result<JsValue, JsValue> {
    use crate::ports::JsClock;
    let (http, pdp) = crate::network_ports(&network)?;
    let configuration = from_js_value(&configuration)?;
    let credentials: Vec<String> = from_js_value(&credentials)?;
    let proof_keys: Vec<engine_ports::ProofKey> = from_js_value(&proof_keys)?;
    let verified = engine_oid4vp::issuance::verify_issued(
        &credential_issuer,
        &configuration,
        &credentials,
        &proof_keys,
        &http,
        &pdp,
        &JsClock,
    )
    .await
    .ok_or_else(|| failure(LocalError::Issuance))?;
    to_js_value(&verified).map_err(JsValue::from)
}

/// Check a local receipt batch against the approved offer. Pass the result
/// only to the encrypted wallet store. The grant stays on the receipt.
///
/// # Errors
/// A mismatched configuration, invalid credential, unmatched holder key or
/// malformed protected opening rejects all copies without exposing them.
#[wasm_bindgen(js_name = verifyIssuanceBatch, unchecked_return_type = "VerifiedIssuanceBatch")]
pub async fn verify_issuance_batch(
    #[wasm_bindgen(js_name = credentialIssuer)] credential_issuer: String,
    #[wasm_bindgen(unchecked_param_type = "AvailableCredential")] configuration: JsValue,
    #[wasm_bindgen(unchecked_param_type = "IssuedBatch")] batch: JsValue,
    #[wasm_bindgen(unchecked_param_type = "WalletNetwork")] network: JsValue,
) -> Result<JsValue, JsValue> {
    let rejected = || failure(LocalError::Issuance);
    let (http, pdp) = crate::network_ports(&network)?;
    let configuration = from_js_value(&configuration).map_err(|_| rejected())?;
    let batch = from_js_value(&batch).map_err(|_| rejected())?;
    let verified = engine_oid4vp::issuance::verify_issuance_batch(
        &credential_issuer,
        &configuration,
        batch,
        &http,
        &pdp,
        &crate::ports::JsClock,
    )
    .await
    .ok_or_else(rejected)?;
    to_js_value(&verified).map_err(|_| rejected())
}
