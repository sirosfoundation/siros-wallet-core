//! The registration of a page's stored credentials as the presentation core's wallet: the
//! `credentials` member of the page's `wallet` answer (design §10.4). engine-host-match holds
//! every rule, as engine-adapter-sdk's `register_credential` exports them to the native apps.

pub use engine_ports::StoredCredential;
use wasm_bindgen::prelude::*;

/// `registerCredential(credential, trustStore, now)`: the registration of the page's stored
/// credential as the core reads it, `{registered}` with an array of engine-ports'
/// `RegisteredCredential` and, when the registration left a form out, `refused` with each form
/// and its rule, or `{unusable}` with the reason the credential does not register.
/// `null` for a format the core path holds no plug-in for. The page puts each registered form in
/// its `wallet` answer. An item-layout mdoc of a `docType` other than nym_auth's registers under
/// `mso_mdoc` and `zkp_req` (nym_auth rulebook, "Non-disclosure"). The page leaves out each
/// credential that gives no `registered`, and each credential its status check revokes.
///
/// - `credential`: `{id, format, data, key_id?, type_metadata?, extends?, issuer_display?,
///   configuration?, response?}`, each resolved document JSON text.
/// - `trustStore`: siros-trust's record of the page's trust store of credential issuers, an
///   array of `{type, value, certificates}` as JSON text, or `undefined` for none.
/// - `now`: seconds since the Unix epoch, at which the issuer chain and the credential's
///   validity resolve.
///
/// # Errors
///
/// A string: the credential's shape, the trust store, or the time.
#[wasm_bindgen(
    js_name = registerCredential,
    unchecked_return_type = "Registration | null"
)]
pub fn register_credential(
    #[wasm_bindgen(unchecked_param_type = "StoredCredential")] credential: JsValue,
    trust_store: Option<String>,
    now: f64,
) -> Result<JsValue, JsValue> {
    let stored: StoredCredential = crate::ports::from_js_value(&credential)
        .map_err(|e| JsValue::from_str(&format!("the stored credential: {e}")))?;
    let result = batch([stored], trust_store, now)?
        .into_iter()
        .next()
        .flatten();
    crate::ports::to_js_value(&result).map_err(JsValue::from)
}

/// Register a whole wallet at a single time against one issuer trust store.
/// Results are in input order. Each unsupported format has a null result.
///
/// # Errors
///
/// As [`register_credential`] for invalid input, time or trust store.
#[wasm_bindgen(js_name = registerCredentials, unchecked_return_type = "(Registration | null)[]")]
pub fn register_credentials(
    #[wasm_bindgen(unchecked_param_type = "StoredCredential[]")] credentials: JsValue,
    trust_store: Option<String>,
    now: f64,
) -> Result<JsValue, JsValue> {
    let stored: Vec<StoredCredential> = crate::ports::from_js_value(&credentials)
        .map_err(|e| JsValue::from_str(&format!("the stored credentials: {e}")))?;
    crate::ports::to_js_value(&batch(stored, trust_store, now)?).map_err(JsValue::from)
}

fn batch(
    stored: impl IntoIterator<Item = StoredCredential>,
    trust_store: Option<String>,
    now: f64,
) -> Result<Vec<Option<engine_ports::CredentialRegistration>>, JsValue> {
    let seconds = crate::unix_seconds(now)
        .ok_or_else(|| JsValue::from_str(&format!("{now} is no unix time")))?;
    engine_host_match::register_batch(stored, trust_store.as_deref(), seconds)
        .map_err(|e| JsValue::from_str(&e.to_string()))
}
