//! The registration of a page's stored credentials as the presentation core's wallet: the
//! `credentials` member of the page's `wallet` answer (design §10.4). engine-host-match holds
//! every rule, as engine-adapter-sdk's `register_credential` exports them to the native apps.

use engine_host_match::{register, Provisioned, Registration, Resolved, StoreCredential};
use engine_ports::RegisteredCredential;
use siros_openid4vp::host::Timestamp;
use siros_trust::TrustStore;
use wasm_bindgen::prelude::*;

/// A credential as the page stores it, with what the page resolved beside it. Each resolved
/// document is JSON text, as the page received it.
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoredCredential {
    /// The page's id of the credential: its id in the wallet the core reads.
    pub id: String,
    /// The Credential Format Identifier the issuer delivered it under: `dc+sd-jwt`, `vc+sd-jwt`
    /// or `mso_mdoc`.
    pub format: String,
    /// The compact SD-JWT, or the base64url of an mdoc's IssuerSigned, Document or one-document
    /// DeviceResponse.
    pub data: String,
    /// The id of the key the credential binds, when the page holds it.
    #[serde(default)]
    pub key_id: Option<String>,
    /// An SD-JWT VC's effective Type Metadata (SD-JWT VC §6).
    #[serde(default)]
    pub type_metadata: Option<String>,
    /// Each type an SD-JWT VC's type extends, nearest first (SD-JWT VC §6.4).
    #[serde(default)]
    pub extends: Vec<String>,
    /// The Credential Issuer Metadata's `display` (OpenID4VCI 1.0 §12.2.4).
    #[serde(default)]
    pub issuer_display: Option<String>,
    /// The `credential_metadata` of the credential's configuration (OpenID4VCI 1.0 §12.2.4).
    #[serde(default)]
    pub configuration: Option<String>,
    /// The Credential Response's `credential_metadata` (OpenID4VCI 1.0 §8.3).
    #[serde(default)]
    pub response: Option<String>,
}

/// `registerCredential`'s answer for a format the core path reads, as the page receives it:
/// `{registered, refused?}` or `{unusable}`.
#[derive(serde::Serialize)]
#[serde(untagged)]
enum Answer {
    /// The credential as the core reads it, under each format it registers under, its own
    /// format's first.
    Registered {
        /// The forms.
        registered: Vec<RegisteredCredential>,
        /// The forms the registration left out, each with its reason.
        #[serde(skip_serializing_if = "Vec::is_empty")]
        refused: Vec<Refused>,
    },
    /// The credential, or a document resolved beside it, does not register, so the credential
    /// is unusable: the rule the registration found broken.
    Unusable {
        /// The rule.
        unusable: String,
    },
}

/// A form of a credential that the registration left out, as the page receives it: the form,
/// `ts12` or `zkp_req`, and the rule the registration found broken.
#[derive(serde::Serialize)]
struct Refused {
    /// The form ([`engine_host_match::RefusedForm::form`]).
    form: &'static str,
    /// The rule.
    reason: String,
}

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
    let refused = |reason: String| JsValue::from_str(&reason);
    let StoredCredential {
        id,
        format,
        data,
        key_id,
        type_metadata,
        extends,
        issuer_display,
        configuration,
        response,
    } = crate::ports::from_js_value(&credential)
        .map_err(|e| refused(format!("the stored credential: {e}")))?;
    let trust = TrustStore::parse(trust_store.as_deref().unwrap_or("[]"))
        .map_err(|e| refused(format!("the trust store: {e}")))?;
    let now = crate::unix_seconds(now)
        .and_then(|seconds| u64::try_from(seconds).ok())
        .map(Timestamp)
        .ok_or_else(|| refused(format!("{now} is no time after the Unix epoch")))?;
    let resolved = Resolved {
        type_metadata: type_metadata.as_deref(),
        extends: &extends,
        issuer_display: issuer_display.as_deref(),
        configuration: configuration.as_deref(),
        response: response.as_deref(),
    };
    let store = StoreCredential {
        store_id: id,
        format,
        data,
        binding_kid: key_id,
    };
    let answer = match register(&store, &resolved, Provisioned { trust: &trust, now }) {
        Some(Registration::Registered(mut forms)) => Answer::Registered {
            refused: std::mem::take(&mut forms.refused)
                .into_iter()
                .map(|refused| Refused {
                    form: refused.form(),
                    reason: refused.to_string(),
                })
                .collect(),
            registered: forms.into_iter().collect(),
        },
        Some(Registration::Unusable(refusal)) => Answer::Unusable {
            unusable: refusal.to_string(),
        },
        None => return Ok(JsValue::NULL),
    };
    crate::ports::to_js_value(&answer).map_err(refused)
}
