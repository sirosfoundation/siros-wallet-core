//! The registration of an app's stored credentials as the presentation core's wallet: the
//! `credentials` member of the app's `request_wallet` answer (design §10.4). engine-host-match
//! holds every rule: each format's view and document, the Trusted Authorities values siros-trust
//! resolves from the issuer chain, the binding, and the validity at `now`.

use std::fmt;

use engine_host_match::{register, Provisioned, Resolved, StoreCredential};
use siros_openid4vp::host::Timestamp;
use siros_trust::TrustStore;

/// A credential as the app stores it, with what the app resolved beside it.
#[derive(uniffi::Record, Clone, Debug)]
pub struct StoredCredential {
    /// The app's id of the credential: its id in the wallet the core reads.
    pub id: String,
    /// The Credential Format Identifier the issuer delivered it under: `dc+sd-jwt`, `vc+sd-jwt`
    /// or `mso_mdoc`. A nym_auth mdoc registers under `zkp_req` alone (nym_auth rulebook,
    /// "Non-disclosure").
    pub format: String,
    /// The credential in its stored form: the compact SD-JWT, or the base64url of an mdoc's
    /// IssuerSigned, Document or one-document DeviceResponse.
    pub data: String,
    /// The id of the key the credential binds, when the app holds it. A credential without one
    /// registers unbound.
    pub key_id: Option<String>,
    /// An SD-JWT VC's effective Type Metadata (SD-JWT VC §6), a JSON object, its `extends`
    /// resolved.
    #[uniffi(default = None)]
    pub type_metadata: Option<String>,
    /// Each type an SD-JWT VC's type extends, nearest first (SD-JWT VC §6.4).
    #[uniffi(default = [])]
    pub extends: Vec<String>,
    /// The Credential Issuer Metadata's `display` (OpenID4VCI 1.0 §12.2.4), a JSON array.
    #[uniffi(default = None)]
    pub issuer_display: Option<String>,
    /// The `credential_metadata` of the credential's configuration (OpenID4VCI 1.0 §12.2.4), a
    /// JSON object.
    #[uniffi(default = None)]
    pub configuration: Option<String>,
    /// The Credential Response's `credential_metadata` (OpenID4VCI 1.0 §8.3), a JSON object.
    #[uniffi(default = None)]
    pub response: Option<String>,
}

/// Why a credential gave no registration.
#[derive(uniffi::Error, Clone, Debug, PartialEq, Eq)]
pub enum RegistrationError {
    /// The trust store is no siros-trust record: the reason.
    TrustStore(String),
    /// `now` lies before the Unix epoch.
    BeforeEpoch(i64),
    /// The credential, or a document resolved beside it, does not register: the reason.
    Refused(String),
}

impl fmt::Display for RegistrationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TrustStore(reason) => write!(f, "the trust store: {reason}"),
            Self::BeforeEpoch(now) => write!(f, "{now} lies before the Unix epoch"),
            Self::Refused(reason) => f.write_str(reason),
        }
    }
}

/// The registration of `credential` as the core reads it: engine-ports' `RegisteredCredential`
/// as JSON text, one member of the `credentials` of the app's `request_wallet` answer. `None`
/// for a format the core path holds no plug-in for: the app leaves that credential out, and so
/// does it a credential its status check revokes.
///
/// `trust_store` is the app's trust store of credential issuers, siros-trust's record: an array
/// of `{type, value, certificates}`. Without it, no issuer chain reaches a Trusted List. `now`
/// is the time in seconds since the Unix epoch, at which the issuer chain and the credential's
/// validity resolve.
///
/// # Errors
///
/// [`RegistrationError`]: the trust store, the time, or the credential's first refusal.
#[uniffi::export]
pub fn register_credential(
    credential: StoredCredential,
    trust_store: Option<String>,
    now: i64,
) -> Result<Option<String>, RegistrationError> {
    let trust = TrustStore::parse(trust_store.as_deref().unwrap_or("[]"))
        .map_err(|e| RegistrationError::TrustStore(e.to_string()))?;
    let now = u64::try_from(now)
        .map(Timestamp)
        .map_err(|_| RegistrationError::BeforeEpoch(now))?;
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
    } = credential;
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
    let registered = register(&store, &resolved, Provisioned { trust: &trust, now })
        .map_err(|e| RegistrationError::Refused(e.to_string()))?;
    registered
        .map(|registered| serde_json::to_string(&registered))
        .transpose()
        .map_err(|e| RegistrationError::Refused(e.to_string()))
}
