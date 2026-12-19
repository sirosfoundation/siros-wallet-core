//! The registration of an app's stored credentials as the presentation core's wallet: the
//! `credentials` member of the app's `request_wallet` answer (design §10.4). engine-host-match
//! holds every rule: each format's view and document, the Trusted Authorities values siros-trust
//! resolves from the issuer chain, the binding, and the validity at `now`. A credential that does
//! not register is unusable, with its reason, and the app's other credentials register.

use std::fmt;

use engine_host_match::BatchError;
use engine_ports::CredentialRegistration;

/// A credential as the app stores it, with what the app resolved beside it.
#[derive(uniffi::Record, Clone, Debug)]
pub struct StoredCredential {
    /// The app's id of the credential: its id in the wallet the core reads.
    pub id: String,
    /// The Credential Format Identifier the issuer delivered it under: `dc+sd-jwt`, `vc+sd-jwt`
    /// or `mso_mdoc`. The nym_auth rulebook, "Non-disclosure", decides where a nym_auth mdoc
    /// registers: one of the nym_auth `docType` under `zkp_req` alone, and an item-layout mdoc of
    /// another `docType` under `mso_mdoc` and `zkp_req`.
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

/// What the registration makes of a credential of a format the core path reads.
#[derive(uniffi::Enum, Clone, Debug, PartialEq, Eq)]
pub enum Registration {
    /// The credential as the core reads it, under each format it registers under, its own
    /// format's first.
    Registered {
        /// Each form: engine-ports' `RegisteredCredential` as JSON text, one member of the
        /// `credentials` of the app's `request_wallet` answer.
        credentials: Vec<String>,
        /// The forms the registration left out, each with its reason.
        refused: Vec<RefusedForm>,
    },
    /// The credential, or a document resolved beside it, does not register, so the credential
    /// is unusable. The app leaves it out of the answer.
    Unusable {
        /// The rule the registration found broken.
        reason: String,
    },
}

/// A form of a credential that the registration left out, and why. The credential registers
/// under its other forms.
#[derive(uniffi::Record, Clone, Debug, PartialEq, Eq)]
pub struct RefusedForm {
    /// The form:
    /// - `ts12`: siros-ts12 refused an SCA attestation's Type Metadata. The registration holds
    ///   the reserving `ts12` document, which lists no type: the credential stays reserved for
    ///   TS12's entries and answers none.
    /// - `zkp_req`: the engine verifies no ES256 signature under an item-layout credential's
    ///   device key. The credential registers under `mso_mdoc` alone.
    pub form: String,
    /// The rule the registration found broken.
    pub reason: String,
}

/// Why the call gave no registration.
#[derive(uniffi::Error, Clone, Debug, PartialEq, Eq)]
pub enum RegistrationError {
    /// The trust store is no siros-trust record: the reason.
    TrustStore(String),
    /// `now` lies before the Unix epoch.
    BeforeEpoch(i64),
    /// The registration does not serialize as JSON: serde_json's reason.
    Encoding(String),
}

impl fmt::Display for RegistrationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TrustStore(reason) => write!(f, "the trust store: {reason}"),
            Self::BeforeEpoch(now) => write!(f, "{now} lies before the Unix epoch"),
            Self::Encoding(reason) => write!(f, "the registration's JSON: {reason}"),
        }
    }
}

/// The registration of `credential` as the core reads it, or the reason it is unusable. `None`
/// for a format the core path holds no plug-in for. The app leaves out each credential that
/// gives no `Registered`, and each credential its status check revokes.
///
/// `trust_store` is the app's trust store of credential issuers, siros-trust's record: an array
/// of `{type, value, certificates}`. Without it, no issuer chain reaches a Trusted List. `now`
/// is the time in seconds since the Unix epoch, at which the issuer chain and the credential's
/// validity resolve.
///
/// # Errors
///
/// [`RegistrationError`]: the trust store, or the time.
#[uniffi::export]
pub fn register_credential(
    credential: StoredCredential,
    trust_store: Option<String>,
    now: i64,
) -> Result<Option<Registration>, RegistrationError> {
    Ok(register_credentials(vec![credential], trust_store, now)?
        .into_iter()
        .next()
        .flatten())
}

/// Register all stored credentials with one issuer trust store and timestamp.
/// One result per input, in order. Unsupported formats have a null result.
/// The app still checks current revocation status before returning its wallet.
///
/// # Errors
///
/// [`RegistrationError`] for invalid time, trust store or output encoding.
#[uniffi::export]
pub fn register_credentials(
    credentials: Vec<StoredCredential>,
    trust_store: Option<String>,
    now: i64,
) -> Result<Vec<Option<Registration>>, RegistrationError> {
    let inputs = credentials
        .into_iter()
        .map(engine_ports::StoredCredential::from);
    engine_host_match::register_batch(inputs, trust_store.as_deref(), now)
        .map_err(|e| match e {
            BatchError::TrustStore(e) => RegistrationError::TrustStore(e.to_string()),
            BatchError::BeforeEpoch(seconds) => RegistrationError::BeforeEpoch(seconds),
        })?
        .into_iter()
        .map(|result| result.map(Registration::try_from).transpose())
        .collect()
}

impl From<StoredCredential> for engine_ports::StoredCredential {
    fn from(value: StoredCredential) -> Self {
        Self {
            id: value.id,
            format: value.format,
            data: value.data,
            key_id: value.key_id,
            type_metadata: value.type_metadata,
            extends: value.extends,
            issuer_display: value.issuer_display,
            configuration: value.configuration,
            response: value.response,
        }
    }
}

impl TryFrom<CredentialRegistration> for Registration {
    type Error = RegistrationError;

    fn try_from(value: CredentialRegistration) -> Result<Self, Self::Error> {
        match value {
            CredentialRegistration::Registered {
                registered,
                refused,
            } => Ok(Self::Registered {
                credentials: registered
                    .iter()
                    .map(serde_json::to_string)
                    .collect::<Result<_, _>>()
                    .map_err(|e| RegistrationError::Encoding(e.to_string()))?,
                refused: refused
                    .into_iter()
                    .map(|item| RefusedForm {
                        form: item.form.to_owned(),
                        reason: item.reason,
                    })
                    .collect(),
            }),
            CredentialRegistration::Unusable { unusable } => {
                Ok(Self::Unusable { reason: unusable })
            }
        }
    }
}
