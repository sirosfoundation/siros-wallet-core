//! The deployment policies the page configures: the `policy` member of the engine's config.
//!
//! Each member is a setting of the Go engine, and an absent member keeps the engine's default:
//!
//! | Member | The Go engine's setting | Values | Default |
//! | :-- | :-- | :-- | :-- |
//! | `metadataType` | `http_client.metadata_type` | `prefer-signed`, `require-signed`, `prefer-unsigned`, `require-unsigned`, `any` | `prefer-signed` |
//! | `requireAuthorizationResponseIssuer` | `security.require_authorization_response_issuer` | a boolean | `false` |
//! | `opportunisticRequestEncryption` | the negation of `features.disable_opportunistic_request_encryption` | a boolean | `true` |
//! | `consentCheck` | `presentation.dcql_consent_check` | `off`, `warn`, `enforce`, and `""` for `warn` | `warn` |
//! | `registrationPolicy` | the backend proxy's registration policy | `off`, `notify`, `enforce` | `notify` |
//! | `issuanceSelection` | `server.engine_issuance_selection_policy` | `issue_all`, `user_selects` | `issue_all` |
//!
//! The Go engine refuses an unknown value at startup. The engine refuses an unknown member or
//! value at construction, and the refusal of a value names the values its member accepts.

use engine_core::oid4vci::encryption::RequestEncryptionPolicy;
use engine_core::oid4vci::selection::SelectionPolicy;
use engine_core::oid4vci::types::MetadataType;
use engine_core::setting::UnknownSetting;
use engine_ports::{ConsentCheckMode, RegistrationPolicyMode};

/// The deployment policies of one engine.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Policy {
    /// The issuer metadata's form.
    pub metadata_type: MetadataType,
    /// Whether every authorization response must carry `iss` (RFC 9207).
    pub require_authorization_response_issuer: bool,
    /// When a Credential Request goes encrypted.
    pub request_encryption: RequestEncryptionPolicy,
    /// Accepted for configuration compatibility. OpenID4VP always validates the selection.
    pub consent_check: ConsentCheckMode,
    /// How a Verifier's request beyond its registration is treated.
    pub registration_policy: RegistrationPolicyMode,
    /// Who selects the configurations of a multi-configuration offer.
    pub issuance_selection: SelectionPolicy,
}

/// The page's `policy` object, member for member.
#[derive(serde::Deserialize, Default)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Configured {
    metadata_type: Option<String>,
    require_authorization_response_issuer: Option<bool>,
    opportunistic_request_encryption: Option<bool>,
    consent_check: Option<String>,
    registration_policy: Option<String>,
    issuance_selection: Option<String>,
}

/// Why the page's `policy` object is refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PolicyError {
    /// The object holds an unknown member, or a member of the wrong JSON type.
    #[error("the engine config's policy is malformed: {0}")]
    Malformed(String),
    /// A member names no value of its setting. The error names the accepted values.
    #[error("the engine config's policy.{0}")]
    UnknownValue(UnknownSetting),
}

impl Policy {
    /// The policies the page's `policy` object names. `null` names none.
    ///
    /// # Errors
    ///
    /// [`PolicyError`] for an unknown member, a member of the wrong type, or an unknown value.
    pub fn parse(policy: &serde_json::Value) -> Result<Self, PolicyError> {
        let configured: Configured = if policy.is_null() {
            Configured::default()
        } else {
            serde_json::from_value(policy.clone())
                .map_err(|err| PolicyError::Malformed(err.to_string()))?
        };
        let defaults = Self::default();
        Ok(Self {
            metadata_type: named(
                "metadataType",
                configured.metadata_type,
                &MetadataType::NAMES,
                defaults.metadata_type,
            )?,
            require_authorization_response_issuer: configured
                .require_authorization_response_issuer
                .unwrap_or(defaults.require_authorization_response_issuer),
            request_encryption: match configured.opportunistic_request_encryption {
                None => defaults.request_encryption,
                Some(true) => RequestEncryptionPolicy::Opportunistic,
                Some(false) => RequestEncryptionPolicy::WhenNeeded,
            },
            consent_check: match configured.consent_check {
                None => defaults.consent_check,
                Some(value) => consent_check(value)?,
            },
            registration_policy: named(
                "registrationPolicy",
                configured.registration_policy,
                &RegistrationPolicyMode::NAMES,
                defaults.registration_policy,
            )?,
            issuance_selection: named(
                "issuanceSelection",
                configured.issuance_selection,
                &SelectionPolicy::NAMES,
                defaults.issuance_selection,
            )?,
        })
    }
}

/// The consent check `value` names, read as the SDK reads `consent_check`:
/// [`ConsentCheckMode::parse`], whose empty value is `warn` (the Go config's `Effective()`).
fn consent_check(value: String) -> Result<ConsentCheckMode, PolicyError> {
    ConsentCheckMode::parse(&value).ok_or_else(|| {
        PolicyError::UnknownValue(UnknownSetting {
            setting: "consentCheck",
            value,
            accepted: ConsentCheckMode::NAMES
                .iter()
                .map(|(name, _)| *name)
                .collect(),
        })
    })
}

/// The value a member names in its setting's table `names`, or the default when the member is
/// absent.
fn named<T: Copy>(
    member: &'static str,
    value: Option<String>,
    names: &[(&'static str, T)],
    default: T,
) -> Result<T, PolicyError> {
    match value {
        None => Ok(default),
        Some(value) => {
            UnknownSetting::lookup(member, names, &value).map_err(PolicyError::UnknownValue)
        }
    }
}
