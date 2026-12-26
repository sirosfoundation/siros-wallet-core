//! Settings accepted by the Go engine (pkg/config/config.go) and their Rust equivalents.

use engine_adapter_wasm::policy::Policy;
use engine_core::oid4vci::encryption::RequestEncryptionPolicy;
use engine_core::oid4vci::selection::SelectionPolicy;
use engine_core::oid4vci::types::MetadataType;
use engine_ports::{ConsentCheckMode, RegistrationPolicyMode};
use serde_json::{json, Value};

pub fn settings() -> Vec<(&'static str, Value, Policy)> {
    let mut cases = Vec::new();
    macro_rules! setting {
        ($name:literal, $field:ident, $($value:literal => $expected:expr),+ $(,)?) => {
            $(cases.push(($name, json!($value), Policy { $field: $expected, ..Policy::default() }));)+
        };
    }
    setting!("metadataType", metadata_type,
        "prefer-signed" => MetadataType::PreferSigned,
        "require-signed" => MetadataType::RequireSigned,
        "prefer-unsigned" => MetadataType::PreferUnsigned,
        "require-unsigned" => MetadataType::RequireUnsigned,
        "any" => MetadataType::Any,
    );
    setting!("requireAuthorizationResponseIssuer", require_authorization_response_issuer,
        false => false, true => true,
    );
    setting!("opportunisticRequestEncryption", request_encryption,
        false => RequestEncryptionPolicy::WhenNeeded,
        true => RequestEncryptionPolicy::Opportunistic,
    );
    setting!("consentCheck", consent_check,
        "" => ConsentCheckMode::Warn,
        "off" => ConsentCheckMode::Off,
        "warn" => ConsentCheckMode::Warn,
        "enforce" => ConsentCheckMode::Enforce,
    );
    setting!("registrationPolicy", registration_policy,
        "off" => RegistrationPolicyMode::Off,
        "notify" => RegistrationPolicyMode::Notify,
        "enforce" => RegistrationPolicyMode::Enforce,
    );
    setting!("issuanceSelection", issuance_selection,
        "issue_all" => SelectionPolicy::IssueAll,
        "user_selects" => SelectionPolicy::UserSelects,
    );
    cases
}
