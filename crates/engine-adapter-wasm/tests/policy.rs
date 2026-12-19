//! The page's `policy` object: each member names a setting of the Go engine, with the Go
//! engine's values and defaults (go-wallet-backend `pkg/config/config.go`).

#![cfg(not(target_arch = "wasm32"))]

#[path = "support/policies.rs"]
mod policies;

use engine_adapter_wasm::policy::{Policy, PolicyError};
use engine_core::oid4vci::encryption::RequestEncryptionPolicy;
use engine_core::oid4vci::selection::SelectionPolicy;
use engine_core::oid4vci::types::MetadataType;
use engine_core::setting::UnknownSetting;
use engine_ports::{ConsentCheckMode, RegistrationPolicyMode};

/// The defaults are the Go engine's: `prefer-signed` (`config.go:2757`), no required `iss`
/// (`:2187-2191`), opportunistic request encryption (`:2098-2102`), `warn` (`:2766`), `notify`
/// (the proxy's), and `issue_all` (`:1133`).
#[test]
fn an_absent_policy_keeps_the_go_engines_defaults() {
    let expected = Policy {
        metadata_type: MetadataType::PreferSigned,
        require_authorization_response_issuer: false,
        request_encryption: RequestEncryptionPolicy::Opportunistic,
        consent_check: ConsentCheckMode::Warn,
        registration_policy: RegistrationPolicyMode::Notify,
        issuance_selection: SelectionPolicy::IssueAll,
    };
    for absent in [serde_json::Value::Null, serde_json::json!({})] {
        assert_eq!(Policy::parse(&absent), Ok(expected), "{absent}");
    }
}

/// Each value the Go engine names sets its policy, and leaves the others at their defaults.
#[test]
fn each_member_names_the_go_engines_values() {
    for (name, value, expected) in policies::settings() {
        let configured = serde_json::json!({ name: value });
        assert_eq!(Policy::parse(&configured), Ok(expected), "{configured}");
    }
}

/// The Go engine refuses an unknown value at startup (`config.go:2900-2905`, `:3154-3158`): the
/// engine refuses an unknown value, an unknown member and a mistyped member at construction.
#[test]
fn an_unknown_value_or_member_is_refused() {
    // Each refusal names the values the Go engine's setting accepts.
    let unknown: [(&str, &str, &[&str]); 4] = [
        (
            "metadataType",
            "signed",
            &[
                "prefer-signed",
                "require-signed",
                "prefer-unsigned",
                "require-unsigned",
                "any",
            ],
        ),
        ("consentCheck", "strict", &["off", "warn", "enforce"]),
        ("registrationPolicy", "warn", &["off", "notify", "enforce"]),
        ("issuanceSelection", "ask", &["issue_all", "user_selects"]),
    ];
    for (member, value, accepted) in unknown {
        assert_eq!(
            Policy::parse(&serde_json::json!({ member: value })),
            Err(PolicyError::UnknownValue(UnknownSetting {
                setting: member,
                value: value.to_owned(),
                accepted: accepted.to_vec(),
            }))
        );
    }
    for malformed in [
        serde_json::json!({"metadata_type": "any"}),
        serde_json::json!({"requireAuthorizationResponseIssuer": "true"}),
        serde_json::json!(["any"]),
    ] {
        assert!(
            matches!(Policy::parse(&malformed), Err(PolicyError::Malformed(_))),
            "{malformed}"
        );
    }
}
