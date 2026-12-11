//! The page's `policy` object: each member names a setting of the Go engine, with the Go
//! engine's values and defaults (go-wallet-backend `pkg/config/config.go`).

#![cfg(not(target_arch = "wasm32"))]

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
    let base = Policy::default();
    let rows = [
        (
            serde_json::json!({"metadataType": "require-signed"}),
            Policy {
                metadata_type: MetadataType::RequireSigned,
                ..base
            },
        ),
        (
            serde_json::json!({"metadataType": "prefer-unsigned"}),
            Policy {
                metadata_type: MetadataType::PreferUnsigned,
                ..base
            },
        ),
        (
            serde_json::json!({"metadataType": "require-unsigned"}),
            Policy {
                metadata_type: MetadataType::RequireUnsigned,
                ..base
            },
        ),
        (
            serde_json::json!({"metadataType": "any"}),
            Policy {
                metadata_type: MetadataType::Any,
                ..base
            },
        ),
        (
            serde_json::json!({"requireAuthorizationResponseIssuer": true}),
            Policy {
                require_authorization_response_issuer: true,
                ..base
            },
        ),
        (
            serde_json::json!({"opportunisticRequestEncryption": false}),
            Policy {
                request_encryption: RequestEncryptionPolicy::WhenNeeded,
                ..base
            },
        ),
        (
            serde_json::json!({"consentCheck": "off"}),
            Policy {
                consent_check: ConsentCheckMode::Off,
                ..base
            },
        ),
        (
            serde_json::json!({"consentCheck": "enforce"}),
            Policy {
                consent_check: ConsentCheckMode::Enforce,
                ..base
            },
        ),
        // The SDK's reading (`ConsentCheckMode::parse`): the Go config's unset value is warn.
        (
            serde_json::json!({"consentCheck": ""}),
            Policy {
                consent_check: ConsentCheckMode::Warn,
                ..base
            },
        ),
        (
            serde_json::json!({"registrationPolicy": "off"}),
            Policy {
                registration_policy: RegistrationPolicyMode::Off,
                ..base
            },
        ),
        (
            serde_json::json!({"registrationPolicy": "enforce"}),
            Policy {
                registration_policy: RegistrationPolicyMode::Enforce,
                ..base
            },
        ),
        (
            serde_json::json!({"issuanceSelection": "user_selects"}),
            Policy {
                issuance_selection: SelectionPolicy::UserSelects,
                ..base
            },
        ),
    ];
    for (configured, expected) in rows {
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
