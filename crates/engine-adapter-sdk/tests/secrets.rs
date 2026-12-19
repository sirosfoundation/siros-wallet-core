//! privatedata-spec 5A.2: a Secret Value is never logged. The SDK's records that may deliver a seed
//! write none in their `Debug` text.

use engine_adapter_sdk::DecryptCredentialResponseResult;

/// The seed the row carries.
const SEED: &str = "c2VjcmV0LXNlZWQtb3BlbmluZw";

#[test]
fn a_decrypted_credential_response_writes_no_seed_in_its_debug_text() {
    let text = format!(
        "{:?}",
        DecryptCredentialResponseResult {
            response: format!(
                r#"{{"credential_metadata": {{"org.siros.secret_seed": "{SEED}"}}}}"#
            ),
        }
    );
    assert!(!text.contains(SEED), "{text}");
}
