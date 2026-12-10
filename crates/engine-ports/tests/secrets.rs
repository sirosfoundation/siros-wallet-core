//! privatedata-spec 5A.2: a Secret Value is never logged. Each port record that carries a seed,
//! or a message that may carry one, writes none in its `Debug` text.

use engine_ports::{DecryptCredentialResponseResult, ProofParams, SeedResult};
use serde_json::json;

/// The seed each row carries.
const SEED: &str = "c2VjcmV0LXNlZWQtb3BlbmluZw";

#[test]
fn a_record_that_carries_a_seed_writes_none_in_its_debug_text() {
    let texts = [
        format!(
            "{:?}",
            SeedResult {
                secret_seed: SEED.to_owned(),
            }
        ),
        format!(
            "{:?}",
            ProofParams {
                flow_id: "flow".to_owned(),
                credential_id: "nym".to_owned(),
                job: SEED.to_owned(),
            }
        ),
        format!(
            "{:?}",
            DecryptCredentialResponseResult {
                response: json!({"credential_metadata": {"org.siros.secret_seed": SEED}}),
            }
        ),
    ];
    for text in texts {
        assert!(!text.contains(SEED), "{text}");
    }
}
