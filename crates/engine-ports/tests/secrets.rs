//! privatedata-spec 5A.2: a Secret Value is never logged. Each port record that carries a seed,
//! or a message that may carry one, writes none in its `Debug` text.

use engine_ports::{
    DecryptCredentialResponseResult, ProofParams, RegisteredCredential, RegisteredDocument,
    SeedResult,
};
use serde_json::json;

/// The seed each row carries.
const SEED: &str = "c2VjcmV0LXNlZWQtb3BlbmluZw";

/// K1/R-G6. Changing private claims or signed bytes must not change registration diagnostics.
#[test]
fn registration_diagnostics_are_independent_of_claims_and_document_content() {
    for format in ["mso_mdoc", "dc+sd-jwt", "zkp_req"] {
        let diagnostic = |birth_date: &str, content: &str| {
            let document = RegisteredDocument {
                key: format.to_owned(),
                content: content.to_owned(),
            };
            let credential = RegisteredCredential {
                id: "local".to_owned(),
                format: format.to_owned(),
                view: json!({"values": {"birth_date": birth_date}}).to_string(),
                documents: vec![document.clone()],
                bound: true,
                authorities: Vec::new(),
                usable: true,
            };
            format!("{credential:?} {document:?}")
        };
        assert_eq!(
            diagnostic("2000-01-01", "YWxpY2U"),
            diagnostic("2010-03-05", "Ym9i")
        );
    }
}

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
