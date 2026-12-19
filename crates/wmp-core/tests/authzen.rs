//! Authorization API 1.0 §5.5: the decision is a REQUIRED boolean, and the
//! OPTIONAL context is an object. Each break of the rule refuses.

use serde_json::json;
use wmp_core::authzen::{Decision, DecisionError};

#[test]
fn a_decision_reads_only_the_section_5_5_grammar() {
    let context = json!({"reason": "registered"});
    let accepted = [
        (json!({"decision": true}), true, None),
        (json!({"decision": false}), false, None),
        (
            json!({"decision": true, "context": context}),
            true,
            context.as_object().cloned(),
        ),
    ];
    for (answer, allowed, context) in accepted {
        assert_eq!(
            Decision::parse(&answer),
            Ok(Decision { allowed, context }),
            "{answer}"
        );
    }
    let refused = [
        (json!([true]), DecisionError::NotObject),
        (json!({}), DecisionError::Missing),
        (json!({"context": {}}), DecisionError::Missing),
        (
            json!({"decision": "Permit"}),
            DecisionError::NotBoolean("\"Permit\"".to_owned()),
        ),
        (
            json!({"decision": 1}),
            DecisionError::NotBoolean("1".to_owned()),
        ),
        (
            json!({"decision": null}),
            DecisionError::NotBoolean("null".to_owned()),
        ),
        (
            json!({"decision": true, "context": "registered"}),
            DecisionError::ContextNotObject("\"registered\"".to_owned()),
        ),
    ];
    for (answer, refusal) in refused {
        assert_eq!(Decision::parse(&answer), Err(refusal), "{answer}");
    }
}
