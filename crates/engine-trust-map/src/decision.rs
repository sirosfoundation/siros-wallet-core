//! The port's answer as the core's decision. The decision's context is the PDP's context, with
//! the members of the core's vocabulary (`authenticate::Vocabulary`) the map writes: `name` from
//! the PDP's `display_name`, and the registration finding under `facts`.

use engine_ports::{EvaluationResponse, PdpError, ResolveResponse};
use serde_json::{Map, Value};
use siros_openid4vp::effects::{Decision, Verdict};

use crate::question::core_object;
use crate::registration::{Policy, Ruling};
use crate::{Answered, Reason, Unread};

/// `Permit` with the context `map`; no context for an empty one.
fn permit(map: Map<String, Value>, reason: Reason) -> Answered {
    let context = if map.is_empty() {
        None
    } else {
        match core_object(map) {
            Ok(object) => Some(object),
            Err(unread) => return Answered::denied(Reason::Unread(unread)),
        }
    };
    Answered {
        decision: Decision {
            verdict: Verdict::Permit,
            context,
        },
        reason,
    }
}

/// The decision on an evaluation:
///
/// - a port error, or an answer that trusts no one, gives `Deny` (`main`
///   `crates/engine-core/src/oid4vp/trust.rs:262-266`, `:294-304`);
/// - a trusted answer gives `Permit` with the PDP's context. Its non-empty `display_name` string
///   is the Verifier's `name` (`trust.rs:278-293`);
/// - on the Verifier's evaluation, `policy` rules: `notify` writes the finding as
///   `facts.registration`, and `enforce` gives `Deny`.
pub(crate) fn evaluated(
    result: Result<EvaluationResponse, PdpError>,
    policy: Option<Policy>,
) -> Answered {
    let response = match result {
        Ok(response) => response,
        Err(error) => return Answered::denied(Reason::Failed(error)),
    };
    if !response.trusted {
        return Answered::denied(Reason::Evaluated {
            response,
            finding: None,
        });
    }
    let mut map = match &response.context {
        None => Map::new(),
        Some(Value::Object(map)) => map.clone(),
        Some(_) => return Answered::denied(Reason::Unread(Unread::Context)),
    };
    let named = map
        .get("display_name")
        .and_then(Value::as_str)
        .filter(|name| !name.is_empty())
        .map(str::to_owned);
    if let Some(name) = named {
        map.insert("name".to_owned(), Value::String(name));
    }
    let ruling = match policy {
        Some(policy) => policy.rule(&map),
        None => Ruling::Proceed,
    };
    match ruling {
        Ruling::Proceed => permit(
            map,
            Reason::Evaluated {
                response,
                finding: None,
            },
        ),
        Ruling::Refuse(finding) => Answered::denied(Reason::Evaluated {
            response,
            finding: Some(finding),
        }),
        Ruling::Notify(finding) => {
            let stated = match serde_json::to_value(&finding) {
                Ok(stated) => stated,
                Err(e) => return Answered::denied(Reason::Unread(Unread::Json(e.to_string()))),
            };
            match map.get_mut("facts") {
                None => {
                    let mut facts = Map::new();
                    facts.insert("registration".to_owned(), stated);
                    map.insert("facts".to_owned(), Value::Object(facts));
                }
                Some(Value::Object(facts)) => {
                    facts.insert("registration".to_owned(), stated);
                }
                Some(_) => return Answered::denied(Reason::Unread(Unread::Facts)),
            }
            permit(
                map,
                Reason::Evaluated {
                    response,
                    finding: Some(finding),
                },
            )
        }
    }
}

/// The decision on a resolution: `Permit` with the resolved document as `trust_metadata`. A
/// port error and an answer without a JSON document give `Deny` (design §10.4).
pub(crate) fn resolved(result: Result<ResolveResponse, PdpError>) -> Answered {
    let response = match result {
        Ok(response) => response,
        Err(error) => return Answered::denied(Reason::Failed(error)),
    };
    let document = match serde_json::from_slice::<Value>(&response.metadata) {
        Ok(document) => document,
        Err(_) => return Answered::denied(Reason::Unread(Unread::Document)),
    };
    let mut map = Map::new();
    map.insert("trust_metadata".to_owned(), document);
    permit(map, Reason::Resolved(response))
}
