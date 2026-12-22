// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
//! Reviewing a request as one step: the whole reading of a Credential Query and the Verifier's
//! `client_metadata`, flattened to a code and a position.
//!
//! The typed path is [`ZkpReqQuery::parse`] and [`ZkpFormats::from_client_metadata`], and Rust
//! callers keep using it: the parsed query is what the planner and the presenter need. This
//! module is for the callers that cannot hold those types — a JavaScript host across the wasm
//! boundary, a harness comparing verdicts — and for the one question a matcher asks before it
//! holds anything: is this request well-formed, and which combinations does it offer?
//!
//! The order of the steps is the order the rules are written in, because the answer names the
//! FIRST rule the request breaks and the Verifier is told which one (Section 5): DCQL's own
//! rules (OpenID4VP 1.0, Section 6), then `zkp_req`'s (Sections 1.1, 2, 2.1), then the
//! Verifier's lists (Section 1.2).

use serde_json::{json, Value};
use siros_dcql::CredentialQuery;

use crate::formats::ZkpFormats;
use crate::outcome::RequestRule;
use crate::query::{ReqSets, ZkpReqQuery};

/// Where a rule applies, for the rules that have a position (Sections 2, 2.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RulePosition {
    /// The query as a whole.
    Query,
    /// The `_req` item at this index.
    Item(usize),
    /// The `_req_sets` option at this index.
    Option(usize),
}

/// What a review answers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RequestReview {
    /// The request follows every rule of the protocol layer.
    Valid {
        /// Each option's `_req` indexes, in the Verifier's order of preference. A query without
        /// `_req_sets` offers one option holding every item.
        options: Vec<Vec<usize>>,
        /// Whether the query carried `_req_sets`.
        req_sets: bool,
    },
    /// The first rule the request breaks.
    Refused {
        /// The code the Wallet sends the Verifier (Section 5).
        code: &'static str,
        /// Where the rule applies.
        at: RulePosition,
    },
}

impl RequestReview {
    /// The review as the JSON a non-Rust caller reads: `{"valid": {"options", "req_sets"}}`, or
    /// `{"error", "item"?, "option"?}`. It is the shape the request vectors are written in.
    #[must_use]
    pub fn to_json(&self) -> Value {
        match self {
            Self::Valid { options, req_sets } => {
                json!({"valid": {"options": options, "req_sets": req_sets}})
            }
            Self::Refused { code, at } => match at {
                RulePosition::Query => json!({"error": code}),
                RulePosition::Item(item) => json!({"error": code, "item": item}),
                RulePosition::Option(option) => json!({"error": code, "option": option}),
            },
        }
    }
}

/// Reviews `query` against the protocol layer's rules, with the Verifier's `client_metadata`.
///
/// Both are the parsed JSON. Text that is no JSON reads as [`Value::Null`], which a caller
/// passes through: a query that is no object breaks DCQL's rules, and absent metadata breaks
/// Section 1.2, and both answers say so.
#[must_use]
pub fn review_request(query: &Value, client_metadata: &Value) -> RequestReview {
    let query = match CredentialQuery::parse(query) {
        Ok(query) => query,
        Err(error) => return refused(error.code(), RulePosition::Query),
    };
    let parsed = match ZkpReqQuery::parse(&query) {
        Ok(parsed) => parsed,
        Err(rule) => return refused(rule.code(), position_of(&rule)),
    };
    if let Err(rule) = ZkpFormats::from_client_metadata(client_metadata) {
        return refused(rule.code(), position_of(&rule));
    }
    RequestReview::Valid {
        options: parsed
            .options()
            .iter()
            .map(|option| option.items().iter().map(|item| item.value()).collect())
            .collect(),
        req_sets: parsed.req_sets() == ReqSets::Present,
    }
}

fn refused(code: &'static str, at: RulePosition) -> RequestReview {
    RequestReview::Refused { code, at }
}

/// The position the rule names, when it names one.
fn position_of(rule: &RequestRule) -> RulePosition {
    match rule {
        RequestRule::ItemNotObject { item }
        | RequestRule::ItemMemberUnknown { item }
        | RequestRule::FnIdInvalid { item, .. }
        | RequestRule::ParamsNotObject { item }
        | RequestRule::ReturnInvalid { item, .. }
        | RequestRule::ReturnRepeated { item } => RulePosition::Item(item.value()),
        RequestRule::OptionInvalid { option, .. } => RulePosition::Option(option.value()),
        _ => RulePosition::Query,
    }
}
