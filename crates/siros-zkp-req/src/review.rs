//! A request read in one step: a `zkp_req` Credential Query and the Verifier's `client_metadata`.
//!
//! [`read_request`] reads a query that the core's DCQL reader read. The `zkp_req` format plug-in
//! of the core's flows calls it, and the planner and the presenter take the parsed query it
//! answers. [`review_request`] runs the same reading for a caller that holds no Rust types, such
//! as a JavaScript host. It answers what a matcher asks before it holds a credential: does the
//! request follow the rules, and which options does it offer?
//!
//! A review names the first rule the request breaks, because the Verifier is told which one
//! (Section 5). The rules run in the order they are written:
//! 1. DCQL's (OpenID4VP 1.0, Section 6), which the core's DCQL reader applies;
//! 2. `zkp_req`'s over the query (Sections 1.1, 2 and 2.1);
//! 3. the Verifier's lists (Section 1.2).

use serde_json::value::RawValue;
use serde_json::{json, Value};
use siros_explain::Explain;
use siros_openid4vp::json::Node;
use siros_openid4vp::refusal::Refusal;
use siros_openid4vp::request::{DcqlRule, Query};

use crate::formats::ZkpFormats;
use crate::json::Json;
use crate::outcome::RequestRule;
use crate::query::{ReqSets, ZkpReqQuery};

/// Where a rule applies (Sections 2 and 2.1).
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
        /// `_req_sets` offers one option, which holds every item.
        options: Vec<Vec<usize>>,
        /// Whether the query has `_req_sets`.
        req_sets: bool,
    },
    /// The request breaks a rule: the first one, in the order of the rules.
    Refused {
        /// The rule's code, which the vectors in `tests/vectors/request/` share.
        code: &'static str,
        /// Where the rule applies.
        at: RulePosition,
    },
}

impl RequestReview {
    /// The review of a Credential Query that breaks a rule of the core's DCQL reader (OpenID4VP
    /// 1.0, Section 6). The rule of the query's `id` has the code `query_id_empty`. Every other
    /// rule of the reader has the code `dcql_malformed`.
    #[must_use]
    pub fn dcql(refusal: &Refusal) -> Self {
        let code = if refusal.rule().id() == DcqlRule::QueryId.id() {
            "query_id_empty"
        } else {
            "dcql_malformed"
        };
        Self::Refused {
            code,
            at: RulePosition::Query,
        }
    }

    /// The review of a request that breaks `rule`: its code, at the position it names.
    #[must_use]
    pub fn rule(rule: &RequestRule) -> Self {
        Self::Refused {
            code: rule.code(),
            at: position(rule),
        }
    }

    /// The review of a request whose query reads as `query`: its options.
    fn valid(query: &ZkpReqQuery) -> Self {
        Self::Valid {
            options: query
                .options()
                .iter()
                .map(|option| option.items().iter().map(|item| item.value()).collect())
                .collect(),
            req_sets: query.req_sets() == ReqSets::Present,
        }
    }

    /// The review as JSON: `{"valid": {"options", "req_sets"}}`, or `{"error", "item"?,
    /// "option"?}`. The request vectors state their expectations in this shape.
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

/// Reads the Credential Query `query`, which the core's DCQL reader read, and `supported`, the
/// Verifier's `vp_formats_supported` member for `zkp_req`. The core's flows hand a format both.
///
/// # Errors
///
/// [`RequestRule`]: the first rule of `zkp_req` the request breaks. [`ZkpReqQuery::parse`]
/// reads the query first, then [`ZkpFormats::from_client_metadata`]'s rules read `supported`.
pub fn read_request(
    query: &Query<'_>,
    supported: Option<&Node<'_>>,
) -> Result<(ZkpReqQuery, ZkpFormats), RequestRule> {
    read(query, supported)
}

/// Reviews the Credential Query `query` and the Verifier's `client_metadata`, both parsed JSON.
///
/// The core's DCQL reader reads `query` as the one query of a `dcql_query`. [`read_request`]
/// then reads the request. `null` stands for an absent input: a `null` query breaks DCQL's rules,
/// and `null` metadata breaks Section 1.2.
#[must_use]
pub fn review_request(query: &Value, client_metadata: &Value) -> RequestReview {
    // serde_json refuses text that nests deeper than its limit, which the core's reader refuses
    // too.
    let dcql = match RawValue::from_string(json!({ "credentials": [query] }).to_string()) {
        Ok(dcql) => dcql,
        Err(error) => return RequestReview::dcql(&Refusal::new(DcqlRule::NotObject(error.into()))),
    };
    let queries = match Query::read_all(&dcql) {
        Ok(queries) => queries,
        Err(refusal) => return RequestReview::dcql(&refusal),
    };
    let Some(query) = queries.first() else {
        return RequestReview::dcql(&Refusal::new(DcqlRule::Credentials));
    };
    match read(query, ZkpFormats::entry_of(client_metadata)) {
        Ok((parsed, _formats)) => RequestReview::valid(&parsed),
        Err(rule) => RequestReview::rule(&rule),
    }
}

/// The reading of [`read_request`], over the core's JSON or over `client_metadata`'s.
fn read<J: Json>(
    query: &Query<'_>,
    supported: Option<&J>,
) -> Result<(ZkpReqQuery, ZkpFormats), RequestRule> {
    let parsed = ZkpReqQuery::parse(query)?;
    let formats = ZkpFormats::of_entry(supported)?;
    Ok((parsed, formats))
}

/// The position `rule` names.
fn position(rule: &RequestRule) -> RulePosition {
    match rule {
        RequestRule::ItemNotObject { item }
        | RequestRule::ItemMemberUnknown { item }
        | RequestRule::FnIdInvalid { item, .. }
        | RequestRule::ParamsNotObject { item }
        | RequestRule::ReturnInvalid { item, .. }
        | RequestRule::ReturnRepeated { item } => RulePosition::Item(item.value()),
        RequestRule::OptionInvalid { option, .. } => RulePosition::Option(option.value()),
        RequestRule::QueryNotObject
        | RequestRule::ClaimsInvalid(_)
        | RequestRule::MetaInvalid(_)
        | RequestRule::FormatNotZkpReq
        | RequestRule::ClaimsPresent
        | RequestRule::SourceFormatInvalid(_)
        | RequestRule::TypeValueInvalid(_)
        | RequestRule::ReqInvalid(_)
        | RequestRule::ReqSetsInvalid(_)
        | RequestRule::FormatsMissing(_)
        | RequestRule::ProofBackendValuesInvalid(_)
        | RequestRule::SystemIdValuesInvalid(_) => RulePosition::Query,
    }
}
