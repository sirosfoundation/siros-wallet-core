//! Runs the request vectors in `tests/vectors/request/` (format in its README): each case is
//! one rule of the nym_auth catalogue 0.5, or a query that follows them all.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

#[path = "support/vectors.rs"]
mod vectors;

use serde_json::{json, Value};
use siros_zkp_catalogues::catalogue::{CatalogueRule, Catalogued, NymAuthQuery};
use siros_zkp_catalogues::pattern::grammar::{Query, Read};
use siros_zkp_catalogues::rulebook::NymAuthRulebook;
use siros_zkp_catalogues::testing::read_query;
use siros_zkp_req::{RequestReview, ZkpFormats, ZkpReqQuery};

fn rule_json(rule: CatalogueRule) -> Value {
    let mut out = json!({"error": rule.code()});
    match rule {
        CatalogueRule::FunctionUnknown { item }
        | CatalogueRule::ParamUnknown { item }
        | CatalogueRule::PseudonymReturnMissing { item }
        | CatalogueRule::ConfigInvalid { item, .. }
        | CatalogueRule::VerInvalid { item, .. }
        | CatalogueRule::PrfInvalid { item, .. }
        | CatalogueRule::PrfUndefined { item, .. }
        | CatalogueRule::VerifierContextInvalid { item, .. }
        | CatalogueRule::RangeSyntax { item, .. }
        | CatalogueRule::RangeInverted { item } => out["item"] = item.value().into(),
        CatalogueRule::PseudonymRepeated { option }
        | CatalogueRule::AgeCheckRepeated { option } => {
            out["option"] = option.map(|option| option.value()).into();
        }
        CatalogueRule::SchemaIdInvalid(_) | CatalogueRule::HolderBindingWaived => {}
    }
    out
}

fn verdict(name: &str, vector: &Value) -> Value {
    let parsed = match read_query(&vector["query"], ZkpReqQuery::parse) {
        Err(refusal) => return RequestReview::dcql(&refusal).to_json(),
        Ok(Err(rule)) => return json!({"error": rule.code()}),
        Ok(Ok(parsed)) => parsed,
    };
    if let Err(rule) = ZkpFormats::from_client_metadata(&vector["client_metadata"]) {
        return json!({"error": rule.code()});
    }
    let native = NymAuthQuery::from_query(parsed.clone())
        .map(|query| matches!(query, Catalogued::NymAuth(_)));
    let configured =
        Query::<NymAuthRulebook>::read(parsed).map(|query| matches!(query, Read::Query(_)));
    assert_eq!(native, configured, "{name}");
    match native {
        Ok(applies) => json!({"valid": {"catalogue": applies}}),
        Err(rule) => rule_json(rule),
    }
}

#[test]
fn request_vectors() {
    for (name, vector) in vectors::cases("tests/vectors/request") {
        assert_eq!(verdict(&name, &vector), vector["expect"], "{name}");
    }
}
