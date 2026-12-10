//! nym_auth's non-disclosure rule on `main`'s path (nym_auth rulebook, "Non-disclosure"), as
//! siros-mdoc's `NonDisclosure` states it and applies it on the core path:
//! - an `mso_mdoc` query that asks for `bsc` or `psc` of `eu.nym_auth.v1` makes the request
//!   invalid;
//! - an `mso_mdoc` query whose `doctype_value` is a nym_auth attestation's matches no credential.

use serde_json::Value;
use siros_mdoc::NonDisclosure;

/// The Credential Format Identifier of ISO mdoc (OpenID4VP 1.0 B.2).
const MSO_MDOC: &str = "mso_mdoc";

/// An `mso_mdoc` query's claim that asks for a data element no presentation discloses.
#[derive(Debug, thiserror::Error)]
#[error(
    "mso_mdoc query {query:?}: a claim asks for {element} of eu.nym_auth.v1, which no \
     presentation discloses (nym_auth rulebook, Non-disclosure)"
)]
pub(crate) struct Undisclosable {
    /// The query's id, when it names one.
    query: Option<String>,
    /// The data element.
    element: &'static str,
}

/// The Credential Queries of the `mso_mdoc` format.
fn mdoc_queries(dcql: Option<&Value>) -> impl Iterator<Item = &Value> {
    dcql.and_then(|query| query.get("credentials"))
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|query| query.get("format").and_then(Value::as_str) == Some(MSO_MDOC))
}

/// The first claim of an `mso_mdoc` query that asks for `bsc` or `psc`: a claims path of the
/// name space and the data element (OpenID4VP 1.0 §7.2).
pub(crate) fn undisclosable(dcql: Option<&Value>) -> Option<Undisclosable> {
    mdoc_queries(dcql).find_map(|query| {
        let element = query
            .get("claims")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .find_map(|claim| {
                let path = claim.get("path")?.as_array()?;
                let [namespace, element] = path.as_slice() else {
                    return None;
                };
                NonDisclosure::undisclosable(namespace.as_str()?, element.as_str()?)
            })?;
        Some(Undisclosable {
            query: query.get("id").and_then(Value::as_str).map(str::to_owned),
            element,
        })
    })
}

/// The ids of the `mso_mdoc` queries whose `doctype_value` (B.2.3) names a nym_auth
/// attestation: no credential matches them.
pub(crate) fn hidden(dcql: Option<&Value>) -> Vec<&str> {
    mdoc_queries(dcql)
        .filter(|query| {
            query
                .get("meta")
                .and_then(|meta| meta.get("doctype_value"))
                .and_then(Value::as_str)
                .is_some_and(NonDisclosure::hides)
        })
        .filter_map(|query| query.get("id").and_then(Value::as_str))
        .collect()
}
