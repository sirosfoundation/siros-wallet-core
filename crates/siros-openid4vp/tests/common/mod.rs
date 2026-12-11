//! What the tests share: requests over the DC API, the test plug-ins' registry, credentials of
//! the test format, the wallet's configuration.

#![allow(dead_code)]

use siros_explain::Explain;
use siros_i18n::ResolveError;
use siros_openid4vp::claims::kit::ClaimsFormat;
use siros_openid4vp::claims::{Claim, ClaimPath, Step};
use siros_openid4vp::ids::{CredentialId, CredentialType, FormatId, FormatName, LocaleTag};
use siros_openid4vp::json::Node;
use siros_openid4vp::plugins::{Clause, Fault, Member};
use siros_openid4vp::request::{QuerySet, Request};
use siros_openid4vp::rows::{Choice, Env};
use siros_openid4vp::wallet::{Credential, Facts, Holder};
use siros_testkit::rules::TestRule;

/// The Origin the model's requests carry.
pub const ORIGIN: &str = "https://verifier.example";

#[allow(
    unused_imports,
    reason = "a test binary that reads no request includes the module too"
)]
pub use siros_testkit::fixtures::{Held, request_of, test_registry, unsigned};

/// The request's alternatives: one alternative of each group joined, in odometer order over the
/// groups, the last group fastest.
pub fn alternatives(request: &Request<'_>) -> Vec<QuerySet> {
    request
        .groups()
        .iter()
        .fold(vec![QuerySet::empty()], |prefixes, group| {
            prefixes
                .iter()
                .flat_map(|prefix| {
                    group
                        .alternatives()
                        .iter()
                        .map(move |alternative| prefix.union(*alternative))
                })
                .collect()
        })
}

/// Request parameters: `dc_api`, the model's nonce, the DCQL query, then `extra` members.
pub fn parameters(dcql: &str, extra: &str) -> String {
    let extra = if extra.is_empty() {
        String::new()
    } else {
        format!(",{extra}")
    };
    format!(
        r#"{{"response_type":"vp_token","response_mode":"dc_api","nonce":"n-0S6_WzA2Mj","dcql_query":{dcql}{extra}}}"#
    )
}

/// One `test` query per id, without options.
pub fn test_queries(ids: &[&str]) -> String {
    let queries: Vec<String> = ids
        .iter()
        .map(|id| format!(r#"{{"id":"{id}","format":"test"}}"#))
        .collect();
    format!(r#"{{"credentials":[{}]}}"#, queries.join(","))
}

/// The wallet's configuration with one locale.
pub fn env(locale: &'static str) -> Env {
    Env::new(
        vec![LocaleTag::parse(locale).expect("tag")],
        Vec::new(),
        Choice::First,
    )
    .expect("env")
}

/// A credential of the test format holding `view`.
pub fn viewed(view: &str) -> Credential<'_> {
    Credential::new(
        CredentialId::parse("c").expect("id"),
        FormatId::parse("test").expect("format"),
        view.as_bytes(),
        Vec::new(),
        Facts::new(Holder::Bound, Vec::new()).expect("facts"),
    )
    .expect("credential")
}

/// The `ResolveError` among an error's sources: the text the wallet's context words none of.
pub fn unworded<'e>(error: &'e (dyn std::error::Error + 'static)) -> Option<&'e ResolveError> {
    among(error)
}

/// The first error of type `T` among an error and its sources.
pub fn among<'e, T: std::error::Error + 'static>(
    error: &'e (dyn std::error::Error + 'static),
) -> Option<&'e T> {
    let mut source = Some(error);
    while let Some(cause) = source {
        if let Some(found) = cause.downcast_ref::<T>() {
            return Some(found);
        }
        source = cause.source();
    }
    None
}

/// base64url without padding over a JSON text, as a Verifier writes an entry.
pub fn entry(json: &str) -> String {
    siros_testkit::verifier::encode(json).expect("entry")
}

/// PaSO Core Annex A.5's DCQL query.
pub const PASO_A5: &str = r#"{"credentials": [
    {"id": "sca_card", "format": "dc+sd-jwt", "meta": {"vct_values": ["https://bank.example/sca/card"]}},
    {"id": "sca_account", "format": "dc+sd-jwt", "meta": {"vct_values": ["https://bank.example/sca/account"]}},
    {"id": "pid", "format": "dc+sd-jwt", "meta": {"vct_values": ["https://credentials.example/pid"]},
     "claims": [{"path": ["given_name"]}, {"path": ["family_name"]}]}],
  "credential_sets": [{"options": [["sca_card", "pid"], ["sca_card"], ["sca_account", "pid"], ["sca_account"]]}]}"#;

/// A claims format matching `meta.<member>` against the view's `type` (SD-JWT VC's
/// `vct_values`, mdoc's `doctype_value`), labels under `label`, logos under `logo.uri`; a
/// claim `[namespace, element]` without values names a device-signed element the transaction
/// writes.
pub struct ClaimsTest {
    /// The `meta` member.
    pub member: &'static str,
    /// The claim display member holding the label.
    pub label: &'static str,
}

impl ClaimsFormat for ClaimsTest {
    fn id(&self) -> FormatName {
        siros_syntax::checked!(FormatName, "x")
    }
    fn label_key(&self) -> &'static str {
        self.label
    }
    fn vp_formats_clause(&self) -> Clause {
        Clause::cited("OpenID4VP B.3 vp_formats_supported")
    }
    fn is_algorithm(&self, value: &Node<'_>) -> bool {
        value.as_str().is_some()
    }
    fn read_meta<'n, 'm>(
        &self,
        meta: Option<&'n Node<'m>>,
    ) -> Result<&'n Node<'m>, Box<dyn Explain>> {
        meta.filter(|meta| meta.get(self.member).is_some())
            .ok_or_else(|| {
                Box::new(TestRule::invalid_request(format!(
                    "meta.{} is absent",
                    self.member
                ))) as Box<dyn Explain>
            })
    }
    fn types<'n>(&self, view: &'n Node<'n>) -> Result<Vec<CredentialType<'n>>, Fault> {
        view.get("type")
            .and_then(Node::as_str)
            .and_then(|kind| CredentialType::parse(kind).ok())
            .map(|kind| vec![kind])
            .ok_or_else(|| siros_testkit::fault(siros_openid4vp::detail!("no type")))
    }
    fn meta_matches(&self, meta: &Node<'_>, types: &[CredentialType<'_>]) -> bool {
        let names = |value: &Node<'_>| {
            value
                .as_str()
                .is_some_and(|value| types.iter().any(|kind| *kind == *value))
        };
        match meta.get(self.member) {
            Some(Node::Array(values)) => values.iter().any(names),
            Some(value) => names(value),
            None => false,
        }
    }
    fn written(&self, claim: &Claim<'_>, provided: &[Member]) -> bool {
        match claim.path().steps() {
            [Step::Key(namespace), Step::Key(element)] if claim.values().is_none() => provided.iter().any(|member| {
                matches!(member, Member::Element { namespace: n, element: e } if n == namespace && e == element)
            }),
            _ => false,
        }
    }
    fn pointer_refusal(&self, _path: &ClaimPath<'_>) -> Option<Box<dyn Explain>> {
        None
    }
}
