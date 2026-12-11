//! What the tests share: the document the wallet writes from a metadata text, the matcher's
//! profile of TS12's settings, a signed request of TS12 entries, the test app's context.

#![allow(dead_code, reason = "each test binary uses a part")]

use siros_i18n::Context;
use siros_openid4vp::ids::{CredentialId, DocumentKey, FormatId, LocaleTag};
use siros_openid4vp::json::Node;
use siros_openid4vp::plugins::{Binding, Bound, Carriage, NoCandidate, Profile, ViewTypes};
use siros_openid4vp::request::Request;
use siros_openid4vp::rows::{Choice, Env};
use siros_openid4vp::wallet::{Credential, Document, Facts, Holder};
use siros_openid4vp::wallet_metadata::Placement;
use siros_paso::scheme::SchemeProfile;
use siros_syntax::{AllOf, Keyed, checked};
use siros_testkit::fixtures::{request_of, signed, signed_data, unsigned};
use siros_testkit::render::Language;
use siros_testkit::verifier;
use siros_ts12::{AttestationType, ComposeError, DOCUMENT, SCHEME, Served, compose};

/// CS-12 §7.2's `sca-iban` type metadata.
pub const CS12_IBAN: &str = include_str!("../data/cs12-sca-iban.json");
/// CS-12 §7.2's `sca-user` type metadata.
pub const CS12_USER: &str = include_str!("../data/cs12-sca-user.json");
/// WE BUILD's test bed's `sca-iban` configuration (nxd-wallet-conformance-backend 179507e).
pub const TESTBED_IBAN: &str = include_str!("../data/testbed-sca-iban.json");
/// An account attestation's type metadata for TS12 §4.3.3's and §4.3.4's types, in TS12 §3.3's
/// form.
pub const SCA_ACCOUNT: &str = include_str!("../data/sca-account.json");

/// CS-12 §7.1 item 2's three base types.
pub const BASE_TYPES: [AttestationType; 3] = [
    checked!(
        AttestationType,
        "https://webuildconsortium.eu/sca/sca-iban/1.0"
    ),
    checked!(
        AttestationType,
        "https://webuildconsortium.eu/sca/sca-user/1.0"
    ),
    checked!(
        AttestationType,
        "https://webuildconsortium.eu/sca/sca-card-dpc/1.0"
    ),
];

/// The matcher's profile: siros-paso's engine under TS12's settings.
pub fn profile() -> SchemeProfile {
    SchemeProfile::new(SCHEME)
}

/// The document the wallet writes for a metadata text, its credential's types its `vct` and the
/// type it `extends`; `None` for a credential that is no SCA attestation of a base type.
pub fn composed(own: &str) -> Result<Option<Vec<u8>>, ComposeError> {
    let metadata = Node::parse(own).expect("the metadata");
    let types: Vec<&str> = ["vct", "extends"]
        .iter()
        .filter_map(|member| metadata.get(member).and_then(Node::as_str))
        .collect();
    let configured = AllOf::new(BASE_TYPES.to_vec()).expect("three types");
    compose(
        &metadata,
        &types,
        Served::Types(&configured),
        &Keyed::empty(),
    )
    .map(|composed| composed.map(|composed| composed.content().as_bytes().to_vec()))
}

/// The document the wallet writes for a metadata text.
pub fn document(own: &str) -> Vec<u8> {
    composed(own)
        .expect("the document")
        .expect("an SCA attestation of a base type")
}

/// A credential the wallet registered with a `ts12` document, or without one.
pub fn credential(document: Option<&[u8]>) -> Credential<'_> {
    Credential::new(
        CredentialId::parse("card").expect("id"),
        FormatId::parse("dc+sd-jwt").expect("format"),
        br#"{"answers":["q"],"alg":"A"}"#,
        document
            .map(|content| Document {
                key: DocumentKey::parse(DOCUMENT).expect("the key"),
                content,
            })
            .into_iter()
            .collect(),
        Facts::new(Holder::Bound, Vec::new()).expect("facts"),
    )
    .expect("credential")
}

/// The wallet's configuration: a priority list.
pub fn env(locales: &[&str]) -> Env {
    Env::new(
        locales
            .iter()
            .map(|tag| LocaleTag::parse(tag).expect("tag"))
            .collect(),
        Vec::new(),
        Choice::First,
    )
    .expect("env")
}

/// The test app's context in the language of `env`'s first tag the app speaks, English when it
/// speaks none, its amounts worded as written: a wallet's choice (View §3 MAY).
pub fn context(env: &Env) -> &'static Context<'static> {
    Language::of(env)
        .amounts_written()
        .expect("the test app's context")
}

/// A DC API request's parameters holding one query `sca` and these decoded entries.
pub fn parameters(entries: &[&str], query_extra: &str) -> String {
    let encoded: Vec<String> = entries
        .iter()
        .map(|entry| format!("\"{}\"", verifier::encode(entry).expect("entry")))
        .collect();
    format!(
        r#"{{"response_type":"vp_token","response_mode":"dc_api","nonce":"n-0S6_WzA2Mj","dcql_query":{{"credentials":[{{"id":"sca","format":"dc+sd-jwt"{query_extra}}}]}},"transaction_data":[{}],"expected_origins":["https://verifier.example"]}}"#,
        encoded.join(",")
    )
}

/// `run` over the signed DC API request of `parameters`.
pub fn with_signed<T>(parameters: &str, run: impl FnOnce(&Request<'_>) -> T) -> T {
    let data = signed_data(parameters).expect("the signature");
    let received = signed(&data).expect("the arrival");
    run(&request_of(&received).expect("the request"))
}

/// `run` over the unsigned DC API request of `parameters`.
pub fn with_unsigned<T>(parameters: &str, run: impl FnOnce(&Request<'_>) -> T) -> T {
    let received = unsigned(parameters).expect("the arrival");
    run(&request_of(&received).expect("the request"))
}

/// The request's entries bound for a credential, its presentation carrying a profile's claims or
/// not, in a context.
pub fn bound_in(
    request: &Request<'_>,
    credential: &Credential<'_>,
    env: &Env,
    context: &Context,
    carriage: Carriage,
) -> Result<Bound, NoCandidate> {
    let entries: Vec<_> = request.indexed_entries().map(|(index, _)| index).collect();
    profile().bind(
        Binding {
            request,
            query: request.queries().first().expect("a query"),
            credential,
            entries: &entries,
            placement: Some(Placement::Claims),
            additions: &ViewTypes::new(Vec::new()),
            carriage,
        },
        env,
        context,
    )
}

/// An entry bound for the credential holding the document the wallet writes for the metadata, in
/// the test app's [`context`].
pub fn bound_entry(own: &str, entry: &str, locales: &[&str]) -> Result<Bound, NoCandidate> {
    let env = env(locales);
    let document = document(own);
    with_signed(&parameters(&[entry], ""), |request| {
        bound_in(
            request,
            &credential(Some(&document)),
            &env,
            context(&env),
            Carriage::Carried,
        )
    })
}
