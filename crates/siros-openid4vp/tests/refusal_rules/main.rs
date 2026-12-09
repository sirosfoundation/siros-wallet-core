//! The request rules: the request's structure, the core's C0-C8 and a format's rules, one
//! fixture each with its OpenID4VP §8.5 error code; DCQL's structure, B.3.3.1's algorithm list,
//! and member names given once at every parse.

#[path = "../common/mod.rs"]
mod common;
mod parsing;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use std::error::Error;

use siros_explain::Explain;
use siros_i18n::Context;
use siros_openid4vp::arrival::Unreadable;
use siros_openid4vp::envelope::Envelope;
use siros_openid4vp::hash::HashesAlgRule;
use siros_openid4vp::host::{Authentication, AuthenticationNeed, ProfileHost};
use siros_openid4vp::ids::TransactionType;
use siros_openid4vp::json::JsonError;
use siros_openid4vp::matching::Accepted;
use siros_openid4vp::plugins::{
    Answered, Binding, Bound, Exclude, Fault, FetchedRecord, Member, Members, NoCandidate, Profile,
    Registry,
};
use siros_openid4vp::recourse::Failure;
use siros_openid4vp::refusal::{ErrorCode, Refusal, Refused};
use siros_openid4vp::request::{EntryIndex, Malformed, Request};
use siros_openid4vp::resolve::{Outcome, Prepared};
use siros_openid4vp::rows::{Env, HttpsUrl};
use siros_openid4vp::wallet::Wallet;
use siros_testkit::fixtures;
use siros_testkit::rules::{TestExclusion, TestRule};
use siros_testkit::verifier::ORIGINS;
use siros_testkit::{Binds, Published, TestFormat, TestHost, TestProfile};

use common::{entry, env, test_queries, test_registry};

/// base64url of a text as written, duplicate member names kept.
fn raw(text: &str) -> String {
    URL_SAFE_NO_PAD.encode(text)
}

/// A refusal by its stable identifiers: the rule, the innermost cause it names, and its code.
#[derive(Debug, PartialEq, Eq)]
struct Said {
    rule: &'static str,
    cause: &'static str,
    code: ErrorCode,
}

impl Said {
    fn of(error: &dyn Explain, code: ErrorCode) -> Self {
        Self {
            rule: error.id(),
            cause: innermost(error),
            code,
        }
    }
}

impl From<Refusal> for Said {
    fn from(refusal: Refusal) -> Self {
        Self::of(&refusal, refusal.code())
    }
}

/// The id of the last error among `error`'s sources that is of a type the tests name as a
/// cause, or its own.
fn innermost(error: &dyn Explain) -> &'static str {
    let mut id = error.id();
    let mut source = error.source();
    while let Some(cause) = source {
        if let Some(named) = named_cause(cause) {
            id = named.id();
        }
        source = cause.source();
    }
    id
}

/// The error as a cause the tests name: why an entry or a JSON text is malformed, or B.3.3.1's
/// rule on an algorithm list.
fn named_cause<'e>(error: &'e (dyn Error + 'static)) -> Option<&'e dyn Explain> {
    if let Some(json) = error.downcast_ref::<JsonError>() {
        Some(json)
    } else if let Some(malformed) = error.downcast_ref::<Malformed>() {
        Some(malformed)
    } else {
        error
            .downcast_ref::<HashesAlgRule>()
            .map(|rule| rule as &dyn Explain)
    }
}

/// Each refusal's rule.
fn rules(said: &[Said]) -> Vec<&'static str> {
    said.iter().map(|said| said.rule).collect()
}

/// The refusals of a request, unsigned or signed by the test Verifier: its envelope's, else its
/// parse's, else its acceptance's.
fn refusals(parameters: &str, signed: bool, registry: &Registry<TestHost>) -> Vec<Said> {
    let data = if signed {
        fixtures::signed_data(parameters).expect("signs")
    } else {
        parameters.to_owned()
    };
    // A U rule: its identifiers and its code.
    let unreadable = |cause: Unreadable| {
        let said = |code| Said::of(&cause, code);
        vec![said(
            Failure::Unreadable(cause.clone())
                .code()
                .expect("a U rule the parameters break has a code"),
        )]
    };
    let received = match if signed {
        fixtures::signed(&data)
    } else {
        fixtures::unsigned(&data)
    } {
        Ok(received) => received,
        Err(siros_testkit::fixtures::FixtureError::Unreadable(cause)) => return unreadable(cause),
        Err(other) => panic!("the fixture: {other}"),
    };
    let envelope = match Envelope::parse(
        &received,
        siros_testkit::fixtures::routing().expect("the routing registry"),
    ) {
        Ok(envelope) => envelope,
        Err(cause) => return unreadable(cause),
    };
    let refused = match Request::parse(&envelope) {
        Err(refused) => Some(refused),
        Ok(request) => Accepted::new(&request, registry).err(),
    };
    refused.map_or_else(Vec::new, |refused: Refused| {
        refused
            .into_refusals()
            .into_iter()
            .map(Said::from)
            .collect()
    })
}

fn request(mode: &str, metadata: &str, entries: &[String], extra: &str) -> String {
    let data = if entries.is_empty() {
        String::new()
    } else {
        format!(
            r#","transaction_data":[{}]"#,
            entries
                .iter()
                .map(|e| format!("\"{e}\""))
                .collect::<Vec<_>>()
                .join(",")
        )
    };
    format!(
        r#"{{"response_type":"vp_token","response_mode":"{mode}","nonce":"n-0S6_WzA2Mj","client_metadata":{metadata},"dcql_query":{}{data}{extra}}}"#,
        test_queries(&["q", "r"])
    )
}

/// t1 and t2 handled by two profiles.
fn two_profiles() -> Registry<TestHost> {
    let mut builder = Registry::<TestHost>::builder();
    siros_testkit::fixtures::openid4vp(&mut builder);
    builder.format(TestFormat::new().expect("format"));
    let first = builder.profile(TestProfile::new(Binds::First));
    let second = builder.profile(TestProfile::new(Binds::First));
    builder.exact(TransactionType::parse("t1").expect("type"), first);
    builder.exact(TransactionType::parse("t2").expect("type"), second);
    builder.build().expect("registry")
}

/// A profile refusing once, with the number of entries it judged.
#[derive(Clone)]
struct Counts;

impl Profile for Counts {
    type Finding = ();

    fn refusals(&self, _: &Request<'_>, entries: &[EntryIndex]) -> Vec<Refusal> {
        vec![Refusal::new(TestRule::invalid_transaction_data(format!(
            "{} entries",
            entries.len()
        )))]
    }
    fn members(
        &self,
        _placement: siros_openid4vp::wallet_metadata::Placement,
    ) -> Option<&[Member]> {
        None
    }
    fn bind(&self, _: Binding<'_>, _: &Env, _: &Context) -> Result<Bound, NoCandidate> {
        Err(Exclude::new(TestExclusion::new("binds nothing")).into())
    }
}

impl<H> ProfileHost<H> for Counts {
    fn wanted(&self, _: Answered<'_>, _: &H) -> Result<Vec<HttpsUrl>, Fault> {
        Ok(Vec::new())
    }

    fn informed(&self, _: &[&()]) -> Self {
        Self
    }

    fn authentication(&self, _: Answered<'_>) -> Result<AuthenticationNeed, Fault> {
        Ok(AuthenticationNeed::Presence)
    }

    fn revalidate(&self, _: FetchedRecord<'_>, _: &H) -> Result<Option<()>, Fault> {
        Ok(None)
    }

    fn respond(&self, _: Answered<'_>, _: &H, _: &Authentication) -> Result<Members, Fault> {
        Ok(Members::none())
    }
}

#[test]
fn a_profile_judges_all_its_entries_at_once() {
    let mut builder = Registry::<TestHost>::builder();
    siros_testkit::fixtures::openid4vp(&mut builder);
    builder.format(TestFormat::new().expect("format"));
    let profile = builder.profile(Counts);
    builder.exact(TransactionType::parse("t1").expect("type"), profile);
    let registry = builder.build().expect("registry");
    let named = entry(r#"{"type": "t1", "credential_ids": ["q"]}"#);
    let text = request("dc_api", "{}", &[named.clone(), named], "");
    let received = fixtures::unsigned(&text).expect("received");
    let request = fixtures::request_of(&received).expect("request");
    let refused = Accepted::new(&request, &registry)
        .map(drop)
        .expect_err("the profile refuses");
    assert_eq!(refused.texts().collect::<Vec<_>>(), ["2 entries"]);
}

#[test]
fn each_core_rule_refuses_with_its_error_code() {
    let registry = two_profiles();
    let named =
        |kind: &str, ids: &str| entry(&format!(r#"{{"type": "{kind}", "credential_ids": {ids}}}"#));
    let unsigned = request("dc_api", "{}", &[], "");
    let cases: [(&str, String, bool, ErrorCode, &str); 15] = [
        (
            "dcql_query",
            r#"{"response_type":"vp_token","response_mode":"dc_api","nonce":"n-0S6_WzA2Mj"}"#
                .to_owned(),
            false,
            ErrorCode::INVALID_REQUEST,
            "err.openid4vp.structure.dcql_absent",
        ),
        (
            "transaction_data",
            request("dc_api", "{}", &[], r#","transaction_data":[]"#),
            false,
            ErrorCode::INVALID_REQUEST,
            "err.openid4vp.structure.transaction_data",
        ),
        (
            "expected_origins",
            request("dc_api", "{}", &[], r#","expected_origins":5"#),
            true,
            ErrorCode::INVALID_REQUEST,
            "err.openid4vp.structure.expected_origins",
        ),
        (
            "nonce",
            unsigned.replace(r#""nonce":"n-0S6_WzA2Mj""#, r#""nonce":5"#),
            false,
            ErrorCode::INVALID_REQUEST,
            "err.openid4vp.structure.nonce",
        ),
        (
            "a format's rules",
            unsigned.replace(
                r#"{"id":"q","format":"test"}"#,
                r#"{"id":"q","format":"test","options":5}"#,
            ),
            false,
            ErrorCode::INVALID_REQUEST,
            "err.testkit.format.options",
        ),
        (
            "C0",
            request("dc_api", "{}", &["e30=".to_owned()], ""),
            false,
            ErrorCode::INVALID_TRANSACTION_DATA,
            "err.openid4vp.rules.c0",
        ),
        (
            "C1",
            request("dc_api", "{}", &[named("t9", r#"["q"]"#)], ""),
            false,
            ErrorCode::INVALID_TRANSACTION_DATA,
            "err.openid4vp.rules.c1",
        ),
        (
            "C2",
            request("dc_api", "{}", &[named("t1", r#"["q", "qX"]"#)], ""),
            false,
            ErrorCode::INVALID_TRANSACTION_DATA,
            "err.openid4vp.rules.c2",
        ),
        (
            "C3",
            request(
                "dc_api",
                "{}",
                &[named("t1", r#"["q"]"#), named("t1", r#"["r"]"#)],
                "",
            ),
            false,
            ErrorCode::INVALID_TRANSACTION_DATA,
            "err.openid4vp.rules.c3",
        ),
        (
            "C4",
            request(
                "dc_api",
                "{}",
                &[named("t1", r#"["q"]"#), named("t2", r#"["q"]"#)],
                "",
            ),
            false,
            ErrorCode::INVALID_TRANSACTION_DATA,
            "err.openid4vp.rules.c4",
        ),
        (
            "C5",
            request("direct_post", "{}", &[], ""),
            false,
            ErrorCode::INVALID_REQUEST,
            "err.openid4vp.routing.c5",
        ),
        (
            "C6",
            request("dc_api", "[]", &[], ""),
            false,
            ErrorCode::INVALID_REQUEST,
            "err.openid4vp.rules.c6",
        ),
        (
            "C6 jwks",
            request("dc_api", r#"{"jwks": []}"#, &[], ""),
            false,
            ErrorCode::INVALID_REQUEST,
            "err.openid4vp.rules.c6",
        ),
        (
            "C7",
            request("dc_api.jwt", "{}", &[], ""),
            false,
            ErrorCode::INVALID_REQUEST,
            "err.openid4vp.modes.c7_key",
        ),
        (
            "C8",
            request("dc_api", "{}", &[], ""),
            true,
            ErrorCode::INVALID_REQUEST,
            "err.openid4vp.rules.c8",
        ),
    ];
    for (name, parameters, is_signed, code, rule) in cases {
        let refused = refusals(&parameters, is_signed, &registry);
        let said: Vec<_> = refused.iter().map(|said| (said.rule, said.code)).collect();
        assert_eq!(said, [(rule, code)], "{name}");
    }
}

#[test]
fn malformed_entries_are_refused_by_c0() {
    let registry = test_registry(Binds::First, &["t1"]).expect("registry");
    let cases = [
        (
            raw(r#"{"type": "t1", "credential_ids": ["q"], "a": 1, "a": 2}"#),
            "err.openid4vp.json.duplicate_member",
        ),
        (raw("[1]"), "err.openid4vp.entry.not_object"),
        (raw(r#"{"a":"#), "err.openid4vp.json.syntax"),
        ("e30=".to_owned(), "err.openid4vp.entry.not_base64_url"),
        ("e30+".to_owned(), "err.openid4vp.entry.not_base64_url"),
        // No base64url text has a length of 1 modulo 4.
        ("e30aa".to_owned(), "err.openid4vp.entry.not_base64_url"),
        (
            raw(r#"{"type": 5, "credential_ids": ["q"]}"#),
            "err.openid4vp.entry.type",
        ),
        (
            raw(r#"{"type": "t1", "credential_ids": []}"#),
            "err.openid4vp.entry.credential_ids",
        ),
    ];
    // base64url's own characters, `-` and `_`, decode.
    let dashed = "eyJ0eXBlIjogInQxIiwgImNyZWRlbnRpYWxfaWRzIjogWyJxIl0sICJ4IjogIj_Dv8O-In0";
    assert_eq!(
        refusals(
            &request("dc_api", "{}", &[dashed.to_owned()], ""),
            false,
            &registry
        ),
        []
    );
    for (entry, cause) in cases {
        let refused = refusals(
            &request("dc_api", "{}", std::slice::from_ref(&entry), ""),
            false,
            &registry,
        );
        let said: Vec<_> = refused
            .iter()
            .map(|said| (said.rule, said.cause, said.code))
            .collect();
        assert_eq!(
            said,
            [(
                "err.openid4vp.rules.c0",
                cause,
                ErrorCode::INVALID_TRANSACTION_DATA
            )],
            "{entry}"
        );
    }
}

#[test]
fn response_mode_and_client_metadata_follow_annex_a_and_section_8_3() {
    let registry = test_registry(Binds::First, &["t1"]).expect("registry");
    let key = r#"{"kty": "EC", "crv": "P-256", "kid": "k", "x": "DxiH5Q4Yx3UrukE2lWCErq8N8bqC9CHLLrAwLz5BmE0", "y": "XtLM4-3h5o3HUH0MHVJV0kyq0iBlrBwlh8qEDMZ4-Pc", "alg": "ECDH-ES"}"#;
    let c7 = "err.openid4vp.modes.c7_key";
    let c7_enc = "err.openid4vp.modes.c7_enc";
    let cases: [(&str, String, &[&str]); 11] = [
        (
            "direct_post",
            "{}".to_owned(),
            &["err.openid4vp.routing.c5"],
        ),
        ("dc_api", "[]".to_owned(), &["err.openid4vp.rules.c6"]),
        (
            "dc_api",
            r#"{"vp_formats_supported": []}"#.to_owned(),
            &["err.openid4vp.rules.c6"],
        ),
        ("dc_api.jwt", "{}".to_owned(), &[c7]),
        (
            "dc_api.jwt",
            format!(
                r#"{{"jwks": {{"keys": [{}]}}}}"#,
                key.replace("\"EC\"", "\"RSA\"")
            ),
            &[c7],
        ),
        (
            "dc_api.jwt",
            format!(
                r#"{{"jwks": {{"keys": [{key}]}}, "encrypted_response_enc_values_supported": ["XC20P"]}}"#
            ),
            &[c7_enc],
        ),
        // The key rule (§8.3, HAIP §5; reading 25): no key it accepts (`alg` absent, a
        // coordinate of another length, a key wrap), and no `enc` it accepts.
        (
            "dc_api.jwt",
            format!(
                r#"{{"jwks": {{"keys": [{}]}}}}"#,
                key.replace(r#", "alg": "ECDH-ES""#, "")
            ),
            &[c7],
        ),
        (
            "dc_api.jwt",
            format!(
                r#"{{"jwks": {{"keys": [{}]}}}}"#,
                key.replace("XtLM4-3h5o3HUH0MHVJV0kyq0iBlrBwlh8qEDMZ4-Pc", "y")
            ),
            &[c7],
        ),
        (
            "dc_api.jwt",
            format!(
                r#"{{"jwks": {{"keys": [{}]}}}}"#,
                key.replace("ECDH-ES", "ECDH-ES+A128KW")
            ),
            &[c7],
        ),
        (
            "dc_api.jwt",
            format!(
                r#"{{"jwks": {{"keys": [{key}]}}, "encrypted_response_enc_values_supported": ["A128CBC-HS256"]}}"#
            ),
            &[c7_enc],
        ),
        (
            "dc_api.jwt",
            format!(r#"{{"jwks": {{"keys": [{key}]}}}}"#),
            &[],
        ),
    ];
    for (mode, metadata, want) in cases {
        let refused = refusals(&request(mode, &metadata, &[], ""), false, &registry);
        assert_eq!(rules(&refused), want, "{mode} {metadata}");
    }
}

#[test]
fn a_signed_request_names_the_origin_in_expected_origins() {
    let registry = test_registry(Binds::First, &["t1"]).expect("registry");
    let other = r#","expected_origins":["https://other.example"]"#;
    let both = format!(
        r#","expected_origins":["https://other.example","{}"]"#,
        ORIGINS[0]
    );
    assert_eq!(
        rules(&refusals(
            &request("dc_api", "{}", &[], other),
            true,
            &registry
        )),
        ["err.openid4vp.rules.c8"]
    );
    assert_eq!(
        refusals(&request("dc_api", "{}", &[], &both), true, &registry),
        []
    );
    assert_eq!(
        refusals(&request("dc_api", "{}", &[], other), false, &registry),
        [],
        "an unsigned request's expected_origins are ignored"
    );
    assert_eq!(
        refusals(
            &request("dc_api", "{}", &[], r#","expected_origins":5"#),
            false,
            &registry
        ),
        [],
        "ignored whatever their shape"
    );
}

#[test]
fn phase_2_answers_no_request_the_rules_refuse() {
    let registry = test_registry(Binds::First, &["t1"]).expect("registry");
    let text = request("query", "{}", &[], "");
    let received = fixtures::unsigned(&text).expect("received");
    let request = fixtures::request_of(&received).expect("request");
    let host = TestHost::default();
    let context = siros_testkit::render::Language::English
        .shared()
        .expect("the test app");
    let authenticated =
        fixtures::authenticate(request.envelope(), &registry, context, &host).expect("authentic");
    let ids: &[&str] = &["none"];
    let outcome = Prepared::prepare(
        &authenticated,
        ids,
        &Wallet::default(),
        &registry,
        &env("en"),
        context,
        &host,
    )
    .and_then(|prepared| {
        prepared
            .respond(|resource| Published::default().answer(resource), &host)
            .and_then(|signing| signing.sign(|ask| siros_testkit::TestHaip.sign(ask), &host))
            .map(drop)
    });
    let Err(Outcome::Refused(refused)) = outcome else {
        panic!("{outcome:?}")
    };
    let said: Vec<_> = refused
        .refusals()
        .iter()
        .map(|refusal| (refusal.id(), refusal.code()))
        .collect();
    assert_eq!(
        said,
        [("err.openid4vp.routing.c5", ErrorCode::INVALID_REQUEST)]
    );
}
