//! Section 8.2's siros-ts12 fixtures, one per rule: the request rules TS12's settings add to
//! PaSO's, the display definitions the wallet's writer refuses, what keeps an entry from rendering
//! for a credential, and the composition of `_uri` members.

mod common;

use common::{
    CS12_IBAN, CS12_USER, SCA_ACCOUNT, TESTBED_IBAN, bound_entry, bound_in, composed, context,
    credential, document, env, parameters, profile, with_signed, with_unsigned,
};
use siros_openid4vp::hash::HashesAlgRule;
use siros_openid4vp::ids::QueryId;
use siros_openid4vp::json::Node;
use siros_openid4vp::plugins::{Carriage, Member, NoCandidate, Profile};
use siros_openid4vp::refusal::{ErrorCode, Refusal};
use siros_openid4vp::request::{EntryIndex, Request};
use siros_openid4vp::rows::HttpsUrl;
use siros_openid4vp::wallet_metadata::Placement;
use siros_paso::entry::EntryRule;
use siros_paso::metadata::{ArrayAt, UiKey};
use siros_paso::outcome::{NotCompatible, Outcome, Unsupported};
use siros_paso::rules::{BindExcluded, EntryPosition, PasoRule};
use siros_paso::scheme::SchemeRule;
use siros_syntax::{AllOf, Entry, Keyed};
use siros_ts12::{ComposeError, FetchedDocument, MetadataError, Served, TwinnedMember, compose};

const LOGIN: &str = "urn:eudi:sca:login_risk_transaction:1";
const BASE: &str = "https://webuildconsortium.eu/sca/sca-user/1.0";

fn entry(kind: &str, ids: &str, alg: &str, payload: &str) -> String {
    format!(r#"{{"type": "{kind}", "credential_ids": [{ids}]{alg}{payload}}}"#)
}

const ALG: &str = r#", "transaction_data_hashes_alg": ["sha-256"]"#;
const GOOD: &str = r#", "payload": {"transaction_id": "t", "service": "S", "action": "A"}"#;

fn refused(request: &Request<'_>) -> Vec<Refusal> {
    let entries: Vec<EntryIndex> = request.indexed_entries().map(|(index, _)| index).collect();
    profile().refusals(request, &entries)
}

/// Whether a refusal under `code` holds the rule.
fn holds<R: std::error::Error + PartialEq + 'static>(
    refusals: &[Refusal],
    code: ErrorCode,
    rule: &R,
) -> bool {
    refusals.iter().any(|refusal| {
        let read: &dyn std::error::Error = refusal.rule();
        refusal.code() == code && read.downcast_ref::<R>() == Some(rule)
    })
}

/// CS-12 §8.1's example spelling affects only the four supported URNs.
/// The default OpenID4VP interpretation of the same entries is strict.
#[test]
fn the_single_name_exception_keeps_the_algorithm_registry() {
    for kind in [
        "urn:eudi:sca:payment:1",
        LOGIN,
        "urn:eudi:sca:account_access:1",
        "urn:eudi:sca:emandate:1",
    ] {
        let single = entry(
            kind,
            r#""sca""#,
            r#", "transaction_data_hashes_alg": "sha-256""#,
            GOOD,
        );
        with_signed(&parameters(&[&single], ""), |request| {
            assert!(refused(request).is_empty());
            let raw = &request.entries()[0];
            assert_eq!(
                siros_openid4vp::hash::rule(raw, request.envelope().hashes()),
                Some(HashesAlgRule::NotArray)
            );
        });
        let unknown = single.replace("sha-256", "unregistered");
        with_signed(&parameters(&[&unknown], ""), |request| {
            assert!(refused(request).iter().any(|refusal| {
                let rule: &dyn std::error::Error = refusal.rule();
                matches!(
                    rule.downcast_ref::<SchemeRule>(),
                    Some(SchemeRule::Hashes {
                        rule: HashesAlgRule::Unknown { .. },
                        ..
                    })
                )
            }));
        });
    }
}

/// CS-12 §8.1 and TS12 §4.2 over PaSO's own rules: each refuses with its code.
#[test]
fn the_request_rules_each_refuse_with_their_code() {
    use ErrorCode as C;
    let good = entry(LOGIN, r#""sca""#, ALG, GOOD);
    with_signed(&parameters(&[&good], ""), |request| {
        assert!(refused(request).is_empty(), "{:?}", refused(request));
    });
    let no_alg = entry(LOGIN, r#""sca""#, "", GOOD);
    let two_ids = entry(LOGIN, r#""sca","sca""#, ALG, GOOD);
    let alg_string = entry(
        "urn:eudi:sca:unknown:1",
        r#""sca""#,
        r#", "transaction_data_hashes_alg": "sha-256""#,
        GOOD,
    );
    type Matching = fn(&SchemeRule) -> Option<EntryPosition>;
    let table: [(&[&str], usize, Matching); 4] = [
        (&[&no_alg], 0, |rule| match rule {
            SchemeRule::NoHashes { entry } => Some(*entry),
            _ => None,
        }),
        (&[&good, &good], 1, |rule| match rule {
            SchemeRule::Second { entry } => Some(*entry),
            _ => None,
        }),
        (&[&two_ids], 0, |rule| match rule {
            SchemeRule::CredentialIds { entry } => Some(*entry),
            _ => None,
        }),
        (&[&alg_string], 0, |rule| match rule {
            SchemeRule::Hashes {
                entry,
                rule: HashesAlgRule::NotArray,
            } => Some(*entry),
            _ => None,
        }),
    ];
    for (entries, at, matching) in table {
        with_signed(&parameters(entries, ""), |request| {
            let refusals = refused(request);
            assert!(
                refusals.iter().any(|refusal| {
                    let read: &dyn std::error::Error = refusal.rule();
                    refusal.code() == C::INVALID_TRANSACTION_DATA
                        && read
                            .downcast_ref::<SchemeRule>()
                            .and_then(matching)
                            .is_some_and(|entry| entry.get() == at)
                }),
                "{refusals:?}"
            );
        });
    }
    // PaSO's own: a payload object (Core §7.1), a signed request (Core §3).
    let no_payload = entry(LOGIN, r#""sca""#, ALG, "");
    with_signed(&parameters(&[&no_payload], ""), |request| {
        let refusals = refused(request);
        assert!(
            refusals.iter().any(|refusal| {
                let read: &dyn std::error::Error = refusal.rule();
                matches!(
                    read.downcast_ref::<PasoRule>(),
                    Some(PasoRule::Entry {
                        rule: EntryRule::PayloadNotObject,
                        ..
                    })
                ) && refusal.code() == C::INVALID_TRANSACTION_DATA
            }),
            "{refusals:?}"
        );
    });
    with_unsigned(&parameters(&[&good], ""), |request| {
        assert!(holds(
            &refused(request),
            C::INVALID_REQUEST,
            &PasoRule::Unsigned
        ));
    });
    with_signed(&parameters(&[&good], r#","multiple":true"#), |request| {
        let rule = SchemeRule::Multiple {
            query: QueryId::parse("sca").expect("an id"),
        };
        assert!(holds(&refused(request), C::INVALID_REQUEST, &rule));
    });
}

/// The rules read the entries the profile owns, and `multiple` the query a TS12 entry names
/// (CS-12 §8.1).
#[test]
fn the_rules_stop_at_the_profiles_entries_and_their_query() {
    let good = entry(LOGIN, r#""sca""#, ALG, GOOD);
    let other = entry("urn:other:1", r#""sca""#, "", "");
    with_signed(&parameters(&[&good, &other], ""), |request| {
        let (own, _) = request.indexed_entries().next().expect("the entry");
        let refusals = profile().refusals(request, &[own]);
        assert!(refusals.is_empty(), "{refusals:?}");
    });
    let beside = parameters(&[&good], "").replace(
        r#"{"id":"sca","format":"dc+sd-jwt"}"#,
        r#"{"id":"sca","format":"dc+sd-jwt"},{"id":"other","format":"dc+sd-jwt","multiple":true}"#,
    );
    with_signed(&beside, |request| {
        assert_eq!(request.queries().len(), 2);
        let refusals = refused(request);
        assert!(refusals.is_empty(), "{refusals:?}");
    });
}

/// TS12 §3.3: the display definitions the writer refuses, each by its rule; TS12 §3: a credential
/// that is no SCA attestation of a configured type gets no document.
#[test]
fn the_writer_refuses_each_display_definition_ts12_rules_out() {
    let replaced = |from: &str, to: &str| {
        assert!(TESTBED_IBAN.contains(from), "{from}");
        TESTBED_IBAN.replace(from, to)
    };
    let claim = |claim: &str| replaced(r#""claims": ["#, &format!(r#""claims": [{claim},"#));
    use MetadataError as M;
    type Rule = fn(&MetadataError) -> bool;
    macro_rules! rule {
        ($($pattern:tt)+) => {
            |refused: &MetadataError| matches!(refused, $($pattern)+)
        };
    }
    let table: [(String, Rule); 8] = [
        (
            replaced("affirmative_action_label", "other_label"),
            rule!(M::Affirmative),
        ),
        // TS12 §3.3.2 writes `claims` as an array, §3.3.3 `ui_labels` as an object.
        (
            replaced(r#""claims": ["#, r#""claims": 5, "x_claims": ["#),
            rule!(M::ClaimsForm),
        ),
        (
            replaced(r#""ui_labels": {"#, r#""ui_labels": 5, "x_ui_labels": {"#),
            rule!(M::CatalogueForm),
        ),
        // Section 4.10.2: the payment header requires an amount label.
        (
            replaced(
                "\"payload\",\n            \"amount\"",
                "\"payload\",\n            \"date_time\"",
            ),
            rule!(M::Labels { field } if field.as_str() == "amount"),
        ),
        (claim("{}"), rule!(M::NoClaimPath)),
        (
            claim(r#"{"path": ["payload", "unlisted"], "display": []}"#),
            rule!(M::ClaimPath { path } if path == r#"["payload","unlisted"]"#),
        ),
        // TS12 §3.3.2: a `display` entry holds `lang` and `label`; §3.3.3: a UI label `lang` and
        // `value`.
        (
            claim(
                r#"{"path": ["payload", "date_time"], "visualisation": 4, "display": [{"label": "When"}]}"#,
            ),
            rule!(M::ClaimLabels { field } if field.as_str() == "date_time"),
        ),
        (
            replaced(
                r#""ui_labels": {"#,
                r#""ui_labels": {"security_hint": [{"value": "Check"}],"#,
            ),
            rule!(M::UiLabels {
                element: UiKey::SecurityHint
            }),
        ),
    ];
    for (own, holds) in table {
        match composed(&own) {
            Err(ComposeError::Metadata { kind, error }) if kind == "urn:eudi:sca:payment:1" => {
                assert!(holds(&error), "{own}: {error:?}");
            }
            other => panic!("{own}: {other:?}"),
        }
    }
    // TS12 §3.3.3: a UI element identifier outside the catalogue is the wallet's to ignore; the
    // schema the wallet ignores.
    assert!(
        composed(&replaced(
            r#""ui_labels": {"#,
            r#""ui_labels": {"x_extra": "text","#
        ))
        .is_ok()
    );
    assert!(composed(&replaced(r#""schema": "urn:eudi:sca:payment:1","#, "")).is_ok());
    let no_category = replaced(r#""category": "urn:eu:europa:ec:eudi:sua:sca","#, "");
    assert_eq!(composed(&no_category), Ok(None));
    let metadata = Node::parse(TESTBED_IBAN).expect("JSON");
    let configured = AllOf::new(common::BASE_TYPES.to_vec()).expect("three types");
    let other = compose(
        &metadata,
        &["https://example.com/other"],
        Served::Types(&configured),
        &Keyed::empty(),
    );
    assert_eq!(other, Ok(None));
}

/// A login's metadata labelling these fields, its UI labels `ui`.
fn login(fields: &[&str], ui: &str) -> String {
    let claims: Vec<String> = fields
        .iter()
        .map(|field| {
            format!(
                r#"{{"path": ["payload", "{field}"], "display": [{{"lang": "en", "label": "{field}"}}]}}"#,
            )
        })
        .collect();
    format!(
        r#"{{"vct": "{BASE}", "category": "urn:eu:europa:ec:eudi:sua:sca",
           "transaction_data_types": {{"{LOGIN}": {{"claims": [{}], "ui_labels": {ui}}}}}}}"#,
        claims.join(", ")
    )
}

const YES: &str = r#"{"affirmative_action_label": [{"lang": "en", "value": "Yes"}]}"#;

/// Proof Metadata §3.1: PaSO must receive and reject a present but empty display array.
#[test]
fn paso_rejects_an_empty_claim_display() {
    use serde_json::{Value, json};

    let written = entry(LOGIN, r#""sca""#, ALG, GOOD);
    for (index, expected) in [(0, "['service']"), (1, "['action']")] {
        let mut own: Value = serde_json::from_str(CS12_USER).expect("metadata");
        own["transaction_data_types"][LOGIN]["claims"][index]["display"] = json!([]);
        let bound = bound_entry(&own.to_string(), &written, &["en"]);
        let Some(BindExcluded::NoEntry { outcomes }) = excluded_by(&bound) else {
            panic!("claim {index}: {bound:?}");
        };
        let [
            Outcome::Unsupported(Unsupported::EmptyArray {
                at: ArrayAt::Claim { path },
            }),
        ] = outcomes.items()
        else {
            panic!("claim {index}: {outcomes:?}");
        };
        assert_eq!(path.repr_text(), expected);
    }
}

/// PaSO Core §7.4.2 step 2: the payload must be covered by the claims metadata or by
/// the base document's declared fields (`transaction_id` and `date_time` here).
#[test]
fn a_held_field_without_claim_metadata_ceases() {
    let payload = format!(
        ", \"payload\": {}",
        r#"{"transaction_id": "t", "service": "S", "action": "A"}"#
    );
    let held = entry(LOGIN, r#""sca""#, ALG, &payload);
    let refused = bound_entry(&login(&["action"], YES), &held, &["en"]);
    assert!(no_entry(&refused), "{refused:?}");
    let bound = bound_entry(&login(&["action", "service"], YES), &held, &["en"]).expect("offered");
    assert_eq!(bound.transaction.items.len(), 2);
    let dated = entry(
        LOGIN,
        r#""sca""#,
        ALG,
        r#", "payload": {"transaction_id": "t", "date_time": "2026-10-01T12:30:15.123Z", "action": "A"}"#,
    );
    let bound = bound_entry(&login(&["action"], YES), &dated, &["en"]).expect("offered");
    assert_eq!(bound.transaction.items.len(), 1);
}

/// Whether the profile bound no entry for the credential.
fn no_entry(result: &Result<siros_openid4vp::plugins::Bound, NoCandidate>) -> bool {
    excluded_by(result).is_some_and(|rule| matches!(rule, BindExcluded::NoEntry { .. }))
}

/// The binding's exclusion of the credential, when PaSO's.
fn excluded_by(
    result: &Result<siros_openid4vp::plugins::Bound, NoCandidate>,
) -> Option<&BindExcluded> {
    match result {
        Err(NoCandidate::Excluded(excluded)) => {
            let rule: &dyn std::error::Error = excluded.rule();
            rule.downcast_ref::<BindExcluded>()
        }
        _ => None,
    }
}

/// TS12 §3.3.3's 30, 30, 50 and 250 and Proof Metadata §3.3's 60 for a claim's label, in extended
/// grapheme clusters.
#[test]
fn the_label_limits_bound_each_label() {
    let good = entry(LOGIN, r#""sca""#, ALG, GOOD);
    let ui = |name: &str, text: &str| {
        format!(
            r#"{{"affirmative_action_label": [{{"lang": "en", "value": "Yes"}}], "{name}": [{{"lang": "en", "value": "{text}"}}]}}"#
        )
    };
    type Labelled<'a> = &'a dyn Fn(&str) -> String;
    let table: [(Labelled<'_>, usize); 5] = [
        (
            &|text| login(&["action", "service"], &YES.replace("Yes", text)),
            30,
        ),
        (
            &|text| login(&["action", "service"], &ui("denial_action_label", text)),
            30,
        ),
        (
            &|text| login(&["action", "service"], &ui("transaction_title", text)),
            50,
        ),
        (
            &|text| login(&["action", "service"], &ui("security_hint", text)),
            250,
        ),
        (
            &|text| {
                login(&["action", "service"], YES)
                    .replace(r#""label": "service""#, &format!(r#""label": "{text}""#))
            },
            60,
        ),
    ];
    for (labelled, max) in table {
        let at = |length: usize| bound_entry(&labelled(&"e\u{301}".repeat(length)), &good, &["en"]);
        assert!(at(max).is_ok(), "{max}: {:?}", at(max).err());
        assert!(no_entry(&at(max + 1)), "{max}: {:?}", at(max + 1));
    }
}

/// TS12 §1.2, §3.6: the binding exists as Key Binding JWT claims alone, so a presentation that
/// cannot carry them excludes the credential.
#[test]
fn ts12s_claims_exist_in_a_key_binding_jwt_alone() {
    let claims = [
        "jti",
        "response_mode",
        "amr",
        "transaction_data_hashes",
        "transaction_data_hashes_alg",
    ]
    .map(Member::claim);
    assert_eq!(profile().members(Placement::Claims), Some(&claims[..]));
    assert!(profile().members(Placement::NameSpaces).is_none());
    let good = entry(LOGIN, r#""sca""#, ALG, GOOD);
    let held = document(CS12_USER);
    let locales = env(&["en"]);
    let result = with_signed(&parameters(&[&good], ""), |request| {
        bound_in(
            request,
            &credential(Some(&held)),
            &locales,
            context(&locales),
            Carriage::Uncarried,
        )
    });
    let Err(NoCandidate::Excluded(excluded)) = result else {
        panic!("an exclusion: {result:?}");
    };
    let rule: &dyn std::error::Error = excluded.rule();
    assert_eq!(
        rule.downcast_ref::<BindExcluded>(),
        Some(&BindExcluded::Carriage)
    );
}

/// TS12 §4.1: a member or its `_uri` twin, the twin replaced by the document fetched.
#[test]
fn the_composition_replaces_each_uri_member_or_refuses() {
    let url = "https://example.com/labels.json";
    let own = |labels: &str| {
        format!(
            r#"{{"vct": "{BASE}", "category": "urn:eu:europa:ec:eudi:sua:sca",
               "transaction_data_types": {{"{LOGIN}": {{"claims": [{{"path": ["payload", "action"],
               "display": [{{"lang": "en", "label": "A"}}]}}], {labels}}}}}}}"#
        )
    };
    let fetched = Keyed::new(vec![Entry::new(
        HttpsUrl::parse(url).expect("a URL"),
        FetchedDocument::parse(
            br#"{"affirmative_action_label": [{"lang": "en", "value": "Pay"}]}"#,
        )
        .expect("JSON"),
    )])
    .expect("one URL");
    let configured = AllOf::new(common::BASE_TYPES.to_vec()).expect("three types");
    let composed = |own: &str| {
        compose(
            &Node::parse(own).expect("JSON"),
            &[BASE],
            Served::Types(&configured),
            &fetched,
        )
        .map(|composed| {
            let composed = composed.expect("an SCA attestation");
            let text = std::str::from_utf8(composed.content().as_bytes()).expect("UTF-8");
            let node = Node::parse(text).expect("JSON").into_owned();
            node.get("transaction_data_types")
                .and_then(|types| types.get(LOGIN))
                .and_then(|entry| entry.get("ui_labels"))
                .and_then(|labels| labels.get("affirmative_action_label"))
                .is_some()
        })
    };
    assert_eq!(
        composed(&own(&format!(r#""ui_labels_uri": "{url}""#))),
        Ok(true)
    );
    assert_eq!(
        composed(&own(&format!(
            r#""ui_labels": {{}}, "ui_labels_uri": "{url}""#
        ))),
        Err(ComposeError::Both {
            member: TwinnedMember::UiLabels
        })
    );
    let elsewhere = "https://example.com/elsewhere.json";
    assert_eq!(
        composed(&own(&format!(r#""ui_labels_uri": "{elsewhere}""#))),
        Err(ComposeError::Unfetched {
            url: Box::new(HttpsUrl::parse(elsewhere).expect("a URL"))
        })
    );
    for written in ["5", r#""http://example.com/claims.json""#] {
        assert_eq!(
            composed(&own(&format!(r#""ui_labels_uri": {written}"#))),
            Err(ComposeError::UriForm {
                member: TwinnedMember::UiLabels
            })
        );
    }
    assert_eq!(
        composed(r#"{"category": "urn:eu:europa:ec:eudi:sua:sca"}"#),
        Err(ComposeError::Types)
    );
    assert!(composed(CS12_IBAN).is_ok());
}

/// TS12 §4.3.3 and §4.3.4's requirements that PaSO's metadata cannot state
/// (`siros_ts12::REQUIREMENTS`): each payload that breaks one is not compatible, naming the claim
/// it lacks, and renders for no credential.
#[test]
fn each_requirement_a_payload_breaks_leaves_its_entry_not_compatible() {
    const ACCESS: &str = "urn:eudi:sca:account_access:1";
    const MANDATE: &str = "urn:eudi:sca:emandate:1";
    let aisp = |members: &str| format!(r#"{{"transaction_id": "a", "aisp": {{{members}}}}}"#);
    let collection = |members: &str| {
        format!(r#"{{"transaction_id": "m", "payment_payload": {{"currency": "EUR"{members}}}}}"#)
    };
    let table: [(&str, String, &str); 7] = [
        (
            ACCESS,
            aisp(r#""brand_name": "B", "domain_name": "d.example""#),
            "['aisp', 'legal_name']",
        ),
        (
            ACCESS,
            aisp(r#""legal_name": "L", "domain_name": "d.example""#),
            "['aisp', 'brand_name']",
        ),
        (
            ACCESS,
            aisp(r#""legal_name": "L", "brand_name": "B""#),
            "['aisp', 'domain_name']",
        ),
        (
            MANDATE,
            r#"{"transaction_id": "m", "start_date": "2026-12-01"}"#.to_owned(),
            "['purpose']",
        ),
        (
            MANDATE,
            collection(r#", "payee": {"name": "N", "id": "I"}"#),
            "['payment_payload', 'amount']",
        ),
        (
            MANDATE,
            collection(r#", "payee": {"id": "I"}, "amount": 1"#),
            "['payment_payload', 'payee', 'name']",
        ),
        (
            MANDATE,
            collection(r#", "payee": {"name": "N"}, "amount": 1"#),
            "['payment_payload', 'payee', 'id']",
        ),
    ];
    let env = env(&["en"]);
    let document = document(SCA_ACCOUNT);
    let held = credential(Some(&document));
    for (kind, payload, lacking) in table {
        let written = entry(kind, r#""sca""#, ALG, &format!(r#", "payload": {payload}"#));
        with_signed(&parameters(&[&written], ""), |request| {
            let entry = request.entries().first().expect("the entry");
            let rendered = profile()
                .rendered(entry, &held, &env, context(&env))
                .expect("no fault");
            let Err(Outcome::NotCompatible(NotCompatible::Required { claim, .. })) = &rendered
            else {
                panic!("{kind} {payload}: {rendered:?}");
            };
            assert_eq!(claim.repr_text(), lacking, "{kind} {payload}");
        });
        // The binding's exclusion carries why the entry does not render.
        let bound = bound_entry(SCA_ACCOUNT, &written, &["en"]);
        let Some(BindExcluded::NoEntry { outcomes }) = excluded_by(&bound) else {
            panic!("{kind} {payload}: {bound:?}");
        };
        let [Outcome::NotCompatible(NotCompatible::Required { claim, .. })] = outcomes.items()
        else {
            panic!("{kind} {payload}: {outcomes:?}");
        };
        assert_eq!(claim.repr_text(), lacking, "{kind} {payload}");
    }
    // The same entries whole render.
    let whole = aisp(r#""legal_name": "L", "brand_name": "B", "domain_name": "d.example""#);
    let held = entry(ACCESS, r#""sca""#, ALG, &format!(r#", "payload": {whole}"#));
    assert!(bound_entry(SCA_ACCOUNT, &held, &["en"]).is_ok());
}

/// A scheme whose one type displays nothing, served from the deployment, as engine-oid4vp serves
/// `owf_payment_initiation`.
const PLAIN: siros_paso::scheme::Scheme = siros_paso::scheme::Scheme {
    types: siros_paso::scheme::Types::Exact("org.example.plain"),
    source: siros_paso::scheme::Source::Deployment(
        r#"{"transaction_data_types": {"org.example.plain": {"claims": [{"path": ["transaction_id"]}]}}}"#,
    ),
    limits: siros_paso::labels::LabelLimits::PASO,
    claims: Some(&siros_openid4vp::hash::MEMBERS),
    elements: None,
    rules: &[],
    requirements: &[],
};

/// OpenID4VP 1.0 B.3.3.1: the Key Binding JWT names one `transaction_data_hashes_alg` for every
/// entry it hashes. Two entries naming the credential's query, one allowing sha-256 alone (the
/// default) and one sha-384 alone, exclude the credential at the binding. Both under sha-256
/// bind. The build registers both algorithms, so each entry alone passes the request's hash rule.
#[test]
fn entries_without_a_hash_algorithm_in_common_exclude_the_credential() {
    let plain = |alg: &str| {
        format!(
            r#"{{"type": "org.example.plain", "credential_ids": ["sca"]{alg}, "payload": {{"transaction_id": "t"}}}}"#
        )
    };
    let (sha256, sha384) = (
        plain(""),
        plain(r#", "transaction_data_hashes_alg": ["sha-384"]"#),
    );
    let env = env(&["en"]);
    let held = credential(None);
    let bind = |entries: &[&str]| {
        with_signed(&parameters(entries, ""), |request| {
            let offered: Vec<EntryIndex> =
                request.indexed_entries().map(|(index, _)| index).collect();
            siros_paso::scheme::SchemeProfile::new(PLAIN).bind(
                siros_openid4vp::plugins::Binding {
                    request,
                    query: request.queries().first().expect("a query"),
                    credential: &held,
                    entries: &offered,
                    placement: Some(Placement::Claims),
                    additions: &siros_openid4vp::plugins::ViewTypes::new(Vec::new()),
                    carriage: Carriage::Carried,
                },
                &env,
                context(&env),
            )
        })
    };
    let refused = bind(&[&sha256, &sha384]);
    assert_eq!(
        excluded_by(&refused),
        Some(&BindExcluded::NoCommonAlgorithm),
        "{refused:?}"
    );
    let bound = bind(&[&sha256, &sha256]).expect("sha-256 in common");
    assert_eq!(bound.entries.entries().len(), 2, "both entries bind");
}
