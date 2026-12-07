//! Section 8.2's siros-ts12 fixtures, one per rule: the request rules TS12's settings add to
//! PaSO's, the display definitions the wallet's writer refuses, what keeps an entry from rendering
//! for a credential, and the composition of `_uri` members.

mod common;

use common::{
    CS12_IBAN, CS12_USER, TESTBED_IBAN, bound_entry, bound_in, composed, context, credential,
    document, env, parameters, profile, with_signed, with_unsigned,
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
use siros_paso::metadata::UiKey;
use siros_paso::rules::{BindExcluded, EntryPosition, PasoRule};
use siros_paso::scheme::SchemeRule;
use siros_syntax::{AllOf, Entry, Keyed};
use siros_ts12::{ComposeError, FetchedDocument, MetadataError, Ts12Type, TwinnedMember, compose};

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
        LOGIN,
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
    let table: [(String, Rule); 11] = [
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
        // Section 4.10.2: `amount` shows at every level.
        (
            replaced(
                "\"payload\",\n            \"amount\"",
                "\"payload\",\n            \"date_time\"",
            ),
            rule!(M::Labels { field } if field.as_str() == "amount"),
        ),
        // TS12 §3.3.1: level 1, or no level (3), without the parameter name's labels.
        (
            claim(r#"{"path": ["payload", "date_time"], "visualisation": 1}"#),
            rule!(M::Labels { field } if field.as_str() == "date_time"),
        ),
        (
            claim(r#"{"path": ["payload", "payee", "id"]}"#),
            rule!(M::Labels { field } if field.as_str() == "payee.id"),
        ),
        (claim(r#"{"visualisation": 1}"#), rule!(M::NoClaimPath)),
        (
            claim(r#"{"path": ["payload", "unlisted"], "display": []}"#),
            rule!(M::ClaimPath { path } if path == r#"["payload","unlisted"]"#),
        ),
        // TS12 §3.3.1 lists levels 1 to 4.
        (
            claim(r#"{"path": ["payload", "date_time"], "visualisation": 5}"#),
            rule!(M::Level { field } if field.as_str() == "date_time"),
        ),
        // TS12 §3.3.2: a `display` entry holds `lang` and `label`; §3.3.3: a UI label `lang` and
        // `value`.
        (
            claim(r#"{"path": ["payload", "date_time"], "display": [{"label": "When"}]}"#),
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
            Err(ComposeError::Metadata {
                kind: Ts12Type::Payment,
                error,
            }) => assert!(holds(&error), "{own}: {error:?}"),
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
        &configured,
        &Keyed::empty(),
    );
    assert_eq!(other, Ok(None));
}

/// A login's metadata labelling these fields, each without a level, its UI labels `ui`.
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

/// TS12 §3.3.1 and CS-12 §7.3 item 5: a leaf without claim metadata takes level 3, which displays,
/// and a parameter name unavailable ceases: the writer leaves the field out, and PaSO's coverage
/// refuses a payload holding it (Core §7.4.2 step 2). `transaction_id` and `date_time`, which
/// CS-12 §7.2 and its test bed send without metadata, stay internal. The field labelled, its row
/// shows; level 4 hides it.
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
    let hidden = login(&["action"], YES).replacen(
        r#""claims": ["#,
        r#""claims": [{"path": ["payload", "service"], "visualisation": 4, "display": [{"lang": "en", "label": "S"}]},"#,
        1,
    );
    let bound = bound_entry(&hidden, &held, &["en"]).expect("offered");
    assert_eq!(bound.transaction.items.len(), 1);
}

/// Whether the profile bound no entry for the credential.
fn no_entry(result: &Result<siros_openid4vp::plugins::Bound, NoCandidate>) -> bool {
    match result {
        Err(NoCandidate::Excluded(excluded)) => {
            let rule: &dyn std::error::Error = excluded.rule();
            rule.downcast_ref::<BindExcluded>() == Some(&BindExcluded::NoEntry)
        }
        _ => false,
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
            &configured,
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
