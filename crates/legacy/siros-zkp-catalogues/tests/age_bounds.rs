//! The `age_check` bound form (`ge`/`le` as full dates) — the grammar the
//! deployed verifier chains emit (the realeyes demo's
//! `nym_auth_pseudonym_age` preset: `{"le": "2008-11-20"}`) and the
//! native wallet's `PredicateFunctions.AGE_CHECK` accepts, beside the
//! rulebook's `range` form. The catalogue refused it as `param_unknown`
//! — the web wallet could not answer the demo's over-18 QR (#149).
//!
//! The vectors: the demo's own preset (verbatim, the primary case), both
//! bounds, `ge` alone, the `range` form unchanged beside them, and the
//! refusal edges — no bound, inverted bounds, a non-date, a non-string,
//! an unknown parameter beside the bounds, and the two forms mixed.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use serde_json::json;
use siros_codec::date::Date;
use siros_dcql::CredentialQuery;
use siros_zkp_catalogues::age::{Bound as DateBound, Bounds};
use siros_zkp_catalogues::catalogue::{Catalogued, NymAuthQuery};
use siros_zkp_req::ZkpReqQuery;

/// The item the demo's preset carries, verbatim (realeyes server.mjs:
/// the `age_check` of the `nym_auth_pseudonym_age` preset).
fn demo_age_item() -> serde_json::Value {
    json!({"fn_id": "age_check", "return": "age-1", "params": {"le": "2008-11-20"}})
}

/// A nym_auth query carrying `age_item`, read through the catalogue.
fn catalogue_of(age_item: serde_json::Value) -> NymAuthQuery {
    let query = json!({
        "id": "nym_attestation",
        "format": "zkp_req",
        "meta": {
            "source_format": "mso_mdoc",
            "doctype_value": "eu.europa.ec.eudi.nym_auth.1"
        },
        "_req": [
            {"fn_id": "pseudonym", "return": "nym-1",
             "params": {"config": "known-offender-matching-ssc", "ver": 1, "prf": "sha-256"}},
            age_item
        ]
    });
    let credential_query = CredentialQuery::parse(&query).unwrap();
    let zkp_query = ZkpReqQuery::parse(&credential_query).unwrap();
    match NymAuthQuery::from_query(zkp_query).unwrap() {
        Catalogued::NymAuth(nym) => nym,
        Catalogued::OtherType(_) => panic!("the nym_auth query catalogued"),
    }
}

/// The bounds of the option's `age_check` at the proof date.
fn bounds_of(age_item: serde_json::Value) -> Bounds {
    let query = catalogue_of(age_item);
    let option = query.query().options().first().unwrap().clone();
    query.option_bounds(&option, Date::parse("2026-11-30").unwrap())
}

#[test]
fn the_demo_preset_le_bound_parses_and_bounds() {
    // The realeyes preset: over 18 at the proof date, `le` alone — the
    // exact item the web wallet refused as param_unknown (#149).
    let bounds = bounds_of(demo_age_item());
    assert_eq!(
        bounds,
        Bounds {
            earliest: None,
            cutoff: Some(DateBound::Date(Date::parse("2008-11-20").unwrap())),
        },
        "le alone: the cutoff bound, the earliest open"
    );
    // The bound form's semantics: E ≤ birth_date ≤ C, inclusive. A
    // person born ON the cutoff is over 18 at the proof date.
    let born_on = Date::parse("2008-11-20").unwrap();
    assert!(bounds.holds(born_on), "the bound is inclusive");
    let day_after = Date::parse("2008-11-21").unwrap();
    assert!(!bounds.holds(day_after), "past the cutoff does not hold");
}

#[test]
fn both_bounds_parse_as_the_window() {
    let bounds = bounds_of(json!({"fn_id": "age_check", "params": {
        "ge": "1963-11-22", "le": "2008-11-20"}}));
    assert_eq!(
        bounds,
        Bounds {
            earliest: Some(DateBound::Date(Date::parse("1963-11-22").unwrap())),
            cutoff: Some(DateBound::Date(Date::parse("2008-11-20").unwrap())),
        },
        "ge and le are the window's ends, verbatim"
    );
}

#[test]
fn ge_alone_leaves_the_cutoff_open() {
    let bounds = bounds_of(json!({"fn_id": "age_check", "params": {"ge": "1994-06-06"}}));
    assert_eq!(
        bounds,
        Bounds {
            earliest: Some(DateBound::Date(Date::parse("1994-06-06").unwrap())),
            cutoff: None,
        },
        "ge alone: the earliest bound, the cutoff open"
    );
}

#[test]
fn the_range_form_still_parses_beside_the_bounds() {
    let query = catalogue_of(json!({"fn_id": "age_check", "params": {"range": "18+"}}));
    let option = query.query().options().first().unwrap().clone();
    // The same answer as before the bound form: 18+ converts at the
    // proof date (2026-11-30 → C 2008-11-30), never a bound read.
    let bounds = query.option_bounds(&option, Date::parse("2026-11-30").unwrap());
    assert_eq!(
        bounds,
        Bounds {
            earliest: None,
            cutoff: Some(DateBound::Date(Date::parse("2008-11-30").unwrap())),
        },
        "the range form converts at the proof date as it always did"
    );
}

/// A query whose `age_check` item breaks a catalogue rule: the code it
/// answers with.
fn refused_code(age_item: serde_json::Value) -> String {
    let query = json!({
        "id": "nym_attestation",
        "format": "zkp_req",
        "meta": {"source_format": "mso_mdoc",
                 "doctype_value": "eu.europa.ec.eudi.nym_auth.1"},
        "_req": [
            {"fn_id": "pseudonym", "return": "nym-1",
             "params": {"config": "known-offender-matching-ssc", "ver": 1, "prf": "sha-256"}},
            age_item
        ]
    });
    let credential_query = CredentialQuery::parse(&query).unwrap();
    let zkp_query = ZkpReqQuery::parse(&credential_query).unwrap();
    NymAuthQuery::from_query(zkp_query)
        .unwrap_err()
        .code()
        .to_owned()
}

#[test]
fn no_bound_at_all_refuses() {
    assert_eq!(
        refused_code(json!({"fn_id": "age_check", "params": {}})),
        "range_syntax"
    );
}

#[test]
fn inverted_bounds_refuse() {
    assert_eq!(
        refused_code(json!({"fn_id": "age_check", "params": {
            "ge": "2008-11-20", "le": "1963-11-22"}})),
        "range_inverted",
        "ge after le: the inverted window"
    );
}

#[test]
fn a_bound_that_is_not_a_full_date_refuses() {
    for bad in ["18+", "2008-11", "20081120", "2008-13-20", "08-11-20"] {
        assert_eq!(
            refused_code(json!({"fn_id": "age_check", "params": {"le": bad}})),
            "range_syntax",
            "{bad:?} is no full date"
        );
    }
}

#[test]
fn a_non_string_bound_refuses() {
    assert_eq!(
        refused_code(json!({"fn_id": "age_check", "params": {"le": 18}})),
        "range_syntax",
        "a number is no date bound"
    );
}

#[test]
fn an_unknown_param_beside_the_bounds_refuses() {
    assert_eq!(
        refused_code(json!({"fn_id": "age_check", "params": {
            "le": "2008-11-20", "eq": "1994-06-06"}})),
        "param_unknown",
        "the bound form accepts only ge and le"
    );
}

#[test]
fn the_two_forms_mixed_refuse_param_unknown() {
    // The mixed-form vector (`err_age_check_param_unknown`): `range`
    // beside `ge` is a parameter the range form does not define — one
    // form per item, never both.
    assert_eq!(
        refused_code(json!({"fn_id": "age_check", "params": {
            "range": "18+", "ge": "2008-10-10"}})),
        "param_unknown",
        "range beside ge: one form per item"
    );
}
