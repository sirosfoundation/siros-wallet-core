//! `proof::rows`' contract: the worded row's label, its interpolated detail,
//! the `(unverified request)` marker, the locale Lookup, and the `fn_id`
//! fallback for a feature the vocabulary does not word — against a fixture
//! vocabulary, not nym_auth's (the rulebook's own declaration is the
//! catalogues' test to pin).

use serde_json::json;
use siros_dcql::CredentialQuery;
use siros_display::proof::{self, Wording};
use siros_display::Locale;
use siros_zkp_req::ZkpReqQuery;

/// The fixture vocabulary: one worded feature in two locales (the range slot
/// interpolated from the item), one the wallet's language resolves by
/// truncation, and one function the table does not word at all.
const WORDINGS: &[(&str, &[Wording])] = &[
    (
        "pseudonym",
        &[
            Wording {
                tag: "en",
                label: "Pseudonym",
                proves: "a stable identifier unique to this verifier",
            },
            Wording {
                tag: "sv",
                label: "Pseudonym",
                proves: "en stabil identifierare unik för den här verifieraren",
            },
        ],
    ),
    (
        "age_check",
        &[Wording {
            tag: "en",
            label: "Age check",
            proves: "that you are at least {range}",
        }],
    ),
];

/// The vocabulary lookup the rows take: the fixture table.
fn vocabulary(fn_id: &str) -> Option<&'static [Wording]> {
    WORDINGS
        .iter()
        .find(|(id, _)| *id == fn_id)
        .map(|(_, wordings)| *wordings)
}

/// The query of `req`, parsed.
fn query(req: serde_json::Value) -> ZkpReqQuery {
    let query = CredentialQuery::parse(&req).unwrap();
    ZkpReqQuery::parse(&query).unwrap()
}

/// The one-option query of `req`'s first option.
fn option(query: &ZkpReqQuery) -> &siros_zkp_req::QueryOption {
    query.options().first().unwrap()
}

#[test]
fn a_worded_row_shows_the_declared_label_and_its_interpolated_detail() {
    let query = query(json!({
        "id": "nym",
        "format": "zkp_req",
        "meta": {"source_format": "mso_mdoc", "doctype_value": "eu.europa.ec.av.1"},
        "_req": [
            {"fn_id": "pseudonym", "return": "nym",
             "params": {"config": "known-offender-matching-ssc", "ver": 1, "prf": "sha-256"}},
            {"fn_id": "age_check", "params": {"range": "18+"}}
        ]
    }));
    let language = Locale::parse("en").unwrap();
    let rows: Vec<(String, Option<String>)> =
        proof::rows(&query, option(&query), &language, &vocabulary)
            .unwrap()
            .iter()
            .map(|field| {
                (
                    field.name().as_str().to_owned(),
                    field.value().map(|value| value.as_str().to_owned()),
                )
            })
            .collect();
    assert_eq!(
        rows,
        [
            (
                "Pseudonym".to_owned(),
                Some("a stable identifier unique to this verifier (unverified request)".to_owned())
            ),
            (
                "Age check".to_owned(),
                Some("that you are at least 18+ (unverified request)".to_owned())
            ),
        ]
    );
}

#[test]
fn lookup_falls_back_to_the_language_prefix_and_then_the_fn_id() {
    let query = query(json!({
        "id": "nym",
        "format": "zkp_req",
        "meta": {"source_format": "mso_mdoc", "doctype_value": "eu.europa.ec.av.1"},
        "_req": [
            {"fn_id": "pseudonym", "return": "nym",
             "params": {"config": "known-offender-matching-ssc", "ver": 1, "prf": "sha-256"}},
            {"fn_id": "unworded", "params": {}}
        ]
    }));
    // `en-GB` truncates to `en` (RFC 4647 Lookup): the English entry shows.
    let language = Locale::parse("en-GB").unwrap();
    let rows: Vec<(String, Option<String>)> =
        proof::rows(&query, option(&query), &language, &vocabulary)
            .unwrap()
            .iter()
            .map(|field| {
                (
                    field.name().as_str().to_owned(),
                    field.value().map(|value| value.as_str().to_owned()),
                )
            })
            .collect();
    assert_eq!(rows[0].0, "Pseudonym", "the truncation resolves the entry");
    assert_eq!(
        rows[1],
        (
            "unworded".to_owned(),
            Some("(unverified request)".to_owned())
        ),
        "a function the vocabulary does not word shows its fn_id, no detail"
    );
}

#[test]
fn a_language_no_entry_matches_leaves_the_fn_id_the_only_fact() {
    let query = query(json!({
        "id": "nym",
        "format": "zkp_req",
        "meta": {"source_format": "mso_mdoc", "doctype_value": "eu.europa.ec.av.1"},
        "_req": [
            {"fn_id": "pseudonym", "return": "nym",
             "params": {"config": "known-offender-matching-ssc", "ver": 1, "prf": "sha-256"}}
        ]
    }));
    let language = Locale::parse("fi").unwrap();
    let rows = proof::rows(&query, option(&query), &language, &vocabulary).unwrap();
    assert_eq!(
        rows[0].name().as_str(),
        "pseudonym",
        "no locale resolves: the fn_id, never the crate's own text"
    );
    assert_eq!(
        rows[0].value().map(|value| value.as_str()),
        Some("(unverified request)"),
        "the unworded row carries the marker alone"
    );
}

#[test]
fn a_slot_the_item_does_not_fill_leaves_the_label_alone() {
    // The bound form (`ge`/`le` dates) carries no `range` parameter: the
    // declared slot does not fill, and the row shows the label and the
    // marker — never a half-interpolated sentence.
    let query = query(json!({
        "id": "nym",
        "format": "zkp_req",
        "meta": {"source_format": "mso_mdoc", "doctype_value": "eu.europa.ec.av.1"},
        "_req": [
            {"fn_id": "age_check", "params": {"ge": "2008-01-01"}}
        ]
    }));
    let language = Locale::parse("en").unwrap();
    let rows = proof::rows(&query, option(&query), &language, &vocabulary).unwrap();
    assert_eq!(
        rows[0].name().as_str(),
        "Age check",
        "the label words the row"
    );
    assert_eq!(
        rows[0].value().map(|value| value.as_str()),
        Some("(unverified request)"),
        "the unfilled slot drops the detail"
    );
}
