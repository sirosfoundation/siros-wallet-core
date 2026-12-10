//! G8 (#198): the receipt-time commitment check, read through the rulebook's
//! declared seed-path — the claim row the rulebook's own table carries, not a
//! hardwired name. The oracle is the auxiliary-data shape's relation
//! (privatedata v0.1 §7), which the testing fixture builds by construction:
//! `issue` writes the `ssc` element as `SHA-256(spec.seed)`, so the issued
//! credential and its seed are a known answer pair no production code shaped.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod support;

use siros_mdoc::stored::StoredMdoc as Mdoc;
use siros_zkp_catalogues::pattern::receipt::{seed_commits, seed_path, ReceiptError};
use siros_zkp_catalogues::rulebook::NymAuthRulebook;
use support::*;

#[test]
fn the_seed_path_is_the_rulebooks_own_declaration() {
    // The declared path and the table agree — the derivation is the table
    // itself, so the issuer's contract target and the check's read cannot
    // part (G8's binding, single-sourced).
    assert_eq!(
        seed_path::<NymAuthRulebook>(),
        Some(("eu.europa.ec.eudi.nym_auth.1", "ssc"))
    );
}

#[test]
fn the_issuing_seed_commits_a_foreign_seed_does_not() {
    let ds = Issuer::root(0x11, "Test Document Signer");
    let credential = Mdoc::parse(&issue(&ds, &Spec::default())).unwrap();
    // The fixture's own relation: SHA-256(SEED) is the issued ssc.
    assert_eq!(
        seed_commits::<NymAuthRulebook>(&credential, &SEED),
        Ok(true)
    );
    // A seed that is not the issuing one — the stale-seed shape (#167's live
    // class, #186's receipt refusal).
    let stale = [0u8; 16];
    assert_ne!(stale, SEED);
    assert_eq!(
        seed_commits::<NymAuthRulebook>(&credential, &stale),
        Ok(false)
    );
}

#[test]
fn a_credential_of_another_doctype_is_an_error() {
    // privatedata-spec 5A.2: the wallet verifies the commitment before it
    // stores the seed. A credential the rulebook does not read gives the seed
    // no commitment, and the check refuses to judge it.
    let other = Mdoc::parse(&issue(
        &Issuer::root(0x11, "Test Document Signer"),
        &Spec {
            doc_type: "org.example.other.1",
            ..Spec::default()
        },
    ))
    .unwrap();
    assert_eq!(
        seed_commits::<NymAuthRulebook>(&other, &SEED),
        Err(ReceiptError::OtherDocType)
    );
}
