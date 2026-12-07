//! G9 (#198): the rulebook's presentation vocabulary — the declaration the
//! ask rows carry and every renderer shows. Two guarantees against outside
//! sources: the wording text is the operator's declared one (the
//! architecture review's G9 section — "a stable identifier unique to this
//! verifier", "that you are at least {E}"), and the table's keys are the
//! feature library's own `fn_id`s — a stale key words nothing.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use siros_display::proof::Wording;
use siros_zkp_catalogues::pattern::features::Feature;
use siros_zkp_catalogues::pattern::Rulebook;
use siros_zkp_catalogues::rulebook::NymAuthRulebook;

#[test]
fn every_vocabulary_key_is_a_declared_feature() {
    // The vocabulary words functions the rulebook declares — a key no
    // `FEATURES` entry carries is a stale relic of a renamed function, and
    // words nothing.
    for (fn_id, _) in NymAuthRulebook::VOCABULARY {
        assert!(
            Feature::of(NymAuthRulebook::FEATURES, fn_id).is_some(),
            "the vocabulary words `{fn_id}`, which no feature declares"
        );
    }
}

#[test]
fn the_wording_is_the_operators_declared_one() {
    // The G9 declaration's strings, verbatim: the label and what each
    // feature proves, the slot naming the item's parameter.
    let of = |fn_id: &str| {
        NymAuthRulebook::VOCABULARY
            .iter()
            .find(|(id, _)| *id == fn_id)
            .map(|(_, wordings)| *wordings)
            .unwrap()
    };
    assert_eq!(
        of("pseudonym"),
        &[Wording {
            tag: "en",
            label: "Pseudonym",
            proves: "a stable identifier unique to this verifier",
        }]
    );
    assert_eq!(
        of("age_check"),
        &[Wording {
            tag: "en",
            label: "Age check",
            proves: "that you are at least {range}",
        }]
    );
}
