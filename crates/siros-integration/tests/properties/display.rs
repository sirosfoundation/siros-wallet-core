//! check_props.py `check_display`: the common `ConsentPlans` projected to Android Credential
//! Manager for either choice of the wallet: static slots first, then the projected plan slots;
//! every selection parses back from Credential Manager's ids, holds one transaction at most,
//! round-trips through `ConsentPlans::with_handoff`, and foreign ids are refused. Each selection
//! of the preselecting shape gets its response.

use siros_credman::{Choice as Shown, SelectionError, display};
use siros_openid4vp::consent::{ConsentPlans, CredentialOption, TransactionBlock};
use siros_openid4vp::matching::{Consent, Match, Views};
use siros_openid4vp::rows::Choice;

use crate::dressed::Case;
use crate::generate;
use crate::response;
use crate::tally::Tally;

/// Every way to choose one entry per slot, the first slot varying slowest.
fn product<T>(slots: &[Vec<T>]) -> Vec<Vec<&T>> {
    slots.iter().fold(vec![Vec::new()], |done, slot| {
        done.iter()
            .flat_map(|prefix| {
                slot.iter().map(move |choice| {
                    let mut next = prefix.clone();
                    next.push(choice);
                    next
                })
            })
            .collect()
    })
}

/// Checks the common `ConsentPlans` and its Credential Manager display for a case whose consent
/// the wallet can meet.
pub fn check(case: &Case<'_>, matched: &Match<'_>, views: &Views<'_>, tally: &mut Tally) {
    let Some(consent) = Consent::of(matched) else {
        return;
    };
    let plans = ConsentPlans::of(matched, views, &consent, case.context).expect("consent plans");
    assert!(plans.ui_labels.len() >= 3, "P-wallet ui_labels");
    // Phase 2's host for the case, every response drawing on its identifiers in turn.
    let host = generate::host(case.unusable);
    let statics = case.statics;
    let mut first_selections: Vec<Vec<String>> = Vec::new();
    let mut choose_selections: Vec<Vec<String>> = Vec::new();

    for choice in [Choice::First, Choice::LetChoose] {
        let shown = display(&plans, choice, statics);
        for slots in shown.sets() {
            // The wallet's static entries first, one slot each, then the projected plan slots.
            let (head, rest) = slots.split_at(statics.len());
            assert!(
                head.iter().zip(statics).all(|(slot, content)| {
                    matches!(slot.as_slice(), [Shown::Static(known)] if *known == content)
                }),
                "P-static slots first"
            );
            assert!(
                rest.iter()
                    .flatten()
                    .all(|c| !matches!(c, Shown::Static(_))),
                "P-no static entries after head"
            );
        }
        tally.add_many("static boxes", statics.len() * shown.sets().len());
        for (k, slots) in shown.sets().iter().enumerate() {
            for combo in product(slots) {
                let ids: Vec<&str> = combo.iter().map(|choice| choice.id().as_str()).collect();
                // The ids Credential Manager returns parse back to the selection's records; one
                // transaction at most (C3, and one transaction-bearing member per `multiple`
                // fill).
                let selection = match shown.set(k).and_then(|set| set.select(&ids)) {
                    Ok(selection) => selection,
                    Err(SelectionError::TwoTransactions) => {
                        panic!("P-one transaction per selection: {ids:?}")
                    }
                    Err(e) => panic!("P-selection parses back: {e}"),
                };
                let entries: Vec<(&CredentialOption, Option<&TransactionBlock>)> = combo
                    .iter()
                    .filter_map(|choice| match choice {
                        Shown::Option {
                            option,
                            transaction,
                        } => Some((*option, *transaction)),
                        Shown::Static(_) | Shown::Nothing => None,
                    })
                    .collect();
                let records: Vec<&str> = entries
                    .iter()
                    .map(|(option, _)| option.id.as_str())
                    .collect();
                assert_eq!(selection.ids(), records, "P-selection parses back");
                let applying: Vec<&TransactionBlock> =
                    entries.iter().filter_map(|(_, tx)| *tx).collect();
                assert!(applying.len() <= 1, "P-one transaction per selection");
                assert_eq!(
                    selection.transaction(),
                    applying.first().copied(),
                    "P-transaction of the selection"
                );
                // Every CredMan selection hands off cleanly to the common ConsentPlans structure
                // (Wallet UI handoff parity) and validates back to the same records.
                let handed = plans.with_handoff(&records).unwrap_or_else(|e| {
                    panic!("P-credman selection hands off to ConsentPlans: {e} ({records:?})")
                });
                let handed_ids: Vec<&str> = handed
                    .select_ids(&records)
                    .expect("handed plan accepts selection")
                    .into_iter()
                    .map(|id| id.as_str())
                    .collect();
                assert_eq!(handed_ids, records, "P-handoff record order");
                assert_eq!(handed.selected_ids(), records, "P-handoff preselection");
                match applying.first() {
                    Some(_) => {
                        tally.add("selections with a transaction");
                    }
                    None => {
                        tally.add("selections with the wallet's header");
                    }
                }
                tally.add("display selections");
                let owned: Vec<String> = records.iter().map(|s| (*s).to_owned()).collect();
                if choice == Choice::First {
                    first_selections.push(owned);
                    let defaults = combo
                        .iter()
                        .zip(slots)
                        .all(|(chosen, slot)| std::ptr::eq(*chosen, &slot[0]));
                    response::check(case, matched, views, &records, &host, defaults, tally);
                } else {
                    choose_selections.push(owned);
                }
            }
            // Refused: an id that is not one of its slot's entries, a selection of the wrong
            // length, a set the display lacks.
            let ids: Vec<&str> = slots.iter().map(|slot| slot[0].id().as_str()).collect();
            let firsts: Vec<&str> = slots[0].iter().map(|choice| choice.id().as_str()).collect();
            let foreign = slots.last().and_then(|last| {
                last.iter()
                    .map(|choice| choice.id().as_str())
                    .find(|id| !firsts.contains(id))
            });
            let mut tampered: Vec<(usize, Vec<&str>)> = Vec::new();
            if let Some(foreign) = foreign.filter(|_| slots.len() > 1) {
                let mut changed = ids.clone();
                changed[0] = foreign;
                tampered.push((k, changed));
            }
            tampered.push((k, ids[..ids.len() - 1].to_vec()));
            tampered.push((shown.sets().len(), ids.clone()));
            for (at, bad) in tampered {
                assert!(
                    shown.set(at).and_then(|set| set.select(&bad)).is_err(),
                    "P-foreign selection accepted: set {at} {bad:?}"
                );
                tally.add("foreign selections refused");
            }
        }
    }
    // Both Choice::First and Choice::LetChoose open on the same default selection and offer the
    // exact same set of selections with zero duplicates.
    assert_eq!(
        first_selections.first(),
        choose_selections.first(),
        "P-same default selection"
    );
    let mut first_sorted = first_selections.clone();
    first_sorted.sort();
    let mut first_unique = first_sorted.clone();
    first_unique.dedup();
    assert_eq!(
        first_unique.len(),
        first_selections.len(),
        "P-unique First selections"
    );
    let mut choose_sorted = choose_selections.clone();
    choose_sorted.sort();
    let mut choose_unique = choose_sorted.clone();
    choose_unique.dedup();
    assert_eq!(
        choose_unique.len(),
        choose_selections.len(),
        "P-unique LetChoose selections"
    );
    assert_eq!(first_sorted, choose_sorted, "P-choice set parity");
}
