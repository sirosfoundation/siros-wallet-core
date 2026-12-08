//! check_props.py `check_display`: the consent plans as Credential Manager shows them, for either
//! choice of the wallet and under every `Preselection`: static slots first, then the plan's slots.
//! Each selection parses back from Credential Manager's ids, holds one transaction at most and
//! hands off to the plans. The selections are exactly those the plans accept, each once. The first
//! set opens on the plan's default. Foreign ids are refused. Past the set bound, LetChoose takes
//! First's shape, and a First display is refused. Each selection of the preselecting shape gets its
//! response, under the case's `Preselection`.

use siros_credman::{Choice as Shown, Display, display};
use siros_openid4vp::consent::{ConsentPlan, ConsentPlans, MAX_PLANS, TransactionBlock};
use siros_openid4vp::matching::{Consent, Match, Views};
use siros_openid4vp::rows::{Choice, Preselection};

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

/// Every index set of `0..n` in ascending order: all of them when `multiple`, else none or one.
fn index_sets(n: usize, multiple: bool) -> Vec<Vec<usize>> {
    if !multiple {
        return std::iter::once(Vec::new())
            .chain((0..n).map(|at| vec![at]))
            .collect();
    }
    (0..1_usize << n)
        .map(|bits| (0..n).filter(|at| bits & (1 << at) != 0).collect())
        .collect()
}

/// Every selection `plan` accepts, as the record ids `ConsentPlan::select` gives for each index
/// set its slots allow.
fn accepted<'v>(plan: &ConsentPlan<'v>) -> Vec<Vec<&'v str>> {
    let per_slot: Vec<Vec<Vec<usize>>> = plan
        .slots()
        .iter()
        .map(|slot| index_sets(slot.options().len(), slot.multiple()))
        .collect();
    product(&per_slot)
        .into_iter()
        .filter_map(|chosen| {
            let chosen: Vec<Vec<usize>> = chosen.into_iter().cloned().collect();
            plan.select(&chosen).ok()
        })
        .map(|ids| ids.into_iter().map(|id| id.as_str()).collect())
        .collect()
}

/// The ids of each choice of each slot of each set of `shown`.
fn ids<'v>(shown: &Display<'v>) -> Vec<Vec<Vec<&'v str>>> {
    shown
        .sets()
        .iter()
        .map(|set| {
            set.iter()
                .map(|slot| slot.iter().map(|choice| choice.id().as_str()).collect())
                .collect()
        })
        .collect()
}

/// The record ids that the first set of `shown` opens on.
fn opened<'v>(shown: &Display<'v>) -> Vec<&'v str> {
    shown.sets()[0]
        .iter()
        .filter_map(|slot| match slot[0] {
            Shown::Option(option) => Some(option.id().as_str()),
            Shown::Static(_) | Shown::Nothing => None,
        })
        .collect()
}

/// Checks the common `ConsentPlans` and its Credential Manager display for a case whose consent
/// the wallet can meet, under each `Preselection`.
pub fn check(case: &Case<'_>, matched: &Match<'_>, views: &Views<'_>, tally: &mut Tally) {
    let Some(consent) = Consent::of(matched) else {
        return;
    };
    for policy in [
        Preselection::Nothing,
        Preselection::First,
        Preselection::All,
    ] {
        let env = case.env.clone().with_preselection(policy);
        let plans = ConsentPlans::of(matched, views, &consent, &env).expect("consent plans");
        check_policy(case, matched, views, (policy, &plans), tally);
    }
}

/// Checks the display in either shape of the plans under `policy`. Each selection of the
/// preselecting shape gets its response under the case's own policy.
fn check_policy(
    case: &Case<'_>,
    matched: &Match<'_>,
    views: &Views<'_>,
    (policy, plans): (Preselection, &ConsentPlans<'_>),
    tally: &mut Tally,
) {
    let responds = policy == case.env.preselection();
    let default = plans.default_plan().selected_ids();
    let mut want: Vec<Vec<&str>> = plans.plans().flat_map(accepted).collect();
    want.sort_unstable();
    // Phase 2's host for the case, every response drawing on its identifiers in turn.
    let host = generate::host(case.unusable);
    let statics = case.statics;
    let first = display(plans, Choice::First, statics)
        .ok()
        .map(|shown| ids(&shown));
    for choice in [Choice::First, Choice::LetChoose] {
        // A LetChoose set is one selection, and a First set offers one or more. So LetChoose's own
        // shape holds more sets than the bound exactly when the plans accept more selections, and
        // only then can First's. Past the bound, LetChoose takes First's shape.
        let Ok(shown) = display(plans, choice, statics) else {
            assert!(
                want.len() > MAX_PLANS && first.is_none(),
                "P-only First's shape past the bound is refused: {policy:?} {choice:?}"
            );
            tally.add("displays past the set bound");
            continue;
        };
        if choice == Choice::LetChoose && want.len() > MAX_PLANS {
            assert_eq!(
                Some(ids(&shown)),
                first,
                "P-LetChoose past the bound takes First's shape: {policy:?}"
            );
            tally.add("LetChoose displays in First's shape");
        }
        // Either shape opens on the default plan's preselection (PaSO Core §7.4.1).
        assert_eq!(
            opened(&shown),
            default,
            "P-the display opens on the plan's default: {policy:?} {choice:?}"
        );
        let mut selections: Vec<Vec<&str>> = Vec::new();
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
                // transaction at most (C3).
                let selection = shown
                    .set(k)
                    .and_then(|set| set.select(&ids))
                    .unwrap_or_else(|e| panic!("P-selection parses back: {e}"));
                let options: Vec<_> = combo
                    .iter()
                    .filter_map(|choice| match choice {
                        Shown::Option(option) => Some(option),
                        Shown::Static(_) | Shown::Nothing => None,
                    })
                    .collect();
                let records: Vec<&str> =
                    options.iter().map(|option| option.id().as_str()).collect();
                assert_eq!(selection.ids(), records, "P-selection parses back");
                let applying: Vec<&TransactionBlock> = options
                    .iter()
                    .filter_map(|option| option.transaction())
                    .collect();
                assert!(applying.len() <= 1, "P-one transaction per selection");
                assert_eq!(
                    selection.transaction(),
                    applying.first().copied(),
                    "P-transaction of the selection"
                );
                // Every selection hands off to the plans, preselected in the Wallet UI.
                let handed = plans.with_handoff(&records).unwrap_or_else(|e| {
                    panic!("P-credman selection hands off to ConsentPlans: {e} ({records:?})")
                });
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
                if responds && choice == Choice::First {
                    let defaults = combo
                        .iter()
                        .zip(slots)
                        .all(|(chosen, slot)| std::ptr::eq(*chosen, &slot[0]));
                    response::check(case, matched, views, &records, &host, defaults, tally);
                }
                selections.push(records);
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
        // Each shape offers every selection the plans accept, each once.
        selections.sort_unstable();
        assert!(
            selections.windows(2).all(|pair| pair[0] != pair[1]),
            "P-each selection once: {policy:?} {choice:?}"
        );
        assert_eq!(
            selections, want,
            "P-the plans' selections: {policy:?} {choice:?}"
        );
    }
}
