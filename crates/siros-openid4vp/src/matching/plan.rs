//! The common platform-neutral consent plan shared by every consent UI (Wallet UI and DC-API /
//! Android Credential Manager).
//!
//! [`ConsentPlans::of`] turns a matched request's factored [`Consent`] and drawn [`Views`] into
//! disjoint [`ConsentPlan`] alternatives, each holding ordered [`ConsentSlot`]s with uniform
//! [`TransactionBlock`]s and [`CredentialOption`]s. Both Android Credential Manager
//! (`siros-credman`) and the Wallet consent UI (`siros-consent-ui`) consume this exact structure
//! before projecting to their platform-specific components.

use rustc_hash::FxHashSet;
use siros_explain::Explain;
use siros_i18n::Context;

use super::{Consent, EntryView, Match, Pick, RecordId, Views};
use crate::consent::{CardVisual, TransactionBlock, UiLabels, wallet_ui_labels};
use crate::detail;
use crate::ids::{CredentialId, FormatId};
use crate::plugins::{Fault, caused, fault};
use crate::product::product;
use crate::request::{Multiplicity, QueryIndex, QuerySet};
use crate::rows::DisplayItem;

/// One candidate credential or proof option inside a [`ConsentSlot`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialOption {
    /// Opaque record identifier returned on confirm and accepted by `Prepared::prepare`.
    pub id: RecordId,
    /// Stored credential identifier grouping multiple claim-set options of the same credential.
    pub credential_id: CredentialId<'static>,
    /// Credential Format Identifier (e.g. `"dc+sd-jwt"`, `"mso_mdoc"`, `"zkp_req"`).
    pub format: FormatId<'static>,
    /// Credential or proof type identifier: `vct`, `docType`, or ZKP `system_id`.
    pub r#type: String,
    /// Card visual metadata (title, subtitle, description, icon, colors, background image).
    pub card: CardVisual,
    /// Disclosed claims or ZKP proof statements.
    pub items: Vec<DisplayItem>,
}

/// One independent consent slot in a [`ConsentPlan`].
///
/// Invariants guaranteed by [`ConsentPlans::of`]:
/// - `options` is non-empty.
/// - Every option in `options` shares `transaction` identically (either all `None` or all equal
///   `Some(tx)`).
/// - When `transaction.is_some()`, `multiple` is `false` (C3: one confirmation carries at most one
///   transaction-bearing credential).
/// - Every index in `selected` is `< options.len()`, and `selected` satisfies `required` and
///   `multiple` (with distinct `credential_id`s when `multiple` is `true`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsentSlot {
    /// `false` when the End-User may skip this slot (∅ is allowed).
    pub required: bool,
    /// `false` → pick 1 (or 0 if `!required`); `true` → pick >= 1 options with distinct
    /// `credential_id`s (or 0 if `!required`).
    pub multiple: bool,
    /// Pre-selected indices into `options` (`[0]`, picker handoff, or `[]` when skipping is the
    /// default).
    pub selected: Vec<usize>,
    /// Optional transaction block shared identically by every option in `options`.
    pub transaction: Option<TransactionBlock>,
    /// Candidate credential or proof options in request and wallet order.
    pub options: Vec<CredentialOption>,
}

/// One complete consent plan: an ordered list of independent [`ConsentSlot`]s.
///
/// Invariant guaranteed by [`ConsentPlans::of`]: at most one slot in `slots` carries a
/// [`TransactionBlock`] (C3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsentPlan {
    /// Ordered slots of this plan. Empty only when every credential set is optional and the wallet
    /// holds no candidate for any of them.
    pub slots: Vec<ConsentSlot>,
}

/// The platform-neutral consent structure shared by Wallet UI and DC-API.
///
/// Most requests yield a single plan (`plans.len() == 1`). Multiple plans arise only when the
/// request's DCQL alternatives do not factor into one slot list (for example a coupled multi-query
/// disjunction `[[A, B], [C]]`), or when options within a slot bind different
/// [`TransactionBlock`]s (PaSO Core §7.4.2 fallback), which partition into separate plans so
/// [`ConsentSlot::transaction`] is never ambiguous.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsentPlans {
    /// Root wallet default page UI labels, resolved exclusively from [`wallet_ui_labels`].
    pub ui_labels: UiLabels,
    /// Disjoint alternative consent plans in request order (the first plan is the request default).
    pub plans: Vec<ConsentPlan>,
}

/// A handoff selection from an external picker (such as DC-API / Android Credential Manager) that
/// matches no plan in [`ConsentPlans`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Explain)]
pub enum HandoffError {
    /// The same record id appeared more than once in the handoff selection.
    #[error("duplicate handoff record id {id}")]
    #[explain(id = "consent_plan.handoff_duplicate")]
    DuplicateId {
        /// The duplicated record id.
        id: String,
    },
    /// No plan in the consent satisfies the handed-off record ids.
    #[error("handed-off record ids match no consent plan")]
    #[explain(id = "consent_plan.handoff_no_match")]
    NoMatchingPlan,
}

/// A selection against a [`ConsentPlan`] that breaks the plan's slot or transaction rules.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Explain)]
pub enum PlanSelectionError {
    /// The number of slot selections does not equal the plan's slot count.
    #[error("got {got} slot selections for {expected} slots")]
    #[explain(id = "consent_plan.slot_count")]
    SlotCount {
        /// The number of slot selections given.
        got: usize,
        /// The plan's number of slots.
        expected: usize,
    },
    /// A chosen option index is out of range for its slot.
    #[error("slot {slot}: option index {index} out of range ({len})")]
    #[explain(id = "consent_plan.option_out_of_range")]
    OptionOutOfRange {
        /// The slot position.
        slot: usize,
        /// The invalid option index.
        index: usize,
        /// The number of options in the slot.
        len: usize,
    },
    /// The same option index was selected twice in one slot.
    #[error("slot {slot}: option index {index} selected more than once")]
    #[explain(id = "consent_plan.duplicate_option")]
    DuplicateOption {
        /// The slot position.
        slot: usize,
        /// The repeated option index.
        index: usize,
    },
    /// A required slot has no selected option.
    #[error("slot {slot} is required")]
    #[explain(id = "consent_plan.required_slot_empty")]
    RequiredSlotEmpty {
        /// The slot position.
        slot: usize,
    },
    /// More than one option was selected in a single-choice slot.
    #[error("slot {slot}: selected {count} options in a single-choice slot")]
    #[explain(id = "consent_plan.multiple_not_allowed")]
    MultipleNotAllowed {
        /// The slot position.
        slot: usize,
        /// The number of selected options.
        count: usize,
    },
    /// Two options of the same stored credential were selected in a `multiple` slot.
    #[error("slot {slot}: credential {credential_id} selected more than once")]
    #[explain(id = "consent_plan.duplicate_credential")]
    DuplicateCredential {
        /// The slot position.
        slot: usize,
        /// The repeated credential identifier.
        credential_id: String,
    },
    /// A record id does not belong to any option in the plan.
    #[error("record id {id} is not an option of this plan")]
    #[explain(id = "consent_plan.unknown_option")]
    UnknownOption {
        /// The unknown record id.
        id: String,
    },
    /// The same record id appeared more than once in `ids`.
    #[error("record id {id} appeared more than once")]
    #[explain(id = "consent_plan.duplicate_id")]
    DuplicateId {
        /// The duplicated record id.
        id: String,
    },
    /// More than one selected slot carries a transaction (C3).
    #[error("two chosen entries carry transactions; one confirmation carries one")]
    #[explain(id = "consent_plan.two_transactions")]
    TwoTransactions,
}

impl ConsentPlans {
    /// Builds the common consent plans for a matched request from its factored [`Consent`] and
    /// drawn [`Views`]. `context` resolves the wallet's default page [`UiLabels`].
    ///
    /// # Errors
    ///
    /// [`Fault`] if `context` cannot resolve the wallet's default UI labels, if a matched pick has
    /// no entry in `views`, or if a plan would violate C3 (more than one transaction-bearing slot).
    pub fn of(
        matched: &Match<'_>,
        views: &Views<'_>,
        consent: &Consent,
        context: &Context,
    ) -> Result<Self, Fault> {
        let ui_labels = wallet_ui_labels(context)
            .map_err(|error| caused(detail!("wallet default ui_labels"), error))?;
        let mut per_consent_slot: Vec<Vec<Vec<ConsentSlot>>> =
            Vec::with_capacity(consent.slots().len());
        for slot in consent.slots() {
            per_consent_slot.push(slot_branches(matched, views, slot.options())?);
        }
        let plans: Vec<ConsentPlan> = product(&per_consent_slot)
            .into_iter()
            .map(|combo| {
                let slots: Vec<ConsentSlot> = combo.into_iter().flatten().collect();
                let tx_count = slots
                    .iter()
                    .filter(|slot| slot.transaction.is_some())
                    .count();
                if tx_count > 1 {
                    return Err(fault(detail!(
                        "consent plan has {tx_count} transaction-bearing slots"
                    )));
                }
                Ok(ConsentPlan { slots })
            })
            .collect::<Result<Vec<_>, Fault>>()?;
        Ok(Self { ui_labels, plans })
    }

    /// The default (first) consent plan, in request order.
    #[must_use]
    pub fn default_plan(&self) -> Option<&ConsentPlan> {
        self.plans.first()
    }

    /// Locates the plan matching a picker handoff's selected record ids (for example from DC-API /
    /// Android Credential Manager) and returns a copy of that plan with each slot's `selected`
    /// indices pre-populated to match `ids`.
    ///
    /// # Errors
    ///
    /// - [`HandoffError::DuplicateId`] if `ids` repeats a record id.
    /// - [`HandoffError::NoMatchingPlan`] if no plan validly accepts `ids`.
    pub fn with_handoff(&self, ids: &[&str]) -> Result<ConsentPlan, HandoffError> {
        let mut seen = FxHashSet::default();
        for id in ids {
            if !seen.insert(*id) {
                return Err(HandoffError::DuplicateId {
                    id: (*id).to_owned(),
                });
            }
        }
        for plan in &self.plans {
            if let Ok(chosen) = plan.locate_ids(ids)
                && plan.select(&chosen).is_ok()
            {
                let slots = plan
                    .slots
                    .iter()
                    .zip(chosen)
                    .map(|(slot, selected)| ConsentSlot {
                        selected,
                        ..slot.clone()
                    })
                    .collect();
                return Ok(ConsentPlan { slots });
            }
        }
        Err(HandoffError::NoMatchingPlan)
    }
}

impl ConsentPlan {
    /// The record ids currently pre-selected across all slots of this plan, in slot and selection
    /// order.
    #[must_use]
    pub fn selected_ids(&self) -> Vec<&str> {
        self.slots
            .iter()
            .flat_map(|slot| {
                slot.selected
                    .iter()
                    .filter_map(|&index| slot.options.get(index))
                    .map(|option| option.id.as_str())
            })
            .collect()
    }

    /// The transaction block of this plan, if one of its slots carries a transaction.
    #[must_use]
    pub fn transaction(&self) -> Option<&TransactionBlock> {
        self.slots.iter().find_map(|slot| slot.transaction.as_ref())
    }

    /// Validates per-slot option indices against `slots` and returns the selected [`RecordId`]s in
    /// slot order, ready to pass to `Prepared::prepare`.
    ///
    /// # Errors
    ///
    /// [`PlanSelectionError`] if `chosen` breaks slot count, range, required, multiplicity,
    /// distinct-credential, or C3 single-transaction rules.
    pub fn select_slots<'s>(
        slots: &'s [ConsentSlot],
        chosen: &[Vec<usize>],
    ) -> Result<Vec<&'s RecordId>, PlanSelectionError> {
        if chosen.len() != slots.len() {
            return Err(PlanSelectionError::SlotCount {
                got: chosen.len(),
                expected: slots.len(),
            });
        }
        let mut selected_ids = Vec::new();
        let mut tx_slots = 0usize;
        for (slot_index, (slot, picks)) in slots.iter().zip(chosen).enumerate() {
            if slot.required && picks.is_empty() {
                return Err(PlanSelectionError::RequiredSlotEmpty { slot: slot_index });
            }
            if !slot.multiple && picks.len() > 1 {
                return Err(PlanSelectionError::MultipleNotAllowed {
                    slot: slot_index,
                    count: picks.len(),
                });
            }
            if !picks.is_empty() && slot.transaction.is_some() {
                tx_slots += 1;
                if tx_slots > 1 {
                    return Err(PlanSelectionError::TwoTransactions);
                }
            }
            let mut seen_indices = FxHashSet::default();
            let mut seen_credentials = FxHashSet::default();
            for &opt_index in picks {
                if !seen_indices.insert(opt_index) {
                    return Err(PlanSelectionError::DuplicateOption {
                        slot: slot_index,
                        index: opt_index,
                    });
                }
                let option =
                    slot.options
                        .get(opt_index)
                        .ok_or(PlanSelectionError::OptionOutOfRange {
                            slot: slot_index,
                            index: opt_index,
                            len: slot.options.len(),
                        })?;
                if slot.multiple && !seen_credentials.insert(option.credential_id.as_str()) {
                    return Err(PlanSelectionError::DuplicateCredential {
                        slot: slot_index,
                        credential_id: option.credential_id.as_str().to_owned(),
                    });
                }
                selected_ids.push(&option.id);
            }
        }
        Ok(selected_ids)
    }

    /// Validates per-slot option indices and returns the selected [`RecordId`]s in slot order,
    /// ready to pass to `Prepared::prepare`.
    ///
    /// # Errors
    ///
    /// [`PlanSelectionError`] if `chosen` breaks slot count, range, required, multiplicity,
    /// distinct-credential, or C3 single-transaction rules.
    pub fn select(&self, chosen: &[Vec<usize>]) -> Result<Vec<&RecordId>, PlanSelectionError> {
        Self::select_slots(&self.slots, chosen)
    }

    /// Validates a flat slice of chosen record ids against `slots` and returns the validated
    /// [`RecordId`]s in canonical slot order, ready for `Prepared::prepare`.
    ///
    /// # Errors
    ///
    /// [`PlanSelectionError`] if any id is duplicated, unknown to `slots`, or violates slot
    /// constraints.
    pub fn select_slot_ids<'s>(
        slots: &'s [ConsentSlot],
        ids: &[&str],
    ) -> Result<Vec<&'s RecordId>, PlanSelectionError> {
        let chosen = locate_slot_ids(slots, ids)?;
        Self::select_slots(slots, &chosen)
    }

    /// Validates a flat slice of chosen record ids against this plan and returns the validated
    /// [`RecordId`]s in canonical slot order, ready for `Prepared::prepare`.
    ///
    /// # Errors
    ///
    /// [`PlanSelectionError`] if any id is duplicated, unknown to this plan, or violates slot
    /// constraints.
    pub fn select_ids(&self, ids: &[&str]) -> Result<Vec<&RecordId>, PlanSelectionError> {
        Self::select_slot_ids(&self.slots, ids)
    }

    /// Maps each record id in `ids` to its `(slot_index, option_index)` in this plan.
    fn locate_ids(&self, ids: &[&str]) -> Result<Vec<Vec<usize>>, PlanSelectionError> {
        locate_slot_ids(&self.slots, ids)
    }
}

/// Maps each record id in `ids` to its `(slot_index, option_index)` across `slots`.
fn locate_slot_ids(
    slots: &[ConsentSlot],
    ids: &[&str],
) -> Result<Vec<Vec<usize>>, PlanSelectionError> {
    let mut seen = FxHashSet::default();
    let mut chosen: Vec<Vec<usize>> = vec![Vec::new(); slots.len()];
    for id in ids {
        if !seen.insert(*id) {
            return Err(PlanSelectionError::DuplicateId {
                id: (*id).to_owned(),
            });
        }
        let found = slots.iter().enumerate().find_map(|(s_idx, slot)| {
            slot.options
                .iter()
                .position(|option| option.id.as_str() == *id)
                .map(|o_idx| (s_idx, o_idx))
        });
        let Some((s_idx, o_idx)) = found else {
            return Err(PlanSelectionError::UnknownOption {
                id: (*id).to_owned(),
            });
        };
        if let Some(bucket) = chosen.get_mut(s_idx) {
            bucket.push(o_idx);
        }
    }
    for bucket in &mut chosen {
        bucket.sort_unstable();
    }
    Ok(chosen)
}

/// The queries of a `QuerySet` in the order they first appear across the request's alternatives.
fn ordered(matched: &Match<'_>, option: QuerySet) -> Vec<QueryIndex> {
    matched
        .accepted()
        .request()
        .query_order()
        .iter()
        .copied()
        .filter(|query| option.contains(*query))
        .collect()
}

/// Builds a [`CredentialOption`] from a drawn [`EntryView`].
fn credential_option(view: &EntryView<'_>) -> CredentialOption {
    let drawn = view.entry.drawn();
    CredentialOption {
        id: view.record.id().clone(),
        credential_id: view.record.credential().clone().into_owned(),
        format: view.entry.format().clone(),
        r#type: drawn.credential_type.clone(),
        card: drawn.card.clone(),
        items: drawn.items.clone(),
    }
}

/// Builds the single-slot branches for one query `query`, partitioning candidates by distinct
/// `Option<TransactionBlock>` so every option in a [`ConsentSlot`] shares `slot.transaction`
/// identically.
fn query_slots(
    matched: &Match<'_>,
    views: &Views<'_>,
    query: QueryIndex,
) -> Result<Vec<ConsentSlot>, Fault> {
    let mut entry_views: Vec<&EntryView<'_>> = Vec::new();
    for (candidate_index, candidate) in matched.indexed_candidates(query) {
        for &option in &candidate.options {
            let pick = Pick {
                query,
                candidate: candidate_index,
                option,
            };
            let view = views
                .get(pick)
                .ok_or_else(|| fault(detail!("{missing:?} has no view", missing = pick)))?;
            entry_views.push(view);
        }
    }
    if entry_views.is_empty() {
        return Err(fault(detail!(
            "query {query} in consent has no views",
            query = query.get()
        )));
    }
    let query_multiple = matched
        .accepted()
        .request()
        .query(query)
        .is_some_and(|q| q.multiple() == Multiplicity::Many);
    let any_transaction = entry_views
        .iter()
        .any(|view| view.entry.transaction().is_some());
    // C3: a transaction-bearing query admits at most one credential per confirmation.
    if query_multiple && !any_transaction {
        let options = entry_views
            .into_iter()
            .map(credential_option)
            .collect::<Vec<_>>();
        return Ok(vec![ConsentSlot {
            required: true,
            multiple: true,
            selected: vec![0],
            transaction: None,
            options,
        }]);
    }
    // Group by equal `Option<&TransactionBlock>` in first-seen order.
    let mut groups: Vec<(Option<&TransactionBlock>, Vec<CredentialOption>)> = Vec::new();
    for view in entry_views {
        let tx = view.entry.transaction();
        let option = credential_option(view);
        if let Some((_, options)) = groups.iter_mut().find(|(group_tx, _)| *group_tx == tx) {
            options.push(option);
        } else {
            groups.push((tx, vec![option]));
        }
    }
    Ok(groups
        .into_iter()
        .map(|(tx, options)| ConsentSlot {
            required: true,
            multiple: false,
            selected: vec![0],
            transaction: tx.cloned(),
            options,
        })
        .collect())
}

/// Builds the disjoint slot-sequence branches for one factored `Consent::Slot`.
fn slot_branches(
    matched: &Match<'_>,
    views: &Views<'_>,
    options: &[QuerySet],
) -> Result<Vec<Vec<ConsentSlot>>, Fault> {
    let mut branches: Vec<Vec<ConsentSlot>> = Vec::new();
    // Indices in `branches` of single-slot non-multiple branches in the current consecutive run
    // that can absorb subsequent singleton alternatives carrying an equal `Option<TransactionBlock>`.
    let mut open_run: Vec<usize> = Vec::new();
    let mut saw_empty = false;
    let mut empty_before_non_empty = false;

    for &option in options {
        if option.is_empty() {
            if branches.is_empty() {
                empty_before_non_empty = true;
            }
            saw_empty = true;
            continue;
        }
        let queries = ordered(matched, option);
        let mut per_query: Vec<Vec<ConsentSlot>> = Vec::with_capacity(queries.len());
        for q in queries {
            per_query.push(query_slots(matched, views, q)?);
        }
        if per_query.len() == 1 {
            let slots = per_query.into_iter().next().unwrap_or_default();
            for slot in slots {
                if slot.multiple {
                    branches.push(vec![slot]);
                    open_run.clear();
                    continue;
                }
                let target = open_run.iter().copied().find(|&idx| {
                    branches
                        .get(idx)
                        .and_then(|b| b.first())
                        .is_some_and(|existing| {
                            !existing.multiple && existing.transaction == slot.transaction
                        })
                });
                if let Some(existing) = target
                    .and_then(|idx| branches.get_mut(idx))
                    .and_then(|b| b.first_mut())
                {
                    existing.options.extend(slot.options);
                } else {
                    let idx = branches.len();
                    branches.push(vec![slot]);
                    open_run.push(idx);
                }
            }
        } else {
            open_run.clear();
            for combo in product(&per_query) {
                branches.push(combo);
            }
        }
    }

    if saw_empty {
        if branches.is_empty() {
            branches.push(Vec::new());
        } else if empty_before_non_empty {
            match branches.first_mut().map(Vec::as_mut_slice) {
                Some([single]) => {
                    single.required = false;
                    single.selected.clear();
                }
                _ => {
                    let mut with_empty = Vec::with_capacity(branches.len() + 1);
                    with_empty.push(Vec::new());
                    with_empty.extend(branches);
                    branches = with_empty;
                }
            }
        } else {
            match branches.last_mut().map(Vec::as_mut_slice) {
                Some([single]) => {
                    single.required = false;
                }
                _ => branches.push(Vec::new()),
            }
        }
    }

    Ok(branches)
}
