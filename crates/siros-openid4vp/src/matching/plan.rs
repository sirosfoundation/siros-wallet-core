//! The wallet's consent plans, including reviews opened from Android discovery.
//! A plan is one way to answer the request. It holds independent [`ConsentSlot`]s, and each slot
//! holds the [`CredentialOption`]s the End-User chooses among. Shared entries keep the reviewed choices alive
//! across callbacks without retaining the matching wallet or its credentials.

use std::sync::Arc;

use rustc_hash::FxHashSet;
use siros_explain::Explain;

use super::{Consent, Match, Pick, RecordId, UnmetCode, Views};
use crate::consent::{ConsentEntry, DrawnCard, TransactionBlock};
use crate::detail;
use crate::ids::{CredentialId, FormatId};
use crate::plugins::{Fault, fault};
use crate::product::product;
use crate::request::{Multiplicity, QueryIndex, QuerySet};
use crate::rows::{Env, Preselection};

/// The most plans one consent holds: 256. The bound is the wallet's own rule. Each slot of the
/// consent multiplies the count by its branches. A slot gains branches from:
/// - an option of several queries;
/// - candidates that bind different transactions;
/// - a `multiple` query among its options;
/// - ∅ beside an option of several queries.
pub const MAX_PLANS: usize = 256;

/// A credential the End-User can choose in a [`ConsentSlot`]: one candidate with one option it
/// answers, read from its [`super::EntryView`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialOption(Arc<PlanEntry>);

#[derive(Debug, PartialEq, Eq)]
struct PlanEntry {
    id: RecordId,
    credential: CredentialId<'static>,
    query: QueryIndex,
    entry: ConsentEntry,
}

impl CredentialOption {
    /// Position in the original DCQL credentials array, independent of display order.
    #[must_use]
    pub fn query_index(&self) -> QueryIndex {
        self.0.query
    }

    /// The record id that `Prepared::prepare` takes.
    #[must_use]
    pub fn id(&self) -> &RecordId {
        &self.0.id
    }

    /// The stored credential. Its options in one slot answer different options of the query.
    #[must_use]
    pub fn credential_id(&self) -> &CredentialId<'static> {
        &self.0.credential
    }

    /// The query's Credential Format Identifier.
    #[must_use]
    pub fn format(&self) -> &FormatId<'static> {
        self.0.entry.format()
    }

    /// The card and the items the option discloses.
    #[must_use]
    pub fn drawn(&self) -> &DrawnCard {
        self.0.entry.drawn()
    }

    /// The transaction the option authorizes: its slot's, [`ConsentSlot::transaction`].
    #[must_use]
    pub fn transaction(&self) -> Option<&TransactionBlock> {
        self.0.entry.transaction()
    }
}

/// One independent choice of a [`ConsentPlan`]. Only [`ConsentPlans::of`] and
/// [`ConsentPlans::with_handoff`] make one, with at least one option. Every option authorizes the
/// slot's transaction. A slot with a transaction is single-choice (C3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsentSlot {
    required: bool,
    multiple: bool,
    selected: Vec<usize>,
    options: Vec<CredentialOption>,
}

impl ConsentSlot {
    /// Whether the End-User must choose an option. An optional slot offers "none" (∅).
    #[must_use]
    pub const fn required(&self) -> bool {
        self.required
    }

    /// Whether the End-User may choose several options, each of another credential (OpenID4VP
    /// 1.0 §6.1 `multiple`).
    #[must_use]
    pub const fn multiple(&self) -> bool {
        self.multiple
    }

    /// The positions in [`Self::options`] the slot preselects, in ascending order. A plan of
    /// [`ConsentPlans::of`] preselects the first alternative's selection (PaSO Core §7.4.1):
    /// - a single-choice slot preselects its first option;
    /// - a `multiple` slot preselects what the wallet's [`Preselection`] gives. A required slot
    ///   that the policy leaves empty preselects its first option;
    /// - an optional slot that the first alternative omits preselects nothing, whatever the
    ///   [`Preselection`].
    ///
    /// A plan of [`ConsentPlans::with_handoff`] preselects wallet record ids.
    #[must_use]
    pub fn selected(&self) -> &[usize] {
        &self.selected
    }

    /// The transaction every option authorizes.
    #[must_use]
    pub fn transaction(&self) -> Option<&TransactionBlock> {
        self.options.first().and_then(CredentialOption::transaction)
    }

    /// The options, in the request's order of queries, then the wallet's order of candidates.
    #[must_use]
    pub fn options(&self) -> &[CredentialOption] {
        &self.options
    }
}

/// One way to answer the request: its independent slots in request order. At most one slot holds
/// a transaction (C3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsentPlan {
    slots: Vec<ConsentSlot>,
}

/// The consent plans of a matched request: the default plan, then the others. The request's
/// alternatives usually factor into one plan. More plans arise from:
/// - an option that names several queries;
/// - candidates that bind different transactions: PaSO Core §7.4.2 step 2 binds each credential's
///   first compatible entry, so an older type serves as a fallback (Annex A.7);
/// - a `multiple` query among a slot's options, which opens its own branch;
/// - ∅ beside an option of several queries, which adds a branch of no slot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsentPlans {
    default: ConsentPlan,
    /// The other plans in request order.
    others: Vec<ConsentPlan>,
}

/// Exact record identities from one displayed plan, in slot and choice order.
/// Each id binds its query, credential, request digest and disclosure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Selection(Vec<RecordId>);

impl Selection {
    /// The records to present together.
    #[must_use]
    pub fn records(&self) -> &[RecordId] {
        &self.0
    }
}

/// A consent of more plans than [`MAX_PLANS`]. The count depends on the credentials the wallet
/// holds and on their `values` matches. The wallet therefore shows this state to the End-User,
/// then answers [`Self::unmet`] (OpenID4VP 1.0 §15.4.1, §15.9).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error, Explain)]
#[error("the consent holds more than {} plans, the wallet's bound", MAX_PLANS)]
#[explain(id = "consent_plan.too_many")]
pub struct TooManyPlans;

impl TooManyPlans {
    /// `access_denied`, which a Verifier cannot tell from a decline. The wallet sends it through
    /// `Route::unmet`.
    #[must_use]
    pub const fn unmet(self) -> UnmetCode {
        UnmetCode::AccessDenied
    }
}

/// Why a matched request has no consent plans.
#[derive(Debug, thiserror::Error, Explain)]
pub enum Unplanned {
    /// The consent breaks the wallet's bound. The wallet tells the End-User, then answers
    /// [`TooManyPlans::unmet`].
    #[error(transparent)]
    TooMany(#[from] TooManyPlans),
    /// A pick of the match has no view, a query of the consent has no view, a plan would hold two
    /// transactions, or the branches make no plan.
    #[error(transparent)]
    Fault(#[from] Fault),
}

/// A picker's handoff that matches no plan in [`ConsentPlans`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Explain)]
pub enum HandoffError {
    /// The same record id appeared more than once in the handoff selection.
    #[error("duplicate handoff record id {id}")]
    #[explain(id = "consent_plan.handoff_duplicate")]
    DuplicateId {
        /// The duplicated record id.
        id: String,
    },
    /// No plan in the consent accepts the handed-off record ids.
    #[error("handed-off record ids match no consent plan")]
    #[explain(id = "consent_plan.handoff_no_match")]
    NoMatchingPlan,
}

/// A selection that breaks a [`ConsentPlan`]'s slot rules.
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
}

impl ConsentPlans {
    /// The plans of a matched request: the product of the branches of each slot of `consent`, in
    /// request order, at least one. `env` gives what a `multiple` slot preselects.
    ///
    /// # Errors
    ///
    /// - [`Unplanned::TooMany`]: the branches multiply to more than [`MAX_PLANS`] plans. `of`
    ///   counts them before it builds a plan.
    /// - [`Unplanned::Fault`]: a pick of `matched` has no view in `views`, a query of `consent`
    ///   has no view, a plan would hold two transactions, or the branches make no plan.
    pub fn of(
        matched: &Match<'_>,
        views: &Views<'_>,
        consent: &Consent,
        env: &Env,
    ) -> Result<Self, Unplanned> {
        let per_slot = consent
            .slots()
            .iter()
            .map(|slot| slot_branches(matched, views, slot.options(), env.preselection()))
            .collect::<Result<Vec<_>, Fault>>()?;
        // The count precedes the product (design doc, "The plan bound"; tests/limits.rs).
        let within = per_slot.iter().try_fold(1_usize, |count, branches| {
            count
                .checked_mul(branches.len())
                .filter(|count| *count <= MAX_PLANS)
        });
        if within.is_none() {
            return Err(TooManyPlans.into());
        }
        let mut plans = product(&per_slot).into_iter().map(|combination| {
            let slots: Vec<ConsentSlot> = combination.into_iter().flatten().collect();
            // C3: the request rules refuse an alternative of two queries transaction data
            // names (`matching::rules`, `one_transaction`). Every candidate of such a query
            // binds a transaction (`QueryMatcher::bind`).
            if slots
                .iter()
                .filter(|slot| slot.transaction().is_some())
                .count()
                > 1
            {
                return Err(fault(detail!("a consent plan holds two transactions")));
            }
            Ok(ConsentPlan { slots })
        });
        let Some(default) = plans.next() else {
            return Err(fault(detail!("a consent without a plan")).into());
        };
        Ok(Self {
            default: default?,
            others: plans.collect::<Result<Vec<_>, Fault>>()?,
        })
    }

    /// The plans in request order, the default first.
    pub fn plans(&self) -> impl Iterator<Item = &ConsentPlan> {
        std::iter::once(&self.default).chain(&self.others)
    }

    /// The first plan, which holds the first alternative's selection. PaSO Core §7.4.1: "The
    /// Wallet SHOULD default to the first alternative's selection for each slot." Every required
    /// slot preselects an option, so [`ConsentPlan::select_ids`] accepts the plan's
    /// [`ConsentPlan::selected_ids`].
    #[must_use]
    pub const fn default_plan(&self) -> &ConsentPlan {
        &self.default
    }

    /// Bind an answer to a single displayed plan. Preserve the user's order within each
    /// multiple slot and reject a reply that reorders the slots.
    #[must_use]
    pub fn selection(&self, ids: &[&str]) -> Option<Selection> {
        self.plans().find_map(|plan| {
            let chosen = plan.locate_ids(ids).ok()?;
            let records = plan.select(&chosen).ok()?;
            records
                .iter()
                .map(|record| record.as_str())
                .eq(ids.iter().copied())
                .then(|| Selection(records.into_iter().cloned().collect()))
        })
    }

    pub(super) fn unique_answer(&self) -> Option<Selection> {
        let slots = self.default.slots();
        if !self.others.is_empty()
            || slots.is_empty()
            || slots
                .iter()
                .any(|slot| !slot.required || slot.options.len() != 1)
        {
            return None;
        }
        self.selection(&self.default.selected_ids())
    }

    pub(super) fn for_picker(&self, slots: &[(QueryIndex, CredentialId<'_>)]) -> Option<Self> {
        // A picker cannot distinguish two disclosure options for the same credential.
        // Keep only a unique exact review. A new chooser needs a fresh interactive invocation.
        let mut candidates = self.plans().filter_map(|plan| plan.for_picker(slots));
        let default = candidates.next()?;
        candidates.next().is_none().then(|| Self {
            default,
            others: Vec::new(),
        })
    }

    /// The first plan accepting wallet record ids, with those ids preselected.
    /// For Android discovery references use [`super::Invocation::Picker`].
    ///
    /// # Errors
    ///
    /// - [`HandoffError::DuplicateId`] if `ids` repeats a record id.
    /// - [`HandoffError::NoMatchingPlan`] if no plan accepts `ids`.
    pub fn with_handoff(&self, ids: &[&str]) -> Result<ConsentPlan, HandoffError> {
        let mut seen = FxHashSet::default();
        for id in ids {
            if !seen.insert(*id) {
                return Err(HandoffError::DuplicateId {
                    id: (*id).to_owned(),
                });
            }
        }
        for plan in self.plans() {
            if let Ok(mut chosen) = plan.locate_ids(ids)
                && plan.select(&chosen).is_ok()
            {
                for bucket in &mut chosen {
                    bucket.sort_unstable();
                }
                let slots = plan
                    .slots
                    .iter()
                    .zip(chosen)
                    .map(|(slot, selected)| ConsentSlot {
                        required: slot.required,
                        multiple: slot.multiple,
                        selected,
                        options: slot.options.clone(),
                    })
                    .collect();
                return Ok(ConsentPlan { slots });
            }
        }
        Err(HandoffError::NoMatchingPlan)
    }
}

impl ConsentPlan {
    /// The slots in request order.
    #[must_use]
    pub fn slots(&self) -> &[ConsentSlot] {
        &self.slots
    }

    /// The record ids the slots preselect, in slot and selection order.
    #[must_use]
    pub fn selected_ids(&self) -> Vec<&str> {
        self.slots
            .iter()
            .flat_map(|slot| {
                slot.selected
                    .iter()
                    .filter_map(|&index| slot.options.get(index))
                    .map(|option| option.id().as_str())
            })
            .collect()
    }

    /// The record ids of the options `chosen` names per slot, in slot order, for
    /// `Prepared::prepare`.
    ///
    /// # Errors
    ///
    /// [`PlanSelectionError`] if `chosen` breaks the slot count, an option's range, a required
    /// slot, a single-choice slot, or a `multiple` slot's distinct credentials.
    pub fn select(&self, chosen: &[Vec<usize>]) -> Result<Vec<&RecordId>, PlanSelectionError> {
        if chosen.len() != self.slots.len() {
            return Err(PlanSelectionError::SlotCount {
                got: chosen.len(),
                expected: self.slots.len(),
            });
        }
        let mut selected_ids = Vec::new();
        for (slot_index, (slot, picks)) in self.slots.iter().zip(chosen).enumerate() {
            if slot.required && picks.is_empty() {
                return Err(PlanSelectionError::RequiredSlotEmpty { slot: slot_index });
            }
            if !slot.multiple && picks.len() > 1 {
                return Err(PlanSelectionError::MultipleNotAllowed {
                    slot: slot_index,
                    count: picks.len(),
                });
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
                if slot.multiple && !seen_credentials.insert(option.credential_id().as_str()) {
                    return Err(PlanSelectionError::DuplicateCredential {
                        slot: slot_index,
                        credential_id: option.credential_id().as_str().to_owned(),
                    });
                }
                selected_ids.push(option.id());
            }
        }
        Ok(selected_ids)
    }

    /// The record ids of `ids` in slot order, for `Prepared::prepare`.
    ///
    /// # Errors
    ///
    /// [`PlanSelectionError`] if an id repeats, is no option of this plan, or breaks a slot rule
    /// [`Self::select`] checks.
    pub fn select_ids(&self, ids: &[&str]) -> Result<Vec<&RecordId>, PlanSelectionError> {
        let chosen = self.locate_ids(ids)?;
        self.select(&chosen)
    }

    fn for_picker(&self, picks: &[(QueryIndex, CredentialId<'_>)]) -> Option<Self> {
        let mut pending = picks.iter().peekable();
        let mut slots = Vec::new();
        for slot in &self.slots {
            let mut matching = slot.options.iter().filter(|option| {
                pending.peek().is_some_and(|(query, id)| {
                    *query == option.query_index() && id == option.credential_id()
                })
            });
            match (matching.next(), matching.next()) {
                (Some(option), None) => {
                    slots.push(ConsentSlot {
                        required: true,
                        multiple: false,
                        selected: vec![0],
                        options: vec![option.clone()],
                    });
                    let _consumed = pending.next()?;
                }
                (None, None) if !slot.required => {}
                _ => return None,
            }
        }
        pending.next().is_none().then_some(Self { slots })
    }

    /// The positions of `ids` per slot in reply order.
    fn locate_ids(&self, ids: &[&str]) -> Result<Vec<Vec<usize>>, PlanSelectionError> {
        let mut seen = FxHashSet::default();
        let mut chosen: Vec<Vec<usize>> = vec![Vec::new(); self.slots.len()];
        for id in ids {
            if !seen.insert(*id) {
                return Err(PlanSelectionError::DuplicateId {
                    id: (*id).to_owned(),
                });
            }
            let found = chosen
                .iter_mut()
                .zip(&self.slots)
                .find_map(|(bucket, slot)| {
                    slot.options
                        .iter()
                        .position(|option| option.id().as_str() == *id)
                        .map(|position| (bucket, position))
                });
            let Some((bucket, position)) = found else {
                return Err(PlanSelectionError::UnknownOption {
                    id: (*id).to_owned(),
                });
            };
            bucket.push(position);
        }
        Ok(chosen)
    }
}

/// Where ∅ stands beside a slot among the options of its consent slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Need {
    /// No ∅: the End-User chooses an option.
    Required,
    /// ∅ after the slot's options: the slot is optional, and the first alternative holds it.
    Optional,
    /// ∅ first: the slot is optional, and the first alternative omits it.
    Omitted,
}

/// A plan slot before its preselection, which waits until the branches settle its [`Need`].
#[derive(Debug, Clone)]
struct Draft<'v> {
    need: Need,
    multiple: bool,
    transaction: Option<&'v TransactionBlock>,
    options: Vec<CredentialOption>,
}

impl<'v> Draft<'v> {
    /// The slot with the first alternative's selection (PaSO Core §7.4.1). A slot the first
    /// alternative omits preselects nothing.
    fn preselect(self, preselection: Preselection) -> ConsentSlot {
        let required = self.need == Need::Required;
        let selected = match (self.need, self.multiple) {
            (Need::Omitted, _) => Vec::new(),
            (Need::Required | Need::Optional, false) => vec![0],
            (Need::Required | Need::Optional, true) => {
                preselected(preselection, required, &self.options)
            }
        };
        ConsentSlot {
            required,
            multiple: self.multiple,
            selected,
            options: self.options,
        }
    }
}

/// What a `multiple` slot of `options` preselects under `preselection`. PaSO Core §7.4.1: "For
/// each slot the user selects one of the available credentials, or none if ∅ is present in that
/// slot." So a required slot preselects its first option where the policy gives nothing.
fn preselected(
    preselection: Preselection,
    required: bool,
    options: &[CredentialOption],
) -> Vec<usize> {
    match preselection {
        Preselection::Nothing if !required => Vec::new(),
        Preselection::Nothing | Preselection::First => vec![0],
        Preselection::All => {
            let mut seen = FxHashSet::default();
            options
                .iter()
                .enumerate()
                .filter(|(_, option)| seen.insert(option.credential_id().as_str()))
                .map(|(position, _)| position)
                .collect()
        }
    }
}

/// The slots of one query: its candidates' options, one required slot per transaction they
/// authorize, in first-seen order.
fn query_slots<'v>(
    matched: &Match<'_>,
    views: &'v Views<'v>,
    query: QueryIndex,
) -> Result<Vec<Draft<'v>>, Fault> {
    let mut groups: Vec<(Option<&'v TransactionBlock>, Vec<CredentialOption>)> = Vec::new();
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
            let transaction = view.entry.transaction();
            let option = CredentialOption(Arc::new(PlanEntry {
                id: view.record.id().clone(),
                credential: view.record.credential().clone().into_owned(),
                query,
                entry: view.entry.clone(),
            }));
            match groups.iter_mut().find(|(shared, _)| *shared == transaction) {
                Some((_, options)) => options.push(option),
                None => groups.push((transaction, vec![option])),
            }
        }
    }
    if groups.is_empty() {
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
    // C3: a transaction's query presents one credential (OpenID4VP 1.0 §5.1, "MUST use only one
    // of the referenced Credentials").
    let multiple = query_multiple && groups.iter().all(|(shared, _)| shared.is_none());
    Ok(groups
        .into_iter()
        .map(|(shared, options)| Draft {
            need: Need::Required,
            multiple,
            transaction: shared,
            options,
        })
        .collect())
}

/// The branches of one slot of the consent, each a sequence of plan slots. A run of options of
/// one query each joins one slot per transaction. An option of several queries gives a branch per
/// combination of their slots. ∅ makes a slot optional. When ∅ comes first, the first
/// alternative omits that slot, so it preselects nothing, whatever the [`Preselection`].
fn slot_branches<'v>(
    matched: &Match<'_>,
    views: &'v Views<'v>,
    options: &[QuerySet],
    preselection: Preselection,
) -> Result<Vec<Vec<ConsentSlot>>, Fault> {
    let order = matched.accepted().request().query_order();
    let mut branches: Vec<Vec<Draft<'v>>> = Vec::new();
    // The single-choice branches of the current run, which a later slot of their transaction joins.
    let mut open_run: Vec<usize> = Vec::new();
    for option in options.iter().filter(|option| !option.is_empty()) {
        let per_query = order
            .iter()
            .filter(|query| option.contains(**query))
            .map(|query| query_slots(matched, views, *query))
            .collect::<Result<Vec<_>, Fault>>()?;
        match <[Vec<Draft>; 1]>::try_from(per_query) {
            Ok([slots]) => {
                for slot in slots {
                    if slot.multiple {
                        branches.push(vec![slot]);
                        open_run.clear();
                        continue;
                    }
                    let joined = open_run.iter().copied().find(|&at| {
                        branches
                            .get(at)
                            .and_then(|branch| branch.first())
                            .is_some_and(|open| open.transaction == slot.transaction)
                    });
                    match joined
                        .and_then(|at| branches.get_mut(at))
                        .and_then(|branch| branch.first_mut())
                    {
                        Some(open) => open.options.extend(slot.options),
                        None => {
                            open_run.push(branches.len());
                            branches.push(vec![slot]);
                        }
                    }
                }
            }
            Err(per_query) => {
                open_run.clear();
                branches.extend(product(&per_query));
            }
        }
    }
    if options.iter().any(|option| option.is_empty()) {
        if options.first().is_some_and(|option| option.is_empty()) {
            match branches.first_mut().map(Vec::as_mut_slice) {
                Some([single]) => single.need = Need::Omitted,
                _ => branches = std::iter::once(Vec::new()).chain(branches).collect(),
            }
        } else {
            match branches.last_mut().map(Vec::as_mut_slice) {
                Some([single]) => single.need = Need::Optional,
                _ => branches.push(Vec::new()),
            }
        }
    }
    Ok(branches
        .into_iter()
        .map(|branch| {
            branch
                .into_iter()
                .map(|draft| draft.preselect(preselection))
                .collect()
        })
        .collect())
}
