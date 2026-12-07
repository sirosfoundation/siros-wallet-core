//! Android Credential Manager's set/slot/choice projection over the core's common
//! [`ConsentPlans`], and selection readback from the choice ids Credential Manager returns.
//!
//! Both DC-API (`siros-credman`) and the Wallet UI (`siros-consent-ui`) start from the exact same
//! [`ConsentPlans`] produced by `siros-openid4vp`. This module flattens each
//! [`siros_openid4vp::consent::ConsentPlan`] into Credential Manager's sets of single-choice slots,
//! expanding `multiple` slots into distinct credential subsets and `required: false` slots with
//! [`Choice::Nothing`] according to the wallet's [`ChoiceMode`].

use std::fmt;

use siros_explain::Explain;
use siros_openid4vp::consent::{
    CardVisual, ConsentPlans, ConsentSlot, CredentialOption, TransactionBlock,
};
use siros_openid4vp::ids::StaticEntryId;
use siros_openid4vp::rows::{Choice as ChoiceMode, DisplayItem};

/// An entry the wallet adds to every Credential Manager set, one per slot, first in every set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaticEntry {
    /// Its id, which the platform returns when the End-User picks it.
    pub id: StaticEntryId<'static>,
    /// The card.
    pub card: CardVisual,
    /// The items it shows.
    pub items: Vec<DisplayItem>,
}

/// One choice of a Credential Manager slot.
#[derive(Debug, Clone, Copy)]
pub enum Choice<'p> {
    /// A wallet-added static entry.
    Static(&'p StaticEntry),
    /// The empty choice, `"none"`.
    Nothing,
    /// A credential or proof option from a [`ConsentSlot`], with that slot's optional transaction
    /// block.
    Option {
        /// The credential or proof option.
        option: CredentialOption<'p>,
        /// The slot's transaction block, when present.
        transaction: Option<&'p TransactionBlock>,
    },
}

/// A choice's id: a static entry's id, `"none"`, or a credential option's `RecordId`. The platform
/// returns it when the End-User picks the choice. Only [`Choice::id`] makes one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ChoiceId<'p>(&'p str);

impl<'p> ChoiceId<'p> {
    /// The id text.
    #[must_use]
    pub const fn as_str(self) -> &'p str {
        self.0
    }
}

impl<'p> Choice<'p> {
    /// The choice's id.
    #[must_use]
    pub fn id(&self) -> ChoiceId<'p> {
        ChoiceId(match self {
            Self::Static(entry) => entry.id.as_str(),
            Self::Nothing => "none",
            Self::Option { option, .. } => option.id().as_str(),
        })
    }
}

/// The Credential Manager display: sets of slots of choices. Each set opens with one slot per
/// [`StaticEntry`], then holds the projected slots of a [`siros_openid4vp::consent::ConsentPlan`].
#[derive(Debug, Clone)]
pub struct Display<'p> {
    sets: Vec<Vec<Vec<Choice<'p>>>>,
}

/// Projects the core's common [`ConsentPlans`] into Credential Manager sets of single-choice
/// slots, with `statics` prepended to every set.
#[must_use]
pub fn display<'p>(
    plans: &'p ConsentPlans<'p>,
    mode: ChoiceMode,
    statics: &'p [StaticEntry],
) -> Display<'p> {
    let head = || statics.iter().map(|entry| vec![Choice::Static(entry)]);
    let mut sets = Vec::new();
    for plan in plans.plans() {
        if plan.slots().is_empty() {
            sets.push(
                head()
                    .chain(std::iter::once(vec![Choice::Nothing]))
                    .collect(),
            );
            continue;
        }
        let per_slot: Vec<Vec<Vec<Vec<Choice<'p>>>>> = plan
            .slots()
            .iter()
            .map(|slot| slot_ways(slot, mode))
            .collect();
        for combo in product(&per_slot) {
            let slots = head().chain(combo.into_iter().flatten()).collect();
            sets.push(slots);
        }
    }
    Display { sets }
}

/// A set of a [`Display`] by its position in [`Display::sets`]. Only [`Display::set`] makes one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SetIndex(usize);

impl SetIndex {
    /// The position in [`Display::sets`].
    #[must_use]
    pub const fn position(self) -> usize {
        self.0
    }
}

impl fmt::Display for SetIndex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// A selection that is not one of the Credential Manager display's.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Explain)]
pub enum SelectionError {
    /// No set at that index.
    #[error("set {set} of {sets}")]
    #[explain(id = "selection.no_set")]
    NoSet {
        /// The position the platform returned.
        set: usize,
        /// The number of sets.
        sets: usize,
    },
    /// Not one id per slot.
    #[error("set {set}: {ids} ids for {slots} slots")]
    #[explain(id = "selection.length")]
    Length {
        /// The set.
        set: SetIndex,
        /// The ids returned.
        ids: usize,
        /// The slots.
        slots: usize,
    },
    /// An id that is not exactly one of its slot's choices.
    #[error("set {set} slot {slot}: {id} is not one of its entries")]
    #[explain(id = "selection.not_a_choice")]
    NotAChoice {
        /// The set.
        set: SetIndex,
        /// The slot.
        slot: usize,
        /// The id.
        id: String,
    },
    /// Two chosen entries carry transactions (C3).
    #[error("two chosen entries carry transactions; one confirmation carries one")]
    #[explain(id = "selection.two_transactions")]
    TwoTransactions,
}

impl<'p> Display<'p> {
    /// Builds a display directly from pre-assembled sets of slots of choices.
    #[must_use]
    pub const fn from_sets(sets: Vec<Vec<Vec<Choice<'p>>>>) -> Self {
        Self { sets }
    }

    /// The sets.
    #[must_use]
    pub fn sets(&self) -> &[Vec<Vec<Choice<'p>>>] {
        &self.sets
    }

    /// The set at the position the platform returned.
    ///
    /// # Errors
    ///
    /// [`SelectionError::NoSet`]: the display holds no set there.
    pub fn set(&self, position: usize) -> Result<DisplaySet<'_, 'p>, SelectionError> {
        self.sets
            .get(position)
            .map(|slots| DisplaySet {
                index: SetIndex(position),
                slots,
            })
            .ok_or(SelectionError::NoSet {
                set: position,
                sets: self.sets.len(),
            })
    }
}

/// One set of a [`Display`], which the platform returned.
#[derive(Debug, Clone, Copy)]
pub struct DisplaySet<'d, 'p> {
    index: SetIndex,
    slots: &'d [Vec<Choice<'p>>],
}

impl<'p> DisplaySet<'_, 'p> {
    /// Its position in the display.
    #[must_use]
    pub const fn index(&self) -> SetIndex {
        self.index
    }

    /// Its slots of choices.
    #[must_use]
    pub const fn slots(&self) -> &[Vec<Choice<'p>>] {
        self.slots
    }

    /// The selection of the chosen entry's id per slot. An id that is not one of its slot's
    /// choices is refused.
    ///
    /// # Errors
    ///
    /// [`SelectionError`]: not one id per slot, an id of no choice of its slot, or two
    /// transactions.
    pub fn select(&self, ids: &[&str]) -> Result<Selection<'p>, SelectionError> {
        let set = self.index;
        if ids.len() != self.slots.len() {
            return Err(SelectionError::Length {
                set,
                ids: ids.len(),
                slots: self.slots.len(),
            });
        }
        let mut chosen = Vec::new();
        for (slot, (choices, id)) in self.slots.iter().zip(ids).enumerate() {
            let hits: Vec<&Choice<'p>> = choices
                .iter()
                .filter(|choice| choice.id().as_str() == *id)
                .collect();
            match hits.as_slice() {
                [
                    Choice::Option {
                        option,
                        transaction,
                    },
                ] => chosen.push((*option, *transaction)),
                [_] => {}
                _ => {
                    return Err(SelectionError::NotAChoice {
                        set,
                        slot,
                        id: (*id).to_owned(),
                    });
                }
            }
        }
        if chosen.iter().filter(|(_, tx)| tx.is_some()).count() > 1 {
            return Err(SelectionError::TwoTransactions);
        }
        Ok(Selection { chosen })
    }
}

/// The credential options a Credential Manager selection presents, at most one carrying a
/// transaction.
#[derive(Debug, Clone)]
pub struct Selection<'p> {
    chosen: Vec<(CredentialOption<'p>, Option<&'p TransactionBlock>)>,
}

impl<'p> Selection<'p> {
    /// The ids of the records the selection presents, in slot order. Hand straight to
    /// `ConsentPlans::with_handoff` (when opening the Wallet UI) or `Prepared::prepare`.
    #[must_use]
    pub fn ids(&self) -> Vec<&'p str> {
        self.chosen
            .iter()
            .map(|(option, _)| option.id().as_str())
            .collect()
    }

    /// The transaction block of the selection, when one chosen entry carries a transaction.
    #[must_use]
    pub fn transaction(&self) -> Option<&'p TransactionBlock> {
        self.chosen.iter().find_map(|(_, tx)| *tx)
    }
}

/// Cartesian product over `factors`, the first factor varying slowest.
fn product<T: Clone>(factors: &[Vec<T>]) -> Vec<Vec<T>> {
    factors.iter().fold(vec![Vec::new()], |done, options| {
        done.iter()
            .flat_map(|prefix| {
                options.iter().map(move |option| {
                    let mut next = prefix.clone();
                    next.push(option.clone());
                    next
                })
            })
            .collect()
    })
}

/// Groups a `multiple` slot's options by `credential_id` in first-seen order.
fn group_by_credential<'p>(options: &[CredentialOption<'p>]) -> Vec<Vec<CredentialOption<'p>>> {
    let mut groups: Vec<(&str, Vec<CredentialOption<'p>>)> = Vec::new();
    for &option in options {
        let cred = option.credential_id().as_str();
        if let Some((_, group)) = groups.iter_mut().find(|(id, _)| *id == cred) {
            group.push(option);
        } else {
            groups.push((cred, vec![option]));
        }
    }
    groups.into_iter().map(|(_, opts)| opts).collect()
}

/// Projects one [`ConsentSlot`] into Credential Manager slot-sequence alternatives under `mode`.
fn slot_ways<'p>(slot: &ConsentSlot<'p>, mode: ChoiceMode) -> Vec<Vec<Vec<Choice<'p>>>> {
    let tx = slot.transaction();
    let empty_first = !slot.required() && slot.selected().is_empty();
    let empty_last = !slot.required() && !slot.selected().is_empty();

    if !slot.multiple() {
        match mode {
            ChoiceMode::First => {
                let mut entries =
                    Vec::with_capacity(slot.options().len() + usize::from(!slot.required()));
                if empty_first {
                    entries.push(Choice::Nothing);
                }
                for &option in slot.options() {
                    entries.push(Choice::Option {
                        option,
                        transaction: tx,
                    });
                }
                if empty_last {
                    entries.push(Choice::Nothing);
                }
                return vec![vec![entries]];
            }
            ChoiceMode::LetChoose => {
                let mut ways =
                    Vec::with_capacity(slot.options().len() + usize::from(!slot.required()));
                if empty_first {
                    ways.push(vec![vec![Choice::Nothing]]);
                }
                for &option in slot.options() {
                    ways.push(vec![vec![Choice::Option {
                        option,
                        transaction: tx,
                    }]]);
                }
                if empty_last {
                    ways.push(vec![vec![Choice::Nothing]]);
                }
                return ways;
            }
        }
    }

    // `slot.multiple == true`: every non-empty subset picks at most one option per stored
    // credential (C3 guarantees `tx.is_none()` here).
    let groups = group_by_credential(slot.options());
    let mut ways: Vec<Vec<Vec<Choice<'p>>>> = Vec::new();
    if empty_first {
        ways.push(vec![vec![Choice::Nothing]]);
    }
    match mode {
        ChoiceMode::First => {
            let mut rest = groups.as_slice();
            while let Some((first, later)) = rest.split_first() {
                rest = later;
                let mut way = Vec::with_capacity(1 + later.len());
                way.push(
                    first
                        .iter()
                        .map(|&option| Choice::Option {
                            option,
                            transaction: tx,
                        })
                        .collect(),
                );
                for group in later {
                    let mut choices: Vec<Choice<'p>> = group
                        .iter()
                        .map(|&option| Choice::Option {
                            option,
                            transaction: tx,
                        })
                        .collect();
                    choices.push(Choice::Nothing);
                    way.push(choices);
                }
                ways.push(way);
            }
            if empty_last {
                match ways.last_mut().map(Vec::as_mut_slice) {
                    Some([single]) => single.push(Choice::Nothing),
                    _ => ways.push(vec![vec![Choice::Nothing]]),
                }
            }
        }
        ChoiceMode::LetChoose => {
            let mut rest = groups.as_slice();
            while let Some((first, later)) = rest.split_first() {
                rest = later;
                let mut factors: Vec<Vec<Option<CredentialOption<'p>>>> =
                    Vec::with_capacity(1 + later.len());
                factors.push(first.iter().copied().map(Some).collect());
                for group in later {
                    let mut choices: Vec<Option<CredentialOption<'p>>> =
                        group.iter().copied().map(Some).collect();
                    choices.push(None);
                    factors.push(choices);
                }
                for combo in product(&factors) {
                    let way: Vec<Vec<Choice<'p>>> = combo
                        .into_iter()
                        .flatten()
                        .map(|option| {
                            vec![Choice::Option {
                                option,
                                transaction: tx,
                            }]
                        })
                        .collect();
                    ways.push(way);
                }
            }
            if empty_last {
                ways.push(vec![vec![Choice::Nothing]]);
            }
        }
    }
    ways
}
