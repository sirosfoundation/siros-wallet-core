//! Android Credential Manager's sets of slots of choices over the core's [`ConsentPlans`], and the
//! selection read back from the ids Credential Manager returns.

use std::fmt;

use siros_explain::Explain;
use siros_openid4vp::consent::{
    CardVisual, ConsentPlans, ConsentSlot, CredentialOption, MAX_PLANS, TooManyPlans,
    TransactionBlock,
};
use siros_openid4vp::ids::StaticEntryId;
use siros_openid4vp::matching::UnmetCode;
use siros_openid4vp::product::product;
use siros_openid4vp::rows::{Choice as ChoiceMode, DisplayItem};

/// An entry the wallet adds to every set, one per slot, first in every set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaticEntry {
    /// Its id, which the platform returns when the End-User picks it.
    pub id: StaticEntryId<'static>,
    /// The card.
    pub card: CardVisual,
    /// The items it shows.
    pub items: Vec<DisplayItem>,
}

/// One choice of a slot.
#[derive(Debug, Clone, Copy)]
pub enum Choice<'p> {
    /// A static entry.
    Static(&'p StaticEntry),
    /// The empty choice, "none".
    Nothing,
    /// An option of a [`ConsentSlot`]. It authorizes its own transaction
    /// ([`CredentialOption::transaction`]), which is the slot's.
    Option(CredentialOption<'p>),
}

/// A choice's id: a static entry's, "none", or an option's record id. The platform returns it
/// when the End-User picks the choice. Only [`Choice::id`] makes one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ChoiceId<'p>(&'p str);

impl<'p> ChoiceId<'p> {
    /// The text.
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
            Self::Option(option) => option.id().as_str(),
        })
    }
}

/// The Credential Manager display: sets of slots of choices. Each set opens with one slot per
/// [`StaticEntry`], then holds the slots of one way to show a plan.
#[derive(Debug, Clone)]
pub struct Display<'p> {
    sets: Vec<Vec<Vec<Choice<'p>>>>,
}

/// One way to show a [`ConsentSlot`]: Credential Manager slots, one choice picked in each.
type Way<'p> = Vec<Vec<Choice<'p>>>;

/// A display whose First shape holds more sets than [`MAX_PLANS`], the bound of the consent plans.
/// The count depends on the credentials the wallet holds, so the matcher meets it as an unmet
/// request (OpenID4VP 1.0 §15.4.1, §15.9).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error, Explain)]
#[error("the display holds more than {} sets, the wallet's bound", MAX_PLANS)]
#[explain(id = "display.too_many_sets")]
pub struct TooManySets;

impl TooManySets {
    /// The code of a consent of too many plans: [`TooManyPlans::unmet`], `access_denied`.
    #[must_use]
    pub const fn unmet(self) -> UnmetCode {
        TooManyPlans.unmet()
    }
}

/// The display of `plans` in the wallet's `mode`, `statics` opening every set. Each plan gives the
/// product of its slots' ways. A plan of no slot shows one slot of "none".
///
/// In LetChoose, a display of more than [`MAX_PLANS`] sets takes First's shape. Both shapes offer
/// every selection that the plans accept.
///
/// # Errors
///
/// [`TooManySets`]: First's shape holds more than [`MAX_PLANS`] sets. `display` counts the sets of
/// each shape from the slots' runs of options before it builds a way or a set.
pub fn display<'p>(
    plans: &'p ConsentPlans<'p>,
    mode: ChoiceMode,
    statics: &'p [StaticEntry],
) -> Result<Display<'p>, TooManySets> {
    let shape = match mode {
        ChoiceMode::LetChoose if !within_bound(plans, mode) => ChoiceMode::First,
        mode => mode,
    };
    if !within_bound(plans, shape) {
        return Err(TooManySets);
    }
    let sets = plans
        .plans()
        .flat_map(|plan| {
            let ways: Vec<Vec<Way<'p>>> = plan
                .slots()
                .iter()
                .map(|slot| match shape {
                    ChoiceMode::First => first_ways(slot),
                    ChoiceMode::LetChoose => each_way(&first_ways(slot)),
                })
                .collect();
            product(&ways)
        })
        .map(|combination| {
            let mut slots: Vec<Vec<Choice<'p>>> = combination.into_iter().flatten().collect();
            if slots.is_empty() {
                slots.push(vec![Choice::Nothing]);
            }
            statics
                .iter()
                .map(|entry| vec![Choice::Static(entry)])
                .chain(slots)
                .collect()
        })
        .collect();
    Ok(Display { sets })
}

/// Whether `plans` give at most [`MAX_PLANS`] sets in `mode`, counted with checked arithmetic
/// from each slot's [`set_count`].
fn within_bound(plans: &ConsentPlans<'_>, mode: ChoiceMode) -> bool {
    plans
        .plans()
        .try_fold(0_usize, |sets, plan| {
            plan.slots()
                .iter()
                .try_fold(1_usize, |product, slot| {
                    product.checked_mul(set_count(slot, mode)?)
                })
                .and_then(|plan| sets.checked_add(plan))
        })
        .is_some_and(|count| count <= MAX_PLANS)
}

/// The runs of `slot`'s options, each of which the End-User picks one option of at most. A
/// `multiple` slot has one run per credential, since `ConsentPlans::of` lists each credential's
/// options together. A single-choice slot is one run of every option.
fn runs_of<'s, 'p>(slot: &'s ConsentSlot<'p>) -> impl Iterator<Item = &'s [CredentialOption<'p>]> {
    let multiple = slot.multiple();
    slot.options()
        .chunk_by(move |one, other| !multiple || one.credential_id() == other.credential_id())
}

/// The sets that `slot` gives in `mode`, read from its [`runs_of`] alone. `None` past `usize`.
/// - In First, the slot gives one set per way of [`first_ways`]. Each run opens a way. An optional
///   slot that preselects nothing puts "none" first. That "none" opens one more way when the first
///   way holds several Credential Manager slots.
/// - In LetChoose, the slot gives one set per fill: at most one option of each run, and something
///   picked when the slot is required.
fn set_count(slot: &ConsentSlot<'_>, mode: ChoiceMode) -> Option<usize> {
    match mode {
        ChoiceMode::First => {
            let ways = runs_of(slot).count();
            let none = !slot.required() && slot.selected().is_empty() && ways > 1;
            ways.checked_add(usize::from(none))
        }
        ChoiceMode::LetChoose => {
            let fills = runs_of(slot).try_fold(1_usize, |fills, run| {
                fills.checked_mul(run.len().checked_add(1)?)
            })?;
            fills.checked_sub(usize::from(slot.required()))
        }
    }
}

/// The ways of `slot` when Credential Manager preselects each slot's first choice. The first way
/// opens on the plan's preselection (PaSO Core §7.4.1):
/// - A single-choice slot is one Credential Manager slot of its options.
/// - A `multiple` slot gives one way per credential: that credential's options, then one slot per
///   later credential.
/// - A later credential that the plan preselects lists its options before "none". Any other
///   lists "none" first.
/// - An optional slot offers "none". It comes first when the plan preselects nothing in the slot,
///   and last otherwise. It joins the adjacent way when that way is one slot.
///
/// The first way opens on a `multiple` slot's preselection when the preselection is empty, or
/// when it holds the slot's first option and only first options of other credentials. Every
/// [`Preselection`] meets this in a plan of [`ConsentPlans::of`].
///
/// [`Preselection`]: siros_openid4vp::rows::Preselection
fn first_ways<'p>(slot: &ConsentSlot<'p>) -> Vec<Way<'p>> {
    let choice = |option: &CredentialOption<'p>| Choice::Option(*option);
    let chosen: Vec<&str> = slot
        .selected()
        .iter()
        .filter_map(|&at| slot.options().get(at))
        .map(|option| option.credential_id().as_str())
        .collect();
    let listed = |credential: &&[CredentialOption<'p>]| -> Vec<Choice<'p>> {
        let options = credential.iter().map(choice);
        let preselected = credential
            .first()
            .is_some_and(|option| chosen.contains(&option.credential_id().as_str()));
        if preselected {
            options.chain([Choice::Nothing]).collect()
        } else {
            std::iter::once(Choice::Nothing).chain(options).collect()
        }
    };
    let runs: Vec<&[CredentialOption<'p>]> = runs_of(slot).collect();
    let mut ways: Vec<Way<'p>> =
        std::iter::successors(runs.split_first(), |(_, later)| later.split_first())
            .map(|(first, later)| {
                std::iter::once(first.iter().map(choice).collect())
                    .chain(later.iter().map(listed))
                    .collect()
            })
            .collect();
    if !slot.required() {
        let none = vec![vec![Choice::Nothing]];
        if slot.selected().is_empty() {
            match ways.first_mut().map(Vec::as_mut_slice) {
                Some([single]) => {
                    *single = std::iter::once(Choice::Nothing)
                        .chain(std::mem::take(single))
                        .collect();
                }
                _ => ways = std::iter::once(none).chain(ways).collect(),
            }
        } else {
            match ways.last_mut().map(Vec::as_mut_slice) {
                Some([single]) => single.push(Choice::Nothing),
                _ => ways.push(none),
            }
        }
    }
    ways
}

/// The ways of a slot when each set is one selection: each fill of one of the slot's
/// [`first_ways`], one slot per option it picks. The empty fill is one slot of "none".
fn each_way<'p>(ways: &[Way<'p>]) -> Vec<Way<'p>> {
    ways.iter()
        .flat_map(|way| product(way))
        .map(|fill| {
            let picked: Way<'p> = fill
                .into_iter()
                .filter(|choice| !matches!(choice, Choice::Nothing))
                .map(|choice| vec![choice])
                .collect();
            if picked.is_empty() {
                vec![vec![Choice::Nothing]]
            } else {
                picked
            }
        })
        .collect()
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

/// A selection that is not one of the display's.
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
}

impl<'p> Display<'p> {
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
    /// [`SelectionError`]: not one id per slot, or an id of no choice of its slot.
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
                [Choice::Option(option)] => chosen.push(*option),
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
        Ok(Selection { chosen })
    }
}

/// The options a selection presents. A set shows one plan, and a plan holds one transaction at
/// most (C3).
#[derive(Debug, Clone)]
pub struct Selection<'p> {
    chosen: Vec<CredentialOption<'p>>,
}

impl<'p> Selection<'p> {
    /// The ids of the records the selection presents, in slot order, for
    /// `ConsentPlans::with_handoff` or `Prepared::prepare`.
    #[must_use]
    pub fn ids(&self) -> Vec<&'p str> {
        self.chosen
            .iter()
            .map(|option| option.id().as_str())
            .collect()
    }

    /// The transaction of the selection's one option that authorizes one.
    #[must_use]
    pub fn transaction(&self) -> Option<&'p TransactionBlock> {
        self.chosen.iter().find_map(CredentialOption::transaction)
    }
}
