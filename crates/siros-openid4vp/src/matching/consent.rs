//! The consent: the independent choices the request's alternatives factor into, each with the
//! options the wallet can meet.

use super::{Candidate, Match};
use crate::claims::Foreign;
use crate::plugins::{OptionIndex, OptionItems, Options};
use crate::request::{ItemSet, QuerySet, factor, project};

/// One independent choice: its queries, and its options in request order, the default first;
/// the empty set is ∅, presenting none of them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Slot {
    block: QuerySet,
    options: Vec<QuerySet>,
}

impl Slot {
    /// The queries the choice decides.
    #[must_use]
    pub const fn block(&self) -> QuerySet {
        self.block
    }

    /// The options the wallet can meet, at least one.
    #[must_use]
    pub fn options(&self) -> &[QuerySet] {
        &self.options
    }
}

/// The independent choices of a request the wallet can meet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Consent {
    slots: Vec<Slot>,
}

impl Consent {
    /// The choices in request order.
    #[must_use]
    pub fn slots(&self) -> &[Slot] {
        &self.slots
    }

    /// The independent choices; `None` when the wallet cannot meet the request. Each slot lists
    /// its options in the order they first appear across the request's alternatives, which puts
    /// the first alternative's selection first (PaSO Core §7.4.1). An option naming a query
    /// without candidates is left out (OpenID4VP §6.4.2), so the first option listed is the
    /// default.
    ///
    /// The request's alternatives are the product of its groups' alternatives over disjoint
    /// queries. So each group factors alone, and the slots are the groups' slots, ordered by
    /// their first query in [`crate::request::Request::query_order`].
    #[must_use]
    pub fn of(matched: &Match<'_>) -> Option<Self> {
        let request = matched.accepted().request();
        let order = request.query_order();
        let rank = |block: QuerySet| {
            order
                .iter()
                .position(|query| block.contains(*query))
                .unwrap_or(order.len())
        };
        let mut slots: Vec<Slot> = request
            .groups()
            .iter()
            .flat_map(|group| {
                factor(group.alternatives(), order)
                    .into_iter()
                    .map(|block| Slot {
                        block,
                        options: project(group.alternatives(), block)
                            .into_iter()
                            .filter(|option| option.iter().all(|query| matched.held(query)))
                            .collect(),
                    })
            })
            .collect();
        slots.sort_by_key(|slot| rank(slot.block));
        slots
            .iter()
            .all(|slot| !slot.options.is_empty())
            .then_some(Self { slots })
    }
}

/// The candidate's answerable options factored into independent choices, by the factoring the
/// Credential Sets use: the answerable options can couple items the Verifier's options leave
/// independent. Each choice with its options as item sets.
///
/// # Errors
///
/// [`Foreign::Option`]: a candidate's option is no option of `options`.
pub fn answer_slots(
    options: &Options,
    candidate: &Candidate<'_>,
) -> Result<Vec<(ItemSet, Vec<ItemSet>)>, Foreign> {
    let answerable = candidate
        .options
        .iter()
        .map(|option| options.option(*option))
        .collect::<Result<Vec<&OptionItems>, _>>()?;
    let family: Vec<ItemSet> = answerable.iter().map(|option| option.set()).collect();
    let mut order = Vec::new();
    for item in answerable.iter().flat_map(|option| option.items()) {
        if !order.contains(item) {
            order.push(*item);
        }
    }
    Ok(factor(&family, &order)
        .into_iter()
        .map(|block| (block, project(&family, block)))
        .collect())
}

/// The option the chosen items answer: the first answerable option holding exactly them.
///
/// # Errors
///
/// [`Foreign::Option`]: a candidate's option is no option of `options`.
pub fn option_of(
    options: &Options,
    candidate: &Candidate<'_>,
    items: ItemSet,
) -> Result<Option<OptionIndex>, Foreign> {
    for option in &candidate.options {
        if options.option(*option)?.set() == items {
            return Ok(Some(*option));
        }
    }
    Ok(None)
}
