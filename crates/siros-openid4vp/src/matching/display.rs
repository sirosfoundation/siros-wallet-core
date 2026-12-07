//! Drawn consent entries: each matched `(query, candidate, answerable option)` paired with its
//! [`Record`] and platform-neutral [`ConsentEntry`], which [`super::ConsentPlans::of`] assembles
//! into the common consent structure consumed by Wallet UI and DC-API.

use rustc_hash::FxHashMap;
use siros_i18n::Context;

use super::{Match, Pick, Record, ShownDigest};
use crate::claims::Foreign;
use crate::consent::ConsentEntry;
use crate::detail;
use crate::plugins::{Fault, OptionIndex, Options, Shown, caused};
use crate::request::Item;
use crate::rows::Env;

/// The option's items in every option the candidate answers, then those this option adds.
///
/// # Errors
///
/// [`Foreign::Option`]: `option` or an answerable option is no option of `options`.
pub fn option_items(
    options: &Options,
    answerable: &[OptionIndex],
    option: OptionIndex,
) -> Result<(Vec<Item>, Vec<Item>), Foreign> {
    let items = options.option(option)?.items();
    let answerable = answerable
        .iter()
        .map(|other| options.option(*other))
        .collect::<Result<Vec<_>, _>>()?;
    let in_all = |item: &Item| answerable.iter().all(|other| other.items().contains(item));
    let everyone: Vec<Item> = items.iter().copied().filter(in_all).collect();
    let chosen = items
        .iter()
        .copied()
        .filter(|item| !everyone.contains(item))
        .collect();
    Ok((everyone, chosen))
}

/// One consent entry: its pick, its record, and what it shows (drawn card + optional transaction).
#[derive(Debug, Clone)]
pub struct EntryView<'m> {
    /// The pick.
    pub pick: Pick,
    /// The record.
    pub record: Record<'m>,
    /// What it shows: the query's format, the format's drawn card, and the profile's transaction
    /// block when present.
    pub entry: ConsentEntry,
}

/// Every consent entry: one per query, candidate and answerable option.
#[derive(Debug, Clone)]
pub struct Views<'m> {
    views: Vec<EntryView<'m>>,
    by_pick: FxHashMap<Pick, usize>,
}

impl<'m> Views<'m> {
    /// Every (query, candidate, answerable option): its record and its consent entry. `context`
    /// resolves the cards' texts, which the records commit to.
    ///
    /// # Errors
    ///
    /// A format's fault drawing a card, such as one caused by the `ResolveError` of a text
    /// `context` cannot resolve.
    pub fn of(matched: &'m Match<'m>, env: &Env, context: &Context) -> Result<Self, Fault> {
        let accepted = matched.accepted();
        let request = accepted.request();
        let digest = request.digest();
        let mut views = Vec::new();
        for plan in accepted.plans() {
            let (index, query) = (plan.index, plan.query);
            // A query whose format has no plug-in has no candidate.
            let Some(formatted) = plan.formatted.as_ref() else {
                continue;
            };
            let format = query.format().clone().into_owned();
            let options = formatted.query.options();
            for (at, candidate) in matched.indexed_candidates(index) {
                let bound = candidate.bound.as_ref().map(|binding| &binding.bound);
                for option in &candidate.options {
                    let (everyone, chosen) = option_items(options, &candidate.options, *option)
                        .map_err(|foreign| caused(detail!("a candidate's option"), foreign))?;
                    let entries = bound.map_or(&[][..], |bound| bound.entries.entries());
                    let drawn = formatted.query.draw(
                        candidate.credential,
                        Shown {
                            everyone: &everyone,
                            chosen: &chosen,
                        },
                        env,
                        context,
                    )?;
                    let transaction = bound.map(|bound| &bound.transaction);
                    let record = Record::new(
                        query.id(),
                        &candidate.credential.id,
                        *option,
                        entries,
                        bound.map(|b| &b.attested),
                        digest,
                        ShownDigest::of(&format, &drawn, transaction),
                    );
                    views.push(EntryView {
                        pick: Pick {
                            query: index,
                            candidate: at,
                            option: *option,
                        },
                        record,
                        entry: ConsentEntry::new(format.clone(), drawn, transaction.cloned()),
                    });
                }
            }
        }
        let by_pick = views
            .iter()
            .enumerate()
            .map(|(k, view)| (view.pick, k))
            .collect();
        Ok(Self { views, by_pick })
    }

    /// The entry of a pick.
    #[must_use]
    pub fn get(&self, pick: Pick) -> Option<&EntryView<'m>> {
        self.by_pick.get(&pick).and_then(|k| self.views.get(*k))
    }

    /// The entry whose record has this id.
    #[must_use]
    pub fn by_id(&self, id: &str) -> Option<&EntryView<'m>> {
        self.views
            .iter()
            .find(|view| view.record.id().as_str() == id)
    }

    /// Every entry, by query, candidate and option.
    pub fn iter(&self) -> impl Iterator<Item = &EntryView<'m>> {
        self.views.iter()
    }
}
