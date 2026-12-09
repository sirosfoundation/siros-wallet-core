//! The answer flow: a usable pair, a usable attestation and the seed that opens it, for
//! which every assertion of the option holds (system rulebooks, Section 7, step 1) — the
//! fifth phase of the standard pattern.

use crate::attestation::SecretSeed;
use crate::outcome::{ItemCode, ZkpError};
use crate::presenter::Unanswerable;

use super::features::Feature;
use super::pair::Pair;
use super::witness::{Opened, Usable};
use super::Rulebook;

/// What the proof of an option needs: a usable pair for it, an attestation usable for its
/// query at the pair's proof date, and the `secret_seed` that opens the attestation's
/// commitment. Every assertion of the option holds for the attestation.
pub struct Answer<'q, R: Rulebook + ?Sized> {
    pair: Pair<'q, R>,
    attestation: Usable<R>,
    seed: Opened,
}

impl<R: Rulebook + ?Sized> core::fmt::Debug for Answer<'_, R> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Answer")
            .field("pair", &self.pair)
            .field("attestation", &self.attestation)
            .finish_non_exhaustive()
    }
}

impl<'q, R: Rulebook + ?Sized> Answer<'q, R> {
    /// The answer of `pair`'s option by `attestation`, whose commitment `secret_seed`
    /// opens. The seed is opened again here, for this use (privatedata, Section 5A.2).
    ///
    /// # Errors
    ///
    /// [`Unanswerable::OtherQuery`] for an attestation usable for the authorities of
    /// another query, [`Unanswerable::ProofDate`] for one tested at another date than the
    /// pair's, and [`Unanswerable::Failed`] with the `age_check` that fails and
    /// `seed_mismatch` for a seed that does not open the commitment.
    pub fn new(
        pair: Pair<'q, R>,
        attestation: Usable<R>,
        secret_seed: &SecretSeed,
    ) -> Result<Self, Unanswerable> {
        let option = pair.option();
        let query = option.query().query();
        if !attestation
            .issuer()
            .is_for(query.id(), query.trusted_authorities())
        {
            return Err(Unanswerable::OtherQuery);
        }
        if attestation.tested().proof_time().date() != pair.date() {
            return Err(Unanswerable::ProofDate);
        }
        let seed = opened_seed(&pair, &attestation, secret_seed).map_err(Unanswerable::Failed)?;
        Ok(Self {
            pair,
            attestation,
            seed,
        })
    }

    /// The usable pair.
    #[must_use]
    pub fn pair(&self) -> &Pair<'q, R> {
        &self.pair
    }

    /// The usable attestation.
    #[must_use]
    pub fn attestation(&self) -> &Usable<R> {
        &self.attestation
    }

    pub(crate) fn into_parts(self) -> (Pair<'q, R>, Usable<R>, Opened) {
        (self.pair, self.attestation, self.seed)
    }
}

/// The seed that opens `attestation`'s commitment when every item of `pair`'s option holds
/// for it.
///
/// # Errors
///
/// The items that fail: the `age_check` assertions, then the `pseudonym` whose
/// `secret_seed` does not open the commitment.
fn opened_seed<R: Rulebook + ?Sized>(
    pair: &Pair<'_, R>,
    attestation: &Usable<R>,
    secret_seed: &SecretSeed,
) -> Result<Opened, Vec<ZkpError>> {
    let option = pair.option();
    let birth_date = Feature::age_check_claim(R::FEATURES)
        .and_then(|claim| attestation.tested().claims().date(claim))
        .map(|element| element.value);
    let assertions = failed_assertions(pair, birth_date);
    match Opened::open(attestation, secret_seed) {
        Ok(seed) if assertions.is_empty() => Ok(seed),
        Ok(_) => Err(assertions),
        Err(_) => {
            let seed = ZkpError::Item {
                option: option.option().req_set(),
                item: pair.pseudonym().index,
                code: ItemCode::SeedMismatch,
            };
            Err(assertions.into_iter().chain([seed]).collect())
        }
    }
}

/// The assertions of the pair's option that fail for the birth date `birth_date` under the
/// pair's bounds: its `age_check` items. A birth date the credential does not carry fails
/// every assertion — the rulebook's form guarantees the claim; a rulebook that withdraws
/// it fails closed.
fn failed_assertions<R: Rulebook + ?Sized>(
    pair: &Pair<'_, R>,
    birth_date: Option<crate::date::Date>,
) -> Vec<ZkpError> {
    let option = pair.option();
    option
        .query()
        .option_items(option.option())
        .filter(|(_, item)| {
            item.age_check().is_some() && birth_date.is_none_or(|d| !pair.bounds().holds(d))
        })
        .map(|(index, _)| ZkpError::Item {
            option: option.option().req_set(),
            item: index,
            code: ItemCode::AgeOutOfRange,
        })
        .collect()
}
