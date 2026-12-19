//! The pair flow: the options of a catalogued query, each with the usable pair of one of the
//! rulebook's systems and a proof backend for it at a proof date (`zkp_req`, Section 1.3) —
//! the second phase of the standard pattern.

use crate::date::Date;
use siros_zkp_req::{usable_backend, PairRefusal, ProofBackend, QueryOption, ZkpFormats};

use crate::age::Bounds;
use crate::system::Unsupported;

use super::grammar::{PseudonymItem, Query};
use super::systems::{supports, SystemRef, SystemSpec};
use super::Rulebook;

/// An option of a catalogued query.
pub struct OptionView<'q, R: Rulebook + ?Sized> {
    query: &'q Query<R>,
    option: &'q QueryOption,
}

impl<R: Rulebook + ?Sized> Clone for OptionView<'_, R> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<R: Rulebook + ?Sized> Copy for OptionView<'_, R> {}

impl<R: Rulebook + ?Sized> Query<R> {
    /// The options, in the Verifier's order of preference.
    pub fn options(&self) -> impl Iterator<Item = OptionView<'_, R>> + '_ {
        self.query().options().iter().map(move |option| OptionView {
            query: self,
            option,
        })
    }
}

impl<'q, R: Rulebook + ?Sized> OptionView<'q, R> {
    /// The catalogued query.
    #[must_use]
    pub fn query(&self) -> &Query<R> {
        self.query
    }

    /// The option as `zkp_req` reads it.
    #[must_use]
    pub fn option(&self) -> &QueryOption {
        self.option
    }

    /// The usable pair of `spec` for this option at the proof date `d`. The proof backend is
    /// the first of the Verifier's `proof_backend_values` the system runs on.
    ///
    /// # Errors
    ///
    /// [`PairRefusal`]: the first rule of Section 1.3 that fails.
    pub fn pair(
        self,
        formats: &ZkpFormats,
        spec: &'static SystemSpec<R::System>,
        d: Date,
    ) -> Result<Pair<'q, R>, PairRefusal<Unsupported>> {
        let bounds = self.query.option_bounds(self.option, d);
        let (backend, pseudonym) = self.paired(formats, spec, &bounds)?;
        Ok(Pair {
            option: self,
            spec,
            backend: backend.clone(),
            date: d,
            bounds,
            pseudonym,
        })
    }

    /// The same protocol checks drive selection (widest bounds) and preparation
    /// (the actual date). The config shape requires a pseudonym.
    pub(crate) fn paired<'f>(
        self,
        formats: &'f ZkpFormats,
        spec: &'static SystemSpec<R::System>,
        bounds: &Bounds,
    ) -> Result<(&'f ProofBackend, PseudonymItem<'q>), PairRefusal<Unsupported>> {
        let pseudonym = self.query.option_pseudonym(self.option);
        let system = SystemRef::<R>::of(spec);
        let backend = usable_backend(
            formats,
            self.query.query().credential_type(),
            &system,
            |s| supports::<R>(s.spec(), pseudonym.map(|item| item.pseudonym), bounds),
        )?;
        let pseudonym = pseudonym.ok_or(PairRefusal::Unsupported(Unsupported::NoPseudonym))?;
        Ok((backend, pseudonym))
    }
}

/// A system and a proof backend that form a usable pair for an option at a proof date. Its
/// bounds are those of the option's `age_check` at that date, and the system encodes them.
/// The option has a `pseudonym`.
pub struct Pair<'q, R: Rulebook + ?Sized> {
    option: OptionView<'q, R>,
    spec: &'static SystemSpec<R::System>,
    backend: ProofBackend,
    date: Date,
    bounds: Bounds,
    pseudonym: PseudonymItem<'q>,
}

impl<R: Rulebook + ?Sized> core::fmt::Debug for Pair<'_, R> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Pair")
            .field("spec", &self.spec)
            .field("backend", &self.backend)
            .field("date", &self.date)
            .field("bounds", &self.bounds)
            .finish_non_exhaustive()
    }
}

impl<R: Rulebook + ?Sized> Pair<'_, R> {
    /// The option.
    #[must_use]
    pub fn option(&self) -> OptionView<'_, R> {
        self.option
    }

    /// The system's table row.
    #[must_use]
    pub fn spec(&self) -> &'static SystemSpec<R::System> {
        self.spec
    }

    /// The proof backend.
    #[must_use]
    pub fn backend(&self) -> &ProofBackend {
        &self.backend
    }

    /// D, the proof date.
    #[must_use]
    pub fn date(&self) -> Date {
        self.date
    }

    /// E and C of the option at the proof date.
    #[must_use]
    pub fn bounds(&self) -> &Bounds {
        &self.bounds
    }

    /// The option's `pseudonym` item.
    #[must_use]
    pub fn pseudonym(&self) -> PseudonymItem<'_> {
        self.pseudonym
    }
}
