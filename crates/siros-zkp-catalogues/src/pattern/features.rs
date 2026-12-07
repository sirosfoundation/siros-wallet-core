//! The feature library: the functions of a rulebook's claims grammar, declared as
//! the rulebook's entries — G1 of the generalization (#198, the architecture
//! review's gap analysis): the grammar was hardwired (`pseudonym` and `age_check`
//! as trait constants every rulebook carried), so a second rulebook could not
//! express its own claims. Now the rulebook declares its functions, and the two
//! the pattern types natively are the first two entries of this library.
//!
//! A feature entry binds:
//!
//! - the function's `fn_id` — the vocabulary a query names;
//! - its **claim rows** — the rows of the rulebook's claims table the function
//!   reads (the `age_check` assertion's birth date);
//! - its **parameters** — for the standard features, the parameter grammar the
//!   pattern's readers ([`crate::pattern::grammar`]) check: `pseudonym`'s
//!   `config`/`ver`/`prf`/`verifier_context`, read through the rulebook's
//!   vocabulary closures (`read_config`, `prf_of`, `prf_defined_for`);
//!   `age_check`'s `range` or `ge`/`le` bounds;
//! - its **result rule** — whether `results` carries a value under `return`
//!   (`zkp_req`, Section 3);
//! - its **multiplicity** — one per option, the pattern's rule.
//!
//! A function the library has no entry for is not the rulebook's: a query naming
//! it breaks the grammar's `FunctionUnknown` rule. A rulebook needing a novel
//! feature — a function whose parameters or derivations the standard entries do
//! not express — cannot declare it here and implements its flow by hand instead:
//! the native-plugin form ([`crate::pattern`]'s module docs), the escape hatch the
//! type system enforces by the absence of an entry kind for it. The two standard
//! features stay the calibration (`tests/config_equivalence.rs`): nym_auth
//! declares exactly them, and its composed flow stays byte-identical.

/// One function of a rulebook's claims grammar: the entry the rulebook's
/// [`FEATURES`](crate::pattern::Rulebook::FEATURES) table lists, the dispatch the
/// grammar's readers resolve a query's `fn_id` against.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Feature {
    /// The `pseudonym` function: the verifier-scoped derivation. Its parameters —
    /// `config`, `ver`, `prf` and, for the configurations that take one,
    /// `verifier_context` — are the standard grammar's, read through the
    /// rulebook's vocabulary closures. Its result is required (`results` carries
    /// the derivation's value under `return`); an option holds at most one.
    Pseudonym {
        /// The function's `fn_id`.
        fn_id: &'static str,
    },
    /// The `age_check` assertion: the bounds the `range` and `ge`/`le` parameters
    /// form, held for the claim row the entry binds. Its result is optional (an
    /// assertion's `results` carries `true` under `return` when it has one); an
    /// option holds at most one.
    AgeCheck {
        /// The function's `fn_id`.
        fn_id: &'static str,
        /// The row of the rulebook's claims table the bounds hold for — the
        /// birth date the answer's failed-assertion check reads
        /// ([`crate::pattern::answer`]). A rulebook with no `age_check` declares
        /// none and no claim row.
        claim: usize,
    },
}

impl Feature {
    /// The function's `fn_id`.
    #[must_use]
    pub fn fn_id(&self) -> &'static str {
        match self {
            Self::Pseudonym { fn_id } | Self::AgeCheck { fn_id, .. } => fn_id,
        }
    }

    /// The entry `fn_id` names, or `None` for a function the rulebook does not
    /// declare — the grammar's `FunctionUnknown` case. The first entry whose
    /// `fn_id` matches wins; a rulebook listing one `fn_id` twice is its own
    /// authoring error.
    #[must_use]
    pub fn of<'a>(features: &'a [Self], fn_id: &str) -> Option<&'a Self> {
        features.iter().find(|feature| feature.fn_id() == fn_id)
    }

    /// Whether the function `fn_id` has a result (`zkp_req`, Section 3): the
    /// entry's rule. A function the rulebook does not declare answers `false` —
    /// the assertion shape, which the structure check requires to carry `true`
    /// and so fails closed. Unreachable for a query the grammar read (every
    /// item's `fn_id` is one of the rulebook's entries).
    #[must_use]
    pub fn has_result(features: &[Self], fn_id: &str) -> bool {
        match Self::of(features, fn_id) {
            Some(Self::Pseudonym { .. }) => true,
            Some(Self::AgeCheck { .. }) | None => false,
        }
    }

    /// The claim row the `age_check` assertions hold for, or `None` for a
    /// rulebook that declares no `age_check` — the answer's assertion check has
    /// no birth date to read, and no assertion to fail.
    #[must_use]
    pub fn age_check_claim(features: &[Self]) -> Option<usize> {
        match features
            .iter()
            .find(|feature| matches!(feature, Self::AgeCheck { .. }))
        {
            Some(Self::AgeCheck { claim, .. }) => Some(*claim),
            _ => None,
        }
    }
}
