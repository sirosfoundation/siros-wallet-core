//! The plug-in's statements, which the wallet words, and its errors.

use siros_explain::Explain;
use siros_openid4vp::plugins::{Clause, Exclusion};
use siros_openid4vp::refusal::{ErrorCode, RequestRule};
use siros_openid4vp::request::MAX_POSITIONS;

use crate::age::Age;
use crate::catalogue::CatalogueRule;
use crate::date::Date;
use crate::policy::RequestRefusal;
use crate::presenter::ProveError;

/// A text of a nym_auth credential's card.
#[derive(Debug, Clone, PartialEq, Eq, siros_i18n::Message)]
pub enum CardText {
    /// The card's title: an attestation that proves statements about its holder and discloses
    /// none of its data.
    #[message(id = "card.title")]
    Title,
    /// The label of a `pseudonym` item's row.
    #[message(id = "card.pseudonym")]
    Pseudonym,
    /// A `pseudonym` item's value: an identifier that this Verifier alone receives.
    #[message(id = "card.pseudonym_value")]
    PseudonymValue,
    /// The label of an `age_check` item's row.
    #[message(id = "card.age")]
    Age,
    /// An `age_check` of `range` `A-B`: an age from `min` to `max` years.
    #[message(id = "card.age_between")]
    AgeBetween {
        /// A.
        min: Age,
        /// B.
        max: Age,
    },
    /// An `age_check` of `range` `A+`: an age of `min` years or more.
    #[message(id = "card.age_at_least")]
    AgeAtLeast {
        /// A.
        min: Age,
    },
    /// An `age_check` of `range` `B-`: an age of `max` years or less.
    #[message(id = "card.age_at_most")]
    AgeAtMost {
        /// B.
        max: Age,
    },
    /// An `age_check` with `ge` and `le`: a birth date from `earliest` to `cutoff`.
    #[message(id = "card.born_between")]
    BornBetween {
        /// `ge`, E.
        earliest: Date,
        /// `le`, C.
        cutoff: Date,
    },
    /// An `age_check` with `ge` alone: a birth date on or after `earliest`.
    #[message(id = "card.born_from")]
    BornFrom {
        /// `ge`, E.
        earliest: Date,
    },
    /// An `age_check` with `le` alone: a birth date on or before `cutoff`.
    #[message(id = "card.born_until")]
    BornUntil {
        /// `le`, C.
        cutoff: Date,
    },
}

impl CardText {
    /// The texts every card can show before any request.
    pub const FIXED: [Self; 4] = [
        Self::Title,
        Self::Pseudonym,
        Self::PseudonymValue,
        Self::Age,
    ];
}

/// A rule that a `zkp_req` Credential Query breaks, each `invalid_request` (`zkp_req`, Section
/// 5).
#[derive(Debug, thiserror::Error, Explain)]
pub enum QueryRule {
    /// Multiple registered catalogues claim a query. No policy may shadow another.
    #[error("multiple catalogues claim the same zkp_req query")]
    #[explain(id = "rules.ambiguous")]
    Ambiguous,
    /// A catalogue cannot interpret a query it claimed.
    #[error("catalogue does not accept this credential type")]
    #[explain(id = "rules.unclaimed")]
    Unclaimed,
    /// A rule of `zkp_req` over the query or the Verifier's `vp_formats_supported` (Sections 1.1
    /// to 2.1).
    #[error("the query breaks zkp_req's rule {}", .0.code())]
    #[explain(id = "rules.zkp_req")]
    ZkpReq(#[source] siros_zkp_req::RequestRule),
    /// `_req` holds more items than the core numbers in an option.
    #[error("_req holds more than {} items", MAX_POSITIONS)]
    #[explain(id = "rules.items")]
    Items,
    /// A rule of the nym_auth function catalogue (nym_auth rulebook, "Function catalogue").
    #[error("the query breaks the nym_auth catalogue's rule {}", .0.code())]
    #[explain(id = "rules.catalogue")]
    Catalogue(#[source] CatalogueRule),
    /// A rule of nym_auth's policy: "Binding", "Response confidentiality" and "Verifier
    /// identity" (nym_auth rulebook).
    #[error("the request breaks nym_auth's rule {}", .0.code())]
    #[explain(id = "rules.policy")]
    Policy(#[source] RequestRefusal),
}

/// `zkp_req`, Section 5: a query that breaks a rule of `zkp_req` or of the function catalogue.
impl RequestRule for QueryRule {
    fn code(&self) -> ErrorCode {
        ErrorCode::INVALID_REQUEST
    }
}

/// Why a credential answers no option of a nym_auth query: no system pairs with it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error, Explain)]
pub enum Unpaired {
    /// The query asks for another credential type than nym_auth's, whose functions no rulebook
    /// of this wallet defines.
    #[error("no system of the wallet proves over the query's credential type")]
    #[explain(id = "unpaired.other_type")]
    OtherType,
    /// The credential holds no nym_auth attestation, in no layout.
    #[error("the credential holds no nym_auth attestation")]
    #[explain(id = "unpaired.no_layout")]
    NoLayout,
    /// The Verifier lists no system that reads the credential's layout on a listed proof
    /// backend.
    #[error("the Verifier lists no system that reads the credential's layout")]
    #[explain(id = "unpaired.not_listed")]
    NotListed,
    /// The credential's system pairs with no option of the query: the system does not support
    /// the option's functions or parameter values.
    #[error("the credential's system supports no option of the query")]
    #[explain(id = "unpaired.no_usable_pair")]
    NoUsablePair,
}

impl Exclusion for Unpaired {
    fn clause(&self) -> Clause {
        match self {
            Self::OtherType | Self::NoUsablePair => Clause::cited("zkp_req §1.3"),
            Self::NoLayout | Self::NotListed => Clause::cited("nym_auth 0.7 Systems"),
        }
    }
}

/// The host's prover made no presentation: `access_denied` (`zkp_req`, Section 5: "proving
/// fails").
#[derive(Debug, thiserror::Error, Explain)]
#[error("the prover made no presentation: {}", .0.code())]
#[explain(id = "present.unproved")]
pub struct Unproved(#[source] pub(super) ProveError);
