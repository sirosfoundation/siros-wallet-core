//! Phase 2: the response to a selection, from the request, the ids the platform returns,
//! the wallet's credentials, its configuration, the resources its caller fetches and its host's
//! modules. Each id is a record the matcher wrote. Phase 2 trusts the user's choice of records
//! alone: it derives every record itself, with the matcher's code, from the request it holds and
//! its own data, answers only records equal to its own, and falls back on any other. A record
//! commits to the request the matcher displayed, so a request that differs between the matcher
//! and phase 2 makes them differ.
//!
//! Its steps: [`Prepared::prepare`] derives and checks the records and asks for the resources
//! their profiles revalidate with; the caller fetches each of [`Prepared::questions`];
//! [`Prepared::respond`] takes the fetches and writes the presentations; the caller signs each of
//! [`Signing::asks`] and answers each of [`Signing::format_asks`]; [`Signing::answer`] takes the
//! answers, and builds the response once no presentation waits on a further ask.

mod prepared;
mod response;
mod route;
mod selection;

pub use prepared::{Prepared, Round, Signing};
pub use response::{
    AnswerContent, AuthorizationResponse, Body, Built, DcApiData, Delivery, ErrorContent,
    ErrorResponse, FormMedia, ModeRoute, NotObject, PostBody, ResponseMember, RouteKey, VpToken,
};
pub use route::{AnswerRoute, Route, Unroutable};

use std::fmt;

use siros_explain::Explain;
use siros_syntax::AllOf;

use crate::host::{AuthenticationNeed, Categories};
use crate::matching::RecordError;
use crate::plugins::{Fault, FindingData, ProfileFinding};
use crate::refusal::{QuotedList, Refused};
use crate::session::{Session, SessionBinding};

/// A returned record by its position in the selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize)]
#[serde(transparent)]
pub struct RecordIndex(usize);

impl RecordIndex {
    /// The position.
    #[must_use]
    pub const fn get(self) -> usize {
        self.0
    }
}

impl fmt::Display for RecordIndex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// What phase 2 found for one record, by its position in the selection.
#[derive(Debug)]
pub enum Finding {
    /// The record is none the wallet derives from the request and its data.
    Diverged {
        /// The record's position.
        record: RecordIndex,
    },
    /// The record is one the wallet derives but for the texts it showed: the End-User read
    /// other texts than the wallet's context resolves, such as a matcher's registration written
    /// before the wallet changed its wording or its language.
    Rendered {
        /// The record's position.
        record: RecordIndex,
    },
    /// Its credential can no longer be presented.
    Unusable {
        /// The record's position.
        record: RecordIndex,
    },
    /// Its profile found that something the matcher assumed no longer holds.
    Revalidation {
        /// The record's position.
        record: RecordIndex,
        /// The profile's finding.
        finding: ProfileFinding,
    },
    /// Its format found that something phase 1 assumed of the credential and the option no
    /// longer holds.
    Format {
        /// The record's position.
        record: RecordIndex,
        /// The format's finding.
        finding: Box<dyn FindingData>,
    },
}

/// How a mode's route or body breaks its registration, the cause of phase 2's fault: the mode
/// broke its contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error, Explain)]
pub enum RouteBreach {
    /// A mode registered for errors alone routed an answer.
    #[error("a mode that carries errors routed an answer")]
    #[explain(id = "route_breach.errors_answered")]
    ErrorsAnswered,
    /// A mode in the clear chose a key.
    #[error("a mode in the clear chose a key")]
    #[explain(id = "route_breach.key_in_the_clear")]
    KeyInTheClear,
    /// A JWE mode chose no key.
    #[error("a JWE mode chose no key")]
    #[explain(id = "route_breach.no_key")]
    NoKey,
    /// A JWE mode chose a key outside the request's `client_metadata.jwks`.
    #[error("a JWE mode chose a key the request does not name")]
    #[explain(id = "route_breach.foreign")]
    Foreign,
    /// A JWE mode chose a key or an `enc` the sealing module does not state.
    #[error("a mode chose a key or an enc the sealing module does not state")]
    #[explain(id = "route_breach.unstated")]
    Unstated,
    /// A JWE mode chose an `enc` the Verifier does not list (§5.1, §8.3).
    #[error("a mode chose an enc the Verifier does not list")]
    #[explain(id = "route_breach.unlisted")]
    Unlisted,
    /// A mode wrote a body of another channel than the request's.
    #[error("a mode wrote a body of another channel than the request's")]
    #[explain(id = "route_breach.body_channel")]
    BodyChannel,
    /// A mode chose the other sealing than its registration's: its own under `jwe_mode`, or the
    /// core's under `sealing_mode`.
    #[error("a mode chose the other sealing than its registration's")]
    #[explain(id = "route_breach.sealing")]
    Sealing,
}

/// How a registered part of the Authorization Response's parameters breaks its registration, the
/// cause of phase 2's fault: the part broke its contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error, Explain)]
pub enum ParameterBreach {
    /// A member of a name outside the names the registry checked for the part.
    #[error("a part wrote a response parameter it does not declare")]
    #[explain(id = "parameter_breach.undeclared")]
    Undeclared,
    /// A member of a name an earlier member holds.
    #[error("a response parameter written twice")]
    #[explain(id = "parameter_breach.twice")]
    Twice,
}

/// A profile wrote a presentation member outside those it declares for the placement, the cause of
/// phase 2's fault.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error, Explain)]
#[explain(id = "undeclared_member")]
#[error("a profile wrote a presentation member it does not declare")]
pub struct UndeclaredMember;

/// Why phase 2 rejects a selection: its ids are no records, or no selection the request allows.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Explain)]
pub enum Rejection {
    /// An id that is no record.
    #[error(transparent)]
    NotARecord(#[from] RecordError),
    /// A query takes one record without `multiple`, distinct credentials with it.
    #[error("{query}: {records} records, {credentials} credentials")]
    #[explain(id = "rejection.query_records")]
    QueryRecords {
        /// The query.
        query: String,
        /// Its records.
        records: usize,
        /// Their distinct credentials.
        credentials: usize,
    },
    /// Two records carry transactions.
    #[error("two records carry transactions; one confirmation carries one")]
    #[explain(id = "rejection.two_transactions")]
    TwoTransactions,
    /// The queries presented are none of the request's alternatives.
    #[error("the queries {} are none of the request's alternatives", QuotedList(.0))]
    #[explain(id = "rejection.no_alternative")]
    NoAlternative(#[explain(skip)] Vec<String>),
}

/// Why phase 2 answers nothing.
#[derive(Debug, thiserror::Error, Explain)]
pub enum Outcome {
    /// The request breaks a rule.
    #[error(transparent)]
    Refused(#[from] Refused),
    /// The ids are no records, or no selection the request allows.
    #[error(transparent)]
    Rejected(#[from] Rejection),
    /// A record is none the wallet derives, or something the matcher assumed no longer holds. The
    /// wallet re-runs the consent from the request it holds, the credentials that cannot be
    /// presented left out. The re-run and the phase 2 that follows use the registry
    /// [informed](crate::plugins::Registry::informed) of the findings. The user confirms again in
    /// the wallet's own UI.
    #[error("{} finding(s) make phase 2 fall back", .0.items().len())]
    #[explain(id = "outcome.fallback")]
    Fallback(#[explain(skip)] AllOf<Finding>),
    /// A URI request whose mode names no registered error mode (C5): the End-User alone hears
    /// of it.
    #[error(transparent)]
    Unroutable(#[from] Unroutable),
    /// The wallet failed to authenticate the End-User (OpenID4VP §8.5 `access_denied`).
    #[error("the Wallet failed to authenticate the End-User")]
    #[explain(id = "outcome.user_unauthenticated")]
    UserUnauthenticated,
    /// The End-User's authentication covers fewer PSD2 categories than a record's profile needs
    /// (CS-12 §5 item 4; TS12 §3.6).
    #[error(
        "the End-User's authentication covers {covered} PSD2 categories, and a {need} need asks for more"
    )]
    #[explain(id = "outcome.authentication_too_weak")]
    AuthenticationTooWeak {
        /// The strongest need of the records' profiles.
        need: AuthenticationNeed,
        /// The categories the factors cover.
        covered: Categories,
    },
    /// A format made no presentation: a step failed without a bug, such as a cancelled key
    /// prompt (OpenID4VP §8.5 `access_denied`).
    #[error("the presentation failed: {0}")]
    #[explain(id = "outcome.not_presented")]
    NotPresented(#[source] Box<dyn Explain>),
    /// A plug-in failed.
    #[error(transparent)]
    Fault(#[from] Fault),
}
