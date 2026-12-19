//! The rulebook registry: the selection layer where a rulebook's implementation shape is
//! chosen — a config-driven rulebook (the standard pattern, composed from its config and
//! derivation closures) or a native-code rulebook (a chain implemented in Rust, calling the
//! primitives by hand) — and the dispatch that composes the selection (#198, the operator's
//! design directive, 2026-12-05: the reference becomes the first native plugin; both shapes
//! coexist behind one selection).
//!
//! The three layers the architecture fixes, as this crate carries them:
//!
//! 1. **The primitives** — the raw tools: [`catalogue`](crate::catalogue)'s query rules,
//!    [`mdoc`](crate::mdoc)'s form, [`attestation`]'s witness types,
//!    [`verifier_id`](crate::verifier_id)'s derivations, [`prover`](crate::prover)'s job.
//!    Public, composable.
//! 2. **The standard pattern** — [`pattern`](crate::pattern): the parameterized flow
//!    claims → seed → derivation → witness → proof → verify, driven by a
//!    [`Rulebook`](crate::pattern::Rulebook)'s config and closures.
//! 3. **The rulebook** — the config: [`rulebook::NymAuthRulebook`](crate::rulebook), the
//!    data + the derivation closures.
//!
//! The registry is the fourth piece, the one the directive adds: the table that names both
//! **shapes** a rulebook ships in and the dispatch that composes either. The hand-written
//! modules — [`attestation`] (the witness chain),
//! [`presenter`] (the answer, the statement, the job, the presentation)
//! and [`verify`](crate::verify) (the Verifier's checks) — are the **native plugin**: a
//! rulebook implemented in Rust over the primitives, the escape-hatch form. They stay
//! in-tree, load-bearing as the equivalence tests' oracle.
//!
//! | Entry | Shape | The 80/20 |
//! | --- | --- | --- |
//! | [`entry::CONFIG_NYM_AUTH`] (`config nym_auth`) | [`Shape::Config`] | The standard pattern over [`NymAuthRulebook`]: the 80% form. **The default** ([`Shape::DEFAULT`]) — validated live as the default (v0.12.0, #198's cutover), and unchanged here. |
//! | [`entry::NATIVE_NYM_AUTH`] (`native nym_auth`) | [`Shape::Native`] | The hand-written chain: the 20% form (the escape hatch), selectable, never the default. |
//!
//! Both entries prove the *same* rulebook (nym_auth) over the *same* primitives;
//! `tests/config_equivalence.rs` pins the chains byte-identical and `tests/registry.rs`
//! pins the dispatch selecting either. A second rulebook arrives as either shape and
//! registers the same way: a config entry is another [`Rulebook`](crate::pattern::Rulebook)
//! implementation over the pattern; a native entry is another chain over the primitives.
//! The dispatch serves both identically.
//!
//! The composition points, where [`pattern`](crate::pattern) hard-wired its driver and this module selects:
//! the system lookup (`SystemSpec::<NymAuthSystem>::find::<NymAuthRulebook>` for the config
//! shape, [`NymAuthSystem::from_id`] for the native), the query read
//! ([`grammar::Query::read`](crate::pattern::grammar::Query::read) against
//! [`NymAuthQuery::from_query`]), the pair ([`OptionView::pair`](crate::pattern::pair::OptionView::pair)
//! against [`NymAuthOption::pair`](crate::pair::NymAuthOption::pair)), the witness
//! ([`pattern::witness`](crate::pattern::witness) against [`attestation`]), the answer and the statement
//! ([`pattern::answer`](crate::pattern::answer) and [`pattern::present`](crate::pattern::present) against [`presenter`]). The verifier-side
//! stays per shape ([`verify`](crate::verify) and [`pattern::verify`](crate::pattern::verify)): the hosts that
//! verify name their chain as they always did.

use crate::date::DateTime;
use siros_mdoc::stored::{SigStructure, StoredMdoc as Mdoc};
use siros_trust::AdmittedIssuer;
use siros_zkp_req::{PairRefusal, SystemId, ZkpFormats, ZkpReqQuery};

use crate::attestation::{self, TestedAttestation, UsableAttestation};
use crate::catalogue::{CatalogueRule, Catalogued, NymAuthQuery};
use crate::layout::{Layout, Selection};
use crate::outcome::CredentialCode;
use crate::pattern::answer::Answer as ConfigAnswer;
use crate::pattern::grammar;
use crate::pattern::present::Prepared as ConfigPrepared;
use crate::pattern::systems::SystemSpec;
use crate::pattern::witness::{Tested as ConfigTested, Usable as ConfigUsable};
use crate::presenter::{self, Answer as NativeAnswer, ProveError, Session};
use crate::prover::{ProofJob, ProofOutput, Prover, Statement};
use crate::rulebook::NymAuthRulebook;
use crate::system::{pair_code, NymAuthSystem, Unsupported};
use crate::verifier_id::PseudonymValue;

/// The registry's entry IDs, as a host names the implementation it selects.
pub mod entry {
    /// `config nym_auth` — the config-driven nym_auth rulebook: the standard pattern
    /// ([`pattern`](crate::pattern)) composed from the config and derivation closures
    /// ([`rulebook::NymAuthRulebook`](crate::rulebook::NymAuthRulebook)). The default.
    pub const CONFIG_NYM_AUTH: &str = "config nym_auth";
    /// `native nym_auth` — the native-code nym_auth rulebook: the hand-written chain
    /// ([`attestation`](crate::attestation), [`presenter`](crate::presenter),
    /// [`verify`](crate::verify)) calling the primitives by hand. Selectable, not the
    /// default.
    pub const NATIVE_NYM_AUTH: &str = "native nym_auth";
}

/// The implementation shape of a rulebook, as the registry selects it: the config-driven
/// standard pattern, or the native chain over the primitives. Both shapes of one rulebook
/// produce byte-identical presentations — the equivalence tests' bar.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Shape {
    /// The config-driven rulebook: the standard pattern composed from its config and
    /// derivation closures. [`entry::CONFIG_NYM_AUTH`].
    Config,
    /// The native-code rulebook: the chain implemented in Rust, calling the primitives by
    /// hand. [`entry::NATIVE_NYM_AUTH`].
    Native,
}

impl Shape {
    /// The shape the entry `id` names: [`None`](Self::of) for an id the registry does not
    /// carry — the dispatch refuses an unknown entry rather than guessing a shape.
    #[must_use]
    pub fn of(id: &str) -> Option<Self> {
        match id {
            entry::CONFIG_NYM_AUTH => Some(Self::Config),
            entry::NATIVE_NYM_AUTH => Some(Self::Native),
            _ => None,
        }
    }

    /// The entry's ID.
    #[must_use]
    pub fn id(self) -> &'static str {
        match self {
            Self::Config => entry::CONFIG_NYM_AUTH,
            Self::Native => entry::NATIVE_NYM_AUTH,
        }
    }

    /// The registry's default: [`Self::Config`] — the config-composed chain, validated live
    /// as the default (v0.12.0, #198's cutover). The native plugin is the selectable example,
    /// never the default.
    pub const DEFAULT: Self = Self::Config;
}

/// Why the registry composes no presentation: the first failing phase, either shape, in the
/// stable vocabulary the phases share (the code the wasm host surfaces, the codes the wallet
/// reports).
#[derive(Debug, Clone, PartialEq, thiserror::Error)]
#[error("{}", self.code())]
pub enum Refusal {
    /// The system the host named is not one the rulebook's systems table carries:
    /// `unknown_system`.
    UnknownSystem,
    /// The choice names an option the query does not hold: `choice_option_unknown`.
    /// Both [`Presentation::select`] and [`Presentation::prepare`] check explicit choices.
    OptionUnknown,
    /// The query asks for a credential the rulebook does not prove over:
    /// `not_a_nym_auth_query`.
    OtherType,
    /// The query breaks a rule of the rulebook's catalogue: the rule's own code.
    Rule(#[from] CatalogueRule),
    /// No option of the query has a usable pair for the system: `no_usable_pair`.
    NoUsablePair,
    /// The choice's pair is not usable: the matching refusal's own code.
    Pair(#[from] PairRefusal<Unsupported>),
    /// The credential fails the rulebook's tests at the proof time.
    Unusable(Unusable),
    /// The credential's Document Signer is not admitted for the query: the admission's own
    /// code.
    Issuer(attestation::OtherIssuer),
    /// The attestation does not answer the option: the answer's own code.
    Unanswerable(#[from] presenter::Unanswerable),
    /// The statement does not prepare in the session: the prove error's own code.
    Prove(#[from] ProveError),
    /// No system reads the credential's layout for the Verifier: the selection's own code
    /// (`system_not_listed`).
    Selection(#[from] Selection),
}

impl Refusal {
    /// First failed check for the holder's local credential picker. Never send
    /// item or credential details to the verifier.
    pub(crate) fn local_code(&self) -> &'static str {
        let detail = match self {
            Self::Unusable(Unusable::Fails(codes)) => codes.first().map(|code| code.code()),
            Self::Unanswerable(presenter::Unanswerable::Failed(errors))
            | Self::Prove(ProveError::Rejected(errors)) => errors.first().map(|error| error.code()),
            _ => None,
        };
        detail.unwrap_or_else(|| self.code())
    }

    /// The error the Verifier receives when no other credential answers (`zkp_req`, Section 5),
    /// as the `zkp_req` plug-in's flow sends it:
    /// - `invalid_request` for a query that breaks the catalogue;
    /// - `vp_formats_not_supported` when no system proves over the query's type, the credential
    ///   holds no attestation of the rulebook, no listed system reads the credential, or no
    ///   option has a usable pair. The plug-in excludes such a credential by its format
    ///   (`plugin::Unpaired`).
    /// - `access_denied` for a credential that fails at the proof time. The flow then shows the
    ///   consent again without it.
    /// - the prove error's code ([`ProveError::error_code`]).
    ///
    /// `None` for the host's own choice of a system or an option, and for a broken contract.
    #[must_use]
    pub fn error_code(&self) -> Option<siros_zkp_req::ErrorCode> {
        use siros_zkp_req::ErrorCode;
        match self {
            Self::UnknownSystem | Self::OptionUnknown => None,
            Self::Rule(_) => Some(ErrorCode::InvalidRequest),
            Self::OtherType
            | Self::Unusable(Unusable::OtherDocType)
            | Self::Selection(_)
            | Self::NoUsablePair => Some(ErrorCode::VpFormatsNotSupported),
            Self::Pair(_)
            | Self::Unusable(Unusable::Unreadable(_) | Unusable::Fails(_))
            | Self::Issuer(_)
            | Self::Unanswerable(_) => Some(ErrorCode::AccessDenied),
            Self::Prove(prove) => prove.error_code(),
        }
    }

    /// A stable identifier: `unknown_system`, `choice_option_unknown`,
    /// `not_a_nym_auth_query`, the pair refusal's, `no_usable_pair`, the tests', the
    /// admission's, the answer's or the prove error's own code.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::UnknownSystem => "unknown_system",
            Self::OptionUnknown => "choice_option_unknown",
            Self::OtherType => "not_a_nym_auth_query",
            Self::Rule(rule) => rule.code(),
            Self::NoUsablePair => "no_usable_pair",
            Self::Pair(refusal) => pair_code(refusal),
            Self::Unusable(unusable) => unusable.code(),
            Self::Issuer(issuer) => issuer.code(),
            Self::Unanswerable(unanswerable) => unanswerable.code(),
            Self::Prove(prove) => prove.code(),
            Self::Selection(selection) => selection.code(),
        }
    }
}

/// Why a credential is no attestation of the selected chain at the proof time: the
/// rulebook's own tests, either shape, in the one vocabulary — the form, the issuer
/// signature, the validity. The pattern's fault maps to the reference's vocabulary
/// ([`attestation::Unusable`]'s), which both shapes' tests share.
#[derive(Debug, Clone, PartialEq, thiserror::Error)]
#[error("{}", self.code())]
pub enum Unusable {
    /// The credential is an mdoc of another `docType`: `other_doc_type`.
    OtherDocType,
    /// The credential does not read in the rulebook's form, or its Document Signer is none:
    /// the reading's own code (`credential_form`).
    Unreadable(attestation::Unreadable),
    /// The credential reads and fails the tests: their codes, in the order
    /// `issuer_signature`, `validity`.
    Fails(Vec<CredentialCode>),
}

impl Unusable {
    /// The codes of the failed tests: empty for another `docType`, `credential_form` for an
    /// unreadable credential.
    #[must_use]
    pub fn codes(&self) -> &[CredentialCode] {
        match self {
            Self::OtherDocType => &[],
            Self::Unreadable(_) => &[CredentialCode::CredentialForm],
            Self::Fails(codes) => codes,
        }
    }

    /// A stable identifier: `other_doc_type`, `credential_form`, or `credential` for the
    /// failed tests.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::OtherDocType => "other_doc_type",
            Self::Unreadable(_) => CredentialCode::CredentialForm.code(),
            Self::Fails(_) => "credential",
        }
    }
}

impl From<attestation::Unusable> for Unusable {
    fn from(unusable: attestation::Unusable) -> Self {
        match unusable {
            attestation::Unusable::OtherDocType => Self::OtherDocType,
            attestation::Unusable::Unreadable(unreadable) => Self::Unreadable(unreadable),
            // The failures the tests of the form give; the credential they tested stays
            // with the reference (the match's caller reads the codes).
            attestation::Unusable::Fails(failures) => Self::Fails(failures.codes().to_vec()),
        }
    }
}

impl From<crate::pattern::witness::Unusable<NymAuthRulebook>> for Unusable {
    fn from(unusable: crate::pattern::witness::Unusable<NymAuthRulebook>) -> Self {
        use crate::pattern::witness::Unreadable as PatternUnreadable;
        match unusable {
            crate::pattern::witness::Unusable::OtherDocType => Self::OtherDocType,
            crate::pattern::witness::Unusable::Unreadable(PatternUnreadable::Form(fault)) => {
                Self::Unreadable(attestation::Unreadable::Form(fault))
            }
            crate::pattern::witness::Unusable::Unreadable(PatternUnreadable::Signer(fault)) => {
                Self::Unreadable(attestation::Unreadable::Signer(fault))
            }
            crate::pattern::witness::Unusable::Fails { codes } => Self::Fails(codes),
        }
    }
}

/// A presentation ready for the device signature, then for the prover: the registry's
/// composition, either shape. The device key signs [`Self::data_to_sign`] host-side; the
/// prover proves [`Self::job`]; [`Self::assemble`] builds the presentation.
#[derive(Debug)]
pub enum Prepared {
    /// The config-driven chain's.
    Config(Box<ConfigPrepared<NymAuthRulebook>>),
    /// The native chain's (the hand-written reference).
    Native(Box<presenter::Prepared>),
}

impl Prepared {
    /// The data the device key signs with ES256: the COSE `Sig_structure` of Section 5.
    #[must_use]
    pub fn data_to_sign(&self) -> &SigStructure {
        match self {
            Self::Config(prepared) => prepared.data_to_sign(),
            Self::Native(prepared) => prepared.data_to_sign(),
        }
    }

    /// The statement the proof establishes.
    #[must_use]
    pub fn statement(&self) -> &Statement<NymAuthSystem> {
        match self {
            Self::Config(prepared) => prepared.statement(),
            Self::Native(prepared) => prepared.statement(),
        }
    }

    /// The pseudonym the rulebook's derivation gives for the session.
    #[must_use]
    pub fn pseudonym(&self) -> Option<&PseudonymValue> {
        match self {
            Self::Config(prepared) => Some(prepared.pseudonym()),
            Self::Native(prepared) => prepared.pseudonym(),
        }
    }

    /// The prover's job, once the device signature verifies under the MSO's device key.
    ///
    /// # Errors
    ///
    /// [`ProveError`]: the signature does not verify (`device_binding`).
    pub fn job(
        &self,
        device_signature: &crate::signature::Signature,
    ) -> Result<ProofJob<NymAuthRulebook>, ProveError> {
        match self {
            Self::Config(prepared) => prepared.job(device_signature),
            Self::Native(prepared) => prepared.job(device_signature),
        }
    }

    /// The presentation of the prover's output (`zkp_req`, Section 4).
    ///
    /// # Errors
    ///
    /// [`ProveError`]: the prover's pseudonym is not the derivation's, or its `zk_proof`
    /// breaks the backend's length rules.
    pub fn assemble(
        &self,
        output: &ProofOutput,
    ) -> Result<siros_zkp_req::ZkpPresentation, ProveError> {
        match self {
            Self::Config(prepared) => prepared.assemble(output),
            Self::Native(prepared) => prepared.assemble(output),
        }
    }

    /// The job, the prover and [`Self::assemble`], for a host that links a prover.
    ///
    /// # Errors
    ///
    /// [`ProveError`]: the device signature, the prover's failure, or its output.
    pub fn prove(
        &self,
        device_signature: &crate::signature::Signature,
        prover: &dyn Prover<NymAuthRulebook>,
    ) -> Result<siros_zkp_req::ZkpPresentation, ProveError> {
        match self {
            Self::Config(prepared) => prepared.prove(device_signature, prover),
            Self::Native(prepared) => prepared.prove(device_signature, prover),
        }
    }
}

/// A credential and the catalogue reading of the query it will answer. Reading first
/// lets a host reject malformed requests before asking about trust or selecting a
/// system. The same typed query drives proof preparation.
pub struct Presentation<'a> {
    credential: &'a Mdoc,
    read: Read,
}

enum Read {
    Config(Box<grammar::Query<NymAuthRulebook>>),
    Native(NymAuthQuery),
}

impl<'a> Presentation<'a> {
    /// Read the query under the rulebook for the credential's layout. Both shapes
    /// handle v1. The native chain also handles nym_auth 0.7's layouts.
    ///
    /// # Errors
    ///
    /// [`Refusal::OtherType`] for another credential type or [`Refusal::Rule`] for
    /// a query that breaks the catalogue.
    pub fn read(shape: Shape, credential: &'a Mdoc, query: ZkpReqQuery) -> Result<Self, Refusal> {
        let read = match chain(shape, credential) {
            Shape::Config => match grammar::Query::<NymAuthRulebook>::read(query)? {
                grammar::Read::Query(read) => Read::Config(read),
                grammar::Read::OtherType => return Err(Refusal::OtherType),
            },
            Shape::Native => match NymAuthQuery::from_query(query)? {
                Catalogued::NymAuth(read) => Read::Native(read),
                Catalogued::OtherType(_) => return Err(Refusal::OtherType),
            },
        };
        Ok(Self { credential, read })
    }

    /// The query whose catalogue rules have passed.
    #[must_use]
    pub fn query(&self) -> &ZkpReqQuery {
        match &self.read {
            Read::Config(read) => read.query(),
            Read::Native(read) => read.query(),
        }
    }

    /// Choose a listed circuit that reads this credential and supports the selected
    /// option. An age-only request cannot silently acquire a pseudonym.
    ///
    /// # Errors
    ///
    /// [`Refusal`] if the option is unknown or no circuit pairs with it.
    pub fn select(
        &self,
        formats: &ZkpFormats,
        option: Option<usize>,
    ) -> Result<NymAuthSystem, Refusal> {
        self.select_in(formats, option, &NymAuthSystem::ALL)
    }

    /// As [`Self::select`], limited to the caller's registered systems. Search the
    /// requested options in order, and within each, the offered systems in order.
    ///
    /// # Errors
    ///
    /// [`Refusal`] if the option is unknown or no enabled system can answer.
    pub fn select_in(
        &self,
        formats: &ZkpFormats,
        option: Option<usize>,
        enabled: &[NymAuthSystem],
    ) -> Result<NymAuthSystem, Refusal> {
        if option.is_some_and(|index| index >= self.query().options().len()) {
            return Err(Refusal::OptionUnknown);
        }
        let layout =
            Layout::of(self.credential).ok_or(Refusal::Unusable(Unusable::OtherDocType))?;
        // A missing system/backend is distinct from a listed system refusing
        // every approved option. The verifier's option order takes precedence.
        layout.select_in(formats, enabled)?;
        let approved = |index| option.is_none_or(|selected| selected == index);
        match &self.read {
            Read::Config(read) => read
                .options()
                .enumerate()
                .filter(|(index, _)| approved(*index))
                .find_map(|(_, candidate)| {
                    layout.listed(formats, enabled).find(|system| {
                        SystemSpec::find::<NymAuthRulebook>(&system.id()).is_some_and(|spec| {
                            candidate
                                .paired(formats, spec, &crate::age::Bounds::WIDEST)
                                .is_ok()
                        })
                    })
                }),
            Read::Native(read) => read
                .options()
                .enumerate()
                .filter(|(index, _)| approved(*index))
                .find_map(|(_, candidate)| {
                    layout
                        .for_option_in(self.credential, formats, candidate, None, enabled)
                        .ok()
                }),
        }
        .ok_or(Refusal::NoUsablePair)
    }

    /// Prepare the chosen option, or the first usable pair in verifier order if
    /// the host delegates the choice. Never substitute another option for a choice.
    ///
    /// # Errors
    ///
    /// [`Refusal`] for a failed pairing, credential test, admission, answer or statement.
    #[allow(clippy::too_many_arguments)] // shared inputs of both rulebook implementations
    pub fn prepare(
        &self,
        system: NymAuthSystem,
        option: Option<usize>,
        formats: &ZkpFormats,
        issuer: &AdmittedIssuer,
        seed: &crate::attestation::SecretSeed,
        session: &Session,
        now: DateTime,
    ) -> Result<Prepared, Refusal> {
        let date = now.date();
        match &self.read {
            Read::Config(read) => {
                let spec = SystemSpec::<NymAuthSystem>::find::<NymAuthRulebook>(&system.id())
                    .ok_or(Refusal::UnknownSystem)?;
                let pair = choose(read.options().map(|o| o.pair(formats, spec, date)), option)?;
                let attestation = attest_config(read, self.credential, issuer, now)?;
                let answer = ConfigAnswer::new(pair, attestation, seed)?;
                let prepared = ConfigPrepared::<NymAuthRulebook>::in_session(answer, session)?;
                Ok(Prepared::Config(Box::new(prepared)))
            }
            Read::Native(read) => {
                let pair = choose(
                    read.options().map(|o| o.pair(formats, system, date)),
                    option,
                )?;
                let attestation = attest_native(read, self.credential, issuer, now)?;
                let answer = NativeAnswer::new(pair, attestation, seed)?;
                let prepared = presenter::Prepared::in_session(answer, session)?;
                Ok(Prepared::Native(Box::new(prepared)))
            }
        }
    }
}

/// A failed choice and a request without any usable option have different wire
/// errors. Only return a pair authorized by the host.
fn choose<P>(
    pairs: impl Iterator<Item = Result<P, PairRefusal<Unsupported>>>,
    chosen: Option<usize>,
) -> Result<P, Refusal> {
    let mut another = false;
    let mut rejected = None;
    for (index, pair) in pairs.enumerate() {
        match pair {
            Ok(pair) if chosen.is_none() || chosen == Some(index) => return Ok(pair),
            Ok(_) => another = true,
            Err(reason) if chosen == Some(index) => rejected = Some(reason),
            Err(_) => {}
        }
    }
    match (chosen, rejected) {
        (Some(_), None) => Err(Refusal::OptionUnknown),
        (_, Some(reason)) if another => Err(Refusal::Pair(reason)),
        _ => Err(Refusal::NoUsablePair),
    }
}

/// The first option with a usable pair for the system the host named. Use
/// [`Presentation::read`] when admitting the issuer after reading the catalogue.
///
/// # Errors
///
/// [`Refusal`]: the first failing phase, either shape.
#[allow(clippy::too_many_arguments)] // the flow's own fact set
pub fn present(
    shape: Shape,
    system: &SystemId,
    query: &ZkpReqQuery,
    formats: &ZkpFormats,
    credential: &Mdoc,
    issuer: &AdmittedIssuer,
    seed: &crate::attestation::SecretSeed,
    session: &Session,
    now: DateTime,
) -> Result<Prepared, Refusal> {
    let system = NymAuthSystem::from_id(system).ok_or(Refusal::UnknownSystem)?;
    Presentation::read(shape, credential, query.clone())?
        .prepare(system, None, formats, issuer, seed, session, now)
}

/// The presentation of the chosen option and system.
///
/// # Errors
///
/// [`Refusal`]: the first failing phase, either shape.
#[allow(clippy::too_many_arguments)] // the flow's own fact set
pub fn prepare(
    shape: Shape,
    system: NymAuthSystem,
    option: usize,
    query: &ZkpReqQuery,
    formats: &ZkpFormats,
    credential: &Mdoc,
    issuer: &AdmittedIssuer,
    seed: &crate::attestation::SecretSeed,
    session: &Session,
    now: DateTime,
) -> Result<Prepared, Refusal> {
    Presentation::read(shape, credential, query.clone())?.prepare(
        system,
        Some(option),
        formats,
        issuer,
        seed,
        session,
        now,
    )
}

/// The chain that composes `credential`: the selected shape for the v1 items, and the native
/// chain for nym_auth 0.7's layouts, which only it reads.
fn chain(selected: Shape, credential: &Mdoc) -> Shape {
    match Layout::of(credential) {
        Some(Layout::DecoyDigest | Layout::Item) => Shape::Native,
        Some(Layout::V1Items) | None => selected,
    }
}

/// The first listed system that reads the credential's layout and has a listed
/// backend. Use [`Presentation::select_in`] to check the approved option against
/// the systems the host has registered.
///
/// # Errors
///
/// [`Refusal::Unusable`] with `other_doc_type` for an mdoc that holds no nym_auth attestation,
/// and [`Refusal::Selection`] when no listed system reads its layout.
pub fn select(credential: &Mdoc, formats: &ZkpFormats) -> Result<NymAuthSystem, Refusal> {
    let layout = Layout::of(credential).ok_or(Refusal::Unusable(Unusable::OtherDocType))?;
    Ok(layout.select(formats)?)
}

/// The attestation of `credential` as the config-driven chain tests and admits it: the form,
/// the issuer signature, the validity at `now`, `issuer` admitting its Document Signer for
/// `read`'s query. The pattern's admission fault maps to the reference's vocabulary, which
/// both shapes' admissions share.
fn attest_config(
    read: &grammar::Query<NymAuthRulebook>,
    credential: &Mdoc,
    issuer: &AdmittedIssuer,
    now: DateTime,
) -> Result<ConfigUsable<NymAuthRulebook>, Refusal> {
    let tested = ConfigTested::<NymAuthRulebook>::of(credential, now)
        .map_err(|u| Refusal::Unusable(u.into()))?;
    let fault = |fault: crate::pattern::witness::OtherIssuer| match fault {
        crate::pattern::witness::OtherIssuer::Certificate => attestation::OtherIssuer::Certificate,
        crate::pattern::witness::OtherIssuer::Query => attestation::OtherIssuer::Query,
    };
    ConfigUsable::<NymAuthRulebook>::new(tested, issuer.clone(), read)
        .map_err(|e| Refusal::Issuer(fault(e)))
}

/// The attestation of `credential` as the native chain tests and admits it.
fn attest_native(
    read: &NymAuthQuery,
    credential: &Mdoc,
    issuer: &AdmittedIssuer,
    now: DateTime,
) -> Result<UsableAttestation, Refusal> {
    let tested = TestedAttestation::of(credential, now).map_err(|u| Refusal::Unusable(u.into()))?;
    UsableAttestation::new(tested, issuer.clone(), read).map_err(Refusal::Issuer)
}
