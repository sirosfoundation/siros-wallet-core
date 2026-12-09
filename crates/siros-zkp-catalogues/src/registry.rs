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
use crate::pair::NymAuthOption;
use crate::pattern::answer::Answer as ConfigAnswer;
use crate::pattern::grammar::{self};
use crate::pattern::pair::OptionView;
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
    /// The choice names an option the query does not hold: `choice_option_unknown`. Only
    /// [`prepare`] (the respond flow, which takes the choice's position) reports it;
    /// [`present`] iterates the query's own options.
    OptionUnknown,
    /// The query asks for a credential the rulebook does not prove over:
    /// `not_a_nym_auth_query`.
    OtherType,
    /// The query breaks a rule of the rulebook's catalogue: the rule's own code.
    Rule(#[from] CatalogueRule),
    /// No option of the query has a usable pair for the system: `no_usable_pair`. Only
    /// [`present`] (which selects the first usable pair) reports it; [`prepare`] takes its
    /// choice's pair.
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
    /// (`credential_form`, or `system_not_listed`).
    Selection(#[from] Selection),
}

impl Refusal {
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
    pub fn pseudonym(&self) -> &PseudonymValue {
        match self {
            Self::Config(prepared) => prepared.pseudonym(),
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

/// The presentation of a credential's answer in a session — the full composition the wasm
/// host drives: the **first option with a usable pair** for the system the host named, the
/// attestation the seed opens, the statement in the session. The selection picks the chain
/// that composes it (#198's cutover made the config-composed chain this default; the native
/// plugin is the selectable example beside it).
///
/// The phases, in the order the selection composes them: the system's table row, the query
/// the chain's catalogue reads, the pair over the verifier's advertised formats, the
/// credential's tests, the admission against the query's authorities, the answer, the
/// statement.
///
/// # Errors
///
/// [`Refusal`]: the first failing phase, either shape.
#[allow(clippy::too_many_arguments)] // the flow's own fact set; the dispatch takes what the chains compose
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
    match chain(shape, credential) {
        Shape::Config => {
            let spec = SystemSpec::<NymAuthSystem>::find::<NymAuthRulebook>(system)
                .ok_or(Refusal::UnknownSystem)?;
            let read = read_config(query.clone())?;
            let date = now.date();
            let pair = read
                .options()
                .map(|option| option.pair(formats, spec, date))
                .find_map(Result::ok)
                .ok_or(Refusal::NoUsablePair)?;
            let attestation = attest_config(&read, credential, issuer, now)?;
            let answer = ConfigAnswer::new(pair, attestation, seed)?;
            let prepared = ConfigPrepared::<NymAuthRulebook>::in_session(answer, session)?;
            Ok(Prepared::Config(Box::new(prepared)))
        }
        Shape::Native => {
            let system = NymAuthSystem::from_id(system).ok_or(Refusal::UnknownSystem)?;
            let read = read_native(query.clone())?;
            let date = now.date();
            let pair = read
                .options()
                .map(|option| option.pair(formats, system, date))
                .find_map(Result::ok)
                .ok_or(Refusal::NoUsablePair)?;
            let attestation = attest_native(&read, credential, issuer, now)?;
            let answer = NativeAnswer::new(pair, attestation, seed)?;
            let prepared = presenter::Prepared::in_session(answer, session)?;
            Ok(Prepared::Native(Box::new(prepared)))
        }
    }
}

/// The presentation of a **chosen option** — the native respond flow's composition (A2's
/// phase 2): the matching layer picked the option at `option` and the `system` (one of the
/// systems the wallet's host supplied); the selection picks the chain that composes the
/// attestation, the pair, the answer and the statement in `session`. The config shape pairs
/// through the systems table — the `SystemSpec` lookup of the choice's system, the matching
/// policy #203 deferred to this port; the native shape pairs through the enum's own table.
///
/// # Errors
///
/// [`Refusal`]: the first failing phase, either shape.
#[allow(clippy::too_many_arguments)] // the flow's own fact set; the dispatch takes what the chains compose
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
    match chain(shape, credential) {
        Shape::Config => {
            let spec = SystemSpec::<NymAuthSystem>::find::<NymAuthRulebook>(&system.id())
                .ok_or(Refusal::UnknownSystem)?;
            let read = read_config(query.clone())?;
            let attestation = attest_config(&read, credential, issuer, now)?;
            let date = now.date();
            let option = nth_config(&read, option)?;
            let pair = option.pair(formats, spec, date)?;
            let answer = ConfigAnswer::new(pair, attestation, seed)?;
            let prepared = ConfigPrepared::<NymAuthRulebook>::in_session(answer, session)?;
            Ok(Prepared::Config(Box::new(prepared)))
        }
        Shape::Native => {
            let read = read_native(query.clone())?;
            let attestation = attest_native(&read, credential, issuer, now)?;
            let date = now.date();
            let option = nth_native(&read, option)?;
            let pair = option.pair(formats, system, date)?;
            let answer = NativeAnswer::new(pair, attestation, seed)?;
            let prepared = presenter::Prepared::in_session(answer, session)?;
            Ok(Prepared::Native(Box::new(prepared)))
        }
    }
}

/// The chain that composes `credential`: the selected shape for the v1 items, and the native
/// chain for nym_auth 0.7's layouts, which only it reads.
fn chain(selected: Shape, credential: &Mdoc) -> Shape {
    match Layout::of(credential) {
        Some(Layout::DecoyDigest | Layout::Item) => Shape::Native,
        Some(Layout::V1Items) | None => selected,
    }
}

/// The system that proves over `credential` for the Verifier of `formats`: the first listed
/// system that reads the credential's layout (nym_auth 0.7, "Systems"). The v1 items select
/// the v1 systems, the decoy-digest layout the 0.7 system.
///
/// # Errors
///
/// [`Refusal::Unusable`] with `other_doc_type` for an mdoc that holds no nym_auth attestation,
/// and [`Refusal::Selection`] when no listed system reads its layout.
pub fn select(credential: &Mdoc, formats: &ZkpFormats) -> Result<NymAuthSystem, Refusal> {
    let layout = Layout::of(credential).ok_or(Refusal::Unusable(Unusable::OtherDocType))?;
    Ok(layout.select(formats)?)
}

/// The query as the config-driven chain reads it.
fn read_config(query: ZkpReqQuery) -> Result<Box<grammar::Query<NymAuthRulebook>>, Refusal> {
    match grammar::Query::<NymAuthRulebook>::read(query) {
        Ok(grammar::Read::Query(query)) => Ok(query),
        Ok(grammar::Read::OtherType) => Err(Refusal::OtherType),
        Err(rule) => Err(Refusal::Rule(rule)),
    }
}

/// The query as the native chain reads it.
fn read_native(query: ZkpReqQuery) -> Result<NymAuthQuery, Refusal> {
    match NymAuthQuery::from_query(query) {
        Ok(Catalogued::NymAuth(query)) => Ok(query),
        Ok(Catalogued::OtherType(_)) => Err(Refusal::OtherType),
        Err(rule) => Err(Refusal::Rule(rule)),
    }
}

/// The option at `index` of the config-driven chain's read query.
fn nth_config<'q>(
    read: &'q grammar::Query<NymAuthRulebook>,
    index: usize,
) -> Result<OptionView<'q, NymAuthRulebook>, Refusal> {
    read.options().nth(index).ok_or(Refusal::OptionUnknown)
}

/// The option at `index` of the native chain's read query.
fn nth_native<'q>(read: &'q NymAuthQuery, index: usize) -> Result<NymAuthOption<'q>, Refusal> {
    read.options().nth(index).ok_or(Refusal::OptionUnknown)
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
