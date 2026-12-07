//! The standard pattern: the parameterized flow of an mdoc + circuit rulebook, driven by its
//! config and its derivation closures — the second layer of the three the architecture
//! fixes (the operator's directive on #198, 2026-12-05).
//!
//! 1. **The primitives** — the crate's own modules: the mdoc form reading, the seed
//!    extraction, the witness construction, the proof execution, the verification. Public,
//!    composable.
//! 2. **The standard pattern** — this module: the flow
//!    claims → seed → derivation → witness → proof → verify, parameterized so a
//!    [`Rulebook`]'s config and closures drive every phase.
//! 3. **The rulebook** — the config: [`crate::rulebook::NymAuthRulebook`], nym_auth
//!    expressed declaratively. A rulebook that fits the pattern lands as config; one that
//!    does not implements its pieces by hand over the same primitives (the escape hatch).
//!
//! The hand-written modules are the **native plugin** — the `native nym_auth` entry of the
//! [`registry`](crate::registry), the escape-hatch form a rulebook that does not fit the
//! pattern takes (#198, the operator's design directive, 2026-12-05): they stay in-tree,
//! selectable beside the config-composed chain (the default, validated live as the default
//! at v0.12.0), and remain the oracle the equivalence tests check the config against.
//! `tests/config_equivalence.rs` is that CI layer: both shapes over the same vectors and
//! fixtures, the outputs asserted identical; `tests/registry.rs` pins the dispatch.

pub mod features;
pub mod grammar;
pub mod pair;
pub mod systems;

#[cfg(feature = "request")]
pub mod answer;
#[cfg(feature = "credential")]
pub mod mdoc_form;
#[cfg(feature = "request")]
pub mod present;
#[cfg(feature = "credential")]
pub mod receipt;
#[cfg(feature = "credential")]
pub mod verify;
#[cfg(feature = "credential")]
pub mod witness;

use serde_json::Value;
#[cfg(feature = "request")]
use siros_codec::signature::Es256Signature;
use siros_mdoc::{CoseAlgorithm, DigestAlgorithm};
use siros_zkp_req::{CredentialType, InputName};
use std::fmt::Debug;

use crate::catalogue::{Config, Prf};
use crate::outcome::InvalidRequest;
#[cfg(feature = "request")]
use crate::prover::{ProofJob, Statement};
use crate::system::Unsupported;
use crate::verifier_id::{PseudonymValue, VerifierId, VerifierInput};

use self::features::Feature;
use self::grammar::{GrammarFault, Pseudonym};
use self::mdoc_form::{ClaimSpec, Claims, FormFault, MdocParts};
use self::systems::SystemSpec;
use siros_display::proof::Wording;

/// A rulebook as the standard pattern reads it: the config and the derivation closures the
/// flow composes. nym_auth's implementation is
/// [`crate::rulebook::NymAuthRulebook`]; a second rulebook arrives as another
/// implementation — the pattern's flows take it unchanged.
///
/// The sections follow the flow's phases: the attestation form (the mdoc profile), the
/// claims grammar (`pseudonym`, `age_check`), the systems table, the derivations, the proof
/// inputs and the prover's witness instances.
pub trait Rulebook {
    // ===== The attestation form =====

    /// The form of the attestation a query asks for.
    type Form: Copy + Debug + 'static;

    /// The rulebook's form error: the vocabulary of the form's rules.
    type FormError: Clone + Debug + 'static;

    /// The rulebook's typed attestation: the instance its witness chain reads and the
    /// prover's job carries.
    type Attestation: Clone + Debug;

    /// The `docType` of the attestation and of its namespace.
    const DOCTYPE: &'static str;

    /// The COSE algorithm the issuer signs with.
    const ISSUER_ALGORITHM: CoseAlgorithm;

    /// The MSO's digest algorithm.
    const DIGEST_ALGORITHM: DigestAlgorithm;

    /// The claims of the namespace, in the order [`Self::attestation_of`] reads them: one
    /// row per element, with the closure that maps its fault to [`Self::FormError`].
    const CLAIMS: &'static [ClaimSpec<Self::FormError>];

    /// The row of [`Self::CLAIMS`] the seed commits to.
    const SEED_CLAIM: usize;

    /// The form error of a [`FormFault`] the reading machinery reports.
    fn form_error_of(fault: FormFault) -> Self::FormError;

    /// The rulebook's typed attestation of the read parts and claims: the instance the
    /// witness chain carries, assembled from the cells at its claims table's positions. The
    /// read checked every required row; a cell the table mis-declares is the rulebook's
    /// own error.
    ///
    /// # Errors
    ///
    /// [`Self::FormError`]: a row the closure reads is not what the table declared.
    fn attestation_of(
        parts: &MdocParts,
        claims: &Claims,
    ) -> Result<Self::Attestation, Self::FormError>;

    // ===== The claims grammar =====

    /// The rulebook's query rule: the vocabulary the grammar's faults map to. For
    /// nym_auth, [`CatalogueRule`](crate::catalogue::CatalogueRule) — the same values the
    /// reference produces.
    type Rule: Into<InvalidRequest>;

    /// The rulebook's rule of a [`GrammarFault`] the grammar's machinery reports.
    fn rule_of(fault: GrammarFault) -> Self::Rule;

    /// The form of the attestation `credential_type` asks for; `None` for a type the
    /// rulebook does not apply to.
    ///
    /// # Errors
    ///
    /// [`Self::Rule`]: the credential type names the rulebook's profiled form without the
    /// members its rule requires.
    fn form_of(credential_type: &CredentialType) -> Result<Option<Self::Form>, Self::Rule>;

    /// The rulebook's feature library: the functions a query can ask of it, one
    /// entry per function, each binding its `fn_id`, its claim rows, its
    /// parameters and its result rule. The pattern's readers dispatch a query's
    /// items over this table; a function no entry names is not the rulebook's
    /// ([`Feature::of`]). The two standard features are the first entries —
    /// `pseudonym` and `age_check`, the ones the pattern types natively; a
    /// rulebook needing a function they do not express implements its flow by
    /// hand (the native-plugin form, the module docs' escape hatch).
    const FEATURES: &'static [Feature];

    /// The rulebook's presentation vocabulary (G9): per feature, locale-keyed,
    /// what each function proves — the wording the ask rows carry and every
    /// renderer (the SDKs, the mini-wallet) shows. One entry per function,
    /// keyed by its `fn_id`; a feature the table does not word falls back to
    /// the `fn_id` as its label, never a caller's own text. The entries'
    /// `fn_id`s are the [`FEATURES`](Self::FEATURES) table's own — a stale
    /// key words nothing.
    const VOCABULARY: &'static [(&'static str, &'static [Wording])];

    /// The named configuration `name`, with its `verifier_context`: the rulebook's
    /// vocabulary of `pseudonym` configurations and their context rules.
    ///
    /// # Errors
    ///
    /// [`ConfigFault`](grammar::ConfigFault): `config` names none, or `verifier_context`
    /// breaks its rule for the configuration.
    fn read_config(name: &str, context: Option<&Value>) -> Result<Config, grammar::ConfigFault>;

    /// The PRF the rulebook names `text`.
    fn prf_of(text: &str) -> Option<Prf>;

    /// Whether the rulebook defines `prf` for the form `form` and the configuration
    /// `config`.
    fn prf_defined_for(prf: Prf, form: Self::Form, config: &Config) -> bool;

    // ===== The systems =====

    /// The rulebook's system instance — the tag the statement carries (systems are code,
    /// versioned with the binary: N5, R-G8).
    type System: Copy + Debug + 'static;

    /// The systems table: one row per system, with its identifier, its proof backends, its
    /// pinned circuit artifact and the limits its rulebook states.
    fn systems() -> &'static [SystemSpec<Self::System>];

    /// Whether a system supports the `pseudonym` parameters `pseudonym` (its rulebook,
    /// Section 2): the configuration and the PRF. The pattern adds the option's bounds.
    ///
    /// # Errors
    ///
    /// [`Unsupported`]: the first rule the parameters break.
    fn admits(pseudonym: &Pseudonym) -> Result<(), Unsupported>;

    // ===== The derivations =====

    /// `verifier_input` of a `pseudonym` item for the session's Verifier: the derivation
    /// the configuration selects.
    fn verifier_input(pseudonym: &Pseudonym, verifier_id: &VerifierId) -> VerifierInput;

    /// The pseudonym of a `pseudonym` item: the rulebook's derivation over the seed and
    /// `verifier_input`. Both sides compute it; the prover's output is checked against it
    /// at `assemble`.
    fn pseudonym_value(
        pseudonym: &Pseudonym,
        seed: &[u8; 16],
        verifier_input: &VerifierInput,
    ) -> PseudonymValue;

    // ===== The proof inputs =====

    /// `Proof.inputs.issuer_key_set` (system rulebooks, Section 3).
    fn issuer_key_set() -> InputName;

    /// `Proof.inputs.proof_time` (system rulebooks, Section 3).
    fn proof_time_input() -> InputName;

    // ===== The prover's instances =====

    /// The credential's `IssuerSigned`, as issued: the attestation's public form — the
    /// witness half of the prover's job, which the prover interface reads through
    /// [`ProofJob::issuer_signed`](crate::prover::ProofJob::issuer_signed). The class is
    /// mdoc-coupled (the review's §9, G3), so every rulebook's attestation has one.
    fn issuer_signed(attestation: &Self::Attestation) -> &[u8];

    /// The prover's job of the flow's parts: the rulebook assembles its witness instances
    /// — its typed attestation and the opened seed — into the job the prover interface
    /// carries. The pattern ran every check; this closure only assembles.
    #[cfg(feature = "request")]
    fn job(
        attestation: &Self::Attestation,
        seed: &[u8; 16],
        statement: Statement<Self::System>,
        device_signature: Es256Signature,
    ) -> ProofJob<Self>;
}
