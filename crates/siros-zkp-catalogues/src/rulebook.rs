//! The nym_auth rulebook, expressed as the config + derivation closures the standard
//! pattern ([`crate::pattern`]) composes — #198's target shape: a new rulebook arrives as
//! this kind of module (circuits + config), not as hand-written flow code.
//!
//! Every value here is nym_auth's own, from the modules that are the **native plugin** —
//! the `native nym_auth` entry of the [`registry`](crate::registry), the hand-written chain
//! calling the primitives by hand: the doctype
//! `eu.europa.ec.eudi.nym_auth.1`, the claims of the mdoc form, the `pseudonym` and
//! `age_check` grammars, the seed's claim, the two systems with their pinned artifacts,
//! the verifier-input and pseudonym derivations, and the assembly of the prover's job.
//! `tests/config_equivalence.rs` proves the composed flow byte-identical to the native
//! chain over the same vectors and fixtures; the registry selects between the two, with
//! this one the default.

#[cfg(feature = "request")]
use crate::signature::Signature;
use siros_mdoc::stored::DigestAlgorithm;
use siros_openid4vp::json::Node;
use siros_zkp_req::{CredentialType, InputName};
#[cfg(feature = "request")]
use zeroize::Zeroizing;

#[cfg(feature = "request")]
use crate::attestation::OpenedSeed;
use crate::catalogue::{
    CatalogueRule, Config, ContextFault, Form, ParamFault, Prf, VerifierContext, BBS_SCHEMA_ID,
    MDOC_DOCTYPE,
};
use crate::layout::Attested;
use crate::mdoc::{FormError, NymAuthMdoc};
use crate::pattern::features::Feature;
use crate::pattern::grammar::{ConfigFault, GrammarFault, Pseudonym};
use crate::pattern::mdoc_form::{ClaimForm, ClaimSpec, Claims, FormFault, MdocParts};
use crate::pattern::systems::SystemSpec;
use crate::pattern::Rulebook;
#[cfg(feature = "request")]
use crate::prover::{ProofJob, Statement};
use crate::prover::{ISSUER_KEY_SET, PROOF_TIME};
use crate::system::{NymAuthSystem, Unsupported};
use crate::verifier_id::{
    pseudonym_sha256, verifier_input, ProverInput, PseudonymValue, VerifierId, VerifierInput,
};

/// The nym_auth rulebook: the config and derivation closures the standard pattern composes.
pub struct NymAuthRulebook;

/// The claims table's row that carries the birth date.
const BIRTH_DATE: usize = 0;
/// The row that carries the seed's commitment (`ssc`).
const SEED: usize = 1;
/// The row that carries the optional `psc`.
const PSC: usize = 2;

/// The claims of the nym_auth namespace: `birth_date`, `ssc` and an optional `psc`
/// (nym_auth catalogue, "Attestation").
const CLAIMS: &[ClaimSpec<FormError>] = &[
    ClaimSpec {
        identifier: "birth_date",
        form: ClaimForm::FullDate(FormError::BirthDate),
    },
    ClaimSpec {
        identifier: "ssc",
        form: ClaimForm::Commitment(FormError::Ssc),
    },
    ClaimSpec {
        identifier: "psc",
        form: ClaimForm::OptionalCommitment(FormError::Psc),
    },
];

/// The feature library of the nym_auth grammar: the two standard entries, with the
/// function identifiers of the catalogue and the claim row the `age_check`
/// assertions hold for.
const FEATURES: &[Feature] = &[
    Feature::Pseudonym { fn_id: "pseudonym" },
    Feature::AgeCheck {
        fn_id: "age_check",
        claim: BIRTH_DATE,
    },
];

/// The v1 item grammar uses these two systems. The native reader also accepts the 0.7 layouts.
static SYSTEMS: [SystemSpec<NymAuthSystem>; 2] = [
    spec(NymAuthSystem::LongfellowV1),
    spec(NymAuthSystem::VegaV1),
];

/// System rulebooks, Sections 1–3 and 8. Both paths use the same backend limits and pins.
const fn spec(tag: NymAuthSystem) -> SystemSpec<NymAuthSystem> {
    SystemSpec {
        tag,
        id: tag.id(),
        backends: tag.backends(),
        artifact: *tag.circuit_artifact(),
        curves: tag.curves(),
        zk_proof_len: tag.zk_proof_len(),
        window: tag.bound_window(),
    }
}

impl Rulebook for NymAuthRulebook {
    type Form = Form;
    type FormError = FormError;
    type Attestation = Attested;
    type Rule = CatalogueRule;
    type System = NymAuthSystem;

    const DOCTYPE: &'static str = MDOC_DOCTYPE;

    const DIGEST_ALGORITHM: DigestAlgorithm = DigestAlgorithm::Sha256;

    const CLAIMS: &'static [ClaimSpec<FormError>] = CLAIMS;

    const SEED_CLAIM: usize = SEED;

    const FEATURES: &'static [Feature] = FEATURES;

    fn form_error_of(fault: FormFault) -> FormError {
        match fault {
            FormFault::Algorithm(algorithm) => FormError::Algorithm(algorithm),
            FormFault::Signature(fault) => FormError::Signature(fault),
            FormFault::DeviceAlgorithm(algorithm) => FormError::DeviceAlgorithm(algorithm),
            FormFault::DeviceKey => FormError::DeviceKey,
            FormFault::Validity => FormError::Validity,
            FormFault::DigestAlgorithm(algorithm) => FormError::DigestAlgorithm(algorithm),
            FormFault::NameSpace => FormError::NameSpace,
            FormFault::Element(identifier) => FormError::Element(identifier),
        }
    }

    fn attestation_of(parts: &MdocParts, claims: &Claims) -> Result<Attested, FormError> {
        match (claims.date(BIRTH_DATE), claims.commitment(SEED)) {
            (Some(birth_date), Some(ssc)) => Ok(Attested::V1(Box::new(NymAuthMdoc::from_parts(
                parts.issuer_signed.clone(),
                parts.sig_structure.clone(),
                parts.issuer_signature.clone(),
                parts.device_key.clone(),
                parts.valid_from,
                parts.valid_until,
                (birth_date.value, birth_date.bytes.clone()),
                (ssc.value, ssc.bytes.clone()),
                claims
                    .commitment(PSC)
                    .map(|psc| (psc.value, psc.bytes.clone())),
            )))),
            // Unreachable: the table declares both rows required, and the reading
            // checked them.
            _ => Err(FormError::NameSpace),
        }
    }

    fn rule_of(fault: GrammarFault) -> CatalogueRule {
        match fault {
            GrammarFault::SchemaIdInvalid(fault) => CatalogueRule::SchemaIdInvalid(fault),
            GrammarFault::HolderBindingWaived => CatalogueRule::HolderBindingWaived,
            GrammarFault::FunctionUnknown { item } => CatalogueRule::FunctionUnknown { item },
            GrammarFault::ParamUnknown { item } => CatalogueRule::ParamUnknown { item },
            GrammarFault::PseudonymReturnMissing { item } => {
                CatalogueRule::PseudonymReturnMissing { item }
            }
            GrammarFault::ConfigInvalid { item, fault } => {
                CatalogueRule::ConfigInvalid { item, fault }
            }
            GrammarFault::VerInvalid { item, fault } => CatalogueRule::VerInvalid { item, fault },
            GrammarFault::PrfInvalid { item, fault } => CatalogueRule::PrfInvalid { item, fault },
            GrammarFault::PrfUndefined { item, prf } => CatalogueRule::PrfUndefined { item, prf },
            GrammarFault::VerifierContextInvalid { item, fault } => {
                CatalogueRule::VerifierContextInvalid { item, fault }
            }
            GrammarFault::RangeSyntax { item, fault } => CatalogueRule::RangeSyntax { item, fault },
            GrammarFault::RangeInverted { item } => CatalogueRule::RangeInverted { item },
            GrammarFault::PseudonymRepeated { option } => {
                CatalogueRule::PseudonymRepeated { option }
            }
            GrammarFault::AgeCheckRepeated { option } => CatalogueRule::AgeCheckRepeated { option },
        }
    }

    /// nym_auth 0.7, "Credential Query": for `mso_mdoc`, `doctype_value` is
    /// `"eu.europa.ec.eudi.nym_auth.1"`, or any `docType` in the item layout.
    fn form_of(credential_type: &CredentialType) -> Result<Option<Form>, CatalogueRule> {
        match credential_type {
            CredentialType::MsoMdoc { .. } => Ok(Some(Form::Mdoc)),
            CredentialType::Profiled {
                source_format,
                meta,
            } if source_format.as_str() == "bbs_cd" => match meta.get("schema_id_value") {
                Some(Node::String(schema)) => Ok((schema == BBS_SCHEMA_ID).then_some(Form::BbsCd)),
                None => Err(CatalogueRule::SchemaIdInvalid(ParamFault::Absent)),
                Some(_) => Err(CatalogueRule::SchemaIdInvalid(ParamFault::WrongType)),
            },
            CredentialType::SdJwt { .. }
            | CredentialType::W3c { .. }
            | CredentialType::Profiled { .. } => Ok(None),
        }
    }

    fn read_config(name: &str, context: Option<&Node<'_>>) -> Result<Config, ConfigFault> {
        let config = match name {
            "known-offender-matching-ssc" => Config::KnownOffenderMatchingSsc,
            "known-offender-matching-psc" => Config::KnownOffenderMatchingPsc,
            "user-managed-pseudonym-xsite-ssc" => Config::UserManagedPseudonymXsiteSsc,
            "account-recovery-ssc" => {
                let text = context
                    .ok_or(ContextFault::Absent)?
                    .as_str()
                    .ok_or(ContextFault::WrongType)?;
                let verifier_context =
                    VerifierContext::parse(text).map_err(ContextFault::Invalid)?;
                return Ok(Config::AccountRecoverySsc { verifier_context });
            }
            _ => return Err(ConfigFault::Name),
        };
        match context {
            None => Ok(config),
            Some(_) => Err(ConfigFault::Context(ContextFault::Forbidden)),
        }
    }

    fn prf_of(text: &str) -> Option<Prf> {
        Prf::parse(text)
    }

    fn prf_defined_for(prf: Prf, form: Form, config: &Config) -> bool {
        prf.defined_for(form, config)
    }

    fn systems() -> &'static [SystemSpec<NymAuthSystem>] {
        &SYSTEMS
    }

    fn admits(pseudonym: &Pseudonym) -> Result<(), Unsupported> {
        if pseudonym.config != Config::KnownOffenderMatchingSsc {
            return Err(Unsupported::Config);
        }
        if pseudonym.prf != Prf::Sha256 {
            return Err(Unsupported::Prf);
        }
        Ok(())
    }

    fn verifier_input(pseudonym: &Pseudonym, verifier_id: &VerifierId) -> VerifierInput {
        verifier_input(&pseudonym.config, verifier_id)
    }

    fn pseudonym_value(
        pseudonym: &Pseudonym,
        seed: &[u8; 16],
        verifier_input: &VerifierInput,
    ) -> PseudonymValue {
        pseudonym_sha256(&pseudonym.config, seed, &ProverInput::ZEROS, verifier_input)
    }

    fn issuer_key_set() -> InputName {
        ISSUER_KEY_SET
    }

    fn proof_time_input() -> InputName {
        PROOF_TIME
    }

    /// The credential's `IssuerSigned`, as issued: the typed attestation's public form —
    /// the witness half of the prover's job.
    fn issuer_signed(attestation: &Attested) -> &[u8] {
        attestation.issuer_signed()
    }

    #[cfg(feature = "request")]
    fn job(
        attestation: &Attested,
        seed: &[u8; 16],
        statement: Statement<NymAuthSystem>,
        device_signature: Signature,
    ) -> ProofJob<NymAuthRulebook> {
        ProofJob::new(
            statement,
            attestation.clone(),
            OpenedSeed::opened(Zeroizing::new(*seed)),
            device_signature,
        )
    }
}
