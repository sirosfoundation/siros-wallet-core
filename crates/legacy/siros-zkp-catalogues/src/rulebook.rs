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

use serde_json::Value;
use siros_codec::date::Date;
#[cfg(feature = "request")]
use siros_codec::signature::Signature;
use siros_mdoc::DigestAlgorithm;
use siros_zkp_req::{CredentialType, InputName, ProofBackend, SystemId};
#[cfg(feature = "request")]
use zeroize::Zeroizing;

#[cfg(feature = "request")]
use crate::attestation::OpenedSeed;
use crate::catalogue::{
    CatalogueRule, Config, ContextFault, Form, ParamFault, Prf, VerifierContext, BBS_SCHEMA_ID,
    MDOC_DOCTYPE,
};
use crate::curve::CircuitCurves;
use crate::mdoc::{FormError, NymAuthMdoc};
use crate::pattern::features::Feature;
use crate::pattern::grammar::{ConfigFault, GrammarFault, Pseudonym};
use crate::pattern::mdoc_form::{ClaimForm, ClaimSpec, Claims, FormFault, MdocParts};
use crate::pattern::systems::SystemSpec;
use crate::pattern::Rulebook;
#[cfg(feature = "request")]
use crate::prover::{ProofJob, Statement};
use crate::prover::{ISSUER_KEY_SET, PROOF_TIME};
use crate::system::{ArtifactPin, CircuitArtifact, NymAuthSystem, Unsupported};
use crate::verifier_id::{
    pseudonym_sha256, verifier_input, ProverInput, PseudonymValue, VerifierId, VerifierInput,
};
use siros_display::proof::Wording;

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

/// nym_auth's presentation vocabulary (G9, the operator's declared wording):
/// what each function proves, per locale — the one source the ask rows carry
/// and every renderer shows. The slots fill from the item's parameters.
const VOCABULARY: &[(&str, &[Wording])] = &[
    (
        "pseudonym",
        &[Wording {
            tag: "en",
            label: "Pseudonym",
            proves: "a stable identifier unique to this verifier",
        }],
    ),
    (
        "age_check",
        &[Wording {
            tag: "en",
            label: "Age check",
            proves: "that you are at least {range}",
        }],
    ),
];

/// Longfellow's pinned circuit artifact (the system rulebook's Section 8).
const LONGFELLOW_ARTIFACT: CircuitArtifact = CircuitArtifact {
    compressed: ArtifactPin {
        name: "circuits.zst",
        len: 395_608,
        sha256: [
            0x6c, 0x4b, 0x96, 0xed, 0x43, 0x1e, 0xe5, 0x47, 0xa3, 0xa2, 0xe5, 0xb6, 0x26, 0x21,
            0x94, 0x3a, 0x9a, 0x0a, 0x44, 0x64, 0x62, 0x67, 0x65, 0x3b, 0xf2, 0xdb, 0x0f, 0xcc,
            0x26, 0x9b, 0x5c, 0x3b,
        ],
    },
    content: ArtifactPin {
        name: "circuits.zst, decompressed",
        len: 1_062_842,
        sha256: [
            0x92, 0xdd, 0x42, 0xfd, 0xf9, 0x96, 0x73, 0x24, 0x9e, 0xec, 0x33, 0xc7, 0xd0, 0x78,
            0x50, 0xbd, 0x9d, 0xa6, 0x6f, 0xbd, 0xab, 0x01, 0xef, 0x26, 0x39, 0x1e, 0x04, 0xc8,
            0x34, 0x1c, 0x1b, 0x7f,
        ],
    },
};

/// Vega's pinned circuit artifact (the system rulebook's Section 8).
const VEGA_ARTIFACT: CircuitArtifact = CircuitArtifact {
    compressed: ArtifactPin {
        name: "shapes.zst",
        len: 361_395,
        sha256: [
            0xb4, 0x57, 0xba, 0x53, 0x82, 0xeb, 0x76, 0x04, 0xef, 0x03, 0x5e, 0x79, 0x0f, 0x2c,
            0xb2, 0x4f, 0x0c, 0xd5, 0xfd, 0xcd, 0x06, 0x5f, 0x38, 0x3f, 0xf1, 0xc2, 0xc4, 0x9f,
            0xab, 0x1b, 0xb4, 0xdf,
        ],
    },
    content: ArtifactPin {
        name: "shapes.zst, decompressed",
        len: 12_205_144,
        sha256: [
            0x4d, 0xa5, 0xe7, 0x3a, 0xfb, 0x9b, 0xe2, 0x68, 0x2e, 0x70, 0xbe, 0x79, 0x3c, 0x99,
            0x56, 0xa7, 0x33, 0x04, 0xe2, 0x1f, 0x31, 0x24, 0x6a, 0xa1, 0x0d, 0xa0, 0xd3, 0xe9,
            0x5c, 0x92, 0x64, 0x25,
        ],
    },
};

/// The systems of the rulebook, with the requests each supports (system rulebooks,
/// Sections 1 to 3; the artifact pins of Section 8).
static SYSTEMS: [SystemSpec<NymAuthSystem>; 2] = [
    SystemSpec {
        tag: NymAuthSystem::LongfellowV1,
        id: SystemId::from_static("urn:circuits:longfellow:nym_auth:v1"),
        backends: &[ProofBackend::from_static("longfellow-libzk-v1")],
        artifact: LONGFELLOW_ARTIFACT,
        curves: CircuitCurves::P256,
        zk_proof_len: None,
        window: (Date::FIRST, Date::LAST),
    },
    SystemSpec {
        tag: NymAuthSystem::VegaV1,
        id: SystemId::from_static("urn:circuits:vega:nym_auth:v1"),
        backends: &[ProofBackend::from_static("vega-v1")],
        artifact: VEGA_ARTIFACT,
        curves: CircuitCurves::P256,
        zk_proof_len: Some(96_079),
        window: (Date::FIRST, Date::LAST),
    },
];

impl Rulebook for NymAuthRulebook {
    type Form = Form;
    type FormError = FormError;
    type Attestation = NymAuthMdoc;
    type Rule = CatalogueRule;
    type System = NymAuthSystem;

    const DOCTYPE: &'static str = MDOC_DOCTYPE;

    const DIGEST_ALGORITHM: DigestAlgorithm = DigestAlgorithm::Sha256;

    const CLAIMS: &'static [ClaimSpec<FormError>] = CLAIMS;

    const SEED_CLAIM: usize = SEED;

    const FEATURES: &'static [Feature] = FEATURES;

    const VOCABULARY: &'static [(&'static str, &'static [Wording])] = VOCABULARY;

    fn form_error_of(fault: FormFault) -> FormError {
        match fault {
            FormFault::Algorithm(algorithm) => FormError::Algorithm(algorithm),
            FormFault::Signature(fault) => FormError::Signature(fault),
            FormFault::DeviceKey(algorithm) => FormError::DeviceKey(algorithm),
            FormFault::DigestAlgorithm(algorithm) => FormError::DigestAlgorithm(algorithm),
            FormFault::NameSpace => FormError::NameSpace,
            FormFault::Element(identifier) => FormError::Element(identifier),
        }
    }

    fn attestation_of(parts: &MdocParts, claims: &Claims) -> Result<NymAuthMdoc, FormError> {
        match (claims.date(BIRTH_DATE), claims.commitment(SEED)) {
            (Some(birth_date), Some(ssc)) => Ok(NymAuthMdoc::from_parts(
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
            )),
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

    fn form_of(credential_type: &CredentialType) -> Result<Option<Form>, CatalogueRule> {
        match credential_type {
            CredentialType::MsoMdoc { doctype } => {
                Ok((doctype.as_str() == Self::DOCTYPE).then_some(Form::Mdoc))
            }
            CredentialType::Profiled {
                source_format,
                meta,
            } if source_format.as_str() == "bbs_cd" => match meta.get("schema_id_value") {
                Some(Value::String(schema)) => Ok((schema == BBS_SCHEMA_ID).then_some(Form::BbsCd)),
                None => Err(CatalogueRule::SchemaIdInvalid(ParamFault::Absent)),
                Some(_) => Err(CatalogueRule::SchemaIdInvalid(ParamFault::WrongType)),
            },
            CredentialType::SdJwt { .. }
            | CredentialType::W3c { .. }
            | CredentialType::Profiled { .. } => Ok(None),
        }
    }

    fn read_config(name: &str, context: Option<&Value>) -> Result<Config, ConfigFault> {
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
        match text {
            "sha-256" => Some(Prf::Sha256),
            "hashdh-bls12381g1" => Some(Prf::HashdhBls12381G1),
            _ => None,
        }
    }

    fn prf_defined_for(prf: Prf, form: Form, config: &Config) -> bool {
        match (prf, form) {
            (Prf::Sha256, Form::Mdoc) => true,
            (Prf::HashdhBls12381G1, Form::BbsCd) => *config == Config::KnownOffenderMatchingSsc,
            (Prf::Sha256, Form::BbsCd) | (Prf::HashdhBls12381G1, Form::Mdoc) => false,
        }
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
    fn issuer_signed(attestation: &NymAuthMdoc) -> &[u8] {
        attestation.issuer_signed()
    }

    #[cfg(feature = "request")]
    fn job(
        attestation: &NymAuthMdoc,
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
