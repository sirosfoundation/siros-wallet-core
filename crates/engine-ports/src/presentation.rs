//! What the presentation core asks the wallet host, beside `request_sign` (design §10.4, gap
//! G7). The core runs phase 1 and phase 2 where the credentials and the keys are; these asks
//! give it the wallet's data and the End-User's acts. Each is a wire contract.
//!
//! Every presentation starts with a wallet snapshot from `request_wallet`. Missing
//! required callbacks end the flow locally. A host opts into `zkp_req` by implementing
//! the seed and proof callbacks and returning `true` from `Host::proves`. Each answer
//! rejects unknown fields, so a spelling mistake cannot silently remove a value.

use std::num::NonZeroU32;

use serde::{Deserialize, Serialize};

use crate::HostError;

/// The ask for the wallet the core reads.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WalletParams {
    /// The flow the ask belongs to.
    pub flow_id: String,
}

/// The wallet as the core reads it: its credentials as the wallet registered them, the wording
/// that resolves every text, and the data its profiles read.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct WalletResult {
    /// The credentials, in the wallet's order, each id once.
    #[serde(default)]
    pub credentials: Vec<RegisteredCredential>,
    /// The wallet's wording.
    pub wording: Wording,
    /// The wallet's PaSO state; without it, the core answers no PaSO transaction type.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paso: Option<PasoState>,
    /// The wallet's trust store of credential issuers, as siros-trust's record: an array of
    /// `{type, value, certificates}`, each certificate base64 DER. It anchors an ad-hoc PaSO
    /// metadata JWT's `x5c` chain (PaSO Proof Metadata §5.3); none anchors no chain.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer_trust_store: Option<String>,
}

/// A credential as the host stores it, with what the host resolved beside it. Each resolved
/// document is JSON text, as the host received it.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoredCredential {
    /// The host's id of the credential: its id in the wallet the core reads.
    pub id: String,
    /// The Credential Format Identifier the issuer delivered it under: `dc+sd-jwt`, `vc+sd-jwt`
    /// or `mso_mdoc`.
    pub format: String,
    /// The compact SD-JWT, or the base64url of an mdoc's IssuerSigned, Document or one-document
    /// DeviceResponse.
    pub data: String,
    /// The id of the key the credential binds, when the host holds it.
    #[serde(default)]
    pub key_id: Option<String>,
    /// An SD-JWT VC's effective Type Metadata (SD-JWT VC §6).
    #[serde(default)]
    pub type_metadata: Option<String>,
    /// Each type an SD-JWT VC's type extends, nearest first (SD-JWT VC §6.4).
    #[serde(default)]
    pub extends: Vec<String>,
    /// The Credential Issuer Metadata's `display` (OpenID4VCI 1.0 §12.2.4).
    #[serde(default)]
    pub issuer_display: Option<String>,
    /// The `credential_metadata` of the credential's configuration (OpenID4VCI 1.0 §12.2.4).
    #[serde(default)]
    pub configuration: Option<String>,
    /// The Credential Response's `credential_metadata` (OpenID4VCI 1.0 §8.3).
    #[serde(default)]
    pub response: Option<String>,
}

/// A stored credential registered for presentation (design §10.4).
/// `{registered, refused?}` or `{unusable}`.
#[derive(Serialize)]
#[serde(untagged)]
pub enum CredentialRegistration {
    /// The credential as the core reads it, under each format it registers under, its own
    /// format's first.
    Registered {
        /// The forms.
        registered: Vec<RegisteredCredential>,
        /// The forms the registration left out, each with its reason.
        #[serde(skip_serializing_if = "Vec::is_empty")]
        refused: Vec<RefusedForm>,
    },
    /// The credential, or a document resolved beside it, does not register, so the credential
    /// is unusable: the rule the registration found broken.
    Unusable {
        /// The rule.
        unusable: String,
    },
}

/// A form of a credential that the registration left out, as the host receives it: the form,
/// `ts12` or `zkp_req`, and the rule the registration found broken.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct RefusedForm {
    /// The form the registration refused.
    pub form: String,
    /// The rule.
    pub reason: String,
}

/// A credential as the wallet's registration holds it: the core's `Credential`.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RegisteredCredential {
    /// The wallet's id of the credential.
    pub id: String,
    /// The Credential Format Identifier (OpenID4VP Appendix B), such as `dc+sd-jwt`.
    pub format: String,
    /// The format plug-in's view, as JSON text.
    pub view: String,
    /// The documents the format and profile plug-ins read, each under its key.
    #[serde(default)]
    pub documents: Vec<RegisteredDocument>,
    /// Whether the credential is bound to a key the wallet holds.
    pub bound: bool,
    /// The Trusted Authorities values the wallet resolved, by type (OpenID4VP §6.1.1).
    #[serde(default)]
    pub authorities: Vec<HeldAuthority>,
    /// Whether the credential can be presented now: its validity and its status, checked by
    /// the wallet.
    pub usable: bool,
}

/// The wallet view contains claim values, and the documents contain the original
/// credential. Keep both out of diagnostics for every format (K1/R-G6).
impl std::fmt::Debug for RegisteredCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RegisteredCredential")
            .field("format", &self.format)
            .finish_non_exhaustive()
    }
}

/// A document a plug-in reads.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RegisteredDocument {
    /// The plug-in's key.
    pub key: String,
    /// The content, base64url without padding (RFC 4648 §5).
    pub content: String,
}

impl std::fmt::Debug for RegisteredDocument {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RegisteredDocument")
            .field("key", &self.key)
            .field("content", &crate::Redacted)
            .finish()
    }
}

/// The values a credential holds under one Trusted Authorities type.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct HeldAuthority {
    /// The type (OpenID4VP §6.1.1).
    #[serde(rename = "type")]
    pub kind: String,
    /// The values.
    pub values: Vec<String>,
}

/// The wallet's wording: the End-User's languages and the MessageFormat 2 resources that word
/// every statement and error, loaded in order.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Wording {
    /// The End-User's languages, as BCP 47 tags, preferred first.
    pub locales: Vec<String>,
    /// The resources.
    pub sources: Vec<String>,
}

/// What PaSO reads of the wallet (PaSO Core §6.1, Risk Signals).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PasoState {
    /// `wallet_instance_version`.
    pub version: String,
    /// The risk signals' last measurements.
    #[serde(default)]
    pub signals: Vec<SignalMeasurement>,
}

/// A risk signal's last measurement (PaSO Risk Signals §2.3).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SignalMeasurement {
    /// The signal's type, a URN.
    #[serde(rename = "type")]
    pub kind: String,
    /// When it was measured, in seconds since the Unix epoch.
    pub collected_at: u64,
    /// Its status, and its value when it holds one.
    pub reading: SignalReading,
}

/// A measurement's status and value.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(
    rename_all = "snake_case",
    tag = "status",
    content = "value",
    deny_unknown_fields
)]
pub enum SignalReading {
    /// Measured: the value.
    Ok(serde_json::Value),
    /// No measurement was obtainable.
    Unavailable,
    /// The permission was refused.
    Denied,
}

/// The ask for the End-User's consent to the core's entries.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CoreConsentParams {
    /// The flow the ask belongs to.
    pub flow_id: String,
    /// The consent screens, as siros-consent-ui writes them: `{ "verifier", "ui_labels",
    /// "plans" }`, each text resolved in the wallet's wording.
    pub consents: serde_json::Value,
}

/// The End-User's consent: the record ids of the slots the End-User chose, which phase 2
/// derives again. A decline is `HostError::Declined`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CoreConsentResult {
    /// The chosen record ids.
    pub ids: Vec<String>,
}

/// The record IDs kept by the wallet during one interactive review.
pub struct ReviewMap(Vec<Vec<ReviewSlot>>);

struct ReviewSlot {
    required: bool,
    multiple: bool,
    ids: Vec<String>,
}

impl CoreConsentParams {
    /// Move the record IDs out of the visible screen. Neither callback needs to
    /// understand their encoding or echo them back to the wallet.
    ///
    /// # Errors
    /// The wallet produced a malformed consent screen.
    pub fn into_review(mut self) -> Result<(serde_json::Value, ReviewMap), HostError> {
        fn malformed() -> HostError {
            HostError::Cannot("malformed review screen".into())
        }
        fn array<'a>(
            value: &'a mut serde_json::Value,
            field: &str,
        ) -> Result<&'a mut Vec<serde_json::Value>, HostError> {
            value
                .get_mut(field)
                .and_then(serde_json::Value::as_array_mut)
                .ok_or_else(malformed)
        }
        let mut plans = Vec::new();
        for plan in array(&mut self.consents, "plans")? {
            let mut slots = Vec::new();
            for slot in array(plan, "slots")? {
                let mut ids = Vec::new();
                for option in array(slot, "options")? {
                    let Some(serde_json::Value::String(id)) = option
                        .as_object_mut()
                        .and_then(|object| object.remove("id"))
                    else {
                        return Err(malformed());
                    };
                    ids.push(id);
                }
                let flag = |name: &str| {
                    slot.get(name)
                        .and_then(serde_json::Value::as_bool)
                        .ok_or_else(malformed)
                };
                slots.push(ReviewSlot {
                    required: flag("required")?,
                    multiple: flag("multiple")?,
                    ids,
                });
            }
            plans.push(slots);
        }
        Ok((self.consents, ReviewMap(plans)))
    }
}

impl ReviewMap {
    /// Resolve positions within a single displayed plan, preserving slot and user order.
    /// The presenter checks the result again against live registrations before signing.
    ///
    /// # Errors
    /// Declines unknown choices, repeated indices and incorrect slot cardinalities.
    pub fn select(&self, plan: u32, slots: &[Vec<u32>]) -> Result<CoreConsentResult, HostError> {
        let displayed = self
            .0
            .get(plan as usize)
            .filter(|shown| shown.len() == slots.len())
            .ok_or(HostError::Declined)?;
        let mut ids = Vec::new();
        for (slot, indexes) in displayed.iter().zip(slots) {
            if (slot.required && indexes.is_empty())
                || (!slot.multiple && indexes.len() > 1)
                || indexes.len() > slot.ids.len()
            {
                return Err(HostError::Declined);
            }
            let mut used = vec![false; slot.ids.len()];
            for &index in indexes {
                let index = index as usize;
                let seen = used.get_mut(index).ok_or(HostError::Declined)?;
                if std::mem::replace(seen, true) {
                    return Err(HostError::Declined);
                }
                ids.push(slot.ids.get(index).ok_or(HostError::Declined)?.clone());
            }
        }
        Ok(CoreConsentResult { ids })
    }
}

/// The authentication the core asks the End-User for (PSD2 Art. 4(30); TS12 §3.6).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AuthenticationStrength {
    /// Whatever the wallet's unlock asks.
    Presence,
    /// Factors of two PSD2 categories among knowledge, possession and inherence.
    Strong,
}

/// The ask for the End-User's authentication.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuthenticationParams {
    /// The flow the ask belongs to.
    pub flow_id: String,
    /// The strength the response needs.
    pub need: AuthenticationStrength,
}

/// How the wallet authenticated the End-User. A failed or cancelled authentication is
/// `HostError::Declined`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AuthenticationResult {
    /// When the End-User completed it, in seconds since the Unix epoch.
    pub completed_at: u64,
    /// The factors, in the order applied; one at least.
    pub factors: Vec<AuthenticationFactor>,
}

/// One factor the wallet applied, by PSD2 Art. 4(30) category.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case", tag = "category", deny_unknown_fields)]
pub enum AuthenticationFactor {
    /// Something only the End-User knows.
    Knowledge {
        /// The method.
        method: KnowledgeMethod,
        /// The digits of a PIN or the characters of a passphrase, when the platform reports
        /// them: at least one. A zero is refused.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        length: Option<NonZeroU32>,
    },
    /// Something only the End-User possesses: where the key is held.
    Possession {
        /// The holder.
        holder: KeyHolder,
    },
    /// Something the End-User is.
    Inherence {
        /// The modality.
        modality: InherenceModality,
        /// Whether the sensor sits in the device.
        external_sensor: bool,
        /// Where the comparison ran.
        isolation: InherenceIsolation,
        /// At most one false accept in this many attempts, when the platform reports it: at
        /// least one. A zero is refused.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        false_accepts_one_in: Option<NonZeroU32>,
        /// Presentation attack detection (ISO/IEC 30107-1).
        attack_detection: AttackDetectionReport,
    },
}

/// A knowledge factor's method.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum KnowledgeMethod {
    /// A PIN.
    Pin,
    /// A passphrase.
    Passphrase,
    /// A pattern.
    Pattern,
    /// A method the platform does not name.
    Unknown,
}

/// Where a possession factor's key is held.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum KeyHolder {
    /// A remote WSCD.
    RemoteWscd,
    /// A local external WSCD.
    LocalExternalWscd,
    /// A local internal WSCD.
    LocalInternalWscd,
    /// A local native WSCD.
    LocalNativeWscd,
    /// Software.
    Software,
}

/// An inherence factor's modality.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum InherenceModality {
    /// A fingerprint.
    Fingerprint,
    /// A face.
    Face,
    /// An iris.
    Iris,
    /// A modality the platform does not name.
    Unknown,
}

/// Where an inherence factor's comparison ran.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum InherenceIsolation {
    /// A TEE or a secure element.
    Hardware,
    /// Alongside the operating system.
    None,
    /// Unreported.
    Unreported,
}

/// Whether the matching detects presentation attacks.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AttackDetectionReport {
    /// It does.
    Present,
    /// It does not.
    Absent,
    /// Unreported.
    Unreported,
}

/// The ask for the End-User's act on a reply the engine holds. OpenID4VP 1.0 §15.4.1 and
/// §15.9.2: a wallet sends no error before the End-User has interacted; RFC 9700 §4.11.2: the
/// End-User chooses whether to return to an unverified site.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ActParams {
    /// The flow the ask belongs to.
    pub flow_id: String,
    /// The error the reply carries (OpenID4VP §8.5), such as `access_denied`.
    pub error: String,
    /// Where the reply goes.
    pub recipient: Recipient,
}

/// Where a held reply goes.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case", tag = "kind")]
pub enum Recipient {
    /// The Digital Credentials API, back to the page.
    DcApi,
    /// A Response URI the trust decision vouched for: its host.
    Verifier {
        /// The host.
        host: String,
    },
    /// The Response URI an unauthenticated request names: its host, which the wallet could not
    /// verify.
    Unverified {
        /// The host.
        host: String,
    },
}

/// The End-User's act on a held reply.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Act {
    /// Return to the Verifier: the reply leaves.
    Return,
    /// Dismiss: the flow ends, and nothing leaves.
    Dismiss,
}

/// The act's answer.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ActResult {
    /// The act.
    pub act: Act,
}

/// The ask for the `secret_seed` of a credential the wallet holds under the `zkp_req` format,
/// which its issuer delivered (nym_auth 0.7, "Issuance of the seeds"). The engine asks it after
/// the End-User's consent, once per flow and credential. The wallet opens the commitment again
/// for each use (privatedata, Section 5A.2).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SeedParams {
    /// The flow the ask belongs to.
    pub flow_id: String,
    /// The wallet's id of the credential, as `request_wallet` gave it.
    pub credential_id: String,
}

/// The seed: its 16 bytes, base64url without padding (RFC 4648 §5). A cancelled keystore
/// prompt is `HostError::Declined`. Its `Debug` writes [`crate::Redacted`] for the seed.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SeedResult {
    /// The 16-byte `secret_seed`.
    pub secret_seed: String,
}

impl std::fmt::Debug for SeedResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SeedResult")
            .field("secret_seed", &crate::Redacted)
            .finish()
    }
}

/// The ask for a `zkp_req` proof: the prover's job, which the presentation core wrote once the
/// credential's key signed (design decision D2). The job is siros-zkp-catalogues' wire form, a
/// CBOR map, base64url without padding. It holds the credential's `secret_seed`.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProofParams {
    /// The flow the ask belongs to.
    pub flow_id: String,
    /// The wallet's id of the credential the proof reads.
    pub credential_id: String,
    /// The job on the wire.
    pub job: String,
}

/// The job holds the credential's `secret_seed`: `Debug` writes [`crate::Redacted`] for it.
impl std::fmt::Debug for ProofParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProofParams")
            .field("flow_id", &self.flow_id)
            .field("credential_id", &self.credential_id)
            .field("job", &crate::Redacted)
            .finish()
    }
}

/// The prover's answer on siros-zkp-catalogues' wire, base64url without padding: the proof and
/// its pseudonym, or the prover's refusal code. A cancelled proof is the refusal
/// `prover_cancelled`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ProofResult {
    /// The answer on the wire.
    pub answer: String,
}
