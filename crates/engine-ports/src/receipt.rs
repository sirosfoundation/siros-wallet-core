// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
//! Local issuance delivery to the unlocked wallet's protected store (OpenID4VCI §§8.3, 9.2).
//! The receipt never travels through WMP, progress events or the user interface.

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// One successful issuance set. An encrypted store stages it before reporting completion.
/// Activate registrations only after acceptance and durable storage.
#[derive(Serialize)]
pub struct IssuanceReceipt {
    /// Identifies the pending operation and its owning wallet.
    pub flow_id: String,
    /// The issuer whose metadata the wallet evaluated.
    pub credential_issuer: String,
    /// The issuer's display array as JSON, as in [`crate::StoredCredential`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issuer_display: Option<String>,
    /// Successful configurations in selection order.
    pub batches: Vec<IssuedBatch>,
    /// Protected renewal material for this grant, shared by all batches.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub renewal: Option<ProtectedRenewal>,
}

/// Persist in the protected store together with the grant (RFC 9449 §5.1).
#[derive(Serialize)]
pub struct ProtectedRenewal {
    /// The new refresh token.
    pub refresh_token: String,
    /// Host-held DPoP key handle when one was supplied.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dpop_key_id: Option<String>,
    /// Engine-held fallback key, serialized as a private JWK for the next renewal.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dpop_jwk: Option<String>,
}

/// Instances delivered by one configuration. The metadata sources stay separate so the
/// wallet can resolve each localized property again when preferences or documents change.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IssuedBatch {
    /// The configuration the issuer actually served.
    pub credential_configuration_id: String,
    /// Its Credential Format Identifier.
    pub format: String,
    /// Configuration credential metadata as JSON, stripped of secret delivery members.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub configuration: Option<String>,
    /// Response credential metadata as JSON, stripped of secret delivery members.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub response: Option<String>,
    /// Each returned credential exactly once, in issuer order.
    pub credentials: Vec<IssuedInstance>,
    /// Keys of the successful proof request. Match by actual holder key, never by position.
    pub proof_keys: Vec<ProofKey>,
    /// Shared secret delivery for this batch, exclusively for protected storage.
    pub protected: ProtectedMetadata,
}

/// One issuer response object with its own protected openings (Credential Auxiliary Data §7).
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IssuedInstance {
    /// The issued credential in its stored format.
    pub data: String,
    /// Per-instance entries whose openings are checked before storage.
    #[serde(
        default,
        deserialize_with = "supplied",
        skip_serializing_if = "Option::is_none"
    )]
    pub auxiliary_data: Option<Value>,
}

/// Response-level delivery (privatedata-spec §5A). Store separately from display metadata.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProtectedMetadata {
    /// Whether the credential response was encrypted.
    pub encrypted: bool,
    /// Shared entries delivered in credential metadata.
    #[serde(
        default,
        deserialize_with = "supplied",
        skip_serializing_if = "Option::is_none"
    )]
    pub auxiliary_data: Option<Value>,
    /// Seeds delivered under the earlier `org.siros.secret_seed` member.
    #[serde(
        default,
        deserialize_with = "supplied",
        skip_serializing_if = "Option::is_none"
    )]
    pub secret_seed: Option<Value>,
}

// Preserve explicit null as a supplied entry so malformed protected material
// cannot disappear when the wallet passes a batch back for verification.
fn supplied<'de, D: serde::Deserializer<'de>>(field: D) -> Result<Option<Value>, D::Error> {
    Value::deserialize(field).map(Some)
}

/// Reference to a holder key offered to the issuer.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ProofKey {
    /// RFC 7638 SHA-256 thumbprint in unpadded base64url.
    pub thumbprint: String,
    /// Opaque local handle where the host identified its key.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_id: Option<String>,
}
