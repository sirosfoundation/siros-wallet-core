// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
//! The wallet's protected issuance callback. JSON text is retained for metadata and secret
//! store entries so hosts can persist them without interpreting their members.

mod requests;
pub use requests::*;

/// All successfully delivered configurations of an issuance.
#[derive(uniffi::Record)]
pub struct IssuanceReceipt {
    /// Pending wallet operation.
    pub flow_id: String,
    /// Verified issuer identifier.
    pub credential_issuer: String,
    /// Issuer display array as JSON.
    pub issuer_display: Option<String>,
    /// Issued configurations in selection order.
    pub batches: Vec<IssuedBatch>,
    /// Protected renewal material for this grant, shared by all batches.
    pub renewal: Option<ProtectedRenewal>,
}

/// Persist in the protected store together with the grant (RFC 9449 §5.1).
#[derive(uniffi::Record)]
pub struct ProtectedRenewal {
    /// The new refresh token.
    pub refresh_token: String,
    /// Host-held DPoP key handle when one was supplied.
    pub dpop_key_id: Option<String>,
    /// Engine-held fallback key, serialized as a private JWK for the next renewal.
    pub dpop_jwk: Option<String>,
}

/// One configuration, with separate sources for registration and for encrypted storage.
#[derive(uniffi::Record)]
pub struct IssuedBatch {
    /// Selected configuration identifier.
    pub credential_configuration_id: String,
    /// Credential Format Identifier.
    pub format: String,
    /// Configuration credential metadata as JSON, without secrets.
    pub configuration: Option<String>,
    /// Response credential metadata as JSON, without secrets.
    pub response: Option<String>,
    /// Instances in issuer order.
    pub credentials: Vec<IssuedInstance>,
    /// Proof keys for this configuration.
    pub proof_keys: Vec<ProofKey>,
    /// Protected response-level delivery.
    pub protected: ProtectedMetadata,
}

/// Per-credential delivery, including protected entries when present.
#[derive(uniffi::Record)]
pub struct IssuedInstance {
    /// Credential in the issued format.
    pub data: String,
    /// Protected auxiliary entries as JSON.
    pub auxiliary_data: Option<String>,
}

/// The protected response members shared by all instances.
#[derive(uniffi::Record)]
pub struct ProtectedMetadata {
    /// Whether the credential response was encrypted.
    pub encrypted: bool,
    /// Protected auxiliary entries as JSON.
    pub auxiliary_data: Option<String>,
    /// Protected seed delivery as JSON.
    pub secret_seed: Option<String>,
}

/// Match the actual holder key by RFC 7638 thumbprint, independently of response order.
#[derive(uniffi::Record)]
pub struct ProofKey {
    /// RFC 7638 SHA-256 thumbprint in unpadded base64url.
    pub thumbprint: String,
    /// Local handle when identified by the host.
    pub key_id: Option<String>,
}

impl From<engine_ports::IssuanceReceipt> for IssuanceReceipt {
    fn from(receipt: engine_ports::IssuanceReceipt) -> Self {
        Self {
            flow_id: receipt.flow_id,
            credential_issuer: receipt.credential_issuer,
            issuer_display: receipt.issuer_display,
            batches: receipt.batches.into_iter().map(Into::into).collect(),
            renewal: receipt.renewal.map(|grant| ProtectedRenewal {
                refresh_token: grant.refresh_token,
                dpop_key_id: grant.dpop_key_id,
                dpop_jwk: grant.dpop_jwk,
            }),
        }
    }
}

impl From<engine_ports::IssuedBatch> for IssuedBatch {
    fn from(batch: engine_ports::IssuedBatch) -> Self {
        let json = |value: serde_json::Value| value.to_string();
        Self {
            credential_configuration_id: batch.credential_configuration_id,
            format: batch.format,
            configuration: batch.configuration,
            response: batch.response,
            credentials: batch
                .credentials
                .into_iter()
                .map(|instance| IssuedInstance {
                    data: instance.data,
                    auxiliary_data: instance.auxiliary_data.map(json),
                })
                .collect(),
            proof_keys: batch.proof_keys.into_iter().map(Into::into).collect(),
            protected: ProtectedMetadata {
                encrypted: batch.protected.encrypted,
                auxiliary_data: batch.protected.auxiliary_data.map(json),
                secret_seed: batch.protected.secret_seed.map(json),
            },
        }
    }
}

impl From<engine_ports::ProofKey> for ProofKey {
    fn from(key: engine_ports::ProofKey) -> Self {
        Self {
            thumbprint: key.thumbprint,
            key_id: key.key_id,
        }
    }
}

/// Read an issuer-known nym_auth seed after approval. Reopen the commitment
/// against this exact copy. Clear the returned buffer as soon as it is used.
///
/// # Errors
/// A malformed, unsupported or mismatched opening declines without disclosing its contents.
#[uniffi::export]
pub fn proof_seed(credential: String, auxiliary_data: String) -> Result<Vec<u8>, crate::SdkError> {
    let seed = open(&credential, &auxiliary_data)?;
    Ok(seed.to_vec())
}

fn open(
    credential: &str,
    auxiliary_data: &str,
) -> Result<zeroize::Zeroizing<[u8; 16]>, crate::SdkError> {
    let entries = serde_json::from_str(auxiliary_data).map_err(|_| crate::SdkError::Declined)?;
    engine_core::oid4vci::seeds::proof_seed(credential, &entries)
        .map_err(|_| crate::SdkError::Declined)
}

/// Pair a verified batch with its protected V4 entries in issuer order. Shared
/// entries apply to every copy (privatedata §5A), individual ones to exactly
/// their enclosing credential (Credential Auxiliary Data §7). Store the returned
/// JSON unchanged alongside each credential in one encrypted update.
///
/// # Errors
/// Refuses the whole batch for plaintext, incomplete, ambiguous or invalid delivery.
#[uniffi::export]
pub fn checked_proof_openings(batch: IssuedBatch) -> Result<Vec<Option<String>>, crate::SdkError> {
    use crate::SdkError::Declined;
    let protected = batch.protected;
    if batch.credentials.is_empty() || protected.secret_seed.is_some() {
        return Err(Declined);
    }
    let per_copy = batch
        .credentials
        .iter()
        .any(|copy| copy.auxiliary_data.is_some());
    if !per_copy && protected.auxiliary_data.is_none() {
        return Ok(vec![None; batch.credentials.len()]);
    }
    if !protected.encrypted
        || batch.format != "mso_mdoc"
        || (per_copy && protected.auxiliary_data.is_some())
    {
        return Err(Declined);
    }
    batch
        .credentials
        .into_iter()
        .map(|copy| {
            let entries = copy
                .auxiliary_data
                .or_else(|| protected.auxiliary_data.clone())
                .ok_or(Declined)?;
            open(&copy.data, &entries)?;
            Ok(Some(entries))
        })
        .collect()
}

/// Check an approved SD-JWT or mdoc batch before committing it to protected storage.
/// The answer pairs each returned credential with its original proof key.
///
/// # Errors
/// A refused issuer, invalid credential or unmatched key rejects the batch.
#[uniffi::export]
pub async fn verify_issued(
    credential_issuer: String,
    configuration: crate::AvailableCredential,
    credentials: Vec<String>,
    proof_keys: Vec<ProofKey>,
    http: Box<dyn crate::HttpClient>,
    pdp: Box<dyn crate::Pdp>,
) -> Result<Vec<Option<ProofKey>>, crate::local::WalletError> {
    use crate::{
        local::WalletError::IssuanceFailed,
        ports::{HttpClientBridge, PdpBridge, SystemClock},
    };
    let configuration = configuration.try_into().map_err(|_| IssuanceFailed)?;
    let keys = proof_keys
        .into_iter()
        .map(|key| engine_ports::ProofKey {
            thumbprint: key.thumbprint,
            key_id: key.key_id,
        })
        .collect::<Vec<_>>();
    let verified = engine_oid4vp::issuance::verify_issued(
        &credential_issuer,
        &configuration,
        &credentials,
        &keys,
        &HttpClientBridge(http),
        &PdpBridge(Some(pdp)),
        &SystemClock,
    )
    .await
    .ok_or(IssuanceFailed)?;
    Ok(verified
        .into_iter()
        .map(|key| key.map(Into::into))
        .collect())
}
