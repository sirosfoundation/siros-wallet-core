//! OpenID4VCI §§8.3, 9.2. A local receipt preserves every delivered instance, including
//! a multi-instance response to one configuration. The WMP completion remains unchanged.

use engine_ports::{
    IssuanceReceipt, IssuedBatch, IssuedInstance, ProtectedMetadata, ProtectedRenewal,
};
use serde_json::Value;
use siros_openid4vp::claims::kit::without_secrets;
use siros_openid4vp::json::Node;
use wmp_core::handler::HandlerError;

use super::auxiliary::AUXILIARY_DATA_MEMBER;
use super::privatedata::SECRET_SEED_MEMBER;
use super::types::IssuerMetadata;
use super::{FlowContext, IssuedCredential};

/// Failure messages must never carry host errors, credentials or openings.
fn refusal() -> HandlerError {
    HandlerError::Rpc(wmp_core::error::RpcError::new(
        wmp_core::error::ERR_FLOW_ERROR,
        Some(serde_json::json!({
            "code": "ISSUANCE_RECEIPT_FAILED",
            "reason": "the wallet could not stage the issuance"
        })),
    ))
}

fn metadata(value: Option<&Value>) -> Result<Option<String>, HandlerError> {
    value
        .map(|source| {
            let text = source.to_string();
            let node = Node::parse(&text).map_err(|_| refusal())?;
            Ok(without_secrets(&node).json_compact().to_string())
        })
        .transpose()
}

fn batch(issuer: &IssuerMetadata, entry: &IssuedCredential) -> Result<IssuedBatch, HandlerError> {
    let response = &entry.response;
    let configuration = issuer
        .credential_configurations
        .get(&entry.configuration_id)
        .and_then(|configuration| configuration.get("credential_metadata"));
    let shared = response.credential_metadata.as_ref();
    let instance = |data: &Option<String>, entries: &Option<Value>| -> Result<_, HandlerError> {
        Ok(IssuedInstance {
            data: data
                .as_ref()
                .filter(|s| !s.is_empty())
                .ok_or_else(refusal)?
                .clone(),
            auxiliary_data: entries.clone(),
        })
    };
    // settled() promotes the first array item into the flat shape for WMP. Keep a
    // top-level opening when present and refuse conflicting delivery shapes.
    let mut credentials = vec![instance(&response.credential, &response.auxiliary_data)?];
    if let Some((first, rest)) = response.credentials.split_first() {
        if first.credential != response.credential
            || (first.auxiliary_data.is_some() && first.auxiliary_data != response.auxiliary_data)
        {
            return Err(refusal());
        }
        for item in rest {
            credentials.push(instance(&item.credential, &item.auxiliary_data)?);
        }
    }
    let protected = ProtectedMetadata {
        encrypted: response.encrypted,
        auxiliary_data: shared.and_then(|m| m.get(AUXILIARY_DATA_MEMBER)).cloned(),
        secret_seed: shared.and_then(|m| m.get(SECRET_SEED_MEMBER)).cloned(),
    };
    // A wallet must be able to report a failed seed delivery (privatedata §5A.2).
    let openings = protected
        .auxiliary_data
        .iter()
        .chain(
            credentials
                .iter()
                .filter_map(|item| item.auxiliary_data.as_ref()),
        )
        .filter_map(Value::as_array)
        .flatten()
        .any(|entry| entry.get("opening").is_some());
    if (openings || protected.secret_seed.is_some())
        && (!protected.encrypted
            || response
                .notification_id
                .as_deref()
                .is_none_or(str::is_empty))
    {
        return Err(refusal());
    }
    Ok(IssuedBatch {
        credential_configuration_id: entry.configuration_id.clone(),
        format: entry.format.clone(),
        configuration: metadata(configuration)?,
        response: metadata(shared)?,
        credentials,
        proof_keys: response.proof_keys.clone(),
        protected,
    })
}

pub(super) async fn stage(
    ctx: &FlowContext,
    issuer: &IssuerMetadata,
    issued: &[IssuedCredential],
    token: &super::token::TokenResponse,
    dpop_key_id: Option<&str>,
    dpop_key: Option<&super::dpop::DpopKey>,
) -> Result<(), HandlerError> {
    if !ctx.host().receives_issuance() {
        return Ok(());
    }
    let resolved: Value = serde_json::from_slice(&issuer.raw).map_err(|_| refusal())?;
    let receipt = IssuanceReceipt {
        flow_id: ctx.flow_id.clone(),
        credential_issuer: issuer.credential_issuer.clone(),
        issuer_display: metadata(resolved.get("display"))?,
        renewal: token
            .refresh_token
            .as_ref()
            .map(|refresh_token| ProtectedRenewal {
                refresh_token: refresh_token.clone(),
                dpop_key_id: dpop_key_id.map(str::to_owned),
                dpop_jwk: dpop_key.and_then(super::dpop::DpopKey::private_jwk_json),
            }),
        batches: issued
            .iter()
            .map(|entry| batch(issuer, entry))
            .collect::<Result<_, _>>()?,
    };
    ctx.host()
        .receive_issuance(receipt)
        .await
        .map_err(|_| refusal())
}
