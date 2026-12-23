//! One projection of the authenticated OpenID4VP request for both sides of
//! WMP OpenID4x §§3.2–3.3. The wallet verifies the original request independently
//! and checks these fields before consent and signing.

use super::{flow_error, EngineHost};
use crate::arrive::Start;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use serde_json::{json, Map, Value};
use siros_openid4vp::{json::Node, request::Request, resolve::AnswerRoute};
use wmp_core::handler::HandlerError;

pub(super) const CAPABILITY: &str = "org.siros.wallet.presentation";

/// Temporary private capability (WMP Core §9.5, sirosfoundation/wmp#108).
/// Its version applies only to the exchange with an independently verifying
/// wallet. A transaction still needs OpenID4x's separate capability.
#[cfg(feature = "wmp")]
pub struct PresentationExtension;

#[cfg(feature = "wmp")]
impl PresentationExtension {
    /// The private name shared by the offer and the match member.
    pub const NAME: &'static str = CAPABILITY;
    /// Deliver the original request once, with the match prompt.
    pub const VERSION: u32 = 1;

    /// Require explicit support before intersecting the capability names.
    #[must_use]
    pub fn offered(capabilities: &wmp_core::types::Capabilities) -> bool {
        #[derive(serde::Deserialize)]
        struct Offer {
            versions: Vec<u32>,
        }
        capabilities.0.contains_key("oid4vp")
            && capabilities
                .0
                .get(Self::NAME)
                // WMP Core §4.2 requires an object. Serde structs also accept tuples.
                .filter(|raw| raw.get().starts_with('{'))
                .and_then(|raw| serde_json::from_str::<Offer>(raw.get()).ok())
                .is_some_and(|offer| offer.versions.contains(&Self::VERSION))
    }
}

#[cfg(feature = "wmp")]
pub(super) fn negotiated(ctx: &engine_core::runtime::FlowContext) -> bool {
    ctx.session
        .as_ref()
        .is_some_and(|session| PresentationExtension::offered(&session.capabilities))
}

pub(super) struct Prompts {
    pub(super) matching: Value,
    pub(super) signing: Value,
}

fn value(node: &Node<'_>) -> Result<Value, HandlerError> {
    serde_json::from_str(&node.json_compact().to_string()).map_err(flow_error)
}

/// The deployed link profile's sessionId (WMP §7.3) is a session hint, separate
/// from the authenticated verifier identity and absent on ordinary presentations.
fn verifier_session(start: &Start) -> Result<Option<String>, HandlerError> {
    let Start::Uri(link) = start else {
        return Ok(None);
    };
    let Some((_, query)) = link.split_once('?') else {
        return Ok(None);
    };
    let fields: Vec<(String, String)> = serde_urlencoded::from_str(query).map_err(flow_error)?;
    let mut ids = fields
        .into_iter()
        .filter_map(|(name, value)| (name == "sessionId").then_some(value));
    let first = ids.next();
    if first.as_deref() == Some("") || ids.next().is_some() {
        return Err(flow_error("invalid verifier session identifier"));
    }
    Ok(first)
}

/// Preserve each original transaction entry for display and hashing. Its
/// convenience fields come from the very same entry (OpenID4x §3.2.5).
pub(super) fn prompts(
    parent: &str,
    request: &Request<'_>,
    endpoint: &str,
    route: &AnswerRoute<'_, EngineHost>,
    start: &Start,
    extended: bool,
) -> Result<Prompts, HandlerError> {
    let session = route.session();
    let mode_name = if session.encrypted_to().is_some() {
        "direct_post.jwt"
    } else {
        "direct_post"
    };
    if request
        .envelope()
        .parameters()
        .text("response_mode")
        .flatten()
        .as_deref()
        != Some(mode_name)
    {
        return Err(flow_error("unsupported WMP response mode"));
    }
    let client = request
        .client_id()
        .ok_or_else(|| flow_error("missing client id"))?;
    let parameters = request.envelope().parameters();
    let dcql = parameters
        .json("dcql_query")
        .ok_or_else(|| flow_error("missing DCQL"))?;
    let verified = request.request_object().is_some();
    let mut context = Map::from_iter([
        ("client_id".into(), json!(client.as_str())),
        ("response_mode".into(), json!(mode_name)),
        ("response_uri".into(), json!(endpoint)),
        ("signed".into(), json!(verified)),
        (
            "signature_verification".into(),
            json!(if verified { "verified" } else { "none" }),
        ),
    ]);
    if let Some((scheme, _)) = client.prefixed() {
        context.insert("client_id_scheme".into(), json!(scheme));
    }
    let mut common = Map::from_iter([("parent_flow_id".into(), json!(parent))]);
    if let Some(raw) = request.client_metadata() {
        let metadata: Value = serde_json::from_str(raw.get()).map_err(flow_error)?;
        common.insert("client_metadata".into(), metadata.clone());
        context.insert("client_metadata".into(), metadata);
    }
    common.insert("verified_request".into(), Value::Object(context));
    if extended {
        common.insert("verifier_trust".into(), json!("permit"));
    }
    let mut matching = common.clone();
    matching.insert("dcql_query".into(), value(dcql)?);
    let mut signing = common;
    signing.insert("action".into(), json!("sign_presentation"));
    signing.insert("nonce".into(), json!(request.nonce().as_str()));
    signing.insert("audience".into(), json!(client.as_str()));
    signing.insert("response_mode".into(), json!(mode_name));
    if let Some(key) = session.encrypted_to() {
        let thumbprint = siros_mdoc::Thumbprint::of(key.key()).map_err(flow_error)?;
        signing.insert(
            "verifier_jwk_thumbprint".into(),
            json!(URL_SAFE_NO_PAD.encode(thumbprint.as_bytes())),
        );
        signing.insert(
            "response_encryption".into(),
            json!({
                "jwk": value(key.key().jwk())?, "alg":"ECDH-ES", "enc": key.enc().as_str()
            }),
        );
        if let Some(state) = request.envelope().routing().state() {
            signing.insert("state".into(), json!(state.as_str()));
        }
    }
    if request
        .queries()
        .iter()
        .any(|q| q.format().as_str() == "zkp_req")
    {
        if let Some(id) = verifier_session(start)? {
            signing.insert("verifier_session_id".into(), json!(id));
        }
    }
    if !request.entries().is_empty() {
        let mut entries = Vec::new();
        for entry in request.entries() {
            let mut item = Map::from_iter([("raw".into(), json!(entry.raw()))]);
            for name in [
                "type",
                "credential_ids",
                "payload",
                "transaction_data_hashes_alg",
            ] {
                if let Some(field) = entry.members().get(name) {
                    let field = value(field)?;
                    item.insert(
                        name.into(),
                        if name == "transaction_data_hashes_alg" && field.is_string() {
                            json!([field])
                        } else {
                            field
                        },
                    );
                }
            }
            entries.push(Value::Object(item));
        }
        signing.insert("transaction_data".into(), Value::Array(entries));
    }
    if extended {
        // Only match carries the JWS. Never place it in verified_request
        // (repeated at sign), consent progress or the completion.
        // An unsecured request_uri also needs its original bytes for local
        // validation. Never count them as evidence of signature verification.
        let evidence = match request
            .request_object()
            .or_else(|| request.envelope().received().fetched_unsecured())
        {
            Some(jws) => json!({ "request_object": jws }),
            None => json!({}),
        };
        matching.insert(CAPABILITY.into(), evidence);
        for name in [
            "nonce",
            "audience",
            "response_mode",
            "response_encryption",
            "transaction_data",
        ] {
            if let Some(field) = signing.get(name) {
                matching.insert(name.into(), field.clone());
            }
        }
    }
    Ok(Prompts {
        matching: Value::Object(matching),
        signing: Value::Object(signing),
    })
}
