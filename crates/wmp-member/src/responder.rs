// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
//! The responder core: the transport-independent construction of the
//! verifier.present response — the PDP evaluation, the §5.6 assertion
//! generation. Placeholder: the full extraction from
//! siros-verifier-core's wmp_responder.rs is the follow-up PR (the
//! types are here so the crate compiles and the API shape is reviewable).

#[cfg(feature = "pdp")]
use crate::authzen::SpocpPdp;
use crate::authzen::{AuthZenRequest, Decision};

/// One held credential the responder draws from.
#[derive(Debug, Clone)]
pub struct VerifierCredential {
    pub format: String,
    pub type_id: String,
    pub raw: String,
}

/// The `verifier.present` request's shape.
#[derive(Debug, Clone)]
pub struct PresentationRequest {
    pub flow_id: String,
    pub query: String,
    pub nonce: String,
    pub audience: String,
}

/// The responder core: the PDP evaluation and the response construction.
#[cfg(feature = "pdp")]
pub struct ResponderCore {
    pdp: SpocpPdp,
}

#[cfg(feature = "pdp")]
impl ResponderCore {
    pub fn new(pdp: SpocpPdp) -> Self {
        Self { pdp }
    }

    /// The disclosure decision for one presentation.
    pub async fn decide(&self, member_id: &str, request: &PresentationRequest) -> Decision {
        let authzen = AuthZenRequest {
            subject: crate::authzen::AuthZenEntity {
                kind: "member",
                id: member_id.to_string(),
                properties: None,
            },
            resource: crate::authzen::AuthZenEntity {
                kind: "presentation",
                id: request.flow_id.clone(),
                properties: None,
            },
            action: "disclose",
            context: serde_json::json!({
                "query": request.query,
                "audience": request.audience,
            }),
        };
        self.pdp.evaluate(&authzen).await
    }
}

/// One relay consignment: the verified outcome's onward leg.
#[derive(Debug, Clone)]
pub struct RelayConsignment {
    pub group: String,
    pub content: String,
    pub payload: Vec<u8>,
}

/// A relay target's resolved shape.
#[derive(Debug, Clone)]
pub struct RelayTarget {
    pub group: String,
    pub content: String,
}
