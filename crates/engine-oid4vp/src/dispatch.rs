//! WMP flow entry point for the presentation core (design §10.4). Acquire the trust
//! service and wallet snapshot before the first network effect. A missing host capability
//! ends this invocation with a local flow error.

use std::sync::Arc;

use crate::host::EngineHost;
use engine_core::runtime::{FlowContext, FlowHandler};
use engine_ports::{HostError, WalletParams};
use siros_openid4vp::recourse::DcApiErrors;
use siros_zkp_catalogues::plugin::ZkpReq;
use wmp_core::handler::HandlerError;
use wmp_core::methods::{
    FlowActionParams, FlowActionResult, FlowCancelParams, FlowCompleteParams, FlowErrorParams,
    FlowProgressParams, FlowStartParams, FlowStartResult,
};

use crate::flow::{self, flow_error, Setup};
use crate::trust::TrustService;
use crate::wallet::WalletData;

/// The engine's OpenID4VP flow. The presentation core decides each request once.
pub struct Oid4vpFlow {
    trust: Option<Arc<dyn TrustService>>,
    dc_api_errors: DcApiErrors,
    zkp: Option<ZkpReq<EngineHost>>,
}

impl Oid4vpFlow {
    /// Configure verifier trust. A host without a trust service can register the handler,
    /// but starting a presentation returns a local flow error. DC API errors default to
    /// OpenID4VP 1.0 Appendix A.4's `{"error"}` response.
    #[must_use]
    pub fn new(trust: Option<Arc<dyn TrustService>>) -> Self {
        Self {
            trust,
            dc_api_errors: DcApiErrors::Respond,
            zkp: None,
        }
    }

    /// Install the wallet's catalogue configuration for request validation,
    /// capability advertisement, consent and proof selection. Pass the same
    /// configuration to [`engine_host_match::register_with_zkp`] at registration.
    #[must_use]
    pub fn with_zkp(self, zkp: ZkpReq<EngineHost>) -> Self {
        Self {
            zkp: Some(zkp),
            ..self
        }
    }

    /// The flow with `policy` for an error over the DC API (§15.9.2, decision 1).
    #[must_use]
    pub fn with_dc_api_errors(self, policy: DcApiErrors) -> Self {
        Self {
            dc_api_errors: policy,
            ..self
        }
    }
}

#[async_trait::async_trait]
impl FlowHandler for Oid4vpFlow {
    fn flow_types(&self) -> Vec<String> {
        vec!["oid4vp".to_owned()]
    }

    fn required_capability(&self, _flow_type: &str) -> String {
        "flows".to_owned()
    }

    async fn start_flow(
        &self,
        ctx: &FlowContext,
        params: &FlowStartParams,
    ) -> Result<FlowStartResult, HandlerError> {
        let trust = self
            .trust
            .as_deref()
            .ok_or_else(|| flow_error("trust service unavailable"))?;
        let answer = ctx
            .host()
            .request_wallet(WalletParams {
                flow_id: params.flow_id.clone(),
            })
            .await
            .map_err(|error| match error {
                HostError::Unsupported => flow_error("request_wallet unavailable"),
                other => flow_error(other),
            })?;
        let now = flow::now(ctx)?;
        let wallet = WalletData::of(answer, now).map_err(flow_error)?;
        let zkp = self
            .zkp
            .clone()
            .map_or_else(ZkpReq::new, Ok)
            .map_err(flow_error)?
            .at(now)
            .map_err(flow_error)?;
        let setup = Setup {
            trust,
            dc_api_errors: self.dc_api_errors,
            zkp: &zkp,
        };
        flow::run(ctx, params, &setup, wallet).await
    }

    // OpenID4VP completes inside wmp.flow.start. Its wallet prompts are host
    // callbacks, so there is no continuation for wmp.flow.action to resume.
    async fn handle_action(
        &self,
        _ctx: &FlowContext,
        _params: &FlowActionParams,
    ) -> Result<FlowActionResult, HandlerError> {
        Err(wmp_core::error::RpcError::code(wmp_core::error::ERR_METHOD_NOT_FOUND).into())
    }

    async fn handle_progress(&self, _ctx: &FlowContext, _params: &FlowProgressParams) {}
    async fn handle_complete(&self, _ctx: &FlowContext, _params: &FlowCompleteParams) {}
    async fn handle_error(&self, _ctx: &FlowContext, _params: &FlowErrorParams) {}

    async fn handle_cancel(
        &self,
        _ctx: &FlowContext,
        _params: &FlowCancelParams,
    ) -> Result<bool, HandlerError> {
        Ok(true)
    }
}
