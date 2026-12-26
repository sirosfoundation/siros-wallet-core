//! WMP flow entry point for the presentation core (design §10.4). Acquire the trust
//! service and wallet snapshot before the first network effect. A missing host capability
//! ends this invocation with a local flow error.

use std::sync::Arc;

use engine_core::runtime::{FlowContext, FlowHandler};
use siros_openid4vp::recourse::DcApiErrors;
use wmp_core::handler::HandlerError;
use wmp_core::methods::{
    FlowActionParams, FlowActionResult, FlowCancelParams, FlowCompleteParams, FlowErrorParams,
    FlowProgressParams, FlowStartParams, FlowStartResult,
};

use crate::arrive::LocalPresentation;
use crate::flow::{self, flow_error, Setup};
use crate::trust::TrustService;

/// The engine's OpenID4VP flow. The presentation core decides each request once.
pub struct Oid4vpFlow {
    trust: Option<Arc<dyn TrustService>>,
    dc_api_errors: DcApiErrors,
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

    /// Present a trusted local request. Only the flow identity comes from `params`.
    ///
    /// # Errors
    ///
    /// The flow identity is inconsistent or the presentation cannot run locally.
    pub async fn present(
        &self,
        ctx: &FlowContext,
        params: &FlowStartParams,
        request: LocalPresentation,
    ) -> Result<FlowStartResult, HandlerError> {
        self.present_over(ctx, params, request, None).await
    }

    pub(crate) async fn present_over(
        &self,
        ctx: &FlowContext,
        params: &FlowStartParams,
        request: LocalPresentation,
        channel: Option<&dyn crate::local::PresentationChannel>,
    ) -> Result<FlowStartResult, HandlerError> {
        if ctx.flow_id != params.flow_id
            || ctx.flow_type != "oid4vp"
            || ctx.flow_type != params.flow_type
        {
            return Err(flow_error("mismatched presentation flow"));
        }
        let trust = self
            .trust
            .as_deref()
            .ok_or_else(|| flow_error("trust service unavailable"))?;
        let mut wallet = flow::read_wallet(ctx).await?;
        let setup = Setup {
            trust,
            dc_api_errors: self.dc_api_errors,
        };
        flow::run(
            ctx,
            params,
            &setup,
            flow::Wallet::Local(&mut wallet, &request, channel),
        )
        .await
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
        let request = LocalPresentation::standard(params).map_err(flow_error)?;
        self.present(ctx, params, request).await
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
