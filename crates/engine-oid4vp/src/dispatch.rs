//! The dispatcher (design §10.4): which path runs a flow.
//!
//! 1. A host that answers no `request_wallet` takes `main`'s path, and so does a flow without a
//!    trust service: the server, an SDK or a page that has not adopted the core's asks.
//! 2. Otherwise the core path runs. A refusal under a rule of the width list, or an ask of the
//!    core path before the consent that the host does not answer, restarts the flow on `main`'s
//!    path before any reply left. So does a request with a `zkp_req` query on a host that does
//!    not prove (`Host::proves`), once phase 1's request rules accept it and before any End-User
//!    ask: such a host presents zkp_req on `main`'s path. So does a start in `main`'s parameter
//!    form without a `request_uri` and a `client_id`, before the core path reads it. After the
//!    consent, an unanswered ask ends the flow with an error.
//! 3. Every other refusal is final, and its reply waits for the End-User.
//!
//! This file alone names `main`'s path, `engine_oid4vp_legacy`.

use std::sync::Arc;

use engine_core::runtime::{FlowContext, FlowHandler};
use engine_ports::{HostError, WalletParams};
use serde_json::json;
use siros_openid4vp::recourse::DcApiErrors;
use wmp_core::handler::HandlerError;
use wmp_core::methods::{
    FlowActionParams, FlowActionResult, FlowCancelParams, FlowCompleteParams, FlowErrorParams,
    FlowProgressParams, FlowStartParams, FlowStartResult,
};

use crate::flow::{self, Ended, Restart, Setup};
use crate::replay::Replaying;
use crate::trust::TrustService;
use crate::wallet::WalletData;

/// Whether `main`'s path verifies a Request Object signed under `alg`: the width list's A7 reads
/// it (engine-oid4vp-legacy's `REQUEST_OBJECT_ALGORITHMS`).
pub(crate) fn main_verifies(alg: &str) -> bool {
    engine_oid4vp_legacy::request::verifies(alg)
}

/// The engine's OpenID4VP flow: the dispatcher between the core path and `main`'s.
pub struct Oid4vpFlow {
    trust: Option<Arc<dyn TrustService>>,
    legacy: Arc<dyn FlowHandler>,
    dc_api_errors: DcApiErrors,
}

impl Oid4vpFlow {
    /// The flow whose core path asks `trust`; `None` runs every flow on `main`'s path. Over the
    /// DC API an error goes back as A.4's `{"error"}`, as `main` answers one (§15.9.2).
    #[must_use]
    pub fn new(trust: Option<Arc<dyn TrustService>>) -> Self {
        Self {
            trust,
            legacy: Arc::new(engine_oid4vp_legacy::Oid4vpFlow),
            dc_api_errors: DcApiErrors::Respond,
        }
    }

    /// The flow with `legacy` as `main`'s path.
    #[must_use]
    pub fn with_legacy(self, legacy: Arc<dyn FlowHandler>) -> Self {
        Self { legacy, ..self }
    }

    /// The flow with `policy` for an error over the DC API (§15.9.2; decision 1).
    #[must_use]
    pub fn with_dc_api_errors(self, policy: DcApiErrors) -> Self {
        Self {
            dc_api_errors: policy,
            ..self
        }
    }

    /// `main`'s path over the flow's context, the core path's fetches replayed.
    async fn restart(
        &self,
        ctx: &FlowContext,
        params: &FlowStartParams,
        why: Restart,
        fetched: Vec<crate::replay::Fetched>,
    ) -> Result<FlowStartResult, HandlerError> {
        let reason = match why {
            Restart::Width(rule) => rule.name(),
            Restart::HostPort(ask) => ask,
            Restart::Parameters => "parameters",
        };
        ctx.progress("legacy_path", &json!({ "reason": reason }))
            .await?;
        let mut ports = ctx.ports.as_ref().clone();
        ports.http = Arc::new(Replaying::new(Arc::clone(&ports.http), fetched));
        let replayed = FlowContext {
            flow_id: ctx.flow_id.clone(),
            flow_type: ctx.flow_type.clone(),
            session: ctx.session.clone(),
            ports: Arc::new(ports),
            peer: Arc::clone(&ctx.peer),
            request_context: ctx.request_context.clone(),
        };
        self.legacy.start_flow(&replayed, params).await
    }
}

#[async_trait::async_trait]
impl FlowHandler for Oid4vpFlow {
    fn flow_types(&self) -> Vec<String> {
        vec!["oid4vp".to_owned()]
    }

    fn required_capability(&self, flow_type: &str) -> String {
        self.legacy.required_capability(flow_type)
    }

    async fn start_flow(
        &self,
        ctx: &FlowContext,
        params: &FlowStartParams,
    ) -> Result<FlowStartResult, HandlerError> {
        let Some(trust) = &self.trust else {
            return self.legacy.start_flow(ctx, params).await;
        };
        let answer = ctx
            .host()
            .request_wallet(WalletParams {
                flow_id: params.flow_id.clone(),
            })
            .await;
        let wallet = match answer {
            Ok(answer) => WalletData::of(answer, crate::flow::now(ctx)?).map_err(|error| {
                HandlerError::Rpc(wmp_core::error::RpcError::new(
                    wmp_core::error::ERR_FLOW_ERROR,
                    Some(json!({ "reason": error.to_string() })),
                ))
            })?,
            Err(HostError::Unsupported) => return self.legacy.start_flow(ctx, params).await,
            Err(other) => {
                return Err(HandlerError::Rpc(wmp_core::error::RpcError::new(
                    wmp_core::error::ERR_FLOW_ERROR,
                    Some(json!({ "reason": other.to_string() })),
                )))
            }
        };
        let setup = Setup {
            trust: trust.as_ref(),
            dc_api_errors: self.dc_api_errors,
        };
        match flow::run(ctx, params, &setup, wallet).await? {
            Ended::Done(result) => Ok(*result),
            Ended::Restart { why, fetched } => self.restart(ctx, params, why, fetched).await,
        }
    }

    async fn handle_action(
        &self,
        ctx: &FlowContext,
        params: &FlowActionParams,
    ) -> Result<FlowActionResult, HandlerError> {
        self.legacy.handle_action(ctx, params).await
    }

    async fn handle_progress(&self, ctx: &FlowContext, params: &FlowProgressParams) {
        self.legacy.handle_progress(ctx, params).await;
    }

    async fn handle_complete(&self, ctx: &FlowContext, params: &FlowCompleteParams) {
        self.legacy.handle_complete(ctx, params).await;
    }

    async fn handle_error(&self, ctx: &FlowContext, params: &FlowErrorParams) {
        self.legacy.handle_error(ctx, params).await;
    }

    async fn handle_cancel(
        &self,
        ctx: &FlowContext,
        params: &FlowCancelParams,
    ) -> Result<bool, HandlerError> {
        self.legacy.handle_cancel(ctx, params).await
    }
}
