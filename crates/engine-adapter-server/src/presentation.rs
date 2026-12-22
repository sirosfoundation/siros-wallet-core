//! WMP OpenID4x §§3.2–3.3. The wallet owns credential selection and
//! presentation. This adapter transports only request data, the wallet's
//! decisions about the verifier's query ids, and the final signed answer.

use std::sync::{Arc, Weak};

use engine_core::runtime::{FlowContext, FlowHandler, FlowRuntime};
use engine_oid4vp::{RemoteAnswer, RemoteRequest, RemoteWallet};
use serde_json::{json, value::RawValue};
use tokio::sync::oneshot;
use wmp_core::error::{RpcError, ERR_FLOW_ERROR, ERR_INVALID_PARAMS};
use wmp_core::handler::HandlerError;
use wmp_core::methods::*;

use crate::host_bridge::{ask, FlowSessions, HostBridgeError, WmpHostBridge};

/// WMP Core §6.2 scopes the parent's id to its session.
type Key = (String, String);

fn key(ctx: &FlowContext) -> Key {
    (ctx.session_id().to_owned(), ctx.flow_id.clone())
}

fn failed() -> HandlerError {
    RpcError::code(ERR_FLOW_ERROR).into()
}

pub(crate) struct Live {
    stop: oneshot::Sender<()>,
    /// Installed immediately before awaiting_consent and taken once.
    consent: Option<oneshot::Sender<Attempt>>,
}

struct Attempt {
    /// Raw action parameters are consumed by the task borrowing the request.
    params: Option<Box<RawValue>>,
    /// The authenticated request is borrowed by the waiting task. It
    /// checks membership before the action receives its correlated reply.
    accepted: oneshot::Sender<bool>,
}

#[derive(Clone)]
pub(crate) struct Presentation {
    bridge: Arc<WmpHostBridge>,
    runtime: Weak<FlowRuntime>,
    sessions: Arc<FlowSessions>,
}

impl Presentation {
    pub(crate) fn new(
        bridge: Arc<WmpHostBridge>,
        runtime: Weak<FlowRuntime>,
        sessions: Arc<FlowSessions>,
    ) -> Self {
        Self {
            bridge,
            runtime,
            sessions,
        }
    }

    fn cancel(&self, ctx: &FlowContext) -> bool {
        self.sessions
            .presentations
            .lock()
            .remove(&key(ctx))
            .is_some_and(|live| live.stop.send(()).is_ok())
    }

    async fn run(self, ctx: FlowContext, params: FlowStartParams, stop: oneshot::Receiver<()>) {
        // A caller-specified parent deadline is independent of the
        // per-prompt timeouts. Dropping the orchestration also cancels
        // a pending child ask (WMP Core §6.2).
        let expiry = async {
            match params.timeout {
                Some(seconds) if seconds > 0 => {
                    tokio::time::sleep(std::time::Duration::from_secs(seconds.unsigned_abs()))
                        .await;
                }
                Some(_) => {}
                None => std::future::pending().await,
            }
        };
        let delivery = tokio::select! {
            biased;
            _ = stop => Ok(()),
            _ = expiry => ctx.error_with_data(
                i64::from(ERR_FLOW_ERROR), "Presentation timed out",
                serde_json::value::to_raw_value(&json!({"reason":"timeout"})).ok(),
            ),
            outcome = engine_oid4vp::orchestrate(&ctx, &params, &self) => match outcome {
                Ok(()) => Ok(()),
                Err(_) => ctx.error(i64::from(ERR_FLOW_ERROR), "Presentation failed").await,
            }
        };
        if delivery.is_err() {
            eprintln!("engine-server: the presentation failure could not be sent");
        }
        self.sessions.presentations.lock().remove(&key(&ctx));
        if let Some(runtime) = self.runtime.upgrade() {
            runtime.finish(&ctx).await;
        }
        if self
            .sessions
            .forget_in(&ctx.flow_id, ctx.session_id())
            .is_err()
        {
            eprintln!("engine-server: a presentation session note could not be released");
        }
    }
}

#[async_trait::async_trait]
impl FlowHandler for Presentation {
    fn flow_types(&self) -> Vec<String> {
        vec!["oid4vp".to_owned()]
    }

    fn required_capability(&self, _flow_type: &str) -> String {
        "oid4vp".to_owned()
    }

    async fn start_flow(
        &self,
        ctx: &FlowContext,
        params: &FlowStartParams,
    ) -> Result<FlowStartResult, HandlerError> {
        if ctx.session_id().is_empty() || ctx.session_id() != params.wmp.session_id {
            return Err(failed());
        }
        let (stop, stopped) = oneshot::channel();
        {
            let mut active = self.sessions.presentations.lock();
            let std::collections::hash_map::Entry::Vacant(slot) = active.entry(key(ctx)) else {
                return Err(RpcError::flow_id_in_use().into());
            };
            slot.insert(Live {
                stop,
                consent: None,
            });
        }
        // The socket must remain free to answer the match and sign
        // notifications and to send select_credentials on this parent.
        tokio::spawn(self.clone().run(ctx.clone(), params.clone(), stopped));
        Ok(FlowStartResult {
            wmp: ctx.metadata(),
            flow_id: params.flow_id.clone(),
            flow_type: params.flow_type.clone(),
        })
    }

    async fn handle_action(
        &self,
        ctx: &FlowContext,
        params: &FlowActionParams,
    ) -> Result<FlowActionResult, HandlerError> {
        if ctx.session_id() != params.wmp.session_id {
            return Err(failed());
        }
        let status = if params.action == "cancel" {
            if !self.cancel(ctx) {
                return Err(failed());
            }
            "cancelled"
        } else if params.action == "select_credentials" {
            let pending = self
                .sessions
                .presentations
                .lock()
                .get_mut(&key(ctx))
                .and_then(|flow| flow.consent.take())
                .ok_or_else(failed)?;
            let (accepted, answer) = oneshot::channel();
            pending
                .send(Attempt {
                    params: params.params.clone(),
                    accepted,
                })
                .map_err(|_| failed())?;
            if !answer.await.map_err(|_| failed())? {
                // A separate terminal notification accompanies this RPC
                // error. Neither echoes any input (OpenID4x §3.2.3.1).
                return Err(RpcError::code(ERR_INVALID_PARAMS).into());
            }
            "in_progress"
        } else {
            // An unknown action consumes no pending decision (§6.2.1).
            return Err(RpcError::new(
                ERR_FLOW_ERROR,
                Some(json!({
                    "reason": "invalid_action", "retryable": true
                })),
            )
            .into());
        };
        Ok(FlowActionResult {
            wmp: ctx.metadata(),
            flow_id: params.flow_id.clone(),
            action: params.action.clone(),
            status: status.to_owned(),
        })
    }

    async fn handle_cancel(
        &self,
        ctx: &FlowContext,
        params: &FlowCancelParams,
    ) -> Result<bool, HandlerError> {
        Ok(ctx.session_id() == params.wmp.session_id && self.cancel(ctx))
    }

    async fn handle_complete(&self, ctx: &FlowContext, _: &FlowCompleteParams) {
        self.cancel(ctx);
    }
    async fn handle_error(&self, ctx: &FlowContext, _: &FlowErrorParams) {
        self.cancel(ctx);
    }
    async fn handle_progress(&self, _: &FlowContext, _: &FlowProgressParams) {}
}

#[async_trait::async_trait]
impl RemoteWallet for Presentation {
    async fn present<'a>(
        &self,
        ctx: &FlowContext,
        request: RemoteRequest<'a>,
    ) -> Result<RemoteAnswer<'a>, HandlerError> {
        ctx.progress("matching_credentials", &json!({})).await?;
        let matched = self
            .bridge
            .request(
                &ctx.request_context,
                &ctx.flow_id,
                ctx.session_id(),
                "match",
                request.match_params(),
                ask::MATCH,
            )
            .await;
        let prompt = match matched {
            Ok(raw) => match request.matched(&raw) {
                Ok(prompt) => prompt,
                Err(outcome) => return Ok(outcome),
            },
            Err(HostBridgeError::Rejected) => return Ok(RemoteAnswer::Declined),
            Err(_) => return Err(failed()),
        };

        let (choose, decision) = oneshot::channel();
        self.sessions
            .presentations
            .lock()
            .get_mut(&key(ctx))
            .ok_or_else(failed)?
            .consent = Some(choose);
        ctx.progress("awaiting_consent", &prompt.consent_params())
            .await?;
        let attempt = tokio::time::timeout(ask::CONSENT, decision)
            .await
            .map_err(|_| failed())?
            .map_err(|_| failed())?;
        let selection = prompt.decide(attempt.params.as_deref());
        attempt
            .accepted
            .send(!matches!(selection, Err(RemoteAnswer::Invalid)))
            .map_err(|_| failed())?;
        let approval = match selection {
            Ok(approval) => approval,
            Err(outcome) => return Ok(outcome),
        };

        // OpenID4x §3.2.5. The wallet looks up its own selection by
        // parent_flow_id. No part of the selection goes in this request.
        ctx.progress("generating_presentation", &json!({})).await?;
        let signed = self
            .bridge
            .request(
                &ctx.request_context,
                &ctx.flow_id,
                ctx.session_id(),
                "sign",
                approval.sign_params(),
                ask::PRESENTATION,
            )
            .await;
        match signed {
            Ok(raw) => Ok(approval.signed(&raw)),
            Err(HostBridgeError::Rejected) => Ok(RemoteAnswer::Declined),
            Err(_) => Err(failed()),
        }
    }
}
