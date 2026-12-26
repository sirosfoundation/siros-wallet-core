//! Wallet end of one WMP presentation. The peer transports the original
//! request and the released response. Local policy still governs both.
use super::{
    complete, flow_error, projection, redirected, verifier_id, Delivered, EngineHost, Redirect,
};
use crate::arrive::Start;
use crate::hold::Released;
use crate::local::{PresentationChannel, Prompt};
use engine_core::{oid4vci::auth_params::same_origin, runtime::FlowContext};
use serde::Deserialize;
use serde_json::{json, Value};
use siros_openid4vp::{
    authenticate::{Authenticated, BoundEndpoint},
    plugins::Registry,
    recourse::Reply,
    request::Request,
    resolve::{Delivery, Prepared, Route},
    uri::ResponseUriAnswer,
};
use wmp_core::handler::HandlerError;
use wmp_core::methods::{FlowStartParams, FlowStartResult};

pub(super) fn request_object(prompt: &Prompt) -> Result<&str, HandlerError> {
    prompt
        .params
        .get(projection::CAPABILITY)
        .and_then(|e| e.get("request_object"))
        .and_then(Value::as_str)
        .filter(|text| !text.is_empty() && text.len() <= super::MAX_REQUEST_OBJECT)
        .ok_or_else(|| flow_error("missing or oversized WMP request object"))
}

/// Created only after authenticating the request against the original link
/// and checking that the peer is asking about that same request.
pub(super) struct Exchange<'a> {
    peer: &'a dyn PresentationChannel,
    prompt: &'a Prompt,
    signing: Value,
}

impl<'a> Exchange<'a> {
    pub(super) fn bind(
        peer: &'a dyn PresentationChannel,
        prompt: &'a Prompt,
        authenticated: &Authenticated<'_>,
        registry: &Registry<EngineHost>,
        host: &EngineHost,
        start: &Start,
    ) -> Result<Self, HandlerError> {
        let BoundEndpoint::ResponseUri { uri, .. } = authenticated.verifier().endpoint() else {
            return Err(flow_error("expected a response URI"));
        };
        if prompt.flow_id.is_empty()
            || prompt.session_id.is_empty()
            || prompt.trust.get("verifier_trust").and_then(Value::as_str) != Some("permit")
            || prompt.trust.get("verifier").and_then(Value::as_str)
                != Some(&verifier_id(authenticated.verifier().id()))
        {
            return Err(flow_error("missing WMP verifier permit"));
        }
        let route = Route::new(authenticated, registry, host).map_err(flow_error)?;
        let answer = route
            .answering()
            .ok_or_else(|| flow_error("no WMP answer route"))?;
        let request = Request::authenticated(authenticated).map_err(flow_error)?;
        let expected = projection::prompts(
            &prompt.flow_id,
            &request,
            uri.as_str(),
            &answer,
            start,
            true,
        )?;
        if prompt.params != expected.matching {
            return Err(flow_error("WMP match differs from authenticated request"));
        }
        Ok(Self {
            peer,
            prompt,
            signing: expected.signing,
        })
    }

    pub(super) async fn select(
        &self,
        prepared: &Prepared<'_, EngineHost>,
    ) -> Result<Submission<'a>, HandlerError> {
        let selections: Vec<_> = prepared
            .selected_queries()
            .map(|id| json!({"query_id":id}))
            .collect();
        let reply = self
            .peer
            .select(json!({"consent":true, "selections": selections}))
            .await
            .map_err(flow_error)?;
        if reply.session_id != self.prompt.session_id
            || reply.flow_id != self.prompt.flow_id
            || reply.trust != self.prompt.trust
            || reply.params != self.signing
        {
            return Err(flow_error("WMP sign prompt differs from approved request"));
        }
        Ok(Submission {
            peer: self.peer,
            encrypted: self.signing.get("response_encryption").is_some(),
        })
    }
}

/// Only a sign prompt checked against the reviewed request permits submission.
pub(super) struct Submission<'a> {
    peer: &'a dyn PresentationChannel,
    encrypted: bool,
}

impl Submission<'_> {
    pub(super) async fn submit(
        self,
        ctx: &FlowContext,
        released: Released,
        registry: &Registry<EngineHost>,
    ) -> Result<Delivered, HandlerError> {
        let Reply::Deliver(Delivery::Post {
            body, redirects, ..
        }) = released.into_reply()
        else {
            return Err(flow_error("expected a WMP form response"));
        };
        // OpenID4x §§3.2.5, 7.7. The orchestrator owns the outer state.
        // Never translate an encrypted answer back into a clear VP.
        let result = post_result(&body, self.encrypted)?;
        let receipt = self.peer.submit(result).await.map_err(flow_error)?;
        let Some(uri) = receipt.redirect_uri else {
            if receipt.response_code.is_some() {
                return Err(flow_error("response code without redirect"));
            }
            return Ok(Delivered::default());
        };
        let text = json!({"redirect_uri":uri}).to_string();
        let answer = ResponseUriAnswer::parse(&text, registry, &redirects).map_err(flow_error)?;
        let target = answer
            .redirect()
            .ok_or_else(|| flow_error("missing WMP redirect"))?;
        let code = target.response_code().map_err(flow_error)?;
        if code.as_ref().map(|value| value.as_str()) != receipt.response_code.as_deref() {
            return Err(flow_error("inconsistent response code"));
        }
        redirected(ctx, target, Redirect::Open).await
    }
}

fn post_result(
    body: &siros_openid4vp::resolve::PostBody,
    encrypted: bool,
) -> Result<Value, HandlerError> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Form {
        vp_token: Option<String>,
        response: Option<String>,
        #[serde(rename = "state")]
        _state: Option<String>,
    }
    if !body.media_type().is_form() {
        return Err(flow_error("unsupported WMP delivery"));
    }
    let form: Form = serde_urlencoded::from_bytes(body.bytes()).map_err(flow_error)?;
    match (encrypted, form.response, form.vp_token) {
        (true, Some(jwe), None) => Ok(json!({"response_jwe":jwe})),
        (false, None, Some(token)) => {
            let vp: Value = serde_json::from_str(&token).map_err(flow_error)?;
            Ok(json!({"vp_token":vp}))
        }
        _ => Err(flow_error("unexpected WMP response mode")),
    }
}

pub(super) async fn declined(
    ctx: &FlowContext,
    params: &FlowStartParams,
    peer: &dyn PresentationChannel,
    authenticated: &Authenticated<'_>,
    registry: &Registry<EngineHost>,
    mut completion: Value,
) -> Result<FlowStartResult, HandlerError> {
    // The WMP error carries only the verifier's optional §8.2 redirect. An invalid
    // answer cannot undo the refusal or send the user to an unrelated origin.
    let verifier = authenticated.verifier();
    let answer = peer.decline().await.map_err(flow_error)?.and_then(|uri| {
        let text = json!({"redirect_uri":uri}).to_string();
        ResponseUriAnswer::parse(&text, registry, verifier.redirects()).ok()
    });
    if let (BoundEndpoint::ResponseUri { uri, .. }, Some(target), Some(fields)) = (
        verifier.endpoint(),
        answer.as_ref().and_then(ResponseUriAnswer::redirect),
        completion.as_object_mut(),
    ) {
        if same_origin(uri.as_str(), target.as_str()) && target.response_code().is_ok() {
            let result = redirected(ctx, target, Redirect::Open).await?;
            fields.insert("redirect_uri".into(), json!(result.redirect_uri));
            fields.insert("response_code".into(), json!(result.response_code));
        }
    }
    complete(ctx, params, completion).await
}
