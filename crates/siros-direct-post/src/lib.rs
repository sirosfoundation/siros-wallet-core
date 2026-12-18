//! Plain `direct_post` (OpenID4VP 1.0 §8.2) as a response mode plug-in of the SIROS wallet core.
//! The wallet POSTs the Authorization Response in the clear, as a form, to the `response_uri`.
//! A build registers [`DirectPost`] with `mode` and `error_mode`, in place of the core's
//! `modes::DirectPost`. The core's type carries errors alone (design reading 24).
//!
//! ```
//! use siros_direct_post::DirectPost;
//! use siros_openid4vp::plugins::Registry;
//! use siros_openid4vp::routing::VpToken;
//! use siros_testkit::TestHost;
//!
//! let mut builder = Registry::<TestHost>::builder();
//! builder.response_type(VpToken);
//! builder.mode(DirectPost);
//! builder.error_mode(DirectPost);
//! assert!(builder.build().is_ok());
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs, unused_must_use, unused_results)]
#![deny(
    clippy::let_underscore_must_use,
    clippy::let_underscore_untyped,
    clippy::disallowed_types
)]
#![deny(
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::unreachable,
    clippy::todo,
    clippy::unimplemented,
    clippy::indexing_slicing,
    clippy::disallowed_methods
)]

use std::error::Error;

use siros_explain::Explain;
use siros_openid4vp::detail;
use siros_openid4vp::json::Node;
use siros_openid4vp::modes::ErrorForm;
use siros_openid4vp::plugins::{Detail, Fault};
use siros_openid4vp::refusal::Refusal;
use siros_openid4vp::request::{Agreements, Request};
use siros_openid4vp::resolve::{
    AnswerContent, AuthorizationResponse, Body, ErrorContent, ModeRoute, PostBody,
};
use siros_openid4vp::routing::{
    ChannelKind, Encrypting, ErrorModeHost, Mode, ModeHost, ModeName, VerifierMetadata,
};
use siros_openid4vp::uri::FormBody;
use siros_openid4vp::wallet_metadata::{MetadataMember, ParameterName};

siros_explain::scope!("direct_post");

/// `direct_post` (§8.2): its answers and its errors in the clear, each a form POSTed to the
/// authenticated `response_uri`.
#[derive(Debug, Clone, Copy, Default)]
pub struct DirectPost;

/// The mode could not write a body the core handed it.
#[derive(Debug, thiserror::Error, Explain)]
#[error("{detail}")]
#[explain(id = "fault")]
struct DirectPostFault {
    #[explain(skip)]
    detail: Detail,
    #[source]
    cause: Option<Box<dyn Error + Send + Sync>>,
}

/// The mode's fault, its log line written by `detail`.
fn fault(detail: Detail) -> Fault {
    Fault::new(DirectPostFault {
        detail,
        cause: None,
    })
}

/// The mode's fault caused by an error, its log line written by `detail`.
fn caused(detail: Detail, cause: impl Error + Send + Sync + 'static) -> Fault {
    Fault::new(DirectPostFault {
        detail,
        cause: Some(Box::new(cause)),
    })
}

/// §8.2's form of the Authorization Response, in this order: `vp_token`, `state` when the request
/// has one, then each registered response parameter's member. `vp_token` is its JSON text (§8.1:
/// "a JSON-encoded object"). A member's string value is its text, and any other value its JSON
/// text.
fn answer_form(response: &AuthorizationResponse<'_>) -> Result<PostBody, Fault> {
    let mut members: Vec<(&str, String)> = vec![("vp_token", response.vp_token().json())];
    if let Some(state) = response.state() {
        members.push(("state", state.as_str().to_owned()));
    }
    for member in response.members() {
        let value = match member.value() {
            Node::String(text) => text.to_string(),
            other => other.json_compact().to_string(),
        };
        members.push((member.name().as_str(), value));
    }
    FormBody::of(&members)
        .map(PostBody::form)
        .map_err(|e| caused(detail!("direct_post's answer form"), e))
}

impl Mode for DirectPost {
    fn name(&self) -> ModeName {
        siros_syntax::checked!(ModeName, "direct_post")
    }

    fn channel(&self) -> ChannelKind {
        ChannelKind::Uri
    }

    /// None: §8.2 sets no request rule beyond the `response_uri`, which the core reads (P5, A12,
    /// A13).
    fn rules(&self, _: &Request<'_>, _metadata: &VerifierMetadata<'_>) -> Vec<Refusal> {
        Vec::new()
    }

    fn metadata_names(&self) -> &'static [ParameterName] {
        &[]
    }
}

/// Needs no module: the route stays in the clear.
impl<H> ModeHost<H> for DirectPost {
    fn encryption<'k>(
        &self,
        _metadata: &'k VerifierMetadata<'k>,
        _sealer: &Agreements,
        _host: &H,
    ) -> Result<Encrypting<'k>, Refusal> {
        Ok(Encrypting::Plain)
    }

    /// None: §5.10 names no `wallet_metadata` member for a mode in the clear.
    fn wallet_metadata(
        &self,
        _sealer: &Agreements,
        _host: &H,
    ) -> Result<Vec<MetadataMember>, Fault> {
        Ok(Vec::new())
    }

    /// §8.2's form. A sealed answer is a `Fault`: a route in the clear holds no key.
    fn answer(
        &self,
        _route: &ModeRoute<'_>,
        content: &AnswerContent<'_>,
        _host: &H,
    ) -> Result<Body, Fault> {
        match content {
            AnswerContent::Clear(response) => answer_form(response).map(Body::Post),
            AnswerContent::Sealed(_) => Err(fault(detail!("direct_post's route is in the clear"))),
        }
    }
}

/// §8.2's plain error form, the core's `ErrorForm`. A sealed error is a `Fault`: a route in the
/// clear holds no key.
impl<H> ErrorModeHost<H> for DirectPost {
    fn error(
        &self,
        _route: &ModeRoute<'_>,
        content: &ErrorContent<'_>,
        _host: &H,
    ) -> Result<PostBody, Fault> {
        match content {
            ErrorContent::Clear(error) => FormBody::of(&ErrorForm::of(error))
                .map(PostBody::form)
                .map_err(|e| caused(detail!("direct_post's error form"), e)),
            ErrorContent::Sealed(_) => Err(fault(detail!("direct_post's route is in the clear"))),
        }
    }
}
