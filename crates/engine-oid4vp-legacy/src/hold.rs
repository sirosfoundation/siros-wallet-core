//! The hold point (issue #336): an error the flow found before any End-User interaction waits for
//! the End-User's act, when the host answers the act port (OpenID4VP 1.0 §15.4.1). A host that
//! answers no act port gets `main`'s behaviour: the error leaves at once.

use engine_core::runtime::FlowContext;
use engine_ports::{Act, ActParams, ActResult, HostError, Recipient};

/// Why the hold point ends the flow with an error.
#[derive(Debug, thiserror::Error)]
pub(crate) enum HoldError {
    /// The endpoint names no host the End-User can be told of (OpenID4VP 1.0 §15.4.1).
    #[error("the endpoint {endpoint:?} names no host")]
    NoHost {
        /// The endpoint as the request names it.
        endpoint: String,
    },
    /// The host failed the act ask.
    #[error(transparent)]
    Host(#[from] HostError),
}

/// Where a held error goes: the Digital Credentials API page, or the request's endpoint.
pub(crate) enum Target<'a> {
    /// The Digital Credentials API page.
    DcApi,
    /// The `response_uri`, else the `redirect_uri`.
    Endpoint {
        /// The `response_uri`, empty when the request names none.
        response_uri: &'a str,
        /// The `redirect_uri`, empty when the request names none.
        redirect_uri: &'a str,
    },
}

impl<'a> Target<'a> {
    /// The Digital Credentials API page when `dc_api`, else the endpoint.
    pub(crate) const fn of(dc_api: bool, response_uri: &'a str, redirect_uri: &'a str) -> Self {
        if dc_api {
            Self::DcApi
        } else {
            Self::Endpoint {
                response_uri,
                redirect_uri,
            }
        }
    }
}

/// What the End-User's act makes of a held error.
pub(crate) enum Held {
    /// The error goes to the Verifier: the End-User chose "return", or the host answers no act
    /// port.
    Send,
    /// The End-User dismissed or declined the error, and nothing goes to the Verifier.
    Dismissed,
}

/// Asks the End-User to act on `error` before it goes to `target`.
///
/// The recipient is the Digital Credentials API page, or the endpoint's host. The host is a
/// `Verifier` when the trust evaluation vouched for the request, else `Unverified`.
///
/// # Errors
///
/// [`HoldError`]: the endpoint has no readable host, or the host failed the act ask (`Cannot`).
pub(crate) async fn act(
    ctx: &FlowContext,
    target: Target<'_>,
    trusted: bool,
    error: &str,
) -> Result<Held, HoldError> {
    let recipient = match target {
        Target::DcApi => Recipient::DcApi,
        Target::Endpoint {
            response_uri,
            redirect_uri,
        } => {
            let endpoint = if response_uri.is_empty() {
                redirect_uri
            } else {
                response_uri
            };
            let Some(host) = fluent_uri::Uri::parse(endpoint)
                .ok()
                .and_then(|uri| uri.authority().map(|authority| authority.host().to_owned()))
                .filter(|host| !host.is_empty())
            else {
                return Err(HoldError::NoHost {
                    endpoint: endpoint.to_owned(),
                });
            };
            if trusted {
                Recipient::Verifier { host }
            } else {
                Recipient::Unverified { host }
            }
        }
    };
    let answer = ctx
        .host()
        .request_act(ActParams {
            flow_id: ctx.flow_id.clone(),
            error: error.to_owned(),
            recipient,
        })
        .await;
    match answer {
        Ok(ActResult { act: Act::Return }) | Err(HostError::Unsupported) => Ok(Held::Send),
        Ok(ActResult { act: Act::Dismiss }) | Err(HostError::Declined) => Ok(Held::Dismissed),
        Err(cannot @ HostError::Cannot(_)) => Err(cannot.into()),
    }
}
