//! The no-authorization-server development mode's remaining constraints
//! (wmp-core §8.2.1, PR #99): the mode accepts an unverified bearer string
//! as the subject ONLY while every one of its constraints holds — it is
//! development ONLY, and a deployment in this mode does not claim
//! conformance.
//!
//! The mode itself (the raw-bearer acceptance, the explicit off-by-default
//! configuration) is the token validator's
//! ([`crate::token::TokenValidator`]); this module carries the rest:
//!
//! - the warning it logs when it starts, and **per session it creates**
//!   (§8.2.1: "warns at start and per session");
//! - the gate that refuses the `mls` and `mls-optional` security modes
//!   and the `evidence` and `sign`/`signing` capabilities — never "with
//!   `mls` or `mls-optional`, evidence or signing", the capabilities whose
//!   guarantees rest on authentication;
//! - the mode is never advertised in the well-known configuration (the
//!   deployment's own document; this engine's well-known names its real
//!   capabilities and security modes, and says nothing of the mode).

use std::sync::Arc;

use wmp_core::context::RequestContext;
use wmp_core::error::RpcError;
use wmp_core::handler::HandlerError;
use wmp_core::methods::{SessionCloseParams, SessionCreateParams};
use wmp_core::profile::PeerContext;
use wmp_core::session::Session;

/// The warning a dev-mode deployment logs — at start, and per session
/// (wmp-core §8.2.1). It names the mode's exact shape: what is accepted,
/// what the deployment does not claim, and where it must not be reachable.
pub const DEV_MODE_BANNER: &str = "WMP development mode: an unverified bearer string is \
     accepted as the subject; this deployment does not claim conformance and must not be \
     reachable in production";

/// Logs the mode's start warning (wmp-core §8.2.1). The token validator's
/// raw-bearer acceptance is the opt-in ([`crate::config::Config`]'s
/// `dev_no_as_trust_raw_bearer`, default off); this is what a deployment
/// that turned it on hears at its start.
pub fn warn_start() {
    eprintln!("engine-server: {DEV_MODE_BANNER}");
}

/// The capabilities whose guarantees rest on authentication (wmp-core
/// §8.2.1): the development mode never serves them — `evidence` and the
/// signing forms (`sign`, `signing`).
const FORBIDDEN_CAPABILITIES: [&str; 3] = ["evidence", "sign", "signing"];

/// The development mode's session gate (wmp-core §8.2.1), as a profile:
/// a create of the `mls` or `mls-optional` security mode is refused, and
/// so is one that negotiates a capability whose guarantees rest on
/// authentication; every session it admits is warned about in the log.
/// Register it on every peer that serves sessions of a dev-mode
/// deployment.
#[derive(Debug, Default)]
pub struct DevModeGate;

impl wmp_core::profile::Profile for DevModeGate {
    fn name(&self) -> String {
        "dev-mode".to_owned()
    }

    fn capabilities(&self) -> Vec<String> {
        Vec::new()
    }

    fn init(&self, _ctx: Arc<dyn PeerContext>) -> Result<(), HandlerError> {
        Ok(())
    }

    fn has_session_hooks(&self) -> bool {
        true
    }

    fn on_session_create(
        &self,
        _ctx: &RequestContext,
        session: &mut Session,
        _params: &SessionCreateParams,
    ) -> Result<(), HandlerError> {
        // §8.2.1: never with the mls or mls-optional security mode.
        if session.security.mode.starts_with("mls") {
            return Err(RpcError::new(
                wmp_core::error::ERR_NOT_AUTHORIZED,
                Some(serde_json::json!({
                    "reason": "the development mode never serves mls sessions",
                })),
            )
            .into());
        }
        // §8.2.1: never with a capability whose guarantees rest on
        // authentication — evidence, or signing.
        for name in session.capabilities.0.keys() {
            if FORBIDDEN_CAPABILITIES.contains(&name.as_str()) {
                return Err(RpcError::new(
                    wmp_core::error::ERR_NOT_AUTHORIZED,
                    Some(serde_json::json!({
                        "reason":
                            "the development mode never serves capabilities that rest on authentication",
                    })),
                )
                .into());
            }
        }
        // The per-session warning (§8.2.1).
        eprintln!("engine-server: {DEV_MODE_BANNER} (session {})", session.id);
        Ok(())
    }

    fn on_session_close(
        &self,
        _ctx: &RequestContext,
        _session: &Session,
        _params: &SessionCloseParams,
    ) {
    }
}
