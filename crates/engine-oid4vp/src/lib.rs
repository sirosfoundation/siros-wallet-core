//! The engine's OpenID4VP flow over the presentation core (design §10.4).
//!
//! The engine performs the core's effects: HTTP, the trust service's evaluations, the wallet
//! host's asks. siros-openid4vp and its plug-ins hold every OpenID4VP rule. A dispatcher picks
//! each flow's path:
//! - the core path, for a host that answers the core's asks (`Host::request_wallet` and the
//!   others of engine-ports);
//! - `main`'s path for every other host, and for a request the core refuses under a rule of the
//!   width list ([`WidthRule`]).
//!
//! Every reply of the core path waits for an End-User act (issue #336; §15.4.1).

#![deny(missing_docs)]
#![deny(unsafe_code)]
// Nothing panics outside the tests. scripts/check_panic_sites.py refuses an
// allow of these lints there and finds the panics they cannot see.
#![cfg_attr(
    not(test),
    deny(
        clippy::panic,
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::unreachable,
        clippy::todo,
        clippy::unimplemented,
        clippy::indexing_slicing,
        clippy::disallowed_methods
    )
)]

siros_explain::scope!("engine_oid4vp");

mod arrive;
mod cwt;
mod decryption;
mod dispatch;
mod fault;
mod flow;
mod haip;
mod hold;
mod holder;
mod host;
mod owf;
mod registry;
mod replay;
mod trust;
mod ts12;
mod wallet;
mod width;

pub use arrive::StartError;
pub use decryption::EngineRequestDecryption;
pub use dispatch::Oid4vpFlow;
pub use flow::Restart;
pub use haip::EngineHaip;
pub use registry::BuildError;
pub use trust::{PdpTrust, TrustAnswer, TrustService};
pub use wallet::WalletError;
pub use width::WidthRule;
