//! The engine's OpenID4VP flow over the presentation core (design §10.4).
//!
//! `siros-openid4vp` and its plug-ins own the protocol decisions. The engine executes
//! their HTTP, trust and wallet operations. A host that lacks a required callback
//! receives a local error. Every reply to the verifier waits for an End-User act
//! (OpenID4VP 1.0 §15.4.1, issue #336).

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
mod host;
mod owf;
mod registry;
mod trust;
mod wallet;

pub use arrive::StartError;
pub use decryption::EngineRequestDecryption;
pub use dispatch::Oid4vpFlow;
pub use haip::EngineHaip;
pub use host::EngineHost;
pub use registry::BuildError;
pub use siros_zkp_catalogues::plugin::ZkpReq;
pub use trust::{PdpTrust, TrustAnswer, TrustService};
pub use wallet::WalletError;
