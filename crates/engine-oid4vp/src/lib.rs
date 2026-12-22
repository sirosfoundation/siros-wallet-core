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

#[cfg(feature = "present")]
mod arrive;
#[cfg(feature = "present")]
mod cwt;
#[cfg(feature = "present")]
mod decryption;
#[cfg(feature = "present")]
mod dispatch;
#[cfg(feature = "present")]
mod fault;
#[cfg(feature = "present")]
mod flow;
#[cfg(feature = "present")]
mod haip;
#[cfg(feature = "present")]
mod hold;
#[cfg(feature = "present")]
mod host;
#[cfg(feature = "present")]
pub mod issuance;
#[cfg(feature = "present")]
pub mod local;
pub mod matcher;
mod owf;
mod registry;
#[cfg(feature = "present")]
pub mod status;
#[cfg(feature = "present")]
mod trust;
mod wallet;

#[cfg(feature = "present")]
pub use arrive::{LocalPresentation, PickerSelection, StartError};
#[cfg(feature = "present")]
pub use decryption::EngineRequestDecryption;
#[cfg(feature = "present")]
pub use dispatch::Oid4vpFlow;
#[cfg(feature = "present")]
pub use flow::factor;
#[cfg(feature = "wmp")]
pub use flow::projection::PresentationExtension;
#[cfg(feature = "wmp")]
pub use flow::remote::{
    orchestrate, RemoteAnswer, RemoteApproval, RemoteConsent, RemotePost, RemoteRequest,
    RemoteWallet,
};
#[cfg(feature = "present")]
pub use haip::EngineHaip;
pub use registry::BuildError;
#[cfg(feature = "present")]
pub use trust::{PdpTrust, TrustAnswer, TrustService};
pub use wallet::WalletError;
