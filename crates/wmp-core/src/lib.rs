//! The Wallet Messaging Protocol in Rust: messages, session state, peer,
//! flows, validators and error codes.
//!
//! This crate mirrors [go-wmp](https://github.com/sirosfoundation/go-wmp) at
//! v0.13.0 against the [wmp specification](https://github.com/sirosfoundation/wmp)
//! and its vectors. The vectors are the referee: `tests/conformance.rs` runs
//! `wmp/vectors/*.json` against this crate, and the port is complete when it
//! runs them all.
//!
//! The crate is sans-network: a [`transport::Transport`] trait is defined for
//! adapters to implement, and no module here opens a socket, reads a clock or
//! samples randomness itself — entropy and time are arguments. See
//! `docs/wmp-core-port.md` in the repository for the module map and the
//! staging plan.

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

pub mod anchor;
pub mod authzen;
#[cfg(feature = "binding")]
pub mod binding;
pub mod channel_transport;
pub mod context;
pub mod discovery;
pub mod error;
pub mod evidence;
pub mod flowcontext;
pub mod handler;
pub mod invitation;
pub mod invitation_gate;
pub mod jsonrpc;
pub mod methods;
pub mod mls;
pub mod peer;
mod persistence;
pub mod principal;
pub mod principal_gate;
pub mod profile;
pub mod proof;
pub mod registry;
pub mod resolve;
pub mod session;
pub mod sessionservice;
pub mod subflow;
pub mod token;
pub mod transport;
pub mod types;
pub mod version;
