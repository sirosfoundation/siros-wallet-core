//! The engine's OpenID4VP flow over the presentation core (design §10.4): the core's host
//! modules the engine implements.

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

mod decryption;
mod fault;
mod haip;

pub use decryption::EngineRequestDecryption;
pub use haip::EngineHaip;
