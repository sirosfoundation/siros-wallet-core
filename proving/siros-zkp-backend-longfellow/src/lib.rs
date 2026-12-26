//! Longfellow proof systems for nym_auth.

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

pub mod lfa2;
pub mod v07;
#[cfg(feature = "v2")]
pub mod v2;
pub mod witness;

// The v1 library exports its native C interface even on wasm32. Keep that
// dependency out of builds that only need the v2 presenter.
#[cfg(feature = "v1")]
mod v1;
#[cfg(feature = "v1")]
pub use v1::{ArtifactError, LongfellowProver, LongfellowVerifier};
