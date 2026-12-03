// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
//! The WMP member machinery: the transport-independent pieces every
//! WMP member service needs — the join gate (config candidates, the
//! PDP evaluation, the invite parsing), the identity (the X.509 chain,
//! the key binding RFC 9420 §5.3.1 checks), the responder core, and the
//! relay shapes.
//!
//! Extracted from siros-verifier-core's service (issue #173): the
//! verifier service is the first consumer; the headless holder and any
//! other member service reuse the same machinery.

// The workspace's zero-panic discipline.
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

pub mod authzen;
pub mod identity;
pub mod invite;
pub mod join;
pub mod relay;
pub mod responder;

#[cfg(feature = "pdp")]
pub use authzen::SpocpPdp;
pub use authzen::{AuthZenEntity, AuthZenRequest, Decision};
pub use identity::{key_public, leaf_dns_names, leaf_public_key, PublicKey};
pub use invite::ParsedInvite;
#[cfg(all(feature = "mls", feature = "pdp"))]
pub use join::WmpSurface;
pub use join::{
    JoinedGroup, WmpConfig, WmpCredential, WmpGroupDeclaration, WmpInvite, WmpRelayTarget,
};
pub use relay::{RelayConsignment, RelayTarget};
#[cfg(feature = "pdp")]
pub use responder::ResponderCore;
pub use responder::{PresentationRequest, VerifierCredential};
