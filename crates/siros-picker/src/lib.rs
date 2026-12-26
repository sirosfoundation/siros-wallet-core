// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
//! Credential Manager discovers plausible credentials. Its selection is a hint for
//! the unlocked wallet, which must match the original request and obtain consent.
//! A simple TS12 payment may preview the request's payee and amount on its
//! named slot, including for unsigned requests. Registration keeps no transaction
//! data. Discovery never verifies a signature, delegates consent or replaces review.
//! The wallet builds the snapshot with `encoder`. The shipped WASM uses `android`
//! alone. Both sides share the versioned format and opaque reference encoding.

#![deny(missing_docs, unused_results)]
#![deny(
    clippy::disallowed_types,
    clippy::disallowed_methods,
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::unreachable,
    clippy::todo,
    clippy::unimplemented,
    clippy::indexing_slicing
)]

siros_explain::scope!("picker");

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use siros_explain::Explain;

#[cfg(feature = "encoder")]
mod encoder;
#[cfg(feature = "encoder")]
pub use encoder::{Group, SelectionHint, encode, encode_localized};
#[cfg(any(feature = "encoder", feature = "android"))]
pub use snapshot::{PickerLabels, ProofSystem, Shape};

#[cfg(feature = "android")]
mod android;
#[cfg(feature = "android")]
mod payment;
#[cfg(feature = "android")]
mod query;
#[cfg(any(feature = "encoder", feature = "android"))]
mod snapshot;
#[cfg(feature = "android")]
pub use android::discover;

/// Stored formats, independent of the presentation or proof requested.
#[derive(
    Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
pub enum Format {
    /// An ISO mdoc, including one that might support a proof.
    Mdoc,
    /// An SD-JWT VC.
    SdJwt,
}

/// An opaque, random 128-bit wallet-local selection reference. The host generates
/// and persists one per selectable instance, independent of all personal data.
/// The reference and slot are only hints, never authorization.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Reference([u8; 16]);

impl Reference {
    /// Use a fresh wallet-generated random value, never a credential ID or digest.
    #[must_use]
    pub const fn new(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// The exact credential ID carried by the Android ABI (RFC 4648 §5, no padding).
    #[must_use]
    pub fn token(self) -> String {
        URL_SAFE_NO_PAD.encode(self.0)
    }

    /// Recover a well-formed opaque reference. Only the live wallet can resolve it.
    #[must_use]
    pub fn from_token(token: &str) -> Option<Self> {
        if token.len() != 22 {
            return None;
        }
        let bytes = URL_SAFE_NO_PAD.decode(token).ok()?;
        bytes.try_into().ok().map(Self)
    }
}

/// Failures never carry bytes or fields from the request or the wallet.
#[derive(Clone, Copy, Debug, thiserror::Error, Explain, PartialEq, Eq)]
pub enum Error {
    /// Ambiguous reference, invalid static label, or missing icon.
    #[error("picker.invalid_group")]
    #[explain(id = "invalid_group")]
    InvalidGroup,
    /// Snapshot is incomplete, malformed or from another version.
    #[error("picker.invalid_snapshot")]
    #[explain(id = "invalid_snapshot")]
    InvalidSnapshot,
    /// A snapshot or the requested number of alternatives exceeds the picker bounds.
    #[error("picker.limit")]
    #[explain(id = "limit")]
    Limit,
}
