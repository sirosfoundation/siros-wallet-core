#![doc = include_str!("../README.md")]
#![forbid(unsafe_code)]
#![deny(missing_docs, unused_must_use, unused_results)]
#![deny(
    clippy::let_underscore_must_use,
    clippy::let_underscore_untyped,
    clippy::disallowed_types
)]
#![deny(
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::unreachable,
    clippy::todo,
    clippy::unimplemented,
    clippy::indexing_slicing,
    clippy::disallowed_methods
)]

siros_explain::scope!("consent_ui");

mod model;
mod verifier;
mod wire;

pub use model::{
    BuildError, CardImage, CardVisual, ConsentPlan, ConsentPlans, ConsentSlot, CredentialOption,
    DisplayItem, DisplayValue, HandoffError, ImageResource, PathStep, PlanSelectionError, RawValue,
    RecordId, Slot, TransactionBlock, UiLabels, VerifierBlock, WalletConsent,
    WalletConsentSelection, WalletConsents,
};
pub use wire::WireError;
