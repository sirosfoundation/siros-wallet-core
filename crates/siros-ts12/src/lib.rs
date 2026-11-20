//! TS12's transaction data for the SIROS wallet: `urn:eudi:sca:payment:1` and
//! `urn:eudi:sca:login_risk_transaction:1`, rendered by siros-paso's engine as the [`SCHEME`] of a
//! [`siros_paso::PasoProfile::scheme`]. The crate does the wallet's part alone; a matcher registers
//! siros-paso's profile of the scheme's settings, without this crate.
//!
//! - TS12 §3.3 and §4.1: the registration document, each served type's display definitions
//!   written as PaSO metadata at registration ([`document`], [`translate`]).
//! - The scheme's settings: TS12 §3.3.3's label limits, TS12 §3.6's Key Binding JWT claims, and
//!   the request rules of CS-12 §8.1 ([`SCHEME`]).
#![cfg_attr(
    feature = "resolve",
    doc = "- Phase 2: the https images the matcher had not fetched, the authentication need and \
           TS12 §3.6's Key Binding JWT claims, the `amr` claim among them ([`Ts12Profile`], \
           [`mod@amr`])."
)]
#![cfg_attr(
    not(feature = "resolve"),
    doc = "- Phase 2: the https images the matcher had not fetched, the authentication need and \
           TS12 §3.6's Key Binding JWT claims (`Ts12Profile`, `amr`, with the feature `resolve`)."
)]
//!
//! The profile registered in a build with `resolve`, whose host holds the modules of siros-paso's
//! profile:
//!
//! ```
//! # #[cfg(feature = "resolve")] {
//! use siros_openid4vp::hash::Sha2;
//! use siros_openid4vp::host::{Haip, Platform};
//! use siros_openid4vp::plugins::Registry;
//! use siros_paso::{CoseEncrypt, IssuerTrust, Paso, RandomIds};
//! use siros_paso::{TestIssuerTrust, TestPaso, TestRandomIds};
//! use siros_testkit::{TestHaip, TestPlatform};
//! use siros_ts12::Ts12Profile;
//!
//! siros_testkit::test_host! {
//!     #[derive(Debug, Clone, Default)]
//!     struct Host {
//!         handles {
//!             platform: TestPlatform => Platform,
//!             paso: TestPaso => Paso,
//!             random_ids: TestRandomIds => RandomIds,
//!             issuer_trust: TestIssuerTrust => IssuerTrust
//!         }
//!         zero_sized { TestHaip => Haip }
//!         optional {}
//!         lacks { CoseEncrypt }
//!     }
//! }
//!
//! let mut builder = Registry::<Host>::builder();
//! builder.hash(Sha2::Sha256);
//! Ts12Profile::default().register(&mut builder).expect("registers");
//! assert!(builder.build().is_ok());
//! # }
//! ```
//!
//! # Features
//!
//! - `resolve` (default): `Ts12Profile`, the wallet's profile with phase 2.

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

#[cfg(feature = "resolve")]
pub mod amr;
pub mod document;
pub mod field;
#[cfg(feature = "resolve")]
mod phase2;
pub mod translate;

use siros_openid4vp::plugins::Member;
use siros_paso::label_limit;
use siros_paso::labels::LabelLimits;
use siros_paso::rulebook::PaymentClaims;
use siros_paso::scheme::{Rule, Scheme, SchemePayment};

#[cfg(feature = "resolve")]
pub use amr::{AmrCategory, AmrMethod, amr};
pub use document::{
    ComposeError, ComposedDocument, FetchedDocument, Ts12Type, TwinnedMember, compose,
};
pub use field::FieldPath;
#[cfg(feature = "resolve")]
pub use phase2::Ts12Profile;
pub use translate::MetadataError;

siros_explain::scope!("ts12");

/// TS12 §3.3.3's limits; claim labels under PaSO's (Proof Metadata §3.3).
pub const LIMITS: LabelLimits = LabelLimits {
    claim_name: label_limit!(60),
    title: label_limit!(50),
    affirmative: label_limit!(30),
    denial: label_limit!(30),
    hint: label_limit!(250),
};

/// `jti`, `response_mode`, `amr`, `transaction_data_hashes` and `transaction_data_hashes_alg` as
/// Key Binding JWT claims (TS12 §3.6, §1.2).
pub static KEY_BINDING: [Member; 5] = [
    Member::claim("jti"),
    Member::claim("response_mode"),
    Member::claim("amr"),
    Member::claim("transaction_data_hashes"),
    Member::claim("transaction_data_hashes_alg"),
];

/// TS12's settings of siros-paso's engine: types under `urn:eudi:sca:`, the registration document
/// `ts12` that [`compose`] writes, TS12 §3.3.3's label limits, TS12 §3.6's Key Binding JWT claims
/// and none for a name space (TS12 §1.2), and CS-12 §8.1's request rules: an entry holds
/// `transaction_data_hashes_alg` (TS12 §4.2), a request one entry, an entry one credential id,
/// its query one presentation; one SCA attestation per request (CS-12 §7.3 item 7). A payment
/// (TS12 §4.3.1) presents as PaSO's Payment rulebook presents one: `payee.name` and `amount` in
/// its header, `amount`, `payee.name` and `payee.id` required.
pub const SCHEME: Scheme = Scheme {
    prefix: "urn:eudi:sca:",
    document: "ts12",
    limits: LIMITS,
    claims: Some(&KEY_BINDING),
    elements: None,
    rules: &[
        Rule::Hashes,
        Rule::OneEntry,
        Rule::OneCredential,
        Rule::OnePresentation,
        Rule::Reserves,
    ],
    payments: &[SchemePayment {
        kind: "urn:eudi:sca:payment:1",
        claims: PaymentClaims {
            counterparty: &["payee", "name"],
            amount: &["amount"],
            required: &[&["amount"], &["payee", "name"], &["payee", "id"]],
        },
    }],
};

/// An attestation type a credential's `types` may name (a `vct` value): non-empty, fixed by the
/// build with `siros_syntax::checked!`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AttestationType(&'static str);

impl AttestationType {
    /// The type; `None` for an empty text.
    #[must_use]
    pub const fn new(vct: &'static str) -> Option<Self> {
        if vct.is_empty() {
            None
        } else {
            Some(Self(vct))
        }
    }

    /// The `vct` value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        self.0
    }
}
