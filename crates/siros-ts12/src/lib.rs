//! TS12's transaction data for the SIROS wallet: TS12 §4.3's four types, rendered by siros-paso's
//! engine as the [`SCHEME`] of a [`siros_paso::scheme::SchemeProfile`]. The crate does the
//! wallet's part alone; a matcher registers a `SchemeProfile` of the scheme's settings, without
//! this crate.
//!
//! - TS12 §4.3: each type as a PaSO metadata document, `types/*.json` ([`mod@base`]).
//! - TS12 §3.3 and §4.1: the registration document, each served type's display definitions
//!   written as PaSO metadata over its base document at registration ([`document`],
//!   [`translate`]).
//! - The scheme's settings: TS12 §3.3.3's label limits, TS12 §3.6's Key Binding JWT claims, the
//!   request rules of CS-12 §8.1, and TS12 §4.3's requirements that PaSO's metadata cannot state
//!   ([`SCHEME`], [`REQUIREMENTS`]).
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
//! The profile registered in a build with `resolve`, whose host holds a platform and siros-paso's
//! `RandomIds`:
//!
//! ```
//! # #[cfg(feature = "resolve")] {
//! use siros_openid4vp::hash::Sha2;
//! use siros_openid4vp::host::Platform;
//! use siros_openid4vp::plugins::Registry;
//! use siros_paso::{RandomIds, TestRandomIds};
//! use siros_testkit::TestPlatform;
//! use siros_ts12::Ts12Profile;
//!
//! siros_testkit::test_host! {
//!     #[derive(Debug, Clone, Default)]
//!     struct Host {
//!         handles { platform: TestPlatform => Platform, random_ids: TestRandomIds => RandomIds }
//!         zero_sized {}
//!         optional {}
//!         lacks {}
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
pub mod base;
pub mod document;
#[cfg(feature = "resolve")]
mod phase2;
pub mod translate;

use siros_openid4vp::plugins::Member;
use siros_paso::label_limit;
use siros_paso::labels::LabelLimits;
use siros_paso::scheme::{Condition, Requirement, Rule, Scheme, Source, Types};

#[cfg(feature = "resolve")]
pub use amr::{AmrCategory, AmrMethod, amr};
pub use base::{BaseError, FieldPath};
pub use document::{
    ComposeError, ComposedDocument, FetchedDocument, Served, TwinnedMember, compose, reserving,
};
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

/// The key of the registration document [`compose`] writes.
pub const DOCUMENT: &str = "ts12";

const ACCOUNT_ACCESS: &str = "urn:eudi:sca:account_access:1";
const EMANDATE: &str = "urn:eudi:sca:emandate:1";

/// TS12 §4.3's requirements that PaSO's unconditional `mandatory` cannot state (Proof Metadata
/// §3.1), each a rule of the TS12 plug-in:
/// - an `account_access` entry's `aisp` holds its `legal_name`, `brand_name` and `domain_name`
///   (TS12 §4.3.3);
/// - an `emandate` entry without `payment_payload` holds `purpose` (TS12 §4.3.4);
/// - an `emandate` entry's `payment_payload` holds the claims PaSO's Payment rulebook requires:
///   `amount`, `payee.name` and `payee.id` (TS12 §4.3.4 names TS12 §4.3.1's type; Payment §1).
pub const REQUIREMENTS: [Requirement; 7] = [
    Requirement {
        kind: ACCOUNT_ACCESS,
        claim: &["aisp", "legal_name"],
        when: Condition::Present(&["aisp"]),
        cited: "TS12 §4.3.3",
    },
    Requirement {
        kind: ACCOUNT_ACCESS,
        claim: &["aisp", "brand_name"],
        when: Condition::Present(&["aisp"]),
        cited: "TS12 §4.3.3",
    },
    Requirement {
        kind: ACCOUNT_ACCESS,
        claim: &["aisp", "domain_name"],
        when: Condition::Present(&["aisp"]),
        cited: "TS12 §4.3.3",
    },
    Requirement {
        kind: EMANDATE,
        claim: &["purpose"],
        when: Condition::Absent(&["payment_payload"]),
        cited: "TS12 §4.3.4",
    },
    Requirement {
        kind: EMANDATE,
        claim: &["payment_payload", "amount"],
        when: Condition::Present(&["payment_payload"]),
        cited: "TS12 §4.3.4; Payment §1",
    },
    Requirement {
        kind: EMANDATE,
        claim: &["payment_payload", "payee", "name"],
        when: Condition::Present(&["payment_payload"]),
        cited: "TS12 §4.3.4; Payment §1",
    },
    Requirement {
        kind: EMANDATE,
        claim: &["payment_payload", "payee", "id"],
        when: Condition::Present(&["payment_payload"]),
        cited: "TS12 §4.3.4; Payment §1",
    },
];

/// TS12's settings of siros-paso's engine: types under `urn:eudi:sca:`, the registration document
/// [`DOCUMENT`] that [`compose`] writes, TS12 §3.3.3's label limits, TS12 §3.6's Key Binding JWT
/// claims and none for a name space (TS12 §1.2), CS-12 §8.1's request rules: an entry holds
/// `transaction_data_hashes_alg` (TS12 §4.2), a request one entry, an entry one credential id,
/// its query one presentation; one SCA attestation per request (CS-12 §7.3 item 7); and the
/// [`REQUIREMENTS`]. A type's base document states whether it presents as a payment.
pub const SCHEME: Scheme = Scheme {
    types: Types::Prefix("urn:eudi:sca:"),
    source: Source::Registration(DOCUMENT),
    limits: LIMITS,
    claims: Some(&KEY_BINDING),
    elements: None,
    rules: &[
        Rule::Hashes,
        // CS-12 §8.1 examples use a string. Keep the exception local to §4.3.
        Rule::SingletonHashNames(&[
            "urn:eudi:sca:payment:1",
            "urn:eudi:sca:login_risk_transaction:1",
            ACCOUNT_ACCESS,
            EMANDATE,
        ]),
        Rule::OneEntry,
        Rule::OneCredential,
        Rule::OnePresentation,
        Rule::Reserves,
    ],
    requirements: &REQUIREMENTS,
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
