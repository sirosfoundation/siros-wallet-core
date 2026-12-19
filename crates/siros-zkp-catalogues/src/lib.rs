//! The nym_auth function catalogue of `zkp_req`, its systems, and the presenter and verifier
//! around a host's prover.
//!
//! The normative texts are `nym_auth_rulebook.md` (0.5), `systems/longfellow-nym_auth-v1.md`
//! and `systems/vega-nym_auth-v1.md` of the nym_auth rulebook repository at commit `e65861c`.
//! nym_auth 0.7's `nym_auth_rulebook.md` and `systems/longfellow-nym_auth-0.7.md` are those of
//! commit `8fafd9c`, branch `zkp-req-split`: the `aes-128` PRF, the opening of `bsc`, and the
//! decoy-digest layout ([`layout`]). The item layout follows
//! `systems/longfellow-nym_auth-0.7-item.md` of the item-layout branch, commit `8063cca`.
//!
//! | Module | Defines | Source |
//! | --- | --- | --- |
//! | [`catalogue`] | `pseudonym`, `age_check`, the nym_auth query | Function catalogue |
//! | [`age`] | `range`, E and C | `age_check` |
//! | [`verifier_id`] | `verifier_id`, `verifier_input`, the `sha-256` pseudonym | `pseudonym` |
//! | [`artifact`] | The pinned circuit artifacts and the sources a host obtains them from | `zkp_req`, Section 4.3; system rulebooks, Section 8 |
//! | [`system`] | The systems and the options each supports | System rulebooks, Sections 1 to 3 |
//! | [`curve`] | The issuer and device curves of a circuit, as the circuit catalog records them | go-zk-circuits `catalog/manifest.json` |
//! | [`policy`] | The rules of signed requests and encrypted responses | Binding, Response confidentiality |
//! | [`pair`] | The options of a query and the usable pair of a system for one | `zkp_req`, Section 1.3 |
#![cfg_attr(
    feature = "credential",
    doc = "\
| [`request_object`] | A Request Object the host validated, checked against the policy, and its session | Binding, Response confidentiality |
| [`mdoc`] | The v1 items of the ISO/IEC 18013-5 attestation | Attestation |
| [`layout`] | The layouts of the ISO/IEC 18013-5 attestation; the decoy-digest layout | nym_auth 0.7, Layouts; `systems/longfellow-nym_auth-0.7.md`, Section 2 |
| [`attestation`] | The tested attestation; the usable attestation, its Document Signer admitted for the query (N3); the opened seed | System rulebooks, Section 7 |
| [`presenter`] | The answer of an option, then the statement, the prover's job and the presentation | `zkp_req`, Sections 3, 4 |
| [`prover`] | The statement and the prover interface | System rulebooks, Sections 3, 4, 7 |
| [`verify`] | The Verifier's checks | `zkp_req`, Section 4.1; system rulebooks, Section 9 |
| [`pattern`] | The standard pattern: the parameterized flow a rulebook's config drives | #198, the architecture's second layer |
| [`rulebook`] | The nym_auth rulebook as config + derivation closures | #198, the architecture's third layer |
| [`registry`] | The rulebook registry: the selection of the config-driven and the native-code shapes, and the dispatch that composes either | #198, the operator's design directive (2026-12-05) |"
)]
#![cfg_attr(
    feature = "request",
    doc = "| [`Zkp`], [`standalone`] | Native credential checks, proving and verification using registered providers | `zkp_req`, Sections 1, 3, 4 |
| [`wire`] | A prover's job and its answer, as bytes a prover in another process reads | System rulebooks, Sections 3, 5, 7 |"
)]
#![cfg_attr(
    feature = "request",
    doc = "| [`request`] | The verified request that meets the policy (N2) | Binding, Response confidentiality, Verifier identity |"
)]
#![cfg_attr(
    feature = "plugin",
    doc = "| [`plugin`] | The `zkp_req` format plug-in of the core's flows, its host modules and its registration | `zkp_req`, Sections 1 to 6 |"
)]
//!
#![cfg_attr(
    feature = "credential",
    doc = "\
The provers stay outside. A host implements [`prover::Prover`] and
[`prover::ProofVerifier`] with a system's prover and verifier — the traits are generic over
the rulebook (G4, #198); nym_auth's instantiation is `Prover<rulebook::NymAuthRulebook>` and
`ProofVerifier<system::NymAuthSystem>`."
)]
//!
//! Without the default feature `credential`, the crate holds the catalogue, the systems, the usable
//! pairs and the policy: what the credential picker needs. The feature `request` adds
#![cfg_attr(feature = "request", doc = "[`request::NymAuthRequest`]")]
#![cfg_attr(not(feature = "request"), doc = "`request::NymAuthRequest`")]
//! over the core's authenticated request, and the statement and presentation of an answer in its
//! session.

#![deny(missing_docs)]
#![deny(unsafe_code)]
#![deny(clippy::cognitive_complexity)]
// Nothing panics outside the tests. scripts/check_panic_sites.py refuses an
// allow of these lints there and finds the panics they cannot see.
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

siros_explain::scope!("zkp");

pub mod age;
pub mod artifact;
pub mod capability;
pub mod catalogue;
pub mod curve;
pub mod date;
pub mod key;
pub mod outcome;
pub mod pair;
pub mod policy;
pub mod semantic;
pub mod signature;
pub mod system;
pub mod verifier_id;

#[cfg(feature = "credential")]
pub mod attestation;
#[cfg(feature = "credential")]
pub mod layout;
#[cfg(feature = "credential")]
pub mod mdoc;
#[cfg(feature = "credential")]
pub mod pattern;
#[cfg(feature = "plugin")]
pub mod plugin;
#[cfg(feature = "credential")]
pub mod presenter;
#[cfg(feature = "credential")]
pub mod prover;
#[cfg(feature = "credential")]
pub mod providers;
#[cfg(feature = "request")]
pub mod registry;
#[cfg(feature = "request")]
pub mod request;
#[cfg(feature = "credential")]
pub mod request_object;
#[cfg(feature = "credential")]
pub mod rulebook;
#[cfg(feature = "request")]
pub mod standalone;
#[cfg(feature = "credential")]
pub mod verify;
#[cfg(feature = "request")]
pub mod wire;
#[cfg(feature = "request")]
mod zkp;
#[cfg(feature = "request")]
pub use zkp::Zkp;

#[cfg(feature = "test-fixtures")]
pub mod testing;
