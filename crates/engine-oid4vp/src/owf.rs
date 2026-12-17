//! `owf_payment_initiation` on the core path (the owner's decision O8): siros-paso's scheme of
//! that one type, its metadata the engine's deployment document `types/owf_payment_initiation.json`.
//! No specification defines the type. It appears only as an allow-list entry of
//! go-wallet-backend's engine (`internal/engine/oid4vp.go:2282-2284`), which `main`'s engine
//! copied.
//!
//! The document displays no claim: `main` showed none of the payload. Its internal claims cover
//! each member of the payment its every fixture sends, TS12 §4.3.1's members, so that PaSO's
//! coverage rule admits such a payload (Core §7.4.2 step 2). The binding is OpenID4VP's hashes
//! alone (B.3.3.1), as `main`'s hosts bind them: `SchemeProfile`'s phase 2. Every entry naming a
//! credential's query binds (OpenID4VP §8.4).
//!
//! The scheme's rules and credential exclusions apply to every request. In particular,
//! PaSO Core §3 requires a signed request and §7.4.2 requires payload coverage.

use siros_openid4vp::hash;
use siros_paso::labels::LabelLimits;
use siros_paso::scheme::{Scheme, Source, Types};

/// The type identifier.
const TYPE: &str = "owf_payment_initiation";

/// The scheme of `owf_payment_initiation`: PaSO's label limits, OpenID4VP's hashes as Key
/// Binding JWT claims and none for a name space, and no rule beyond PaSO's.
pub(crate) const OWF: Scheme = Scheme {
    types: Types::Exact(TYPE),
    source: Source::Deployment(include_str!("../types/owf_payment_initiation.json")),
    limits: LabelLimits::PASO,
    claims: Some(&hash::MEMBERS),
    elements: None,
    rules: &[],
    requirements: &[],
};
