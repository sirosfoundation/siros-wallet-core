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
//! The core path applies PaSO's rules to the type, and `main`'s path applied none: an unsigned
//! request (Core §3), an entry member beyond the four (Core §7.1), the transposable alternatives
//! (§7.4.1), a payload member the document does not cover (§7.4.2 step 2), and TS12's reservation
//! of an SCA attestation. No rule of them is a security rule for this type. The type carries no
//! `request_integrity` that Core §3's signed request serves, the document displays nothing that a
//! covered payload would show, and the hash binds the entry as received, which the Verifier
//! checks. A request the core path narrows for the type restarts on `main`'s path under O8.

use siros_openid4vp::hash;
use siros_openid4vp::matching::{ExcludedBy, Match};
use siros_openid4vp::plugins::Profile as _;
use siros_openid4vp::refusal::{Refusal, Refused};
use siros_openid4vp::request::{EntryIndex, Request};
use siros_paso::labels::LabelLimits;
use siros_paso::scheme::{Scheme, SchemeProfile, Source, Types};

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

/// The request's entries of the type.
fn entries(request: &Request<'_>) -> Vec<EntryIndex> {
    request
        .indexed_entries()
        .filter(|(_, entry)| entry.kind().as_str() == TYPE)
        .map(|(index, _)| index)
        .collect()
}

/// A refusal as phase 1 reports it: its rule's id and its text.
fn key(refusal: &Refusal) -> (&'static str, String) {
    (refusal.rule().id(), refusal.text())
}

/// The refusals of `refused` that the scheme of the type makes over the request's entries of the
/// type, each matched once: the scheme's own refusals, which phase 1 gathered beside the others'
/// (`Accepted::new`). An equal refusal of another profile stays unmatched.
pub(crate) fn narrowed<'r>(request: &Request<'_>, refused: &'r Refused) -> Vec<&'r Refusal> {
    let own = entries(request);
    if own.is_empty() {
        return Vec::new();
    }
    // Each of the scheme's refusals matches one of phase 1's, then leaves.
    let mut scheme: Vec<Option<(&'static str, String)>> = SchemeProfile::new(OWF)
        .refusals(request, &own)
        .iter()
        .map(|refusal| Some(key(refusal)))
        .collect();
    refused
        .refusals()
        .iter()
        .filter(|refusal| {
            let key = key(refusal);
            scheme
                .iter_mut()
                .find(|made| made.as_ref() == Some(&key))
                .and_then(Option::take)
                .is_some()
        })
        .collect()
}

/// Whether the scheme of the type excluded a credential for a query an entry of the type names:
/// an entry the deployment's document does not cover, a presentation that cannot carry the
/// hashes, or a credential another profile reserves. `main`'s host would have bound it.
pub(crate) fn excluded(matched: &Match<'_>) -> bool {
    let request = matched.accepted().request();
    let own = entries(request);
    matched
        .excluded()
        .iter()
        .filter(|excluded| excluded.by == ExcludedBy::Profile)
        .filter_map(|excluded| request.query(excluded.query))
        .any(|query| {
            own.iter()
                .filter_map(|index| request.entry(*index))
                .any(|entry| {
                    entry
                        .credential_ids()
                        .iter()
                        .any(|id| id.as_str() == query.id().as_str())
                })
        })
}
