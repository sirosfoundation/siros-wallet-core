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
//! The core path applies rules to the type that `main`'s path did not apply:
//! - an unsigned request (PaSO Core §3);
//! - an entry member beyond the four (Core §7.1);
//! - the transposable alternatives (Core §7.4.1);
//! - a `transaction_data_hashes_alg` that lists no algorithm the build registers (OpenID4VP 1.0
//!   B.3.3.1; `SchemeRule::Hashes`);
//! - a payload member the document does not cover (Core §7.4.2 step 2);
//! - TS12's reservation of an SCA attestation;
//! - the core's C3, two queries the type's entries name presented together, and C4, an entry of
//!   another profile naming the query an entry of the type names.
//!
//! No rule of them is a security rule for this type. The type carries no `request_integrity` that
//! Core §3's signed request serves, and the document displays nothing that a covered payload would
//! show. The hash binds the entry as received, which the Verifier checks: an algorithm the build
//! does not register leaves the Verifier's check to `main`'s host, which binds the entry with the
//! digest it computes. C3 and C4 shape one consent per transaction; `main`'s host received the
//! entries as written. A request the core path narrows for the type restarts on `main`'s path
//! under O8.
//!
//! A profile's exclusion of a credential for a query an entry of the type names restarts the flow
//! too, even when another credential matches the query. The restart keeps `main`'s offer whole:
//! `main`'s host offered every credential the query matches, the excluded one included, and the
//! no-loss rule keeps that offer.

use siros_openid4vp::hash;
use siros_openid4vp::matching::{CoreRule, ExcludedBy, Match};
use siros_openid4vp::plugins::Profile as _;
use siros_openid4vp::request::{EntryIndex, QuerySet, Request};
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
        .filter(|(_, entry)| OWF.types.serves(entry.kind().as_str()))
        .map(|(index, _)| index)
        .collect()
}

/// The refusals the scheme of the type makes over the request's entries of the type, each keyed
/// as phase 1 reports it ([`crate::width::key`]). Phase 1 gathered them beside the others'
/// (`Accepted::new`).
pub(crate) fn narrowings(request: &Request<'_>) -> Vec<(&'static str, String)> {
    let own = entries(request);
    if own.is_empty() {
        return Vec::new();
    }
    SchemeProfile::new(OWF)
        .refusals(request, &own)
        .iter()
        .map(crate::width::key)
        .collect()
}

/// Whether the core's refusal `rule` is C3 or C4 over the request's entries of the type: C4 over
/// a query an entry of the type names, or C3 that the request's other entries do not break.
pub(crate) fn core(request: &Request<'_>, rule: &CoreRule) -> bool {
    match rule {
        CoreRule::TwoProfiles { query } => request
            .indexed_entries()
            .filter(|(_, entry)| OWF.types.serves(entry.kind().as_str()))
            .any(|(_, entry)| {
                entry
                    .credential_ids()
                    .iter()
                    .any(|id| id.as_str() == query.as_str())
            }),
        CoreRule::TwoTransactions => {
            let named = |own: bool| -> QuerySet {
                request
                    .indexed_queries()
                    .filter(|(_, query)| {
                        request.indexed_entries().any(|(_, entry)| {
                            OWF.types.serves(entry.kind().as_str()) == own
                                && entry
                                    .credential_ids()
                                    .iter()
                                    .any(|id| id.as_str() == query.id().as_str())
                        })
                    })
                    .map(|(index, _)| index)
                    .collect()
            };
            !named(true).is_empty() && most_presented(request, named(false)) <= 1
        }
        _ => false,
    }
}

/// C3's count over `named`: the most queries of `named` one alternative presents, the sum of
/// each group's most (an alternative joins one alternative of each group over disjoint queries).
fn most_presented(request: &Request<'_>, named: QuerySet) -> usize {
    request
        .groups()
        .iter()
        .map(|group| {
            group
                .alternatives()
                .iter()
                .map(|alternative| alternative.intersection(named).len())
                .fold(0, usize::max)
        })
        .sum()
}

/// Whether a profile excluded a credential for a query an entry of the type names: an entry the
/// deployment's document does not cover, a presentation that cannot carry the hashes, entries
/// without a hash algorithm in common, or a credential another profile reserves. `main`'s host
/// would have bound it.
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
