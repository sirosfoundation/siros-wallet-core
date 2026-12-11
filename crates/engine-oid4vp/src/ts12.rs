//! TS12's entries that the core path narrows against `main`'s path, which handed each entry to
//! the host as received. Two of siros-ts12's refusals guard no security property, so a request
//! they refuse restarts on `main`'s path under the width rule TS12:
//!
//! - An unsigned request ([`PasoRule::Unsigned`]). PaSO Core §3 refuses it, because PaSO's own
//!   response binds the signed request (`request_integrity`, Core §6.1). TS12's Key Binding JWT
//!   carries no such claim (TS12 §3.6). TS12 §3.1 lets a Verifier send an unsigned request: "If
//!   the request is not signed, the Wallet Unit SHALL warn the User and require explicit
//!   confirmation".
//! - A `transaction_data_hashes_alg` written as a string ([`HashesAlgRule::NotArray`]). CS-12
//!   §8.1's examples write `"sha-256"`, and its text defers to OpenID4VP's array (B.3.3.1;
//!   reading 27). `main` read a string as a list of one.
//!
//! Every other refusal of TS12's entries stays final.

use siros_openid4vp::hash::HashesAlgRule;
use siros_openid4vp::plugins::Profile as _;
use siros_openid4vp::refusal::Refusal;
use siros_openid4vp::request::{EntryIndex, Request};
use siros_paso::rules::PasoRule;
use siros_paso::scheme::{SchemeProfile, SchemeRule};
use siros_ts12::SCHEME;

/// Whether TS12's refusal narrows the type against `main`'s path.
fn narrows(refusal: &Refusal) -> bool {
    let rule: &dyn std::error::Error = refusal.rule();
    rule.downcast_ref::<PasoRule>() == Some(&PasoRule::Unsigned)
        || matches!(
            rule.downcast_ref::<SchemeRule>(),
            Some(SchemeRule::Hashes {
                rule: HashesAlgRule::NotArray,
                ..
            })
        )
}

/// TS12's narrowing refusals over the request's TS12 entries, each keyed as phase 1 reports it
/// ([`crate::width::key`]). Phase 1 gathered them beside the others' (`Accepted::new`).
pub(crate) fn narrowings(request: &Request<'_>) -> Vec<(&'static str, String)> {
    let own: Vec<EntryIndex> = request
        .indexed_entries()
        .filter(|(_, entry)| SCHEME.types.serves(entry.kind().as_str()))
        .map(|(index, _)| index)
        .collect();
    if own.is_empty() {
        return Vec::new();
    }
    SchemeProfile::new(SCHEME)
        .refusals(request, &own)
        .iter()
        .filter(|refusal| narrows(refusal))
        .map(crate::width::key)
        .collect()
}
