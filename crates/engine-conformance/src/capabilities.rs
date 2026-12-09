//! The capabilities this runner can satisfy, and the check a vector's
//! `requires` goes through before it runs (the runner contract,
//! docs/runner-contract.md in the vectors repository).
//!
//! The vocabulary is open: a capability is `<namespace>:<name>`, and a
//! runner skips — and reports — every vector that requires a capability
//! it does not declare. Algorithms are `alg:<identifier>` with the
//! identifiers of the SIROS signature-algorithm vocabulary
//! (go-zk-circuits `pkg/sigalg/algorithms.json`): the fully-specified
//! `id` (RFC 9864, e.g. `ESP256`) and its JOSE name (`jose`, e.g.
//! `ES256`) both name the algorithm. Curves are `crv:<curve>` with the
//! vocabulary's curve names, which are the JWK `crv` values (`P-256`).

use crate::script::Capability;

/// What the runner and the engine it drives support today: ECDSA over
/// P-256 with SHA-256, under its fully-specified and its JOSE name, and
/// the P-256 curve. Nothing else — a capability is declared here only
/// when a vector that requires it can pass.
pub const SUPPORTED: &[&str] = &["alg:ESP256", "alg:ES256", "crv:P-256"];

/// The capabilities in `requires` that the runner does not support, in
/// the order the vector lists them. Empty means the vector runs.
pub fn missing(requires: &[Capability]) -> Vec<Capability> {
    requires
        .iter()
        .filter(|capability| !SUPPORTED.contains(&capability.as_str()))
        .cloned()
        .collect()
}
