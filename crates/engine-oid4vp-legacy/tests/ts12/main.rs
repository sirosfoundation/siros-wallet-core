//! The EC TS12 integration suite: siros-verifier-core's `transaction_data`
//! surfaces composed with this wallet's engine, end to end.
//!
//! EC TS12 v1.0.1 (SCA with the Wallet) rides the OpenID4VP
//! `transaction_data` parameter: the verifier serves the entries in its
//! authorization request (§4.2's object: `type`, `credential_ids`,
//! `transaction_data_hashes_alg`, `payload`), the wallet validates them
//! against the attestation's type metadata, shows them, and binds each
//! entry's digest into the presentation's key binding JWT (§3.6's
//! `transaction_data_hashes`, with `jti`, `response_mode` and `amr`), and
//! the verifier checks the KB's hashes against exactly the entries it
//! served. The wmp-openid4x profile §3.2.5 carries the wire contract this
//! suite pins; the composition partner is siros-verifier-core (the
//! request construction in `src/oid4vp.rs`, the KB check in
//! `src/sdjwt.rs`), mirrored here file-by-file so both sides of the
//! handshake are held to the same bytes.
//!
//! What each file proves:
//!
//! - [`verifier`] — the two sides' rules, mirrored with their sources:
//!   the verifier's request and KB check, the wallet's binding rule.
//! - [`request`] — the verifier's authorization request reaches the
//!   engine's parse with its entries byte-identical (§3.2.5's premise:
//!   what the wallet hashes is what the verifier hashed).
//! - [`gate`] — the engine's fail-closed refusals (§3.2.5 requirement 3)
//!   and the type gate's finding.
//! - [`flow`] — the engine's presentation flow over the verifier's
//!   request: the host asks carry the entries, the bound KB passes the
//!   verifier's check, and the sign-stage refusal answers the verifier
//!   `invalid_transaction_data` (§2.3).
//! - [`binding`] — the hash cross-check: the wallet's binding digest is
//!   the digest the verifier verifies, and every refusal on either side
//!   pins (B.3.3.1; the verifier's `tests/sdjwt.rs` battery).
//! - [`capability`] — the `transaction_data` capability's wire shape and
//!   the gate's rule (wmp-openid4x §2.3).

mod binding;
mod capability;
mod context;
mod flow;
mod gate;
mod request;
mod verifier;
