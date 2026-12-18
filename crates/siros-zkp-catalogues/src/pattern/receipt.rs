//! The receipt-time check and the seed-path it reads — G8 of the generalization
//! (#198, the architecture review's gap analysis): the issuance contract was
//! unbound. The rulebook's [`SEED_CLAIM`](crate::pattern::Rulebook::SEED_CLAIM)
//! and the issuer's auxiliary-data path — the `[doctype, claim]` the seed's
//! commitment travels — had to agree, and nothing checked that they did: the
//! receipt check (#186, the mini-wallet's store seam) walked the credential for
//! a hardwired claim name, so a rulebook and a check could disagree silently.
//!
//! The address, as the review states it: the manifest entry gains the
//! seed-path field, and the receipt check reads it. In this compiled crate the
//! field is not a hand-copied value — it is DERIVED, from the same table the
//! check reads: the doctype and the seed row's identifier
//! ([`seed_path`]). A hand-copied field could disagree with
//! the table; a derivation cannot. The receipt check
//! ([`seed_commits`]) reads the credential through the
//! rulebook's claims table — the seed row's commitment — so the check and the
//! description are one source.
//!
//! The relation itself is the auxiliary-data shape's (privatedata v0.1 §7):
//! `SHA-256(secret_seed)` is the `ssc` commitment. A credential the check
//! cannot read — another doctype, a form the reader refuses — is an error
//! (privatedata-spec 5A.2: "The wallet MUST verify the commitment … before
//! storing the seed"): a seed stored unjudged fails at proof time. The check
//! judges only the seed's relation, never the credential's admission.

use siros_mdoc::stored::StoredMdoc as Mdoc;
use subtle::ConstantTimeEq as _;

use crate::verifier_id::sha256;

use super::mdoc_form::Reading;
use super::Rulebook;

/// The rulebook's seed-path — the `[doctype, claim]` the issuer's auxiliary
/// data commits the seed to: the issuance contract's declared half (G8).
/// Derived from the rulebook's own table — the doctype and the seed row's
/// identifier — never hand-copied, so the path the issuer targets and the row
/// the receipt check reads cannot disagree. `None` for a rulebook whose
/// [`SEED_CLAIM`](crate::pattern::Rulebook::SEED_CLAIM) indexes no row of its
/// table — an authoring bug the type cannot forbid; the derived path simply
/// does not exist, and the receipt check answers [`ReceiptError::NoSeedRow`]
/// for every credential of such a rulebook.
#[must_use]
pub fn seed_path<R: Rulebook + ?Sized>() -> Option<(&'static str, &'static str)> {
    R::CLAIMS
        .get(R::SEED_CLAIM)
        .map(|row| (R::DOCTYPE, row.identifier))
}

/// Why the receipt check cannot judge a seed against a credential.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ReceiptError<F: std::fmt::Debug> {
    /// The credential is no mdoc of the rulebook's doctype.
    #[error("the credential is no mdoc of the rulebook's doctype")]
    OtherDocType,
    /// The rulebook's reader refuses the credential's form.
    #[error("the rulebook's reader refuses the credential: {0:?}")]
    Form(F),
    /// The rulebook's claims table names no seed row.
    #[error("the rulebook's claims table names no seed row")]
    NoSeedRow,
}

/// Whether `seed` commits to `mdoc`'s own seed commitment — the receipt-time
/// check (#186's class), read through the rulebook's declared seed-path: the
/// credential must be an mdoc of the rulebook's doctype, in its form, and
/// `SHA-256(seed)` must equal the seed row's commitment (privatedata v0.1
/// §7).
///
/// # Errors
///
/// [`ReceiptError`] when the check cannot judge: the credential is not the
/// rulebook's doctype, its form breaks one of the reader's rules, or the
/// rulebook names no seed row.
pub fn seed_commits<R: Rulebook + ?Sized>(
    mdoc: &Mdoc,
    seed: &[u8; 16],
) -> Result<bool, ReceiptError<R::FormError>> {
    match super::mdoc_form::read_mdoc::<R>(mdoc) {
        Ok(Reading::Form(read)) => read
            .claims()
            .commitment(R::SEED_CLAIM)
            .map(|ssc| opens_ssc(seed, &ssc.value))
            .ok_or(ReceiptError::NoSeedRow),
        Ok(Reading::OtherDocType) => Err(ReceiptError::OtherDocType),
        Err(form) => Err(ReceiptError::Form(form)),
    }
}

/// Credential Auxiliary Data §4.1.1. Compare the entire SHA-256 opening in constant time
/// at receipt and in both proving paths.
pub(crate) fn opens_ssc(seed: &[u8; 16], commitment: &[u8; 32]) -> bool {
    bool::from(sha256(seed).ct_eq(commitment))
}
