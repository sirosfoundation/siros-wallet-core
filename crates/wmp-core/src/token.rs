//! Resumption tokens: generation from caller-supplied entropy, and
//! constant-time comparison.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use subtle::ConstantTimeEq;

/// The entropy of a resumption token: 192 bits, above the 128-bit minimum of
/// core §4.5.2 — mirroring `wmp.resumptionTokenBytes` in go-wmp.
pub const RESUMPTION_TOKEN_BYTES: usize = 24;

/// Creates a fresh unguessable resumption token from `entropy`: 192 bits,
/// base64url without padding.
///
/// go-wmp samples `crypto/rand` itself; this crate has no ambient
/// randomness, so the caller supplies the entropy (an operating-system RNG in
/// production adapters, fixed bytes in tests).
pub fn new_resumption_token(entropy: [u8; RESUMPTION_TOKEN_BYTES]) -> String {
    base64url_unpadded(&entropy)
}

/// Compares two tokens in constant time for equal lengths. Use it for every
/// resumption-token comparison — mirroring `wmp.TokensEqual`.
pub fn tokens_equal(a: &str, b: &str) -> bool {
    bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

/// Unpadded base64url (`RFC 4648` §5, without `=`), as used by resumption
/// tokens and request identifiers.
pub fn base64url_unpadded(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}
