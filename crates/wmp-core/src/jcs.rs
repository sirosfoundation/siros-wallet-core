//! The JSON Canonicalization Scheme of RFC 8785, the form every WMP signature covers (wmp-core
//! §5.4). wmp-core §5.4 requires a library that passes the RFC 8785 test suite. serde_jcs is that
//! library.

use serde::Serialize;

/// The RFC 8785 canonical form of a value, as UTF-8 bytes.
///
/// # Errors
///
/// The value holds one of these, which RFC 8785 or wmp-core §5.4 refuses:
///
/// - a duplicate object key (wmp-core §5.4);
/// - a non-finite number (RFC 8785 §3.2.2.3);
/// - an integer that an IEEE 754 double does not hold exactly (RFC 8785 §3.2.2.3).
pub fn canonical_bytes<T: Serialize + ?Sized>(value: &T) -> Result<Vec<u8>, serde_json::Error> {
    serde_jcs::to_vec(value)
}
