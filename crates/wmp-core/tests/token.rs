//! Resumption tokens and unpadded base64url against RFC 4648.

use wmp_core::token::{new_resumption_token, RESUMPTION_TOKEN_BYTES};

#[test]
fn token_is_32_unpadded_base64url_chars() {
    // RFC 4648 §5, including both URL-safe symbols.
    let mut entropy = [0; RESUMPTION_TOKEN_BYTES];
    entropy[..3].copy_from_slice(&[0xfb, 0xff, 0xff]);
    assert_eq!(
        new_resumption_token(entropy),
        "-___AAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    );
}
