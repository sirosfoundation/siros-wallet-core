//! Known answers of the signature module: the COSE algorithm values of the IANA "COSE
//! Algorithms" registry.

use siros_codec::signature::SignatureAlgorithm;

/// The COSE algorithm value of every algorithm, against the IANA "COSE Algorithms" registry:
/// ES256 -7, ES384 -35 and EdDSA -8 (RFC 9053, Section 2.1 — an Ed25519 key signs EdDSA,
/// RFC 8037, Section 3.1 names the variant by the key's `crv`), Ed448 -53 (RFC 9864,
/// Section 2.2, the fully-specified id: RFC 9053's -8 is EdDSA on any curve the key names,
/// and its -12 is direct+HKDF-AES-128, Section 4.1, no signature algorithm), and ML-DSA-44
/// -48, ML-DSA-65 -49 and ML-DSA-87 -50 (RFC 9964, Section 8.1.1).
#[test]
fn cose_values() {
    let cases = [
        (SignatureAlgorithm::Es256, -7),
        (SignatureAlgorithm::Es384, -35),
        (SignatureAlgorithm::Ed25519, -8),
        (SignatureAlgorithm::Ed448, -53),
        (SignatureAlgorithm::MlDsa44, -48),
        (SignatureAlgorithm::MlDsa65, -49),
        (SignatureAlgorithm::MlDsa87, -50),
    ];
    for (algorithm, value) in cases {
        assert_eq!(algorithm.cose_value(), value, "{algorithm}");
        assert_eq!(
            SignatureAlgorithm::from_cose_value(value),
            Some(algorithm),
            "the registry value reads back to its algorithm"
        );
    }
    assert_eq!(
        SignatureAlgorithm::ALL.len(),
        cases.len(),
        "every algorithm's COSE value is asserted"
    );
    // direct+HKDF-AES-128 (RFC 9053, Section 4.1) is no signature algorithm, so no
    // algorithm of this crate may answer to its value.
    assert_eq!(SignatureAlgorithm::from_cose_value(-12), None);
}
