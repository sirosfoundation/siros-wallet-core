//! The certificate key import (issue #114): RFC 9420 §5.3.1 — the leaf
//! node's signature key is the credential's key, so a member whose chain's
//! leaf is P-256 must sign with that P-256 key, never with a fresh Ed25519
//! pair minted beside the certificate (the mismatch: peers that resolve
//! the member BY CERTIFICATE refuse — "the leaf node signature is not
//! valid").
//!
//! The oracle: the ratchet tree the creator's GroupInfo export carries
//! (RFC 9420 §7.2 — the tree rides the GroupInfo's extension; the
//! provider's create pins `use_ratchet_tree_extension`), parsed here by
//! openmls's own wire decoder — the provider hands out only strings.
//! The expected public keys are openssl-minted vectors, an
//! implementation independent of this crate: the leaf's signature key
//! must be exactly the certificate's key.
//!
//! The fixtures: real openssl certificates and keys — P-256 (a
//! subscriber certificate + its PKCS#8 private key + the SPKI's public
//! point), Ed25519 (RFC 8410 §7's PKCS#8 seed form), and P-384 (the
//! refusal case: a valid key of an unsupported algorithm).

use wmp_core::mls::MlsProvider;
use wmp_mls::OpenMlsProvider;

// ─── The fixtures (openssl, 2026-11-26) ────────────────────────────────────

/// The P-256 subscriber certificate (self-signed, CN=wallet-a) — the leaf
/// of the chain, DER.
const P256_CERT_DER: &[u8] = &[
    0x30, 0x82, 0x01, 0x48, 0x30, 0x81, 0xef, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x14, 0x58, 0x86,
    0x6a, 0xb2, 0x81, 0x94, 0x3d, 0x6d, 0xd8, 0x05, 0x13, 0x32, 0xd6, 0xb0, 0xc0, 0x9b, 0xb8, 0x1c,
    0x83, 0x2b, 0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02, 0x30, 0x13,
    0x31, 0x11, 0x30, 0x0f, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x08, 0x77, 0x61, 0x6c, 0x6c, 0x65,
    0x74, 0x2d, 0x61, 0x30, 0x1e, 0x17, 0x0d, 0x32, 0x36, 0x31, 0x31, 0x32, 0x36, 0x30, 0x35, 0x32,
    0x32, 0x34, 0x36, 0x5a, 0x17, 0x0d, 0x32, 0x36, 0x31, 0x31, 0x32, 0x37, 0x30, 0x35, 0x32, 0x32,
    0x34, 0x36, 0x5a, 0x30, 0x13, 0x31, 0x11, 0x30, 0x0f, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x08,
    0x77, 0x61, 0x6c, 0x6c, 0x65, 0x74, 0x2d, 0x61, 0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86,
    0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03,
    0x42, 0x00, 0x04, 0x53, 0x7e, 0x43, 0x65, 0x9e, 0x33, 0x8f, 0xc6, 0x66, 0x61, 0x42, 0x3d, 0x19,
    0xcf, 0x54, 0xfb, 0x64, 0x1d, 0x2b, 0x9b, 0xd4, 0xde, 0xcb, 0xba, 0x55, 0xe2, 0x30, 0x73, 0xf1,
    0x31, 0xc6, 0x8d, 0x91, 0x15, 0x5c, 0x8c, 0xbd, 0xac, 0xa9, 0x17, 0x98, 0x8b, 0xdc, 0x90, 0x4d,
    0xab, 0xe2, 0x1c, 0xf6, 0x1d, 0x1a, 0xce, 0x14, 0x8a, 0x42, 0xb0, 0x59, 0xf0, 0x95, 0x93, 0x75,
    0xcc, 0x5c, 0xe5, 0xa3, 0x21, 0x30, 0x1f, 0x30, 0x1d, 0x06, 0x03, 0x55, 0x1d, 0x0e, 0x04, 0x16,
    0x04, 0x14, 0x6a, 0x14, 0x95, 0x42, 0x33, 0x57, 0x00, 0x82, 0x04, 0x5c, 0x87, 0x2a, 0x6c, 0x24,
    0x29, 0x95, 0x91, 0xba, 0x05, 0x12, 0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04,
    0x03, 0x02, 0x03, 0x48, 0x00, 0x30, 0x45, 0x02, 0x21, 0x00, 0x9a, 0x5f, 0xe2, 0x6b, 0x55, 0xf3,
    0xbb, 0x4f, 0x3a, 0x28, 0xab, 0x30, 0x89, 0x11, 0x59, 0x6f, 0x6b, 0x19, 0xb2, 0x56, 0x57, 0x1b,
    0xad, 0xa6, 0xa9, 0x73, 0x1f, 0xe3, 0x1a, 0x96, 0x25, 0x12, 0x02, 0x20, 0x26, 0x43, 0x29, 0x63,
    0x57, 0x1e, 0x80, 0x66, 0x18, 0x74, 0x99, 0x4a, 0x4a, 0x95, 0xb0, 0xe1, 0x12, 0xb6, 0xb9, 0x0e,
    0xff, 0x6c, 0x8a, 0x6a, 0x09, 0xa2, 0x3a, 0x5f, 0x71, 0x47, 0x16, 0xd1,
];

/// The subscriber certificate's private key — PKCS#8 (RFC 5958), the
/// algorithm the leaf certifies: ecPublicKey + prime256v1 (RFC 5915).
const P256_KEY_PKCS8: &[u8] = &[
    0x30, 0x81, 0x87, 0x02, 0x01, 0x00, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02,
    0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x04, 0x6d, 0x30, 0x6b, 0x02,
    0x01, 0x01, 0x04, 0x20, 0x7c, 0x64, 0x79, 0x70, 0x10, 0x64, 0xae, 0xc2, 0x44, 0xad, 0x9f, 0xed,
    0x35, 0x72, 0xc1, 0x20, 0xda, 0x3c, 0x42, 0x11, 0x21, 0xcc, 0xc8, 0x98, 0x5c, 0xca, 0x75, 0xa0,
    0xd6, 0xe4, 0x9d, 0x51, 0xa1, 0x44, 0x03, 0x42, 0x00, 0x04, 0x53, 0x7e, 0x43, 0x65, 0x9e, 0x33,
    0x8f, 0xc6, 0x66, 0x61, 0x42, 0x3d, 0x19, 0xcf, 0x54, 0xfb, 0x64, 0x1d, 0x2b, 0x9b, 0xd4, 0xde,
    0xcb, 0xba, 0x55, 0xe2, 0x30, 0x73, 0xf1, 0x31, 0xc6, 0x8d, 0x91, 0x15, 0x5c, 0x8c, 0xbd, 0xac,
    0xa9, 0x17, 0x98, 0x8b, 0xdc, 0x90, 0x4d, 0xab, 0xe2, 0x1c, 0xf6, 0x1d, 0x1a, 0xce, 0x14, 0x8a,
    0x42, 0xb0, 0x59, 0xf0, 0x95, 0x93, 0x75, 0xcc, 0x5c, 0xe5,
];

/// The key pair's public key — the certificate SPKI's point, SEC1
/// uncompressed (the encoding the MLS credential carries).
const P256_PUBLIC_SEC1: &[u8] = &[
    0x04, 0x53, 0x7e, 0x43, 0x65, 0x9e, 0x33, 0x8f, 0xc6, 0x66, 0x61, 0x42, 0x3d, 0x19, 0xcf, 0x54,
    0xfb, 0x64, 0x1d, 0x2b, 0x9b, 0xd4, 0xde, 0xcb, 0xba, 0x55, 0xe2, 0x30, 0x73, 0xf1, 0x31, 0xc6,
    0x8d, 0x91, 0x15, 0x5c, 0x8c, 0xbd, 0xac, 0xa9, 0x17, 0x98, 0x8b, 0xdc, 0x90, 0x4d, 0xab, 0xe2,
    0x1c, 0xf6, 0x1d, 0x1a, 0xce, 0x14, 0x8a, 0x42, 0xb0, 0x59, 0xf0, 0x95, 0x93, 0x75, 0xcc, 0x5c,
    0xe5,
];

/// An Ed25519 private key — PKCS#8's Ed25519 form (RFC 8410 §7: the seed
/// rides a nested OCTET STRING under the 1.3.101.112 algorithm).
const ED_KEY_PKCS8: &[u8] = &[
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
    0x2d, 0xc7, 0xd4, 0xdf, 0x0b, 0x82, 0x50, 0x00, 0xdf, 0x91, 0x0c, 0xa4, 0x3f, 0x2d, 0x60, 0x05,
    0xb5, 0x03, 0xf2, 0x39, 0x18, 0x09, 0x54, 0xe4, 0xbc, 0x05, 0xcf, 0x2d, 0x12, 0x2e, 0xdc, 0x07,
];

/// The Ed25519 key pair's public key (RFC 8032: the verifying key).
const ED_PUBLIC: &[u8] = &[
    0x27, 0xc8, 0xed, 0x72, 0x3b, 0xaa, 0xed, 0x6d, 0x84, 0x8c, 0x6a, 0x36, 0xfc, 0x14, 0x18, 0x8d,
    0xae, 0x39, 0xd3, 0x4b, 0x30, 0x57, 0xa0, 0xf9, 0x12, 0x3c, 0xf7, 0x35, 0x75, 0xe2, 0xcc, 0xfd,
];

/// A P-384 private key, PKCS#8 — a valid key of an algorithm the wire
/// suites' certificates do not carry: the refusal case (never a silent
/// fallback that signs with a key the certificate never certified).
const P384_KEY_PKCS8: &[u8] = &[
    0x30, 0x81, 0xb6, 0x02, 0x01, 0x00, 0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02,
    0x01, 0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22, 0x04, 0x81, 0x9e, 0x30, 0x81, 0x9b, 0x02, 0x01,
    0x01, 0x04, 0x30, 0x03, 0x91, 0x6f, 0xb5, 0xa2, 0x8a, 0x82, 0x15, 0x46, 0x57, 0x00, 0x14, 0x01,
    0x3e, 0xfb, 0x0e, 0x1c, 0x93, 0xdd, 0x99, 0xde, 0xbb, 0x5e, 0xd7, 0xdc, 0x3c, 0x3a, 0xc8, 0xc0,
    0x12, 0x5f, 0xf4, 0x43, 0x00, 0x63, 0x84, 0x05, 0x7c, 0xa6, 0x4a, 0xba, 0x4b, 0x66, 0xfc, 0x2c,
    0x7b, 0x52, 0x83, 0xa1, 0x64, 0x03, 0x62, 0x00, 0x04, 0xc2, 0x4c, 0x47, 0x52, 0x69, 0x4c, 0x65,
    0x72, 0x42, 0xc1, 0xf1, 0x58, 0x5c, 0xcd, 0xeb, 0xa0, 0xed, 0x4d, 0xa9, 0xb5, 0x24, 0xf8, 0xa2,
    0x76, 0x11, 0x28, 0xff, 0x47, 0x47, 0xb1, 0x75, 0x7a, 0xee, 0x39, 0xfd, 0x2f, 0xf4, 0x18, 0x74,
    0x1a, 0x96, 0xcb, 0x3e, 0x40, 0x39, 0xd8, 0xf0, 0x9f, 0x09, 0xd6, 0x09, 0xf3, 0xed, 0x08, 0xde,
    0xea, 0x13, 0xc2, 0xad, 0x55, 0x6d, 0x99, 0xcd, 0x6e, 0xf8, 0x20, 0xad, 0x53, 0xe9, 0xc6, 0x87,
    0xbe, 0xf5, 0x3e, 0x09, 0xbc, 0x99, 0xea, 0x97, 0xec, 0xde, 0x4b, 0xe8, 0xa2, 0x81, 0xad, 0xfc,
    0xa5, 0xe8, 0x92, 0x75, 0x86, 0x71, 0xcc, 0xea, 0xd3,
];

/// A second P-256 private key — PKCS#8 (RFC 5958), openssl-minted
/// (2026-11-27) — the second member of the P-256 suite's lifecycle: a
/// basic-credential member whose signer serves the suite (issue #127:
/// the package carries the CONFIGURED signer, so a member of a 0x0002
/// group must hold a P-256 key).
const P256_KEY_B_PKCS8: &[u8] = &[
    0x30, 0x81, 0x87, 0x02, 0x01, 0x00, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02,
    0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x04, 0x6d, 0x30, 0x6b, 0x02,
    0x01, 0x01, 0x04, 0x20, 0x66, 0xa2, 0x3f, 0xac, 0x41, 0xd7, 0x93, 0x3d, 0x7d, 0x42, 0x88, 0x6c,
    0x0b, 0x7a, 0xb8, 0x6b, 0x03, 0x56, 0xa3, 0x4c, 0xa8, 0x73, 0x33, 0x6b, 0x3d, 0xa6, 0xae, 0xdf,
    0x38, 0x29, 0x18, 0xd8, 0xa1, 0x44, 0x03, 0x42, 0x00, 0x04, 0x67, 0xfb, 0x36, 0xbb, 0xc4, 0x12,
    0xca, 0xa1, 0x11, 0xf6, 0xc4, 0x9d, 0xa1, 0xbd, 0x64, 0x49, 0xc5, 0x26, 0x57, 0x0c, 0xdb, 0x98,
    0xff, 0x28, 0xfb, 0x21, 0x6d, 0x69, 0x80, 0xdd, 0xb4, 0x1f, 0xed, 0xe8, 0x31, 0xb6, 0x4c, 0xf8,
    0x9e, 0x04, 0x3c, 0xe5, 0xb4, 0xe1, 0x48, 0xcf, 0xc8, 0x06, 0xf4, 0xbc, 0xbe, 0xe4, 0xb4, 0x76,
    0xdd, 0x2c, 0x90, 0x64, 0xaa, 0xf3, 0x52, 0x84, 0x23, 0x87,
];

// ─── The tests ─────────────────────────────────────────────────────────────

/// One imported-key case: the chain (leaf first), the PKCS#8 private
/// key, the public key the leaf must sign with, and the suite that
/// matches the key's algorithm (RFC 9420 §5.1: the leaf's scheme
/// SHOULD be the ciphersuite's).
struct Case {
    name: &'static str,
    chain: Option<Vec<Vec<u8>>>,
    key: &'static [u8],
    public: &'static [u8],
    suite: i64,
}

/// RFC 9420 §5.3.1: the group the provider mints carries the signer's
/// key in its creator leaf — and that key is the certificate's own
/// public key, the openssl vector, not a fresh pair. The P-256 case is
/// the regression: before the import, a P-256 chain was signed by a
/// fresh Ed25519 key and the leaf carried the wrong public.
#[test]
fn the_leaf_signs_with_the_certificates_own_key() {
    let cases = [
        Case {
            name: "P-256",
            chain: Some(vec![P256_CERT_DER.to_vec()]),
            key: P256_KEY_PKCS8,
            public: P256_PUBLIC_SEC1,
            suite: wmp_core::mls::CIPHER_SUITE_P256_AES128_GCM,
        },
        Case {
            name: "Ed25519",
            chain: None,
            key: ED_KEY_PKCS8,
            public: ED_PUBLIC,
            suite: wmp_core::mls::CIPHER_SUITE_X25519_AES128_GCM,
        },
    ];
    for case in cases {
        let provider = OpenMlsProvider::for_identity_with_certificate_and_key(
            "wallet-a",
            case.chain.clone(),
            Some(case.key.to_vec()),
        )
        .expect("the provider mints from the certificate's key");
        let (group_id, _) = provider
            .create_group(case.suite, "", &[])
            .expect("the group mints");
        let info = provider
            .export_group_info(&group_id)
            .expect("the GroupInfo exports");

        // The oracle walk: openmls's own decoder reads the GroupInfo and
        // its ratchet tree back off the wire — the provider's strings
        // are all the provider exposes.
        use openmls::prelude::tls_codec::Deserialize as _;
        let message =
            openmls::framing::MlsMessageIn::tls_deserialize_exact(decode(&info).as_slice())
                .expect("the GroupInfo parses");
        let group_info = match message.extract() {
            openmls::framing::MlsMessageBodyIn::GroupInfo(group_info) => group_info,
            _ => panic!("the export carries a GroupInfo"),
        };
        let tree = group_info
            .extensions()
            .ratchet_tree()
            .expect("the tree rides the GroupInfo (RFC 9420 §7.2)");
        let (_, leaf) = tree
            .ratchet_tree()
            .full_leaves()
            .next()
            .expect("the creator's leaf rides the tree");
        assert_eq!(
            leaf.signature_key().as_slice(),
            case.public,
            "{}: the leaf signs with the certificate's own key",
            case.name,
        );
        // The credential the leaf carries: the X.509 chain (its content
        // ends with the leaf certificate's DER) when the chain arrives,
        // the basic identity otherwise (wmp-mls §2.2).
        let credential = leaf.credential();
        match case.chain.as_deref().map(<[Vec<u8>]>::first) {
            Some(Some(cert)) => {
                assert_eq!(
                    credential.credential_type(),
                    openmls::credentials::CredentialType::X509,
                    "{}: the credential is the certificate",
                    case.name,
                );
                assert!(
                    credential.serialized_content().ends_with(cert),
                    "{}: the credential carries the leaf certificate",
                    case.name,
                );
            }
            _ => {
                assert_eq!(
                    credential.credential_type(),
                    openmls::credentials::CredentialType::Basic,
                    "{}: the credential is the basic identity",
                    case.name,
                );
                assert_eq!(
                    credential.serialized_content(),
                    b"wallet-a",
                    "{}: the basic credential carries the identity",
                    case.name,
                );
            }
        }
    }
}

/// The certificate-keyed member's full lifecycle: the P-256 signer's
/// group — created, joined by a second member, encrypted into — must
/// work end to end, because every step's signatures (the GroupInfo's,
/// the commit's, the message's authentication) are verified by MLS
/// itself against the leaf's key (RFC 9420 §5.4, §7): a member whose
/// signer did not match its credential could not add, join or decrypt.
#[test]
fn a_certificate_signed_member_runs_the_full_group_lifecycle() {
    let a = OpenMlsProvider::for_identity_with_certificate_and_key(
        "wallet-a",
        Some(vec![P256_CERT_DER.to_vec()]),
        Some(P256_KEY_PKCS8.to_vec()),
    )
    .expect("A mints from the certificate's key");
    // B holds a P-256 key of its own (issue #127: the package carries the
    // CONFIGURED signer — a 0x0002 member signs with P-256, so the basic
    // Ed25519 shape no longer mints a fresh key beside the identity).
    let b = OpenMlsProvider::for_identity_with_certificate_and_key(
        "wallet-b",
        None,
        Some(P256_KEY_B_PKCS8.to_vec()),
    )
    .expect("B mints from its own P-256 key");
    let (group_id, _) = a
        .create_group(wmp_core::mls::CIPHER_SUITE_P256_AES128_GCM, "", &[])
        .expect("A creates on the P-256 suite");
    let package = b
        .generate_key_package(wmp_core::mls::CIPHER_SUITE_P256_AES128_GCM)
        .expect("B's package");
    let (_commit, welcome) = a
        .add_member(&group_id, &package.key_package)
        .expect("A adds B");
    let (b_group, _epoch) = b.process_welcome(&welcome).expect("B joins");

    let plaintext = b"signed by the certificate's own key".to_vec();
    let (ciphertext, _epoch) = a
        .encrypt(&group_id, &plaintext)
        .expect("A encrypts with the P-256 leaf");
    let (decrypted, _) = b
        .decrypt(&b_group, &ciphertext)
        .expect("B decrypts the certificate-signed member's message");
    assert_eq!(decrypted, plaintext, "the round trip answers the plaintext");
}

/// A key of an algorithm the suites do not carry (P-384) refuses the MLS
/// error — fail closed, never a fresh-key fallback that would sign beside
/// the certificate.
#[test]
fn an_unsupported_key_algorithm_refuses() {
    let refused = OpenMlsProvider::for_identity_with_certificate_and_key(
        "wallet-a",
        Some(vec![P256_CERT_DER.to_vec()]),
        Some(P384_KEY_PKCS8.to_vec()),
    )
    .map(|provider| provider.identity().to_owned())
    .expect_err("a P-384 key refuses");
    assert_eq!(refused.to_rpc().code, wmp_core::error::ERR_MLS_ERROR);
}

/// RFC 9420 §5.3: the leaf certificate's key is the LeafNode's
/// `signature_key`. The provider refuses, with the MLS error, each key
/// that is not the leaf's: never a fresh key that signs beside the
/// certificate. A chain without a leaf has no key to match.
#[test]
fn the_provider_refuses_a_key_that_is_not_the_leafs() {
    let chain = || vec![P256_CERT_DER.to_vec()];
    let refusals = [
        (
            "another P-256 key",
            chain(),
            Some(P256_KEY_B_PKCS8.to_vec()),
            wmp_core::binding::BindingError::Mismatch.to_string(),
        ),
        (
            "no key",
            chain(),
            None,
            "a certificate chain needs its leaf's private key (RFC 9420 §5.3)".to_owned(),
        ),
        (
            "an empty chain",
            Vec::new(),
            Some(P256_KEY_PKCS8.to_vec()),
            "an empty certificate chain names no leaf (RFC 9420 §5.3)".to_owned(),
        ),
    ];
    for (case, chain, key, reason) in refusals {
        let refused =
            OpenMlsProvider::for_identity_with_certificate_and_key("wallet-a", Some(chain), key)
                .map(|provider| provider.identity().to_owned())
                .expect_err(case)
                .to_rpc();
        assert_eq!(refused.code, wmp_core::error::ERR_MLS_ERROR, "{case}");
        let data: serde_json::Value =
            serde_json::from_str(refused.data.expect("the refusal's data").get())
                .expect("the data is JSON");
        assert_eq!(data, serde_json::json!({ "reason": reason }), "{case}");
    }
}

// ─── The test-side codec ───────────────────────────────────────────────────

/// base64url decode — the test-side twin of the provider's own codec
/// (the assertions parse what the provider serialized).
fn decode(encoded: &str) -> Vec<u8> {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = Vec::with_capacity(encoded.len() * 3 / 4);
    let mut buffer: u32 = 0;
    let mut bits = 0u32;
    for byte in encoded.bytes() {
        if byte == b'=' {
            break;
        }
        let value = ALPHABET.iter().position(|&a| a == byte).expect("base64url") as u32;
        buffer = (buffer << 6) | value;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buffer >> bits) as u8);
        }
    }
    out
}

/// The certificate-bound member's PUBLISHED package carries the
/// configured identity end to end (issue #127, RFC 9420 §5.3.1): the
/// leaf's signature key is the certificate's own key and the credential
/// is the X.509 chain — the same credential the provider's own group
/// operations use, so the group peers see the configured identity in
/// the leaf, never a self-asserted basic one beside a key the member
/// cannot sign with.
#[test]
fn a_certificate_bound_members_package_carries_the_chain_and_the_signers_key() {
    let provider = OpenMlsProvider::for_identity_with_certificate_and_key(
        "wallet-a",
        Some(vec![P256_CERT_DER.to_vec()]),
        Some(P256_KEY_PKCS8.to_vec()),
    )
    .expect("the provider mints from the certificate's key");
    let package = provider
        .generate_key_package(wmp_core::mls::CIPHER_SUITE_P256_AES128_GCM)
        .expect("the certificate's signer serves the P-256 suite");

    // The oracle walk: openmls's own wire decoder reads the package
    // back — the provider hands out only strings.
    use openmls::prelude::tls_codec::Deserialize as _;
    use openmls_traits::OpenMlsProvider as _;
    let crypto = openmls_rust_crypto::OpenMlsRustCrypto::default();
    let package_in = openmls::key_packages::KeyPackageIn::tls_deserialize_exact(
        decode(&package.key_package).as_slice(),
    )
    .expect("the package parses off the wire");
    let parsed = package_in
        .validate(
            crypto.crypto(),
            openmls::versions::ProtocolVersion::default(),
        )
        .expect("the package validates");
    let leaf = parsed.leaf_node();
    assert_eq!(
        leaf.signature_key().as_slice(),
        P256_PUBLIC_SEC1,
        "the package's leaf signs with the certificate's own key",
    );
    let credential = leaf.credential();
    assert_eq!(
        credential.credential_type(),
        openmls::credentials::CredentialType::X509,
        "the package's credential is the certificate",
    );
    assert!(
        credential.serialized_content().ends_with(P256_CERT_DER),
        "the package's credential carries the leaf certificate",
    );
}

// ─── The chain's length prefixes: the RFC 9420 §2.1.2 varint ────────────────

/// The credential content of a member configured with `chain`, read
/// back through openmls's own wire decoder (the oracle walk above). The
/// chain's leaf is the P-256 fixture, whose key the member signs with
/// (RFC 9420 §5.3); the entries after the leaf are opaque bytes.
fn credential_content(chain: Vec<Vec<u8>>) -> Vec<u8> {
    let provider = OpenMlsProvider::for_identity_with_certificate_and_key(
        "wallet-a",
        Some(chain),
        Some(P256_KEY_PKCS8.to_vec()),
    )
    .expect("the provider mints from the leaf's P-256 key");
    let package = provider
        .generate_key_package(wmp_core::mls::CIPHER_SUITE_P256_AES128_GCM)
        .expect("the P-256 signer serves the 0x0002 suite");
    use openmls::prelude::tls_codec::Deserialize as _;
    use openmls_traits::OpenMlsProvider as _;
    let crypto = openmls_rust_crypto::OpenMlsRustCrypto::default();
    let package_in = openmls::key_packages::KeyPackageIn::tls_deserialize_exact(
        decode(&package.key_package).as_slice(),
    )
    .expect("the package parses off the wire");
    let parsed = package_in
        .validate(
            crypto.crypto(),
            openmls::versions::ProtocolVersion::default(),
        )
        .expect("the package validates");
    parsed
        .leaf_node()
        .credential()
        .serialized_content()
        .to_vec()
}

/// Each certificate's length rides the MLS varint (RFC 9420 §2.1.2,
/// Table 1) — the exact prefix bytes for each boundary, straight off
/// the RFC's own worked examples and table:
///
/// - `0x25` = 37 (the RFC's own single-byte example);
/// - `0x7bbd` = 15293 (the RFC's own two-byte example);
/// - `0x43 0x36` = 822 (the interop's live case);
/// - 63/64 the one- and two-byte boundary; 16383/16384 the two- and
///   four-byte boundary — the capped write (#291) answered 16383's
///   prefix for every longer chain, and 64-127 took the one-byte form,
///   which decodes as a two-byte prefix eating the first DER byte.
#[test]
fn the_chain_lengths_ride_the_rfc9420_varint() {
    let cases: &[(usize, &[u8])] = &[
        (37, &[0x25]),
        (63, &[0x3F]),
        (64, &[0x40, 0x40]),
        (127, &[0x40, 0x7F]),
        (128, &[0x40, 0x80]),
        (822, &[0x43, 0x36]),
        (15293, &[0x7B, 0xBD]),
        (16383, &[0x7F, 0xFF]),
        (16384, &[0x80, 0x00, 0x40, 0x00]),
        (20000, &[0x80, 0x00, 0x4E, 0x20]),
    ];
    for &(len, prefix) in cases {
        let cert = vec![0xA5; len];
        let content = credential_content(vec![P256_CERT_DER.to_vec(), cert.clone()]);
        let expected = [&[0x41, 0x4C][..], P256_CERT_DER, prefix, cert.as_slice()].concat();
        assert_eq!(
            content, expected,
            "a {len}-byte certificate takes the RFC 9420 §2.1.2 varint's exact form",
        );
    }
}

/// A chain is the RFC 9420 §5.3 `Certificate certificates<V>` VECTOR:
/// each member its own varint length, concatenated in order — the
/// 332-byte fixture followed by a 16384-byte member crosses the varint's
/// two- and four-byte forms in one chain.
#[test]
fn a_chain_prefixes_each_certificate_in_order() {
    let long = vec![0x5C; 16384];
    let content = credential_content(vec![P256_CERT_DER.to_vec(), long.clone()]);
    let expected = [
        &[0x41, 0x4C][..],
        P256_CERT_DER,
        &[0x80, 0x00, 0x40, 0x00][..],
        long.as_slice(),
    ]
    .concat();
    assert_eq!(content, expected);
}

/// The chain arrives WITH its leaf's private key or not at all (#291,
/// RFC 9420 §5.3: the end-entity certificate's subjectPublicKeyInfo
/// MUST be the credential's signature key): a chain without the key
/// refuses — never a fresh Ed25519 pair minted beside the chain,
/// signing with a key the certificate never certified.
#[test]
fn a_chain_without_its_key_refuses() {
    let refused = OpenMlsProvider::for_identity_with_certificate(
        "wallet-a",
        Some(vec![P256_CERT_DER.to_vec()]),
    )
    .map(|provider| provider.identity().to_owned())
    .expect_err("the chain without its key refuses");
    assert_eq!(refused.to_rpc().code, wmp_core::error::ERR_MLS_ERROR);
    let data = refused.to_rpc().data.expect("the refusal names the key");
    let data: serde_json::Value = serde_json::from_str(data.get()).expect("JSON data");
    assert!(
        data.to_string().contains("private key"),
        "the refusal says the key is missing: {data}",
    );
    // The no-chain form still mints (the basic credential's own fresh
    // key — coherent without a certificate to bind).
    OpenMlsProvider::for_identity_with_certificate("wallet-a", None)
        .expect("the no-chain form still mints");
}
