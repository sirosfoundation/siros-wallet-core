//! The published KeyPackage `id` rule (wmp-mls §2.3, spec #63): the id
//! is the RFC 9420 KeyPackageRef — base64url without padding, computed
//! from the `key_package` — and a recipient of a published list
//! recomputes it, never trusting the `id` the list carries. The ref
//! computation's own oracle is openmls, in the wmp-mls crate's
//! round-trip test; these fixtures pin the recipient-side refusals.

use wmp_core::mls::{new_key_package, validate_key_packages, KeyPackage};

/// An encoded KeyPackage naming suite `suite` over `payload` — the
/// four-byte header (version and cipher_suite, RFC 9420 §10) the ref
/// reads its hash from.
fn encoded(suite: u16, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![0x00, 0x00];
    out.extend_from_slice(&suite.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// One published entry over an encoded package.
fn entry(package: &[u8]) -> KeyPackage {
    new_key_package(package).expect("the entry builds")
}

/// The refusals of [`validate_key_packages`] (wmp-mls §2.3, spec #63),
/// one fixture per rule, and the accepting case.
#[test]
fn the_recipient_recomputes_each_id() {
    let package = encoded(0x0001, b"the package bytes");
    // The accepting case: an entry whose id is its package's ref.
    assert!(validate_key_packages(&[entry(&package)]).is_ok());
    // A lying id: the entry is invalid, whatever its key_package says.
    let mut lied = entry(&package);
    lied.id = "not-the-ref".to_owned();
    assert!(validate_key_packages(&[lied]).is_err());
    // An entry with no key_package at all.
    let empty = KeyPackage {
        id: String::new(),
        cipher_suite: 1,
        key_package: String::new(),
        expires: String::new(),
    };
    assert!(validate_key_packages(&[empty]).is_err());
    // An undecodable key_package.
    let mut undecodable = entry(&package);
    undecodable.key_package = "not!base64".to_owned();
    assert!(validate_key_packages(&[undecodable]).is_err());
    // A package shorter than its own header names no suite.
    let mut short = entry(&package);
    short.key_package = "QUJD".to_owned(); // "ABC", three bytes
    assert!(validate_key_packages(&[short]).is_err());
    // Padding inside the input must never be stripped to recover a valid package.
    let mut embedded = entry(&package);
    embedded.key_package.insert(2, '=');
    assert!(validate_key_packages(&[embedded]).is_err());
    // A package naming an unknown suite cannot be hashed: the entry is
    // shaped like one over a known suite, but its key_package names
    // the unknown one.
    let mut unknown = entry(&package);
    unknown.key_package = wmp_core::token::base64url_unpadded(&encoded(0x0099, b"none"));
    unknown.cipher_suite = 0x0099;
    assert!(validate_key_packages(&[unknown]).is_err());
    // The empty list carries no entries to refuse.
    assert!(validate_key_packages(&[]).is_ok());
}

/// The id is base64url without padding (wmp-mls §2.3): a 33-byte
/// package hashes to 32 SHA-256 bytes — 43 base64url characters and no
/// `=` tail.
#[test]
fn the_id_is_unpadded_base64url() {
    let package = encoded(0x0002, &[0x42; 33]);
    let entry = entry(&package);
    assert_eq!(entry.id.len() % 4, 3, "43 characters of a 32-byte hash");
    assert!(
        !entry.id.contains('='),
        "the id carries no padding: {}",
        entry.id
    );
    assert!(
        entry
            .id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'),
        "the id is base64url"
    );
}

/// The ref is a function of the package bytes: two packages of one
/// suite name different refs, and the same package under another suite
/// names another too (the suite names the hash, RFC 9420 §5.2).
#[test]
fn the_ref_follows_the_bytes_and_the_suite() {
    let one = encoded(0x0001, b"package-a");
    let two = encoded(0x0001, b"package-b");
    let other_suite = encoded(0x0002, b"package-a");
    let ids = [entry(&one), entry(&two), entry(&other_suite)]
        .iter()
        .map(|e| e.id.clone())
        .collect::<Vec<_>>();
    assert_eq!(ids.len(), 3);
    assert_ne!(ids[0], ids[1], "different bytes name different refs");
    assert_ne!(
        ids[0], ids[2],
        "a different suite hashes with a different function"
    );
}
