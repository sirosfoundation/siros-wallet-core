//! The FFI surface's e2e (the wmp-mls spec): the same functions the
//! Kotlin/Swift wallets drive, round-tripped in Rust — a member creates
//! a group, a second member joins by the Welcome, and the two
//! encrypt/decrypt to each other through the epoch keys.
//!
//! The engine's own handler surface (the `wmp.mls.*` methods) rides
//! `mls_e2e.rs`; this tests the SDK surface the wallets embed.

use engine_adapter_sdk::mls::{MlsException, WmpMls};

/// The X25519 suite (0x0001, the MUST).
const SUITE: i64 = 1;

fn member(identity: &str) -> WmpMls {
    WmpMls::new(identity.to_owned()).expect("the provider mints")
}

/// base64url decode (the test-side twin of the provider's codec): the
/// KeyPackageRef comparison reads the package's wire bytes back.
fn decode(encoded: &str) -> Vec<u8> {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = Vec::with_capacity(encoded.len() * 3 / 4);
    let mut buffer: u32 = 0;
    let mut bits = 0u32;
    for byte in encoded.bytes() {
        if byte == b'=' {
            break;
        }
        let value = ALPHABET.iter().position(|&a| a == byte).unwrap() as u32;
        buffer = (buffer << 6) | value;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buffer >> bits) & 0xff) as u8);
        }
    }
    out
}

#[test]
fn a_create_adds_a_member_who_joins_and_reads_the_epoch() {
    let alice = member("alice");
    let bob = member("bob");

    // The group (spec §3.1): the create mints alone, epoch 0.
    let group = alice.create_group(SUITE).expect("the group mints");
    assert_eq!(group.epoch, 0);
    // The id: the group's own MLS GroupId (base64url), NOT a provider
    // mint — the same id the joiner's process_welcome answers.
    assert!(!group.group_id.is_empty() && !group.group_id.starts_with("grp-"));

    // The GroupInfo export (spec §3.1's `group_info` create param, issue
    // #108): the serialized MlsMessageOut, base64url, with the ratchet
    // tree — the param the peer's group-create validator demands.
    let info = alice
        .export_group_info(group.group_id.clone())
        .expect("the group info exports");
    assert!(!info.is_empty(), "the export is non-empty");
    assert!(
        !info.starts_with("grp-") && !info.contains(' '),
        "the export is base64url wire bytes, not an id: {info}"
    );

    // Bob's KeyPackage (spec §2.3) — the add flow's input. The id is
    // the KeyPackageRef of the package's own bytes (RFC 9420 §5.2,
    // spec #63) — computed by wmp-core's ref of the decoded package,
    // never a provider-local mint (a `kp-` prefix asserted the old
    // counter mint).
    let package = bob.generate_key_package(SUITE).expect("the package mints");
    assert!(package.key_package.len() > 32);
    let package_bytes = decode(&package.key_package);
    assert_eq!(
        package.id,
        wmp_core::mls::key_package_ref(&package_bytes).expect("the ref computes"),
        "the id is the package's KeyPackageRef (spec #63)"
    );

    // The add (spec §3.3): the commit merged into Alice's group, the
    // Welcome for Bob.
    let staged = alice
        .add_member(group.group_id.clone(), package.key_package)
        .expect("the add stages");
    assert!(!staged.commit.is_empty());
    assert!(!staged.welcome.is_empty());

    // Bob joins (spec §3.2): the Welcome processes, the epoch answers.
    let joined = bob
        .process_welcome(staged.welcome)
        .expect("the welcome joins");
    assert!(joined.epoch >= 1, "the join answers the post-add epoch");
}

#[test]
fn two_members_round_trip_a_message() {
    let alice = member("alice");
    let bob = member("bob");
    let group = alice.create_group(SUITE).expect("the group mints");
    let package = bob.generate_key_package(SUITE).expect("the package mints");
    let staged = alice
        .add_member(group.group_id.clone(), package.key_package)
        .expect("the add stages");
    bob.process_welcome(staged.welcome)
        .expect("the welcome joins");

    // The message (spec §4.1): Alice encrypts to the epoch key, Bob
    // decrypts. MLS ratchets: Alice's own provider refuses her own
    // ciphertext (the recipient's provider answers).
    let plaintext = b"hello from alice, under the epoch key".to_vec();
    let sent = alice
        .encrypt(group.group_id.clone(), plaintext.clone())
        .expect("the message encrypts");
    assert!(sent.epoch >= 1);
    assert!(!sent.ciphertext.is_empty());

    let received = bob
        .decrypt(group.group_id.clone(), sent.ciphertext.clone())
        .expect("the message decrypts");
    assert_eq!(received.plaintext, plaintext);
    assert_eq!(received.epoch, sent.epoch);

    // Her own ciphertext back to herself refuses (MLS ratchets).
    let own = alice.decrypt(group.group_id, sent.ciphertext);
    assert!(own.is_err(), "own ciphertexts do not decrypt");
}

#[test]
fn a_removal_excludes_the_member() {
    let alice = member("alice");
    let bob = member("bob");
    let group = alice.create_group(SUITE).expect("the group mints");
    let package = bob.generate_key_package(SUITE).expect("the package mints");
    let staged = alice
        .add_member(group.group_id.clone(), package.key_package)
        .expect("the add stages");
    let joined = bob
        .process_welcome(staged.welcome)
        .expect("the welcome joins");

    // The removal (spec §3.4): the commit cryptographically excludes Bob;
    // the group advanced an epoch (his provider needs the commit to keep
    // following, but the NEXT message will not decrypt for him).
    let commit = alice
        .remove_member(group.group_id.clone(), "bob".to_owned())
        .expect("the removal stages");
    let advanced = bob
        .process_commit(joined.group_id.clone(), commit)
        .expect("the commit processes");
    assert!(advanced > joined.epoch, "the epoch advanced");
}

#[test]
fn unknown_group_operations_refuse() {
    let alice = member("alice");
    match alice.encrypt("grp-none".to_owned(), vec![1, 2, 3]) {
        Err(MlsException::Refused(detail)) => {
            assert!(
                detail.contains("unknown group"),
                "the refusal names the cause: {detail}"
            );
        }
        other => panic!("the unknown group refuses, got {other:?}"),
    }
    // The GroupInfo export refuses the same (the provider's unknown-group
    // answer, the surface's own share of the refusal rule).
    match alice.export_group_info("grp-none".to_owned()) {
        Err(MlsException::Refused(detail)) => {
            assert!(
                detail.contains("unknown group"),
                "the export refusal names the cause: {detail}"
            );
        }
        other => panic!("the unknown group's export refuses, got {other:?}"),
    }
    // An empty identity mints fine (the member names itself nothing — MLS
    // basic credentials carry it); NOT a refusal surface. The guard here
    // is the constructor's fallibility itself (a keypair failure refuses).
    let _ = WmpMls::new(String::new()).expect("an empty identity mints");
}

#[test]
fn the_identity_answers_its_constructor() {
    let alice = member("alice@example");
    assert_eq!(alice.identity(), "alice@example");
}
