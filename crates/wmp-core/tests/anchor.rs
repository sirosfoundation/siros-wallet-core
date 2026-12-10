//! The trust anchor's identifier entries (wmp-core §8.2.2, spec #77): the
//! two entry forms and their boundaries — the literal prefix
//! character-for-character, the DNS domain entry on a label boundary —
//! and the fail-closed rule: an anchor with no entries vouches for
//! nothing. The matrix is §8.2.2's own shapes, the mirror of go-wmp #87's
//! `TestAnchorIdentifierEntries`.

use wmp_core::anchor::IdentifierEntries;

/// One entry's shape: what it vouches for and what it does not (§8.2.2).
#[test]
fn the_identifier_entry_forms_and_their_boundaries() {
    let cases = [
        // The literal prefix: character for character from the front.
        ("did:web:example.eu:", "did:web:example.eu:alice", true),
        ("did:web:example.eu:", "did:web:example.eu:", true),
        ("did:web:example.eu:", "did:web:example.com:alice", false),
        // The DNS domain entry: the name and every name below it, on a
        // label boundary.
        ("x509:san:dns:example.eu", "x509:san:dns:example.eu", true),
        (
            "x509:san:dns:example.eu",
            "x509:san:dns:alice.example.eu",
            true,
        ),
        (
            "x509:san:dns:example.eu",
            "x509:san:dns:deep.alice.example.eu",
            true,
        ),
        (
            "x509:san:dns:example.eu",
            "x509:san:dns:notexample.eu",
            false,
        ),
        (
            "x509:san:dns:example.eu",
            "x509:san:dns:example.eu.evil.com",
            false,
        ),
        ("x509:san:dns:example.eu", "x509:san:dns:example.com", false),
        // A wildcard has no meaning and is not interpreted (§8.2.2): it
        // matches only the literal name that spells it.
        (
            "x509:san:dns:*.example.eu",
            "x509:san:dns:alice.example.eu",
            false,
        ),
    ];
    for (entry, identifier, want) in cases {
        let entries = IdentifierEntries(vec![entry.to_owned()]);
        assert_eq!(
            entries.vouches_for(identifier),
            want,
            "entry {entry:?} vouches for {identifier:?}"
        );
    }
}

/// An anchor with no entries vouches for nothing (§8.2.2's fail-closed
/// rule) — whatever the credential verified against.
#[test]
fn an_anchor_with_no_entries_vouches_for_nothing() {
    let empty = IdentifierEntries::default();
    assert!(!empty.vouches_for("did:web:example.eu:alice"));
    assert!(!empty.vouches_for("x509:san:dns:alice.example.eu"));
}
