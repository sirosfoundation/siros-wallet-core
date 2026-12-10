//! Trust anchors and the identifiers they may vouch for (wmp-core §8.2.2,
//! spec #77): each anchor roots certificate chains and lists the
//! participant identifiers it may vouch for — an entry is a literal prefix
//! or, for the DNS-based scheme, a domain entry matching on a label
//! boundary — and an anchor whose list is empty vouches for nothing.

/// The DNS-based identifier scheme whose entries match on a label boundary
/// (wmp-core §8.2.2): `x509:san:dns:`.
pub const DNS_IDENTIFIER_PREFIX: &str = "x509:san:dns:";

/// One trust anchor (wmp-core §8.2.2): the certificates it roots, and the
/// identifiers it may vouch for.
///
/// The roots are pinned DER certificates, leaf-anchored chains verified
/// against them (the transport's proof verifier names the exact chain
/// checks it runs); an anchor whose [`Anchor::identifiers`] list is empty
/// vouches for **nothing** — fail closed.
#[derive(Debug, Clone)]
pub struct Anchor {
    /// The root certificates this anchor roots, DER, each exactly the
    /// certificate a chain must terminate in.
    pub roots: Vec<Vec<u8>>,
    /// The entries this anchor may vouch for, each a literal prefix or,
    /// for the DNS-based scheme, a domain entry (§8.2.2's two forms; see
    /// [`IdentifierEntries::vouches_for`]). An empty list vouches for
    /// nothing.
    pub identifiers: IdentifierEntries,
}

/// The entries listing the identifiers one anchor may vouch for
/// (wmp-core §8.2.2). An entry has one of two forms:
///
/// - a **literal prefix**, which matches every identifier that begins with
///   it, character for character (`did:web:example.eu:` matches
///   `did:web:example.eu:alice`); or
/// - for the DNS-based scheme, a **domain entry**
///   `x509:san:dns:example.eu`, which matches the name `example.eu` and
///   every name below it, on a label boundary (`alice.example.eu` matches;
///   `notexample.eu` does not). A wildcard character in an entry has no
///   meaning and is not interpreted.
///
/// An identifier outside every entry is refused as in §8.2.1, whatever its
/// credential verified against.
#[derive(Debug, Clone, Default)]
pub struct IdentifierEntries(pub Vec<String>);

impl IdentifierEntries {
    /// Whether `identifier` is inside the entries (wmp-core §8.2.2). An
    /// empty list vouches for nothing.
    #[must_use]
    pub fn vouches_for(&self, identifier: &str) -> bool {
        self.0
            .iter()
            .any(|entry| entry_vouches_for(entry, identifier))
    }
}

/// Whether one entry vouches for one identifier (wmp-core §8.2.2).
fn entry_vouches_for(entry: &str, identifier: &str) -> bool {
    if let (Some(domain), Some(name)) = (
        entry.strip_prefix(DNS_IDENTIFIER_PREFIX),
        identifier.strip_prefix(DNS_IDENTIFIER_PREFIX),
    ) {
        // The DNS form: a name and every name below it, on a label
        // boundary. The wildcard has no meaning; it is a character that a
        // DNS label never carries, so a wildcarded entry matches only the
        // literal name that spells it.
        return name == domain || name.ends_with(&format!(".{domain}"));
    }
    // The literal form: character for character from the front.
    identifier.starts_with(entry)
}
