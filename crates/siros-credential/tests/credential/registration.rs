//! K1/R-G6: registration projections exclude nym_auth's undisclosable
//! attributes, and diagnostics never expose claim values.

use siros_codec::cbor::Value as Cbor;
use siros_credential::{ClaimTree, NYM_AUTH_MDOC_DOCTYPE, NYM_AUTH_UNDISCLOSABLE};

use super::common::{credential, mdoc_typed, ISSUER};

fn nym_tree() -> ClaimTree {
    let data = mdoc_typed(
        vec![
            ("ssc", Cbor::Bytes(b"SECRET-SSC".to_vec())),
            ("psc", Cbor::Bytes(b"SECRET-PSC".to_vec())),
            ("secret_seed", Cbor::Bytes(b"SECRET-SEED".to_vec())),
            ("birth_date", Cbor::text("2000-01-01")),
            ("given_name", Cbor::text("Alice Example")),
        ],
        "2026-01-01T00:00:00Z",
        "2027-01-01T00:00:00Z",
        ISSUER,
        NYM_AUTH_MDOC_DOCTYPE,
    );
    let credential = credential("mso_mdoc", &data);
    ClaimTree::of(&credential).expect("the registration projection parses")
}

#[test]
fn nym_auth_undisclosable_attributes_never_reach_the_projection() {
    let tree = nym_tree();
    let root = tree.to_cbor();
    let Cbor::Map(namespaces) = &root else {
        panic!("an mdoc projection has namespace maps")
    };
    let mut names = Vec::new();
    for (_, namespace) in namespaces {
        let Cbor::Map(elements) = namespace else {
            panic!("a namespace holds an element map")
        };
        names.extend(elements.iter().filter_map(|(name, _)| match name {
            Cbor::Text(name) => Some(name.as_str()),
            _ => None,
        }));
    }
    for name in NYM_AUTH_UNDISCLOSABLE {
        assert!(!names.contains(&name), "{name} leaked into registration");
    }
    assert!(names.contains(&"given_name"));
}

#[test]
fn debug_redacts_claim_values_for_every_credential_type() {
    let tree = nym_tree();
    let debug = format!("{tree:?}");
    for secret in [
        "SECRET-SSC",
        "SECRET-PSC",
        "SECRET-SEED",
        "2000-01-01",
        "Alice Example",
    ] {
        assert!(!debug.contains(secret), "Debug exposed {secret}");
    }

    // Redaction is not conditioned on nym_auth filtering: an ordinary
    // credential's claim values are private in diagnostics too.
    let ordinary = mdoc_typed(
        vec![("given_name", Cbor::text("Ordinary Secret"))],
        "2026-01-01T00:00:00Z",
        "2027-01-01T00:00:00Z",
        ISSUER,
        "org.example.other.1",
    );
    let credential = credential("mso_mdoc", &ordinary);
    let tree = ClaimTree::of(&credential).expect("ordinary projection parses");
    assert!(tree
        .to_cbor()
        .encode()
        .windows(b"Ordinary Secret".len())
        .any(|window| window == b"Ordinary Secret"));
    assert!(!format!("{tree:?}").contains("Ordinary Secret"));
}
