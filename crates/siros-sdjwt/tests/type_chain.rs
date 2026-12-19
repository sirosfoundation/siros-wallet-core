//! SD-JWT VC §§5–6. Type identity and integrity bind each link before inheritance.

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use sha2::{Digest, Sha256};
use siros_openid4vp::ids::CredentialType;
use siros_openid4vp::json::{self, Node};
use siros_sdjwt::SdJwt;
use siros_sdjwt::type_metadata::{ExtendError, ResolveError, resolve};

fn credential(payload: &str) -> SdJwt {
    let header = URL_SAFE_NO_PAD.encode(r#"{"alg":"ES256","typ":"dc+sd-jwt"}"#);
    let payload = URL_SAFE_NO_PAD.encode(payload);
    SdJwt::parse(&format!("{header}.{payload}.AA~")).unwrap()
}

fn pin(text: &str) -> String {
    format!("sha256-{}", STANDARD.encode(Sha256::digest(text)))
}

#[test]
fn each_pin_binds_original_bytes_and_ancestors_are_nearest_first() {
    let base = include_str!("data/figure-19-base-type-metadata.json");
    let child = include_str!("data/figure-20-child-type-metadata.json");
    let leaf = format!(
        r#"{{"vct":"leaf","extends":"https://example.com/custom-type-metadata",
             "extends#integrity":"{}"}}"#,
        pin(child)
    );
    let issued = credential(&format!(
        r#"{{"vct":"leaf","vct#integrity":"{}"}}"#,
        pin(&leaf)
    ));
    let chain = |leaf: &str, child: &str| {
        resolve(&issued, |vct| match vct {
            "leaf" => Some(leaf.as_bytes()),
            "https://example.com/custom-type-metadata" => Some(child.as_bytes()),
            "https://example.com/base-type-metadata" => Some(base.as_bytes()),
            _ => None,
        })
        .map(|effective| {
            let (document, ancestors) = effective.into_parts();
            (document.into_owned(), ancestors)
        })
    };
    let (effective, ancestors) = chain(&leaf, child).unwrap();
    assert_eq!(
        ancestors
            .iter()
            .map(CredentialType::as_str)
            .collect::<Vec<_>>(),
        [
            "https://example.com/custom-type-metadata",
            "https://example.com/base-type-metadata"
        ]
    );
    let expected =
        Node::parse(include_str!("data/figure-21-effective-claim-metadata.json")).unwrap();
    assert_eq!(effective.get("claims"), expected.get("claims"));
    assert_eq!(effective.get("vct").and_then(Node::as_str), Some("leaf"));
    assert_eq!(effective.get("extends#integrity"), None);
    for changed in [
        chain(&format!(" {leaf}"), child),
        chain(&leaf, &format!(" {child}")),
    ] {
        assert_eq!(changed.unwrap_err(), ResolveError::Integrity);
    }
}

#[test]
fn no_partial_chain_can_establish_ancestry() {
    let issued = credential(r#"{"vct":"leaf"}"#);
    let leaf = br#"{"vct":"leaf","extends":"parent"}"#;
    let chain = |parent: Option<&[u8]>| {
        resolve(&issued, |kind| match kind {
            "leaf" => Some(leaf.as_slice()),
            "parent" => parent,
            _ => None,
        })
        .unwrap_err()
    };
    assert!(matches!(chain(None), ResolveError::Missing { vct } if vct.as_str() == "parent"));
    assert_eq!(chain(Some(br#"{"vct":"other"}"#)), ResolveError::Identity);
    assert_eq!(
        chain(Some(br#"{"vct":"parent","extends":"leaf"}"#)),
        ResolveError::Cycle
    );
    assert_eq!(
        chain(Some(br#"{"vct":"parent","extends":false}"#)),
        ResolveError::Reference
    );
}

#[test]
fn a_leaf_cannot_erase_a_grandparents_mandatory_constraint() {
    let issued = credential(r#"{"vct":"leaf"}"#);
    let error = resolve(&issued, |kind| {
        Some(match kind {
            "leaf" => {
                br#"{"vct":"leaf","extends":"middle","claims":[{"path":["id"],"mandatory":null}]}"#
            }
            "middle" => br#"{"vct":"middle","extends":"root"}"#,
            "root" => br#"{"vct":"root","claims":[{"path":["id"],"mandatory":true}]}"#,
            _ => return None,
        })
    })
    .unwrap_err();
    assert!(matches!(
        error,
        ResolveError::Extension(ExtendError::Mandatory { .. })
    ));
}

#[test]
fn a_distinct_parent_at_every_step_still_terminates() {
    let issued = credential(r#"{"vct":"0"}"#);
    let documents: Vec<_> = (0..=json::MAX_DEPTH)
        .map(|i| format!(r#"{{"vct":"{i}","extends":"{}"}}"#, i + 1))
        .collect();
    let error = resolve(&issued, |kind| {
        documents
            .get(kind.parse::<usize>().ok()?)
            .map(String::as_bytes)
    })
    .unwrap_err();
    assert_eq!(error, ResolveError::Limit);
}
