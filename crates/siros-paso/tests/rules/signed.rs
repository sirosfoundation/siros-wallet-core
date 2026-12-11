//! Proof Metadata §7 and §8: the signed credential metadata JWT. One honest JWT per kind of issuer
//! key, its document read back; one refusal row per step, each naming its failure. The oracle is
//! §7's and §8's text.

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use siros_openid4vp::host::Timestamp;
use siros_openid4vp::json::Node;
use siros_paso::document::{Issuer, PasoDocument};
use siros_paso::rulebook::PasoType;
use siros_paso::signed::{CredentialKeys, HeldCredential, Modules, SignedFailure, TYP, verify};
use siros_paso::{RootCertificate, TestIssuerTrust, TestMetadataSignatures};
use siros_testkit::jose::{P256Scalar, compact_jws, key_jwk};
use siros_testkit::verifier::{secret_key, spaced_json};
use siros_testkit::x509;

use crate::common::{CARD_TYPE, PAY, annex, member};

const NOW: u64 = 1_780_000_000;
const ISS: &str = "https://issuer.bank.example";
const URI: &str = "https://issuer.bank.example/credential-metadata/card";

/// The key set's secret, and a key outside it.
fn issuer_key() -> P256Scalar {
    secret_key("issuer-secret-1")
}

/// The issuer's published key set: `issuer-key-1`'s public JWK, and `issuer-key-384`, siros-testkit's
/// P-384 key, which signs ES384.
fn key_set() -> Node<'static> {
    let jwk = key_jwk(&issuer_key()).expect("a JWK");
    let p384 = siros_testkit::holder::coordinates("P-384")
        .expect("the key reads")
        .expect("a P-384 key");
    Node::parse(&format!(
        r#"{{"issuer-key-1": {}, "issuer-key-384": {{"kty": "EC", "crv": "P-384", "x": "{}", "y": "{}"}}}}"#,
        jwk.json_compact(),
        URL_SAFE_NO_PAD.encode(p384.x),
        URL_SAFE_NO_PAD.encode(p384.y)
    ))
    .expect("JSON")
    .into_owned()
}

/// The JWT of these claims under this header, signed ES384 by siros-testkit's P-384 key (RFC 7515
/// §5.1, RFC 7518 §3.4).
fn jwt_es384(header: &str, claims: &str) -> String {
    let input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(header),
        URL_SAFE_NO_PAD.encode(spaced_json(claims).expect("claims"))
    );
    let signature = siros_testkit::holder::sign("ES384", input.as_bytes()).expect("signs");
    format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature))
}

/// The scalar of an x5c leaf.
fn leaf_key() -> P256Scalar {
    P256Scalar::new([5; 32]).expect("a scalar")
}

/// The DER of a leaf of this Subject under siros-testkit's root.
fn leaf(subject: &str) -> Vec<u8> {
    x509::certificate(&x509::Leaf {
        subject,
        point: x509::point(leaf_key().octets()).expect("a point"),
        dns: &[],
        uris: &[],
    })
    .expect("the root signs")
}

/// The claims of Proof Metadata A.2 for the card, `exp` past `NOW` by `ttl`.
fn claims(ttl: i64) -> String {
    let exp = i64::try_from(NOW).expect("seconds") + ttl;
    format!(
        r#"{{"iss": "{ISS}", "sub": "{CARD_TYPE}", "format": "dc+sd-jwt", "iat": {}, "exp": {exp}, "credential_metadata_uri": "{URI}", "credential_metadata": {{"transaction_data_types": {{"{PAY}": {}}}}}}}"#,
        NOW - 60,
        member(&annex("Payment.md", "A.1")[1], PAY)
    )
}

/// The JWT of these claims under this header, signed by `key`.
fn jwt(header: &str, claims: &str, key: &P256Scalar) -> String {
    compact_jws(key, header, &spaced_json(claims).expect("claims")).expect("a JWT")
}

/// A header naming its key by `kid`.
fn kid_header(kid: &str) -> String {
    format!(r#"{{"alg": "ES256", "typ": "{TYP}", "kid": "{kid}"}}"#)
}

/// A header carrying this chain, the root last.
fn x5c_header(chain: &[Vec<u8>]) -> String {
    let items: Vec<String> = chain
        .iter()
        .map(|der| format!("\"{}\"", STANDARD.encode(der)))
        .collect();
    format!(
        r#"{{"alg": "ES256", "typ": "{TYP}", "x5c": [{}]}}"#,
        items.join(", ")
    )
}

/// The wallet's modules: siros-testkit's ES256, a trust store of siros-testkit's root, `NOW`.
fn trust() -> TestIssuerTrust {
    TestIssuerTrust {
        roots: vec![RootCertificate::parse(&x509::root().expect("the root")).expect("a root")],
    }
}

fn modules(trust: &TestIssuerTrust) -> Modules<'_> {
    Modules {
        signatures: &TestMetadataSignatures,
        trust,
        now: Timestamp(NOW),
    }
}

/// A credential of the card's type whose issuer publishes `keys`.
fn keyed<'k>(keys: &'k Node<'k>) -> HeldCredential<'k> {
    HeldCredential {
        iss: ISS,
        credential_type: CARD_TYPE,
        format: "dc+sd-jwt",
        keys: CredentialKeys::KeySet(keys.as_object().expect("a key set")),
    }
}

/// §7 for each kind of issuer key: the JWT verifies, and its PaSO document reads with the JWT's
/// integrity, the credential's type, the issuer's key material and the metadata's types.
#[test]
fn a_signed_metadata_jwt_that_verifies_gives_the_credentials_paso_document() {
    let trust = trust();
    let keys = key_set();
    let keyed_jwt = jwt(&kid_header("issuer-key-1"), &claims(600), &issuer_key());
    // `main` verified ES384 metadata JWTs too (siros-transaction-data `sources/jws.rs`).
    let es384_jwt = jwt_es384(
        &format!(r#"{{"alg": "ES384", "typ": "{TYP}", "kid": "issuer-key-384"}}"#),
        &claims(600),
    );
    let root = x509::root().expect("the root");
    let own = [leaf("Bank Issuer"), root.clone()];
    let own: Vec<&[u8]> = own.iter().map(Vec::as_slice).collect();
    let chained = HeldCredential {
        keys: CredentialKeys::Chain(&own),
        ..keyed(&keys)
    };
    let chained_jwt = jwt(
        &x5c_header(&[leaf("Bank Issuer"), root.clone()]),
        &claims(600),
        &leaf_key(),
    );
    // §4 forbids an `x5c` beside a key set's `kid` alone: with x5c-based keys, a `kid` beside the
    // chain stays unread, as `main`'s siros-transaction-data left it.
    let kid_beside_chain = jwt(
        &x5c_header(&[leaf("Bank Issuer"), root.clone()])
            .replace(r#""x5c":"#, r#""kid": "issuer-key-1", "x5c":"#),
        &claims(600),
        &leaf_key(),
    );
    for (jwt, credential, chain) in [
        (&keyed_jwt, keyed(&keys), false),
        (&es384_jwt, keyed(&keys), false),
        (&chained_jwt, chained, true),
        (&kid_beside_chain, chained, true),
    ] {
        let document = verify(jwt, URI, &credential, modules(&trust)).expect("verifies");
        let node = PasoDocument::json(document.content()).expect("JSON");
        let read = PasoDocument::read(&node).expect("a PaSO document");
        assert!(
            read.integrity.matches(jwt.as_bytes()),
            "Core §6.1: W3C SRI over the JWT as served"
        );
        assert_eq!(read.credential_type, CARD_TYPE);
        assert_eq!(read.issuer.iss(), ISS);
        match (&read.issuer, chain) {
            (Issuer::KeySet { keys: read, .. }, false) => {
                assert_eq!(Some(*read), keys.as_object());
            }
            (
                Issuer::Chain {
                    root: read,
                    subject,
                    ..
                },
                true,
            ) => {
                assert_eq!(read.bytes(), root.as_slice());
                assert_eq!(subject.bytes(), x509::name("Bank Issuer").as_slice());
            }
            (other, _) => panic!("{other:?}"),
        }
        let kind = PasoType::parse(PAY).expect("PaSO's type");
        assert!(
            read.metadata(&kind)
                .is_some_and(|listed| listed.typed.is_ok())
        );
    }
}

/// One row per step of §7 and §8: each JWT is invalid, naming the step it fails.
#[test]
fn a_signed_metadata_jwt_failing_a_step_is_refused() {
    let trust = trust();
    let keys = key_set();
    let good = claims(600);
    let signed = |claims: &str| jwt(&kid_header("issuer-key-1"), claims, &issuer_key());
    let root = x509::root().expect("the root");
    let other_root = x509::certificate(&x509::Leaf {
        subject: "Other Root",
        point: x509::point(&[3; 32]).expect("a point"),
        dns: &[],
        uris: &[],
    })
    .expect("a root");
    let own = [leaf("Bank Issuer"), root.clone()];
    let own: Vec<&[u8]> = own.iter().map(Vec::as_slice).collect();
    let foreign = [leaf("Bank Issuer"), other_root.clone()];
    let foreign: Vec<&[u8]> = foreign.iter().map(Vec::as_slice).collect();
    let chain_credential = |chain| HeldCredential {
        keys: CredentialKeys::Chain(chain),
        ..keyed(&keys)
    };
    let x5c_jwt = |subject: &str, claims: &str| {
        jwt(
            &x5c_header(&[leaf(subject), root.clone()]),
            claims,
            &leaf_key(),
        )
    };
    let namespace = HeldCredential {
        credential_type: "urn:paso:sca:1",
        ..keyed(&keys)
    };
    let rows: Vec<(&str, String, HeldCredential<'_>, SignedFailure)> = vec![
        (
            "step 1",
            jwt(
                r#"{"alg": "ES256", "typ": "JWT", "kid": "issuer-key-1"}"#,
                &good,
                &issuer_key(),
            ),
            keyed(&keys),
            SignedFailure::Typ {
                typ: Some("JWT".to_owned()),
            },
        ),
        (
            "step 2",
            jwt(&kid_header("issuer-key-1"), &good, &secret_key("another")),
            keyed(&keys),
            SignedFailure::Signature,
        ),
        (
            "step 3, key set",
            jwt(&kid_header("unknown"), &good, &issuer_key()),
            keyed(&keys),
            SignedFailure::UnknownKey,
        ),
        (
            "step 3, key set: an x5c beside the kid (§4: x5c SHALL NOT be used)",
            jwt(
                &x5c_header(&[leaf("Bank Issuer"), root.clone()])
                    .replace(r#""x5c":"#, r#""kid": "issuer-key-1", "x5c":"#),
                &good,
                &issuer_key(),
            ),
            keyed(&keys),
            SignedFailure::UnknownKey,
        ),
        (
            "step 3, x5c: the JWT's chain has no path to the trust store",
            jwt(
                &x5c_header(&[leaf("Bank Issuer"), other_root.clone()]),
                &good,
                &leaf_key(),
            ),
            chain_credential(&own),
            SignedFailure::Untrusted,
        ),
        (
            "step 4",
            signed(&good.replace(ISS, "https://other.example")),
            keyed(&keys),
            SignedFailure::Issuer,
        ),
        (
            "step 5",
            signed(&claims(0)),
            keyed(&keys),
            SignedFailure::Expired,
        ),
        (
            "step 6, sub",
            signed(&good.replace(CARD_TYPE, "https://bank.example/other")),
            keyed(&keys),
            SignedFailure::Binding,
        ),
        (
            "step 6, format",
            signed(&good.replace(r#""format": "dc+sd-jwt""#, r#""format": "mso_mdoc""#)),
            keyed(&keys),
            SignedFailure::Binding,
        ),
        (
            "step 6, sub names Core §6.3's namespace",
            signed(&good.replace(CARD_TYPE, "urn:paso:sca:1")),
            namespace,
            SignedFailure::Binding,
        ),
        (
            "step 6, the JWT's leaf has another Subject",
            x5c_jwt("Other Issuer", &good),
            chain_credential(&own),
            SignedFailure::ForeignChain,
        ),
        (
            "step 6, the credential's chain has no path to the trust store",
            x5c_jwt("Bank Issuer", &good),
            chain_credential(&foreign),
            SignedFailure::CredentialChain,
        ),
        (
            "§8",
            signed(&good.replace(URI, "https://issuer.bank.example/elsewhere")),
            keyed(&keys),
            SignedFailure::Uri,
        ),
        (
            "§4: credential_metadata",
            signed(&good.replace(r#""credential_metadata":"#, r#""other_metadata":"#)),
            keyed(&keys),
            SignedFailure::Member {
                member: "credential_metadata",
            },
        ),
        (
            "§4: iat",
            signed(&good.replace(&format!(r#""iat": {}, "#, NOW - 60), "")),
            keyed(&keys),
            SignedFailure::Member { member: "iat" },
        ),
        (
            "§3: transaction_data_types",
            signed(&good.replace(r#""transaction_data_types":"#, r#""other_types":"#)),
            keyed(&keys),
            SignedFailure::Member {
                member: "credential_metadata.transaction_data_types",
            },
        ),
    ];
    for (step, jwt, credential, failure) in rows {
        assert_eq!(
            verify(&jwt, URI, &credential, modules(&trust)),
            Err(failure),
            "{step}"
        );
    }
}
