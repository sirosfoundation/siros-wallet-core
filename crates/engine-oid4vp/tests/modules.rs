#![cfg(feature = "present")]

//! The core path's host modules against independent oracles: RFC 7515 A.3's ES256 example, and
//! siros-testkit's JWE double, which decrypts and encrypts by its own ECDH-ES, Concat KDF and
//! AES-GCM (RFC 7518 §4.6).

use engine_oid4vp::{EngineHaip, EngineRequestDecryption};
use siros_openid4vp::host::{Haip, RequestDecryption, SignatureInvalid};
use siros_openid4vp::jose::{CompactJwe, CompactJws, PublicJwk, VerificationKey};
use siros_openid4vp::json::Node;
use siros_openid4vp::request::{AgreeableKey, ContentEncryption};
use siros_testkit::jose::{encrypt_to, Zip};
use siros_testkit::TestRequestDecryption;

/// RFC 7515 A.3.1: the JWS in compact serialization, and its key.
const A3_JWS: &str = "eyJhbGciOiJFUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ.DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU1Q";
const A3_KEY: &str = r#"{"kty":"EC","crv":"P-256","x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"}"#;

fn key(jwk: &str) -> VerificationKey {
    VerificationKey::of(PublicJwk::parse(Node::parse(jwk).expect("a JWK")).expect("a public JWK"))
}

#[test]
fn es256_verifies_rfc_7515_a3_and_refuses_a_flipped_bit() {
    let jws = CompactJws::parse(A3_JWS).expect("A.3's JWS");
    assert_eq!(EngineHaip.verify(&key(A3_KEY), &jws.signed()), Ok(()));
    // One bit of R flipped: the signature's first base64url character `D` (3) becomes `C` (2).
    let flipped = A3_JWS.replace(".DtEh", ".CtEh");
    let jws = CompactJws::parse(flipped.as_str()).expect("a JWS");
    assert_eq!(
        EngineHaip.verify(&key(A3_KEY), &jws.signed()),
        Err(SignatureInvalid)
    );
}

#[test]
fn a_jwe_sealed_to_the_doubles_key_decrypts_under_the_double() {
    let drawn = TestRequestDecryption.ephemeral_key().expect("a key");
    let mut jwk = drawn.public().object().clone();
    jwk.set(
        std::borrow::Cow::Borrowed("kid"),
        Node::String(std::borrow::Cow::Borrowed("wallet-1")),
    );
    jwk.set(
        std::borrow::Cow::Borrowed("alg"),
        Node::String(std::borrow::Cow::Borrowed("ECDH-ES")),
    );
    let node = Node::Object(jwk);
    let agreeable = AgreeableKey::of(&node).expect("an agreeable key");
    for enc in [ContentEncryption::A128GCM, ContentEncryption::A256GCM] {
        let sealed = EngineHaip
            .encrypt_jwe(&agreeable, enc, br#"{"vp_token":{},"state":"s"}"#)
            .expect("sealed");
        let jwe = CompactJwe::parse(sealed.as_str(), &TestRequestDecryption.decrypts())
            .expect("a JWE the double reads");
        let key = TestRequestDecryption
            .ephemeral_key()
            .expect("the double's key");
        let plaintext = TestRequestDecryption
            .decrypt(key, &jwe)
            .expect("the double decrypts");
        assert_eq!(plaintext, br#"{"vp_token":{},"state":"s"}"#, "{enc:?}");
        let header = jwe.header();
        assert_eq!(
            header.get("enc").and_then(Node::as_str),
            Some(enc.as_str()),
            "RFC 7516 §4.1.2"
        );
        assert_eq!(header.get("kid").and_then(Node::as_str), Some("wallet-1"));
    }
}

#[test]
fn a_jwe_the_double_seals_decrypts_under_the_modules_key() {
    let module = EngineRequestDecryption::seeded([7; 32]);
    for (enc, zip) in [
        ("A128GCM", Zip::None),
        ("A256GCM", Zip::None),
        ("A256GCM", Zip::Def),
    ] {
        let drawn = module.ephemeral_key().expect("a key");
        let jwk = Node::Object(drawn.public().object().clone());
        let jwe = encrypt_to(&jwk, enc, zip, b"the Request Object").expect("seals");
        let jwe = CompactJwe::parse(jwe.as_str(), &module.decrypts()).expect("a JWE");
        assert_eq!(
            module.decrypt(drawn, &jwe).expect("decrypts"),
            b"the Request Object",
            "{enc} {zip:?}"
        );
    }
}
