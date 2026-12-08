//! wmp-invitation §2.3: the invitation signature is a detached compact JWS
//! with `b64: false` and `crit: ["b64"]`. It covers the RFC 8785 form of
//! every field except `signature`, UTF-8 encoded. Two oracles stand apart
//! from the signer: Python's JSON output gives the payload, and RustCrypto's
//! ECDSA checks the signature over the RFC 7797 signing input.

use engine_adapter_server::invitation::{InvitationKey, SignatureRefusal};
use wmp_core::invitation::{decode_base64url, Invitation, InvitationError};

/// The payload of [`invitation`], from Python's sorted compact output. It
/// equals RFC 8785 for string members with ASCII keys:
///
/// ```text
/// python3 -c 'import json; print(json.dumps({"provider":"https://wallet.example.com",
///   "sender":"acme/alice","nonce":"inv-AAECAwQFBgcICQoLDA0ODw",
///   "relay":"https://wallet.example.com/wmp","purpose":"session",
///   "label":"Bjørn’s wallet","expires_at":"2026-12-08T12:00:00Z"},
///   sort_keys=True, separators=(",",":"), ensure_ascii=False))'
/// ```
const PAYLOAD: &str = r#"{"expires_at":"2026-12-08T12:00:00Z","label":"Bjørn’s wallet","nonce":"inv-AAECAwQFBgcICQoLDA0ODw","provider":"https://wallet.example.com","purpose":"session","relay":"https://wallet.example.com/wmp","sender":"acme/alice"}"#;

fn invitation() -> Invitation {
    Invitation {
        provider: "https://wallet.example.com".to_owned(),
        sender: "acme/alice".to_owned(),
        nonce: "inv-AAECAwQFBgcICQoLDA0ODw".to_owned(),
        relay: "https://wallet.example.com/wmp".to_owned(),
        purpose: "session".to_owned(),
        label: "Bjørn’s wallet".to_owned(),
        expires_at: Some("2026-12-08T12:00:00Z".to_owned()),
        ..Invitation::default()
    }
}

fn key() -> InvitationKey {
    InvitationKey::generate().expect("the key")
}

fn signed(key: &InvitationKey) -> Invitation {
    let mut invitation = invitation();
    key.sign(&mut invitation).expect("the key signs");
    invitation
}

#[test]
fn the_signature_is_a_detached_unencoded_jws_over_the_jcs_payload() {
    let key = key();
    let invitation = signed(&key);
    let (protected, signature) = invitation
        .signature
        .split_once("..")
        .expect("the compact detached form");
    let header: serde_json::Value =
        serde_json::from_slice(&decode_base64url(protected).expect("base64url")).expect("JSON");
    assert_eq!(
        header,
        serde_json::json!({
            "alg": "ES256",
            "kid": key.kid(),
            "b64": false,
            "crit": ["b64"],
        })
    );
    // RFC 7797 §3: with `b64: false`, the signing input is the protected
    // header's base64url, a period, and the payload octets as they are.
    // RFC 7518 §3.4: an ES256 signature is R and S, 32 octets each.
    use p256::ecdsa::signature::Verifier as _;
    let public: serde_json::Value = serde_json::from_str(key.public_jwk_json()).expect("the JWK");
    let coordinate = |name: &str| {
        decode_base64url(public[name].as_str().expect("a coordinate")).expect("base64url")
    };
    let point = [vec![0x04], coordinate("x"), coordinate("y")].concat();
    let verifying = p256::ecdsa::VerifyingKey::from_sec1_bytes(&point).expect("a P-256 point");
    let signature =
        p256::ecdsa::Signature::from_slice(&decode_base64url(signature).expect("base64url"))
            .expect("R and S");
    let input = [protected.as_bytes(), b".", PAYLOAD.as_bytes()].concat();
    verifying
        .verify(&input, &signature)
        .expect("the signature covers the oracle's payload");
    assert_eq!(key.verify(&invitation), Ok(()));
}

/// One fixture per refusal of the verifier, and the signer's refusal of an
/// `x509:san:*` sender, whose header §2.3 requires to carry `x5c`.
#[test]
fn each_broken_signature_refuses_with_its_cause() {
    let key = key();
    let honest = signed(&key);
    let (protected, signature) = honest.signature.split_once("..").expect("detached");

    let mut attached = honest.clone();
    attached.signature = format!("{protected}.e30.{signature}");
    assert_eq!(key.verify(&attached), Err(SignatureRefusal::Form));

    let mut encoded = honest.clone();
    let header = format!(r#"{{"alg":"ES256","kid":"{}"}}"#, key.kid());
    encoded.signature = format!(
        "{}..{signature}",
        wmp_core::token::base64url_unpadded(header.as_bytes())
    );
    assert_eq!(key.verify(&encoded), Err(SignatureRefusal::Unencoded));

    let other_key = InvitationKey::generate().expect("another key");
    assert_eq!(
        other_key.verify(&honest),
        Err(SignatureRefusal::Kid {
            expected: other_key.kid().to_owned(),
            found: Some(key.kid().to_owned()),
        })
    );

    let mut relabelled = honest.clone();
    relabelled.label = "Mallory's wallet".to_owned();
    assert!(
        matches!(key.verify(&relabelled), Err(SignatureRefusal::Signature(_))),
        "{:?}",
        key.verify(&relabelled)
    );

    let mut x509 = invitation();
    x509.sender = "x509:san:dns:wallet.example.com".to_owned();
    assert!(
        matches!(key.sign(&mut x509), Err(InvitationError::NeedsX5c(sender)) if sender == "x509:san:dns:wallet.example.com"),
        "an x509 sender"
    );
}
