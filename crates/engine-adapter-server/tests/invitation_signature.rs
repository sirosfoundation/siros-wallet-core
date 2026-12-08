//! wmp-invitation §2.3: the invitation signature is a detached compact JWS
//! with `b64: false` and `crit: ["b64"]`. It covers the RFC 8785 form of
//! every field except `signature`, UTF-8 encoded.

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
            "kid": format!("acme/alice#{}", key.kid()),
            "b64": false,
            "crit": ["b64"],
        })
    );
    let public: jose_rs::jwk::Jwk = serde_json::from_str(key.public_jwk_json()).expect("the JWK");
    let jws = jose_rs::jws::json::FlattenedJws {
        payload: None,
        protected: protected.to_owned(),
        header: None,
        signature: signature.to_owned(),
    };
    jose_rs::jws::json::verify_flattened_with_jwk_opts(
        &public,
        &jws,
        Some(PAYLOAD.as_bytes()),
        &jose_rs::jws::compact::VerifyOptions::new(),
    )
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
    let header = format!(r#"{{"alg":"ES256","kid":"acme/alice#{}"}}"#, key.kid());
    encoded.signature = format!(
        "{}..{signature}",
        wmp_core::token::base64url_unpadded(header.as_bytes())
    );
    assert_eq!(key.verify(&encoded), Err(SignatureRefusal::Unencoded));

    let mut other_sender = honest.clone();
    other_sender.sender = "acme/mallory".to_owned();
    assert_eq!(
        key.verify(&other_sender),
        Err(SignatureRefusal::Kid {
            expected: format!("acme/mallory#{}", key.kid()),
            found: Some(format!("acme/alice#{}", key.kid())),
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
        matches!(key.sign(&mut x509), Err(InvitationError::Sign(reason)) if reason.contains("needs x5c")),
        "an x509 sender"
    );
}
