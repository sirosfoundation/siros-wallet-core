//! wmp-invitation §2.3, the signature's wire form: a detached unencoded
//! JWS (RFC 7797 — `b64: false`, `crit: ["b64"]`) over the invitation's
//! JCS payload (RFC 8785), carried as the RFC 7515 compact serialization's
//! empty payload segment (`<header>..<signature>`), the `kid` in the
//! `<sender-identifier>#<key-fragment>` form. The referee is the spec's
//! §2.3 text; the negative cases prove each of its rules refuses.

use engine_adapter_server::invitation::{EngineInvitationVerifier, InvitationKey};
use std::sync::Arc;
use wmp_core::invitation::{
    parse_invitation_json, Invitation, InvitationError, InvitationVerifier,
};

/// The §2.2 example (wmp-invitation §2.3's input object), unsigned.
fn example_invitation() -> Invitation {
    let wire = serde_json::json!({
        "provider": "x509:san:dns:wallet.example.com",
        "sender": "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
        "nonce": "inv-7f3a9b2c4e5d6f1a",
        "relay": "wss://wallet.example.com/wmp",
        "purpose": "session",
        "label": "Alice's Wallet",
        "capabilities": {
            "messaging": {"max_size": 65536},
            "flows": {"max_concurrent": 5}
        },
        "expires_at": "2026-05-29T14:30:00Z",
        "signature": ""
    });
    parse_invitation_json(wire.to_string().as_bytes()).expect("the example parses")
}

/// An invitation key over a test-held private JWK: the fixtures below
/// sign through it directly, so each refusal is attributable to the
/// rule under test — not to a key the fixture never held.
fn test_key() -> (InvitationKey, jose_rs::jwk::Jwk) {
    let mut private = jose_rs::jwk::generate::generate_ec("P-256").expect("the P-256 pair");
    private.alg = Some("ES256".to_owned());
    let key = InvitationKey::from_private_jwk(private.clone()).expect("the key builds");
    (key, private)
}

/// The protected header of a signature, decoded.
fn header_of(signature: &str) -> serde_json::Value {
    let encoded = signature.split('.').next().unwrap_or_default();
    let bytes = wmp_core::invitation::decode_base64url(encoded).expect("the header decodes");
    serde_json::from_slice(&bytes).expect("the header is JSON")
}

/// §2.3's JWS header and detached compact form: the signature is
/// `<header>..<signature>` — three segments, the middle one empty —
/// and the protected header carries `alg`, the `<sender>#<fragment>`
/// kid, `b64: false` and `crit: ["b64"]`.
#[test]
fn the_signature_is_the_section_23_wire_form() {
    let (key, _private) = test_key();
    let mut invitation = example_invitation();
    key.sign(&mut invitation).expect("the signature signs");

    let segments: Vec<&str> = invitation.signature.split('.').collect();
    assert_eq!(segments.len(), 3, "compact: {}", invitation.signature);
    assert!(
        segments[1].is_empty(),
        "the detached payload segment is empty"
    );

    let header = header_of(&invitation.signature);
    let sender = invitation.sender.as_str();
    let fragment = key.thumbprint().expect("the thumbprint");
    assert_eq!(
        header["kid"].as_str(),
        Some(format!("{sender}#{fragment}").as_str()),
        "§2.3: the kid is <sender-identifier>#<key-fragment>"
    );
    assert_eq!(header["alg"], "ES256");
    assert_eq!(header["b64"], false, "RFC 7797: the unencoded payload");
    assert_eq!(header["crit"], serde_json::json!(["b64"]), "RFC 7797 §6");
}

/// §2.3's verification: the engine's consume path is the
/// §2.3-conformant verifier — it accepts the signature by rebuilding
/// the RFC 7797 signing input (`ASCII(protected) || '.' || M`) from the
/// JCS payload `M` it holds.
#[test]
fn a_section_23_verifier_accepts_the_signature() {
    let (key, _private) = test_key();
    let mut invitation = example_invitation();
    key.sign(&mut invitation).expect("the signature signs");
    let verifier = EngineInvitationVerifier::new(Arc::new(key));
    verifier
        .verify_invitation(&invitation)
        .expect("the §2.3 verifier accepts the conformant signature");
}

/// The signature covers every field: an invitation edited after signing
/// no longer carries the payload its signature covers.
#[test]
fn a_tampered_invitation_fails_verification() {
    let (key, _private) = test_key();
    let mut invitation = example_invitation();
    key.sign(&mut invitation).expect("the signature signs");
    invitation.label = "Mallory's Wallet".to_owned();
    assert!(
        matches!(key.verify(&invitation), Err(InvitationError::Signature)),
        "the edited invitation refuses"
    );
}

/// The attached JWS is not §2.3's form: the payload segment must be
/// empty. The fixture is a cryptographically sound attached JWS by the
/// same key over the same payload — only its shape is wrong, and the
/// shape is what refuses (the engine's pre-§2.3 wire form).
#[test]
fn an_attached_jws_is_refused() {
    let (key, private) = test_key();
    let mut invitation = example_invitation();
    key.sign(&mut invitation).expect("the signature signs");

    let payload = invitation.signing_payload().expect("the JCS payload");
    let mut header = jose_rs::header::JoseHeader::new("ES256");
    header.kid = Some(key.kid(&invitation.sender).expect("the kid"));
    let attached = jose_rs::jws::compact::sign_with_jwk(&private, &payload, &header)
        .expect("the attached form signs");
    let segments: Vec<&str> = attached.split('.').collect();
    assert_eq!(segments.len(), 3, "the fixture is a compact JWS");
    assert!(
        !segments[1].is_empty(),
        "the fixture carries its payload attached"
    );

    invitation.signature = attached;
    assert!(
        matches!(key.verify(&invitation), Err(InvitationError::Signature)),
        "the attached form refuses"
    );
}

/// §2.3's kid binds the signature to the sender the invitation names:
/// a sound signature by the right key whose kid names another sender
/// does not verify.
#[test]
fn a_kid_for_another_sender_is_refused() {
    let (key, private) = test_key();
    let mut invitation = example_invitation();

    // Sign the true JCS payload with the right key under a kid whose
    // sender part names someone else: everything but the kid conforms.
    let payload = invitation.signing_payload().expect("the JCS payload");
    let mut header = jose_rs::header::JoseHeader::new("ES256");
    let fragment = key.thumbprint().expect("the thumbprint");
    header.kid = Some(format!("did:key:z6MkSomeoneElse#{fragment}"));
    header.crit = Some(vec!["b64".to_owned()]);
    header
        .extra
        .insert("b64".to_owned(), serde_json::Value::Bool(false));
    let opts = jose_rs::jws::SignOptions::new().with_b64(false);
    let jws = jose_rs::jws::json::sign_flattened_detached_with_jwk_opts(
        &private, &payload, &header, None, &opts,
    )
    .expect("the forged-kid signature signs");
    invitation.signature = format!("{}..{}", jws.protected, jws.signature);

    assert!(
        matches!(key.verify(&invitation), Err(InvitationError::Signature)),
        "the kid for another sender refuses"
    );
}
