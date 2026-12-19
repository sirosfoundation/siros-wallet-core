use engine_core::oid4vci::credential::CredentialResponse;
use engine_core::oid4vci::encryption::*;

fn test_config() -> ResponseEncryptionConfig {
    ResponseEncryptionConfig {
        alg_values: vec!["ECDH-ES".to_owned()],
        enc_values: vec![
            "A256GCM".to_owned(),
            "A128GCM".to_owned(),
            "A256CBC-HS512".to_owned(),
        ],
        required: true,
    }
}

#[test]
fn negotiates_the_strongest_mutually_supported_pair() {
    let negotiated = negotiate_encryption(&test_config()).expect("negotiate");
    assert_eq!(negotiated.alg, "ECDH-ES");
    assert_eq!(negotiated.enc, "A256GCM");
}

#[test]
fn no_overlap_refuses() {
    let config = ResponseEncryptionConfig {
        alg_values: vec!["RSA-OAEP".to_owned()],
        enc_values: vec!["A128GCM".to_owned()],
        required: true,
    };
    assert!(negotiate_encryption(&config).is_none());
}

#[test]
fn falls_back_to_128gcm_when_256_is_unsupported() {
    let config = ResponseEncryptionConfig {
        alg_values: vec!["ECDH-ES".to_owned()],
        enc_values: vec!["A128GCM".to_owned()],
        required: false,
    };
    let negotiated = negotiate_encryption(&config).expect("negotiate");
    assert_eq!(negotiated.enc, "A128GCM");
}

#[test]
fn builds_the_request_with_the_negotiated_pair_and_jwk() {
    let negotiated = NegotiatedEncryption {
        alg: "ECDH-ES".to_owned(),
        enc: "A256GCM".to_owned(),
    };
    let jwk = serde_json::json!({"kty": "EC", "crv": "P-256", "x": "a", "y": "b"});
    let request = build_encryption_request(&negotiated, jwk.clone());
    assert_eq!(request.alg, "ECDH-ES");
    assert_eq!(request.enc, "A256GCM");
    assert_eq!(request.jwk, jwk);
}

#[test]
fn detects_an_encrypted_response_from_the_media_type() {
    assert!(is_encrypted_response(
        "application/jwt",
        b"header.key.iv.ct.tag"
    ));
    assert!(is_encrypted_response(
        "application/jose",
        b"header.key.iv.ct.tag"
    ));
    assert!(!is_encrypted_response(
        "application/json",
        br#"{"credential":"x"}"#
    ));
}

#[test]
fn detects_an_encrypted_response_from_the_shape() {
    // Five dot-separated parts, not starting with '{': a JWE.
    assert!(is_encrypted_response("", b"abc.def.ghi.jkl.mno"));
    // A plain JSON response: not a JWE.
    assert!(!is_encrypted_response("", br#"{"credential":"x"}"#));
}

#[test]
fn decrypt_refuses_a_non_jwe_shape() {
    let key = EphemeralResponseKey::generate("P-256").expect("keygen");
    let err = decrypt_encrypted_response("not-a-jwe", &key).expect_err("refuses");
    assert!(matches!(err, EncryptionError::Decrypt(_)));
}

#[test]
fn the_ephemeral_key_offers_a_public_ec_jwk() {
    let key = EphemeralResponseKey::generate("P-256").expect("keygen");
    assert_eq!(key.public_jwk["kty"], "EC");
    assert_eq!(key.public_jwk["crv"], "P-256");
    // The offered JWK is public: no private member.
    assert!(key.public_jwk.get("d").is_none());
}

/// #270's algorithm agility for the offered key: the curve is the wallet's
/// choice — the flow start's `key_algorithms` (#272) names it, ES384 first
/// meaning P-384, and the ES256-first default keeping P-256 — and the JOSE
/// layer generates on it (RFC 7518, Section 6.2.1.1: the JWK `crv` member
/// names the curve). A curve the layer cannot generate is refused, never
/// silently read as another.
#[test]
fn the_ephemeral_key_takes_the_wallets_curve() {
    let p384 = EphemeralResponseKey::generate("P-384").expect("keygen");
    assert_eq!(p384.public_jwk["kty"], "EC");
    assert_eq!(p384.public_jwk["crv"], "P-384");
    assert!(p384.public_jwk.get("d").is_none());
    let refused = EphemeralResponseKey::generate("secp256k1");
    assert!(matches!(refused, Err(EncryptionError::KeyGeneration)));
}

/// An issuer encrypting to a P-384 offered key — jose-rs, the same JOSE layer
/// the issuer side runs, reading the curve from the offered JWK (RFC 7518,
/// Section 4.6: the agreement runs on the recipient's curve) — answers a JWE
/// the wallet's `EphemeralResponseKey` decrypts: a wallet preferring ES384
/// (#272's `key_algorithms`) is served end to end, not just the P-256
/// default.
#[test]
fn a_p384_offered_key_roundtrips_through_the_issuer() {
    let key = EphemeralResponseKey::generate("P-384").expect("keygen");
    let public =
        serde_json::from_value::<jose_rs::jwk::Jwk>(key.public_jwk.clone()).expect("public jwk");
    let mut recipient = public;
    recipient.alg = Some("ECDH-ES".to_owned());
    let plaintext = br#"{"credential":"credential-jwt-1"}"#;
    let jwe = jose_rs::jwe::compact::encrypt_with_jwk_header(
        &recipient,
        jose_rs::header::JoseHeader::for_jwe(
            jose_rs::algorithm::JweAlgorithm::EcdhEs,
            jose_rs::algorithm::JweEncryption::A256GCM,
        ),
        plaintext,
        jose_rs::algorithm::JweEncryption::A256GCM,
    )
    .expect("the issuer encrypts to the P-384 offered key");
    let decrypted = decrypt_encrypted_response(&jwe, &key).expect("decrypt");
    assert_eq!(decrypted.credential.as_deref(), Some("credential-jwt-1"));
}

#[test]
fn the_encrypted_response_roundtrips() {
    // The issuer's side, simulated with jose-rs: the JWE to the
    // wallet's offered public key, with the negotiated pair.
    let key = EphemeralResponseKey::generate("P-256").expect("keygen");
    let negotiated = NegotiatedEncryption {
        alg: "ECDH-ES".to_owned(),
        enc: "A256GCM".to_owned(),
    };

    let public =
        serde_json::from_value::<jose_rs::jwk::Jwk>(key.public_jwk.clone()).expect("public jwk");
    let mut recipient = public.clone();
    recipient.alg = Some(negotiated.alg.clone());

    let credential_response = CredentialResponse {
        credential: Some("credential-jwt-1".to_owned()),
        // The batch member (OID4VCI §7.5): this test builds the FLAT
        // single-credential shape, so the array is empty.
        credentials: Vec::new(),
        // A draft-era issuer's `format` member.
        format: Some("dc+sd-jwt".to_owned()),
        transaction_id: None,
        interval: None,
        nonce: None,
        notification_id: None,
        credential_metadata: None,
        auxiliary_data: None,
        // The encrypted-arrival flag (#59): not a wire member.
        encrypted: false,
        proof_keys: Vec::new(),
    };
    let plaintext = serde_json::to_vec(&credential_response).expect("serialize");
    let jwe = jose_rs::jwe::compact::encrypt_with_jwk_header(
        &recipient,
        jose_rs::header::JoseHeader::for_jwe(
            jose_rs::algorithm::JweAlgorithm::EcdhEs,
            jose_rs::algorithm::JweEncryption::A256GCM,
        ),
        &plaintext,
        jose_rs::algorithm::JweEncryption::A256GCM,
    )
    .expect("encrypt");

    // The wallet's side: the decrypt recovers the response.
    let decrypted = decrypt_encrypted_response(&jwe, &key).expect("decrypt");
    assert_eq!(decrypted.credential.as_deref(), Some("credential-jwt-1"));
}

#[test]
fn a_mismatched_algorithm_refuses() {
    // An issuer encrypting with an algorithm the wallet did not
    // offer: the decrypt refuses (the header names RSA-OAEP-256,
    // the key is EC — the decrypt fails, fail closed).
    let key = EphemeralResponseKey::generate("P-256").expect("keygen");
    let err = decrypt_encrypted_response("a.b.c.d.e", &key).expect_err("refuses");
    assert!(matches!(err, EncryptionError::Decrypt(_)));
}

/// The credential and deferred fetches admit a response of up to 4 MiB, and an encrypted
/// response past 1 MiB is a JWE the decrypt must open. The issuer is jose-rs, as in
/// `the_encrypted_response_roundtrips`.
#[test]
fn an_encrypted_response_over_1_mib_decrypts() {
    let key = EphemeralResponseKey::generate("P-256").expect("keygen");
    let mut recipient =
        serde_json::from_value::<jose_rs::jwk::Jwk>(key.public_jwk.clone()).expect("public jwk");
    recipient.alg = Some("ECDH-ES".to_owned());
    let credential = "a".repeat(1 << 20);
    let plaintext =
        serde_json::to_vec(&serde_json::json!({ "credential": credential })).expect("serialize");
    let jwe = jose_rs::jwe::compact::encrypt_with_jwk_header(
        &recipient,
        jose_rs::header::JoseHeader::for_jwe(
            jose_rs::algorithm::JweAlgorithm::EcdhEs,
            jose_rs::algorithm::JweEncryption::A256GCM,
        ),
        &plaintext,
        jose_rs::algorithm::JweEncryption::A256GCM,
    )
    .expect("encrypt");
    assert!(
        (1 << 20) < jwe.len() && jwe.len() < (4 << 20),
        "the JWE is {} bytes",
        jwe.len()
    );

    let decrypted = decrypt_encrypted_response(&jwe, &key).expect("decrypt");
    assert_eq!(decrypted.credential.as_deref(), Some(credential.as_str()));
}
