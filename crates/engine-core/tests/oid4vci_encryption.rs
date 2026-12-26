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
    // The input JWK is otherwise preserved member for member.
    for (member, value) in jwk.as_object().expect("input jwk is an object") {
        assert_eq!(&request.jwk[member], value, "member {member} changed");
    }
}

/// OpenID4VCI 1.0 §10: "The `alg` parameter MUST be present" on the
/// offered JWK, and "The JWE `alg` algorithm used MUST be equal to the
/// `alg` value of the chosen JWK" — jose-rs's `generate_ec` leaves
/// `alg` unset and `to_public_jwk` drops the `None`, so without the
/// stamp a conforming issuer reads the algorithm off the JWK and
/// refuses with `invalid_encryption_parameters` (#409's second
/// defect). Both custody arms flow through the one stamp: an
/// unstamped engine JWK gains the negotiated alg, and a host JWK
/// (#59's client-held arm) carrying a stale or wrong alg is corrected
/// to the pair this negotiation resolved — the JWE will use it.
#[test]
fn the_offered_jwk_carries_the_negotiated_alg() {
    let negotiated = NegotiatedEncryption {
        alg: "ECDH-ES+A256KW".to_owned(),
        enc: "A256GCM".to_owned(),
    };

    let unstamped = serde_json::json!({"kty": "EC", "crv": "P-256", "x": "a", "y": "b"});
    let request = build_encryption_request(&negotiated, unstamped);
    assert_eq!(request.jwk["alg"], "ECDH-ES+A256KW");

    let mislabeled = serde_json::json!({
        "kty": "EC", "crv": "P-256", "x": "a", "y": "b", "alg": "RSA-OAEP-256",
    });
    let request = build_encryption_request(&negotiated, mislabeled);
    assert_eq!(request.jwk["alg"], "ECDH-ES+A256KW");
}

/// #409 defect 1: an issuer advertising `ECDH-ES+A256KW` alone — tecca's
/// `credential_response_encryption` shape, with `encryption_required:
/// true` — must still negotiate (OpenID4VCI 1.0 §7.3's
/// `alg_values_supported` × the wallet's implemented family; RFC 7518
/// §4.6's composite). Direct-only negotiation returned `NoOverlap` and,
/// the issuer requiring encryption, stopped the flow before the
/// Credential Request was sent.
#[test]
fn negotiates_the_composite_when_direct_agreement_is_absent() {
    let config = ResponseEncryptionConfig {
        alg_values: vec!["ECDH-ES+A256KW".to_owned()],
        enc_values: vec!["A256GCM".to_owned()],
        required: true,
    };
    let negotiated = negotiate_encryption(&config).expect("the composite negotiates");
    assert_eq!(negotiated.alg, "ECDH-ES+A256KW");
    assert_eq!(negotiated.enc, "A256GCM");
}

/// Direct `ECDH-ES` stays the preference when the issuer offers both it
/// and a composite: HAIP §5 mandates direct agreement on P-256 for
/// OpenID4VP responses, so it is the one key-management algorithm every
/// HAIP wallet is guaranteed to hold (siros-vc#147's asymmetry) — the
/// wallet-side family is a capability list, never a requirement that a
/// counterparty move off the direct form.
#[test]
fn prefers_direct_agreement_when_the_issuer_offers_both() {
    let config = ResponseEncryptionConfig {
        alg_values: vec!["ECDH-ES+A256KW".to_owned(), "ECDH-ES".to_owned()],
        enc_values: vec!["A256GCM".to_owned()],
        required: false,
    };
    let negotiated = negotiate_encryption(&config).expect("negotiate");
    assert_eq!(negotiated.alg, "ECDH-ES");
    assert_eq!(negotiated.enc, "A256GCM");
}

/// #409's widest-interop rule: the enc candidates are every method
/// jose-rs implements, so an issuer advertising only `A192GCM` (or the
/// A192 CBC-HS composite) negotiates too — previously `NoOverlap`.
#[test]
fn negotiates_the_192_bit_enc_methods() {
    let config = ResponseEncryptionConfig {
        alg_values: vec!["ECDH-ES".to_owned()],
        enc_values: vec!["A192GCM".to_owned()],
        required: false,
    };
    let negotiated = negotiate_encryption(&config).expect("A192GCM negotiates");
    assert_eq!(negotiated.enc, "A192GCM");

    let config = ResponseEncryptionConfig {
        alg_values: vec!["ECDH-ES".to_owned()],
        enc_values: vec!["A192CBC-HS384".to_owned()],
        required: false,
    };
    let negotiated = negotiate_encryption(&config).expect("A192CBC-HS384 negotiates");
    assert_eq!(negotiated.enc, "A192CBC-HS384");
}

/// The whole RFC 7518 §4.6 composite family round-trips: the issuer's
/// side simulated with jose-rs (the same JOSE layer, reading the offered
/// JWK's curve and its stamped `alg`), encrypting with the composite the
/// negotiation picked — the CEK wrapped under the agreement-derived KEK
/// — and the wallet's [decrypt_encrypted_response] opening it (#409
/// defect 1's fix, proven end to end per key-wrap size, on the P-256
/// default curve; the P-384 preference's curve agility is the other
/// test's guarantee).
#[test]
fn the_key_wrap_composites_roundtrip() {
    for alg in ["ECDH-ES+A128KW", "ECDH-ES+A192KW", "ECDH-ES+A256KW"] {
        let key = EphemeralResponseKey::generate("P-256").expect("keygen");
        let public = serde_json::from_value::<jose_rs::jwk::Jwk>(key.public_jwk.clone())
            .expect("public jwk");
        let mut recipient = public;
        recipient.alg = Some(alg.to_owned());
        let alg_name = match alg {
            "ECDH-ES+A128KW" => jose_rs::algorithm::JweAlgorithm::EcdhEsA128kw,
            "ECDH-ES+A192KW" => jose_rs::algorithm::JweAlgorithm::EcdhEsA192kw,
            // The loop's own list.
            _ => jose_rs::algorithm::JweAlgorithm::EcdhEsA256kw,
        };
        let plaintext = br#"{"credential":"credential-jwt-1"}"#;
        let jwe = jose_rs::jwe::compact::encrypt_with_jwk_header(
            &recipient,
            jose_rs::header::JoseHeader::for_jwe(
                alg_name,
                jose_rs::algorithm::JweEncryption::A256GCM,
            ),
            plaintext,
            jose_rs::algorithm::JweEncryption::A256GCM,
        )
        .unwrap_or_else(|err| panic!("{alg} encrypt: {err}"));
        let decrypted = decrypt_encrypted_response(&jwe, &key)
            .unwrap_or_else(|err| panic!("{alg} decrypt: {err}"));
        assert_eq!(decrypted.credential.as_deref(), Some("credential-jwt-1"));
    }
}

/// The request side (§11.3) negotiates and encrypts with the same
/// family: an issuer advertising `ECDH-ES+A256KW` — and the widened
/// enc set — gets its Credential Request as a JWE under the composite,
/// the protected header naming the issuer key's `kid`, opened by the
/// issuer's private key pinned to the alg the JWE used (#409: the
/// request side's `IMPLEMENTED` was the same single value as the
/// response side's candidates, so a composite-only issuer could not
/// have its request encrypted either). The assertions read the JOSE
/// layer's own authenticated header (`decrypt_with_jwk_authenticated`
/// returns the copy the AEAD tag covered) — never a re-implementation
/// of JOSE parsing.
#[test]
fn the_request_side_encrypts_with_the_composite_family() {
    for (alg, enc) in [("ECDH-ES+A256KW", "A256GCM"), ("ECDH-ES+A128KW", "A192GCM")] {
        let issuer = jose_rs::jwk::generate::generate_ec("P-256").expect("issuer keygen");
        let public_json = issuer.to_public_jwk().to_json().expect("public jwk json");
        let mut public: serde_json::Value = serde_json::from_str(&public_json).expect("public jwk");
        public["kid"] = serde_json::json!("enc-1");
        public["use"] = serde_json::json!("enc");
        let config = RequestEncryptionConfig {
            jwks: serde_json::json!({ "keys": [public] }),
            alg_values: vec![alg.to_owned()],
            enc_values: vec![enc.to_owned()],
            required: true,
        };

        let body = serde_json::json!({
            "credential_configuration_id": "test-configuration",
            "proofs": { "jwt": ["proof-jwt"] },
        });
        let jwe = encrypt_request_body(&config, &body)
            .unwrap_or_else(|err| panic!("{alg} request encryption: {err}"));

        // The issuer opens its request: the private JWK pinned to the
        // alg the negotiation resolved — jose-rs refuses a
        // jwk.alg/header.alg mismatch (algorithm-substitution guard),
        // so the decrypt succeeding proves the JWE used the composite.
        let mut private = issuer;
        private.alg = Some(alg.to_owned());
        let authenticated = jose_rs::jwe::compact::decrypt_with_jwk_authenticated(&private, &jwe)
            .unwrap_or_else(|err| panic!("{alg} request decrypt: {err}"));
        let (plaintext, header) = (authenticated.value, authenticated.protected);
        assert_eq!(header.alg, alg);
        assert_eq!(header.enc.as_deref(), Some(enc));
        assert_eq!(header.kid.as_deref(), Some("enc-1"));
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&plaintext).expect("request body"),
            body
        );
    }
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
