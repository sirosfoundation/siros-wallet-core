//! The advertisement parse (§5), the §7 rule, the usability verdict
//! (§§4.1, 5), and the plain-response check (§7.1) — each rule
//! pinned by its accept and its refusal.
use serde_json::Value;

use engine_core::claims_path::{ClaimsPathError, ComponentError};
use engine_core::oid4vci::auxiliary::*;
use engine_core::oid4vci::types::OfferedConfiguration;

/// The delivery that `configuration` advertises, read as the flow reads an offered
/// configuration.
fn delivery_of(configuration: &Value) -> Result<SecretDelivery, SecretDeliveryError> {
    let offered = OfferedConfiguration::parse("configuration", configuration)
        .expect("each configuration names a format");
    secret_delivery_of(&offered)
}

fn config_with(advertisement: Value) -> Value {
    serde_json::json!({
        "format": "dc+sd-jwt",
        "vct": "https://example/PID",
        "proof_types_supported": {"jwt": {}},
        "auxiliary_data_supported": advertisement,
    })
}

/// A configuration of the credential format `format`.
fn config_of(format: &str, advertisement: Value) -> Value {
    serde_json::json!({
        "format": format,
        "proof_types_supported": {"jwt": {}},
        "auxiliary_data_supported": advertisement,
    })
}

fn hash_commitment(alg: &str, path: Value) -> Value {
    serde_json::json!({
        "type": "hash_commitment",
        "alg": alg,
        "path": path,
    })
}

/// The path an issuer writes as the JSON text `text`.
fn path(text: &str) -> Value {
    serde_json::from_str(text).expect("the path is JSON")
}

/// The delivery of a configuration of the credential format `format` with
/// one `to_wallet` `hash_commitment` entry per path.
fn with_paths(format: &str, paths: &[Value]) -> Result<SecretDelivery, SecretDeliveryError> {
    let entries: Vec<Value> = paths
        .iter()
        .map(|path| hash_commitment("sha-256", path.clone()))
        .collect();
    delivery_of(&config_of(
        format,
        serde_json::json!({ "to_wallet": entries }),
    ))
}

#[test]
fn a_to_wallet_hash_commitment_requires_encryption() {
    // §7.1: a to_wallet hash_commitment entry carries a Secret Value,
    // so the response must be encrypted.
    let delivery = delivery_of(&config_with(serde_json::json!({
        "to_wallet": [hash_commitment("sha-256", serde_json::json!(["family_name"]))],
    })))
    .expect("the advertisement parses");
    assert!(delivery.require_encryption);
    assert_eq!(delivery.to_wallet.len(), 1);
    assert!(delivery.issuer_values.is_empty());
    assert!(delivery.unusable.is_none());
}

#[test]
fn an_unsupported_to_wallet_alg_makes_the_configuration_unusable() {
    // §4.1: MUST NOT request a credential whose to_wallet entry it
    // cannot check.
    let config = config_with(serde_json::json!({
        "to_wallet": [hash_commitment("sha-512", serde_json::json!(["family_name"]))],
    }));
    let delivery = delivery_of(&config).expect("parses");
    assert_eq!(
        usable(&delivery, &config).map_err(|refusal| refusal.reason),
        Err(UnsupportedReason::ToWallet(Unrecognised::Alg)),
        "the sha-512 entry the wallet cannot check"
    );
}

#[test]
fn an_unsupported_to_wallet_encoding_makes_the_configuration_unusable() {
    let config = config_with(serde_json::json!({
        "to_wallet": [{
            "type": "hash_commitment",
            "alg": "sha-256",
            "path": ["family_name"],
            "encoding": "base32",
        }],
    }));
    let delivery = delivery_of(&config).expect("parses");
    assert_eq!(
        usable(&delivery, &config).map_err(|refusal| refusal.reason),
        Err(UnsupportedReason::ToWallet(Unrecognised::Encoding))
    );
}

#[test]
fn a_required_to_issuer_entry_the_wallet_can_send_is_carried() {
    let entry = serde_json::json!({
        "type": "hash_commitment",
        "alg": "sha-256",
        "path": ["family_name"],
        "required": true,
    });
    let config = config_with(serde_json::json!({ "to_issuer": [entry.clone()] }));
    let delivery = delivery_of(&config).expect("parses");
    // v0.1 §7.1: "commitment: REQUIRED from the Wallet": the host's sha-256 commitment.
    assert_eq!(
        delivery.issuer_values,
        [IssuerValue {
            entry,
            kind: ValueKind::Commitment(CommitmentAlg::Sha256),
            required: true,
        }]
    );
    assert!(delivery.required_to_issuer);
    // The config declares a jwt proof, so the verdict passes.
    assert!(usable(&delivery, &config).is_ok());
}

#[test]
fn a_required_to_issuer_entry_without_a_carrier_proof_type_refuses() {
    // §§4.1, 5: a required to_issuer entry needs a key proof the
    // engine can inspect (jwt or attestation).
    let config = serde_json::json!({
        "format": "dc+sd-jwt",
        "vct": "https://example/PID",
        "proof_types_supported": {"cwt": {}},
        "auxiliary_data_supported": {"to_issuer": [{
            "type": "hash_commitment",
            "alg": "sha-256",
            "path": ["family_name"],
            "required": true,
        }]},
    });
    let delivery = delivery_of(&config).expect("parses");
    assert_eq!(
        usable(&delivery, &config).map_err(|refusal| refusal.reason),
        Err(UnsupportedReason::NoCarrierProof)
    );
}

/// §3: "A Wallet MUST ignore entries of an unrecognized `type`." The host is the part of the
/// wallet that recognises a type: the engine asks it for the entry, optional or required, and
/// refuses no credential for it. Nothing goes to the issuer without the host's answer.
#[test]
fn an_entry_of_an_unrecognised_type_is_asked_of_the_host() {
    for required in [false, true] {
        let entry = serde_json::json!({"type": "future_scheme", "required": required});
        let config = config_with(serde_json::json!({ "to_issuer": [entry.clone()] }));
        let delivery = delivery_of(&config).expect("parses");
        assert_eq!(usable(&delivery, &config), Ok(()), "required {required}");
        assert_eq!(
            delivery.issuer_values,
            [IssuerValue {
                entry,
                kind: ValueKind::Other,
                required,
            }],
            "required {required}"
        );
        assert_eq!(delivery.required_to_issuer, required);
    }
}

#[test]
fn auxiliary_data_in_issuer_metadata_fails_closed() {
    // §7: auxiliary_data MUST NOT appear in the issuer's
    // credential_metadata.
    let config = serde_json::json!({
        "format": "dc+sd-jwt",
        "credential_metadata": {"auxiliary_data": {}},
        "auxiliary_data_supported": {"to_wallet": [hash_commitment(
            "sha-256",
            serde_json::json!(["family_name"]),
        )]},
    });
    assert!(
        matches!(
            delivery_of(&config),
            Err(SecretDeliveryError::AuxiliaryDataInIssuerMetadata(_))
        ),
        "the §7 rule fails closed"
    );
}

#[test]
fn a_hash_commitment_entry_with_an_opening_is_malformed() {
    // §4.1: values, never metadata — no opening or commitment at any
    // depth.
    let config = config_with(serde_json::json!({
        "to_wallet": [{
            "type": "hash_commitment",
            "alg": "sha-256",
            "path": ["family_name"],
            "opening": "the-secret",
        }],
    }));
    assert!(delivery_of(&config).is_err());
}

#[test]
fn two_entries_of_the_same_type_and_path_are_malformed() {
    let config = config_with(serde_json::json!({
        "to_wallet": [
            hash_commitment("sha-256", serde_json::json!(["family_name"])),
            hash_commitment("sha-256", serde_json::json!(["family_name"])),
        ],
    }));
    assert!(delivery_of(&config).is_err());
}

#[test]
fn a_required_to_wallet_entry_must_be_of_a_recognised_type() {
    // The current text's §5: "An entry of either array MAY contain
    // required", and "The Wallet MUST recognize the type of each entry with
    // required true before it requests the Credential."
    let recognised = config_with(serde_json::json!({
        "to_wallet": [{
            "type": "hash_commitment",
            "alg": "sha-256",
            "path": ["family_name"],
            "required": true,
        }],
    }));
    let delivery = delivery_of(&recognised).expect("parses");
    assert!(usable(&delivery, &recognised).is_ok());
    let other = config_with(serde_json::json!({
        "to_wallet": [{"type": "future_scheme", "required": true}],
    }));
    let delivery = delivery_of(&other).expect("parses");
    assert_eq!(
        usable(&delivery, &other).map_err(|refusal| refusal.reason),
        Err(UnsupportedReason::RequiredToWalletOfOtherType)
    );
}

#[test]
fn a_missing_alg_or_path_is_malformed() {
    let no_alg = config_with(serde_json::json!({
        "to_wallet": [{"type": "hash_commitment", "path": ["x"]}],
    }));
    assert!(delivery_of(&no_alg).is_err());
    let no_path = config_with(serde_json::json!({
        "to_wallet": [{"type": "hash_commitment", "alg": "sha-256"}],
    }));
    assert!(delivery_of(&no_path).is_err());
}

#[test]
fn an_absent_advertisement_is_the_zero_delivery() {
    let config = serde_json::json!({
        "format": "dc+sd-jwt",
        "vct": "https://example/PID",
    });
    let delivery = delivery_of(&config).expect("absent is zero");
    assert!(!delivery.require_encryption);
    assert!(delivery.issuer_values.is_empty());
    assert!(delivery.to_wallet.is_empty());
    assert!(delivery.unusable.is_none());
    assert!(usable(&delivery, &config).is_ok());
}

#[test]
fn neither_to_wallet_nor_to_issuer_is_malformed() {
    let config = config_with(serde_json::json!({}));
    assert!(delivery_of(&config).is_err());
}

#[test]
fn a_plain_response_carrying_auxiliary_data_is_refused() {
    // §7.1's check: the member in a response-level metadata (the
    // credential_metadata object itself).
    assert!(has_auxiliary_data_member(
        &serde_json::json!({"auxiliary_data": {}})
    ));
    assert!(!has_auxiliary_data_member(
        &serde_json::json!({"display": "x"})
    ));
    assert!(!has_auxiliary_data_member(&serde_json::json!({"x": 1})));
    // Not an object: the member cannot be there.
    assert!(!has_auxiliary_data_member(&serde_json::json!([
        "auxiliary_data"
    ])));
}

#[test]
fn an_encoding_is_absent_base64url_base64_or_hex() {
    // The supported encodings, one at a time — and the alg.
    for encoding in [None, Some("base64url"), Some("base64"), Some("hex")] {
        let mut entry = hash_commitment("sha-256", serde_json::json!(["x"]));
        if let Some(encoding) = encoding {
            entry["encoding"] = serde_json::Value::String(encoding.to_owned());
        }
        let config = config_with(serde_json::json!({"to_wallet": [entry]}));
        let delivery = delivery_of(&config).expect("parses");
        assert!(
            usable(&delivery, &config).is_ok(),
            "the encoding {encoding:?}"
        );
    }
    // An unsupported encoding refuses.
    let config = config_with(serde_json::json!({
        "to_wallet": [{
            "type": "hash_commitment",
            "alg": "sha-256",
            "path": ["x"],
            "encoding": "quoted-printable",
        }],
    }));
    let delivery = delivery_of(&config).expect("parses");
    assert_eq!(
        usable(&delivery, &config).map_err(|refusal| refusal.reason),
        Err(UnsupportedReason::ToWallet(Unrecognised::Encoding))
    );
}

/// A JSON number is the value its decimal text writes (RFC 8259 §6): two
/// spellings of one integer are one path, so the second entry is a
/// duplicate, and two integers are two paths.
#[test]
fn the_duplicate_key_is_the_normal_form() {
    // (the format, a path, another path, whether they are one path)
    let pairs = [
        ("dc+sd-jwt", r#"["p", 1]"#, r#"["p", 1.0]"#, true),
        ("dc+sd-jwt", r#"["p", 1]"#, r#"["p", 1e0]"#, true),
        ("dc+sd-jwt", r#"["p", 1]"#, r#"["p", 10e-1]"#, true),
        ("dc+sd-jwt", r#"["p", 1]"#, r#"["p", 0.1e1]"#, true),
        ("dc+sd-jwt", r#"["p", 0]"#, r#"["p", -0]"#, true),
        ("dc+sd-jwt", r#"["p", 1]"#, r#"["p", 2]"#, false),
        (
            "mso_mdoc",
            r#"["ns", "el", -1]"#,
            r#"["ns", "el", -1.0]"#,
            true,
        ),
        (
            "mso_mdoc",
            r#"["ns", "el", -1]"#,
            r#"["ns", "el", 1]"#,
            false,
        ),
    ];
    for (format, first, second, one_path) in pairs {
        let delivery = with_paths(format, &[path(first), path(second)]);
        if one_path {
            assert!(
                matches!(
                    delivery,
                    Err(SecretDeliveryError::MalformedAdvertisement(_))
                ),
                "{format}: {first} and {second} are one path: {delivery:?}"
            );
        } else {
            assert!(
                delivery.is_ok(),
                "{format}: {first} and {second} are two paths: {delivery:?}"
            );
        }
    }
}

/// OpenID4VCI 1.0 Appendix C: a claims path pointer is "a non-empty array
/// of strings, nulls and integers". Into a JSON-based Credential,
/// "Negative integer values are not used" (C.1). Into an ISO mdoc, it
/// "always contains at least two path components of type string", the
/// namespace and the data element identifier, and a later component is a
/// map key ("string or integer"), an index or null (C.2). An index is at
/// most 2^64 − 1, a range limit RFC 8259 §6 allows; an mdoc integer is a
/// CBOR integer, at least −2^64 (RFC 8949 §3.1). Into a Credential of a
/// format Appendix A does not define, a pointer keeps Appendix C's grammar
/// alone. One rule per row, each path as the issuer's JSON text.
#[test]
fn a_path_follows_appendix_c_for_its_format() {
    let component = |at, why| Err(ClaimsPathError::Component { at, why });
    let cases = [
        ("dc+sd-jwt", r#"[null, "x"]"#, Ok(())),
        ("dc+sd-jwt", r#"["p", 18446744073709551615]"#, Ok(())),
        ("dc+sd-jwt", r#""p""#, Err(ClaimsPathError::NotArray)),
        ("dc+sd-jwt", "[]", Err(ClaimsPathError::Empty)),
        (
            "dc+sd-jwt",
            r#"["p", true]"#,
            component(1, ComponentError::WrongType),
        ),
        // binary64 rounds this fraction to 1.
        (
            "dc+sd-jwt",
            r#"["p", 1.0000000000000001]"#,
            component(1, ComponentError::Fraction),
        ),
        (
            "dc+sd-jwt",
            r#"["p", -1]"#,
            component(1, ComponentError::Negative),
        ),
        // 2^64.
        (
            "dc+sd-jwt",
            r#"["p", 18446744073709551616]"#,
            component(1, ComponentError::OutOfRange),
        ),
        ("mso_mdoc", r#"["org.example.1", "member"]"#, Ok(())),
        (
            "mso_mdoc",
            r#"["org.example.1", "member", "k", null, 0, -1]"#,
            Ok(()),
        ),
        // −2^64.
        (
            "mso_mdoc",
            r#"["org.example.1", "member", -18446744073709551616]"#,
            Ok(()),
        ),
        (
            "mso_mdoc",
            r#"["org.example.1"]"#,
            Err(ClaimsPathError::MdocTooShort),
        ),
        (
            "mso_mdoc",
            r#"["org.example.1", 0]"#,
            component(1, ComponentError::NotString),
        ),
        // −2^64 − 1.
        (
            "mso_mdoc",
            r#"["org.example.1", "member", -18446744073709551617]"#,
            component(2, ComponentError::OutOfRange),
        ),
        // The other JSON-based Credential Format Profiles (Appendix A.1).
        (
            "jwt_vc_json",
            r#"["p", -1]"#,
            component(1, ComponentError::Negative),
        ),
        (
            "ldp_vc",
            r#"["p", -1]"#,
            component(1, ComponentError::Negative),
        ),
        (
            "jwt_vc_json-ld",
            r#"["p", -1]"#,
            component(1, ComponentError::Negative),
        ),
        ("example_format", r#"[-1, null, "p"]"#, Ok(())),
        (
            "example_format",
            r#"["p", true]"#,
            component(1, ComponentError::WrongType),
        ),
    ];
    for (format, text, expected) in cases {
        let delivery = with_paths(format, &[path(text)]);
        match expected {
            Ok(()) => assert!(delivery.is_ok(), "{format} {text}: {delivery:?}"),
            Err(expected) => assert!(
                matches!(
                    delivery,
                    Err(SecretDeliveryError::MalformedClaimsPath { error, .. }) if error == expected
                ),
                "{format} {text}: {delivery:?}"
            ),
        }
    }
}

/// A `hash_commitment` path reads by its credential's format (OpenID4VCI
/// 1.0 Appendix C), and Appendix A defines the formats: in any other
/// format, the engine does not recognise the entry. It refuses the
/// credential for a `to_wallet` entry, and asks the host for a `to_issuer`
/// entry as one of another type (§3, §4.1).
#[test]
fn an_entry_in_a_format_appendix_a_does_not_define_is_unrecognised() {
    let entry = hash_commitment("sha-256", path(r#"["p"]"#));

    let config = config_of(
        "example_format",
        serde_json::json!({ "to_wallet": [entry.clone()] }),
    );
    let delivery = delivery_of(&config).expect("parses");
    assert_eq!(
        usable(&delivery, &config).map_err(|refusal| refusal.reason),
        Err(UnsupportedReason::ToWallet(Unrecognised::Format))
    );

    let config = config_of(
        "example_format",
        serde_json::json!({ "to_issuer": [entry.clone()] }),
    );
    let delivery = delivery_of(&config).expect("parses");
    assert_eq!(
        delivery.issuer_values,
        [IssuerValue {
            entry,
            kind: ValueKind::Other,
            required: false,
        }]
    );
    assert_eq!(usable(&delivery, &config), Ok(()));
}

// ─── The current text: commitment and claim_value ─────────────────────────

/// nym_auth's `mso_mdoc` form: the doctype whose aes-128 commitments the
/// wallet opens.
fn nym_auth(advertisement: Value) -> Value {
    serde_json::json!({
        "format": "mso_mdoc",
        "doctype": "eu.europa.ec.eudi.nym_auth.1",
        "proof_types_supported": {"jwt": {}},
        "auxiliary_data_supported": advertisement,
    })
}

/// The announcement the nym_auth rulebook requires of an issuer of the
/// `mso_mdoc` form ("Issuance of the seeds"), verbatim.
fn rulebook_announcement() -> Value {
    serde_json::json!({
        "to_wallet": [ { "type": "commitment", "alg": "aes-128",
                         "value_digest": { "namespace": "eu.nym_auth.v1", "digest_id": 0 },
                         "required": true } ],
        "to_issuer": [ { "type": "commitment", "alg": "aes-128",
                         "value_digest": { "namespace": "eu.nym_auth.v1", "digest_id": 1 } } ]
    })
}

#[test]
fn the_rulebooks_nym_auth_announcement_is_usable() {
    let config = nym_auth(rulebook_announcement());
    let delivery = delivery_of(&config).expect("the announcement parses");
    assert!(usable(&delivery, &config).is_ok());
    // §7.1: the opening of bsc is a Secret Value: the response is encrypted,
    // and each credential comes with the entry.
    assert!(delivery.require_encryption);
    assert_eq!(
        delivery.wallet_commitments,
        [rulebook_announcement()["to_wallet"][0].clone()]
    );
    // §6: the wallet sends psc with the commitment the host computes.
    assert_eq!(
        delivery.issuer_values,
        [IssuerValue {
            entry: rulebook_announcement()["to_issuer"][0].clone(),
            kind: ValueKind::Commitment(CommitmentAlg::Aes128),
            required: false,
        }]
    );
}

#[test]
fn an_aes_128_commitment_of_an_unknown_type_is_unrecognised() {
    // §4.1.2: "A Wallet recognizes aes-128 in an entry only when it knows
    // these constant blocks." Required, it forbids the request (§5).
    let mut config = nym_auth(rulebook_announcement());
    config["doctype"] = serde_json::json!("org.example.membership.1");
    let delivery = delivery_of(&config).expect("parses");
    assert_eq!(
        usable(&delivery, &config).map_err(|refusal| refusal.reason),
        Err(UnsupportedReason::ToWallet(Unrecognised::Alg))
    );
    // In to_issuer, the host answers it as an entry of another type (§3).
    assert_eq!(
        delivery.issuer_values,
        [IssuerValue {
            entry: rulebook_announcement()["to_issuer"][0].clone(),
            kind: ValueKind::Other,
            required: false,
        }]
    );
}

/// §4.1.2: "A Wallet recognizes `aes-128` in an entry only when it knows these constant
/// blocks." nym_auth fixes them for `eu.nym_auth.v1` "in every Credential that carries them,
/// whatever its type" (nym_auth 0.7, "Issuance of the seeds"): the item layout's `bsc` and `psc`
/// by `path` in any `docType`, and the decoy-digest layout's digests 0 and 1 by `value_digest`
/// in nym_auth's `docType`, which that layout requires ("Document type and namespace"). A
/// required `to_wallet` entry anywhere else forbids the request (§5).
#[test]
fn aes_128_is_recognised_at_nyms_seed_locations_alone() {
    let nym = "eu.europa.ec.eudi.nym_auth.1";
    let pid = "eu.europa.ec.eudi.pid.1";
    let at_path =
        |namespace: &str, element: &str| serde_json::json!({"path": [namespace, element]});
    let at_digest = |digest_id: u64| serde_json::json!({"value_digest": {"namespace": "eu.nym_auth.v1", "digest_id": digest_id}});
    let rows = [
        (nym, at_digest(0), true),
        (nym, at_digest(1), true),
        (nym, at_path("eu.nym_auth.v1", "bsc"), true),
        (pid, at_path("eu.nym_auth.v1", "bsc"), true),
        (
            "org.example.membership.1",
            at_path("eu.nym_auth.v1", "psc"),
            true,
        ),
        (pid, at_digest(0), false),
        (nym, at_digest(2), false),
        (
            nym,
            at_path("org.example.membership.1", "member_commitment"),
            false,
        ),
        (pid, at_path("eu.nym_auth.v1", "ssc"), false),
    ];
    for (doc_type, location, recognised) in rows {
        let mut entry =
            serde_json::json!({"type": "commitment", "alg": "aes-128", "required": true});
        if let (Some(entry), Some(location)) = (entry.as_object_mut(), location.as_object()) {
            entry.extend(location.clone());
        }
        let mut config = nym_auth(serde_json::json!({ "to_wallet": [entry] }));
        config["doctype"] = serde_json::json!(doc_type);
        let delivery = delivery_of(&config).expect("parses");
        let expected = match recognised {
            true => Ok(()),
            false => Err(UnsupportedReason::ToWallet(Unrecognised::Alg)),
        };
        assert_eq!(
            usable(&delivery, &config).map_err(|refusal| refusal.reason),
            expected,
            "{doc_type} {location}"
        );
    }
}

#[test]
fn a_malformed_current_entry_fails_closed() {
    let digest = serde_json::json!({ "namespace": "eu.nym_auth.v1", "digest_id": 0 });
    let rows = [
        (
            "both locations",
            serde_json::json!({"to_wallet": [{"type": "commitment", "alg": "sha-256", "path": ["x"], "value_digest": digest}]}),
        ),
        (
            "no location",
            serde_json::json!({"to_wallet": [{"type": "commitment", "alg": "sha-256"}]}),
        ),
        (
            "a value_digest without its id",
            serde_json::json!({"to_wallet": [{"type": "commitment", "alg": "sha-256", "value_digest": {"namespace": "eu.nym_auth.v1"}}]}),
        ),
        (
            "an opening in metadata",
            serde_json::json!({"to_wallet": [{"type": "commitment", "alg": "sha-256", "value_digest": digest, "opening": "AA"}]}),
        ),
        (
            "a commitment in metadata",
            serde_json::json!({"to_issuer": [{"type": "commitment", "alg": "sha-256", "value_digest": digest, "commitment": "AA"}]}),
        ),
        (
            "a claim_value to the wallet",
            serde_json::json!({"to_wallet": [{"type": "claim_value", "path": ["eu.nym_auth.v1", "x"]}]}),
        ),
        (
            "a claim_value's value in metadata",
            serde_json::json!({"to_issuer": [{"type": "claim_value", "path": ["eu.nym_auth.v1", "x"], "value": 1}]}),
        ),
        (
            "two entries at one location",
            serde_json::json!({"to_issuer": [{"type": "commitment", "alg": "sha-256", "value_digest": digest}, {"type": "commitment", "alg": "aes-128", "value_digest": digest}]}),
        ),
    ];
    for (row, advertisement) in rows {
        assert!(delivery_of(&nym_auth(advertisement)).is_err(), "{row}");
    }
}

#[test]
fn the_sent_entries_carry_the_hosts_values() {
    let commitment = serde_json::json!({"type": "commitment", "alg": "aes-128",
        "value_digest": {"namespace": "eu.nym_auth.v1", "digest_id": 1}, "required": true});
    let claim = serde_json::json!({"type": "claim_value", "path": ["eu.nym_auth.v1", "member_id"]});
    let future = serde_json::json!({"type": "future_scheme", "purpose": "x"});
    let asked = [
        IssuerValue {
            entry: commitment.clone(),
            kind: ValueKind::Commitment(CommitmentAlg::Aes128),
            required: true,
        },
        IssuerValue {
            entry: claim.clone(),
            kind: ValueKind::ClaimValue,
            required: false,
        },
        IssuerValue {
            entry: future.clone(),
            kind: ValueKind::Other,
            required: false,
        },
    ];
    let value = |entry: &Value, value: Value| engine_ports::AuxiliaryDataValue {
        entry: entry.clone(),
        value,
    };
    // The nym_auth 0.7 vector's psc, two AES blocks.
    let psc = "tAJ7K_o1SkieGdq8ptFFmkss43UxmfwJclJkzEa3Tfc";
    // §6.5: the sent entry matches the advertised one but for `required`.
    assert_eq!(
        sent_entries(&asked, &[value(&commitment, serde_json::json!(psc))]),
        Ok(vec![
            serde_json::json!({"type": "commitment", "alg": "aes-128",
            "value_digest": {"namespace": "eu.nym_auth.v1", "digest_id": 1},
            "commitment": psc})
        ])
    );
    let other = serde_json::json!({"type": "commitment", "alg": "sha-256", "path": ["y"]});
    let rows = [
        (
            vec![value(&other, serde_json::json!(psc))],
            AuxValueError::Unasked,
        ),
        (
            vec![
                value(&commitment, serde_json::json!(psc)),
                value(&commitment, serde_json::json!(psc)),
            ],
            AuxValueError::Twice,
        ),
        (
            vec![value(&claim, serde_json::json!("M-1"))],
            AuxValueError::RequiredMissing,
        ),
        (
            vec![value(&commitment, serde_json::json!("AAAA"))],
            AuxValueError::Commitment,
        ),
        (
            vec![value(&commitment, serde_json::json!(format!("{psc}=")))],
            AuxValueError::Commitment,
        ),
        // §6.5, step 3: the issuer matches the advertised parameters, so the host adds members
        // and changes none.
        (
            vec![
                value(&commitment, serde_json::json!(psc)),
                value(&future, serde_json::json!({"purpose": "y"})),
            ],
            AuxValueError::OtherMembers,
        ),
    ];
    for (values, refusal) in rows {
        assert_eq!(sent_entries(&asked, &values), Err(refusal));
    }
}
