//! The two composed sides' rules, each mirrored from its source: the
//! verifier's authorization request and KB check from siros-verifier-core,
//! the wallet's binding rule from wmp-openid4x §3.2.5, EC TS12 v1.0.1
//! §3.6/§4.2 and the in-tree rulebooks that implement them.

use base64::Engine as _;
use serde_json::{json, Value};

// ─── The verifier's request construction (siros-verifier-core) ─────────────
//
// siros-verifier-core arms its authorization request in
// `src/oid4vp.rs::create_request_with_response_mode`: the deployment's
// `RequestConfig.transaction_data` (the base64url strings, served
// verbatim), the session's client_id by the `x509_hash` scheme, and — when
// entries exist — the signed request object carries them beside a
// request-level `transaction_data_hashes_alg: ["sha-256"]` (lines 586-588:
// "sha-256 — the only alg this verifier verifies"). The tunnelbana plugin
// passes the configured entries through to that construction
// (tunnelbana-plugin/src/lib.rs, `VpBackendConfig::transaction_data`).

/// The verifier's `REQUEST_AUD` (siros-verifier-core src/oid4vp.rs:28).
pub(crate) const REQUEST_AUD: &str = "https://self-issued.me/v2";

/// The verifier's signing key and certificate: the conformance suite's
/// own wallet-test configuration (siros-conformance,
/// `configs/conformance/vp-wallet-config.json`), the same fixture
/// `oid4vp_request.rs` signs its request objects with.
pub(crate) fn verifier_jwk() -> Value {
    json!({
        "kty": "EC",
        "crv": "P-256",
        "x": "HPtEYEEQNGcOGGtQXnm8VbbryWYOF7dlmTKcDwIxk60",
        "y": "Knv02968XSiEmNSoGPaHX3LXl-boQztsK0DB46VhE68",
        "d": "Z8iB5ltQ0Yf8Wyyafbmypw49VKegZLn2BBjzFzhMHGU",
        "kid": "vp-verifier-key-1",
        "use": "sig",
        "alg": "ES256",
        "x5c": [
            "MIIBvjCCAWOgAwIBAgIUfw4in2xbbaO4BRVzCMJ9jcx+MYUwCgYIKoZIzj0EAwIwIjEgMB4GA1UEAwwXY29uZm9ybWFuY2UuZXhhbXBsZS5jb20wHhcNMjYwNTE1MDc1MzQ1WhcNMjcwNTE1MDc1MzQ1WjAiMSAwHgYDVQQDDBdjb25mb3JtYW5jZS5leGFtcGxlLmNvbTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABBz7RGBBEDRnDhhrUF55vFW268lmDhe3ZZkynA8CMZOtKnv02968XSiEmNSoGPaHX3LXl+boQztsK0DB46VhE6+jdzB1MB0GA1UdDgQWBBR/zA7h3+ikKBoa3jyMiSX7sFdkyzAfBgNVHSMEGDAWgBR/zA7h3+ikKBoa3jyMiSX7sFdkyzAPBgNVHRMBAf8EBTADAQH/MCIGA1UdEQQbMBmCF2NvbmZvcm1hbmNlLmV4YW1wbGUuY29tMAoGCCqGSM49BAMCA0kAMEYCIQC4lhxwiQy3+GPtzdQW9IlDSrQoEnncom6YsKZ3izHuIgIhAKZIjNYWTG0xIpFrS4DVkvo1qiV9kNf1Qvp8StOW6pEr"
        ]
    })
}

/// The base64url SHA-256 over the verifier's certificate DER — the
/// `x509_hash` client_id value (OpenID4VP 1.0 §5.2.3), computed the way
/// `oid4vp_request.rs::verifier_hash` computes it.
pub(crate) fn verifier_hash() -> String {
    let jwk = verifier_jwk();
    let cert = jwk["x5c"][0].as_str().unwrap_or_default();
    // The x5c entry is padded base64 (RFC 7515 §4.1.6): the URL-safe
    // alphabet decodes it once mapped.
    let url_safe: String = cert
        .trim_end_matches('=')
        .chars()
        .map(|c| match c {
            '+' => '-',
            '/' => '_',
            c => c,
        })
        .collect();
    let der = jose_rs::base64url::decode(&url_safe).expect("the certificate decodes");
    let digest =
        kryptering::digest::digest(kryptering::HashAlgorithm::Sha256, &der).expect("sha256");
    wmp_core::token::base64url_unpadded(&digest)
}

/// The DCQL query the verifier's TS12 deployment arms: one SCA Attestation
/// (an SD-JWT VC, EC TS12 v1.0.1 §1.2 — this version covers SD-JWT VC
/// only), bound to the query id the transaction data entry names.
pub(crate) fn sca_dcql_query() -> Value {
    json!({
        "credentials": [{
            "id": "pay",
            "format": "dc+sd-jwt",
            "meta": {"vct_values": ["https://psd2.standard.org/payment_account"]}
        }]
    })
}

/// The signed request object exactly as siros-verifier-core arms it for a
/// TS12 deployment (src/oid4vp.rs, `create_request_with_response_mode`):
/// the ES256 JWS over the payload with the `x5c` chain in the header, the
/// client_id by the `x509_hash` scheme, the DCQL query, and — when
/// `entries` is not empty — the transaction data beside its request-level
/// hash algorithms (lines 586-588).
pub(crate) fn verifier_request_object(entries: &[String], query: &Value) -> String {
    verifier_request_object_with_transaction_data(json!(entries), query)
}

/// The verifier's request object with the `transaction_data` member set to
/// `transaction_data` verbatim: the entries' array, or any other JSON
/// value the arm study puts there (the `null` member's parse rule).
pub(crate) fn verifier_request_object_with_transaction_data(
    transaction_data: Value,
    query: &Value,
) -> String {
    let jwk: jose_rs::jwk::Jwk =
        serde_json::from_value(verifier_jwk()).expect("the verifier JWK parses");
    let mut header = jose_rs::header::JoseHeader::new("ES256");
    header.typ = Some("oauth-authz-req+jwt".to_owned());
    header.kid = Some("vp-verifier-key-1".to_owned());
    header.x5c = Some(vec![verifier_jwk()["x5c"][0]
        .as_str()
        .unwrap_or_default()
        .to_owned()]);
    let client_id = format!("x509_hash:{}", verifier_hash());
    // The verifier's response-encryption key (src/oid4vp.rs mints a fresh
    // ECDH-ES P-256 key per request; its public part rides
    // client_metadata.jwks in every response mode).
    let mut enc_key = jose_rs::jwk::generate_ec("P-256").expect("the enc key mints");
    enc_key.alg = Some("ECDH-ES".to_owned());
    enc_key.use_ = Some("enc".to_owned());
    enc_key.kid = Some("enc-key-1".to_owned());
    let enc_pub = enc_key.to_public_jwk();
    let mut payload = json!({
        "iat": 1_000,
        "exp": 1_300,
        "aud": REQUEST_AUD,
        "client_id": client_id,
        "response_type": "vp_token",
        "response_mode": "direct_post",
        "nonce": "ts12-nonce-1",
        "state": "ts12-state-1",
        "dcql_query": query,
        "response_uri": "https://verifier.example/response",
        "client_metadata": {
            "jwks": {"keys": [enc_pub]},
            "vp_formats_supported": {
                "dc+sd-jwt": {"sd-jwt_alg_values": ["ES256"], "kb-jwt_alg_values": ["ES256"]}
            }
        },
    });
    // The member rides verbatim — the entries' array, or the `null`
    // member whose parse rule the gate module pins. An empty array is
    // the verifier's pre-TS12 shape: the member is absent altogether
    // (siros-verifier-core adds it only for armed entries).
    let carries_member = !matches!(&transaction_data, Value::Array(entries) if entries.is_empty());
    if carries_member {
        payload["transaction_data"] = transaction_data.clone();
        if transaction_data
            .as_array()
            .is_some_and(|entries| !entries.is_empty())
        {
            // TS12: the alg the verifier will accept at verification
            // (siros-verifier-core src/oid4vp.rs:586-588).
            payload["transaction_data_hashes_alg"] = json!(["sha-256"]);
        }
    }
    let payload_bytes = payload.to_string().into_bytes();
    // The x5c chain is a key-reference member (RFC 7515 §4.1.6).
    let mut options = jose_rs::jws::compact::SignOptions::default();
    options.allow_key_reference_headers = true;
    jose_rs::jws::compact::sign_with_jwk_options(&jwk, &payload_bytes, &header, &options)
        .expect("the request object signs")
}

/// The flow-start params carrying the verifier's signed request (the
/// by-value JAR form, the request object embedded).
pub(crate) fn flow_params(entries: &[String], query: &Value) -> wmp_core::methods::FlowStartParams {
    let request = verifier_request_object(entries, query);
    serde_json::value::RawValue::from_string(json!({ "request": request }).to_string())
        .map(|raw| wmp_core::methods::FlowStartParams {
            wmp: wmp_core::types::Metadata::default(),
            flow_id: "flow-ts12-1".to_owned(),
            flow_type: "oid4vp".to_owned(),
            params: Some(raw),
            timeout: None,
        })
        .expect("the flow params serialize")
}

// ─── The transaction data entries (EC TS12 v1.0.1 §4.2, §4.3) ──────────────

/// The entry object of `type_` for `credential_ids` with `payload`,
/// base64url-encoded the way the verifier's deployment arms it — the JSON
/// of EC TS12 v1.0.1 §4.2: `type`, `credential_ids`,
/// `transaction_data_hashes_alg` and `payload`, all four members.
pub(crate) fn ts12_entry(
    type_: &str,
    credential_ids: &[&str],
    hashes_alg: Option<&str>,
    payload: Value,
) -> String {
    let mut entry = json!({
        "type": type_,
        "credential_ids": credential_ids,
        "payload": payload,
    });
    if let Some(alg) = hashes_alg {
        // §4.2: REQUIRED, as specified in OID4VP — an array of Hash Name
        // Strings (the wmp-openid4x §3.2.5 table; CS-12's bare string is
        // accepted from older peers by the wallet's rulebooks).
        entry["transaction_data_hashes_alg"] = json!([alg]);
    }
    jose_rs::base64url::encode(entry.to_string().as_bytes())
}

/// The payment entry of EC TS12 v1.0.1 §4.3.1: the `urn:eudi:sca:payment:1`
/// payload with its required members (`transaction_id`, `payee.name`,
/// `payee.id`, `currency`, `amount`), carrying §4.2's
/// `transaction_data_hashes_alg`.
pub(crate) fn ts12_payment_entry() -> String {
    ts12_entry(
        "urn:eudi:sca:payment:1",
        &["pay"],
        Some("sha-256"),
        json!({
            "transaction_id": "tx-0001",
            "payee": {
                "name": "Example Shop AB",
                "id": "SE1234567890"
            },
            "currency": "EUR",
            "amount": 49.99
        }),
    )
}

/// The published wire example of wmp-openid4x §3.2.5: the entry exactly
/// as the verifier's array carried it (a
/// `urn:eudi:sca:payment:1`-typed payment with no per-entry
/// `transaction_data_hashes_alg`) — the published vector for the raw
/// string's verbatim ride.
pub(crate) const SPEC_EXAMPLE_ENTRY: &str = "eyJ0eXBlIjoidXJuOmV1ZGk6c2NhOnBheW1lbnQ6MSIsImNyZWRlbnRpYWxfaWRzIjpbInBheSJdLCJwYXlsb2FkIjp7InRyYW5zYWN0aW9uX2lkIjoidHgtMDAwMSJ9fQ";

/// The engine's allow-listed payment type
/// (`KNOWN_TRANSACTION_DATA_TYPES`, engine-core/src/oid4vp/types.rs): the
/// one transaction type the engine's gate admits today, in the §4.2 entry
/// shape without the per-entry alg (OpenID4VP B.3.3.1's default sha-256
/// then governs the hash).
pub(crate) fn owf_payment_entry() -> String {
    owf_payment_entry_of_tx("tx-0002")
}

/// A second entry of the engine's allow-listed type, so a request can
/// serve more than one and the order of the bound hashes is observable.
pub(crate) fn owf_payment_entry_of_tx(transaction_id: &str) -> String {
    ts12_entry(
        "owf_payment_initiation",
        &["pay"],
        None,
        json!({
            "transaction_id": transaction_id,
            "payee": {"name": "Example Shop AB", "id": "SE1234567890"},
            "currency": "EUR",
            "amount": 49.99
        }),
    )
}

// ─── The wallet's binding rule (wmp-openid4x §3.2.5; EC TS12 §3.6) ──────────

/// The SHA-256 digest of `bytes`, base64url without padding — the element
/// of `transaction_data_hashes` (OpenID4VP 1.0 B.3.3.1: base64url of the
/// hash over the entry's bytes, the string hashed as received, without
/// base64url decoding).
pub(crate) fn sha256_b64u(bytes: &[u8]) -> String {
    let digest =
        kryptering::digest::digest(kryptering::HashAlgorithm::Sha256, bytes).expect("sha256");
    wmp_core::token::base64url_unpadded(&digest)
}

/// The four rulebooks this wallet holds (EC TS12 v1.0.1 §4.3;
/// siros-transaction-data `Ts12Type::ALL`): the types whose KB binding
/// carries §3.6's claims.
pub(crate) const TS12_TYPES: [&str; 4] = [
    "urn:eudi:sca:payment:1",
    "urn:eudi:sca:login_risk_transaction:1",
    "urn:eudi:sca:account_access:1",
    "urn:eudi:sca:emandate:1",
];

/// Whether the entry `raw` is of a TS12 rulebook type: whether its decoded
/// `type` is one of §4.3's four.
pub(crate) fn entry_is_ts12(raw: &str) -> bool {
    let decoded = jose_rs::base64url::decode(raw).expect("the entry decodes");
    serde_json::from_slice::<Value>(&decoded)
        .ok()
        .and_then(|entry| entry.get("type").and_then(Value::as_str).map(str::to_owned))
        .is_some_and(|ty| TS12_TYPES.contains(&ty.as_str()))
}

/// The KB-JWT claims the wallet binds for `served`
/// (wmp-openid4x §3.2.5 requirement 1; EC TS12 v1.0.1 §3.6): each entry's
/// digest over its raw ASCII bytes, in the verifier's order, the chosen
/// `transaction_data_hashes_alg` when the entry carried one (B.3.3.1), and
/// — under a TS12 rulebook — §3.6's `jti`, `response_mode` and `amr`.
///
/// This is the rule `siros-transaction-data`'s `Binding::kb_jwt_claims`
/// implements for the wallet's host stack (crates/siros-transaction-data/
/// src/output.rs, T7); the flow's scripted host binds by it.
pub(crate) fn wallet_binding_claims(served: &[String], response_mode: &str) -> Value {
    // Requirement 1: hash `raw` — the ASCII bytes exactly as received, in
    // the order given; the entry's own `transaction_data_hashes_alg`
    // names the algorithm, else sha-256.
    let mut claims = json!({
        "transaction_data_hashes": served
            .iter()
            .map(|raw| sha256_b64u(raw.as_bytes()))
            .collect::<Vec<_>>(),
    });
    let entry_algs: Vec<Option<String>> = served
        .iter()
        .map(|raw| {
            let decoded = jose_rs::base64url::decode(raw).expect("the entry decodes");
            serde_json::from_slice::<Value>(&decoded)
                .expect("the entry is JSON")
                .get("transaction_data_hashes_alg")
                .and_then(Value::as_array)
                .and_then(|algs| algs.first())
                .and_then(Value::as_str)
                .map(str::to_owned)
        })
        .collect();
    if let [Some(alg)] = entry_algs.as_slice() {
        // B.3.3.1: the single chosen name, as a string.
        claims["transaction_data_hashes_alg"] = json!(alg);
    }
    if served.iter().any(|raw| entry_is_ts12(raw)) {
        // EC TS12 v1.0.1 §3.6: `jti` (a fresh random value — the
        // Authentication Code), `response_mode` (the request's own value)
        // and `amr` (the factors that authorized the presentation, at
        // least two categories).
        claims["jti"] = json!("AAAAAAAAAAAAAAAAAAAAAA");
        claims["response_mode"] = json!(response_mode);
        claims["amr"] = json!([
            {"knowledge": "pin_6_or_more_digits"},
            {"possession": "key_in_remote_wscd"},
        ]);
    }
    claims
}

// ─── The verifier's KB check (siros-verifier-core src/sdjwt.rs) ─────────────

/// The transaction-data leg of the verifier's KB verification, mirrored
/// from siros-verifier-core `src/sdjwt.rs` (the `HolderBinding::Required`
/// match, lines 989-1027): when the request served entries the KB MUST
/// carry `transaction_data_hashes` whose every element is the sha-256
/// digest of a served entry (base64url, over the raw ASCII bytes); when it
/// served none, a KB carrying hashes is refused. The refusal strings are
/// the verifier's own, so a composition failure names itself the same on
/// both sides of the repo boundary.
pub(crate) fn verifier_transaction_check(
    kb_claims: &Value,
    served: &[String],
) -> Result<(), &'static str> {
    if !served.is_empty() {
        let Some(hashes) = kb_claims
            .get("transaction_data_hashes")
            .and_then(Value::as_array)
        else {
            return Err(
                "the KB-JWT carries no transaction_data_hashes — the wallet did not bind the served transaction data",
            );
        };
        let expected: Vec<String> = served
            .iter()
            .map(|entry| {
                base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .encode(sha256_digest(entry.as_bytes()))
            })
            .collect();
        let presented: Vec<String> = hashes
            .iter()
            .filter_map(|v| v.as_str().map(str::to_owned))
            .collect();
        if !presented.iter().all(|h| expected.contains(h)) {
            return Err(
                "the KB-JWT's transaction_data_hashes do not match the served transaction data",
            );
        }
        Ok(())
    } else if kb_claims.get("transaction_data_hashes").is_some() {
        Err("the KB-JWT carries transaction_data_hashes but the request served no transaction data")
    } else {
        Ok(())
    }
}

/// The SHA-256 digest the way the verifier computes it
/// (siros-verifier-core tests/sdjwt.rs, `td_hash`: sha2 over the raw
/// bytes, base64url without padding). Independent of the wallet's
/// `sha256_b64u` above by the crate, not by the bytes: both must agree.
fn sha256_digest(bytes: &[u8]) -> Vec<u8> {
    use sha2::Digest;
    sha2::Sha256::digest(bytes).to_vec()
}
