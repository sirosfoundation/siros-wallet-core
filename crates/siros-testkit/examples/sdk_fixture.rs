// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
//! Generate synthetic, holder-bound credentials for the SDK and browser tests.
use std::{error::Error, fs, path::PathBuf};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use p256::ecdsa::{Signature, SigningKey, signature::Signer as _};
use p256::pkcs8::EncodePrivateKey as _;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use siros_openid4vp::json::Node;
use siros_testkit::jose::{self, P256Scalar, VERIFIER_SECRET};
use siros_testkit::{holder, issuer, render::Language, sd_jwt_issuer, sd_jwt_reading, x509};

fn main() -> Result<(), Box<dyn Error>> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/sdk-fixture");
    fs::create_dir_all(&dir)?;
    let key = holder::p256_key()?;
    let view = Node::parse(
        r#"{
        "type":"urn:eudi:pid:1","metadata":{},"values":{"given_name":"Erika","birthdate":"1990-01-01"},
        "alg":"ES256","curve":"P-256","key_alg":"ES256","key_curve":"P-256"
    }"#,
    )?;
    let data = sd_jwt_issuer::issue(&view)?;
    let query = json!({"credentials":[{
        "id":"identity", "format":"dc+sd-jwt",
        "meta":{"vct_values":["urn:eudi:pid:1"]}, "claims":[{"path":["given_name"]}]
    }]});
    fs::write(dir.join("test-signer.pk8"), key.to_pkcs8_der()?.as_bytes())?;
    fs::write(dir.join("personal-id.sd-jwt"), data)?;
    fs::write(dir.join("query.json"), query.to_string())?;
    let signer = SigningKey::from_slice(VERIFIER_SECRET.octets())?;
    let leaf = x509::certificate(&x509::Leaf {
        subject: "SDK test document signer",
        point: x509::point(VERIFIER_SECRET.octets())?,
        dns: &[],
        uris: &["https://issuer.example/tenant"],
    })?;
    let view = Node::parse(
        r#"{
        "type":"org.iso.18013.5.1.mDL","values":{"org.iso.18013.5.1":{"given_name":"Erika"}},
        "issuer_alg":-7,"device_alg":-7,"device_curve":"P-256",
        "validity":{"not_before":1767225600,"not_after":2051222400}
    }"#,
    )?;
    let document = issuer::issue_signed(&view, &[leaf, x509::ca_root()?], |input| {
        let signature: Signature = signer.sign(input);
        signature.to_bytes().to_vec()
    })?;
    fs::write(
        dir.join("driving-licence.mdoc"),
        URL_SAFE_NO_PAD.encode(document),
    )?;
    let point = holder::coordinates("P-256")?.ok_or("missing test key")?;
    let canonical = json!({"crv":"P-256", "kty":"EC",
        "x":URL_SAFE_NO_PAD.encode(point.x), "y":URL_SAFE_NO_PAD.encode(point.y)});
    fs::write(
        dir.join("driving-licence.thumbprint"),
        URL_SAFE_NO_PAD.encode(Sha256::digest(canonical.to_string())),
    )?;
    for (n, source) in Language::English.sources().into_iter().enumerate() {
        fs::write(dir.join(format!("wording-{n}.txt")), source)?;
    }
    fs::write(dir.join("payment.json"), payment()?.to_string())?;
    Ok(())
}

/// One CS-12 payment for every SDK. Clients decrypt the delivery independently
/// and compare the holder signature with the exact, deliberately noncanonical entry.
fn payment() -> Result<Value, Box<dyn Error>> {
    let metadata = include_str!("../../siros-ts12/tests/data/cs12-sca-iban.json");
    let bank: Value = serde_json::from_str(metadata)?;
    let view = json!({
        "type":bank["vct"],"issuer":"https://issuer.bank.example",
        "values":{"iban":"NL91ABNA0417164300","currency":"EUR"},
        "alg":"ES256","curve":"P-256","key_alg":"ES256","key_curve":"P-256"
    })
    .to_string();
    let issued = sd_jwt_issuer::issue(&Node::parse(&view)?)?;
    let credential = sd_jwt_reading::read(&issued)?;
    let issuer = P256Scalar::new([7; 32]).ok_or("missing bank key")?;
    let signed = jose::compact_jws(
        &issuer,
        r#"{"typ":"dc+sd-jwt","alg":"ES256"}"#,
        &credential.payload.json_compact().to_string(),
    )?;

    let entry = URL_SAFE_NO_PAD.encode(br#"{"type":"urn:eudi:sca:payment:1","credential_ids":["pay"],"transaction_data_hashes_alg":  "sha-256",
 "payload":{"transaction_id":"9c3b1e2a-6f21-4e2a-9a71-2b7e6a5d1234","currency":"EUR","amount":129.95,
 "payee":{"name":"Example Merchant B.V.","id":"NL-KVK-12345678"}}}"#);
    let leaf = x509::certificate(&x509::Leaf {
        subject: "verifier.example",
        point: x509::point(VERIFIER_SECRET.octets())?,
        dns: &["verifier.example"],
        uris: &[],
    })?;
    let recipient = P256Scalar::new([9; 32]).ok_or("missing test recipient")?;
    let mut jwk: Value =
        serde_json::from_str(&jose::key_jwk(&recipient)?.json_compact().to_string())?;
    jwk["alg"] = json!("ECDH-ES");
    jwk["kid"] = json!("enc-1");
    jwk["use"] = json!("enc");
    let request = json!({
        "client_id":x509::x509_hash(&leaf), "expected_origins":["https://verifier.example"],
        "aud":"https://self-issued.me/v2", "exp":2_051_222_400_u64, "nonce":"challenge",
        "response_type":"vp_token","response_mode":"dc_api.jwt",
        "transaction_data":[entry],"client_metadata":{"jwks":{"keys":[jwk]}},
        "dcql_query":{"credentials":[{"id":"pay","format":"dc+sd-jwt",
            "meta":{"vct_values":[bank["extends"]]},"claims":[{"path":["iban"]}]}]}
    });
    let jwt = jose::compact_jws(
        &VERIFIER_SECRET,
        &x509::header(&x509::x5c(&leaf)?),
        &request.to_string(),
    )?;
    jwk["d"] = json!(URL_SAFE_NO_PAD.encode(recipient.octets()));
    Ok(json!({
        "credential":issued.replacen(&credential.issuer_jwt, &signed, 1), "metadata":metadata, "entry":entry,
        "base":json!({"vct":bank["extends"], "display":[{"locale":"en","name":"Bank account"}]}).to_string(),
        "request":json!({"request":jwt}).to_string(), "recipient":jwk.to_string()
    }))
}
