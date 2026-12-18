// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
//! Generate synthetic, holder-bound credentials for the SDK and browser tests.
use std::{error::Error, fs, path::PathBuf};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use p256::ecdsa::{Signature, SigningKey, signature::Signer as _};
use p256::pkcs8::EncodePrivateKey as _;
use serde_json::json;
use sha2::{Digest as _, Sha256};
use siros_openid4vp::json::Node;
use siros_testkit::{holder, issuer, jose::VERIFIER_SECRET, render::Language, sd_jwt_issuer, x509};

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
    Ok(())
}
