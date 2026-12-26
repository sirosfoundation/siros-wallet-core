// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
//! Give the SDKs and browser the same issuer-bound nym_auth fixtures.
//! Public test keys only. Keep the signed MSO and issuer-signed items intact.
use std::{error::Error, fs, path::PathBuf};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use serde_json::json;
use sha2::{Digest as _, Sha256};
use siros_openid4vp::cbor::{self, Value};
use siros_testkit::x509;
use siros_zkp_catalogues::layout::V07_NAMESPACE;
use siros_zkp_catalogues::testing::v07::{item_vectors, unhex, vectors, Vector};

fn main() -> Result<(), Box<dyn Error>> {
    let [fixed, _, _] = vectors();
    let [_, _, pid] = item_vectors();
    write(
        "nym",
        fixed,
        json!({"value_digest":{"namespace": V07_NAMESPACE, "digest_id":0}}),
    )?;
    write("nym-pid", pid, json!({"path":[V07_NAMESPACE, "bsc"]}))
}

fn write(name: &str, vector: Vector, mut entry: serde_json::Value) -> Result<(), Box<dyn Error>> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/sdk-fixture");
    fs::create_dir_all(&dir)?;
    let keys = &vector.json["keys"];
    let secret = unhex(
        keys["document_signer"]["d"]
            .as_str()
            .ok_or("missing test key")?,
    );
    let leaf = x509::certificate(&x509::Leaf {
        subject: "SDK test document signer",
        point: x509::point(secret.as_slice().try_into()?)?,
        dns: &[],
        uris: &["https://issuer.example/tenant"],
    })?;
    // The rulebook's test leaf omits the issuer URI. Replace the unprotected
    // x5chain header (RFC 9360 §2) using the same public key.
    let mut doc = cbor::decode(&URL_SAFE_NO_PAD.decode(vector.data())?)?;
    let chain = doc
        .as_map_mut()
        .and_then(|map| {
            map.iter_mut()
                .find(|(k, _)| k.as_text() == Some("issuerAuth"))
        })
        .and_then(|(_, auth)| auth.as_array_mut()?.get_mut(1)?.as_map_mut())
        .and_then(|headers| headers.iter_mut().find(|(k, _)| k == &Value::from(33)))
        .ok_or("missing x5chain")?;
    chain.1 = Value::Bytes(leaf);
    let data = URL_SAFE_NO_PAD.encode(cbor::encode(&doc)?);
    let coord = |field: &str| {
        keys["device"][field]
            .as_str()
            .map(|hex| URL_SAFE_NO_PAD.encode(unhex(hex)))
    };
    let jwk = json!({"crv":"P-256","kty":"EC","x":coord("x"),"y":coord("y")});
    let thumbprint = URL_SAFE_NO_PAD.encode(Sha256::digest(jwk.to_string()));
    entry["type"] = json!("commitment");
    entry["alg"] = json!("aes-128");
    entry["opening"] = json!(URL_SAFE_NO_PAD.encode(vector.secret_seed()));
    let delivery = json!([entry]).to_string();
    fs::write(dir.join(format!("{name}.mdoc")), data)?;
    fs::write(dir.join(format!("{name}.thumbprint")), thumbprint)?;
    fs::write(dir.join(format!("{name}.auxiliary.json")), delivery)?;
    Ok(())
}
