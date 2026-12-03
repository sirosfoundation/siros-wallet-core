// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
//! The member identity: the X.509 chain's leaf and key, the RFC 9420
//! §5.3.1 binding checks. Every piece is transport-independent.

use anyhow::{anyhow, Result};

/// One DER certificate's SAN DNS names.
pub fn leaf_dns_names(der: &[u8]) -> Result<Vec<String>> {
    use x509_cert::der::Decode;
    use x509_cert::ext::pkix::SubjectAltName;
    let cert = x509_cert::Certificate::from_der(der)
        .map_err(|e| anyhow!("the leaf does not parse as a certificate: {e}"))?;
    let san_oid = x509_cert::der::oid::ObjectIdentifier::new_unwrap("2.5.29.17");
    let mut dns_names = Vec::new();
    for extension in cert.tbs_certificate.extensions.iter().flatten() {
        if extension.extn_id == san_oid {
            let san = SubjectAltName::from_der(extension.extn_value.as_bytes())
                .map_err(|e| anyhow!("the leaf's SAN does not parse: {e}"))?;
            for name in san.0.iter() {
                if let x509_cert::ext::pkix::name::GeneralName::DnsName(host) = name {
                    dns_names.push(host.to_string());
                }
            }
        }
    }
    Ok(dns_names)
}

/// A decoded public key, either MLS suite algorithm (Ed25519 RFC
/// 8410, P-256 RFC 5915). Decoded, not SPKI bytes: RFC 5480 §2.2
/// permits a compressed SEC1 point in a certificate's SPKI while the
/// key's own SPKI emits the uncompressed form — the same key, two
/// encodings. Comparison is on the key.
#[derive(Debug, PartialEq)]
pub enum PublicKey {
    Ed25519(ed25519_dalek::VerifyingKey),
    P256(p256::PublicKey),
}

/// The private key's public half, decoded.
pub fn key_public(pkcs8_der: &[u8]) -> Result<PublicKey> {
    use ed25519_dalek::pkcs8::DecodePrivateKey;
    if let Ok(ed) = ed25519_dalek::SigningKey::from_pkcs8_der(pkcs8_der) {
        return Ok(PublicKey::Ed25519(ed.verifying_key()));
    }
    if let Ok(ec) = <p256::SecretKey as p256::pkcs8::DecodePrivateKey>::from_pkcs8_der(pkcs8_der) {
        return Ok(PublicKey::P256(ec.public_key()));
    }
    Err(anyhow!(
        "the private key is neither Ed25519 (RFC 8410) nor P-256 (RFC 5915) PKCS#8"
    ))
}

/// The leaf certificate's public key, decoded from its SPKI.
pub fn leaf_public_key(der: &[u8]) -> Result<PublicKey> {
    use ed25519_dalek::pkcs8::DecodePublicKey;
    use x509_cert::der::{Decode, Encode};
    let cert = x509_cert::Certificate::from_der(der)
        .map_err(|e| anyhow!("the leaf does not parse as a certificate: {e}"))?;
    let spki = cert
        .tbs_certificate
        .subject_public_key_info
        .to_der()
        .map_err(|e| anyhow!("the leaf's SPKI does not encode: {e}"))?;
    if let Ok(ed) = ed25519_dalek::VerifyingKey::from_public_key_der(&spki) {
        return Ok(PublicKey::Ed25519(ed));
    }
    if let Ok(p) = <p256::PublicKey as p256::pkcs8::DecodePublicKey>::from_public_key_der(&spki) {
        return Ok(PublicKey::P256(p));
    }
    Err(anyhow!(
        "the leaf's public key is neither Ed25519 (RFC 8410) nor P-256 (RFC 5915)"
    ))
}
