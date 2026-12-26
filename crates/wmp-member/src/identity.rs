// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
//! The member identity: the SAN DNS names of the X.509 chain's leaf.
//! wmp-mls's provider checks that the identity key is the leaf's key.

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
