//! The original Client Identifiers of the X.509 prefixes (§5.9.3): `x509_hash`'s leaf hash and
//! `x509_san_dns`'s DNS name, and how each compares.

use std::fmt;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use siros_openid4vp::ids::DnsName;
use siros_openid4vp::uri::ResponseUri;
use x509_cert::ext::pkix::SubjectAltName;
use x509_cert::ext::pkix::name::GeneralName;

use crate::X509Refusal;
use crate::chain::ChainCertificate;

/// A SHA-256 hash of a leaf certificate's DER, as `x509_hash` writes it: base64url without
/// padding of 32 octets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LeafHash([u8; 32]);

impl LeafHash {
    /// The hash an original Client Identifier writes.
    ///
    /// # Errors
    ///
    /// The text is no base64url without padding of 32 octets.
    pub fn parse(original: &str) -> Result<Self, X509Refusal> {
        URL_SAFE_NO_PAD
            .decode(original)
            .ok()
            .and_then(|octets| <[u8; 32]>::try_from(octets).ok())
            .map(Self)
            .ok_or_else(|| X509Refusal::HashSyntax {
                original: original.to_owned(),
            })
    }

    pub(crate) const fn of(octets: [u8; 32]) -> Self {
        Self(octets)
    }

    /// The digest's octets.
    #[must_use]
    pub const fn octets(&self) -> &[u8; 32] {
        &self.0
    }

    /// The hash as `x509_hash` writes it.
    #[must_use]
    pub fn text(&self) -> HashText {
        HashText(URL_SAFE_NO_PAD.encode(self.0))
    }
}

/// A [`LeafHash`] as `x509_hash` writes it, which a refusal quotes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HashText(String);

impl HashText {
    /// The text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for HashText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// The DNS name of an `x509_san_dns` Client Identifier, in preferred name syntax
/// ([`DnsName`]). A U-label is no such name (reading 14).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SanDnsName(DnsName<'static>);

impl SanDnsName {
    /// The DNS name an original Client Identifier writes.
    ///
    /// # Errors
    ///
    /// The text is no DNS name in preferred name syntax.
    pub fn parse(original: &str) -> Result<Self, X509Refusal> {
        DnsName::parse(original.to_owned())
            .map(Self)
            .map_err(|refused| X509Refusal::SanSyntax {
                original: refused.value,
            })
    }

    /// Whether a dNSName entry of the certificate's subjectAltName names it, compared after
    /// ASCII lowercasing (RFC 5280 §7.2); `false` without the extension.
    ///
    /// # Errors
    ///
    /// The extension is no DER SubjectAltName, or appears twice (RFC 5280 §4.2).
    pub fn names(&self, certificate: &ChainCertificate) -> Result<bool, X509Refusal> {
        let extension = certificate
            .certificate()
            .tbs_certificate()
            .get_extension::<SubjectAltName>()
            .map_err(X509Refusal::SubjectAltName)?;
        Ok(extension.is_some_and(|(_, SubjectAltName(names))| {
            names.iter().any(|name| match name {
                GeneralName::DnsName(dns) => dns.as_str().eq_ignore_ascii_case(self.as_str()),
                _ => false,
            })
        }))
    }

    /// Whether the `response_uri`'s host is the name, compared the same way.
    #[must_use]
    pub fn hosts(&self, uri: &ResponseUri) -> bool {
        uri.host().eq_ignore_ascii_case(self.as_str())
    }

    /// The name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }

    /// The name as the core's [`DnsName`].
    #[must_use]
    pub const fn dns_name(&self) -> &DnsName<'static> {
        &self.0
    }
}

impl fmt::Display for SanDnsName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}
