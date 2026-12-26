//! The original Client Identifiers of the X.509 prefixes (§5.9.3): `x509_hash`'s leaf hash,
//! `x509_san_dns`'s DNS name, `x509_san_uri`'s URI, and how each compares.

use std::borrow::Cow;
use std::fmt;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use fluent_uri::Uri;
use fluent_uri::component::Host;
use idna::AsciiDenyList;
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

/// A URI as `x509_san_uri` writes it. Draft 22 §5.10.4: "the Client Identifier MUST be a URI and
/// match a uniformResourceIdentifier Subject Alternative Name (SAN) \[RFC5280\] entry". It holds
/// the text as written and the form RFC 5280 §7.4 compares.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SanUri {
    original: String,
    comparable: String,
}

impl SanUri {
    /// The URI an original Client Identifier writes.
    ///
    /// # Errors
    ///
    /// The text is no URI (RFC 3986 §3): a scheme, `:`, and a hierarchical part.
    pub fn parse(original: &str) -> Result<Self, X509Refusal> {
        comparable(original)
            .map(|comparable| Self {
                original: original.to_owned(),
                comparable,
            })
            .ok_or_else(|| X509Refusal::SanUriSyntax {
                original: original.to_owned(),
            })
    }

    /// Whether a uniformResourceIdentifier entry of the certificate's subjectAltName names it.
    /// Both are prepared as RFC 5280 §7.4 requires, then compared exactly. An entry that is no
    /// URI names nothing. Without the extension the answer is `false`.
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
                GeneralName::UniformResourceIdentifier(uri) => {
                    comparable(uri.as_str()).is_some_and(|entry| entry == self.comparable)
                }
                _ => false,
            })
        }))
    }

    /// Whether the `response_uri` is the URI, compared the same way.
    #[must_use]
    pub fn locates(&self, uri: &ResponseUri) -> bool {
        comparable(uri.as_str()).is_some_and(|located| located == self.comparable)
    }

    /// The URI as written.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.original
    }
}

impl fmt::Display for SanUri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.original)
    }
}

/// The form in which RFC 5280 §7.4 compares a URI, "a case-sensitive exact match" after these
/// steps:
///
/// 1. an IDN host in its ASCII Compatible Encoding ([`ascii_host`]);
/// 2. the syntax-based normalization of RFC 3987 §5.3.2: the scheme and the host in lowercase,
///    percent-encodings with uppercase digits and unreserved characters decoded, dot segments
///    removed;
/// 3. the scheme-based normalization of RFC 3987 §5.3.3: a scheme's default port removed, and
///    an empty `http` or `https` path written `/`.
///
/// `None` for a text that is no URI, and for an IDN host that has no ASCII form.
fn comparable(text: &str) -> Option<String> {
    let ascii = ascii_host(text)?;
    let normalized = Uri::parse(ascii.as_ref()).ok()?.normalize();
    let web = matches!(normalized.scheme().as_str(), "http" | "https");
    match normalized.authority() {
        Some(authority) if web && normalized.path().as_str().is_empty() => {
            let end = normalized.scheme().as_str().len() + "://".len() + authority.as_str().len();
            let (head, tail) = normalized.as_str().split_at_checked(end)?;
            Some(format!("{head}/{tail}"))
        }
        _ => Some(normalized.as_str().to_owned()),
    }
}

/// `text` with its IDN host in the ASCII Compatible Encoding (RFC 5280 §7.4 step 1). A URI writes
/// an IDN host as percent-encoded UTF-8 (RFC 3986 §3.2.2: "each octet of the corresponding UTF-8
/// sequence must be percent-encoded"). The host converts as RFC 5891 §5 looks a name up, after
/// UTS #46's mapping (RFC 5895), each label beyond ASCII written `xn--` and its Punycode. Another
/// host stays as written. `None` for a text that is no URI, and for a host that decodes to no
/// UTF-8 or that the conversion refuses.
fn ascii_host(text: &str) -> Option<Cow<'_, str>> {
    let uri = Uri::parse(text).ok()?;
    let Some(authority) = uri.authority() else {
        return Some(Cow::Borrowed(text));
    };
    let Host::RegName(name) = authority.host_parsed() else {
        return Some(Cow::Borrowed(text));
    };
    let decoded = name.decode().to_string().ok()?;
    if decoded.is_ascii() {
        return Some(Cow::Borrowed(text));
    }
    let ace = idna::domain_to_ascii_cow(decoded.as_bytes(), AsciiDenyList::URL).ok()?;
    let start = uri.scheme().as_str().len()
        + "://".len()
        + authority
            .userinfo()
            .map_or(0, |userinfo| userinfo.as_str().len() + "@".len());
    let (head, rest) = text.split_at_checked(start)?;
    let tail = rest.get(authority.host().len()..)?;
    Some(Cow::Owned(format!("{head}{ace}{tail}")))
}
