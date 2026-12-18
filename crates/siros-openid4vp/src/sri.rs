//! W3C Subresource Integrity metadata, for the plug-ins that verify resources or attest them.
//!
//! Section numbers are those of W3C SRI, the Recommendation of 2016-06-23
//! (<https://www.w3.org/TR/2016/REC-SRI-20160623/>).

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use sha2::{Digest as _, Sha256, Sha384, Sha512};

use crate::ids::InvalidId;
use crate::rows::SriMetadata;

/// Integrity metadata for content with sha256, the algorithm the response claims use.
#[must_use]
pub fn integrity(content: &[u8]) -> SriMetadata {
    SriMetadata::written(format!(
        "sha256-{}",
        STANDARD.encode(Sha256::digest(content))
    ))
}

/// An SRI hash algorithm, weakest first (§3.2.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Algorithm {
    Sha256,
    Sha384,
    Sha512,
}

impl Algorithm {
    /// CSP2 §4.2's `hash-algo`, in any case (RFC 5234 §2.3).
    fn parse(name: &str) -> Option<Self> {
        match name.to_ascii_lowercase().as_str() {
            "sha256" => Some(Self::Sha256),
            "sha384" => Some(Self::Sha384),
            "sha512" => Some(Self::Sha512),
            _ => None,
        }
    }
}

/// One algorithm's digests, at least one.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Listed<const N: usize> {
    first: [u8; N],
    more: Vec<[u8; N]>,
}

impl<const N: usize> Listed<N> {
    /// The values that are a digest of `N` bytes: its base64 encoding (§2.1), in RFC 4648 §4's
    /// alphabet with canonical padding. No content matches another value (§3.3.5).
    fn decoded<'a>(values: impl Iterator<Item = &'a str>) -> Option<Self> {
        let mut digests = values.filter_map(|value| STANDARD.decode(value).ok()?.try_into().ok());
        Some(Self {
            first: digests.next()?,
            more: digests.collect(),
        })
    }

    fn contains(&self, digest: &[u8]) -> bool {
        std::iter::once(&self.first)
            .chain(&self.more)
            .any(|listed| digest == listed)
    }
}

/// The strongest algorithm's digests (§3.3.4).
#[derive(Debug, Clone, PartialEq, Eq)]
enum Digests {
    Sha256(Listed<32>),
    Sha384(Listed<48>),
    Sha512(Listed<64>),
}

/// W3C SRI integrity metadata (§3.5) and the digests that decide a match. Only
/// [`Integrity::parse`] makes one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Integrity {
    written: String,
    digests: Digests,
}

/// The tokens that are valid metadata and name a supported algorithm (§3.3.3), each as its
/// algorithm and its digest's text. Tokens split at ASCII white space, HTML5's space characters.
fn expressions(metadata: &str) -> impl Iterator<Item = (Algorithm, &str)> {
    metadata.split_ascii_whitespace().filter_map(|token| {
        let (expression, options) = token.split_once('?').unwrap_or((token, ""));
        let (name, value) = expression.split_once('-')?;
        let algorithm = Algorithm::parse(name)?;
        // §3.5's `hash-with-options`: each option is `*VCHAR`.
        (base64_value(value) && options.bytes().all(|b| b.is_ascii_graphic()))
            .then_some((algorithm, value))
    })
}

/// CSP2 §4.2's `base64-value`: `1*( ALPHA / DIGIT / "+" / "/" )*2( "=" )`.
fn base64_value(value: &str) -> bool {
    let body = value.trim_end_matches('=');
    !body.is_empty()
        && value.len() - body.len() <= 2
        && body
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
}

impl Integrity {
    /// The metadata a text writes. The strongest algorithm among its valid expressions decides
    /// (§3.3.4), and only that algorithm's digests are decoded.
    ///
    /// # Errors
    ///
    /// - The text holds no valid expression of a supported algorithm. §3.3.5 matches any content
    ///   there, and [`crate::sri::matches`] states why the core refuses.
    /// - No digest of the strongest algorithm decodes. No content can match it (§3.3.5).
    pub fn parse(text: &str) -> Result<Self, InvalidId> {
        let refused = || InvalidId {
            what: "W3C SRI integrity metadata",
            value: text.to_owned(),
        };
        let strongest = expressions(text)
            .map(|(algorithm, _)| algorithm)
            .max()
            .ok_or_else(refused)?;
        let values = expressions(text)
            .filter(|(algorithm, _)| *algorithm == strongest)
            .map(|(_, value)| value);
        let digests = match strongest {
            Algorithm::Sha256 => Listed::decoded(values).map(Digests::Sha256),
            Algorithm::Sha384 => Listed::decoded(values).map(Digests::Sha384),
            Algorithm::Sha512 => Listed::decoded(values).map(Digests::Sha512),
        }
        .ok_or_else(refused)?;
        Ok(Self {
            written: text.to_owned(),
            digests,
        })
    }

    /// The metadata as written.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.written
    }

    /// Whether content matches: any digest of the strongest algorithm may match (§3.3.5).
    #[must_use]
    pub fn matches(&self, content: &[u8]) -> bool {
        match &self.digests {
            Digests::Sha256(listed) => listed.contains(&Sha256::digest(content)),
            Digests::Sha384(listed) => listed.contains(&Sha384::digest(content)),
            Digests::Sha512(listed) => listed.contains(&Sha512::digest(content)),
        }
    }
}

/// Whether content matches a text of integrity metadata. A text [`Integrity::parse`] refuses
/// matches nothing. §3.3.5 matches any content when the metadata holds no valid expression of a
/// supported algorithm. Every caller requires the check, so the core refuses that metadata, and
/// absent metadata cannot pass.
#[must_use]
pub fn matches(content: &[u8], metadata: &SriMetadata) -> bool {
    Integrity::parse(metadata.as_str()).is_ok_and(|integrity| integrity.matches(content))
}
