//! The linked documents' integrity (CSC §6.3): what a fetch of a document returned, its check
//! against the document's checksum, and what phase 2 finds when a check fails.

use std::borrow::Borrow;

use siros_openid4vp::rows::SriMetadata;
use siros_openid4vp::sri;
use siros_syntax::AllOf;

/// A linked document's `href` as its entry writes it: any text, https or `data:` included (CSC
/// §6.2.1), compared byte for byte.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DocumentHref(String);

impl DocumentHref {
    /// The `href` of that text.
    #[must_use]
    pub fn new(href: &str) -> Self {
        Self(href.to_owned())
    }

    /// The text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Borrow<str> for DocumentHref {
    fn borrow(&self) -> &str {
        &self.0
    }
}

/// The linked documents the wallet holds, sorted by `href`. A lookup compares about log2 n
/// `href`s, and a Verifier's choice of `href`s cannot make it slower.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Held(Vec<(DocumentHref, Fetched)>);

impl Held {
    /// The documents; an `href` given twice holds the later one.
    pub(crate) fn new(documents: impl IntoIterator<Item = (DocumentHref, Fetched)>) -> Self {
        let mut documents: Vec<(DocumentHref, Fetched)> = documents.into_iter().collect();
        documents.reverse();
        documents.sort_by(|(a, _), (b, _)| a.0.cmp(&b.0));
        documents.dedup_by(|(later, _), (kept, _)| later == kept);
        Self(documents)
    }

    /// What fetching the document at `href` returned.
    pub(crate) fn get(&self, href: &str) -> Option<&Fetched> {
        let at = self
            .0
            .binary_search_by(|(held, _)| held.as_str().cmp(href))
            .ok()?;
        self.0.get(at).map(|(_, fetched)| fetched)
    }

    /// The documents, by `href` (feature `resolve`: phase 2's informed profile reads them).
    #[cfg(feature = "resolve")]
    pub(crate) fn documents(&self) -> &[(DocumentHref, Fetched)] {
        &self.0
    }
}

/// What fetching a linked document returned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Fetched {
    /// The content.
    Content(Vec<u8>),
    /// The fetch failed.
    Failed,
}

impl Fetched {
    /// Whether the content matches the checksum (W3C SRI metadata); a failed fetch matches none.
    pub(crate) fn verifies(&self, checksum: &str) -> bool {
        match self {
            Self::Content(content) => {
                sri::matches(content, &SriMetadata::written(checksum.to_owned()))
            }
            Self::Failed => false,
        }
    }
}

/// A linked document whose integrity check failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FailedDocument {
    href: DocumentHref,
    fetched: Fetched,
}

impl FailedDocument {
    #[cfg(feature = "resolve")]
    pub(crate) const fn new(href: DocumentHref, fetched: Fetched) -> Self {
        Self { href, fetched }
    }

    /// The document's link.
    #[must_use]
    pub const fn href(&self) -> &DocumentHref {
        &self.href
    }

    /// What the fetch returned: content that does not match the checksum, or nothing.
    #[must_use]
    pub const fn fetched(&self) -> &Fetched {
        &self.fetched
    }
}

/// What phase 2 finds: the linked documents of the entry whose integrity check failed, at least
/// one, in the entry's order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FailedDocuments(AllOf<FailedDocument>);

impl FailedDocuments {
    #[cfg(feature = "resolve")]
    /// The finding of the failed documents; `None` when none failed.
    pub(crate) fn of(failed: Vec<FailedDocument>) -> Option<Self> {
        AllOf::new(failed).map(Self)
    }

    /// The failed documents in the entry's order.
    #[must_use]
    pub fn documents(&self) -> &[FailedDocument] {
        self.0.items()
    }
}
