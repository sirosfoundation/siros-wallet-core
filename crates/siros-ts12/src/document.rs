//! The registration document `ts12`: for a credential that is an SCA attestation the wallet
//! serves, each served type's display definitions as PaSO metadata over the type's base document
//! ([`crate::base`]), the form siros-paso's [`SchemeProfile`](siros_paso::scheme::SchemeProfile)
//! reads: `{"transaction_data_types": {type: metadata}}` (TS12 §3, §4.1, §4.1.1).

use std::borrow::Cow;
use std::fmt;

use siros_explain::Explain;
use siros_openid4vp::json::{JsonError, Node, Object};
use siros_openid4vp::known_object;
use siros_openid4vp::plugins::JsonText;
use siros_openid4vp::rows::HttpsUrl;
use siros_openid4vp::wallet::DocumentBytes;
use siros_syntax::{AllOf, Keyed};

use crate::AttestationType;
use crate::base::{self, BaseError, BaseType};
use crate::translate::{MetadataError, TypeMetadata, paso_metadata};

/// TS12 §3: the category of an SCA attestation.
const SCA_CATEGORY: &str = "urn:eu:europa:ec:eudi:sua:sca";

/// The SCA attestations the wallet serves TS12's types for.
#[derive(Debug, Clone, Copy)]
pub enum Served<'s> {
    /// Every SCA attestation (TS12 §3).
    Every,
    /// Those whose types name one of these (CS-12 §7.1 item 2: the three base types).
    Types(&'s AllOf<AttestationType>),
}

impl Served<'_> {
    /// Whether the wallet serves a credential of these types.
    fn serves(self, types: &[&str]) -> bool {
        match self {
            Self::Every => true,
            Self::Types(configured) => types.iter().any(|kind| {
                configured
                    .items()
                    .iter()
                    .any(|configured| configured.as_str() == *kind)
            }),
        }
    }
}

/// A member TS12 §4.1 lets a type write inline or by a `_uri` twin, which the document reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TwinnedMember {
    /// `claims`, beside `claims_uri`.
    Claims,
    /// `ui_labels`, beside `ui_labels_uri`.
    UiLabels,
}

impl TwinnedMember {
    /// The member's name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Claims => "claims",
            Self::UiLabels => "ui_labels",
        }
    }

    const fn uri(self) -> &'static str {
        match self {
            Self::Claims => "claims_uri",
            Self::UiLabels => "ui_labels_uri",
        }
    }
}

impl fmt::Display for TwinnedMember {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// Type metadata the registration cannot write as PaSO metadata.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Explain)]
pub enum ComposeError {
    /// `transaction_data_types` absent, or a served type's entry no object.
    #[error("transaction_data_types is absent or a served type's entry is no object")]
    #[explain(id = "compose.types")]
    Types,
    /// A member and its `_uri` twin both present (TS12 §4.1).
    #[error("{member}: a member and its _uri twin are both present")]
    #[explain(id = "compose.both")]
    Both {
        /// The member.
        member: TwinnedMember,
    },
    /// A `_uri` member that is no https URL (TS12 §4.1.1).
    #[error("{member}_uri is no https URL")]
    #[explain(id = "compose.uri_form")]
    UriForm {
        /// The member it stands for.
        member: TwinnedMember,
    },
    /// A `_uri` member naming a document the caller did not fetch.
    #[error("{} names a document the caller did not fetch", .url.ascii())]
    #[explain(id = "compose.unfetched")]
    Unfetched {
        /// The URL.
        url: Box<HttpsUrl>,
    },
    /// A served type's display definitions break TS12 §3.3.
    #[error("{kind}: {error}")]
    #[explain(id = "compose.metadata")]
    Metadata {
        /// The type.
        kind: String,
        /// The rule.
        #[source]
        error: MetadataError,
    },
    /// A base document the build ships breaks its form.
    #[error(transparent)]
    Base(#[from] BaseError),
}

/// A document the caller fetched at registration for a `claims_uri` or `ui_labels_uri`: a JSON
/// value with unique member names at every level.
#[derive(Debug, Clone, PartialEq)]
pub struct FetchedDocument(Node<'static>);

impl FetchedDocument {
    /// The document these bytes hold.
    ///
    /// # Errors
    ///
    /// [`JsonError`]: the bytes are no such JSON.
    pub fn parse(bytes: &[u8]) -> Result<Self, JsonError> {
        let text = std::str::from_utf8(bytes).map_err(|e| JsonError::Syntax(e.to_string()))?;
        Ok(Self(Node::parse(text)?.into_owned()))
    }
}

/// What [`compose`] writes: a credential registration's `ts12` document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComposedDocument(Vec<u8>);

impl ComposedDocument {
    /// The content under the key [`crate::SCHEME`]'s document.
    #[must_use]
    pub fn content(&self) -> DocumentBytes<'_> {
        DocumentBytes::new(&self.0)
    }
}

/// A served SCA credential stays reserved for transactions even when its
/// metadata cannot be translated (rb-sca-iban §9).
pub enum Registration {
    /// Successfully translated PaSO metadata.
    Composed(ComposedDocument),
    /// A refusal reserves the credential without enabling any transaction type.
    Refused(ComposeError),
}

impl Registration {
    /// The document to store, including the empty reservation on refusal.
    #[must_use]
    pub fn content(&self) -> DocumentBytes<'_> {
        match self {
            Self::Composed(document) => document.content(),
            Self::Refused(_) => DocumentBytes::new(RESERVATION),
        }
    }
}

/// Register when serving every SCA attestation. Pass resolved credential
/// metadata most specific first, excluding ancestor documents (TS12 §3).
/// Any SCA designation reserves the credential. The first declared set of
/// transaction types is authoritative, even if empty or invalid. Combining
/// partial sets could enable a type the issuer deliberately omitted.
pub fn register<'a>(
    sources: impl IntoIterator<Item = &'a Object<'a>>,
    fetched: &Keyed<HttpsUrl, FetchedDocument>,
) -> Option<Registration> {
    let mut sca = false;
    let mut definitions = None;
    for source in sources {
        sca |= source.get("category").and_then(Node::as_str) == Some(SCA_CATEGORY);
        definitions = definitions.or_else(|| source.get("transaction_data_types"));
    }
    sca.then(|| match translate(definitions, fetched) {
        Ok(document) => Registration::Composed(document),
        Err(error) => Registration::Refused(error),
    })
}

/// The document of a credential from its own type metadata `own`, its types (its `vct` and each
/// type it extends), the SCA attestations the wallet serves, and the documents fetched, one per
/// URL; `None` for a credential that is no SCA attestation (TS12 §3), or none the wallet serves.
/// The document lists each type of `transaction_data_types` that a base document defines; a type
/// that `extends` another contributes its own members alone: TS12 defines no inheritance for
/// either.
///
/// # Errors
///
/// [`ComposeError`]: `transaction_data_types` breaks its shape, a member stands beside its `_uri`
/// twin, a `_uri` member is no https URL, a fetched document is missing, a served type's display
/// definitions break TS12 §3.3, or a base document breaks its form.
pub fn compose(
    own: &Node<'_>,
    types: &[&str],
    served: Served<'_>,
    fetched: &Keyed<HttpsUrl, FetchedDocument>,
) -> Result<Option<ComposedDocument>, ComposeError> {
    if !served_sca(own, types, served) {
        return Ok(None);
    }
    translate(own.get("transaction_data_types"), fetched).map(Some)
}

fn translate(
    definitions: Option<&Node<'_>>,
    fetched: &Keyed<HttpsUrl, FetchedDocument>,
) -> Result<ComposedDocument, ComposeError> {
    let entries = definitions
        .and_then(Node::as_object)
        .ok_or(ComposeError::Types)?;
    // Only the bundled configurations define PaSO types. An issuer supplies their display
    // definitions for the subset its credential supports.
    let mut written = Object::default();
    for base in base::types()? {
        let Some(entry) = entries.get(&base.kind) else {
            continue;
        };
        let metadata = written_type(base, entry, fetched)?;
        written.set(Cow::Borrowed(&base.kind), Node::Object(metadata));
    }
    if written.members().is_empty() {
        return Ok(reservation());
    }
    let document = known_object! {
        "transaction_data_types" => Some(Node::Object(written)),
    };
    Ok(ComposedDocument(
        JsonText::from(&Node::Object(document))
            .as_str()
            .as_bytes()
            .to_vec(),
    ))
}

/// The document of an SCA attestation whose types [`compose`] refuses: it lists no type, so no
/// TS12 entry renders for the credential, and the scheme keeps it reserved for TS12's entries.
/// The reservation follows TS12 §3's `category` whether or not the types compose: rb-sca-iban §9
/// says the attestation "is exclusively used in presentation scenarios where transaction data is
/// present in the presentation request". `None` for a credential that is no SCA attestation the
/// wallet serves.
#[must_use]
pub fn reserving(own: &Node<'_>, types: &[&str], served: Served<'_>) -> Option<ComposedDocument> {
    served_sca(own, types, served).then(reservation)
}

const RESERVATION: &[u8] = br#"{"transaction_data_types":{}}"#;

/// Whether the bytes from [`Registration::content`] only reserve the credential,
/// without enabling a transaction type for discovery.
#[must_use]
pub fn is_reservation(content: &[u8]) -> bool {
    content == RESERVATION
}

fn reservation() -> ComposedDocument {
    ComposedDocument(RESERVATION.to_vec())
}

/// Whether the Type Metadata `own` makes the credential an SCA attestation the wallet serves:
/// its top-level `category` is TS12 §3's, and `served` serves one of its types.
fn served_sca(own: &Node<'_>, types: &[&str], served: Served<'_>) -> bool {
    own.get("category").and_then(Node::as_str) == Some(SCA_CATEGORY) && served.serves(types)
}

/// TS12 §4.1 allows each display definition inline or by URI. Resolve only
/// these two members. Everything else comes from the bundled PaSO configuration.
fn written_type(
    base: &BaseType,
    entry: &Node<'_>,
    fetched: &Keyed<HttpsUrl, FetchedDocument>,
) -> Result<Object<'static>, ComposeError> {
    use TwinnedMember::{Claims, UiLabels};
    let object = entry.as_object().ok_or(ComposeError::Types)?;
    if let Some(member) = [Claims, UiLabels]
        .into_iter()
        .find(|member| object.get(member.name()).is_some() && object.get(member.uri()).is_some())
    {
        return Err(ComposeError::Both { member });
    }
    let resolve = |member: TwinnedMember| {
        let Some(uri) = object.get(member.uri()) else {
            return Ok(object.get(member.name()));
        };
        let url = uri
            .as_str()
            .and_then(|text| HttpsUrl::parse(text).ok())
            .ok_or(ComposeError::UriForm { member })?;
        let document = fetched
            .get(&url)
            .ok_or_else(|| ComposeError::Unfetched { url: Box::new(url) })?;
        Ok::<_, ComposeError>(Some(&document.0))
    };
    let metadata =
        TypeMetadata::parse(base, resolve(Claims)?, resolve(UiLabels)?).map_err(|error| {
            ComposeError::Metadata {
                kind: base.kind.clone(),
                error,
            }
        })?;
    Ok(paso_metadata(&metadata)?)
}
