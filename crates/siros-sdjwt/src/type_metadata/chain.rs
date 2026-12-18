use siros_explain::Explain;
use siros_openid4vp::ids::CredentialType;
use siros_openid4vp::json::{self, JsonError, Node, Object};
use siros_openid4vp::sri::Integrity;

use super::{ExtendError, claims_of, extend};
use crate::{ClaimValue, PermanentClaim, SdJwt};

/// One credential's effective metadata and the types it inherits from (§6.4).
#[derive(Debug)]
pub struct Effective<'a> {
    metadata: Object<'a>,
    ancestors: Vec<CredentialType<'static>>,
}

impl<'a> Effective<'a> {
    /// The metadata and nearest-first ancestors for [`crate::Resolved`].
    #[must_use]
    pub fn into_parts(self) -> (Object<'a>, Vec<CredentialType<'static>>) {
        (self.metadata, self.ancestors)
    }
}

/// Why a credential's type metadata could not be resolved.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Explain)]
pub enum ResolveError {
    /// A type identifier or its integrity reference is malformed or selectively disclosed.
    #[error("invalid type metadata reference")]
    #[explain(id = "type_metadata.reference")]
    Reference,
    /// The host has no document for this type.
    #[error("missing type metadata for {vct}")]
    #[explain(id = "type_metadata.missing")]
    Missing {
        /// The type whose document the host can supply.
        vct: CredentialType<'static>,
    },
    /// The document fails the integrity pin on its incoming reference.
    #[error("type metadata fails its integrity check")]
    #[explain(id = "type_metadata.integrity")]
    Integrity,
    /// The document does not identify the requested type.
    #[error("type metadata vct differs from its reference")]
    #[explain(id = "type_metadata.identity")]
    Identity,
    /// An extended type refers back to a type already on this path.
    #[error("cycle in type metadata inheritance")]
    #[explain(id = "type_metadata.cycle")]
    Cycle,
    /// The chain exceeds the wallet's depth or total input bound.
    #[error("type metadata chain exceeds wallet limits")]
    #[explain(id = "type_metadata.limit")]
    Limit,
    /// Malformed JSON or duplicate member names.
    #[error(transparent)]
    Json(#[from] JsonError),
    /// A document or its inheritance breaks the extension rules.
    #[error(transparent)]
    Extension(#[from] ExtendError),
}

fn identifier(text: &str) -> Result<CredentialType<'static>, ResolveError> {
    if text.is_empty() {
        return Err(ResolveError::Reference);
    }
    CredentialType::parse(text.to_owned()).map_err(|_| ResolveError::Reference)
}

fn pin(text: &str) -> Result<Integrity, ResolveError> {
    Integrity::parse(text).map_err(|_| ResolveError::Integrity)
}

struct Reference {
    leaf: CredentialType<'static>,
    integrity: Option<Integrity>,
}

fn reference(credential: &SdJwt) -> Result<Reference, ResolveError> {
    let signed = |name: PermanentClaim| {
        let Some(claim) = credential.claims().get(name.name()) else {
            return Ok(None);
        };
        match claim.value() {
            ClaimValue::String(text) if claim.disclosure().is_none() => Ok(Some(text.as_str())),
            _ => Err(ResolveError::Reference),
        }
    };
    let leaf = identifier(signed(PermanentClaim::Vct)?.ok_or(ResolveError::Reference)?)?;
    let integrity = signed(PermanentClaim::VctIntegrity)?.map(pin).transpose()?;
    Ok(Reference { leaf, integrity })
}

/// Resolve an already parsed SD-JWT's `vct` and `extends` chain (SD-JWT VC §§5–6).
/// The wallet supplies original bytes by type identifier and authenticates the issuer
/// separately. Check each integrity pin before parsing. The chain shares one JSON
/// reader's byte and nesting budgets.
///
/// # Errors
///
/// [`ResolveError`] on a missing or invalid document, reference or inheritance.
pub fn resolve<'a>(
    credential: &SdJwt,
    mut lookup: impl FnMut(&str) -> Option<&'a [u8]>,
) -> Result<Effective<'a>, ResolveError> {
    let reference = reference(credential)?;
    let bytes = lookup(reference.leaf.as_str()).ok_or_else(|| ResolveError::Missing {
        vct: reference.leaf.clone(),
    })?;
    walk(reference, Source::Fetched(bytes), lookup)
}

/// Resolve a wallet's optional metadata. Fetched documents take precedence over a
/// stored copy. Without an integrity pin, a wallet may have only partial display
/// metadata. That partial object cannot introduce a type or an ancestor.
///
/// # Errors
/// A pinned or inherited document is missing, malformed or fails its binding.
pub fn for_registration<'a>(
    credential: &SdJwt,
    stored: Option<&'a str>,
    mut lookup: impl FnMut(&str) -> Option<&'a [u8]>,
) -> Result<Option<Effective<'a>>, ResolveError> {
    let reference = reference(credential)?;
    let source = match (lookup(reference.leaf.as_str()), stored) {
        (Some(bytes), _) => Source::Fetched(bytes),
        (None, Some(text)) => Source::Stored(text),
        (None, None) if reference.integrity.is_none() => return Ok(None),
        (None, None) => {
            return Err(ResolveError::Missing {
                vct: reference.leaf,
            });
        }
    };
    walk(reference, source, lookup).map(Some)
}

enum Source<'a> {
    Fetched(&'a [u8]),
    Stored(&'a str),
}

fn walk<'a>(
    Reference {
        leaf,
        integrity: mut expected,
    }: Reference,
    mut source: Source<'a>,
    mut lookup: impl FnMut(&str) -> Option<&'a [u8]>,
) -> Result<Effective<'a>, ResolveError> {
    let mut ancestors = Vec::new();
    let mut children = Vec::new();
    let mut remaining = json::MAX_TEXT;
    let mut metadata = loop {
        let vct = ancestors.last().unwrap_or(&leaf);
        let partial = matches!(source, Source::Stored(_)) && expected.is_none();
        let bytes = match source {
            Source::Stored(text) => text.as_bytes(),
            Source::Fetched(bytes) => bytes,
        };
        remaining = remaining
            .checked_sub(bytes.len())
            .ok_or(ResolveError::Limit)?;
        if expected.is_some_and(|pin| !pin.matches(bytes)) {
            return Err(ResolveError::Integrity);
        }
        let text =
            std::str::from_utf8(bytes).map_err(|error| JsonError::Syntax(error.to_string()))?;
        let Node::Object(document) = Node::parse(text)? else {
            return Err(ExtendError::Shape.into());
        };
        if partial
            && ["vct", "extends", "extends#integrity"]
                .iter()
                .all(|key| document.get(key).is_none())
        {
            break document;
        }
        if document.get("vct").and_then(Node::as_str) != Some(vct.as_str()) {
            return Err(ResolveError::Identity);
        }
        expected = document
            .get("extends#integrity")
            .map(|value| pin(value.as_str().ok_or(ResolveError::Reference)?))
            .transpose()?;
        let Some(parent) = document.get("extends") else {
            if expected.is_some() {
                return Err(ResolveError::Reference);
            }
            if children.is_empty() {
                drop(claims_of(&document)?);
            }
            break document;
        };
        let parent = identifier(parent.as_str().ok_or(ResolveError::Reference)?)?;
        if parent == leaf || ancestors.contains(&parent) {
            return Err(ResolveError::Cycle);
        }
        if ancestors.len() == json::MAX_DEPTH {
            return Err(ResolveError::Limit);
        }
        source = Source::Fetched(
            lookup(parent.as_str()).ok_or_else(|| ResolveError::Missing {
                vct: parent.clone(),
            })?,
        );
        ancestors.push(parent);
        children.push(document);
    };
    while let Some(child) = children.pop() {
        metadata = extend(&metadata, &child)?;
    }
    Ok(Effective {
        metadata,
        ancestors,
    })
}
