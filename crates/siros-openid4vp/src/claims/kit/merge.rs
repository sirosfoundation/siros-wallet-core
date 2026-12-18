//! The localized display metadata a claims format writes into a credential's view.

use std::borrow::Cow;

use siros_explain::Explain;

use super::super::ClaimPath;
use crate::ids::LocaleTag;
use crate::json::{JsonError, Node, Object};

/// The member of a Credential Response's `credential_metadata` holding delivered secrets, which go
/// to the wallet's secret store.
const AUXILIARY_DATA: &str = "auxiliary_data";
/// Earlier seed delivery used this member (privatedata-spec §5A.1).
const SECRET_SEED: &str = "org.siros.secret_seed";
/// The view's member holding the Credential Issuer's display entries, which no document merged into
/// `metadata` can state.
pub(super) const ISSUER_DISPLAY: &str = "issuer_display";

/// What OpenID4VCI states of a credential's display, as the wallet received it.
#[derive(Clone, Default)]
pub struct IssuedMetadata<'a> {
    /// The Credential Issuer Metadata's `display` (§12.2.4). A card's subtitle takes the name
    /// of its entry for the wallet's locales before the view's `issuer`.
    pub issuer_display: Option<Node<'a>>,
    /// The `credential_metadata` of the credential's configuration (§12.2.4).
    pub configuration: Option<Object<'a>>,
    /// The Credential Response's `credential_metadata`.
    pub response: Option<Object<'a>>,
}

// Credential metadata can contain delivered secrets (privatedata §5A.2).
impl std::fmt::Debug for IssuedMetadata<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IssuedMetadata").finish_non_exhaustive()
    }
}

impl<'a> IssuedMetadata<'a> {
    /// Metadata for this credential, most specific first (design §10.3).
    /// The caller resolves the leaf type and its ancestors under the format's
    /// inheritance rules. Issuer display describes the issuer alone.
    pub fn sources<'s>(
        &'s self,
        format: Option<&'s Object<'a>>,
    ) -> impl Iterator<Item = &'s Object<'a>> {
        [self.response.as_ref(), self.configuration.as_ref(), format]
            .into_iter()
            .flatten()
    }

    /// The value of the view's `issuer_display` member, [`IssuedMetadata::issuer_display`] without
    /// secrets; `None` when absent.
    ///
    /// # Errors
    ///
    /// [`MergeError`]: the display is no array of objects tagged with language tags.
    pub fn issuer_display_member(&self) -> Result<Option<Node<'static>>, MergeError> {
        let Some(display) = &self.issuer_display else {
            return Ok(None);
        };
        tagged_entries(display)?;
        Ok(Some(without_secrets(display)))
    }
}

/// How a format's view writes OpenID4VCI's display metadata.
pub trait IssuedShape {
    /// The claim display member holding the label, which OpenID4VCI names `name`.
    const LABEL: &'static str;

    /// A `credential_metadata.display` entry in the format's own shape.
    ///
    /// # Errors
    ///
    /// The entry states a member twice in that shape.
    fn entry(entry: &Node<'static>) -> Result<Node<'static>, JsonError> {
        Ok(entry.clone())
    }
}

/// Why a credential's display metadata makes no view.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Explain)]
pub enum MergeError {
    /// The configuration's `credential_metadata` publishes delivered secrets.
    #[error("the configuration's credential_metadata holds auxiliary_data")]
    #[explain(id = "claims_kit.merge.auxiliary_data_published")]
    AuxiliaryDataPublished,
    /// `display` or `claims` is no array of objects.
    #[error("{member} is no array of objects")]
    #[explain(id = "claims_kit.merge.not_entries")]
    NotEntries {
        /// The member.
        member: &'static str,
    },
    /// A display entry's `locale` is no language tag.
    #[error("the display entry's locale {locale} is no language tag")]
    #[explain(id = "claims_kit.merge.locale")]
    Locale {
        /// The text it states.
        locale: String,
    },
    /// An entry of `claims` holds no claims path pointer (OpenID4VCI Appendix B.2).
    #[error("claims[{position}] holds no claims path pointer")]
    #[explain(id = "claims_kit.merge.path")]
    Path {
        /// The entry's position.
        position: usize,
    },
    /// The metadata states a member twice.
    #[error(transparent)]
    Json {
        /// The repeated member.
        #[from]
        cause: JsonError,
    },
}

/// Resolve each display field by claim path and locale in response, configuration,
/// then effective type order (design §10.3). Preserve format rules such as `sd`
/// outside display. Strip delivered secrets at every depth of each input.
///
/// # Errors
///
/// [`MergeError`]: the first rule the inputs break.
pub fn merge_metadata<S: IssuedShape>(
    format: Option<&Object<'_>>,
    issued: &IssuedMetadata<'_>,
) -> Result<Object<'static>, MergeError> {
    if issued
        .configuration
        .as_ref()
        .is_some_and(|metadata| metadata.get(AUXILIARY_DATA).is_some())
    {
        return Err(MergeError::AuxiliaryDataPublished);
    }
    let mut layers = issued.sources(None).map(|source| {
        let layer = issued_object::<S>(source)?;
        check(&layer)?;
        Ok::<_, MergeError>(layer)
    });
    let mut credential = layers.next().transpose()?.unwrap_or_default();
    for layer in layers {
        combine(&mut credential, &layer?, S::LABEL, Fallback::Configuration)?;
    }
    let Some(format) = format else {
        return Ok(credential);
    };
    let format = object_without_secrets(format);
    check(&format)?;
    combine(&mut credential, &format, S::LABEL, Fallback::Type)?;
    Ok(credential)
}

/// Remove `auxiliary_data` and `org.siros.secret_seed` from credential metadata,
/// including objects nested inside arrays. Keep openings in protected storage.
#[must_use]
pub fn without_secrets(node: &Node<'_>) -> Node<'static> {
    match node {
        Node::Object(object) => Node::Object(object_without_secrets(object)),
        Node::Array(items) => Node::Array(items.iter().map(without_secrets).collect()),
        scalar => scalar.clone().into_owned(),
    }
}

fn object_without_secrets(object: &Object<'_>) -> Object<'static> {
    let mut kept = Object::default();
    for member in object.members() {
        if !matches!(member.name.as_ref(), AUXILIARY_DATA | SECRET_SEED) {
            kept.set(
                Cow::Owned(member.name.to_string()),
                without_secrets(&member.value),
            );
        }
    }
    kept
}

/// One OpenID4VCI metadata document in the format's display shape.
fn issued_object<S: IssuedShape>(source: &Object<'_>) -> Result<Object<'static>, MergeError> {
    let merged = object_without_secrets(source);
    let mut shaped = Object::default();
    for member in merged.members() {
        let value = match member.name.as_ref() {
            "display" => each_object(&member.value, S::entry)?,
            "claims" => each_object(&member.value, claim_in_shape::<S>)?,
            _ => member.value.clone(),
        };
        shaped.set(member.name.clone(), value);
    }
    Ok(shaped)
}

/// An array with `shape` applied to each object; any other value as it stands, which [`check`]
/// then refuses.
fn each_object(
    value: &Node<'static>,
    shape: impl Fn(&Node<'static>) -> Result<Node<'static>, JsonError>,
) -> Result<Node<'static>, JsonError> {
    let Some(items) = value.as_array() else {
        return Ok(value.clone());
    };
    items
        .iter()
        .map(|item| match item {
            Node::Object(_) => shape(item),
            other => Ok(other.clone()),
        })
        .collect::<Result<Vec<_>, _>>()
        .map(Node::Array)
}

/// A claims description with its display entries' `name` under the format's label member.
fn claim_in_shape<S: IssuedShape>(claim: &Node<'static>) -> Result<Node<'static>, JsonError> {
    let label = |entry: &Node<'static>| renamed(entry, S::LABEL);
    let members = claim
        .as_object()
        .map_or(&[][..], Object::members)
        .iter()
        .map(|member| {
            let value = if member.name == "display" {
                each_object(&member.value, label)?
            } else {
                member.value.clone()
            };
            Ok((member.name.clone(), value))
        })
        .collect::<Result<Vec<_>, JsonError>>()?;
    Node::object(members)
}

fn renamed(entry: &Node<'static>, label: &'static str) -> Result<Node<'static>, JsonError> {
    Node::object(
        entry
            .as_object()
            .map_or(&[][..], Object::members)
            .iter()
            .map(|member| {
                let name = if member.name == "name" {
                    Cow::Borrowed(label)
                } else {
                    member.name.clone()
                };
                (name, member.value.clone())
            }),
    )
}

/// The arrays the kit and a merge read: `display` and each claim's a list of objects tagged with
/// language tags, each claim with a pointer.
fn check(document: &Object<'_>) -> Result<(), MergeError> {
    document.get("display").map_or(Ok(()), tagged_entries)?;
    let Some(claims) = document.get("claims") else {
        return Ok(());
    };
    for (position, claim) in entries("claims", claims)?.iter().enumerate() {
        if path_of(claim).is_none() {
            return Err(MergeError::Path { position });
        }
        claim.get("display").map_or(Ok(()), tagged_entries)?;
    }
    Ok(())
}

fn tagged_entries(display: &Node<'_>) -> Result<(), MergeError> {
    entries("display", display)?
        .iter()
        .try_for_each(|entry| tag_of(entry).map(drop))
}

fn entries<'n, 'a>(
    member: &'static str,
    value: &'n Node<'a>,
) -> Result<&'n [Node<'a>], MergeError> {
    value
        .as_array()
        .filter(|items| items.iter().all(|item| item.as_object().is_some()))
        .ok_or(MergeError::NotEntries { member })
}

fn tag_of(entry: &Node<'_>) -> Result<Option<LocaleTag>, MergeError> {
    let Some(locale) = entry.get("locale") else {
        return Ok(None);
    };
    let refused = || MergeError::Locale {
        locale: locale.json_compact().to_string(),
    };
    let text = locale.as_str().ok_or_else(refused)?;
    LocaleTag::parse(text).map(Some).map_err(|_| refused())
}

fn path_of<'n>(claim: &'n Node<'_>) -> Option<ClaimPath<'n>> {
    claim.get("path").and_then(ClaimPath::parse)
}

#[derive(Clone, Copy)]
enum Fallback {
    Configuration,
    Type,
}

/// Combine checked documents by claim path, preserving the preferred order.
fn combine(
    preferred: &mut Object<'static>,
    other: &Object<'static>,
    label: &str,
    source: Fallback,
) -> Result<(), MergeError> {
    if let Some((claims, fallback)) = arrays(preferred, other, "claims") {
        let mut out = claims.to_vec();
        for entry in fallback {
            let matching = out
                .iter_mut()
                .find(|claim| path_of(claim) == path_of(entry));
            if let (Some(Node::Object(claim)), Node::Object(extra)) = (matching, entry) {
                fill_display(claim, extra, label, source)?;
            } else {
                out.push(entry.clone());
            }
        }
        preferred.set(Cow::Borrowed("claims"), Node::Array(out));
    }
    fill_display(preferred, other, "name", source)
}

/// Card titles and claim labels share the same locale and field rules.
fn fill_display(
    preferred: &mut Object<'static>,
    other: &Object<'static>,
    text: &str,
    source: Fallback,
) -> Result<(), MergeError> {
    if let Some((display, fallback)) = arrays(preferred, other, "display") {
        let merged = per_language(display, fallback, text)?;
        preferred.set(Cow::Borrowed("display"), Node::Array(merged));
    }
    for member in other.members() {
        // Effective type constraints (SD-JWT VC §8.5.1) survive label overrides.
        let constraint = matches!(source, Fallback::Type)
            && !matches!(member.name.as_ref(), "display" | "claims");
        if constraint || preferred.get(&member.name).is_none() {
            preferred.set(member.name.clone(), member.value.clone());
        }
    }
    Ok(())
}

fn arrays<'a>(
    preferred: &'a Object<'static>,
    other: &'a Object<'static>,
    name: &str,
) -> Option<(&'a [Node<'static>], &'a [Node<'static>])> {
    Some((
        preferred.get(name)?.as_array()?,
        other.get(name)?.as_array()?,
    ))
}

/// Only equivalent language tags denote the same entry. Keep regional and
/// untagged alternatives for each property's RFC 4647 lookup at display time.
fn per_language(
    preferred: &[Node<'static>],
    fallback: &[Node<'static>],
    text: &str,
) -> Result<Vec<Node<'static>>, MergeError> {
    let mut out = preferred.to_vec();
    let mut tags = preferred
        .iter()
        .map(tag_of)
        .collect::<Result<Vec<_>, _>>()?;
    for entry in fallback {
        let tag = tag_of(entry)?;
        if let Some(position) = tags.iter().position(|known| *known == tag) {
            if let (Some(Node::Object(target)), Node::Object(other)) =
                (out.get_mut(position), entry)
            {
                fill_fields(target, other, text);
            }
        } else {
            tags.push(tag);
            out.push(entry.clone());
        }
    }
    Ok(out)
}

/// SD-JWT VC §8.1.1.1 nests the OpenID4VCI §12.2.4 fields under
/// `rendering.simple`. Keep alternative text and integrity attached to their image.
fn fill_fields(target: &mut Object<'static>, other: &Object<'static>, label: &str) {
    for member in other.members() {
        let name = member.name.as_ref();
        let current = target.get(name);
        let empty = (name == label || matches!(name, "description" | "alt_text"))
            && current
                .and_then(Node::as_str)
                .is_none_or(|s| s.trim().is_empty());
        if current.is_none() || empty {
            target.set(member.name.clone(), member.value.clone());
        } else if matches!(name, "rendering" | "simple" | "logo" | "background_image")
            && let (Some(Node::Object(preferred)), Node::Object(extra)) = (current, &member.value)
            && !matches!((preferred.get("uri"), extra.get("uri")), (Some(a), Some(b)) if a != b)
        {
            let mut merged = preferred.clone();
            fill_fields(&mut merged, extra, label);
            target.set(member.name.clone(), Node::Object(merged));
        }
    }
}
