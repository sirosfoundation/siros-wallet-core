//! The translation of TS12 display definitions into PaSO metadata (design §4.10.2).
//! PaSO applies its display rules. A missing `display` stays absent and an empty array
//! reaches PaSO's metadata validation unchanged.
//! Paths drop `payload`, value types and templates come from [`crate::base`], and `lang`
//! becomes PaSO's `locale` under TS12's own meaning of its tags.
//!
//! A payload field the claims metadata omits is written
//! internal when the base document declares it (`transaction_id`, `date_time`, `payee.id`,
//! `currency`: CS-12 §7.2, its test bed), and is left out otherwise, so that PaSO's coverage rule
//! refuses a payload holding it (Core §7.4.2 step 2).

use std::borrow::Cow;

use siros_explain::Explain;
use siros_openid4vp::json::{Node, Object};
use siros_openid4vp::known_object;
use siros_paso::metadata::UiKey;

use crate::base::{BaseError, BaseType, Field, FieldPath, Piece, Role, Shown};

/// A rule of TS12 §3.3 that a type's display definitions break.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Explain)]
pub enum MetadataError {
    /// `affirmative_action_label` absent.
    #[error("affirmative_action_label is absent")]
    #[explain(id = "metadata.affirmative")]
    Affirmative,
    /// The base document requires a `display` member for this field (design §4.10.2).
    #[error("{field} has no labels")]
    #[explain(id = "metadata.labels")]
    Labels {
        /// The field.
        field: FieldPath,
    },
    /// `claims` that is no array (TS12 §3.3.2).
    #[error("claims is no array")]
    #[explain(id = "metadata.claims_form")]
    ClaimsForm,
    /// A claim without a `path` (TS12 §3.3.2).
    #[error("a claim holds no path")]
    #[explain(id = "metadata.no_claim_path")]
    NoClaimPath,
    /// A claim whose `path` falls outside the type's field table.
    #[error("{path}: no claim path of the type's field table")]
    #[explain(id = "metadata.claim_path")]
    ClaimPath {
        /// The path as written, in compact JSON.
        path: String,
    },
    /// A claim's `display` entry without its `lang` and `label` as strings (TS12 §3.3.2).
    #[error("{field}: a display entry outside TS12's form")]
    #[explain(id = "metadata.claim_labels")]
    ClaimLabels {
        /// The field.
        field: FieldPath,
    },
    /// `ui_labels` that is no object (TS12 §3.3.3).
    #[error("ui_labels is no object")]
    #[explain(id = "metadata.catalogue_form")]
    CatalogueForm,
    /// A UI label entry without its `lang` and `value` as strings (TS12 §3.3.3).
    #[error("{element}: a UI label entry outside TS12's form")]
    #[explain(id = "metadata.ui_labels")]
    UiLabels {
        /// The UI element.
        element: UiKey,
    },
}

/// A label with its tag as TS12 means it.
#[derive(Debug, Clone)]
struct Label<'d> {
    tag: String,
    text: &'d str,
}

/// A field of the type's table and its display labels, or `None` for an internal field.
#[derive(Debug, Clone)]
struct Claim<'d, 'b> {
    field: &'b Field,
    labels: Option<Vec<Label<'d>>>,
}

/// The UI labels catalogue: the elements PaSO reads, `affirmative_action_label` required.
#[derive(Debug, Clone)]
struct Catalogue<'d> {
    title: Option<Vec<Label<'d>>>,
    affirmative: Vec<Label<'d>>,
    denial: Option<Vec<Label<'d>>>,
    hint: Option<Vec<Label<'d>>>,
}

/// A served type's display definitions under TS12 §3.3.
#[derive(Debug, Clone)]
pub(crate) struct TypeMetadata<'d, 'b> {
    base: &'b BaseType,
    claims: Vec<Claim<'d, 'b>>,
    catalogue: Catalogue<'d>,
}

impl<'d, 'b> TypeMetadata<'d, 'b> {
    /// The display definitions a type's entry writes over its base document: its claims
    /// metadata and its UI labels catalogue.
    pub(crate) fn parse(
        base: &'b BaseType,
        claims: Option<&'d Node<'d>>,
        ui_labels: Option<&'d Node<'d>>,
    ) -> Result<Self, MetadataError> {
        let catalogue = ui_labels
            .map(|labels| labels.as_object().ok_or(MetadataError::CatalogueForm))
            .transpose()?
            .ok_or(MetadataError::Affirmative)?;
        let affirmative = catalogue
            .get(UiKey::AffirmativeActionLabel.name())
            .ok_or(MetadataError::Affirmative)?;
        let written = claims
            .map(|claims| claims.as_array().ok_or(MetadataError::ClaimsForm))
            .transpose()?
            .unwrap_or(&[]);
        let mut claims = written
            .iter()
            .map(|claim| Claim::parse(claim, &base.fields))
            .collect::<Result<Vec<_>, _>>()?;
        if let Some(unlabelled) = base.fields.iter().find(|field| {
            field.shown(Shown::Always)
                && !claims
                    .iter()
                    .any(|claim| claim.has_display_for(&field.path))
        }) {
            return Err(MetadataError::Labels {
                field: unlabelled.path.clone(),
            });
        }
        // The order here is final, including declared internal claims that
        // supply values to another claim's template.
        for field in base
            .fields
            .iter()
            .filter(|field| field.shown(Shown::Declared))
        {
            if !claims.iter().any(|claim| claim.field.path == field.path) {
                claims.push(Claim {
                    field,
                    labels: None,
                });
            }
        }
        let ui_label = |element: UiKey, labels: &'d Node<'d>| {
            read_labels(labels, "value", || MetadataError::UiLabels { element })
        };
        let optional = |element: UiKey| {
            catalogue
                .get(element.name())
                .map(|labels| ui_label(element, labels))
                .transpose()
        };
        Ok(Self {
            base,
            claims,
            catalogue: Catalogue {
                title: optional(UiKey::TransactionTitle)?,
                affirmative: ui_label(UiKey::AffirmativeActionLabel, affirmative)?,
                denial: optional(UiKey::DenialActionLabel)?,
                hint: optional(UiKey::SecurityHint)?,
            },
        })
    }
}

impl<'d, 'b> Claim<'d, 'b> {
    fn parse(claim: &'d Node<'d>, fields: &'b [Field]) -> Result<Self, MetadataError> {
        let written = claim.get("path").ok_or(MetadataError::NoClaimPath)?;
        let field = written
            .as_array()
            .and_then(|path| path.split_first())
            .filter(|(root, _)| root.as_str() == Some("payload"))
            .and_then(|(_, path)| {
                fields.iter().find(|field| {
                    field
                        .path
                        .steps()
                        .map(Some)
                        .eq(path.iter().map(Node::as_str))
                })
            })
            .ok_or_else(|| MetadataError::ClaimPath {
                path: written.json_compact().to_string(),
            })?;
        let labels = claim
            .get("display")
            .map(|display| {
                read_labels(display, "label", || MetadataError::ClaimLabels {
                    field: field.path.clone(),
                })
            })
            .transpose()?;
        Ok(Self { field, labels })
    }

    fn has_display_for(&self, field: &FieldPath) -> bool {
        self.field.path == *field && self.labels.is_some()
    }

    /// The claim in PaSO's form, its value template's placeholders each the position of the
    /// claim that `position` finds for a field.
    fn paso(&self, position: &dyn Fn(&FieldPath) -> Option<usize>) -> Option<Node<'static>> {
        let Some(labels) = self.labels.as_deref() else {
            return Some(internal(self.field));
        };
        let (value_type, template) = match &self.field.role {
            Role::Object => (Some("label_only"), None),
            Role::Leaf {
                value_type,
                template,
                ..
            } => (
                value_type.as_deref(),
                match template {
                    None => None,
                    Some(pieces) => Some(written(pieces, position)?),
                },
            ),
        };
        Some(Node::Object(known_object! {
            "path" => Some(path_node(self.field)),
            "display" => Some(label_nodes(labels, claim_entry)),
            "value_type" => value_type.map(|value_type| Node::String(Cow::Owned(value_type.to_owned()))),
            "value_template" => template.map(|template| Node::String(Cow::Owned(template))),
        }))
    }
}

/// A value template with each placeholder the position `position` finds for its field; `None`
/// for a field it finds none for.
fn written(pieces: &[Piece], position: &dyn Fn(&FieldPath) -> Option<usize>) -> Option<String> {
    let mut out = String::new();
    for piece in pieces {
        match piece {
            Piece::Text(text) => out.push_str(text),
            Piece::Field(field) => out.push_str(&format!("{{{}}}", position(field)?)),
        }
    }
    Some(out)
}

/// The type's metadata in PaSO's form, in the claims metadata's order, each declared field it
/// omits appended internal, and the base document's `payment` parameter.
///
/// # Errors
///
/// [`BaseError::Template`]: a value template names a field the metadata does not write, which
/// the base document's reading rules out.
pub(crate) fn paso_metadata(metadata: &TypeMetadata<'_, '_>) -> Result<Object<'static>, BaseError> {
    let position = |field: &FieldPath| {
        metadata
            .claims
            .iter()
            .position(|claim| claim.field.path == *field)
    };
    let mut claims = Vec::with_capacity(metadata.claims.len());
    for claim in &metadata.claims {
        claims.push(claim.paso(&position).ok_or_else(|| BaseError::Template {
            kind: metadata.base.kind.clone(),
            field: claim.field.path.clone(),
        })?);
    }
    let catalogue = &metadata.catalogue;
    let ui_label = |labels: &[Label<'_>]| label_nodes(labels, ui_entry);
    let ui = known_object! {
        "transaction_title" => catalogue.title.as_deref().map(ui_label),
        "affirmative_action_label" => Some(ui_label(&catalogue.affirmative)),
        "denial_action_label" => catalogue.denial.as_deref().map(ui_label),
        "security_hint" => catalogue.hint.as_deref().map(ui_label),
    };
    Ok(known_object! {
        "claims" => Some(Node::Array(claims)),
        "ui_labels" => Some(Node::Object(ui)),
        "payment" => metadata.base.payment(),
    })
}

fn path_node(field: &Field) -> Node<'static> {
    Node::Array(
        field
            .path
            .steps()
            .map(|step| Node::String(Cow::Owned(step.to_owned())))
            .collect(),
    )
}

fn internal(field: &Field) -> Node<'static> {
    Node::Object(known_object! { "path" => Some(path_node(field)) })
}

/// A claim's label in PaSO's form.
fn claim_entry(locale: Node<'static>, label: Node<'static>) -> Object<'static> {
    known_object! { "locale" => Some(locale), "name" => Some(label) }
}

/// A UI element's label in PaSO's form.
fn ui_entry(locale: Node<'static>, label: Node<'static>) -> Object<'static> {
    known_object! { "locale" => Some(locale), "value" => Some(label) }
}

/// Labels in PaSO's form, as `entry` writes each.
fn label_nodes(
    labels: &[Label<'_>],
    entry: fn(Node<'static>, Node<'static>) -> Object<'static>,
) -> Node<'static> {
    Node::Array(
        labels
            .iter()
            .map(|label| {
                Node::Object(entry(
                    Node::String(Cow::Owned(label.tag.clone())),
                    Node::String(Cow::Owned(label.text.to_owned())),
                ))
            })
            .collect(),
    )
}

/// A label array with `lang` read as a tag as TS12 means it and the member `text` as its text; other
/// members, `description` among them, unused.
fn read_labels<'d>(
    array: &'d Node<'d>,
    text: &str,
    refused: impl Fn() -> MetadataError,
) -> Result<Vec<Label<'d>>, MetadataError> {
    let items = array.as_array().ok_or_else(&refused)?;
    let tags = items
        .iter()
        .map(|item| item.get("lang").and_then(Node::as_str))
        .collect::<Option<Vec<_>>>()
        .ok_or_else(&refused)?;
    items
        .iter()
        .zip(generic_tags(&tags))
        .map(|(item, tag)| {
            let text = item.get(text).and_then(Node::as_str).ok_or_else(&refused)?;
            Ok(Label { tag, text })
        })
        .collect()
}

/// Each tag as TS12 means it: a tag whose language's generic tag no entry holds takes that generic
/// tag, the first in order when several regions of one language stand alone. PaSO's Lookup then
/// reaches the entry from any list naming the language.
fn generic_tags(tags: &[&str]) -> Vec<String> {
    let mut held: Vec<String> = tags.iter().map(|tag| tag.to_ascii_lowercase()).collect();
    tags.iter()
        .map(|tag| {
            let generic = generic_tag(tag);
            let lowered = generic.to_ascii_lowercase();
            if held.contains(&lowered) {
                (*tag).to_owned()
            } else {
                held.push(lowered);
                generic
            }
        })
        .collect()
}

/// RFC 5646 §2.1's grandfathered tags, irregular and regular, whose subtags carry no meaning apart
/// (§2.2.8).
const GRANDFATHERED: [&str; 26] = [
    "en-GB-oed",
    "i-ami",
    "i-bnn",
    "i-default",
    "i-enochian",
    "i-hak",
    "i-klingon",
    "i-lux",
    "i-mingo",
    "i-navajo",
    "i-pwn",
    "i-tao",
    "i-tay",
    "i-tsu",
    "sgn-BE-FR",
    "sgn-BE-NL",
    "sgn-CH-DE",
    "art-lojban",
    "cel-gaulish",
    "no-bok",
    "no-nyn",
    "zh-guoyu",
    "zh-hakka",
    "zh-min",
    "zh-min-nan",
    "zh-xiang",
];

/// The tag without its region and variants, its script kept (RFC 5646 §2.1): the language, its
/// extended language subtags and its script. A grandfathered or private-use tag stays whole.
fn generic_tag(tag: &str) -> String {
    if GRANDFATHERED
        .iter()
        .any(|grandfathered| grandfathered.eq_ignore_ascii_case(tag))
    {
        return tag.to_owned();
    }
    let mut subtags = tag.split('-');
    let Some(language) = subtags.next().filter(|language| language.len() >= 2) else {
        return tag.to_owned();
    };
    let alphabetic = |subtag: &str| subtag.bytes().all(|byte| byte.is_ascii_alphabetic());
    let mut generic = language.to_owned();
    for subtag in subtags {
        if !alphabetic(subtag) || !matches!(subtag.len(), 3 | 4) {
            break;
        }
        generic.push('-');
        generic.push_str(subtag);
        if subtag.len() == 4 {
            break;
        }
    }
    generic
}
