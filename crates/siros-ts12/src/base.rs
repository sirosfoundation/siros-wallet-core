//! TS12's types as the wallet knows them: one PaSO metadata document per type, under `types/`.
//! Each claim names its path below `payload`, its value type and value template, and its show
//! rule. A type that presents as a payment holds siros-paso's `payment` parameter. The
//! registration's writer reads the issuer's labels and levels over these fields
//! ([`crate::translate`]).
//!
//! Beside PaSO's members (Proof Metadata §3.1), a claim may hold two parameters (§3: "Additional
//! parameters MAY be defined"):
//! - `shown`: `always` for a field displayed at every level, its labels required; `declared` for
//!   a field written internal when the issuer's claims metadata omits it. A field without it is
//!   left out when the claims metadata omits it.
//! - `value_template`: siros-paso's value template, each placeholder `{a.b}` naming a field by its
//!   dotted path. The writer turns each into the position of that field's claim.
//!
//! A claim of `value_type` `label_only` is an object, shown by its label alone.

use std::fmt;

use siros_explain::Explain;
use siros_openid4vp::json::Node;

/// TS12 §4.3's four types, each a PaSO metadata document.
const DOCUMENTS: [&str; 4] = [
    include_str!("../types/payment.json"),
    include_str!("../types/login_risk_transaction.json"),
    include_str!("../types/account_access.json"),
    include_str!("../types/emandate.json"),
];

/// A field by its dotted path below `payload`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FieldPath(String);

impl FieldPath {
    /// The path of these member names.
    fn of(steps: &[String]) -> Self {
        Self(steps.join("."))
    }

    /// The dotted path.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for FieldPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A base document the build ships that breaks its form: the build's defect.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Explain)]
pub enum BaseError {
    /// The document is no JSON object holding `transaction_data_types` with one object member.
    #[error("a base document is no PaSO metadata document of one type")]
    #[explain(id = "base.document")]
    Document,
    /// A claim without a `path` of member names, or with a member of another form.
    #[error("{kind}: claim {position} breaks the base form")]
    #[explain(id = "base.claim")]
    Claim {
        /// The type.
        kind: String,
        /// The claim's position in `claims`.
        position: usize,
    },
    /// A value template placeholder naming no field written in every document: the field
    /// itself, or one shown `always` or `declared`.
    #[error("{kind}: {field}'s value template names a field the document may lack")]
    #[explain(id = "base.template")]
    Template {
        /// The type.
        kind: String,
        /// The field.
        field: FieldPath,
    },
    /// A `payment` parameter of another form than siros-paso's.
    #[error("{kind}: the payment parameter breaks its form")]
    #[explain(id = "base.payment")]
    Payment {
        /// The type.
        kind: String,
    },
}

/// What the display rules ask of a leaf field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Shown {
    /// Displayed at every level, and its labels required.
    Always,
    /// Displayed under its claim metadata's level; internal when the claims metadata omits it.
    Declared,
    /// Displayed under its claim metadata's level; left out when the claims metadata omits it.
    WhenHeld,
}

/// A piece of a value template: text as written, or the field a placeholder names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Piece {
    /// Text.
    Text(String),
    /// A placeholder.
    Field(FieldPath),
}

/// An object, shown by its label alone, or a leaf under the display rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Role {
    /// `label_only`.
    Object,
    /// A leaf: its value type, its value template, and its show rule.
    Leaf {
        value_type: Option<String>,
        template: Option<Vec<Piece>>,
        shown: Shown,
    },
}

/// A field of a type.
#[derive(Debug, Clone)]
pub(crate) struct Field {
    /// Its member names below `payload`.
    pub(crate) steps: Vec<String>,
    /// Its dotted path.
    pub(crate) path: FieldPath,
    /// What it is.
    pub(crate) role: Role,
}

impl Field {
    /// Whether the field is a leaf.
    pub(crate) const fn is_leaf(&self) -> bool {
        matches!(self.role, Role::Leaf { .. })
    }

    /// Whether the field is a leaf of this show rule.
    pub(crate) fn shown(&self, wanted: Shown) -> bool {
        matches!(self.role, Role::Leaf { shown, .. } if shown == wanted)
    }

    /// Whether a claim's path below `payload` is the field's.
    pub(crate) fn is_at(&self, path: &[&str]) -> bool {
        self.steps
            .iter()
            .map(String::as_str)
            .eq(path.iter().copied())
    }
}

/// A TS12 type as the wallet knows it.
#[derive(Debug, Clone)]
pub(crate) struct BaseType {
    /// The type identifier.
    pub(crate) kind: String,
    /// Its fields, in the document's order.
    pub(crate) fields: Vec<Field>,
    /// siros-paso's `payment` parameter, for a type that presents as a payment.
    pub(crate) payment: Option<Node<'static>>,
}

/// The four types, in the order of TS12 §4.3.
///
/// # Errors
///
/// [`BaseError`]: a document the build ships breaks its form.
pub(crate) fn types() -> Result<Vec<BaseType>, BaseError> {
    DOCUMENTS.iter().map(|text| read(text)).collect()
}

/// The type a base document holds.
fn read(text: &str) -> Result<BaseType, BaseError> {
    let node = Node::parse(text).map_err(|_| BaseError::Document)?;
    let types = node
        .get("transaction_data_types")
        .and_then(Node::as_object)
        .ok_or(BaseError::Document)?;
    let [member] = types.members() else {
        return Err(BaseError::Document);
    };
    let kind = member.name.to_string();
    let claims = member
        .value
        .get("claims")
        .and_then(Node::as_array)
        .ok_or(BaseError::Document)?;
    let fields = claims
        .iter()
        .enumerate()
        .map(|(position, claim)| {
            field(claim).ok_or_else(|| BaseError::Claim {
                kind: kind.clone(),
                position,
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    for field in &fields {
        let Role::Leaf {
            template: Some(pieces),
            ..
        } = &field.role
        else {
            continue;
        };
        let written = |named: &FieldPath| {
            *named == field.path
                || fields.iter().any(|other| {
                    other.path == *named
                        && (other.shown(Shown::Always) || other.shown(Shown::Declared))
                })
        };
        if pieces
            .iter()
            .any(|piece| matches!(piece, Piece::Field(named) if !written(named)))
        {
            return Err(BaseError::Template {
                kind,
                field: field.path.clone(),
            });
        }
    }
    let payment = member.value.get("payment").cloned().map(Node::into_owned);
    if payment
        .as_ref()
        .is_some_and(|payment| !payment_form(payment))
    {
        return Err(BaseError::Payment { kind });
    }
    Ok(BaseType {
        kind,
        fields,
        payment,
    })
}

/// A claim of a base document; `None` for one outside the form.
fn field(claim: &Node<'_>) -> Option<Field> {
    let object = claim.as_object()?;
    let steps = names(claim.get("path")?)?;
    let path = FieldPath::of(&steps);
    let text = |member: &str| -> Option<Option<String>> {
        match object.get(member) {
            None => Some(None),
            Some(value) => value.as_str().map(|text| Some(text.to_owned())),
        }
    };
    let value_type = text("value_type")?;
    let template = match text("value_template")? {
        None => None,
        Some(written) => Some(pieces(&written)?),
    };
    let shown = match text("shown")?.as_deref() {
        None => Shown::WhenHeld,
        Some("always") => Shown::Always,
        Some("declared") => Shown::Declared,
        Some(_) => return None,
    };
    let known = ["path", "value_type", "value_template", "shown"];
    if object
        .members()
        .iter()
        .any(|member| !known.contains(&member.name.as_ref()))
    {
        return None;
    }
    let role = if value_type.as_deref() == Some("label_only") {
        if template.is_some() || shown != Shown::WhenHeld {
            return None;
        }
        Role::Object
    } else {
        Role::Leaf {
            value_type,
            template,
            shown,
        }
    };
    Some(Field { steps, path, role })
}

/// A non-empty array of member names.
fn names(node: &Node<'_>) -> Option<Vec<String>> {
    let names = node.as_array().filter(|names| !names.is_empty())?;
    names
        .iter()
        .map(|name| name.as_str().map(str::to_owned))
        .collect()
}

/// A value template's pieces: text, and `{a.b}` placeholders naming fields; `None` for an
/// unclosed or empty placeholder, or a `}` outside one.
fn pieces(written: &str) -> Option<Vec<Piece>> {
    let mut out = Vec::new();
    let mut rest = written;
    while !rest.is_empty() {
        match rest.find('{') {
            Some(0) => {
                let close = rest.find('}')?;
                let named = rest.get(1..close).filter(|named| !named.is_empty())?;
                out.push(Piece::Field(FieldPath(named.to_owned())));
                rest = rest.get(close + 1..)?;
            }
            Some(open) => {
                let text = rest.get(..open)?;
                if text.contains('}') {
                    return None;
                }
                out.push(Piece::Text(text.to_owned()));
                rest = rest.get(open..)?;
            }
            None => {
                if rest.contains('}') {
                    return None;
                }
                out.push(Piece::Text(rest.to_owned()));
                rest = "";
            }
        }
    }
    Some(out)
}

/// Whether a `payment` parameter takes siros-paso's form: `counterparty` and `amount` paths of
/// member names, and `required` an array of them.
fn payment_form(payment: &Node<'_>) -> bool {
    let path = |member: &str| payment.get(member).and_then(names).is_some();
    let required = payment
        .get("required")
        .and_then(Node::as_array)
        .is_some_and(|paths| paths.iter().all(|path| names(path).is_some()));
    payment
        .as_object()
        .is_some_and(|object| object.members().len() == 3)
        && path("counterparty")
        && path("amount")
        && required
}
