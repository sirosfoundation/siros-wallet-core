//! A transaction data type's metadata (Proof Metadata §3): its claims (§3.1) and the UI labels
//! the wallet recognises (§3.2), parsed under the label and structural constraints of §3.3, each
//! fixed label showing a visible character ([`crate::labels`]). Metadata that breaks a constraint
//! makes the type unsupported by the credential; a displayed claim's value type the wallet does
//! not support makes the entry not compatible (View §3).

use std::fmt;
use std::num::NonZeroUsize;

use siros_i18n::Message;
use siros_openid4vp::claims::ClaimPath;
use siros_openid4vp::consent::UiLabels;
use siros_openid4vp::ids::LocaleTag;
use siros_openid4vp::json::Node;
use siros_openid4vp::refusal::{ReprItem, ReprOption};

use crate::conform::ClaimIndex;
use crate::labels::{self, LabelLimits, LabelSlot, LabelText, LabelViolation};
use crate::mandate::MandateLabel;
use crate::outcome::{NotCompatible, Outcome, Unsupported};
use crate::path::claim_text;
use crate::template::{Referent, Referents, Template, nulls};
use crate::value::{FormattedKind, ValueKind};

/// A UI element identifier the wallet recognises (Proof Metadata §3.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UiKey {
    /// `transaction_title`.
    TransactionTitle,
    /// `affirmative_action_label`.
    AffirmativeActionLabel,
    /// `denial_action_label`.
    DenialActionLabel,
    /// `security_hint`.
    SecurityHint,
}

impl UiKey {
    const ALL: [Self; 4] = [
        Self::TransactionTitle,
        Self::AffirmativeActionLabel,
        Self::DenialActionLabel,
        Self::SecurityHint,
    ];

    /// The identifier, which keys its label in [`UiLabels`].
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::TransactionTitle => UiLabels::TRANSACTION_TITLE,
            Self::AffirmativeActionLabel => UiLabels::AFFIRMATIVE_ACTION_LABEL,
            Self::DenialActionLabel => UiLabels::DENIAL_ACTION_LABEL,
            Self::SecurityHint => UiLabels::SECURITY_HINT,
        }
    }

    /// The UI element of an identifier the wallet recognises.
    #[must_use]
    pub fn of(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|key| key.name() == name)
    }

    /// Where its labels show.
    #[must_use]
    pub const fn slot(self) -> LabelSlot {
        match self {
            Self::TransactionTitle => LabelSlot::Title,
            Self::AffirmativeActionLabel => LabelSlot::Affirmative,
            Self::DenialActionLabel => LabelSlot::Denial,
            Self::SecurityHint => LabelSlot::Hint,
        }
    }
}

impl fmt::Display for UiKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// A display array, the place an error names: a claim's `display` or a UI label's entries. The
/// error's log line writes it as a JSON locator; a wallet that downcasts the error words it
/// through this statement.
#[derive(Debug, Clone, PartialEq, Eq, Message)]
pub enum ArrayAt {
    /// The `display` of the claim at a path.
    #[message(id = "array_at.claim")]
    Claim {
        /// The claim's path.
        path: ReprItem,
    },
    /// A UI label's entries.
    #[message(id = "array_at.ui")]
    Ui {
        /// The UI label.
        key: UiKey,
    },
}

impl ArrayAt {
    /// The JSON locator an error's log line writes: `claim ['a'] display`, `ui_labels.<key>`.
    pub(crate) fn logged(&self) -> String {
        match self {
            Self::Claim { path } => format!("claim {} display", path.repr_text()),
            Self::Ui { key } => format!("ui_labels.{key}"),
        }
    }

    /// The rule a fixed label of this array breaks.
    fn label(&self, violation: LabelViolation) -> Unsupported {
        match self {
            Self::Claim { path } => Unsupported::ClaimLabel {
                claim: path.clone(),
                violation,
            },
            Self::Ui { key } => Unsupported::UiLabel {
                key: *key,
                violation,
            },
        }
    }
}

/// The character a template label's references stand as while its `mini_markdown` is read: a
/// template label that holds it is unsupported.
pub(crate) const RESERVED: char = '\u{FDD0}';

/// A display entry's locale.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryLocale<'m> {
    /// A language tag ([`LocaleTag::parse`]) as written.
    Tagged(&'m str),
    /// No locale: the array's default entry.
    Default,
}

/// A label as its entry types it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LabelForm<'m> {
    /// Plain text, meeting §3.3 and showing a visible character ([`LabelText::parse`]).
    Plain(LabelText<'m>),
    /// `mini_markdown`, meeting §3.3 as written, its spans showing a visible character
    /// ([`LabelText::markdown`]).
    Markdown(LabelText<'m>),
    /// `template:mini_markdown`: its references checked against the claims they name, its own
    /// text meeting §3.3's character rules; §3.3's limit and the visible character apply to the
    /// text it shows once rendered.
    Template(Template<'m>),
    /// A Mandate claim's label: a text of the wallet's own, which the rulebook names.
    Own(MandateLabel),
}

/// One entry of a display array.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Localized<'m> {
    /// Its locale.
    pub locale: EntryLocale<'m>,
    /// Its label.
    pub label: LabelForm<'m>,
}

/// A non-empty display array, each locale once case-insensitively, at most one default entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DisplayArray<'m>(Vec<Localized<'m>>);

/// Which label types an array admits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Typing {
    /// `mini_markdown` and `template:mini_markdown`.
    Text,
    /// None: the `security_hint` is plain text.
    Plain,
}

/// How a JSON array of display entries reads: the member holding the text, the member typing
/// it, the types admitted, its labels' limit and how a refusal names it.
struct ArrayShape {
    text: &'static str,
    typed_by: &'static str,
    typing: Typing,
    limit: NonZeroUsize,
    at: ArrayAt,
}

impl<'m> DisplayArray<'m> {
    /// The entries in their order.
    #[must_use]
    pub fn entries(&self) -> &[Localized<'m>] {
        &self.0
    }

    /// An array the wallet builds from entries known to meet §3.3.
    pub(crate) fn built(entries: Vec<Localized<'m>>) -> Self {
        Self(entries)
    }

    /// Parses an array: every entry's structure first, then each fixed label against §3.3 and
    /// the visible character, each template label against §3.3 and the claims `referents`
    /// names.
    fn parse(
        node: &'m Node<'m>,
        shape: &ArrayShape,
        referents: Referents<'_, 'm>,
    ) -> Result<Self, Outcome> {
        let items = node
            .as_array()
            .filter(|items| !items.is_empty())
            .ok_or_else(|| Unsupported::EmptyArray {
                at: shape.at.clone(),
            })?;
        let mut seen: Vec<&str> = Vec::new();
        let mut defaults = 0usize;
        let mut raw: Vec<(EntryLocale<'m>, &'m str, RawType)> = Vec::new();
        for item in items {
            let text = item.get(shape.text).and_then(Node::as_str).ok_or_else(|| {
                Unsupported::EntryWithoutText {
                    at: shape.at.clone(),
                    member: shape.text,
                }
            })?;
            let typed = RawType::read(item.get(shape.typed_by), shape)?;
            let locale = match item.get("locale") {
                None => {
                    defaults += 1;
                    EntryLocale::Default
                }
                Some(Node::Null) => {
                    return Err(Unsupported::NullLocale {
                        at: shape.at.clone(),
                    }
                    .into());
                }
                Some(written @ Node::String(tag)) if LocaleTag::parse(tag).is_ok() => {
                    // Language tags compare without ASCII case (RFC 5646 §2.1.1), as View §4's
                    // selection matches them.
                    if seen.iter().any(|s| s.eq_ignore_ascii_case(tag)) {
                        return Err(Unsupported::LocaleRepeated {
                            at: shape.at.clone(),
                            locale: ReprItem::repr(written),
                        }
                        .into());
                    }
                    seen.push(tag);
                    EntryLocale::Tagged(tag)
                }
                Some(other) => {
                    return Err(Unsupported::InvalidLocale {
                        at: shape.at.clone(),
                        locale: ReprItem::repr(other),
                    }
                    .into());
                }
            };
            raw.push((locale, text, typed));
        }
        if defaults > 1 {
            return Err(Unsupported::DefaultTwice {
                at: shape.at.clone(),
            }
            .into());
        }
        raw.into_iter()
            .map(|(locale, text, typed)| {
                let label = match typed {
                    RawType::Plain => LabelForm::Plain(
                        LabelText::parse(text, shape.limit).map_err(|v| shape.at.label(v))?,
                    ),
                    RawType::Markdown => LabelForm::Markdown(
                        LabelText::markdown(text, shape.limit).map_err(|v| shape.at.label(v))?,
                    ),
                    RawType::Template if text.contains(RESERVED) => {
                        return Err(Unsupported::Reserved {
                            at: shape.at.clone(),
                        }
                        .into());
                    }
                    RawType::Template => {
                        let template = Template::parse(text, referents)?;
                        labels::characters(text).map_err(|v| shape.at.label(v))?;
                        LabelForm::Template(template)
                    }
                };
                Ok(Localized { locale, label })
            })
            .collect::<Result<Vec<_>, Outcome>>()
            .map(Self)
    }
}

/// A label type an entry admits.
#[derive(Debug, Clone, Copy)]
enum RawType {
    Plain,
    Markdown,
    Template,
}

impl RawType {
    fn read(typed: Option<&Node<'_>>, shape: &ArrayShape) -> Result<Self, Unsupported> {
        let refused = |node: &Node<'_>| Unsupported::LabelType {
            at: shape.at.clone(),
            member: shape.typed_by,
            written: ReprItem::repr(node),
        };
        match (typed, shape.typing) {
            (None, _) => Ok(Self::Plain),
            (Some(Node::String(kind)), Typing::Text) if kind == "mini_markdown" => {
                Ok(Self::Markdown)
            }
            (Some(Node::String(kind)), Typing::Text) if kind == "template:mini_markdown" => {
                Ok(Self::Template)
            }
            (Some(node), _) => Err(refused(node)),
        }
    }
}

/// How a displayed claim's value is formatted (View §3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ValueType {
    /// No `value_type`: plain text, a string.
    Plain,
    /// A value type.
    Kind(ValueKind),
    /// `label_only`: the label alone, any JSON value.
    LabelOnly,
    /// `template:` and a text-producing value type: interpolated, then formatted by it.
    Template(FormattedKind),
}

const KINDS: [(&str, ValueKind); 10] = [
    ("boolean", ValueKind::Formatted(FormattedKind::Boolean)),
    ("frequency", ValueKind::Formatted(FormattedKind::Frequency)),
    ("image", ValueKind::Image),
    ("iso_date", ValueKind::Formatted(FormattedKind::Date)),
    ("iso_time", ValueKind::Formatted(FormattedKind::Time)),
    (
        "iso_date_time",
        ValueKind::Formatted(FormattedKind::DateTime),
    ),
    (
        "iso_currency",
        ValueKind::Formatted(FormattedKind::Currency),
    ),
    (
        "iso_currency_amount",
        ValueKind::Formatted(FormattedKind::CurrencyAmount),
    ),
    (
        "mini_markdown",
        ValueKind::Formatted(FormattedKind::MiniMarkdown),
    ),
    ("url", ValueKind::Formatted(FormattedKind::Url)),
];

impl ValueType {
    /// The `value_type` an item of the claim carries; `None` for plain text. A template's item
    /// carries its inner type, which formats the interpolation (View §3 `template:`). A label shown
    /// alone keeps its claim's type: `label_only` is only the declared one (Generic §3.1 rule 4
    /// shows a `null` custom claim's label alone).
    pub(crate) fn item_type(self) -> Option<&'static str> {
        match self {
            Self::Plain => None,
            Self::LabelOnly => Some("label_only"),
            Self::Kind(kind) => type_name(kind),
            Self::Template(inner) => type_name(ValueKind::Formatted(inner)),
        }
    }

    /// The value type a claim's `value_type` names; `None` for one the wallet does not support.
    /// A template's inner type reads a string: an image is resolved before the locale its
    /// interpolation needs is known, and no string is a boolean.
    #[must_use]
    pub fn parse(written: Option<&Node<'_>>) -> Option<Self> {
        let kind = |name: &str| {
            KINDS
                .iter()
                .find(|(known, _)| *known == name)
                .map(|(_, kind)| *kind)
        };
        match written {
            None | Some(Node::Null) => Some(Self::Plain),
            Some(Node::String(name)) if name == "label_only" => Some(Self::LabelOnly),
            Some(Node::String(name)) => match name.strip_prefix("template:") {
                Some(inner) => match kind(inner)? {
                    ValueKind::Formatted(FormattedKind::Boolean) | ValueKind::Image => None,
                    ValueKind::Formatted(inner) => Some(Self::Template(inner)),
                },
                None => kind(name).map(Self::Kind),
            },
            Some(_) => None,
        }
    }
}

/// The `value_type` naming a kind, `plain text` for text.
#[must_use]
pub fn kind_name(kind: ValueKind) -> &'static str {
    type_name(kind).unwrap_or("plain text")
}

/// The `value_type` naming a kind; `None` for plain text, which View §3 names by omission.
pub(crate) fn type_name(kind: ValueKind) -> Option<&'static str> {
    KINDS
        .iter()
        .find(|(_, known)| *known == kind)
        .map(|(name, _)| *name)
}

/// Whether a claim is `mandatory`: written `true`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Mandatory {
    /// `"mandatory": true`.
    Yes,
    /// Anything else.
    No,
}

/// A claim the metadata displays: its labels and how its value is formatted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Displayed<'m> {
    /// The labels by locale.
    pub names: DisplayArray<'m>,
    /// The value type: [`ValueType::Template`] for a value template, its inner type text when
    /// the metadata names none.
    pub value: ValueType,
    /// A scheme's value template: the text the value shows, interpolated from the payload, the
    /// claim's payload value read as data; `None` for every claim of PaSO's metadata.
    #[cfg(feature = "scheme")]
    pub template: Option<Template<'m>>,
}

impl Displayed<'_> {
    /// The value type a placeholder naming the claim reads it by: none for a claim with a value
    /// template, whose payload value is data.
    pub(crate) const fn referenced(&self) -> ValueType {
        #[cfg(feature = "scheme")]
        if self.template.is_some() {
            return ValueType::Plain;
        }
        self.value
    }
}

/// One claim's metadata (Proof Metadata §3.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClaimMeta<'m> {
    /// The claims path pointer over the payload.
    pub path: ClaimPath<'m>,
    /// Whether it is mandatory.
    pub mandatory: Mandatory,
    /// How it is displayed; `None` for an internal claim.
    pub display: Option<Displayed<'m>>,
}

/// One UI element's labels.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UiLabel<'m> {
    /// The UI element.
    pub key: UiKey,
    /// Its labels by locale.
    pub entries: DisplayArray<'m>,
}

/// A transaction data type's metadata: its claims and the UI labels the wallet recognises, in
/// the order written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Metadata<'m> {
    /// The claims.
    pub claims: Vec<ClaimMeta<'m>>,
    /// The recognised UI labels.
    pub ui: Vec<UiLabel<'m>>,
}

/// A claim's metadata before its display array is read: its path, whether it is mandatory, its
/// `display` with its value type, and, with the feature `scheme`, a scheme's value template as
/// written.
struct Typed<'m> {
    path: ClaimPath<'m>,
    mandatory: Mandatory,
    display: ClaimDisplay<'m>,
    #[cfg(feature = "scheme")]
    template: Option<&'m str>,
}

impl Typed<'_> {
    /// The value type a placeholder naming the claim reads it by ([`Displayed::referenced`]).
    fn referenced(&self) -> ValueType {
        #[cfg(feature = "scheme")]
        if self.template.is_some() {
            return ValueType::Plain;
        }
        self.display.map_or(ValueType::Plain, |(_, value)| value)
    }
}

/// A claim's `display` as written, with its value type.
type ClaimDisplay<'m> = Option<(&'m Node<'m>, ValueType)>;

/// Whose metadata a parse reads: PaSO's, or a scheme's, whose claims may hold a
/// `value_template`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Form {
    Paso,
    #[cfg(feature = "scheme")]
    Scheme,
}

/// A scheme's `value_template` of `claim`, its display's value type `value` turned into the
/// template's: a value template beside no value type shows text, beside `template:` its inner
/// type.
#[cfg(feature = "scheme")]
fn value_template<'m>(
    claim: &'m Node<'m>,
    path: &ClaimPath<'_>,
    display: ClaimDisplay<'m>,
) -> Result<(ClaimDisplay<'m>, Option<&'m str>), Outcome> {
    let Some(written) = claim.get("value_template") else {
        return Ok((display, None));
    };
    let refused = || NotCompatible::ValueTemplate {
        claim: claim_text(path.steps()),
    };
    let text = written.as_str().ok_or_else(refused)?;
    let (names, value) = display.ok_or_else(refused)?;
    let inner = match value {
        ValueType::Plain => FormattedKind::Text,
        ValueType::Template(inner) => inner,
        ValueType::Kind(_) | ValueType::LabelOnly => return Err(refused().into()),
    };
    Ok((Some((names, ValueType::Template(inner))), Some(text)))
}

impl<'m> Metadata<'m> {
    /// Parses a type's metadata by Proof Metadata §3.1-3.3 in two passes: every claim's path,
    /// `label_only` rule and value type, then every display array, each template label against
    /// the claims; then the UI labels, unrecognised identifiers ignored (§3.2). Each label meets
    /// `limits`.
    pub fn parse(node: &'m Node<'m>, limits: LabelLimits) -> Result<Self, Outcome> {
        Self::read(node, limits, Form::Paso)
    }

    /// A scheme's metadata: [`Metadata::parse`], each displayed claim's `value_template` read
    /// as its value template.
    #[cfg(feature = "scheme")]
    pub(crate) fn scheme(node: &'m Node<'m>, limits: LabelLimits) -> Result<Self, Outcome> {
        Self::read(node, limits, Form::Scheme)
    }

    fn read(node: &'m Node<'m>, limits: LabelLimits, form: Form) -> Result<Self, Outcome> {
        let claims = node
            .get("claims")
            .and_then(Node::as_array)
            .ok_or(Unsupported::NoClaims)?;
        if claims.len() > 100 {
            return Err(Unsupported::TooManyClaims {
                claims: claims.len(),
            }
            .into());
        }
        let mut typed: Vec<Typed<'m>> = Vec::with_capacity(claims.len());
        for (k, claim) in claims.iter().enumerate() {
            let path =
                claim
                    .get("path")
                    .and_then(ClaimPath::parse)
                    .ok_or(Unsupported::InvalidPath {
                        claim: ClaimIndex(k),
                    })?;
            if typed.iter().any(|earlier| earlier.path == path) {
                return Err(Unsupported::PathTwice {
                    path: claim_text(path.steps()),
                }
                .into());
            }
            let mandatory = if claim.get("mandatory") == Some(&Node::Bool(true)) {
                Mandatory::Yes
            } else {
                Mandatory::No
            };
            let display = match claim.get("display") {
                None if claim.get("value_type").is_some() => {
                    return Err(Unsupported::ValueTypeWithoutDisplay {
                        claim: claim_text(path.steps()),
                    }
                    .into());
                }
                None => None,
                Some(display) => Some((display, value_type(claim, &path, mandatory)?)),
            };
            #[cfg(feature = "scheme")]
            let (display, template) = match form {
                Form::Paso => (display, None),
                Form::Scheme => value_template(claim, &path, display)?,
            };
            #[cfg(not(feature = "scheme"))]
            let Form::Paso = form;
            typed.push(Typed {
                path,
                mandatory,
                display,
                #[cfg(feature = "scheme")]
                template,
            });
        }
        let referents: Vec<Referent<'_, 'm>> = typed
            .iter()
            .map(|claim| Referent {
                path: &claim.path,
                value: claim.referenced(),
            })
            .collect();
        let mut displays = Vec::with_capacity(typed.len());
        for claim in &typed {
            let referents = Referents {
                claims: &referents,
                nulls: nulls(claim.path.steps()),
            };
            displays.push(match claim.display {
                None => None,
                Some((display, value)) => Some(Displayed {
                    names: DisplayArray::parse(
                        display,
                        &ArrayShape {
                            text: "name",
                            typed_by: "display_type",
                            typing: Typing::Text,
                            limit: limits.of(LabelSlot::ClaimName),
                            at: ArrayAt::Claim {
                                path: claim_text(claim.path.steps()),
                            },
                        },
                        referents,
                    )?,
                    value,
                    #[cfg(feature = "scheme")]
                    template: claim
                        .template
                        .map(|text| Template::value(text, referents))
                        .transpose()?,
                }),
            });
        }
        let ui = match node.get("ui_labels") {
            None => Vec::new(),
            Some(labels) => UiLabel::parse_all(labels, limits, &referents)?,
        };
        let claims = typed
            .into_iter()
            .zip(displays)
            .map(|(claim, display)| ClaimMeta {
                path: claim.path,
                mandatory: claim.mandatory,
                display,
            })
            .collect();
        Ok(Self { claims, ui })
    }
}

/// A displayed claim's value type: refused for a `label_only` claim that is `mandatory` (View §3
/// `label_only`) and for one the wallet does not support.
fn value_type(
    claim: &Node<'_>,
    path: &ClaimPath<'_>,
    mandatory: Mandatory,
) -> Result<ValueType, Outcome> {
    let written = claim.get("value_type");
    let value = ValueType::parse(written);
    if value == Some(ValueType::LabelOnly) && mandatory == Mandatory::Yes {
        return Err(Unsupported::MandatoryLabelOnly {
            claim: claim_text(path.steps()),
        }
        .into());
    }
    Ok(value.ok_or_else(|| NotCompatible::ValueType {
        path: claim_text(path.steps()),
        written: ReprOption::of(written),
    })?)
}

impl<'m> UiLabel<'m> {
    /// The recognised UI labels of a `ui_labels` object, in the order written, each template
    /// against the claims of `referents`. Proof Metadata §3.2: "The Wallet SHALL ignore any
    /// unrecognised UI element identifiers", whatever their value.
    fn parse_all(
        node: &'m Node<'m>,
        limits: LabelLimits,
        referents: &[Referent<'_, 'm>],
    ) -> Result<Vec<Self>, Outcome> {
        let object = node.as_object().ok_or(Unsupported::UiLabelsNotObject)?;
        object
            .members()
            .iter()
            .filter_map(|member| UiKey::of(&member.name).map(|key| (key, &member.value)))
            .map(|(key, value)| Self::parse(key, value, limits, referents))
            .collect()
    }

    /// One UI element's labels, each template against the claims of `referents`.
    pub(crate) fn parse(
        key: UiKey,
        node: &'m Node<'m>,
        limits: LabelLimits,
        referents: &[Referent<'_, 'm>],
    ) -> Result<Self, Outcome> {
        let typing = if key == UiKey::SecurityHint {
            Typing::Plain
        } else {
            Typing::Text
        };
        let entries = DisplayArray::parse(
            node,
            &ArrayShape {
                text: "value",
                typed_by: "value_type",
                typing,
                limit: limits.of(key.slot()),
                at: ArrayAt::Ui { key },
            },
            Referents {
                claims: referents,
                nulls: 0,
            },
        )?;
        Ok(Self { key, entries })
    }
}
