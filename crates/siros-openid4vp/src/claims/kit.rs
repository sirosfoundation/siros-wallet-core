//! What the formats whose Credential Queries use DCQL claims share: their request rules, the
//! Verifier's algorithms, matching a credential's values, its card from display metadata, its
//! claims as rows, and the elements an option discloses. A [`ClaimsPlugin`] becomes a format
//! plug-in through [`query`]: the kit answers the core, the format adds its own rules, the
//! identifiers its presentation can match, its carriage of response members and its
//! presentation.
//!
//! A credential's view is a JSON object: `{"type", "metadata": {"display", "claims"}, "values",
//! "issuer"?, "issuer_display"?, "byte_strings"?, "dates"?, ...}`, the metadata in the format's own
//! display shape, which [`merge_metadata`] writes at registration. `byte_strings` holds
//! `{"path", "length"}` and `dates` holds `{"path", "date"}`, a `full-date` or a `tdate`, for the
//! strings of `values` that a format's registration knows to be one.

mod display;
mod merge;
mod plugin;
mod rules;

use siros_explain::Explain;
use siros_i18n::Context;
use siros_syntax::AllOf;

pub use display::format_entry;
use display::{
    Dated, Located, Said, SaidItem, date_of, label_text, length_of, read_metadata, value_items,
};
pub use merge::{IssuedMetadata, IssuedShape, MergeError, merge_metadata};
pub use plugin::{ClaimsPlugin, additions, query};
#[cfg(feature = "resolve")]
pub use plugin::{ClaimsPresent, Presenting, Revalidating, answer};
pub use rules::{
    CardError, DiscloseError, DrawError, KitRule, NoAlgorithm, QueryRule, RefusedColour,
    RefusedText, VpFormatsMember,
};

use super::{Claim, ClaimPath, Claims, ConcretePath, Foreign};
use crate::consent::{CardVisual, DrawnCard};
use crate::detail;
use crate::ids::{CredentialType, FormatName, LocaleTag, QueryId};
use crate::json::Node;
use crate::plugins::{Clause, Exclude, Fault, Member, OptionIndex, Shown};
use crate::plugins::{caused, fault};
use crate::refusal::{Refusal, ReprList};
use crate::request::{Item, Query};
use crate::rows::{CardImage, ClaimText, Colour, DisplayItem, DisplayValue, Env, WalletText};
use crate::text::{DisplayText, TextError};
use crate::wallet::Credential;

/// What sets one claims format apart from another.
pub trait ClaimsFormat {
    /// The format identifier, as refusals name it.
    fn id(&self) -> FormatName;
    /// The claim display member holding the label.
    fn label_key(&self) -> &'static str;
    /// The clause of OpenID4VP's appendix of the format that rules its `vp_formats_supported`.
    fn vp_formats_clause(&self) -> Clause;
    /// Whether a JSON value is an algorithm identifier of the format's `vp_formats_supported`.
    fn is_algorithm(&self, value: &Node<'_>) -> bool;
    /// The object of a display entry holding its `logo`, `background_image`, `background_color`
    /// and `text_color`: the entry itself, as OpenID4VCI 1.0 §12.2.4 writes it.
    fn rendering<'n>(&self, entry: &'n Node<'n>) -> Option<&'n Node<'n>> {
        Some(entry)
    }
    /// The query's `meta` as the format accepts it, or the format's rule it breaks.
    ///
    /// # Errors
    ///
    /// The format's rule on `meta`.
    fn read_meta<'n, 'm>(
        &self,
        meta: Option<&'n Node<'m>>,
    ) -> Result<&'n Node<'m>, Box<dyn Explain>>;
    /// The credential's types its view states: its `type`, then those a format's view adds
    /// ([`crate::plugins::ViewAdditions`]).
    ///
    /// # Errors
    ///
    /// The view states them in a shape the format does not read, a fault of the wallet's data.
    fn types<'n>(&self, view: &'n Node<'n>) -> Result<Vec<CredentialType<'n>>, Fault>;
    /// Whether the credential's types match the query's `meta`.
    fn meta_matches(&self, meta: &Node<'_>, types: &[CredentialType<'_>]) -> bool;
    /// Whether the claim names a response member the bound transaction writes.
    fn written(&self, claim: &Claim<'_>, provided: &[Member]) -> bool;
    /// The format's rule a claims path pointer breaks: it cannot address the format's
    /// credentials. `None` when it can.
    fn pointer_refusal(&self, path: &ClaimPath<'_>) -> Option<Box<dyn Explain>>;
    /// Whether an array element of the view's `values` marks a position the credential holds no
    /// value for: pointers select nothing there and the rows leave it out. A format whose views
    /// hold no such position keeps this answer.
    fn withheld(&self, _element: &Node<'_>) -> bool {
        false
    }
}

/// What gives a card's texts: the wallet's locales and the view's byte strings and dates.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Display<'d> {
    pub(crate) locales: &'d [LocaleTag],
    pub(crate) byte_strings: &'d [Located<'d, u64>],
    pub(crate) dates: &'d [Located<'d, Dated>],
}

impl<'d> Display<'d> {
    /// What gives the texts of the credential `view` holds.
    fn of(view: &'d ClaimsView<'d>, locales: &'d [LocaleTag]) -> Self {
        Self {
            locales,
            byte_strings: &view.byte_strings,
            dates: &view.dates,
        }
    }

    /// A display metadata text as written, read through
    /// [`DisplayText`](crate::text::DisplayText): the statement [`ClaimText::Label`]; `None` for
    /// a text without a visible character.
    pub(crate) fn label(written: &str) -> Result<Option<Said>, TextError> {
        Ok(label_text(written)?.map(|label| Said::Claim(ClaimText::Label { label })))
    }
}

/// The text `context` resolves for `said`, a literal read by the context's schemas.
fn resolve(said: Said, context: &Context) -> Result<siros_i18n::Text, DrawError> {
    Ok(match said {
        Said::Wallet(text) => context.resolve(&text)?,
        Said::Boolean(text) => context.resolve(&text)?,
        Said::Claim(text) => context.resolve(&text)?,
        Said::Literal(literal) => context.resolve(&literal.read(context.schemas())?)?,
    })
}

/// The items `context` resolves for `said`.
fn resolve_items(said: Vec<SaidItem>, context: &Context) -> Result<Vec<DisplayItem>, DrawError> {
    said.into_iter()
        .map(|item| {
            let label = resolve(item.label, context)?;
            let value = item
                .value
                .map(|value| Ok::<_, DrawError>(DisplayValue::Text(resolve(value, context)?)))
                .transpose()?;
            let items = resolve_items(item.items, context)?;
            Ok(DisplayItem {
                id: item.id,
                label,
                value,
                value_type: item.value_type,
                raw: item.raw,
                items,
            })
        })
        .collect()
}

/// A query's refusals in rule order: the first, the `vp_formats_supported` one when it follows,
/// then the claims'.
fn in_order(
    first: Refusal,
    algorithms: Option<Refusal>,
    claims: Option<AllOf<Refusal>>,
) -> AllOf<Refusal> {
    let refused = AllOf::one(first);
    let refused = match algorithms {
        Some(rule) => refused.and(AllOf::one(rule)),
        None => refused,
    };
    match claims {
        Some(claims) => refused.and(claims),
        None => refused,
    }
}

/// One `vp_formats_supported` member constraining a presentation, with the identifiers the
/// presentation can match.
#[derive(Debug, Clone)]
pub struct Constraint<'n> {
    /// The member.
    pub member: VpFormatsMember,
    /// The identifiers of the credential's keys, each a JSON value as `vp_formats_supported`
    /// writes it. A refusal names them.
    pub matched: Vec<Node<'n>>,
    /// The identifiers the member also admits that name no key of the credential, such as a MAC
    /// header's fixed `alg`. A refusal leaves them out.
    pub also: Vec<Node<'n>>,
}

/// A Credential Query of a claims format. Only [`ClaimsQuery::parse`] makes one.
#[derive(Debug, Clone)]
pub struct ClaimsQuery<'q> {
    id: QueryId<'q>,
    meta: Node<'q>,
    claims: Claims<'q>,
    supported: Option<Node<'q>>,
}

impl<'q> ClaimsQuery<'q> {
    /// The query's id.
    #[must_use]
    pub const fn id(&self) -> &QueryId<'q> {
        &self.id
    }

    /// The query's `meta`.
    #[must_use]
    pub const fn meta(&self) -> &Node<'q> {
        &self.meta
    }

    /// The query's claims and options.
    #[must_use]
    pub const fn claims(&self) -> &Claims<'q> {
        &self.claims
    }

    /// The Verifier's `vp_formats_supported` value for the format.
    #[must_use]
    pub const fn supported(&self) -> Option<&Node<'q>> {
        self.supported.as_ref()
    }

    /// Parses the query, or gives the rules it breaks: a `meta` the format accepts, a
    /// `vp_formats_supported` value of the format's algorithms, well-formed claims.
    pub fn parse(
        format: &impl ClaimsFormat,
        query: &Query<'q>,
        supported: Option<Node<'q>>,
    ) -> Result<Self, AllOf<Refusal>> {
        let refuse = |rule: KitRule| {
            Refusal::new(QueryRule {
                format: format.id(),
                query: query.id().clone().into_owned(),
                rule,
            })
        };
        let object = query.object();
        let meta = format
            .read_meta(object.get("meta"))
            .cloned()
            .map_err(|rule| refuse(KitRule::Meta(rule)));
        let algorithms = vp_formats_refusal(format, query.id(), supported.as_ref());
        let claims = Claims::parse(object)
            .map_err(|why| AllOf::one(refuse(KitRule::Claims(why))))
            .and_then(|claims| {
                let pointers: Vec<Refusal> = claims
                    .claims()
                    .iter()
                    .enumerate()
                    .filter_map(|(claim, query)| {
                        format
                            .pointer_refusal(&query.path)
                            .map(|rule| refuse(KitRule::Pointer { claim, rule }))
                    })
                    .collect();
                AllOf::new(pointers).map_or(Ok(claims), Err)
            });
        match (meta, algorithms, claims) {
            (Ok(meta), None, Ok(claims)) => Ok(Self {
                id: query.id().clone(),
                meta,
                claims,
                supported,
            }),
            (Err(first), algorithms, claims) => Err(in_order(first, algorithms, claims.err())),
            (Ok(_), Some(first), claims) => Err(in_order(first, None, claims.err())),
            (Ok(_), None, Err(claims)) => Err(claims),
        }
    }

    /// Each member the Verifier states lists an identifier the presentation can match; a member
    /// it leaves out constrains nothing.
    pub fn admits(
        &self,
        format: &impl ClaimsFormat,
        constraints: &[Constraint<'_>],
    ) -> Result<(), Exclude> {
        let Some(supported) = &self.supported else {
            return Ok(());
        };
        for constraint in constraints {
            let Some(listed) = supported
                .get(constraint.member.as_str())
                .and_then(Node::as_array)
            else {
                continue;
            };
            if !constraint
                .matched
                .iter()
                .chain(&constraint.also)
                .any(|id| listed.iter().any(|value| value == id))
            {
                return Err(Exclude::new(NoAlgorithm {
                    member: constraint.member,
                    listed: ReprList::json(listed),
                    matched: ReprList::names(&constraint.matched),
                    clause: format.vp_formats_clause(),
                }));
            }
        }
        Ok(())
    }

    /// The options the credential answers: when its types match `meta`, those whose every
    /// claim is found in its values or names a member the transaction writes.
    ///
    /// # Errors
    ///
    /// The format cannot read the view's types, or an option holds another query's item.
    pub fn answerable(
        &self,
        format: &impl ClaimsFormat,
        view: &ClaimsView<'_>,
        provided: &[Member],
    ) -> Result<Vec<OptionIndex>, Fault> {
        if !format.meta_matches(&self.meta, &format.types(view.json())?) {
            return Ok(Vec::new());
        }
        let values = &view.values;
        let found = |item: &Item| -> Result<bool, Foreign> {
            let claim = self.claims.claim(*item)?;
            Ok(claim.found(values, |element| format.withheld(element))
                || format.written(claim, provided))
        };
        let mut answered = Vec::new();
        for (option, items) in self.claims.options().indexed() {
            let all = items
                .items()
                .iter()
                .try_fold(true, |all, item| Ok::<_, Foreign>(all && found(item)?))
                .map_err(|foreign| caused(detail!("an option of the query"), foreign))?;
            if all {
                answered.push(option);
            }
        }
        Ok(answered)
    }

    /// Reads what the End-User could be shown of a credential answering `options`. Every
    /// metadata text, the `issuer`, and the labels of the options' items read through
    /// [`DisplayText`]; a member name may stand in for a label. Every metadata colour reads as a
    /// CSS colour.
    ///
    /// # Errors
    ///
    /// [`CardError`]: a text that breaks the rule of display text, a colour that is no CSS colour,
    /// a pointer that selects nothing, or another query's option or item.
    pub fn displayable(
        &self,
        format: &impl ClaimsFormat,
        view: &ClaimsView<'_>,
        options: &[OptionIndex],
        env: &Env,
    ) -> Result<(), CardError> {
        view.read_metadata(format)?;
        drop(
            view.json
                .get("issuer")
                .and_then(Node::as_str)
                .map_or(Ok(None), label_text)
                .map_err(CardError::Text)?,
        );
        let display = Display::of(view, env.priority());
        for option in options {
            let items = self.claims.items(*option)?;
            drop(self.claim_items(format, items, view, display)?);
        }
        Ok(())
    }

    /// The credential's card, its texts resolved by `context`. The title is the display entry's
    /// name, else [`WalletText::Credential`]. The subtitle is the name of the Credential Issuer's
    /// display entry, else the `issuer`; a text without a visible character shows none. The
    /// display entry gives the description, and its [`ClaimsFormat::rendering`] the logo, the
    /// background image, their alternative texts and the colours. The items are those of the
    /// options' claims. A display entry's name, a claim's label and the subtitle show as written,
    /// through [`ClaimText::Label`].
    ///
    /// # Errors
    ///
    /// [`DrawError`]: a pointer that selects nothing, a text that breaks the rule of display
    /// text, a colour that is no CSS colour, another query's item, a statement `context` resolves
    /// no text for, or a literal its schemas read no value of.
    pub fn draw(
        &self,
        format: &impl ClaimsFormat,
        view: &ClaimsView<'_>,
        shown: Shown<'_>,
        env: &Env,
        context: &Context,
    ) -> Result<DrawnCard, DrawError> {
        let locales = env.priority();
        let display = Display::of(view, locales);
        let entry = format_entry(&view.display, locales);
        let title = entry
            .and_then(|entry| entry.get("name"))
            .and_then(Node::as_str)
            .map_or(Ok(None), Display::label)
            .map_err(CardError::Text)?
            .unwrap_or(Said::Wallet(WalletText::Credential));
        let named = format_entry(&view.issuer_display, locales)
            .and_then(|entry| entry.get("name"))
            .and_then(Node::as_str)
            .map_or(Ok(None), label_text)
            .map_err(CardError::Text)?;
        let subtitle = match named {
            Some(name) => Some(name),
            None => view
                .json
                .get("issuer")
                .and_then(Node::as_str)
                .map_or(Ok(None), label_text)
                .map_err(CardError::Text)?,
        };
        let description = entry
            .and_then(|entry| entry.get("description"))
            .and_then(Node::as_str)
            .map(description_text)
            .transpose()
            .map_err(CardError::Text)?
            .flatten();
        let rendering = entry.and_then(|entry| format.rendering(entry));
        let member = |name: &str| rendering.and_then(|rendering| rendering.get(name));
        let image = |name: &str| {
            let image = member(name);
            let uri = image
                .and_then(|image| image.get("uri"))
                .and_then(Node::as_str);
            let alt_text = image
                .and_then(|image| image.get("alt_text"))
                .and_then(Node::as_str)
                .map_or(Ok(None), label_text)
                .map_err(CardError::Text)?;
            Ok::<_, CardError>((uri, alt_text))
        };
        let colour = |name: &str| {
            member(name)
                .map(Colour::of)
                .transpose()
                .map_err(CardError::Colour)
        };
        let (logo, alt_text) = image("logo")?;
        let icon = CardImage {
            icon: env.icon(logo).clone(),
            alt_text,
        };
        let (background, alt_text) = image("background_image")?;
        let background_image = env.resolved_icon(background).map(|icon| CardImage {
            icon: icon.clone(),
            alt_text,
        });
        let background_color = colour("background_color")?;
        let text_color = colour("text_color")?;
        let mut items = self.claim_items(format, shown.everyone, view, display)?;
        items.extend(self.claim_items(format, shown.chosen, view, display)?);
        Ok(DrawnCard {
            credential_type: view.credential_type.clone(),
            card: CardVisual {
                title: resolve(title, context)?,
                subtitle: subtitle
                    .map(|label| context.resolve(&ClaimText::Label { label }))
                    .transpose()?,
                description: description
                    .map(|value| context.resolve(&ClaimText::Text { value }))
                    .transpose()?,
                icon,
                background_color,
                text_color,
                background_image,
            },
            items: resolve_items(items, context)?,
        })
    }

    /// Items for the requested claims: the metadata's `claims` order (OpenID4VCI B.2), then
    /// claims without metadata in request order.
    fn claim_items(
        &self,
        format: &impl ClaimsFormat,
        items: &[Item],
        view: &ClaimsView<'_>,
        display: Display<'_>,
    ) -> Result<Vec<SaidItem>, CardError> {
        let described = &view.claims;
        let rank = |claim: &Claim<'_>| {
            described
                .iter()
                .position(|known| known.path == claim.path)
                .unwrap_or(described.len())
        };
        let first = |item: Item| items.iter().take_while(|i| **i != item).count();
        let mut ordered = items
            .iter()
            .map(|item| Ok((*item, self.claims.claim(*item)?)))
            .collect::<Result<Vec<_>, Foreign>>()?;
        ordered.sort_by_key(|(item, claim)| (rank(claim), first(*item)));
        let values = &view.values;
        let mut out = Vec::new();
        for (_, claim) in ordered {
            let selected = claim
                .path
                .select_held(values, |element| format.withheld(element))
                .map_err(CardError::Path)?;
            for (path, value) in selected {
                out.extend(value_items(format, &path, value, described, display, None)?);
            }
        }
        Ok(out)
    }

    /// The elements the option discloses, each once, in claim order; a claim naming a member the
    /// transaction writes is answered by the proof instead.
    ///
    /// # Errors
    ///
    /// [`DiscloseError`]: a pointer that selects nothing, or another query's option or item.
    pub fn disclosed<'v>(
        &self,
        format: &impl ClaimsFormat,
        option: OptionIndex,
        view: &'v ClaimsView<'v>,
        provided: &[Member],
    ) -> Result<Vec<(ConcretePath<'v>, &'v Node<'v>)>, DiscloseError> {
        let values = &view.values;
        let mut out: Vec<(ConcretePath<'v>, &'v Node<'v>)> = Vec::new();
        for item in self.claims.items(option)? {
            let claim = self.claims.claim(*item)?;
            if format.written(claim, provided) {
                continue;
            }
            let selected = claim
                .path
                .select_held(values, |element| format.withheld(element))?;
            for (path, value) in selected {
                if !out.iter().any(|(seen, _)| *seen == path) {
                    out.push((path, value));
                }
            }
        }
        Ok(out)
    }
}

/// A card description text read through [`DisplayText::value`]; `None` when it holds no visible
/// character.
fn description_text(text: &str) -> Result<Option<String>, TextError> {
    let value = DisplayText::value(text)?;
    Ok(value
        .as_str()
        .chars()
        .any(DisplayText::visible)
        .then(|| value.into_string()))
}

/// Collects every [`Said`] statement from a tree of [`SaidItem`]s depth-first.
#[cfg(feature = "register")]
fn collect_said(items: Vec<SaidItem>, out: &mut Vec<Said>) {
    for item in items {
        out.push(item.label);
        out.extend(item.value);
        collect_said(item.items, out);
    }
}

/// `Statements::statements` of a claims format (feature `register`): every statement a card of
/// the credential can show under `env`, each once, as [`ClaimsQuery::draw`] says it. The card's
/// title, subtitle, and description; then the items of each value the credential holds, selected
/// alone, as a claim whose pointer selects it shows them. A literal reads by `schemas`.
///
/// # Errors
///
/// The view is no claims view, or the card refuses a statement: a text that breaks the rule of
/// display text, or a literal `schemas` read no value of. The fault names the credential.
#[cfg(feature = "register")]
pub fn statements(
    format: &impl ClaimsFormat,
    credential: &Credential<'_>,
    env: &Env,
    schemas: siros_i18n::Schemas<'_>,
) -> Result<Vec<Box<dyn siros_i18n::Message>>, Fault> {
    let view = ClaimsView::read(credential)?;
    let id = || credential.id.to_string();
    let locales = env.priority();
    let display = Display::of(&view, locales);
    let mut said: Vec<Said> = Vec::new();
    let entry = format_entry(&view.display, locales);
    let title = entry
        .and_then(|entry| entry.get("name"))
        .and_then(Node::as_str)
        .map_or(Ok(None), Display::label)
        .map_err(|cause| caused(detail!("{id}: the card's title", id = id()), cause))?;
    said.push(title.unwrap_or(Said::Wallet(WalletText::Credential)));
    let description = entry
        .and_then(|entry| entry.get("description"))
        .and_then(Node::as_str)
        .map(description_text)
        .transpose()
        .map_err(|cause| caused(detail!("{id}: the card's description", id = id()), cause))?
        .flatten();
    if let Some(value) = description {
        said.push(Said::Claim(ClaimText::Text { value }));
    }
    let issuer = view.json.get("issuer").and_then(Node::as_str);
    let named = format_entry(&view.issuer_display, locales)
        .and_then(|entry| entry.get("name"))
        .and_then(Node::as_str);
    for name in named.into_iter().chain(issuer) {
        let label = label_text(name)
            .map_err(|cause| caused(detail!("{id}: the issuer's name", id = id()), cause))?;
        if let Some(label) = label {
            said.push(Said::Claim(ClaimText::Label { label }));
        }
    }
    let mut nodes: Vec<(ConcretePath<'_>, &Node<'_>)> = Vec::new();
    held_nodes(format, Vec::new(), &view.values, &mut nodes);
    for (path, value) in nodes {
        let items = value_items(format, &path, value, &view.claims, display, None)
            .map_err(|cause| caused(detail!("{id}: a held value's label", id = id()), cause))?;
        collect_said(items, &mut said);
    }
    let mut distinct: Vec<Said> = Vec::with_capacity(said.len());
    for said in said {
        if !distinct.contains(&said) {
            distinct.push(said);
        }
    }
    let mut statements: Vec<Box<dyn siros_i18n::Message>> = Vec::with_capacity(distinct.len());
    for said in distinct {
        statements.push(match said {
            Said::Wallet(text) => Box::new(text),
            Said::Boolean(text) => Box::new(text),
            Said::Claim(text) => Box::new(text),
            Said::Literal(literal) => Box::new(
                literal
                    .read(schemas)
                    .map_err(|cause| caused(detail!("{id}: a literal", id = id()), cause))?,
            ),
        });
    }
    Ok(statements)
}

/// Each value under `value`, at `path`, with its path: every member of an object and every
/// element of an array the format holds a value for, depth first.
#[cfg(feature = "register")]
fn held_nodes<'n>(
    format: &impl ClaimsFormat,
    path: ConcretePath<'n>,
    value: &'n Node<'n>,
    out: &mut Vec<(ConcretePath<'n>, &'n Node<'n>)>,
) {
    use super::Concrete;
    let children: Vec<(Concrete<'n>, &'n Node<'n>)> = match value {
        Node::Object(object) => object
            .members()
            .iter()
            .map(|member| (Concrete::Key(member.name.clone()), &member.value))
            .collect(),
        Node::Array(items) => items
            .iter()
            .enumerate()
            .filter(|(_, item)| !format.withheld(item))
            .map(|(at, item)| (Concrete::Index(super::ArrayIndex::new(at)), item))
            .collect(),
        _ => Vec::new(),
    };
    for (step, child) in children {
        let mut at = path.clone();
        at.push(step);
        out.push((at.clone(), child));
        held_nodes(format, at, child, out);
    }
}

/// The format's rule on the Verifier's `vp_formats_supported` value: an object whose
/// `*_alg_values` members are non-empty arrays of the format's algorithm identifiers.
#[must_use]
pub fn vp_formats_refusal(
    format: &impl ClaimsFormat,
    query: &QueryId<'_>,
    supported: Option<&Node<'_>>,
) -> Option<Refusal> {
    let well_formed = |supported: &Node<'_>| {
        supported.as_object().is_some_and(|object| {
            object
                .members()
                .iter()
                .filter(|member| member.name.ends_with("_alg_values"))
                .all(|member| {
                    member.value.as_array().is_some_and(|values| {
                        !values.is_empty() && values.iter().all(|v| format.is_algorithm(v))
                    })
                })
        })
    };
    supported
        .filter(|supported| !well_formed(supported))
        .map(|_| {
            Refusal::new(QueryRule {
                format: format.id(),
                query: query.clone().into_owned(),
                rule: KitRule::VpFormats,
            })
        })
}

/// A credential with its view as a claims format reads it: a JSON object with a string `type`,
/// a `metadata` object whose `display` and `claims`, when present, are arrays, each claim an
/// object with a claims path pointer `path` and a `display` that, when present, is an array, the credential's `values`, an `issuer` that
/// is absent, null or a string, an `issuer_display`, when present, an array, `byte_strings`, when
/// present, an array of objects with a `path` array and a natural number `length`, and `dates`,
/// when present, an array of objects with a `path` array and a `date` that is a `full-date` or a
/// `tdate`. The view holds the members the kit reads apart from the others.
#[derive(Debug, Clone)]
pub struct ClaimsView<'v> {
    credential: &'v Credential<'v>,
    credential_type: String,
    json: Node<'v>,
    values: Node<'v>,
    metadata: Node<'v>,
    display: Vec<Node<'v>>,
    claims: Vec<ClaimEntry<'v>>,
    issuer_display: Vec<Node<'v>>,
    byte_strings: Vec<Located<'v, u64>>,
    dates: Vec<Located<'v, Dated>>,
}

/// An entry of the metadata's `claims`: its claims path pointer, its other members, and its
/// `display` held apart.
#[derive(Debug, Clone)]
pub(crate) struct ClaimEntry<'v> {
    pub(crate) path: ClaimPath<'v>,
    pub(crate) entry: Node<'v>,
    pub(crate) display: Vec<Node<'v>>,
}

impl<'v> ClaimEntry<'v> {
    /// The entry an element of the metadata's `claims` writes: an object with a claims path
    /// pointer `path` and a `display` that, when present, is an array.
    fn read(entry: Node<'v>) -> Option<Self> {
        let Node::Object(mut entry) = entry else {
            return None;
        };
        let path = entry.get("path").and_then(ClaimPath::parse)?;
        let display = listed(entry.take("display"))?;
        Some(Self {
            path,
            entry: Node::Object(entry),
            display,
        })
    }
}

/// The elements of an array member: none when absent; `None` for another value.
fn listed(member: Option<Node<'_>>) -> Option<Vec<Node<'_>>> {
    match member {
        None => Some(Vec::new()),
        Some(Node::Array(items)) => Some(items),
        Some(_) => None,
    }
}

/// The entries of the view's member `byte_strings` or `dates`, each read by `held`: none when
/// absent; `None` for another shape.
fn located<'v, T>(
    member: Option<Node<'v>>,
    held: impl Fn(&Node<'v>) -> Option<T>,
) -> Option<Vec<Located<'v, T>>> {
    listed(member)?
        .into_iter()
        .map(|entry| Located::read(entry, &held))
        .collect()
}

impl<'v> ClaimsView<'v> {
    /// Reads the credential's view; a view of another shape is a fault of the wallet's data. A
    /// credential display entry without a string `name` is such a shape: no registration writes
    /// one (OpenID4VCI 1.0 §12.2.4, SD-JWT VC §8).
    pub fn read(credential: &'v Credential<'v>) -> Result<Self, Fault> {
        let what = || detail!("{id}: view", id = credential.id.to_string());
        let text = std::str::from_utf8(credential.view).map_err(|e| caused(what(), e))?;
        let json = Node::parse(text).map_err(|e| caused(what(), e))?;
        Self::shaped(credential, json).ok_or_else(|| {
            fault(detail!(
                "{id}: a view without a string type, a metadata object or values, with a display entry without a string name, or with a member of another shape",
                id = credential.id.to_string()
            ))
        })
    }

    /// The view of `json`; `None` for a view of another shape.
    fn shaped(credential: &'v Credential<'v>, json: Node<'v>) -> Option<Self> {
        let Node::Object(mut object) = json else {
            return None;
        };
        let values = object.take("values")?;
        let Some(Node::Object(mut metadata)) = object.take("metadata") else {
            return None;
        };
        let display = listed(metadata.take("display"))?;
        if !display
            .iter()
            .all(|entry| entry.get("name").and_then(Node::as_str).is_some())
        {
            return None;
        }
        let claims = listed(metadata.take("claims"))?
            .into_iter()
            .map(ClaimEntry::read)
            .collect::<Option<Vec<_>>>()?;
        let issuer_display = listed(object.take(merge::ISSUER_DISPLAY))?;
        let byte_strings = located(object.take("byte_strings"), length_of)?;
        let dates = located(object.take("dates"), date_of)?;
        let credential_type = object.get("type").and_then(Node::as_str)?.to_owned();
        let issuer = object
            .get("issuer")
            .is_none_or(|issuer| matches!(issuer, Node::Null | Node::String(_)));
        issuer.then_some(Self {
            credential,
            credential_type,
            json: Node::Object(object),
            values,
            metadata: Node::Object(metadata),
            display,
            claims,
            issuer_display,
            byte_strings,
            dates,
        })
    }

    /// Reads the view's `metadata` and `issuer_display` through [`read_metadata`].
    fn read_metadata(&self, format: &impl ClaimsFormat) -> Result<(), CardError> {
        let claims = self
            .claims
            .iter()
            .flat_map(|claim| std::iter::once(&claim.entry).chain(&claim.display));
        std::iter::once(&self.metadata)
            .chain(&self.display)
            .chain(claims)
            .chain(&self.issuer_display)
            .try_for_each(|node| read_metadata(format, node))
    }

    /// The credential.
    #[must_use]
    pub fn credential(&self) -> &'v Credential<'v> {
        self.credential
    }

    /// The view's members the kit does not hold apart: `type`, `issuer` and the format's own.
    #[must_use]
    pub fn json(&self) -> &Node<'v> {
        &self.json
    }
}
