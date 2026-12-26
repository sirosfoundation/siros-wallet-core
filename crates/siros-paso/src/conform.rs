//! Core §7.4.2 step 2, a payload's conformance to its metadata, which reads each displayed
//! element by its claim's value type once ([`Conformed`]), and the claim instances a rendering
//! shows, in its rulebook's order (View §2, Generic §4, Mandate §2.1).

use std::borrow::Cow;
use std::fmt;

use rustc_hash::FxHashMap;

use crate::value::{BadValue, Breach, FormattedKind, Kinds, Parsed, ValueKind, Written, formatted};
use siros_openid4vp::claims::{ArrayIndex, ClaimPath, Concrete, ConcretePath, Step};
use siros_openid4vp::json::{Node, Object};
use siros_openid4vp::refusal::ReprItem;

use crate::entry::Payload;
use crate::labels::Directional;
use crate::metadata::{ClaimMeta, Displayed, Mandatory, Metadata, ValueType, kind_name};
use crate::outcome::{NotCompatible, Stop};
use crate::path::{Mismatch, at, claim_text, concrete_text, select, selects};
use crate::rulebook::Rulebook;
use crate::template::{Referent, Referents, Template, nulls};

/// A claim by its position in the metadata's `claims`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ClaimIndex(pub(crate) usize);

impl ClaimIndex {
    /// The position in the metadata's `claims`.
    #[must_use]
    pub const fn get(self) -> usize {
        self.0
    }
}

impl fmt::Display for ClaimIndex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// The array element each `null` of a claim's path resolved to, in path order.
#[derive(Debug, Clone, Default)]
pub(crate) struct NullIndices(Vec<usize>);

impl NullIndices {
    /// The array elements a concrete path a claim's path selects takes at each `null`.
    fn of(steps: &[Step<'_>], path: &[Concrete<'_>]) -> Self {
        Self(
            steps
                .iter()
                .zip(path)
                .filter_map(|(step, part)| match (step, part) {
                    (Step::All, Concrete::Index(index)) => Some(index.position()),
                    _ => None,
                })
                .collect(),
        )
    }

    /// The indices with the next `null` resolved to `element`.
    fn then(&self, element: usize) -> Self {
        Self(self.0.iter().copied().chain([element]).collect())
    }

    /// The elements, in path order.
    pub(crate) fn iter(&self) -> impl Iterator<Item = usize> {
        self.0.iter().copied()
    }
}

/// Whether an instance sits in the delimited section of an embedded `payment_payload`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Placement {
    /// In the transaction's own rows.
    Main,
    /// In the embedded payment's section (Generic §3.2, Mandate §2.2).
    Embedded,
}

/// One claim instance a rendering shows: the claim and how it is displayed, the payload
/// element's path, the array indices the claim path's `null`s resolved to, and where it sits.
#[derive(Debug, Clone)]
pub struct Instance<'p> {
    /// The claim.
    pub claim: ClaimIndex,
    /// How the claim is displayed.
    pub display: &'p Displayed<'p>,
    /// The element's path.
    pub path: ConcretePath<'p>,
    /// The element each `null` of the claim's path resolved to.
    pub(crate) nulls: NullIndices,
    /// Where it sits.
    pub placement: Placement,
}

/// A claim instance before its presence in the payload is read.
struct Candidate<'p> {
    claim: ClaimIndex,
    display: &'p Displayed<'p>,
    path: ConcretePath<'p>,
    nulls: NullIndices,
    placement: Placement,
}

/// A JSON value as a value of a kind reads it.
#[must_use]
pub fn written<'n>(node: &'n Node<'n>) -> Written<'n> {
    match node {
        Node::Bool(value) => Written::Boolean(*value),
        Node::String(text) => Written::Text(text),
        other => Written::Other(other),
    }
}

/// A displayed payload element read by its claim's value type (View §3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Read<'p> {
    /// No value shown: `label_only`, or a label alone by the rulebook.
    Alone,
    /// An image's URL as written.
    Image(&'p str),
    /// A value of a kind other than an image, of the kind given: a template value of an inner
    /// kind other than `mini_markdown` its interpolation as written read by the kind.
    Formatted(FormattedKind, Parsed),
    /// A `template:mini_markdown` value; `None` when the payload lacks a referenced value.
    Template(Option<Marked<'p>>),
}

/// A `template:mini_markdown` value: its template, the character its references stand as while
/// its markup is read, and each referenced value as read, in order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Marked<'p> {
    pub(crate) template: Template<'p>,
    pub(crate) slot: char,
    pub(crate) values: Vec<Parsed>,
}

/// What conformance read: each element a displayed claim selects, by the claim and the
/// element's path.
#[derive(Debug)]
pub(crate) struct Conformed<'p> {
    payload: Payload<'p>,
    kinds: Kinds<'p>,
    read: FxHashMap<ClaimIndex, FxHashMap<ConcretePath<'p>, Read<'p>>>,
}

impl<'p> Conformed<'p> {
    pub(crate) const fn payload(&self) -> Payload<'p> {
        self.payload
    }

    pub(crate) const fn kinds(&self) -> Kinds<'p> {
        self.kinds
    }

    /// What conformance read of the element at `path` that `claim` selects.
    pub(crate) fn get(&self, claim: ClaimIndex, path: &[Concrete<'p>]) -> Option<&Read<'p>> {
        self.read.get(&claim)?.get(path)
    }
}

/// A displayed element read by its value type, a value of `label_only` by what it shows: an
/// image a string, every other kind but a template parsed (View §3).
fn read<'p>(
    value_type: ValueType,
    value: &'p Node<'p>,
    kinds: Kinds<'_>,
) -> Result<Read<'p>, Stop> {
    let kind = match value_type {
        ValueType::LabelOnly => return Ok(Read::Alone),
        ValueType::Template(inner) => inner,
        ValueType::Kind(ValueKind::Image) => {
            return value.as_str().map(Read::Image).ok_or_else(|| {
                NotCompatible::ImageNotString {
                    path: ReprItem::repr(value),
                }
                .into()
            });
        }
        ValueType::Plain => FormattedKind::Text,
        ValueType::Kind(ValueKind::Formatted(kind)) => kind,
    };
    let parsed = formatted(kind, written(value), kinds)?.map_err(|bad| NotCompatible::Value {
        value_type: kind_name(ValueKind::Formatted(kind)),
        bad,
    })?;
    Ok(Read::Formatted(kind, parsed))
}

/// Core §7.4.2 step 2: every payload field is covered by a claim path, an `#integrity`
/// companion by its claim's; no payload string breaks the directional rule (Proof Metadata
/// §3.3); every mandatory claim is present; every displayed value conforms to its value type,
/// read by it, a template value once the values it references are read.
pub(crate) fn conform<'p, 'm: 'p>(
    payload: Payload<'p>,
    metadata: &Metadata<'m>,
    rulebook: &Rulebook,
    kinds: Kinds<'p>,
) -> Result<Conformed<'p>, Stop> {
    rulebook.check_payload(payload)?;
    Coverage {
        paths: metadata.claims.iter().map(|claim| &claim.path).collect(),
    }
    .walk(payload.node(), &mut Vec::new())?;
    let mut conformed = Conformed {
        payload,
        kinds,
        read: FxHashMap::default(),
    };
    let mut templates = Vec::new();
    for (k, claim) in metadata.claims.iter().enumerate() {
        let found = select(payload.node(), &claim.path)?;
        if claim.mandatory == Mandatory::Yes && found.is_empty() {
            return Err(NotCompatible::MandatoryAbsent {
                claim: claim_text(claim.path.steps()),
            }
            .into());
        }
        let Some(display) = &claim.display else {
            continue;
        };
        let mut elements = FxHashMap::default();
        for (path, value) in found {
            if rulebook.label_alone(&path, value) {
                drop(elements.insert(path, Read::Alone));
            } else if let ValueType::Template(inner) = display.value {
                templates.push((ClaimIndex(k), claim, display, inner, path, value));
            } else {
                drop(elements.insert(path, read(display.value, value, kinds)?));
            }
        }
        drop(conformed.read.insert(ClaimIndex(k), elements));
    }
    let referents: Vec<Referent<'_, 'm>> = metadata.claims.iter().map(Referent::of).collect();
    let mut read_templates = Vec::with_capacity(templates.len());
    for (index, claim, display, inner, path, value) in templates {
        let template = match own_template(display) {
            Some(template) => template.clone(),
            None => {
                let text = value
                    .as_str()
                    .ok_or_else(|| NotCompatible::TemplateNotString {
                        claim: claim_text(claim.path.steps()),
                    })?;
                let referents = Referents {
                    claims: &referents,
                    nulls: nulls(claim.path.steps()),
                };
                Template::parse(text, referents)?
            }
        };
        let nulls = NullIndices::of(claim.path.steps(), &path);
        let read = template_value(inner, template, value, &conformed, &nulls)?;
        read_templates.push((index, path, read));
    }
    for (index, path, read) in read_templates {
        drop(conformed.read.entry(index).or_default().insert(path, read));
    }
    Ok(conformed)
}

/// A scheme's value template of a displayed claim; none for PaSO's claims, whose template
/// value the payload writes.
#[cfg(feature = "scheme")]
const fn own_template<'d, 'm>(display: &'d Displayed<'m>) -> Option<&'d Template<'m>> {
    display.template.as_ref()
}

/// A scheme's value template of a displayed claim; none for PaSO's claims, whose template
/// value the payload writes.
#[cfg(not(feature = "scheme"))]
const fn own_template<'d, 'm>(_: &'d Displayed<'m>) -> Option<&'d Template<'m>> {
    None
}

/// A template value of the inner kind `inner`, the claim's payload value `value`, read for the
/// instance whose `null`s resolved to `nulls`: a `mini_markdown` one as its template and
/// referenced values, any other its interpolation as written read by the kind (View §3
/// template), an amount's numbers written with its currency's minor digits.
fn template_value<'p>(
    inner: FormattedKind,
    template: Template<'p>,
    value: &'p Node<'p>,
    reads: &Conformed<'p>,
    nulls: &NullIndices,
) -> Result<Read<'p>, Stop> {
    let Some(interpolation) = template.resolve(reads, nulls)? else {
        return Ok(Read::Template(None));
    };
    let refused = |bad: BadValue| NotCompatible::Value {
        value_type: kind_name(ValueKind::Formatted(inner)),
        bad,
    };
    if inner != FormattedKind::MiniMarkdown {
        #[cfg(feature = "scheme")]
        let written = amount(inner, &interpolation, reads.kinds)?;
        #[cfg(not(feature = "scheme"))]
        let written = interpolation.written;
        let parsed = formatted(inner, Written::Text(&written), reads.kinds)?.map_err(refused)?;
        return Ok(Read::Formatted(inner, parsed));
    }
    let slot = template.slot().ok_or_else(|| {
        refused(BadValue {
            kind: inner,
            written: written(value).named(),
            why: Breach::NoSlot,
        })
    })?;
    Ok(Read::Template(Some(Marked {
        template,
        slot,
        values: interpolation.values,
    })))
}

/// A value template's interpolation as its inner kind reads it: for an amount, the numbers it
/// inserts written with exactly the minor digits of the currency the text names last.
///
/// # Errors
///
/// [`NotCompatible::Value`] with [`Breach::NumberForm`] for a number with more significant
/// fractional digits than the currency's, and the fault of a read of the context's PaSO
/// schemas that fails.
#[cfg(feature = "scheme")]
fn amount(
    inner: FormattedKind,
    interpolation: &crate::template::Interpolation,
    kinds: Kinds<'_>,
) -> Result<String, Stop> {
    let written = &interpolation.written;
    let code = match written.rsplit_once(' ') {
        Some((_, code)) if inner == FormattedKind::CurrencyAmount && interpolation.numbers() => {
            code
        }
        _ => return Ok(written.clone()),
    };
    let Some(digits) = kinds.minor_units(code)? else {
        return Ok(written.clone());
    };
    interpolation.with_fraction(digits).ok_or_else(|| {
        NotCompatible::Value {
            value_type: kind_name(ValueKind::Formatted(inner)),
            bad: BadValue {
                kind: inner,
                written: Written::Text(written).named(),
                why: Breach::NumberForm { digits },
            },
        }
        .into()
    })
}

/// The claim paths that cover a payload.
struct Coverage<'c, 'm> {
    paths: Vec<&'c ClaimPath<'m>>,
}

impl Coverage<'_, '_> {
    /// A claim path selects the field or one of its ancestors.
    fn addressed(&self, field: &[Concrete<'_>]) -> bool {
        self.paths
            .iter()
            .any(|path| path.steps().len() <= field.len() && selects(path.steps(), field))
    }

    /// A claim path continues below the field.
    fn leads(&self, field: &[Concrete<'_>]) -> bool {
        self.paths
            .iter()
            .any(|path| path.steps().len() > field.len() && selects(path.steps(), field))
    }

    fn walk<'n>(
        &self,
        node: &'n Node<'n>,
        at: &mut Vec<Concrete<'n>>,
    ) -> Result<(), NotCompatible> {
        for (part, value) in children(node) {
            at.push(part);
            if let Some(violation) = value.as_str().and_then(Directional::find) {
                return Err(NotCompatible::PayloadDirectional {
                    path: concrete_text(at),
                    violation,
                });
            }
            let nested = matches!(value, Node::Object(_) | Node::Array(_));
            if self.addressed(at) {
                if nested {
                    strings(value, at)?;
                }
            } else if !self.companion(at) {
                if nested && self.leads(at) {
                    self.walk(value, at)?;
                } else {
                    return Err(NotCompatible::Uncovered {
                        field: concrete_text(at),
                    });
                }
            }
            drop(at.pop());
        }
        Ok(())
    }

    /// An `#integrity` member whose sibling without the suffix a claim covers.
    fn companion(&self, field: &[Concrete<'_>]) -> bool {
        let Some((Concrete::Key(key), parent)) = field.split_last() else {
            return false;
        };
        let Some(base) = key.strip_suffix("#integrity") else {
            return false;
        };
        let mut sibling = parent.to_vec();
        sibling.push(Concrete::Key(Cow::Borrowed(base)));
        self.addressed(&sibling)
    }
}

/// An object's members or an array's elements with their path parts.
fn children<'n>(node: &'n Node<'n>) -> Vec<(Concrete<'n>, &'n Node<'n>)> {
    match node {
        Node::Object(object) => object
            .members()
            .iter()
            .map(|member| {
                (
                    Concrete::Key(Cow::Borrowed(member.name.as_ref())),
                    &member.value,
                )
            })
            .collect(),
        Node::Array(items) => items
            .iter()
            .enumerate()
            .map(|(k, item)| (Concrete::Index(ArrayIndex::new(k)), item))
            .collect(),
        _ => Vec::new(),
    }
}

/// Every string below a covered field meets the directional rule.
fn strings<'n>(node: &'n Node<'n>, at: &mut Vec<Concrete<'n>>) -> Result<(), NotCompatible> {
    for (part, value) in children(node) {
        at.push(part);
        if let Some(violation) = value.as_str().and_then(Directional::find) {
            return Err(NotCompatible::PayloadDirectional {
                path: concrete_text(at),
                violation,
            });
        }
        strings(value, at)?;
        drop(at.pop());
    }
    Ok(())
}

/// A claim's path partly resolved: its `null`s before the first remaining one replaced by
/// array indices.
struct Partial<'m> {
    claim: ClaimIndex,
    display: &'m Displayed<'m>,
    steps: Vec<Step<'m>>,
    nulls: NullIndices,
}

/// The claim instances the payload holds, in the rulebook's order: claims order with View §2's
/// recursive rule for `null` paths, or the Generic rulebook's payload member order.
pub(crate) fn instances<'p>(
    rulebook: &Rulebook,
    metadata: &'p Metadata<'p>,
    payload: Payload<'p>,
) -> Result<Vec<Instance<'p>>, NotCompatible> {
    let candidates = match rulebook {
        Rulebook::Generic(_) => {
            let mut out = Vec::new();
            generic(
                &metadata.claims,
                payload.object(),
                &[],
                Placement::Main,
                &mut out,
            );
            out
        }
        _ => {
            let displayed = metadata
                .claims
                .iter()
                .enumerate()
                .filter_map(|(k, claim)| {
                    claim.display.as_ref().map(|display| Partial {
                        claim: ClaimIndex(k),
                        display,
                        steps: claim.path.steps().to_vec(),
                        nulls: NullIndices::default(),
                    })
                })
                .collect();
            let mut complete = Vec::new();
            expand(displayed, payload.node(), &mut complete)?;
            complete
                .into_iter()
                .filter_map(|partial| {
                    let path = concrete(&partial.steps)?;
                    let placement = match (rulebook, path.first()) {
                        (Rulebook::Mandate(_), Some(Concrete::Key(key)))
                            if key == "payment_payload" =>
                        {
                            Placement::Embedded
                        }
                        _ => Placement::Main,
                    };
                    Some(Candidate {
                        claim: partial.claim,
                        display: partial.display,
                        path,
                        nulls: partial.nulls,
                        placement,
                    })
                })
                .collect()
        }
    };
    let mut present = Vec::with_capacity(candidates.len());
    for candidate in candidates {
        if at(payload.node(), &candidate.path)?.is_some() {
            present.push(Instance {
                claim: candidate.claim,
                display: candidate.display,
                path: candidate.path,
                nulls: candidate.nulls,
                placement: candidate.placement,
            });
        }
    }
    Ok(present)
}

/// A fully resolved path as a concrete path; `None` when an index cannot exist.
fn concrete<'m>(steps: &[Step<'m>]) -> Option<ConcretePath<'m>> {
    steps
        .iter()
        .map(|step| match step {
            Step::Key(key) => Some(Concrete::Key(key.clone())),
            Step::Index(index) => Some(Concrete::Index(*index)),
            Step::Beyond(_) | Step::All => None,
        })
        .collect()
}

/// View §2's recursive rule: the claims without a remaining `null` in declared order, then each
/// group sharing the prefix up to its first `null`, in the order of its first claim, once per
/// element of the array there.
fn expand<'m>(
    items: Vec<Partial<'m>>,
    payload: &Node<'_>,
    out: &mut Vec<Partial<'m>>,
) -> Result<(), NotCompatible> {
    // Each group by the path to its array: the steps before the first `null`.
    let mut groups: Vec<(Vec<Step<'m>>, Vec<Partial<'m>>)> = Vec::new();
    for item in items {
        match item.steps.iter().position(|step| *step == Step::All) {
            None => out.push(item),
            Some(first) => {
                let parent: Vec<Step<'m>> = item.steps.iter().take(first).cloned().collect();
                match groups.iter_mut().find(|(known, _)| *known == parent) {
                    Some((_, members)) => members.push(item),
                    None => groups.push((parent, vec![item])),
                }
            }
        }
    }
    for (parent, members) in groups {
        // An index beyond the platform's integers names no element.
        let Some(array) = concrete(&parent) else {
            continue;
        };
        let Some(array) = at(payload, &array)? else {
            continue;
        };
        // Conformance selected every claim's path, so an array is there.
        let elements = array.as_array().ok_or_else(|| {
            let mut prefix = parent.clone();
            prefix.push(Step::All);
            Mismatch::Index {
                path: claim_text(&prefix),
            }
        })?;
        let position = parent.len();
        for element in 0..elements.len() {
            let resolved = members
                .iter()
                .map(|member| Partial {
                    claim: member.claim,
                    display: member.display,
                    steps: member
                        .steps
                        .iter()
                        .enumerate()
                        .map(|(k, step)| {
                            if k == position {
                                Step::Index(ArrayIndex::new(element))
                            } else {
                                step.clone()
                            }
                        })
                        .collect(),
                    nulls: member.nulls.then(element),
                })
                .collect();
            expand(resolved, payload, out)?;
        }
    }
    Ok(())
}

/// Generic §4: the payload's members in their order, `transaction_id` skipped, the embedded
/// `payment_payload` walked as its section (the rulebook refused one that is no object), an
/// object no claim names walked for the claims below it.
fn generic<'p>(
    claims: &'p [ClaimMeta<'p>],
    object: &'p Object<'static>,
    prefix: &[Concrete<'p>],
    placement: Placement,
    out: &mut Vec<Candidate<'p>>,
) {
    for member in object.members() {
        let mut path = prefix.to_vec();
        path.push(Concrete::Key(Cow::Borrowed(member.name.as_ref())));
        let top = |name: &str| matches!(path.as_slice(), [Concrete::Key(key)] if key == name);
        if top("transaction_id") {
            continue;
        }
        if top("payment_payload") {
            if let Node::Object(embedded) = &member.value {
                generic(claims, embedded, &path, Placement::Embedded, out);
            }
            continue;
        }
        match claims
            .iter()
            .enumerate()
            .find(|(_, claim)| claim.path.matches(&path))
        {
            Some((k, claim)) => {
                if let Some(display) = &claim.display {
                    out.push(Candidate {
                        claim: ClaimIndex(k),
                        display,
                        path,
                        nulls: NullIndices::default(),
                        placement,
                    });
                }
            }
            None => {
                if let Node::Object(inner) = &member.value {
                    generic(claims, inner, &path, placement, out);
                }
            }
        }
    }
}
