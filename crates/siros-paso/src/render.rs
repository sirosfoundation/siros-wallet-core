//! One `transaction_data` entry rendered with one type's metadata, in PaSO Core §7.4.2's order:
//! the metadata (Proof Metadata §3), payload conformance (step 2), which reads each displayed
//! value by its value type, images (step 3), templates, the locale (View §4 over the End-User's
//! priority list), then the rows and UI labels (View §2-3) within the wallet's item bound (View §2).
//!
//! A label is the metadata's text: a plain label as written, a `mini_markdown` label its text
//! ([`crate::markdown::text`]), a template label its text with each referenced value as it shows
//! alone. A value, and a label of the wallet's own, resolves through the wallet's context: a
//! statement of its wording, its format writing a typed value; a `mini_markdown` value is its
//! text, a `template:mini_markdown` value its text with each referenced value as it shows alone.

use std::borrow::Cow;
use std::fmt;
use std::num::NonZeroUsize;

use siros_explain::Explain;
use siros_i18n::{Context, Message, Text, TextWriter};
use siros_openid4vp::claims::{Concrete, ConcretePath};
use siros_openid4vp::consent::{HeaderItem, PaymentHeader, UiLabels};
use siros_openid4vp::detail;
use siros_openid4vp::ids::LocaleTag;
use siros_openid4vp::json::Node;
use siros_openid4vp::plugins::Fault;
use siros_openid4vp::rows::{DisplayItem, DisplayValue, Env, Image, WalletText};

use crate::conform::{
    ClaimIndex, Conformed, Instance, Marked, NullIndices, Placement, Read, conform, instances,
};
use crate::entry::Payload;
use crate::image::{self, Resolution};
use crate::labels::{self, Directional, LabelLimits, LabelSlot};
use crate::locale::{ArrayKey, Discarded, matched, select};
use crate::mandate;
use crate::markdown;
use crate::metadata::{DisplayArray, Displayed, LabelForm, Localized, Metadata, RESERVED};
use crate::outcome::{Excluded, NotCompatible, Outcome, RenderedAt, Stop, Unsupported};
use crate::path::{at, concrete_text};
use crate::rulebook::{Family, GenericSubtype, MandateSubtype, PasoType, PaymentClaims, Rulebook};
use crate::template::{Reads, Template};
use crate::value::{FormattedKind, Kinds, Parsed, Shown as ValueShown, ValueKind};
use crate::{caused, fault};

/// The wallet's bound on a rendering's items, at least 200 (View §2). It counts the claim
/// instances after array wildcard expansion and the UI elements (Proof Metadata §3.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ItemBound(usize);

/// An item bound under View §2's least bound, 200.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error, Explain)]
#[error("View §2 bound {bound} under 200")]
#[explain(id = "bound_too_low")]
pub struct BoundTooLow {
    /// The bound given.
    bound: usize,
}

impl ItemBound {
    /// View §2's least bound.
    pub const LEAST: Self = Self(200);

    /// The bound, when at least 200.
    pub const fn new(bound: usize) -> Result<Self, BoundTooLow> {
        if bound < 200 {
            Err(BoundTooLow { bound })
        } else {
            Ok(Self(bound))
        }
    }

    /// The bound.
    #[must_use]
    pub const fn get(self) -> usize {
        self.0
    }
}

impl fmt::Display for ItemBound {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// A row with what it shows: the item, its section, its value's kind, and its claim. The item's
/// id is the payload element's path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ViewRow {
    /// The item.
    pub item: DisplayItem,
    /// The heading of the delimited section the row sits in (Generic §3.2, Mandate §2.2).
    pub section: Option<Text>,
    /// The kind of value it shows, by its claim's value type; `None` for a label alone.
    pub kind: Option<ValueKind>,
    /// The claim.
    pub claim: ClaimIndex,
}

/// The rows a payment presentation's header shows: its counterparty's and its amount's, both with
/// a text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PaymentRows {
    merchant: RowPosition,
    amount: RowPosition,
}

/// A row's position among a rendering's rows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RowPosition(usize);

impl RowPosition {
    /// The position.
    #[must_use]
    pub const fn get(self) -> usize {
        self.0
    }
}

impl PaymentRows {
    /// The merchant's row's position among the rows.
    #[must_use]
    pub const fn merchant(self) -> RowPosition {
        self.merchant
    }

    /// The amount's row's position among the rows.
    #[must_use]
    pub const fn amount(self) -> RowPosition {
        self.amount
    }
}

/// An entry rendered for a credential.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransactionView {
    /// The locale View §4 selected, which the response reports (Core §7.2).
    pub locale: LocaleTag,
    /// Open map of UI labels strictly from this transaction: every rendered metadata `ui_labels`
    /// entry, plus the rulebook's `transaction_title` and `affirmative_action_label` when absent
    /// from metadata. `denial_action_label` is present only when supplied by the metadata
    /// (otherwise the wallet uses its own root default).
    pub ui_labels: UiLabels,
    /// The flat rendered claim rows, in the rulebook's order.
    pub rows: Vec<ViewRow>,
    /// For a type that presents as a payment, the rows its header shows.
    pub payment: Option<PaymentRows>,
}

impl TransactionView {
    /// The text of the row at a position.
    fn text(&self, position: RowPosition) -> Option<&Text> {
        self.rows
            .get(position.get())
            .and_then(|row| row.item.text())
    }

    /// The rows' items in their order. Each run of rows in a section becomes one group (Generic
    /// §3.2, Mandate §2.2).
    #[must_use]
    pub fn items(&self) -> Vec<DisplayItem> {
        grouped(&self.rows)
    }

    /// The payment's merchant and amount texts.
    #[must_use]
    pub fn payment_texts(&self) -> Option<(&Text, &Text)> {
        let rows = self.payment?;
        Some((self.text(rows.merchant)?, self.text(rows.amount)?))
    }
}

/// The items of `rows` in their order. Each run of rows in a section becomes one group: its
/// heading the section's, its id the embedded `payment_payload`'s path (Generic §3.2, Mandate
/// §2.2).
fn grouped(rows: &[ViewRow]) -> Vec<DisplayItem> {
    rows.chunk_by(|a, b| a.section == b.section)
        .flat_map(|run| {
            let items = run.iter().map(|row| row.item.clone()).collect();
            match run.first().and_then(|row| row.section.clone()) {
                Some(heading) => vec![DisplayItem::group(
                    vec![Concrete::Key(Cow::Borrowed("payment_payload"))],
                    heading,
                    items,
                )],
                None => items,
            }
        })
        .collect()
}

/// A transaction's items and payment header from a rendering's rows. The header holds the items
/// of the rows `payment` picked. The other rows' items follow in their order, grouped as
/// [`grouped`] groups them.
///
/// # Errors
///
/// A row `payment` picks that `rows` lacks or that shows no text.
pub(crate) fn laid_out(
    rows: Vec<ViewRow>,
    payment: Option<PaymentRows>,
) -> Result<(Vec<DisplayItem>, Option<PaymentHeader>), Fault> {
    let Some(picked) = payment else {
        return Ok((grouped(&rows), None));
    };
    let (mut merchant, mut amount) = (None, None);
    let mut rest = Vec::with_capacity(rows.len());
    for (position, row) in rows.into_iter().enumerate() {
        if position == picked.merchant.get() {
            merchant = Some(row.item);
        } else if position == picked.amount.get() {
            amount = Some(row.item);
        } else {
            rest.push(row);
        }
    }
    let header = |item: Option<DisplayItem>| {
        let item = item.ok_or_else(|| fault(detail!("a payment row the rendering lacks")))?;
        HeaderItem::of(item).map_err(|e| caused(detail!("a payment row"), e))
    };
    let header = PaymentHeader {
        counterparty: header(merchant)?,
        amount: header(amount)?,
    };
    Ok((grouped(&rest), Some(header)))
}

/// A transaction type's metadata parsed for rendering (Proof Metadata §3), with the rulebook that
/// renders the type and the labels' maximum lengths, which every label it renders meets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Typed<'m> {
    metadata: Metadata<'m>,
    rulebook: Rulebook,
    limits: LabelLimits,
}

impl<'m> Typed<'m> {
    /// `given`, a type's metadata in PaSO's form, parsed for `kind`: the Mandate rulebook's own
    /// metadata with the given metadata's `security_hint`, else the given metadata; the Generic
    /// subtype read once the metadata parsed (Generic §1). Each label meets `limits`.
    ///
    /// # Errors
    ///
    /// [`Outcome`]: the rule of Proof Metadata §3, View §3 or the rulebook the metadata breaks.
    pub(crate) fn parse(
        kind: &PasoType<'m>,
        given: &'m Node<'m>,
        limits: LabelLimits,
    ) -> Result<Self, Outcome> {
        Self::read(kind, given, limits, Metadata::parse)
    }

    /// A scheme's type: [`Typed::parse`], its claims' value templates read
    /// ([`Metadata::scheme`]).
    ///
    /// # Errors
    ///
    /// As [`Typed::parse`].
    #[cfg(feature = "scheme")]
    pub(crate) fn scheme(
        kind: &PasoType<'m>,
        given: &'m Node<'m>,
        limits: LabelLimits,
    ) -> Result<Self, Outcome> {
        Self::read(kind, given, limits, Metadata::scheme)
    }

    fn read(
        kind: &PasoType<'m>,
        given: &'m Node<'m>,
        limits: LabelLimits,
        metadata: fn(&'m Node<'m>, LabelLimits) -> Result<Metadata<'m>, Outcome>,
    ) -> Result<Self, Outcome> {
        if *given == Node::Null {
            return Err(Unsupported::NoEntry {
                kind: kind.to_owned_type(),
            }
            .into());
        }
        let (metadata, rulebook) = match kind.family() {
            Family::Mandate => {
                let subtype = MandateSubtype::of(kind)?;
                (
                    mandate::metadata(given, limits)?,
                    Rulebook::Mandate(subtype),
                )
            }
            Family::View => (metadata(given, limits)?, Rulebook::View),
            Family::Payment(claims) => (metadata(given, limits)?, Rulebook::Payment(claims)),
            Family::Generic => {
                let metadata = metadata(given, limits)?;
                (metadata, Rulebook::Generic(GenericSubtype::of(kind)?))
            }
        };
        Ok(Self {
            metadata,
            rulebook,
            limits,
        })
    }

    /// The metadata.
    #[must_use]
    pub const fn metadata(&self) -> &Metadata<'m> {
        &self.metadata
    }
}

/// What a rendering reads.
#[derive(Clone)]
pub(crate) struct Request<'r> {
    /// The type's metadata, its rulebook and its labels' limits.
    pub(crate) typed: &'r Typed<'r>,
    /// The payload, in PaSO's value forms.
    pub(crate) payload: Payload<'r>,
    /// The wallet's configuration: its priority list selects the locale (View §4).
    pub(crate) env: &'r Env,
    /// The wallet's context, which words the texts.
    pub(crate) context: &'r Context<'r>,
    /// The schemas of the context that read PaSO's values.
    pub(crate) kinds: Kinds<'r>,
    /// The wallet's item bound (View §2).
    pub(crate) bound: ItemBound,
    /// What the wallet knows of an https image.
    pub(crate) resolve: &'r dyn Fn(&str) -> Resolution<'r>,
}

/// What an instance's row shows beside its label.
enum Content<'p> {
    /// Nothing: `label_only`, or a label alone by its rulebook.
    Alone,
    /// The resolved image.
    Image(Image),
    /// The value read by a kind.
    Formatted(FormattedKind, Parsed),
    /// A `template:mini_markdown` value; `None` when the payload lacks a referenced value, which
    /// discards every label of the claim.
    Template(Option<Marked<'p>>),
}

/// A claim instance shown, with what its row shows.
struct Shown<'p> {
    instance: Instance<'p>,
    content: Content<'p>,
}

impl<'r> Request<'r> {
    /// The rendering of the entry.
    ///
    /// # Errors
    ///
    /// The outer [`Fault`]: the context does not word a text. The inner [`Outcome`]: what keeps
    /// the entry from rendering.
    pub(crate) fn render(&self) -> Result<Result<TransactionView, Outcome>, Fault> {
        match self.rendering() {
            Ok(view) => Ok(Ok(view)),
            Err(Stop::Outcome(outcome)) => Ok(Err(outcome)),
            Err(Stop::Fault(fault)) => Err(fault),
        }
    }

    /// The rendering, every rule in View's order.
    fn rendering(&self) -> Result<TransactionView, Stop> {
        let Typed {
            metadata, rulebook, ..
        } = self.typed;
        rulebook.check_payload(self.payload)?;
        let conformed = conform(self.payload, metadata, rulebook, self.kinds)?;
        let reads = Reads {
            payload: self.payload.node(),
            conformed: &conformed,
            kinds: self.kinds,
        };
        let shown = self.images(metadata, rulebook, &conformed)?;
        let discarded = discarded(metadata, reads, &shown)?;
        let arrays = arrays(metadata);
        let locale = self.locale(&arrays, &discarded)?;
        let taken = |key: ArrayKey, array: &DisplayArray<'_>| {
            matched(key, array, &locale, &discarded)
                .map(|(position, _)| position)
                .ok_or_else(|| fault(detail!("an array the selected locale does not match")))
        };
        let mut rows = Vec::with_capacity(shown.len());
        for shown in shown {
            let key = ArrayKey::Claim(shown.instance.claim);
            let position = taken(key, &shown.instance.display.names)?;
            rows.push(self.row(reads, rulebook, position, shown)?);
        }
        let mut given: Vec<(String, Text)> = Vec::with_capacity(metadata.ui.len());
        for (idx, label) in metadata.ui.iter().enumerate() {
            let position = taken(ArrayKey::Ui(idx), &label.entries)?;
            let placed = Placed {
                entries: &label.entries,
                position,
                limit: self.typed.limits.of(label.key.slot()),
                at: RenderedAt::Ui {
                    key: label.key.clone(),
                },
            };
            let text = self.label(reads, &NullIndices::default(), placed)?;
            given.push((label.key.name().to_owned(), text));
        }
        let extra_ui = given
            .iter()
            .filter(|(key, _)| {
                !matches!(
                    key.as_str(),
                    UiLabels::TRANSACTION_TITLE
                        | UiLabels::AFFIRMATIVE_ACTION_LABEL
                        | UiLabels::DENIAL_ACTION_LABEL
                )
            })
            .count();
        let item_count = rows.len() + 3 + extra_ui;
        if item_count > self.bound.get() {
            return Err(NotCompatible::TooManyItems {
                items: item_count,
                bound: self.bound,
            }
            .into());
        }
        let take = |key: &str| {
            given
                .iter()
                .find(|(known, _)| known == key)
                .map(|(_, text)| text.clone())
        };
        let title = match take(UiLabels::TRANSACTION_TITLE) {
            Some(title) => title,
            None => resolved(self.context, &rulebook.title())?,
        };
        let confirm = match take(UiLabels::AFFIRMATIVE_ACTION_LABEL) {
            Some(confirm) => confirm,
            None => resolved(self.context, &rulebook.confirm())?,
        };
        let deny = match take(UiLabels::DENIAL_ACTION_LABEL) {
            Some(deny) => deny,
            None => resolved(self.context, &WalletText::Deny)?,
        };
        let mut ui_labels = UiLabels::of(title, confirm, deny);
        for (key, text) in given {
            ui_labels.insert(key, text);
        }
        let payment = match rulebook {
            Rulebook::Payment(claims) => payment_rows(&rows, *claims),
            _ => None,
        };
        Ok(TransactionView {
            locale,
            ui_labels,
            rows,
            payment,
        })
    }

    /// View §4's locale over the End-User's priority list as given: the credential excluded
    /// when no tag matches every array; not compatible when only the entries absent claims
    /// discard (View §3 template) stop every tag.
    fn locale(
        &self,
        arrays: &[(ArrayKey, &DisplayArray<'_>)],
        discarded: &Discarded,
    ) -> Result<LocaleTag, Outcome> {
        let priority = self.env.priority();
        if select(arrays, priority, &Discarded::default()).is_none() {
            return Err(Excluded {
                locales: priority.to_vec(),
            }
            .into());
        }
        select(arrays, priority, discarded).ok_or_else(|| NotCompatible::TemplatesExhausted.into())
    }

    /// Core §7.4.2 step 3: the instances in order, each with what conformance read of it, each
    /// image resolved; one that fails makes the entry not compatible.
    fn images<'p>(
        &self,
        metadata: &'p Metadata<'p>,
        rulebook: &Rulebook,
        conformed: &Conformed<'p>,
    ) -> Result<Vec<Shown<'p>>, Stop>
    where
        'r: 'p,
    {
        let mut out = Vec::new();
        for instance in instances(rulebook, metadata, self.payload)? {
            let read = conformed
                .get(instance.claim, &instance.path)
                .ok_or_else(|| fault(detail!("an instance conformance did not read")))?;
            let content = match read {
                Read::Alone => Content::Alone,
                Read::Formatted(kind, parsed) => Content::Formatted(*kind, parsed.clone()),
                Read::Template(marked) => Content::Template(marked.clone()),
                Read::Image(url) => {
                    let sibling = match integrity_sibling(&instance.path) {
                        Some(path) => at(self.payload.node(), &path)?,
                        None => None,
                    };
                    Content::Image(image::resolve(url, sibling, self.resolve)?)
                }
            };
            out.push(Shown { instance, content });
        }
        Ok(out)
    }

    /// A label's text: the wallet's own, the metadata's as written, a `mini_markdown` label's
    /// text, or a template label's, which is held to §3.3 for its slot and to the visible
    /// character over what it shows (View §2).
    fn label(
        &self,
        reads: Reads<'_, '_>,
        nulls: &NullIndices,
        placed: Placed<'_, '_>,
    ) -> Result<Text, Stop> {
        let entry: &Localized<'_> = placed
            .entries
            .entries()
            .get(placed.position)
            .ok_or_else(|| fault(detail!("a matched position its array lacks")))?;
        match &entry.label {
            LabelForm::Own(label) => Ok(resolved(self.context, label)?),
            LabelForm::Plain(text) => {
                let mut out = TextWriter::new();
                out.push_str(text.as_str());
                Ok(out.finish())
            }
            LabelForm::Markdown(text) => Ok(markdown::text(text.as_str())),
            LabelForm::Template(template) => {
                let interpolation = template.resolve(reads, nulls)?.ok_or_else(|| {
                    fault(detail!("a template label the locale took lacks a value"))
                })?;
                let text = self.interpolated(template, RESERVED, interpolation.values)?;
                if let Err(violation) = labels::rendered(&text.to_string(), placed.limit) {
                    return Err(NotCompatible::RenderedLabel {
                        at: placed.at,
                        violation,
                    }
                    .into());
                }
                Ok(text)
            }
        }
    }

    /// A template's `mini_markdown` text with each reference, standing as `slot` while the markup
    /// is read, the referenced value as it shows alone, under the styles around it.
    fn interpolated(
        &self,
        template: &Template<'_>,
        slot: char,
        values: Vec<Parsed>,
    ) -> Result<Text, Fault> {
        let mut texts = Vec::with_capacity(values.len());
        for value in values {
            texts.push(self.value_text(value)?);
        }
        let mut texts = texts.into_iter();
        let lost = || fault(detail!("a template's mini_markdown lost a reference"));
        let mut out = TextWriter::new();
        markdown::write(&template.marked(slot), &mut out, |out, piece| {
            for (k, part) in piece.split(slot).enumerate() {
                if k > 0 {
                    out.push(&texts.next().ok_or_else(lost)?);
                }
                out.push_str(part);
            }
            Ok::<(), Fault>(())
        })?;
        if texts.next().is_some() {
            return Err(lost());
        }
        Ok(out.finish())
    }

    /// A value's text as it shows alone: its statement's in the wallet's context, or a
    /// `mini_markdown` text's.
    fn value_text(&self, value: Parsed) -> Result<Text, Fault> {
        match value.shown() {
            ValueShown::Statement(statement) => resolved(self.context, statement.as_ref()),
            ValueShown::Text(text) => Ok(text),
        }
    }

    /// One instance's row: its label in the presentation's language, its typed value, and its
    /// machine literal.
    fn row(
        &self,
        reads: Reads<'_, '_>,
        rulebook: &Rulebook,
        position: usize,
        shown: Shown<'_>,
    ) -> Result<ViewRow, Stop> {
        let Shown { instance, content } = shown;
        let claim = || concrete_text(&instance.path);
        let placed = Placed {
            entries: &instance.display.names,
            position,
            limit: self.typed.limits.of(LabelSlot::ClaimName),
            at: RenderedAt::Claim { claim: claim() },
        };
        let label = self.label(reads, &instance.nulls, placed)?;
        let (kind, value, value_type, raw) = match content {
            Content::Alone => (None, None, Some("label_only"), None),
            Content::Image(image) => (
                Some(ValueKind::Image),
                Some(DisplayValue::Image(image)),
                Some("image"),
                None,
            ),
            Content::Formatted(kind, parsed) => {
                let raw = parsed.raw(kind);
                let value_type = kind.wire_name();
                (
                    Some(ValueKind::Formatted(kind)),
                    Some(DisplayValue::Text(self.value_text(parsed)?)),
                    value_type,
                    raw,
                )
            }
            Content::Template(Some(marked)) => (
                Some(ValueKind::Formatted(FormattedKind::MiniMarkdown)),
                Some(DisplayValue::Text(self.interpolated(
                    &marked.template,
                    marked.slot,
                    marked.values,
                )?)),
                Some("mini_markdown"),
                None,
            ),
            Content::Template(None) => {
                return Err(
                    fault(detail!("a template value the locale took lacks a value")).into(),
                );
            }
        };
        if let Some(violation) = value
            .as_ref()
            .and_then(DisplayValue::text)
            .and_then(|text| Directional::find(&text.to_string()))
        {
            return Err(NotCompatible::FormattedDirectional {
                claim: claim(),
                violation,
            }
            .into());
        }
        let section = match instance.placement {
            Placement::Main => None,
            Placement::Embedded => {
                let section = rulebook.section().ok_or_else(|| {
                    fault(detail!(
                        "an embedded row under a rulebook without a section"
                    ))
                })?;
                Some(resolved(self.context, &section)?)
            }
        };
        Ok(ViewRow {
            item: DisplayItem {
                id: owned(&instance.path),
                label,
                value,
                value_type,
                raw,
                items: Vec::new(),
            },
            section,
            kind,
            claim: instance.claim,
        })
    }
}

/// The display entries templates whose claim is absent discard: a claim's template label
/// incomplete for one of its instances, every label of a claim whose template value is
/// incomplete for one, a template UI label incomplete.
fn discarded(
    metadata: &Metadata<'_>,
    reads: Reads<'_, '_>,
    shown: &[Shown<'_>],
) -> Result<Discarded, Stop> {
    let mut uses: Vec<(ClaimIndex, &Displayed<'_>, Vec<&Shown<'_>>)> = Vec::new();
    for shown in shown {
        let claim = shown.instance.claim;
        match uses.iter_mut().find(|(known, ..)| *known == claim) {
            Some((.., instances)) => instances.push(shown),
            None => uses.push((claim, shown.instance.display, vec![shown])),
        }
    }
    let mut discarded = Discarded::default();
    for (claim, display, instances) in &uses {
        let key = ArrayKey::Claim(*claim);
        for (position, entry) in display.names.entries().iter().enumerate() {
            let LabelForm::Template(template) = &entry.label else {
                continue;
            };
            for shown in instances {
                if template.resolve(reads, &shown.instance.nulls)?.is_none() {
                    discarded.discard(key, position);
                }
            }
        }
        if instances
            .iter()
            .any(|shown| matches!(shown.content, Content::Template(None)))
        {
            for position in 0..display.names.entries().len() {
                discarded.discard(key, position);
            }
        }
    }
    for (idx, label) in metadata.ui.iter().enumerate() {
        for (position, entry) in label.entries.entries().iter().enumerate() {
            if let LabelForm::Template(template) = &entry.label
                && template.resolve(reads, &NullIndices::default())?.is_none()
            {
                discarded.discard(ArrayKey::Ui(idx), position);
            }
        }
    }
    Ok(discarded)
}

/// The text the context words for a message.
fn resolved(context: &Context, message: &dyn Message) -> Result<Text, Fault> {
    context
        .resolve(message)
        .map_err(|e| caused(detail!("the text of {id}", id = message.id().to_owned()), e))
}

/// Where a label shows: its array, the position of the entry the language takes, its limit, and
/// how a refusal names it.
#[derive(Debug, Clone)]
struct Placed<'a, 'm> {
    entries: &'a DisplayArray<'m>,
    position: usize,
    limit: NonZeroUsize,
    at: RenderedAt,
}

/// The path of an element's `#integrity` sibling: its member name suffixed.
pub(crate) fn integrity_sibling(path: &[Concrete<'_>]) -> Option<ConcretePath<'static>> {
    let (Concrete::Key(key), parent) = path.split_last()? else {
        return None;
    };
    let mut sibling = owned(parent);
    sibling.push(Concrete::Key(Cow::Owned(format!("{key}#integrity"))));
    Some(sibling)
}

/// A concrete path owning its member names.
fn owned(path: &[Concrete<'_>]) -> ConcretePath<'static> {
    path.iter().map(Concrete::owned).collect()
}

/// Every display array: the displayed claims' in claims order, then the UI labels'.
pub(crate) fn arrays<'a, 'm>(metadata: &'a Metadata<'m>) -> Vec<(ArrayKey, &'a DisplayArray<'m>)> {
    metadata
        .claims
        .iter()
        .enumerate()
        .filter_map(|(k, claim)| {
            claim
                .display
                .as_ref()
                .map(|display| (ArrayKey::Claim(ClaimIndex(k)), &display.names))
        })
        .chain(
            metadata
                .ui
                .iter()
                .enumerate()
                .map(|(idx, label)| (ArrayKey::Ui(idx), &label.entries)),
        )
        .collect()
}

/// A payment's header rows: the rows at its counterparty and amount claims, when both show a text.
/// Each claim shows in one row at most: its path holds no wildcard, and no two claims share a path
/// ([`Unsupported::PathTwice`], Proof Metadata §3.3).
fn payment_rows(rows: &[ViewRow], claims: PaymentClaims) -> Option<PaymentRows> {
    let at_path = |keys: &[&str]| {
        rows.iter().position(|row| {
            row.item.id.len() == keys.len()
                && row
                    .item
                    .id
                    .iter()
                    .zip(keys)
                    .all(|(part, key)| matches!(part, Concrete::Key(name) if name == key))
        })
    };
    let texted = |position: usize| {
        rows.get(position)
            .is_some_and(|row| matches!(row.item.value, Some(DisplayValue::Text(_))))
    };
    let merchant = at_path(claims.counterparty)?;
    let amount = at_path(claims.amount)?;
    (texted(merchant) && texted(amount)).then_some(PaymentRows {
        merchant: RowPosition(merchant),
        amount: RowPosition(amount),
    })
}
