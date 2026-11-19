//! One `transaction_data` entry rendered with one type's metadata, in PaSO Core §7.4.2's order:
//! the metadata (Proof Metadata §3), payload conformance (step 2), which reads each displayed
//! value by its value type, images (step 3), templates, the locale (View §4 over the End-User's
//! priority list), then the rows and UI labels (View §2-3) within the wallet's item bound.
//!
//! A label is the metadata's text: a plain label as written, a `mini_markdown` label its text
//! ([`crate::markdown::text`]), a template label its text with each referenced value as its
//! statement shows it alone. A value, and a label of the wallet's own, resolves through the
//! wallet's context: a statement of its wording, its format writing a typed value.

use std::borrow::Cow;
use std::fmt;
use std::num::NonZeroUsize;

use siros_explain::Explain;
use siros_i18n::{Context, Message, Text, TextWriter};
use siros_openid4vp::claims::{Concrete, ConcretePath};
use siros_openid4vp::detail;
use siros_openid4vp::ids::LocaleTag;
use siros_openid4vp::json::Node;
use siros_openid4vp::plugins::Fault;
use siros_openid4vp::rows::{ClaimText, Env, Image, Row, Value, WalletText};

use crate::conform::{
    ClaimIndex, Conformed, Instance, NullIndices, Placement, Read, conform, instances,
};
use crate::entry::Payload;
use crate::image::{self, Resolution};
use crate::labels::{self, Directional, LabelLimits, LabelSlot, LabelViolation};
use crate::locale::{ArrayKey, Discarded, matched, select};
use crate::mandate;
use crate::markdown;
use crate::metadata::{DisplayArray, Displayed, LabelForm, Localized, Metadata, RESERVED, UiKey};
use crate::outcome::{Excluded, NotCompatible, Outcome, RenderedAt, Unsupported};
use crate::path::{Mismatch, at, concrete_text};
use crate::rulebook::{Family, PasoType, Rulebook, Subtype};
use crate::template::{Reads, Template, Valued, marked, shows_visible};
use crate::value::{FormattedKind, Kinds, Parsed, ValueKind};
use crate::{caused, fault};

/// The wallet's bound on a rendering's items: its rows and UI elements (View §2), at least 200.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ItemBound(usize);

/// An item bound under View §2's 200.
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

/// A row with what it shows: the claim, the payload element, and its value's kind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ViewRow {
    /// The row, a transaction overlay's.
    pub row: Row,
    /// The kind of value it shows, by its claim's value type; `None` for a label alone.
    pub kind: Option<ValueKind>,
    /// The claim.
    pub claim: ClaimIndex,
    /// The payload element's path.
    pub path: ConcretePath<'static>,
}

/// The consent's actions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Actions {
    /// The confirm action.
    pub confirm: Text,
    /// The denial action: the metadata's, else the wallet's own (Proof Metadata §3.2).
    pub deny: Text,
    /// The `security_hint`: plain text, shown exactly.
    pub hint: Option<Text>,
}

/// The rows a payment presentation's header shows: the Payment rulebook's `payee.name` and
/// `amount`, both with a text.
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
    /// The transaction title.
    pub title: Text,
    /// The rows, in the rulebook's order.
    pub rows: Vec<ViewRow>,
    /// The actions.
    pub actions: Actions,
    /// For a type that presents as a payment, the rows its header shows.
    pub payment: Option<PaymentRows>,
}

impl TransactionView {
    /// The text of the row at a position.
    fn text(&self, position: RowPosition) -> Option<&Text> {
        self.rows
            .get(position.get())
            .and_then(|row| row.row.value.as_ref())
            .and_then(Value::text)
    }

    /// The payment's merchant and amount texts.
    #[must_use]
    pub fn payment_texts(&self) -> Option<(&Text, &Text)> {
        let rows = self.payment?;
        Some((self.text(rows.merchant)?, self.text(rows.amount)?))
    }
}

/// A transaction type a profile registered: its identifier, the rulebook that renders it, and its
/// metadata in PaSO's form (Proof Metadata §3), read together by each profile's registry lookup.
#[derive(Debug, Clone, PartialEq)]
pub struct Registered<'r> {
    kind: PasoType<'r>,
    given: &'r Node<'r>,
}

impl<'r> Registered<'r> {
    /// The type and its metadata.
    #[must_use]
    pub const fn of(kind: PasoType<'r>, given: &'r Node<'r>) -> Self {
        Self { kind, given }
    }

    /// The type's metadata.
    #[must_use]
    pub const fn given(&self) -> &'r Node<'r> {
        self.given
    }
}

/// What a rendering reads.
#[derive(Clone)]
pub struct Request<'r> {
    /// The type, its rulebook and its metadata.
    pub registered: Registered<'r>,
    /// The payload, in PaSO's value forms.
    pub payload: Payload<'r>,
    /// The wallet's configuration: its priority list selects the locale (View §4).
    pub env: &'r Env,
    /// The wallet's context, which words the texts.
    pub context: &'r Context<'r>,
    /// The schemas of the context that read PaSO's values.
    pub kinds: Kinds<'r>,
    /// View §2's item bound.
    pub bound: ItemBound,
    /// The labels' maximum lengths.
    pub limits: LabelLimits,
    /// What the wallet knows of an https image.
    pub resolve: &'r dyn Fn(&str) -> Resolution<'r>,
}

/// What an instance's row shows beside its label.
enum Content<'p> {
    /// Nothing: `label_only`, or a label alone by its rulebook.
    Alone,
    /// The resolved image.
    Image(Image),
    /// The value read by a kind.
    Formatted(FormattedKind, Parsed),
    /// The value interpolated, then read by the inner kind.
    Template(FormattedKind, &'p str),
}

/// A claim instance shown, with what its row shows.
struct Shown<'p> {
    instance: Instance<'p>,
    content: Content<'p>,
}

/// Why a rendering stops: a rule keeps the entry from rendering, or the wallet fails.
enum Stop {
    Outcome(Outcome),
    Fault(Fault),
}

impl From<Outcome> for Stop {
    fn from(outcome: Outcome) -> Self {
        Self::Outcome(outcome)
    }
}

impl From<NotCompatible> for Stop {
    fn from(not: NotCompatible) -> Self {
        Self::Outcome(not.into())
    }
}

impl From<Mismatch> for Stop {
    fn from(mismatch: Mismatch) -> Self {
        Self::Outcome(NotCompatible::from(mismatch).into())
    }
}

impl From<Fault> for Stop {
    fn from(fault: Fault) -> Self {
        Self::Fault(fault)
    }
}

impl<'r> Request<'r> {
    /// The rendering of the entry.
    ///
    /// # Errors
    ///
    /// The outer [`Fault`]: the context does not word a text. The inner [`Outcome`]: what keeps
    /// the entry from rendering.
    pub fn render(&self) -> Result<Result<TransactionView, Outcome>, Fault> {
        match self.rendering() {
            Ok(view) => Ok(Ok(view)),
            Err(Stop::Outcome(outcome)) => Ok(Err(outcome)),
            Err(Stop::Fault(fault)) => Err(fault),
        }
    }

    /// The rendering, every rule in View's order.
    fn rendering(&self) -> Result<TransactionView, Stop> {
        let (metadata, rulebook) = rulebook_metadata(&self.registered, self.limits)?;
        rulebook.check_payload(self.payload)?;
        let conformed = conform(self.payload, &metadata, &rulebook, self.kinds)?;
        let reads = Reads {
            claims: &metadata.claims,
            payload: self.payload.node(),
            conformed: &conformed,
            kinds: self.kinds,
        };
        let shown = self.images(&metadata, &rulebook, &conformed)?;
        let discarded = discarded(&metadata, reads, &shown)?;
        let arrays = arrays(&metadata);
        let locale = self.locale(&arrays, &discarded)?;
        let taken = |key: ArrayKey, array: &DisplayArray<'_>| {
            matched(key, array, &locale, &discarded).map(|(position, _)| position)
        };
        let mut rows = Vec::with_capacity(shown.len());
        for shown in shown {
            let key = ArrayKey::Claim(shown.instance.claim);
            let position = taken(key, &shown.instance.display.names)
                .ok_or(NotCompatible::TemplatesExhausted)?;
            rows.push(self.row(reads, &rulebook, position, shown)?);
        }
        let ui = |key: UiKey| -> Result<Option<Text>, Stop> {
            let Some(label) = metadata.ui.iter().find(|label| label.key == key) else {
                return Ok(None);
            };
            let position = taken(ArrayKey::Ui(key), &label.entries)
                .ok_or(NotCompatible::TemplatesExhausted)?;
            let placed = Placed {
                entries: &label.entries,
                position,
                limit: self.limits.of(key.slot()),
                at: RenderedAt::Ui { key },
            };
            self.label(reads, &NullIndices::default(), placed).map(Some)
        };
        let title = ui(UiKey::TransactionTitle)?;
        let confirm = ui(UiKey::AffirmativeActionLabel)?;
        let deny = ui(UiKey::DenialActionLabel)?;
        let hint = ui(UiKey::SecurityHint)?;
        let items = rows.len() + 3 + usize::from(hint.is_some());
        if items > self.bound.get() {
            return Err(NotCompatible::TooManyItems {
                items,
                bound: self.bound,
            }
            .into());
        }
        let or_own = |label: Option<Text>, own: &dyn Message| match label {
            Some(label) => Ok(label),
            None => resolved(self.context, own),
        };
        let payment = match rulebook {
            Rulebook::Payment => payment_rows(&rows),
            _ => None,
        };
        Ok(TransactionView {
            locale,
            title: or_own(title, &rulebook.title())?,
            rows,
            actions: Actions {
                confirm: or_own(confirm, &rulebook.confirm())?,
                deny: or_own(deny, &WalletText::Deny)?,
                hint,
            },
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
        rulebook: &Rulebook<'_>,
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
                Read::Template(kind, text) => Content::Template(*kind, text),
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
    /// text, or a template label's, which is held to §3.3 for its slot (View §2) interpolated as
    /// written and to the visible character over what it shows.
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
            .ok_or(NotCompatible::TemplatesExhausted)?;
        match entry.label {
            LabelForm::Own(label) => Ok(resolved(self.context, &label)?),
            LabelForm::Plain(text) => {
                let mut out = TextWriter::new();
                out.push_str(text.as_str());
                Ok(out.finish())
            }
            LabelForm::Markdown(text) => Ok(markdown::text(text.as_str())),
            LabelForm::Template(template) => self.template_label(reads, template, nulls, placed),
        }
    }

    /// A template label's text: its `mini_markdown` text with each placeholder naming a claim
    /// the referenced value as its statement shows it alone, under the styles around it.
    fn template_label(
        &self,
        reads: Reads<'_, '_>,
        template: &str,
        nulls: &NullIndices,
        placed: Placed<'_, '_>,
    ) -> Result<Text, Stop> {
        let interpolated = Template(template).interpolate(reads, nulls)?;
        let violation = match labels::as_written(&interpolated.written, placed.limit) {
            Err(violation) => Some(violation),
            Ok(()) => (!shows_visible(template, reads.claims, &interpolated))
                .then_some(LabelViolation::Invisible),
        };
        if let Some(violation) = violation {
            return Err(NotCompatible::RenderedLabel {
                at: placed.at,
                violation,
            }
            .into());
        }
        let mut values = Vec::with_capacity(interpolated.values.len());
        for (_, value) in interpolated.values {
            values.push(resolved(self.context, value.shown().as_ref())?);
        }
        let mut values = values.into_iter();
        let lost = || {
            fault(detail!(
                "a template label's mini_markdown lost a placeholder"
            ))
        };
        let (marked, _) = marked(template, reads.claims);
        let mut out = TextWriter::new();
        markdown::write(&marked, &mut out, |out, piece| {
            for (k, part) in piece.split(RESERVED).enumerate() {
                if k > 0 {
                    out.push(&values.next().ok_or_else(lost)?);
                }
                out.push_str(part);
            }
            Ok::<(), Fault>(())
        })?;
        if values.next().is_some() {
            return Err(lost().into());
        }
        Ok(out.finish())
    }

    /// One instance's row: its label in the presentation's language, its value, its section.
    fn row(
        &self,
        reads: Reads<'_, '_>,
        rulebook: &Rulebook<'_>,
        position: usize,
        shown: Shown<'_>,
    ) -> Result<ViewRow, Stop> {
        let Shown { instance, content } = shown;
        let claim = || concrete_text(&instance.path);
        let placed = Placed {
            entries: &instance.display.names,
            position,
            limit: self.limits.of(LabelSlot::ClaimName),
            at: RenderedAt::Claim { claim: claim() },
        };
        let label = self.label(reads, &instance.nulls, placed)?;
        let (kind, value) = match content {
            Content::Alone => (None, None),
            Content::Image(image) => (Some(ValueKind::Image), Some(Value::Image(image))),
            Content::Formatted(kind, parsed) => (
                Some(ValueKind::Formatted(kind)),
                Some(Value::Text(self.shown(Valued::Alone(parsed))?)),
            ),
            Content::Template(kind, template) => {
                let valued = Template(template).value(kind, reads, &instance.nulls)?;
                (
                    Some(ValueKind::Formatted(kind)),
                    Some(Value::Text(self.shown(valued)?)),
                )
            }
        };
        if let Some(violation) = value
            .as_ref()
            .and_then(Value::text)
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
            Placement::Embedded => rulebook
                .section()
                .map(|section| resolved(self.context, &section))
                .transpose()?,
        };
        Ok(ViewRow {
            row: Row {
                label,
                value,
                section,
            },
            kind,
            claim: instance.claim,
            path: owned(&instance.path),
        })
    }

    /// A value's text: a value alone as its statement shows it; a template value's text joined
    /// with each typed value as its statement shows it, shown as a text.
    fn shown(&self, valued: Valued) -> Result<Text, Fault> {
        match valued {
            Valued::Alone(value) => resolved(self.context, value.shown().as_ref()),
            Valued::Joined(joined) => {
                let value = joined
                    .text(|typed| {
                        resolved(self.context, typed.shown().as_ref()).map(|text| text.to_string())
                    })?
                    .ok_or_else(|| {
                        fault(detail!("a template value's mini_markdown lost a value"))
                    })?;
                resolved(self.context, &ClaimText::Text { value })
            }
        }
    }
}

/// The display entries templates whose claim is absent discard: a claim's template label
/// incomplete for one of its instances, every label of a claim whose template value is
/// incomplete for one, a template UI label incomplete.
fn discarded(
    metadata: &Metadata<'_>,
    reads: Reads<'_, '_>,
    shown: &[Shown<'_>],
) -> Result<Discarded, NotCompatible> {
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
            let LabelForm::Template(text) = entry.label else {
                continue;
            };
            for shown in instances {
                if !Template(text).complete(reads, &shown.instance.nulls)? {
                    discarded.discard(key, position);
                    break;
                }
            }
        }
        for shown in instances {
            if let Content::Template(_, text) = shown.content
                && !Template(text).complete(reads, &shown.instance.nulls)?
            {
                for position in 0..display.names.entries().len() {
                    discarded.discard(key, position);
                }
            }
        }
    }
    for label in &metadata.ui {
        for (position, entry) in label.entries.entries().iter().enumerate() {
            if let LabelForm::Template(text) = entry.label
                && !Template(text).complete(reads, &NullIndices::default())?
            {
                discarded.discard(ArrayKey::Ui(label.key), position);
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

/// The metadata a type renders with and its rulebook: the Mandate rulebook's own metadata with
/// the given metadata's `security_hint`, else the given metadata; the Generic subtype read once
/// the metadata parsed (Generic §1).
pub(crate) fn rulebook_metadata<'m>(
    registered: &'m Registered<'m>,
    limits: LabelLimits,
) -> Result<(Metadata<'m>, Rulebook<'m>), Outcome> {
    let kind = &registered.kind;
    let given = registered.given;
    if *given == Node::Null {
        return Err(Unsupported::NoEntry {
            kind: kind.to_owned_type(),
        }
        .into());
    }
    Ok(match kind.family() {
        Family::Mandate => {
            let subtype = Subtype::mandate(kind)?;
            (
                mandate::metadata(given, limits)?,
                Rulebook::Mandate(subtype),
            )
        }
        Family::View => (Metadata::parse(given, limits)?, Rulebook::View),
        Family::Payment => (Metadata::parse(given, limits)?, Rulebook::Payment),
        Family::Generic => {
            let metadata = Metadata::parse(given, limits)?;
            (metadata, Rulebook::Generic(Subtype::generic(kind)?))
        }
    })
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
    path.iter()
        .map(|part| match part {
            Concrete::Key(key) => Concrete::Key(Cow::Owned(key.to_string())),
            Concrete::Index(index) => Concrete::Index(*index),
        })
        .collect()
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
                .map(|label| (ArrayKey::Ui(label.key), &label.entries)),
        )
        .collect()
}

/// The Payment rulebook's header rows: the last rows at `payee.name` and `amount`, when both
/// show a text.
fn payment_rows(rows: &[ViewRow]) -> Option<PaymentRows> {
    let at_path = |keys: &[&str]| {
        rows.iter().rposition(|row| {
            row.path.len() == keys.len()
                && row
                    .path
                    .iter()
                    .zip(keys)
                    .all(|(part, key)| matches!(part, Concrete::Key(name) if name == key))
        })
    };
    let texted = |position: usize| {
        rows.get(position)
            .is_some_and(|row| matches!(row.row.value, Some(Value::Text(_))))
    };
    let merchant = at_path(&["payee", "name"])?;
    let amount = at_path(&["amount"])?;
    (texted(merchant) && texted(amount)).then_some(PaymentRows {
        merchant: RowPosition(merchant),
        amount: RowPosition(amount),
    })
}
