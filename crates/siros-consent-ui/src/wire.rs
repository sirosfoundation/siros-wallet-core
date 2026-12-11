//! The JSON wire form of the consent screens. The crate's README gives its schema.

use std::cell::Cell;

use base64::display::Base64Display;
use base64::engine::general_purpose::STANDARD;
use serde::ser::{Error as _, SerializeMap as _};
use serde::{Serialize, Serializer};
use siros_explain::Explain;
use siros_i18n::Text;
use siros_openid4vp::claims::Concrete;
use siros_openid4vp::consent::{
    CardVisual, ConsentPlan, ConsentPlans, ConsentSlot, CredentialOption, HeaderItem,
    PaymentHeader, TransactionBlock, UiLabels,
};
use siros_openid4vp::rows::{
    CardImage, Colour, DisplayItem, DisplayValue, HttpsUrl, Icon, Image, ImageSource, RawValue,
    RemoteImage,
};
use siros_openid4vp::sri;

use crate::model::{WalletConsent, WalletConsents};
use crate::verifier::VerifierBlock;

/// Why the screen has no JSON.
#[derive(Debug, thiserror::Error, Explain)]
pub enum WireError {
    /// The host holds no bytes of an https image that the matcher fetched and verified.
    #[error("the host holds no fetched bytes of the image {url}")]
    #[explain(id = "wire.unfetched")]
    Unfetched {
        /// The image's URL in ASCII.
        url: String,
    },
    /// The host's bytes of an https image do not match the integrity metadata that the matcher
    /// verified them against (PaSO View §3).
    #[error("the host's bytes of the image {url} do not match its #integrity")]
    #[explain(id = "wire.integrity")]
    Integrity {
        /// The image's URL in ASCII.
        url: String,
    },
    /// serde_json refused a value of the screen.
    #[error("wallet consent JSON serialization failed: {0}")]
    #[explain(id = "wire.json")]
    Json(#[from] serde_json::Error),
}

impl WalletConsent<'_> {
    /// The screen as compact JSON: `{ "verifier", "ui_labels", "slots" }`. `fetched` gives the
    /// host's bytes of an https image by its URL.
    ///
    /// # Errors
    ///
    /// - [`WireError::Unfetched`] and [`WireError::Integrity`]: `fetched` gives no bytes, or other
    ///   bytes, for an image that the matcher fetched and verified.
    /// - [`WireError::Json`]: serde_json refuses a value.
    pub fn to_json<'b>(
        &self,
        fetched: &dyn Fn(&HttpsUrl) -> Option<&'b [u8]>,
    ) -> Result<String, WireError> {
        let host = Host(fetched);
        let fetched = Fetched::of(&host);
        let written = serde_json::to_string(&ConsentWire {
            verifier: VerifierWire::new(self.verifier(), &fetched),
            ui_labels: UiLabelsWire(self.ui_labels()),
            slots: slots(self.plan(), &fetched),
        });
        fetched.written(written)
    }
}

impl WalletConsents<'_> {
    /// The screens as compact JSON: `{ "verifier", "ui_labels", "plans" }`, each plan
    /// `{ "slots" }`. `fetched` gives the host's bytes of an https image by its URL.
    ///
    /// # Errors
    ///
    /// [`WalletConsent::to_json`]'s errors.
    pub fn to_json<'b>(
        &self,
        fetched: &dyn Fn(&HttpsUrl) -> Option<&'b [u8]>,
    ) -> Result<String, WireError> {
        let host = Host(fetched);
        let fetched = Fetched::of(&host);
        let written = serde_json::to_string(&ConsentsWire {
            verifier: VerifierWire::new(self.verifier(), &fetched),
            ui_labels: UiLabelsWire(self.ui_labels()),
            plans: PlansWire(self.plans(), &fetched),
        });
        fetched.written(written)
    }
}

/// The host's bytes of an https image, by its URL.
trait Lookup {
    fn bytes(&self, url: &HttpsUrl) -> Option<&[u8]>;
}

/// The host's lookup. Its bytes live for `'b`.
struct Host<'f, 'b>(&'f dyn Fn(&HttpsUrl) -> Option<&'b [u8]>);

impl Lookup for Host<'_, '_> {
    fn bytes(&self, url: &HttpsUrl) -> Option<&[u8]> {
        (self.0)(url)
    }
}

/// The host's bytes of the https images that the matcher fetched, read by URL as the screen is
/// written, and the first image whose bytes fail.
struct Fetched<'a> {
    host: &'a dyn Lookup,
    failed: Cell<Option<WireError>>,
}

impl<'a> Fetched<'a> {
    fn of(host: &'a dyn Lookup) -> Self {
        Self {
            host,
            failed: Cell::new(None),
        }
    }

    /// The host's bytes of `image`, when they match its integrity metadata (PaSO View §3).
    fn verified(&self, image: &RemoteImage) -> Result<&'a [u8], WireError> {
        let url = image.url();
        match self.host.bytes(url) {
            Some(bytes) if sri::matches(bytes, image.integrity()) => Ok(bytes),
            Some(_) => Err(WireError::Integrity {
                url: url.ascii().to_owned(),
            }),
            None => Err(WireError::Unfetched {
                url: url.ascii().to_owned(),
            }),
        }
    }

    /// The screen's JSON, or the failure of an image's bytes that stopped it.
    fn written(self, written: serde_json::Result<String>) -> Result<String, WireError> {
        match self.failed.into_inner() {
            Some(failure) => Err(failure),
            None => Ok(written?),
        }
    }
}

#[derive(Serialize)]
struct ConsentWire<'a> {
    verifier: VerifierWire<'a>,
    ui_labels: UiLabelsWire<'a>,
    slots: Each<'a, ConsentSlot<'a>, &'a Fetched<'a>, SlotWire<'a>>,
}

#[derive(Serialize)]
struct ConsentsWire<'a> {
    verifier: VerifierWire<'a>,
    ui_labels: UiLabelsWire<'a>,
    plans: PlansWire<'a>,
}

/// The elements of a slice, each serialized through its wire form under a shared context.
struct Each<'a, T, C, W>(&'a [T], C, fn(&'a T, C) -> W);

impl<T, C, W> Each<'_, T, C, W> {
    const fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl<'a, T, C: Copy, W: Serialize> Serialize for Each<'a, T, C, W> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.0.iter().map(|element| (self.2)(element, self.1)))
    }
}

fn slots<'a>(
    plan: &'a ConsentPlan<'a>,
    fetched: &'a Fetched<'a>,
) -> Each<'a, ConsentSlot<'a>, &'a Fetched<'a>, SlotWire<'a>> {
    Each(plan.slots(), fetched, SlotWire::new)
}

fn items<'a>(
    items: &'a [DisplayItem],
    fetched: &'a Fetched<'a>,
) -> Each<'a, DisplayItem, &'a Fetched<'a>, ItemWire<'a>> {
    Each(items, fetched, ItemWire::new)
}

fn path<'a>(path: &'a [Concrete<'a>]) -> Each<'a, Concrete<'a>, (), StepWire<'a>> {
    Each(path, (), |step, ()| StepWire(step))
}

struct PlansWire<'a>(&'a ConsentPlans<'a>, &'a Fetched<'a>);

impl Serialize for PlansWire<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        struct PlanWire<'a> {
            slots: Each<'a, ConsentSlot<'a>, &'a Fetched<'a>, SlotWire<'a>>,
        }
        serializer.collect_seq(self.0.plans().map(|plan| PlanWire {
            slots: slots(plan, self.1),
        }))
    }
}

#[derive(Serialize)]
struct VerifierWire<'a> {
    #[serde(rename = "type")]
    kind: &'a str,
    id: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<RichTextWire<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    client_name: Option<RichTextWire<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    domain: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    icon: Option<ImageWire<'a>>,
    #[serde(skip_serializing_if = "Each::is_empty")]
    items: Each<'a, DisplayItem, &'a Fetched<'a>, ItemWire<'a>>,
}

impl<'a> VerifierWire<'a> {
    fn new(verifier: &'a VerifierBlock<'a>, fetched: &'a Fetched<'a>) -> Self {
        Self {
            kind: verifier.id().kind(),
            id: verifier.id().as_str(),
            name: verifier.name().map(RichTextWire),
            client_name: verifier.client_name().map(RichTextWire),
            domain: verifier.domain(),
            icon: verifier.icon().map(|icon| ImageWire::wallet(icon, None)),
            items: items(verifier.items(), fetched),
        }
    }
}

#[derive(Serialize)]
struct SlotWire<'a> {
    required: bool,
    multiple: bool,
    selected: &'a [usize],
    #[serde(skip_serializing_if = "Option::is_none")]
    transaction: Option<TransactionWire<'a>>,
    options: Each<'a, CredentialOption<'a>, &'a Fetched<'a>, OptionWire<'a>>,
}

impl<'a> SlotWire<'a> {
    fn new(slot: &'a ConsentSlot<'a>, fetched: &'a Fetched<'a>) -> Self {
        Self {
            required: slot.required(),
            multiple: slot.multiple(),
            selected: slot.selected(),
            transaction: slot
                .transaction()
                .map(|transaction| TransactionWire::new(transaction, fetched)),
            options: Each(slot.options(), fetched, OptionWire::new),
        }
    }
}

#[derive(Serialize)]
struct TransactionWire<'a> {
    #[serde(rename = "type")]
    kind: &'a str,
    ui_labels: UiLabelsWire<'a>,
    #[serde(skip_serializing_if = "Option::is_none")]
    payment: Option<PaymentWire<'a>>,
    items: Each<'a, DisplayItem, &'a Fetched<'a>, ItemWire<'a>>,
}

impl<'a> TransactionWire<'a> {
    fn new(transaction: &'a TransactionBlock, fetched: &'a Fetched<'a>) -> Self {
        Self {
            kind: &transaction.r#type,
            ui_labels: UiLabelsWire(&transaction.ui_labels),
            payment: transaction.payment.as_ref().map(PaymentWire::from),
            items: items(&transaction.items, fetched),
        }
    }
}

#[derive(Serialize)]
struct PaymentWire<'a> {
    counterparty: HeaderItemWire<'a>,
    amount: HeaderItemWire<'a>,
}

impl<'a> From<&'a PaymentHeader> for PaymentWire<'a> {
    fn from(payment: &'a PaymentHeader) -> Self {
        Self {
            counterparty: HeaderItemWire::from(&payment.counterparty),
            amount: HeaderItemWire::from(&payment.amount),
        }
    }
}

#[derive(Serialize)]
struct HeaderItemWire<'a> {
    id: Each<'a, Concrete<'a>, (), StepWire<'a>>,
    label: RichTextWire<'a>,
    value: RichTextWire<'a>,
    #[serde(skip_serializing_if = "Option::is_none")]
    value_type: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    raw: Option<RawValueWire<'a>>,
}

impl<'a> From<&'a HeaderItem> for HeaderItemWire<'a> {
    fn from(item: &'a HeaderItem) -> Self {
        Self {
            id: path(&item.id),
            label: RichTextWire(&item.label),
            value: RichTextWire(&item.value),
            value_type: item.value_type,
            raw: item.raw.as_ref().map(RawValueWire),
        }
    }
}

#[derive(Serialize)]
struct OptionWire<'a> {
    id: &'a str,
    credential_id: &'a str,
    format: &'a str,
    #[serde(rename = "type")]
    kind: &'a str,
    card: CardWire<'a>,
    items: Each<'a, DisplayItem, &'a Fetched<'a>, ItemWire<'a>>,
}

impl<'a> OptionWire<'a> {
    fn new(option: &'a CredentialOption<'a>, fetched: &'a Fetched<'a>) -> Self {
        let drawn = option.drawn();
        Self {
            id: option.id().as_str(),
            credential_id: option.credential_id().as_str(),
            format: option.format().as_str(),
            kind: &drawn.credential_type,
            card: CardWire::from(&drawn.card),
            items: items(&drawn.items, fetched),
        }
    }
}

#[derive(Serialize)]
struct CardWire<'a> {
    title: RichTextWire<'a>,
    #[serde(skip_serializing_if = "Option::is_none")]
    subtitle: Option<RichTextWire<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    description: Option<RichTextWire<'a>>,
    icon: ImageWire<'a>,
    #[serde(skip_serializing_if = "Option::is_none")]
    background_color: Option<ColourWire>,
    #[serde(skip_serializing_if = "Option::is_none")]
    text_color: Option<ColourWire>,
    #[serde(skip_serializing_if = "Option::is_none")]
    background_image: Option<ImageWire<'a>>,
}

impl<'a> From<&'a CardVisual> for CardWire<'a> {
    fn from(card: &'a CardVisual) -> Self {
        Self {
            title: RichTextWire(&card.title),
            subtitle: card.subtitle.as_ref().map(RichTextWire),
            description: card.description.as_ref().map(RichTextWire),
            icon: ImageWire::card(&card.icon),
            background_color: card.background_color.as_ref().map(ColourWire::from),
            text_color: card.text_color.as_ref().map(ColourWire::from),
            background_image: card.background_image.as_ref().map(ImageWire::card),
        }
    }
}

/// A colour in the hexadecimal notation of CSS Color Module Level 4 (§5.2): `#RRGGBB` when it is
/// opaque, and `#RRGGBBAA` otherwise.
struct ColourWire(Colour);

impl From<&Colour> for ColourWire {
    fn from(colour: &Colour) -> Self {
        Self(*colour)
    }
}

impl Serialize for ColourWire {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let Self(colour) = self;
        let (red, green, blue) = (colour.red(), colour.green(), colour.blue());
        match colour.alpha() {
            u8::MAX => serializer.collect_str(&format_args!("#{red:02X}{green:02X}{blue:02X}")),
            alpha => {
                serializer.collect_str(&format_args!("#{red:02X}{green:02X}{blue:02X}{alpha:02X}"))
            }
        }
    }
}

/// An image, tagged with its kind. No kind carries a URI that the UI could fetch: a fetch shows
/// the End-User bytes the core never verified, and it tells the image's host the transaction's
/// time and the device's address (PaSO View §3, §5.3).
#[derive(Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum ImageWire<'a> {
    /// Bytes the core verified, as a Data URL.
    Embedded {
        data: DataUrl<'a>,
        media: &'a str,
        width: u32,
        height: u32,
    },
    /// A remote image that phase 2 fetches and verifies: the UI draws a placeholder.
    Pending,
    /// An image the wallet stores: the app shows its own copy.
    Wallet {
        media: &'a str,
        #[serde(skip_serializing_if = "Option::is_none")]
        alt_text: Option<&'a str>,
    },
}

impl<'a> ImageWire<'a> {
    fn wallet(icon: &'a Icon, alt_text: Option<&'a str>) -> Self {
        Self::Wallet {
            media: icon.media.as_str(),
            alt_text,
        }
    }

    fn card(image: &'a CardImage) -> Self {
        Self::wallet(&image.icon, image.alt_text.as_deref())
    }

    fn new(image: &'a Image, fetched: &'a Fetched<'a>) -> Self {
        match image {
            Image::Embedded(embedded) => {
                let media = embedded.media().as_str();
                Self::Embedded {
                    data: DataUrl {
                        media,
                        source: embedded.source(),
                        fetched,
                    },
                    media,
                    width: embedded.width().get(),
                    height: embedded.height().get(),
                }
            }
            Image::Remote(_) => Self::Pending,
        }
    }
}

/// An RFC 2397 Data URL of an embedded image's bytes: a Data URL's own bytes, or the host's
/// fetched bytes once they match the integrity metadata that the matcher verified.
struct DataUrl<'a> {
    media: &'a str,
    source: &'a ImageSource,
    fetched: &'a Fetched<'a>,
}

impl Serialize for DataUrl<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let bytes = match self.source {
            ImageSource::Data(bytes) => bytes,
            ImageSource::Url(image) => match self.fetched.verified(image) {
                Ok(bytes) => bytes,
                Err(failure) => {
                    let error = S::Error::custom(&failure);
                    self.fetched.failed.set(Some(failure));
                    return Err(error);
                }
            },
        };
        serializer.collect_str(&format_args!(
            "data:{};base64,{}",
            self.media,
            Base64Display::new(bytes, &STANDARD)
        ))
    }
}

#[derive(Serialize)]
struct ItemWire<'a> {
    id: Each<'a, Concrete<'a>, (), StepWire<'a>>,
    label: RichTextWire<'a>,
    #[serde(skip_serializing_if = "Option::is_none")]
    value: Option<DisplayValueWire<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    value_type: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    raw: Option<RawValueWire<'a>>,
    #[serde(skip_serializing_if = "Each::is_empty")]
    items: Each<'a, DisplayItem, &'a Fetched<'a>, ItemWire<'a>>,
}

impl<'a> ItemWire<'a> {
    fn new(item: &'a DisplayItem, fetched: &'a Fetched<'a>) -> Self {
        Self {
            id: path(&item.id),
            label: RichTextWire(&item.label),
            value: item
                .value
                .as_ref()
                .map(|value| DisplayValueWire(value, fetched)),
            value_type: item.value_type,
            raw: item.raw.as_ref().map(RawValueWire),
            items: items(&item.items, fetched),
        }
    }
}

/// A path step: a member name as a string, an array position as a number.
struct StepWire<'a>(&'a Concrete<'a>);

impl Serialize for StepWire<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self.0 {
            Concrete::Key(name) => serializer.serialize_str(name),
            Concrete::Index(index) => index.position().serialize(serializer),
        }
    }
}

struct DisplayValueWire<'a>(&'a DisplayValue, &'a Fetched<'a>);

impl Serialize for DisplayValueWire<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self.0 {
            DisplayValue::Text(text) => RichTextWire(text).serialize(serializer),
            DisplayValue::Image(image) => ImageWire::new(image, self.1).serialize(serializer),
        }
    }
}

/// A raw value as JSON. A number goes as its literal, which RFC 8259 §6 reads as written.
struct RawValueWire<'a>(&'a RawValue);

impl Serialize for RawValueWire<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self.0 {
            RawValue::Null => serializer.serialize_unit(),
            RawValue::Bool(value) => serializer.serialize_bool(*value),
            RawValue::Number(literal) => {
                serde_json::from_str::<&serde_json::value::RawValue>(literal.as_str())
                    .map_err(S::Error::custom)?
                    .serialize(serializer)
            }
            RawValue::String(text) => serializer.serialize_str(text),
        }
    }
}

/// The labels by identifier, in identifier order. PaSO View §2 has the wallet show a
/// `security_hint` exactly as provided, so it goes as plain text.
struct UiLabelsWire<'a>(&'a UiLabels);

impl Serialize for UiLabelsWire<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(None)?;
        for (key, value) in self.0.iter() {
            if key == UiLabels::SECURITY_HINT {
                map.serialize_entry(key, &value.to_string())?;
            } else {
                map.serialize_entry(key, &RichTextWire(value))?;
            }
        }
        map.end()
    }
}

/// A text: a string when no span is styled, else `{ "text", "spans" }`.
struct RichTextWire<'a>(&'a Text);

#[cfg(not(feature = "styled"))]
impl Serialize for RichTextWire<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self.0)
    }
}

#[cfg(feature = "styled")]
impl Serialize for RichTextWire<'_> {
    /// Each style's runs of adjacent spans make one range, its offsets in UTF-16 code units.
    /// The ranges sort by start, then end, then style.
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use siros_i18n::{Style, Styles};

        #[derive(Serialize)]
        struct StyledWire {
            text: String,
            spans: Vec<SpanWire>,
        }
        #[derive(Serialize)]
        struct SpanWire {
            start: usize,
            end: usize,
            style: &'static str,
        }
        /// The wire's name of a style.
        const fn named(style: Style) -> &'static str {
            match style {
                Style::Strong => "bold",
                Style::Emphasis => "italic",
                Style::Underline => "underline",
            }
        }

        let spans = self.0.spans();
        if spans.iter().all(|span| span.styles == Styles::empty()) {
            return serializer.collect_str(self.0);
        }
        let mut end = 0;
        let ranged: Vec<(usize, usize, Styles)> = spans
            .iter()
            .map(|span| {
                let start = end;
                end += span.text.encode_utf16().count();
                (start, end, span.styles)
            })
            .collect();
        let mut marks: Vec<SpanWire> = Style::ALL
            .iter()
            .flat_map(|&style| {
                ranged
                    .chunk_by(move |a, b| a.2.contains(style) == b.2.contains(style))
                    .filter(move |run| run.iter().all(|span| span.2.contains(style)))
                    .filter_map(move |run| {
                        Some(SpanWire {
                            start: run.first()?.0,
                            end: run.last()?.1,
                            style: named(style),
                        })
                    })
            })
            .collect();
        marks.sort_by_key(|mark| (mark.start, mark.end));
        StyledWire {
            text: self.0.to_string(),
            spans: marks,
        }
        .serialize(serializer)
    }
}
