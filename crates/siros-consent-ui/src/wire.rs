//! Exact JSON wire serialization for [`WalletConsent`], [`WalletConsents`], and
//! [`WalletConsentSelection`].
//!
//! Wire conventions:
//! - `RichText`: serialized as a plain JSON string when unstyled (or compiled without `styled`),
//!   or `{ "text": string, "spans": [{ "start", "end", "style": "bold"|"italic"|"underline" }] }`
//!   with UTF-16 code-unit offsets and coalesced contiguous same-style spans.
//! - `UiLabels`: deterministic lexicographical key order; `"security_hint"` is always serialized
//!   as a plain JSON string.
//! - `PathStep`: untagged `string | number`.
//! - `DisplayValue`: untagged `RichText | ImageResource` (disjoint keys).
//! - `RawValue::Number`: written as an exact RFC 8259 JSON number via `serde_json::value::RawValue`
//!   (no floating-point conversion, no `ryu`).

use serde::ser::{SerializeMap, SerializeSeq, SerializeStruct};
use serde::{Serialize, Serializer};
use siros_explain::Explain;
use siros_i18n::Text;
use siros_openid4vp::claims::Concrete;
use siros_openid4vp::consent::{
    CardVisual, ConsentSlot, CredentialOption, HeaderItem, PaymentHeader, TransactionBlock,
    UiLabels,
};
use siros_openid4vp::rows::{
    CardImage, Colour, DisplayItem, DisplayValue, Image, ImageSource, RawValue,
};

use crate::model::{
    ImageResource, VerifierBlock, WalletConsent, WalletConsentSelection, WalletConsents,
};

/// JSON wire serialization failed.
#[derive(Debug, thiserror::Error, Explain)]
#[error("wallet consent JSON serialization failed: {0}")]
#[explain(id = "wire.json")]
pub struct WireError(#[from] serde_json::Error);

impl WalletConsent<'_> {
    /// Serializes this consent screen to compact JSON matching the TypeScript wire contract.
    ///
    /// # Errors
    ///
    /// [`WireError`] if serialization fails.
    pub fn to_json(&self) -> Result<String, WireError> {
        Ok(serde_json::to_string(self)?)
    }
}

impl WalletConsents<'_> {
    /// Serializes all disjoint alternative consent screens to compact JSON.
    ///
    /// # Errors
    ///
    /// [`WireError`] if serialization fails.
    pub fn to_json(&self) -> Result<String, WireError> {
        Ok(serde_json::to_string(self)?)
    }
}

impl WalletConsentSelection {
    /// Serializes the selected record ids as a JSON string array (`string[]`).
    ///
    /// # Errors
    ///
    /// [`WireError`] if serialization fails.
    pub fn to_json(&self) -> Result<String, WireError> {
        Ok(serde_json::to_string(self)?)
    }
}

impl Serialize for WalletConsentSelection {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut seq = serializer.serialize_seq(Some(self.record_ids().len()))?;
        for id in self.record_ids() {
            seq.serialize_element(id.as_str())?;
        }
        seq.end()
    }
}

impl Serialize for WalletConsent<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut state = serializer.serialize_struct("WalletConsent", 3)?;
        state.serialize_field("verifier", &self.verifier)?;
        state.serialize_field("ui_labels", &UiLabelsWire(&self.ui_labels))?;
        state.serialize_field("slots", &SlotsWire(&self.slots))?;
        state.end()
    }
}

impl Serialize for WalletConsents<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut state = serializer.serialize_struct("WalletConsents", 3)?;
        state.serialize_field("verifier", &self.verifier)?;
        state.serialize_field("ui_labels", &UiLabelsWire(&self.ui_labels))?;
        state.serialize_field("plans", &self.plans)?;
        state.end()
    }
}

impl Serialize for VerifierBlock {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let count = 2
            + usize::from(self.name.is_some())
            + usize::from(self.domain.is_some())
            + usize::from(self.icon.is_some())
            + usize::from(!self.items.is_empty());
        let mut state = serializer.serialize_struct("VerifierBlock", count)?;
        state.serialize_field("type", &self.r#type)?;
        state.serialize_field("id", &self.id)?;
        if let Some(name) = &self.name {
            state.serialize_field("name", &RichTextWire(name))?;
        }
        if let Some(domain) = &self.domain {
            state.serialize_field("domain", domain)?;
        }
        if let Some(icon) = &self.icon {
            state.serialize_field("icon", icon)?;
        }
        if !self.items.is_empty() {
            state.serialize_field("items", &ItemsWire(&self.items))?;
        }
        state.end()
    }
}

impl Serialize for ImageResource {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let count = 1
            + usize::from(self.media.is_some())
            + usize::from(self.width.is_some())
            + usize::from(self.height.is_some())
            + usize::from(self.alt_text.is_some());
        let mut state = serializer.serialize_struct("ImageResource", count)?;
        state.serialize_field("uri", &self.uri)?;
        if let Some(media) = &self.media {
            state.serialize_field("media", media)?;
        }
        if let Some(width) = self.width {
            state.serialize_field("width", &width)?;
        }
        if let Some(height) = self.height {
            state.serialize_field("height", &height)?;
        }
        if let Some(alt_text) = &self.alt_text {
            state.serialize_field("alt_text", alt_text)?;
        }
        state.end()
    }
}

struct SlotsWire<'a>(&'a [ConsentSlot<'a>]);

impl Serialize for SlotsWire<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut seq = serializer.serialize_seq(Some(self.0.len()))?;
        for slot in self.0 {
            seq.serialize_element(&SlotWire(slot))?;
        }
        seq.end()
    }
}

struct SlotWire<'a>(&'a ConsentSlot<'a>);

impl Serialize for SlotWire<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let slot = self.0;
        let count = 4 + usize::from(slot.transaction().is_some());
        let mut state = serializer.serialize_struct("Slot", count)?;
        state.serialize_field("required", &slot.required())?;
        state.serialize_field("multiple", &slot.multiple())?;
        state.serialize_field("selected", slot.selected())?;
        if let Some(tx) = slot.transaction() {
            state.serialize_field("transaction", &TransactionWire(tx))?;
        }
        state.serialize_field("options", &OptionsWire(slot.options()))?;
        state.end()
    }
}

struct TransactionWire<'a>(&'a TransactionBlock);

impl Serialize for TransactionWire<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let tx = self.0;
        let mut state = serializer
            .serialize_struct("TransactionBlock", 3 + usize::from(tx.payment.is_some()))?;
        state.serialize_field("type", &tx.r#type)?;
        state.serialize_field("ui_labels", &UiLabelsWire(&tx.ui_labels))?;
        if let Some(payment) = &tx.payment {
            state.serialize_field("payment", &PaymentWire(payment))?;
        }
        state.serialize_field("items", &ItemsWire(&tx.items))?;
        state.end()
    }
}

struct PaymentWire<'a>(&'a PaymentHeader);

impl Serialize for PaymentWire<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut state = serializer.serialize_struct("PaymentHeader", 2)?;
        state.serialize_field("counterparty", &HeaderItemWire(&self.0.counterparty))?;
        state.serialize_field("amount", &HeaderItemWire(&self.0.amount))?;
        state.end()
    }
}

struct HeaderItemWire<'a>(&'a HeaderItem);

impl Serialize for HeaderItemWire<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let item = self.0;
        let count = 3 + usize::from(item.value_type.is_some()) + usize::from(item.raw.is_some());
        let mut state = serializer.serialize_struct("HeaderItem", count)?;
        state.serialize_field("id", &PathWire(&item.id))?;
        state.serialize_field("label", &RichTextWire(&item.label))?;
        state.serialize_field("value", &RichTextWire(&item.value))?;
        if let Some(value_type) = item.value_type {
            state.serialize_field("value_type", value_type)?;
        }
        if let Some(raw) = &item.raw {
            state.serialize_field("raw", &RawValueWire(raw))?;
        }
        state.end()
    }
}

struct OptionsWire<'a>(&'a [CredentialOption<'a>]);

impl Serialize for OptionsWire<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut seq = serializer.serialize_seq(Some(self.0.len()))?;
        for option in self.0 {
            seq.serialize_element(&OptionWire(option))?;
        }
        seq.end()
    }
}

struct OptionWire<'a>(&'a CredentialOption<'a>);

impl Serialize for OptionWire<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let opt = self.0;
        let mut state = serializer.serialize_struct("CredentialOption", 6)?;
        let drawn = opt.drawn();
        state.serialize_field("id", opt.id().as_str())?;
        state.serialize_field("credential_id", opt.credential_id().as_str())?;
        state.serialize_field("format", opt.format().as_str())?;
        state.serialize_field("type", &drawn.credential_type)?;
        state.serialize_field("card", &CardWire(&drawn.card))?;
        state.serialize_field("items", &ItemsWire(&drawn.items))?;
        state.end()
    }
}

struct CardWire<'a>(&'a CardVisual);

impl Serialize for CardWire<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let card = self.0;
        let count = 2
            + usize::from(card.subtitle.is_some())
            + usize::from(card.description.is_some())
            + usize::from(card.background_color.is_some())
            + usize::from(card.text_color.is_some())
            + usize::from(card.background_image.is_some());
        let mut state = serializer.serialize_struct("CardVisual", count)?;
        state.serialize_field("title", &RichTextWire(&card.title))?;
        if let Some(subtitle) = &card.subtitle {
            state.serialize_field("subtitle", &RichTextWire(subtitle))?;
        }
        if let Some(description) = &card.description {
            state.serialize_field("description", &RichTextWire(description))?;
        }
        state.serialize_field("icon", &card_image_resource(&card.icon))?;
        if let Some(bg) = &card.background_color {
            state.serialize_field("background_color", &ColourWire::from(bg))?;
        }
        if let Some(fg) = &card.text_color {
            state.serialize_field("text_color", &ColourWire::from(fg))?;
        }
        if let Some(bg_image) = &card.background_image {
            state.serialize_field("background_image", &card_image_resource(bg_image))?;
        }
        state.end()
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

fn card_image_resource(image: &CardImage) -> ImageResource {
    ImageResource {
        uri: image.icon.reference.as_str().to_owned(),
        media: Some(image.icon.media.as_str().to_owned()),
        width: None,
        height: None,
        alt_text: image.alt_text.clone(),
    }
}

fn display_image_resource(image: &Image) -> ImageResource {
    match image {
        Image::Embedded(embedded) => {
            let uri = match embedded.source() {
                ImageSource::Url(url) => url.to_string(),
                ImageSource::Data => format!("data:{}", embedded.media().as_str()),
            };
            ImageResource {
                uri,
                media: Some(embedded.media().as_str().to_owned()),
                width: Some(embedded.width().get()),
                height: Some(embedded.height().get()),
                alt_text: None,
            }
        }
        Image::Remote(remote) => ImageResource {
            uri: remote.url().to_string(),
            media: None,
            width: None,
            height: None,
            alt_text: None,
        },
    }
}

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

struct ItemsWire<'a>(&'a [DisplayItem]);

impl Serialize for ItemsWire<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut seq = serializer.serialize_seq(Some(self.0.len()))?;
        for item in self.0 {
            seq.serialize_element(&ItemWire(item))?;
        }
        seq.end()
    }
}

struct ItemWire<'a>(&'a DisplayItem);

impl Serialize for ItemWire<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let item = self.0;
        let count = 2
            + usize::from(item.value.is_some())
            + usize::from(item.value_type.is_some())
            + usize::from(item.raw.is_some())
            + usize::from(!item.items.is_empty());
        let mut state = serializer.serialize_struct("DisplayItem", count)?;
        state.serialize_field("id", &PathWire(&item.id))?;
        state.serialize_field("label", &RichTextWire(&item.label))?;
        if let Some(value) = &item.value {
            state.serialize_field("value", &DisplayValueWire(value))?;
        }
        if let Some(value_type) = item.value_type {
            state.serialize_field("value_type", value_type)?;
        }
        if let Some(raw) = &item.raw {
            state.serialize_field("raw", &RawValueWire(raw))?;
        }
        if !item.items.is_empty() {
            state.serialize_field("items", &ItemsWire(&item.items))?;
        }
        state.end()
    }
}

struct PathWire<'a>(&'a [Concrete<'a>]);

impl Serialize for PathWire<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut seq = serializer.serialize_seq(Some(self.0.len()))?;
        for step in self.0 {
            match step {
                Concrete::Key(name) => seq.serialize_element(name)?,
                Concrete::Index(index) => seq.serialize_element(&index.position())?,
            }
        }
        seq.end()
    }
}

struct DisplayValueWire<'a>(&'a DisplayValue);

impl Serialize for DisplayValueWire<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self.0 {
            DisplayValue::Text(text) => RichTextWire(text).serialize(serializer),
            DisplayValue::Image(image) => display_image_resource(image).serialize(serializer),
        }
    }
}

struct RawValueWire<'a>(&'a RawValue);

impl Serialize for RawValueWire<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self.0 {
            RawValue::Null => serializer.serialize_unit(),
            RawValue::Bool(b) => serializer.serialize_bool(*b),
            RawValue::Number(literal) => {
                match serde_json::value::RawValue::from_string(literal.as_str().to_owned()) {
                    Ok(raw) => raw.serialize(serializer),
                    Err(_) => serializer.serialize_str(literal.as_str()),
                }
            }
            RawValue::String(s) => serializer.serialize_str(s),
        }
    }
}

/// Wire representation of [`Text`]: plain string when unstyled, or `{ text, spans }` with UTF-16
/// code-unit offsets when styled spans exist.
struct RichTextWire<'a>(&'a Text);

#[cfg(feature = "styled")]
#[derive(Serialize)]
struct WireSpan {
    start: usize,
    end: usize,
    style: &'static str,
}

#[cfg(feature = "styled")]
impl Serialize for RichTextWire<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use siros_i18n::{Style, Styles};

        let spans = self.0.spans();
        if spans.iter().all(|span| span.styles == Styles::empty()) {
            return serializer.serialize_str(&self.0.to_string());
        }

        let mut full = String::new();
        let mut utf16_pos = 0usize;
        // Track open contiguous range for each of the 3 styles (Strong, Emphasis, Underline).
        let mut active: [Option<usize>; 3] = [None, None, None];
        let mut wire_spans: Vec<(usize, usize, u8, &'static str)> = Vec::new();
        let styles_table = [
            (0usize, Style::Strong, "bold"),
            (1usize, Style::Emphasis, "italic"),
            (2usize, Style::Underline, "underline"),
        ];

        for span in spans {
            let start = utf16_pos;
            let len_utf16: usize = span.text.chars().map(char::len_utf16).sum();
            let end = start.saturating_add(len_utf16);
            full.push_str(&span.text);
            for (slot_idx, style, name) in styles_table {
                let present = span.styles.contains(style);
                if let Some(slot) = active.get_mut(slot_idx) {
                    match (*slot, present) {
                        (None, true) => *slot = Some(start),
                        (Some(open_start), false) => {
                            wire_spans.push((open_start, start, slot_idx as u8, name));
                            *slot = None;
                        }
                        _ => {}
                    }
                }
            }
            utf16_pos = end;
        }
        for (slot_idx, _, name) in styles_table {
            if let Some(Some(open_start)) = active.get(slot_idx) {
                wire_spans.push((*open_start, utf16_pos, slot_idx as u8, name));
            }
        }
        wire_spans.sort_unstable_by_key(|(start, end, order, _)| (*start, *end, *order));
        let out_spans: Vec<WireSpan> = wire_spans
            .into_iter()
            .map(|(start, end, _, style)| WireSpan { start, end, style })
            .collect();

        let mut state = serializer.serialize_struct("RichText", 2)?;
        state.serialize_field("text", &full)?;
        state.serialize_field("spans", &out_spans)?;
        state.end()
    }
}

#[cfg(not(feature = "styled"))]
impl Serialize for RichTextWire<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0.to_string())
    }
}
