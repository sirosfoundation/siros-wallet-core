// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
//! A native wallet reviews the core's localized screen and answers with positions.
//! Only the adapter keeps the record IDs binding the request and its disclosures.

use base64::{engine::general_purpose::STANDARD, Engine as _};
use engine_ports::{CoreConsentParams, CoreConsentResult};
use serde::{de::Error as _, Deserialize, Deserializer};
use serde_json::Value;

use crate::SdkError;

/// The verifier and alternative ways to answer its request.
#[derive(uniffi::Record, Deserialize)]
pub struct ReviewScreen {
    /// The authenticated identity and display metadata.
    pub verifier: ReviewVerifier,
    /// Controls for a disclosure without a transaction.
    pub ui_labels: ReviewLabels,
    /// Alternative plans in request order, with the default first.
    pub plans: Vec<ReviewPlan>,
}

/// The verifier details distinguished by their source (OpenID4VP §5.9.3).
#[derive(uniffi::Record, Deserialize)]
pub struct ReviewVerifier {
    /// The authenticated client identifier prefix or `origin`.
    #[serde(rename = "type")]
    pub kind: String,
    /// Client identifier or verified platform origin.
    pub id: String,
    /// Name from the trust framework.
    pub name: Option<ReviewText>,
    /// Name from client metadata.
    pub client_name: Option<ReviewText>,
    /// Authenticated host, if established.
    pub domain: Option<String>,
    /// Locally available verifier icon.
    pub icon: Option<ReviewImage>,
    /// Additional facts from the trust framework.
    #[serde(default)]
    pub items: Vec<ReviewItem>,
}

/// One complete alternative (OpenID4VP §6.4.2).
#[derive(uniffi::Record, Deserialize)]
pub struct ReviewPlan {
    /// Slots in the order the wallet must answer them.
    pub slots: Vec<ReviewSlot>,
}

/// A choice between credentials and disclosure options.
#[derive(uniffi::Record, Deserialize)]
pub struct ReviewSlot {
    /// Whether a choice is required.
    pub required: bool,
    /// Whether several distinct credentials may be selected.
    pub multiple: bool,
    /// Preselected positions in `options`. The user must confirm them.
    pub selected: Vec<u32>,
    /// What choosing a credential in this slot authorizes.
    pub transaction: Option<ReviewTransaction>,
    /// Available disclosures.
    pub options: Vec<ReviewOption>,
}

/// One possible disclosure using a wallet credential.
#[derive(uniffi::Record, Deserialize)]
pub struct ReviewOption {
    /// Wallet-local identifier for retrieving the card artwork.
    pub credential_id: String,
    /// Presentation format.
    pub format: String,
    /// Credential type.
    #[serde(rename = "type")]
    pub kind: String,
    /// Localized credential appearance.
    pub card: ReviewCard,
    /// What will be disclosed or proven.
    pub items: Vec<ReviewItem>,
}

/// Localized card appearance (OpenID4VCI §12.2.4).
#[derive(uniffi::Record, Deserialize)]
pub struct ReviewCard {
    /// Credential name.
    pub title: ReviewText,
    /// Additional information, such as the issuer name.
    pub subtitle: Option<ReviewText>,
    /// Credential description.
    pub description: Option<ReviewText>,
    /// Wallet artwork.
    pub icon: ReviewImage,
    /// CSS hexadecimal background color.
    pub background_color: Option<String>,
    /// CSS hexadecimal foreground color.
    pub text_color: Option<String>,
    /// Optional background artwork.
    pub background_image: Option<ReviewImage>,
}

/// A transaction shown with its own confirmation controls (PaSO View §2).
#[derive(uniffi::Record, Deserialize)]
pub struct ReviewTransaction {
    /// Transaction profile.
    #[serde(rename = "type")]
    pub kind: String,
    /// Controls to use when authorizing this transaction.
    pub ui_labels: ReviewLabels,
    /// Payment summary, when applicable.
    pub payment: Option<ReviewPayment>,
    /// Full transaction details.
    pub items: Vec<ReviewItem>,
}

/// The payment summary shown during authorization.
#[derive(uniffi::Record, Deserialize)]
pub struct ReviewPayment {
    /// Payment recipient.
    pub counterparty: ReviewHeader,
    /// Payment amount.
    pub amount: ReviewHeader,
}

/// A mandatory text field of the payment summary.
#[derive(uniffi::Record, Deserialize)]
pub struct ReviewHeader {
    /// Position in the transaction.
    #[serde(rename = "id")]
    pub path: Vec<ReviewStep>,
    /// Localized field name.
    pub label: ReviewText,
    /// Text the user confirms.
    pub value: ReviewText,
    /// Profile-defined value type.
    pub value_type: Option<String>,
    /// Underlying primitive, when supplied.
    #[serde(default, deserialize_with = "raw")]
    pub raw: Option<ReviewRaw>,
}

/// A disclosure, proof result, verifier fact or transaction field.
#[derive(uniffi::Record, Deserialize)]
pub struct ReviewItem {
    /// Concrete path in the source.
    #[serde(rename = "id")]
    pub path: Vec<ReviewStep>,
    /// Localized field name.
    pub label: ReviewText,
    /// Value to display, if the field has one.
    pub value: Option<ReviewValue>,
    /// Profile-defined value type.
    pub value_type: Option<String>,
    /// Underlying primitive. Display the localized value above.
    #[serde(default, deserialize_with = "raw")]
    pub raw: Option<ReviewRaw>,
    /// Nested fields in display order.
    #[serde(default)]
    pub items: Vec<ReviewItem>,
}

/// A concrete claim path step (OpenID4VP §7.1).
#[derive(uniffi::Enum, Deserialize)]
#[serde(untagged)]
pub enum ReviewStep {
    /// Object member.
    Key(String),
    /// Array position.
    Index(u64),
}

/// The display value of an item.
#[derive(uniffi::Enum, Deserialize)]
#[serde(untagged)]
pub enum ReviewValue {
    /// A localized value.
    Text(ReviewText),
    /// An image or placeholder.
    Image(ReviewImage),
}

/// Raw primitive values, distinct from the absence of an underlying value.
#[derive(uniffi::Enum)]
pub enum ReviewRaw {
    /// Explicit null.
    Null,
    /// Boolean.
    Boolean(bool),
    /// Number expressed in decimal notation.
    Number(String),
    /// Unformatted text.
    Text(String),
}

fn raw<'de, D: Deserializer<'de>>(d: D) -> Result<Option<ReviewRaw>, D::Error> {
    Ok(Some(match Value::deserialize(d)? {
        Value::Null => ReviewRaw::Null,
        Value::Bool(v) => ReviewRaw::Boolean(v),
        Value::Number(v) => ReviewRaw::Number(v.to_string()),
        Value::String(v) => ReviewRaw::Text(v),
        _ => return Err(D::Error::custom("expected a primitive")),
    }))
}

/// Artwork the wallet can render without a network request (PaSO View §3, §5.3).
#[derive(uniffi::Enum, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ReviewImage {
    /// Verified embedded bytes and pixel dimensions.
    Embedded {
        /// Image data.
        #[serde(rename = "data", deserialize_with = "image_bytes")]
        bytes: Vec<u8>,
        /// Media type.
        media: String,
        /// Width in pixels.
        width: u32,
        /// Height in pixels.
        height: u32,
    },
    /// Use a placeholder.
    Pending,
    /// Use a locally stored image.
    Wallet {
        /// Media type.
        media: String,
        /// Accessible description.
        alt_text: Option<String>,
    },
}

fn image_bytes<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
    let url = String::deserialize(d)?;
    let (_, payload) = url
        .strip_prefix("data:")
        .and_then(|s| s.split_once(";base64,"))
        .ok_or_else(|| D::Error::custom("expected embedded image"))?;
    STANDARD.decode(payload).map_err(D::Error::custom)
}

/// Required controls and any profile-specific labels (PaSO Proof Metadata §3.2).
#[derive(uniffi::Record, Deserialize)]
pub struct ReviewLabels {
    /// Dialog title.
    #[serde(rename = "transaction_title")]
    pub title: ReviewText,
    /// Confirmation action.
    #[serde(rename = "affirmative_action_label")]
    pub confirm: ReviewText,
    /// Refusal action.
    #[serde(rename = "denial_action_label")]
    pub deny: ReviewText,
    /// Show exactly as supplied (PaSO View §2).
    pub security_hint: Option<String>,
    /// Additional controls defined by the transaction profile.
    #[serde(flatten, deserialize_with = "labels")]
    pub others: Vec<ReviewLabel>,
}

/// A profile-specific control.
#[derive(uniffi::Record, Deserialize)]
pub struct ReviewLabel {
    /// Label identifier.
    pub id: String,
    /// Localized label.
    pub value: ReviewText,
}

fn labels<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<ReviewLabel>, D::Error> {
    serde_json::Map::deserialize(d)?
        .into_iter()
        .map(|(id, text)| {
            let value = ReviewText::deserialize(text).map_err(D::Error::custom)?;
            Ok(ReviewLabel { id, value })
        })
        .collect()
}

/// Resolved wording with UTF-16 style ranges.
#[derive(uniffi::Record, Deserialize)]
#[serde(from = "WireText")]
pub struct ReviewText {
    /// Exact text to display.
    pub text: String,
    /// Styled ranges, empty on plain text.
    pub spans: Vec<ReviewSpan>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum WireText {
    Plain(String),
    Styled {
        text: String,
        spans: Vec<ReviewSpan>,
    },
}

impl From<WireText> for ReviewText {
    fn from(text: WireText) -> Self {
        match text {
            WireText::Plain(text) => Self {
                text,
                spans: Vec::new(),
            },
            WireText::Styled { text, spans } => Self { text, spans },
        }
    }
}

/// A half-open style range in UTF-16 code units.
#[derive(uniffi::Record, Deserialize)]
pub struct ReviewSpan {
    /// First included offset.
    pub start: u32,
    /// First excluded offset.
    pub end: u32,
    /// Style to apply.
    pub style: ReviewStyle,
}

/// Supported text emphasis.
#[derive(uniffi::Enum, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReviewStyle {
    /// Strong.
    Bold,
    /// Emphasis.
    Italic,
    /// Underline.
    Underline,
}

/// The user's explicit choices within the current review.
#[derive(uniffi::Record)]
pub struct ReviewChoice {
    /// Zero-based plan position.
    pub plan: u32,
    /// Zero-based option positions for every slot, empty for an omitted optional slot.
    pub slots: Vec<Vec<u32>>,
}

/// Record references retained by the wallet during a single review.
pub struct Review(engine_ports::ReviewMap);

impl Review {
    /// Separate the visible screen from the wallet's private answer mapping.
    ///
    /// # Errors
    ///
    /// The engine returned a malformed consent screen.
    pub fn from_params(params: CoreConsentParams) -> Result<(ReviewScreen, Self), SdkError> {
        let (screen, map) = params.into_review()?;
        let screen = ReviewScreen::deserialize(&screen).map_err(|_| SdkError::Internal)?;
        Ok((screen, Self(map)))
    }

    /// Convert positions in one plan to its exact records in slot and choice order.
    /// The core checks these records again against live registrations before signing.
    ///
    /// # Errors
    ///
    /// Declines a choice outside the displayed plan (OpenID4VP §6.4.2).
    pub fn choose(&self, choice: &ReviewChoice) -> Result<CoreConsentResult, SdkError> {
        self.0
            .select(choice.plan, &choice.slots)
            .map_err(Into::into)
    }
}
