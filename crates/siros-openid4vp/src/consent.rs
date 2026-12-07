//! Platform-neutral, PaSO-style consent display types produced by format and transaction plug-ins.
//!
//! - A format plug-in draws a [`DrawnCard`] (`credential_type`, [`CardVisual`], and disclosed
//!   [`DisplayItem`]s).
//! - A transaction profile binds a [`TransactionBlock`] (`type`, optional open [`UiLabels`], and
//!   [`DisplayItem`]s).
//! - Root wallet defaults come exclusively from [`wallet_ui_labels`], keeping transaction labels
//!   unambiguously separated from wallet page defaults.

use rustc_hash::FxHashMap;
use siros_i18n::{Context, ResolveError, Text};

use crate::ids::FormatId;
#[cfg(feature = "match")]
pub use crate::matching::{
    ConsentPlan, ConsentPlans, ConsentSlot, CredentialOption, HandoffError, PlanSelectionError,
};
use crate::rows::{CardImage, DisplayItem, WalletText};

/// Open map of UI element identifiers to localized text (PaSO Proof Metadata §3.2):
/// [`Self::TRANSACTION_TITLE`], [`Self::AFFIRMATIVE_ACTION_LABEL`],
/// [`Self::DENIAL_ACTION_LABEL`], [`Self::SECURITY_HINT`] (always plain text, shown verbatim), plus
/// any rulebook-defined UI element identifiers.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UiLabels(FxHashMap<String, Text>);

impl UiLabels {
    /// The `transaction_title` UI element identifier (PaSO Proof Metadata §3.2).
    pub const TRANSACTION_TITLE: &'static str = "transaction_title";
    /// The `affirmative_action_label` UI element identifier (PaSO Proof Metadata §3.2).
    pub const AFFIRMATIVE_ACTION_LABEL: &'static str = "affirmative_action_label";
    /// The `denial_action_label` UI element identifier (PaSO Proof Metadata §3.2).
    pub const DENIAL_ACTION_LABEL: &'static str = "denial_action_label";
    /// The `security_hint` UI element identifier (PaSO Proof Metadata §3.2): always plain text,
    /// displayed verbatim.
    pub const SECURITY_HINT: &'static str = "security_hint";

    /// An empty label map.
    #[must_use]
    pub fn new() -> Self {
        Self(FxHashMap::default())
    }

    /// Inserts or replaces a UI element label.
    pub fn insert(&mut self, key: impl Into<String>, value: Text) {
        let _previous = self.0.insert(key.into(), value);
    }

    /// Looks up a UI element label by key.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&Text> {
        self.0.get(key)
    }

    /// Whether the map holds no entries.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The number of entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Entries in deterministic lexicographical key order (for `ShownDigest` and canonical
    /// serialization).
    #[must_use]
    pub fn iter_sorted(&self) -> Vec<(&str, &Text)> {
        let mut entries: Vec<(&str, &Text)> = self.0.iter().map(|(k, v)| (k.as_str(), v)).collect();
        entries.sort_unstable_by_key(|(k, _)| *k);
        entries
    }
}

/// The wallet's default page UI labels, resolved exclusively from the wallet's own wording
/// ([`WalletText::RequestTitle`], [`WalletText::Share`], [`WalletText::Deny`]).
///
/// # Errors
///
/// `context` resolves no text for one of the wallet's default statements.
pub fn wallet_ui_labels(context: &Context) -> Result<UiLabels, ResolveError> {
    let mut labels = UiLabels::new();
    labels.insert(
        UiLabels::TRANSACTION_TITLE,
        context.resolve(&WalletText::RequestTitle)?,
    );
    labels.insert(
        UiLabels::AFFIRMATIVE_ACTION_LABEL,
        context.resolve(&WalletText::Share)?,
    );
    labels.insert(
        UiLabels::DENIAL_ACTION_LABEL,
        context.resolve(&WalletText::Deny)?,
    );
    Ok(labels)
}

/// Visual metadata of a credential or proof card (SD-JWT VC §7.1.1.1, OpenID4VCI §12.2.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CardVisual {
    /// The card's title.
    pub title: Text,
    /// The card's subtitle, such as its issuer name.
    pub subtitle: Option<Text>,
    /// Optional human-readable description from credential display metadata.
    pub description: Option<Text>,
    /// The card's icon (resolved logo at issuance, else [`crate::rows::Icon::DEFAULT`]).
    pub icon: CardImage,
    /// Optional CSS color string for card background.
    pub background_color: Option<String>,
    /// Optional CSS color string for card foreground text.
    pub text_color: Option<String>,
    /// Optional resolved background image from issuance metadata.
    pub background_image: Option<CardImage>,
}

/// What a format plug-in draws for a credential and the items an option discloses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DrawnCard {
    /// Credential or proof type identifier: `vct`, `docType`, or ZKP `system_id`.
    pub credential_type: String,
    /// The card's visual metadata.
    pub card: CardVisual,
    /// The disclosed claims or ZKP proof statements, those of every answerable option first.
    pub items: Vec<DisplayItem>,
}

/// What a transaction profile binds and renders for a query's transaction data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransactionBlock {
    /// Exact transaction type identifier (e.g. `"urn:paso:sca:global:payment:1"`,
    /// `"urn:eudi:sca:payment:1"`, `"https://cloudsignatureconsortium.org/2025/qes-approval"`).
    pub r#type: String,
    /// Open map of UI labels strictly from this transaction; `None` when the transaction defines
    /// none.
    pub ui_labels: Option<UiLabels>,
    /// The transaction's rendered items, each identified by path and optional `value_type`/`raw`.
    pub items: Vec<DisplayItem>,
}

/// A consent entry: the query's format, the drawn credential/proof card, and its bound transaction
/// block when present. Only the core's display step makes one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsentEntry {
    format: FormatId<'static>,
    drawn: DrawnCard,
    transaction: Option<TransactionBlock>,
}

impl ConsentEntry {
    /// Creates a consent entry from its format, drawn card, and optional transaction block.
    #[cfg(feature = "match")]
    pub(crate) const fn new(
        format: FormatId<'static>,
        drawn: DrawnCard,
        transaction: Option<TransactionBlock>,
    ) -> Self {
        Self {
            format,
            drawn,
            transaction,
        }
    }

    /// The Credential Format Identifier (e.g. `"dc+sd-jwt"`, `"mso_mdoc"`, `"zkp_req"`).
    #[must_use]
    pub const fn format(&self) -> &FormatId<'static> {
        &self.format
    }

    /// The drawn credential/proof card and disclosed items.
    #[must_use]
    pub const fn drawn(&self) -> &DrawnCard {
        &self.drawn
    }

    /// The card's visual metadata.
    #[must_use]
    pub const fn card(&self) -> &CardVisual {
        &self.drawn.card
    }

    /// The transaction block, when this entry authorizes a transaction.
    #[must_use]
    pub const fn transaction(&self) -> Option<&TransactionBlock> {
        self.transaction.as_ref()
    }
}
