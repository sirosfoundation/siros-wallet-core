//! Credential Manager's Standard and Payment entries, laid out from the core's consent entry
//! using caller-supplied [`PaymentMapping`]s.

use siros_i18n::Text;
use siros_openid4vp::consent::{
    CardVisual, ConsentEntry, CredentialOption, TransactionBlock, UiLabels,
};
use siros_openid4vp::rows::{DisplayItem, DisplayValue, Icon, ImageMedia};

use crate::display::StaticEntry;

/// Maps a transaction type to Android Credential Manager's `PaymentEntry`
/// (`AddPaymentEntryToSetV2`) by locating its counterparty and amount items by their
/// [`DisplayItem::id`] paths inside `TransactionBlock::items`.
///
/// The caller (matcher or wallet app) supplies the mappings for the payment schemes its build
/// registers (for example PaSO's `urn:paso:sca:global:payment:1` or TS12's
/// `urn:eudi:sca:payment:1`), keeping `siros-credman` independent of profile crates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PaymentMapping {
    /// Exact `TransactionBlock::r#type` identifier.
    pub transaction_type: &'static str,
    /// Object member path to the counterparty item (e.g. `&["payee", "name"]`).
    pub counterparty: &'static [&'static str],
    /// Object member path to the amount item (e.g. `&["amount"]`).
    pub amount: &'static [&'static str],
}

/// An icon of a media type Credential Manager draws. Only [`EntryIcon::of`] makes one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryIcon(Icon);

impl EntryIcon {
    /// The media types the matcher hands Credential Manager, which decodes an entry's icon from
    /// its bytes: PNG, which shows on a device (android-credman-sys ABI.md §5), and JPEG.
    pub const DRAWN: [ImageMedia; 2] = [ImageMedia::PNG, ImageMedia::JPEG];

    /// The card's icon when its media type is one of [`Self::DRAWN`]; the wallet's card icon
    /// otherwise, as for a card without a logo, since Credential Manager drops an entry without
    /// an icon (ABI.md §5).
    #[must_use]
    pub fn of(icon: &Icon) -> Self {
        if Self::DRAWN.contains(&icon.media) {
            Self(icon.clone())
        } else {
            Self(Icon::DEFAULT)
        }
    }

    /// The icon.
    #[must_use]
    pub const fn icon(&self) -> &Icon {
        &self.0
    }
}

/// A Standard entry (`AddEntryToSet`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StandardEntry {
    /// The icon: the card's.
    pub icon: EntryIcon,
    /// The title.
    pub title: Text,
    /// The subtitle.
    pub subtitle: Option<Text>,
    /// The warning: the transaction's `security_hint`.
    pub warning: Option<Text>,
    /// The items flattened into fields.
    pub items: Vec<DisplayItem>,
}

/// A Payment entry (`AddPaymentEntryToSetV2`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PaymentEntry {
    /// The merchant: the matched counterparty item's text.
    pub merchant: Text,
    /// The amount: the matched amount item's text.
    pub amount: Text,
    /// The payment method's name: the card's title.
    pub method_name: Text,
    /// The payment method's subtitle: the card's subtitle.
    pub method_subtitle: Option<Text>,
    /// The payment method's icon: the card's icon.
    pub method_icon: EntryIcon,
    /// The free text: the transaction's `security_hint`.
    pub additional_info: Option<Text>,
    /// The remaining items flattened into fields (counterparty and amount header items excluded).
    pub items: Vec<DisplayItem>,
}

/// The entry Credential Manager draws for a consent entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CredmanEntry {
    /// A Standard entry.
    Standard(StandardEntry),
    /// A Payment entry: a transaction matching a [`PaymentMapping`].
    Payment(PaymentEntry),
}

/// Clones `items` omitting any leaf or node matching either `counterparty` or `amount`.
fn without_header_items(
    items: &[DisplayItem],
    counterparty: &[&str],
    amount: &[&str],
) -> Vec<DisplayItem> {
    items
        .iter()
        .filter(|item| !item.matches_keys(counterparty) && !item.matches_keys(amount))
        .map(|item| DisplayItem {
            id: item.id.clone(),
            label: item.label.clone(),
            value: item.value.clone(),
            value_type: item.value_type.clone(),
            raw: item.raw.clone(),
            items: without_header_items(&item.items, counterparty, amount),
        })
        .collect()
}

/// Locates the counterparty and amount texts for `items` under `mapping`.
fn payment_texts<'a>(
    items: &'a [DisplayItem],
    mapping: &PaymentMapping,
) -> Option<(&'a Text, &'a Text)> {
    let merchant = DisplayItem::find_by_keys(items, mapping.counterparty)?
        .value
        .as_ref()
        .and_then(DisplayValue::text)?;
    let amount = DisplayItem::find_by_keys(items, mapping.amount)?
        .value
        .as_ref()
        .and_then(DisplayValue::text)?;
    Some((merchant, amount))
}

impl CredmanEntry {
    /// Builds a Credential Manager entry from a common [`CredentialOption`] and its slot's
    /// optional [`TransactionBlock`].
    #[must_use]
    pub fn of_option(
        option: &CredentialOption,
        transaction: Option<&TransactionBlock>,
        payments: &[PaymentMapping],
    ) -> Self {
        Self::compose(&option.card, &option.items, transaction, payments)
    }

    /// The card alone, or with the transaction's items before the card's, its `security_hint`,
    /// and for a transaction matching `payments` a Payment entry whose merchant and amount items
    /// leave the field list. The card stays the entry's identity.
    #[must_use]
    pub fn of(entry: &ConsentEntry, payments: &[PaymentMapping]) -> Self {
        Self::compose(
            entry.card(),
            &entry.drawn().items,
            entry.transaction(),
            payments,
        )
    }

    /// Shared layout from a card, its items, and an optional transaction block.
    fn compose(
        card: &CardVisual,
        card_items: &[DisplayItem],
        transaction: Option<&TransactionBlock>,
        payments: &[PaymentMapping],
    ) -> Self {
        let CardVisual {
            icon,
            title,
            subtitle,
            ..
        } = card.clone();
        let icon = EntryIcon::of(&icon.icon);
        let Some(transaction) = transaction else {
            return Self::Standard(StandardEntry {
                icon,
                title,
                subtitle,
                warning: None,
                items: card_items.to_vec(),
            });
        };
        let hint = transaction
            .ui_labels
            .as_ref()
            .and_then(|labels| labels.get(UiLabels::SECURITY_HINT))
            .cloned();
        let payment = payments
            .iter()
            .find(|mapping| mapping.transaction_type == transaction.r#type)
            .and_then(|mapping| {
                payment_texts(&transaction.items, mapping)
                    .map(|(merchant, amount)| (mapping, merchant.clone(), amount.clone()))
            });
        match payment {
            Some((mapping, merchant, amount)) => {
                let mut items =
                    without_header_items(&transaction.items, mapping.counterparty, mapping.amount);
                items.extend(card_items.iter().cloned());
                Self::Payment(PaymentEntry {
                    merchant,
                    amount,
                    method_name: title,
                    method_subtitle: subtitle,
                    method_icon: icon,
                    additional_info: hint,
                    items,
                })
            }
            None => {
                let mut items = transaction.items.clone();
                items.extend(card_items.iter().cloned());
                Self::Standard(StandardEntry {
                    icon,
                    title,
                    subtitle,
                    warning: hint,
                    items,
                })
            }
        }
    }

    /// A static entry's Standard entry: its card, no warning.
    #[must_use]
    pub fn of_static(entry: &StaticEntry) -> Self {
        let CardVisual {
            icon,
            title,
            subtitle,
            ..
        } = entry.card.clone();
        Self::Standard(StandardEntry {
            icon: EntryIcon::of(&icon.icon),
            title,
            subtitle,
            warning: None,
            items: entry.items.clone(),
        })
    }

    /// The entry's items, flattened into Credential Manager fields.
    #[must_use]
    pub fn items(&self) -> &[DisplayItem] {
        match self {
            Self::Standard(entry) => &entry.items,
            Self::Payment(entry) => &entry.items,
        }
    }

    /// The card's icon on the entry.
    #[must_use]
    pub const fn icon(&self) -> &EntryIcon {
        match self {
            Self::Standard(entry) => &entry.icon,
            Self::Payment(entry) => &entry.method_icon,
        }
    }
}
