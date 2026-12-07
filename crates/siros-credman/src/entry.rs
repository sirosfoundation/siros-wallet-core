//! Credential Manager's Standard and Payment entries, laid out from the core's consent entry. A
//! transaction with a payment header becomes a Payment entry.

use siros_i18n::Text;
use siros_openid4vp::consent::{
    CardVisual, ConsentEntry, CredentialOption, DrawnCard, PaymentHeader, TransactionBlock,
    UiLabels,
};
use siros_openid4vp::rows::{DisplayItem, Icon, ImageMedia};

use crate::display::StaticEntry;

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
    /// The merchant: the text of the payment header's counterparty item.
    pub merchant: Text,
    /// The amount: the text of the payment header's amount item.
    pub amount: Text,
    /// The payment method's name: the card's title.
    pub method_name: Text,
    /// The payment method's subtitle: the card's subtitle.
    pub method_subtitle: Option<Text>,
    /// The payment method's icon: the card's icon.
    pub method_icon: EntryIcon,
    /// The free text: the transaction's `security_hint`.
    pub additional_info: Option<Text>,
    /// The items flattened into fields: the transaction's, which leave out the header's two, then
    /// the card's.
    pub items: Vec<DisplayItem>,
}

/// The entry Credential Manager draws for a consent entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CredmanEntry {
    /// A Standard entry.
    Standard(StandardEntry),
    /// A Payment entry: a transaction with a payment header.
    Payment(PaymentEntry),
}

impl CredmanEntry {
    /// Builds a Credential Manager entry from a common [`CredentialOption`] and its slot's
    /// optional [`TransactionBlock`].
    #[must_use]
    pub fn of_option(
        option: &CredentialOption<'_>,
        transaction: Option<&TransactionBlock>,
    ) -> Self {
        Self::compose(option.drawn(), transaction)
    }

    /// The card alone, or with the transaction's items before the card's and its `security_hint`.
    /// A transaction with a payment header becomes a Payment entry, whose merchant and amount are
    /// the texts of the header's items. The card stays the entry's identity.
    #[must_use]
    pub fn of(entry: &ConsentEntry) -> Self {
        Self::compose(entry.drawn(), entry.transaction())
    }

    /// Shared layout from a drawn card and an optional transaction block.
    fn compose(drawn: &DrawnCard, transaction: Option<&TransactionBlock>) -> Self {
        let CardVisual {
            icon,
            title,
            subtitle,
            ..
        } = &drawn.card;
        let (icon, title, subtitle) = (EntryIcon::of(&icon.icon), title.clone(), subtitle.clone());
        let Some(transaction) = transaction else {
            return Self::Standard(StandardEntry {
                icon,
                title,
                subtitle,
                warning: None,
                items: drawn.items.clone(),
            });
        };
        let hint = transaction.ui_labels.get(UiLabels::SECURITY_HINT).cloned();
        let items = transaction
            .items
            .iter()
            .chain(&drawn.items)
            .cloned()
            .collect();
        match &transaction.payment {
            Some(PaymentHeader {
                counterparty,
                amount,
            }) => Self::Payment(PaymentEntry {
                merchant: counterparty.value.clone(),
                amount: amount.value.clone(),
                method_name: title,
                method_subtitle: subtitle,
                method_icon: icon,
                additional_info: hint,
                items,
            }),
            None => Self::Standard(StandardEntry {
                icon,
                title,
                subtitle,
                warning: hint,
                items,
            }),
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
        } = &entry.card;
        Self::Standard(StandardEntry {
            icon: EntryIcon::of(&icon.icon),
            title: title.clone(),
            subtitle: subtitle.clone(),
            warning: None,
            items: entry.items.clone(),
        })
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
