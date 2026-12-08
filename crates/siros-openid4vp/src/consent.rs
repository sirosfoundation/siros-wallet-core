//! The consent entry as platform-neutral data, which the matcher's platform mapping and the
//! wallet UI lay out. A format plug-in draws a credential's [`DrawnCard`]. A transaction's profile
//! binds a [`TransactionBlock`], whose [`PaymentHeader`] holds what the End-User confirms. The
//! core's display step pairs them in a [`ConsentEntry`]. Every text is a [`Text`] the
//! presentation's `siros_i18n::Context` resolved.

use siros_explain::Explain;
use siros_i18n::{Context, ResolveError, Text};

use crate::claims::ConcretePath;
use crate::ids::FormatId;
#[cfg(feature = "match")]
pub use crate::matching::{
    ConsentPlan, ConsentPlans, ConsentSlot, CredentialOption, HandoffError, MAX_PLANS,
    PlanSelectionError, TooManyPlans, Unplanned,
};
use crate::rows::{CardImage, Colour, DisplayItem, DisplayValue, RawValue, WalletText};

/// The labels a consent shows, by their UI element identifier (PaSO Proof Metadata §3.2). A set
/// always holds a title, a confirm action and a denial action. A rulebook may define more
/// identifiers (Proof Metadata §3.2). [`Self::SECURITY_HINT`] is plain text (Proof Metadata §3.2),
/// shown exactly as written (PaSO View §2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UiLabels {
    title: Text,
    confirm: Text,
    deny: Text,
    /// The labels of the other identifiers, in identifier order.
    others: Vec<(String, Text)>,
}

impl UiLabels {
    /// The transaction's title.
    pub const TRANSACTION_TITLE: &'static str = "transaction_title";
    /// The confirm action.
    pub const AFFIRMATIVE_ACTION_LABEL: &'static str = "affirmative_action_label";
    /// The denial action.
    pub const DENIAL_ACTION_LABEL: &'static str = "denial_action_label";
    /// The security hint.
    pub const SECURITY_HINT: &'static str = "security_hint";

    /// The set of a title, a confirm action and a denial action.
    #[must_use]
    pub const fn of(title: Text, confirm: Text, deny: Text) -> Self {
        Self {
            title,
            confirm,
            deny,
            others: Vec::new(),
        }
    }

    /// Sets the label of `key`, replacing the one it held.
    pub fn insert(&mut self, key: impl Into<String>, value: Text) {
        let key = key.into();
        match key.as_str() {
            Self::TRANSACTION_TITLE => self.title = value,
            Self::AFFIRMATIVE_ACTION_LABEL => self.confirm = value,
            Self::DENIAL_ACTION_LABEL => self.deny = value,
            _ => match self.others.iter_mut().find(|(known, _)| *known == key) {
                Some((_, label)) => *label = value,
                None => {
                    self.others.push((key, value));
                    self.others.sort_unstable_by(|(a, _), (b, _)| a.cmp(b));
                }
            },
        }
    }

    /// The title.
    #[must_use]
    pub const fn title(&self) -> &Text {
        &self.title
    }

    /// The confirm action.
    #[must_use]
    pub const fn confirm(&self) -> &Text {
        &self.confirm
    }

    /// The denial action.
    #[must_use]
    pub const fn deny(&self) -> &Text {
        &self.deny
    }

    /// The label of `key`.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&Text> {
        match key {
            Self::TRANSACTION_TITLE => Some(&self.title),
            Self::AFFIRMATIVE_ACTION_LABEL => Some(&self.confirm),
            Self::DENIAL_ACTION_LABEL => Some(&self.deny),
            _ => self
                .others
                .binary_search_by(|(known, _)| known.as_str().cmp(key))
                .ok()
                .and_then(|at| self.others.get(at))
                .map(|(_, label)| label),
        }
    }

    /// The labels in identifier order.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &Text)> {
        let mut labels: Vec<(&str, &Text)> = [
            (Self::TRANSACTION_TITLE, &self.title),
            (Self::AFFIRMATIVE_ACTION_LABEL, &self.confirm),
            (Self::DENIAL_ACTION_LABEL, &self.deny),
        ]
        .into_iter()
        .chain(self.others.iter().map(|(key, label)| (key.as_str(), label)))
        .collect();
        labels.sort_unstable_by_key(|(key, _)| *key);
        labels.into_iter()
    }
}

/// The wallet's labels of a request without a transaction: [`WalletText::RequestTitle`],
/// [`WalletText::Share`] and [`WalletText::Deny`]. A transaction's labels are its
/// [`TransactionBlock::ui_labels`].
///
/// # Errors
///
/// `context` resolves no text for one of the wallet's statements.
pub fn wallet_ui_labels(context: &Context) -> Result<UiLabels, ResolveError> {
    Ok(UiLabels::of(
        context.resolve(&WalletText::RequestTitle)?,
        context.resolve(&WalletText::Share)?,
        context.resolve(&WalletText::Deny)?,
    ))
}

/// What a credential's card shows beside its items (OpenID4VCI 1.0 §12.2.4; SD-JWT VC §8.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CardVisual {
    /// The title.
    pub title: Text,
    /// The subtitle, such as the issuer's name.
    pub subtitle: Option<Text>,
    /// The display entry's `description`.
    pub description: Option<Text>,
    /// The logo resolved at issuance, else [`crate::rows::Icon::DEFAULT`].
    pub icon: CardImage,
    /// The background colour.
    pub background_color: Option<Colour>,
    /// The text colour.
    pub text_color: Option<Colour>,
    /// The background image resolved at issuance.
    pub background_image: Option<CardImage>,
}

/// What a format plug-in draws for a credential and the items an option discloses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DrawnCard {
    /// The credential's type: its `vct`, its `docType`, or a proof's `system_id`.
    pub credential_type: String,
    /// The card.
    pub card: CardVisual,
    /// The items, those of every answerable option first.
    pub items: Vec<DisplayItem>,
}

/// What a profile binds for a query's transaction data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransactionBlock {
    /// The transaction data type (OpenID4VP 1.0 §5.1).
    pub r#type: String,
    /// The labels the consent shows: the title, the confirm and denial actions, and any other the
    /// transaction gives. The profile words each of the three the transaction lacks. The denial is
    /// the wallet's [`WalletText::Deny`] (PaSO Proof Metadata §3.2).
    pub ui_labels: UiLabels,
    /// The items, in the order they show. The payment header's two items stay out.
    pub items: Vec<DisplayItem>,
    /// The payment header the profile decided; `None` for a transaction that presents no payment.
    pub payment: Option<PaymentHeader>,
}

/// The items that show the payee and the amount the End-User confirms (PSD2 RTS Art. 5(1)(a)).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PaymentHeader {
    /// The counterparty's item: a payee, a merchant.
    pub counterparty: HeaderItem,
    /// The amount's item.
    pub amount: HeaderItem,
}

/// An item of a payment header: a leaf whose value is a text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeaderItem {
    /// The concrete path (OpenID4VP 1.0 §7.1) of the payload element the item shows.
    pub id: ConcretePath<'static>,
    /// The label.
    pub label: Text,
    /// The value's text.
    pub value: Text,
    /// The kind of value.
    pub value_type: Option<&'static str>,
    /// The value as its `value_type` reads it.
    pub raw: Option<RawValue>,
}

/// A display item that is no leaf showing a text, which a payment header cannot hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error, Explain)]
#[error("a payment header's item is no leaf showing a text")]
#[explain(id = "payment_header.item")]
pub struct NotHeaderItem;

impl HeaderItem {
    /// `item`, a leaf showing a text.
    ///
    /// # Errors
    ///
    /// [`NotHeaderItem`]: `item` shows an image or no value, or it holds items.
    pub fn of(item: DisplayItem) -> Result<Self, NotHeaderItem> {
        let DisplayItem {
            id,
            label,
            value: Some(DisplayValue::Text(value)),
            value_type,
            raw,
            items,
        } = item
        else {
            return Err(NotHeaderItem);
        };
        if !items.is_empty() {
            return Err(NotHeaderItem);
        }
        Ok(Self {
            id,
            label,
            value,
            value_type,
            raw,
        })
    }
}

/// A consent entry: the query's format, the drawn card, and the transaction it authorizes. Only
/// the core's display step makes one, so a platform mapping reads entries it cannot write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsentEntry {
    format: FormatId<'static>,
    drawn: DrawnCard,
    transaction: Option<TransactionBlock>,
}

impl ConsentEntry {
    /// The entry of a card and its transaction.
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

    /// The query's Credential Format Identifier.
    #[must_use]
    pub const fn format(&self) -> &FormatId<'static> {
        &self.format
    }

    /// The card and its items, the entry's identity.
    #[must_use]
    pub const fn drawn(&self) -> &DrawnCard {
        &self.drawn
    }

    /// The transaction the entry authorizes.
    #[must_use]
    pub const fn transaction(&self) -> Option<&TransactionBlock> {
        self.transaction.as_ref()
    }
}
