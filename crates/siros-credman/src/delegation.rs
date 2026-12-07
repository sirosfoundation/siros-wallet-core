//! A9 and K4: whether a set of the consent display needs the wallet's display, and the delegation
//! the matcher sends for its entries. A set of a request without `transaction_data`, whose entries
//! Credential Manager's own display shows whole, of credentials the wallet presents from its
//! background service, with nothing left to choose, needs no wallet display; the matcher then
//! sends `Full` delegation, and the wallet fulfils from its background service.

use siros_explain::Explain;
use siros_openid4vp::ids::CredentialId;
use siros_openid4vp::refusal::ErrorCode;
use siros_openid4vp::request::Request;

use crate::display::Choice;
use crate::entry::{CredmanEntry, PaymentEntry, StandardEntry};
use crate::field::{Extent, Field, NoName};

/// The credentials the app declares presentable without the wallet's UI: each key signs without
/// user interaction, and the wallet's background service answers.
#[derive(Debug, Clone, Copy)]
pub struct Presentable<'p>(pub &'p [CredentialId<'p>]);

/// Whether the request carries `transaction_data`, which the End-User confirms on the wallet's
/// display (T5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TransactionData {
    /// No `transaction_data`.
    Absent,
    /// `transaction_data` entries.
    Carried,
}

impl TransactionData {
    /// Whether the request carries `transaction_data`.
    #[must_use]
    pub fn of(request: &Request<'_>) -> Self {
        if request.entries().is_empty() {
            Self::Absent
        } else {
            Self::Carried
        }
    }
}

/// Whether Credential Manager showed everything a set's entries carry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HostDisplay {
    /// It showed every text of the entries.
    Full,
    /// Its display level left text of an entry out (`display_skipped`).
    Skipped,
}

/// What A9 judges a set by, apart from Credential Manager's display level. Only [`SetFacts::of`]
/// makes one, from the set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SetFacts {
    presentable: bool,
    transactions: TransactionData,
    settled: bool,
    whole: bool,
}

/// Whether a set needs the wallet's display (A9).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WalletDisplay {
    /// The End-User consents on Credential Manager's display alone, and the wallet presents
    /// from its background service.
    NotNeeded,
    /// The End-User consents on the wallet's display.
    Needed,
}

/// The delegation the matcher sends for every entry of a set (K4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Delegation {
    /// `Full`: Credential Manager keeps its display, and the wallet fulfils from its background
    /// service.
    Full,
    /// No delegation: the wallet's display opens.
    None,
}

/// How the wallet fulfils a selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Fulfilment {
    /// On its own display, where the End-User consented.
    WalletUi,
    /// From its background service, after the End-User consented on Credential Manager's
    /// display, which showed the set's entries as this says.
    Background(HostDisplay),
}

/// A background fulfilment refused: the set needs the wallet's display (A9).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error, Explain)]
#[explain(id = "fulfilment.needed")]
#[error("the set needs the wallet's display")]
pub struct WalletDisplayNeeded;

impl WalletDisplayNeeded {
    /// The error the wallet answers with: `access_denied` (RFC 6749 §4.1.2.1), as for a declined
    /// consent.
    #[must_use]
    pub const fn code(&self) -> ErrorCode {
        ErrorCode::ACCESS_DENIED
    }
}

impl SetFacts {
    /// The facts of a set of the display of a request carrying `transactions`, its static entries
    /// left out: they disclose nothing. An entry shows whole when every field [`crate::emit`]
    /// draws for it is whole. A Payment entry's merchant and amount are no fields.
    ///
    /// # Errors
    ///
    /// [`NoName`]: an item's label holds no visible character, so its entry does not emit.
    pub fn of(
        set: &[Vec<Choice<'_>>],
        presentable: Presentable<'_>,
        transactions: TransactionData,
    ) -> Result<Self, NoName> {
        let entries = || {
            set.iter().flatten().filter_map(|choice| match choice {
                Choice::Option {
                    option,
                    transaction,
                } => Some((*option, *transaction)),
                Choice::Static(_) | Choice::Nothing => None,
            })
        };
        let mut whole = true;
        for (option, transaction) in entries() {
            let (CredmanEntry::Standard(StandardEntry { items, .. })
            | CredmanEntry::Payment(PaymentEntry { items, .. })) =
                CredmanEntry::of_option(&option, transaction);
            let fields = Field::flatten(&items)?;
            whole &= fields.iter().all(|field| field.extent() == Extent::Whole);
        }
        Ok(Self {
            presentable: entries()
                .all(|(option, _)| presentable.0.contains(option.credential_id())),
            transactions,
            settled: set.iter().all(|slot| slot.len() == 1),
            whole,
        })
    }

    /// Every entry's credential is presentable without the wallet's UI.
    #[must_use]
    pub const fn presentable(&self) -> bool {
        self.presentable
    }

    /// Whether the request carries `transaction_data`.
    #[must_use]
    pub const fn transactions(&self) -> TransactionData {
        self.transactions
    }

    /// Every slot holds one choice: the End-User chooses nothing, neither an addition nor a
    /// subset of a `multiple` query's candidates.
    #[must_use]
    pub const fn settled(&self) -> bool {
        self.settled
    }

    /// Every row of every entry shows as a field, whole.
    #[must_use]
    pub const fn whole(&self) -> bool {
        self.whole
    }
}

impl WalletDisplay {
    /// A9: none of the wallet's when every entry's credential is presentable without its UI, the
    /// request carries no `transaction_data`, nothing is left to choose, every row shows whole,
    /// and Credential Manager showed everything.
    #[must_use]
    pub const fn of(facts: SetFacts, host: HostDisplay) -> Self {
        let SetFacts {
            presentable,
            transactions,
            settled,
            whole,
        } = facts;
        if presentable
            && matches!(transactions, TransactionData::Absent)
            && settled
            && whole
            && matches!(host, HostDisplay::Full)
        {
            Self::NotNeeded
        } else {
            Self::Needed
        }
    }
}

impl Delegation {
    /// K4: `Full` for a set that needs no wallet display, none otherwise.
    #[must_use]
    pub const fn of(display: WalletDisplay) -> Self {
        match display {
            WalletDisplay::NotNeeded => Self::Full,
            WalletDisplay::Needed => Self::None,
        }
    }
}

impl Fulfilment {
    /// A9 in the wallet: a background fulfilment of a set with `facts` is refused when the set
    /// needs the wallet's display. On the wallet's display every set stands.
    ///
    /// # Errors
    ///
    /// [`WalletDisplayNeeded`]: a background fulfilment of a set that needs the wallet's display.
    pub const fn check(self, facts: SetFacts) -> Result<(), WalletDisplayNeeded> {
        let Self::Background(host) = self else {
            return Ok(());
        };
        match WalletDisplay::of(facts, host) {
            WalletDisplay::NotNeeded => Ok(()),
            WalletDisplay::Needed => Err(WalletDisplayNeeded),
        }
    }
}
