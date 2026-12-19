//! Android Credential Manager entry sets (android-credman-sys ABI §5).
//!
//! Use the matcher's typed host ABI for both entry kinds. The ABI reports text omitted by
//! the host level in `display_skipped`. Fields can also have been clipped before the host
//! sees them. `data.display_complete` accounts for both. A9 and K4 apply to the entire set.

/// The same typed matcher ABI the picker uses. On Wasm, connect once with `abi::Host::connect()`.
pub use android_credman as abi;
use android_credman::{
    AnyEntry, C8String, C8StringExt, DelegationType, EntrySet, Payment, PaymentDisplay, SetEntry,
    SetSink, Slot, VerificationDisplay,
};
use siros_i18n::Context;
use siros_openid4vp::{json::Node, request::Request};

use crate::{
    Delegation, Display, DisplaySet, Emitted, EntryIcon, Extent, Field, Fulfilment, HostDisplay,
    NoName, NotEmitted, Presentable, Selection, SetFacts, SetIndex, Shown, TransactionData,
    WalletDisplay, WalletDisplayNeeded, emit,
};

/// An offer could not be sent. Nothing has been added to Credential Manager.
#[derive(Debug, thiserror::Error, siros_explain::Explain)]
pub enum SendError {
    /// Entry sets require host level 2 (Android matcher ABI §5).
    #[error("the host has no entry sets")]
    #[explain(id = "android.unsupported")]
    Unsupported,
    /// The wallet could not supply a nonempty icon from its registration.
    #[error("no bytes for a picker icon")]
    #[explain(id = "android.icon")]
    Icon,
    /// A set or slot is empty, or an id is not unique and representable on the host.
    #[error("invalid picker choices")]
    #[explain(id = "android.choices")]
    Choices,
    /// A lossless C string is required for every piece of text sent through the ABI.
    #[error("picker text contains a NUL")]
    #[explain(id = "android.text")]
    Text,
    /// The entry's display could not be resolved.
    #[error(transparent)]
    Display(#[from] NotEmitted),
    /// A label cannot name a field.
    #[error(transparent)]
    Field(#[from] NoName),
}

/// The display and the wallet facts for this invocation. The icon callback reads the
/// registered assets, including the default card and the empty choice, without network I/O.
pub struct Picker<'a> {
    /// Credential Manager's sets, made from this request's consent plans.
    pub display: &'a Display<'a>,
    /// The context opened from the registration.
    pub context: &'a Context<'a>,
    /// The request that produced the display.
    pub request: &'a Request<'a>,
    /// Credentials whose keys the wallet allows its background service to use.
    pub presentable: Presentable<'a>,
}

impl Picker<'_> {
    /// Send this offer to the connected Android host, using its reported ABI level.
    ///
    /// # Errors
    ///
    /// [`SendError`] if entry sets are unavailable or the offer cannot be shown.
    #[cfg(target_arch = "wasm32")]
    pub fn send<'i>(
        &self,
        host: &android_credman::Host,
        icon: impl FnMut(&EntryIcon) -> Option<&'i [u8]>,
    ) -> Result<(), SendError> {
        let mut sets = host.entry_sets().ok_or(SendError::Unsupported)?;
        self.send_to(&mut sets, host.credman().level(), icon)
    }

    /// The same operation over a host's set sink. All fallible conversions precede the
    /// first host call so a missing icon cannot silently narrow the wallet's offer.
    ///
    /// # Errors
    ///
    /// [`SendError`] for an unsupported level, invalid display, id or icon.
    pub fn send_to<'i>(
        &self,
        sink: &mut impl SetSink,
        level: u32,
        mut icon: impl FnMut(&EntryIcon) -> Option<&'i [u8]>,
    ) -> Result<(), SendError> {
        if level < 2 {
            return Err(SendError::Unsupported);
        }
        let emission = emit(self.display, self.context)?;
        let transactions = TransactionData::of(self.request);
        let mut sets = Vec::new();
        for (slots, choices) in emission.sets().iter().zip(self.display.sets()) {
            let facts = SetFacts::of(choices, self.presentable, transactions)?;
            let mut rows = Vec::new();
            for slot in slots {
                let entries = slot
                    .iter()
                    .map(|item| Entry::new(item, &mut icon))
                    .collect::<Result<Vec<_>, _>>()?;
                let mut ids: Vec<_> = entries.iter().map(|e| e.id.as_str()).collect();
                ids.sort_unstable();
                ids.dedup();
                if entries.is_empty() || entries.len() != ids.len() {
                    return Err(SendError::Choices);
                }
                rows.push(entries);
            }
            if rows.is_empty() {
                return Err(SendError::Choices);
            }
            sets.push((facts, rows));
        }
        for (index, (facts, slots)) in sets.iter().enumerate() {
            send_set(sink, level, index, *facts, slots);
        }
        Ok(())
    }
}

/// Storage for strings borrowed by the ABI during one synchronous emission.
struct Entry<'i> {
    id: C8String,
    icon: &'i [u8],
    title: C8String,
    subtitle: Option<C8String>,
    hint: Option<C8String>,
    payment: Option<(C8String, C8String)>,
    fields: Vec<(C8String, Option<C8String>)>,
    whole: bool,
}

impl<'i> Entry<'i> {
    fn new(
        item: &Emitted,
        icon: &mut impl FnMut(&EntryIcon) -> Option<&'i [u8]>,
    ) -> Result<Self, SendError> {
        fn text(value: &str) -> Result<C8String, SendError> {
            let mut s = C8String::new();
            s.push_str(value).map_err(|_| SendError::Text)?;
            Ok(s)
        }
        let (id, asset, title, subtitle, hint, payment, fields) = match item {
            Emitted::Nothing { id, icon, title } => (id, icon, title, None, None, None, &[][..]),
            Emitted::Entry {
                id,
                shown: Shown::Standard(s),
            } => (
                id,
                &s.icon,
                &s.title,
                s.subtitle.as_deref(),
                s.warning.as_deref(),
                None,
                s.fields.as_slice(),
            ),
            Emitted::Entry {
                id,
                shown: Shown::Payment(p),
            } => (
                id,
                &p.method_icon,
                &p.method_name,
                p.method_subtitle.as_deref(),
                p.additional_info.as_deref(),
                Some((text(&p.merchant)?, text(&p.amount)?)),
                p.fields.as_slice(),
            ),
        };
        if id.as_str().is_empty() {
            return Err(SendError::Choices);
        }
        Ok(Self {
            id: text(id.as_str())?,
            icon: icon(asset)
                .filter(|bytes| !bytes.is_empty())
                .ok_or(SendError::Icon)?,
            title: text(title)?,
            subtitle: subtitle.map(text).transpose()?,
            hint: hint.map(text).transpose()?,
            payment,
            fields: fields
                .iter()
                .map(|f| {
                    Ok((
                        text(f.name().as_str())?,
                        f.value().map(|v| text(v.as_str())).transpose()?,
                    ))
                })
                .collect::<Result<_, SendError>>()?,
            whole: fields.iter().all(|f: &Field| f.extent() == Extent::Whole),
        })
    }

    fn entry(&self) -> SetEntry<'_, AnyEntry<'_>> {
        let kind = match &self.payment {
            Some((merchant, amount)) => AnyEntry::Payment(Payment {
                display: PaymentDisplay {
                    merchant_name: merchant,
                    transaction_amount: amount,
                    payment_method_name: &self.title,
                    payment_method_subtitle: self.subtitle.as_deref(),
                    payment_method_icon: self.icon,
                    bank_icon: None,
                    payment_provider_icon: None,
                },
                additional_info: self.hint.as_deref(),
            }),
            None => AnyEntry::Verification(VerificationDisplay {
                icon: self.icon,
                title: &self.title,
                subtitle: self.subtitle.as_deref(),
                warning: self.hint.as_deref(),
                disclaimer: None,
            }),
        };
        SetEntry::new(&self.id, kind)
    }
}

// K4 assigns one delegation to all alternatives. Only level 7 can actually send it.
// The host adds host_level and display_skipped around our data (ABI §5).
fn send_set(
    sink: &mut impl SetSink,
    level: u32,
    index: usize,
    facts: SetFacts,
    slots: &[Vec<Entry<'_>>],
) {
    let complete = |e: &Entry| e.whole && !e.entry().display_skipped(level);
    let shown = if slots.iter().flatten().all(complete) {
        HostDisplay::Full
    } else {
        HostDisplay::Skipped
    };
    let full = DelegatingHost::at(level).is_some()
        && Delegation::of(WalletDisplay::of(facts, shown)) == Delegation::Full;
    let delegation = if full {
        DelegationType::Full
    } else {
        DelegationType::NoDelegation
    };
    let storage: Vec<Vec<_>> = slots
        .iter()
        .enumerate()
        .map(|(slot, entries)| {
            entries.iter().map(|e| {
                let data = C8String::from_str_lossy(&format!(
                    r#"{{"set":{index},"slot":{slot},"display_complete":{},"wallet_ui_required":{}}}"#,
                    complete(e), !full
                ));
                let fields: Vec<_> = e.fields.iter().map(|(name, value)| abi::Field {
                    name,
                    value: value.as_deref(),
                }).collect();
                (e, data, fields)
            }).collect()
        })
        .collect();
    let entries: Vec<Vec<_>> = storage
        .iter()
        .map(|slot| {
            slot.iter()
                .map(|(e, data, fields)| {
                    e.entry()
                        .with_fields(fields)
                        .with_data(data)
                        .with_delegation(delegation)
                })
                .collect()
        })
        .collect();
    // send_to has already checked that every slot has at least one entry.
    let slots: Vec<_> = entries
        .iter()
        .filter_map(|row| {
            row.split_first()
                .map(|(first, rest)| Slot::with_alternatives(first, rest))
        })
        .collect();
    if let Some((first, rest)) = slots.split_first() {
        let id = C8String::from_str_lossy(&index.to_string());
        sink.add_entry_set(&EntrySet::new(&id, *first, rest));
    }
}

/// ABI §5. Only a host that can actually send delegation may return a
/// background selection. Every slot must originate from that same host level.
#[derive(Clone, Copy, PartialEq, Eq)]
struct DelegatingHost(u32);

impl DelegatingHost {
    fn at(level: u32) -> Option<Self> {
        (level >= 7).then_some(Self(level))
    }

    fn from_slot(set: SetIndex, slot: usize, metadata: &str) -> Option<Self> {
        // The small host envelope is extensible. Limit it before parsing
        // and accept only the unsigned integer spelling used by the ABI.
        if metadata.len() > 1024 {
            return None;
        }
        let entry = Node::parse(metadata).ok()?;
        let data = entry.get("data")?;
        let unsigned = |value: &Node<'_>| match value {
            Node::Number(n) => n.as_u64().filter(|_| !n.text().starts_with('-')),
            _ => None,
        };
        if entry.get("display_skipped")? != &Node::Bool(false)
            || data.get("display_complete")? != &Node::Bool(true)
            || data.get("wallet_ui_required")? != &Node::Bool(false)
            || unsigned(data.get("set")?)? != set.position() as u64
            || unsigned(data.get("slot")?)? != slot as u64
        {
            return None;
        }
        Self::at(u32::try_from(unsigned(entry.get("host_level")?)?).ok()?)
    }
}

impl<'p> DisplaySet<'_, 'p> {
    /// Recheck a selection in the wallet's background service (A9). Rebuild this set
    /// from the current wallet and original request. Each pair is the platform's entry
    /// id and metadata for one slot, in order. Never use these hints as proof of consent.
    ///
    /// # Errors
    ///
    /// [`WalletDisplayNeeded`] when the wallet must obtain consent in its own UI.
    pub fn select_background(
        &self,
        request: &Request<'_>,
        presentable: Presentable<'_>,
        selected: &[(&str, &str)],
    ) -> Result<Selection<'p>, WalletDisplayNeeded> {
        let facts = SetFacts::of(self.slots(), presentable, TransactionData::of(request))
            .map_err(|_| WalletDisplayNeeded)?;
        // A9 checks the credential fields. The Android offer also accounts for static
        // notices, so recheck their clipping here even if the returned flags claim full.
        for choice in self.slots().iter().flatten() {
            if let crate::Choice::Static(notice) = choice {
                let fields = Field::flatten(&notice.items).map_err(|_| WalletDisplayNeeded)?;
                if fields.iter().any(|f| f.extent() != Extent::Whole) {
                    return Err(WalletDisplayNeeded);
                }
            }
        }
        Fulfilment::Background(HostDisplay::Full).check(facts)?;
        if selected.len() != self.slots().len() {
            return Err(WalletDisplayNeeded);
        }
        let mut ids = Vec::with_capacity(selected.len());
        let mut host = None;
        for (slot, (id, metadata)) in selected.iter().enumerate() {
            let from = DelegatingHost::from_slot(self.index(), slot, metadata)
                .ok_or(WalletDisplayNeeded)?;
            if host.replace(from).is_some_and(|prior| prior != from) {
                return Err(WalletDisplayNeeded);
            }
            ids.push(*id);
        }
        self.select(&ids).map_err(|_| WalletDisplayNeeded)
    }
}
