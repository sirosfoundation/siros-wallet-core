// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
use std::io::{Read, Seek, SeekFrom};

use android_credman::{
    AnyEntry, C8String, C8StringExt, DelegationType, EntrySet, Field, Payment, PaymentDisplay,
    SetEntry, SetSink, Slot, VerificationDisplay,
};
use rustc_hash::{FxHashMap, FxHashSet};

use crate::query::{self, Function, Selector};
use crate::snapshot::{
    HEADER, Index, Label, MAGIC, MAX_BYTES, MAX_INDEX, MAX_LABEL, Row, Span, safe_text,
};
use crate::{Error, Error::InvalidSnapshot, Reference};

#[cfg(target_arch = "wasm32")]
#[unsafe(no_mangle)]
pub extern "C" fn _start() {
    let host = android_credman::Host::connect();
    let Some(mut sink) = host.entry_sets() else {
        return;
    };
    let mut source = android_credman::CredentialReader::new(host);
    let _ = discover(&host.request(), &mut source, &mut sink);
}

impl From<std::io::Error> for Error {
    fn from(_: std::io::Error) -> Self {
        InvalidSnapshot
    }
}

struct Directory {
    index: Index,
    start: usize,
    end: usize,
}

impl Directory {
    fn read(source: &mut (impl Read + Seek)) -> Result<Self, Error> {
        let size = source.seek(SeekFrom::End(0))?;
        source.rewind()?;
        let mut header = [0; HEADER];
        source.read_exact(&mut header)?;
        let ([magic, len, end], []) = header.as_chunks::<4>() else {
            return Err(InvalidSnapshot);
        };
        if *magic != MAGIC {
            return Err(InvalidSnapshot);
        }
        let len = u32::from_le_bytes(*len) as usize;
        let end = u32::from_le_bytes(*end) as usize;
        if size != end as u64 || len > MAX_INDEX || end > MAX_BYTES || HEADER + len > end {
            return Err(InvalidSnapshot);
        }
        let mut table = vec![0; len];
        source.read_exact(&mut table)?;
        let index: Index = serde_json::from_slice(&table).map_err(|_| InvalidSnapshot)?;
        if index
            .rows
            .iter()
            .flat_map(|row| &row.types)
            .any(|&id| id as usize >= index.types.len())
        {
            return Err(InvalidSnapshot);
        }
        Ok(Self {
            index,
            start: HEADER + len,
            end,
        })
    }

    fn candidates(&self, selector: &Selector) -> Vec<usize> {
        self.index
            .rows
            .iter()
            .enumerate()
            .filter_map(|(id, row)| {
                let format = selector.format.is_none_or(|f| f == row.format);
                let plausible = selector.types.is_empty()
                    || row.types.is_empty()
                    || row.types.iter().any(|&t| {
                        self.index
                            .types
                            .get(t as usize)
                            .is_some_and(|kind| selector.types.contains(kind))
                    });
                (format && plausible).then_some(id)
            })
            .collect()
    }
}

// Merge adjacent reads only. A gap may contain another issuer's logo or IDs.
struct Pool(Vec<(usize, Vec<u8>)>);

impl Pool {
    fn read<'a>(
        source: &mut (impl Read + Seek),
        directory: &Directory,
        rows: impl Iterator<Item = &'a Row>,
    ) -> Result<Self, Error> {
        let mut spans: Vec<_> = rows
            .flat_map(|r| {
                [
                    r.title.span(),
                    r.issuer.and_then(Label::span),
                    Some(r.icon),
                    Some(r.references),
                ]
                .into_iter()
                .flatten()
            })
            .collect();
        spans.sort_unstable();
        spans.dedup();
        let mut runs: Vec<std::ops::Range<usize>> = Vec::new();
        for Span(offset, len) in spans {
            let start = offset as usize;
            let end = start.checked_add(len as usize).ok_or(InvalidSnapshot)?;
            if len == 0 || end > directory.end - directory.start {
                return Err(InvalidSnapshot);
            }
            if let Some(run) = runs.last_mut() {
                if start < run.end {
                    return Err(InvalidSnapshot);
                }
                if start == run.end {
                    run.end = end;
                    continue;
                }
            }
            runs.push(start..end);
        }
        let mut chunks = Vec::with_capacity(runs.len());
        for run in runs {
            let _ = source.seek(SeekFrom::Start((directory.start + run.start) as u64))?;
            let mut bytes = vec![0; run.len()];
            source.read_exact(&mut bytes)?;
            chunks.push((run.start, bytes));
        }
        Ok(Self(chunks))
    }

    fn bytes(&self, Span(offset, len): Span) -> Result<&[u8], Error> {
        let offset = offset as usize;
        let next = self.0.partition_point(|(start, _)| *start <= offset);
        let (start, bytes) = self
            .0
            .get(next.checked_sub(1).ok_or(InvalidSnapshot)?)
            .ok_or(InvalidSnapshot)?;
        let from = offset - start;
        bytes.get(from..from + len as usize).ok_or(InvalidSnapshot)
    }

    fn label(&self, label: Label, index: &Index) -> Result<C8String, Error> {
        let text = match label {
            Label::Text(span) => {
                std::str::from_utf8(self.bytes(span)?).map_err(|_| InvalidSnapshot)?
            }
            Label::Type(id) => index
                .types
                .get(id as usize)
                .ok_or(InvalidSnapshot)?
                .as_str(),
        };
        if text.len() > MAX_LABEL || !safe_text(text) {
            return Err(InvalidSnapshot);
        }
        C8String::from_string(text.to_owned()).map_err(|_| InvalidSnapshot)
    }
}

struct Card<'a> {
    title: C8String,
    issuer: Option<C8String>,
    icon: &'a [u8],
    ids: Vec<C8String>,
}

impl<'a> Card<'a> {
    fn read(
        row: &Row,
        index: &Index,
        pool: &'a Pool,
        seen: &mut FxHashSet<Reference>,
    ) -> Result<Self, Error> {
        let mut ids = Vec::new();
        for &bytes in pool.bytes(row.references)?.as_chunks::<16>().0 {
            let id = Reference::new(bytes);
            if !seen.insert(id) {
                return Err(InvalidSnapshot);
            }
            ids.push(C8String::from_str_lossy(&id.token()));
        }
        Ok(Self {
            title: pool.label(row.title, index)?,
            issuer: row
                .issuer
                .map(|label| pool.label(label, index))
                .transpose()?,
            icon: pool.bytes(row.icon)?,
            ids,
        })
    }

    fn display(&self) -> VerificationDisplay<'_> {
        VerificationDisplay {
            title: self.title.as_c8_str(),
            subtitle: self.issuer.as_deref(),
            icon: self.icon,
            disclaimer: None,
            warning: None,
        }
    }
}

struct Preview {
    title: Option<C8String>,
    rows: Vec<C8String>,
    // Exact paths and wording returned only on a simple, named disclosure.
    shown: Option<String>,
}

fn present(paths: &[(String, Option<String>)], key: &str) -> bool {
    if paths.binary_search_by(|(s, _)| s.as_str().cmp(key)).is_ok() {
        return true;
    }
    // OpenID4VP §6.3. A null path component selects all array elements.
    if !key.contains("null") {
        return false;
    }
    let Ok(query) = serde_json::from_str::<Vec<serde_json::Value>>(key) else {
        return false;
    };
    paths.iter().any(|(path, _)| {
        serde_json::from_str::<Vec<serde_json::Value>>(path).is_ok_and(|steps| {
            steps.len() == query.len()
                && steps
                    .iter()
                    .zip(&query)
                    .all(|(a, b)| a == b || b.is_null() && a.is_u64())
        })
    })
}

impl Preview {
    fn new(selector: &Selector, row: &Row, index: &Index) -> Option<Self> {
        let labels = index.labels.as_ref();
        let fallback = || Self {
            title: None,
            rows: labels
                .map(|l| C8String::from_str_lossy(&l.review))
                .into_iter()
                .collect(),
            shown: None,
        };
        if let Some(options) = &selector.proof_options {
            let Some(labels) = labels else {
                return row.shape.is_none().then(fallback);
            };
            let Some(items) = &selector.proof else {
                return row.shape.is_none().then(fallback);
            };
            let indices = if let Some(shape) = &row.shape {
                let formats = selector.formats.as_ref()?;
                let lists = |key: &str, value: &str| {
                    formats
                        .get(key)
                        .and_then(|v| v.as_array())
                        .is_some_and(|list| list.iter().any(|v| v.as_str() == Some(value)))
                };
                let mut feasible = options.iter().take(64).filter(|ids| {
                    if ids.is_empty() || ids.len() > items.len() {
                        return false;
                    }
                    let mut functions = Vec::new();
                    let mut prf = None;
                    for &id in *ids {
                        match items.get(id) {
                            Some(Function::Age(_)) => functions.push("age_check"),
                            Some(Function::Pseudonym(kind)) => {
                                functions.push("pseudonym");
                                prf = kind.as_ref();
                            }
                            None => return false,
                        }
                    }
                    functions.sort_unstable();
                    shape.systems.iter().any(|system| {
                        system.prf.as_ref() == prf
                            && system.options.iter().any(|option| *option == functions)
                            && lists("system_id_values", &system.id)
                            && system
                                .backends
                                .iter()
                                .any(|b| lists("proof_backend_values", b))
                    })
                });
                let first = feasible.next()?;
                if feasible.any(|ids| ids != first) {
                    return Some(fallback());
                }
                first.clone()
            } else if selector.ambiguous {
                return Some(fallback());
            } else {
                (0..items.len()).collect()
            };
            let rows = indices
                .iter()
                .map(|&i| {
                    Some(match items.get(i)? {
                        Function::Pseudonym(_) => C8String::from_str_lossy(&labels.pseudonym),
                        Function::Age(None) => C8String::from_str_lossy(&labels.age),
                        Function::Age(Some(range)) => {
                            C8String::from_str_lossy(&format!("{} {range}", labels.age))
                        }
                    })
                })
                .collect::<Option<_>>()?;
            let shown = if row.shape.is_some() && !selector.ambiguous && indices.len() <= 4 {
                let fields = indices
                    .iter()
                    .map(|&i| {
                        let label = match items.get(i)? {
                            Function::Pseudonym(_) => &labels.pseudonym,
                            Function::Age(Some(_)) => &labels.age,
                            Function::Age(None) => return None,
                        };
                        Some((format!(r#"["_req",{i}]"#), label))
                    })
                    .collect::<Option<Vec<_>>>();
                fields
                    .and_then(|f| serde_json::to_string(&f).ok())
                    .filter(|s| s.len() <= 768)
            } else {
                None
            };
            return Some(Self {
                title: Some(C8String::from_str_lossy(&labels.title)),
                rows,
                shown,
            });
        }
        if row.shape.as_ref().is_some_and(|s| !s.ordinary) {
            return None;
        }
        if selector.paths.is_empty() {
            return Some(fallback());
        }
        let mut feasible = selector.paths.iter().filter(|paths| {
            row.shape
                .as_ref()
                .is_none_or(|_| paths.iter().all(|p| present(&row.fields, p)))
        });
        let paths = feasible.next()?;
        if feasible.next().is_some() || paths.is_empty() {
            return Some(fallback());
        }
        let mut rows = vec![];
        let mut fields = Vec::new();
        for path in paths {
            let pos = row.fields.partition_point(|(p, _)| p < path);
            if let Some((_, Some(name))) = row.fields.get(pos).filter(|(p, _)| p == path)
                && row.fields.get(pos + 1).is_none_or(|(p, _)| p != path)
                && safe_text(name)
                && name.len() <= MAX_LABEL
            {
                rows.push(C8String::from_str_lossy(name));
                fields.push((path, name));
            }
        }
        let mut shown = None;
        if fields.len() != paths.len() {
            rows.extend(fallback().rows);
        } else if row.shape.is_some() && !selector.ambiguous && fields.len() <= 4 {
            shown = serde_json::to_string(&fields)
                .ok()
                .filter(|text| text.len() <= 768);
        }
        Some(Self {
            title: None,
            rows,
            shown,
        })
    }
}

struct Choice {
    payment: Option<crate::payment::Payment>,
    query: usize,
    rows: Vec<(usize, Preview)>,
}

struct Set {
    request: usize,
    slots: Vec<Choice>,
    wallet_only: bool,
}

impl Set {
    fn hint(&self, set: usize, slot: usize, choice: &Choice, preview: &Preview) -> C8String {
        let request = self.request;
        let query = choice.query;
        let extra = if self.wallet_only {
            r#","wallet_only":true"#.to_owned()
        } else if let Some(shown) = preview.shown.as_ref().filter(|_| choice.payment.is_none()) {
            format!(r#","shown":{shown}"#)
        } else {
            String::new()
        };
        C8String::from_str_lossy(&format!(
            r#"{{"request":{request},"set":{set},"slot":{slot},"query":{query},"display_complete":false,"wallet_ui_required":true{extra}}}"#
        ))
    }

    fn emit(
        &self,
        set: usize,
        cards: &FxHashMap<usize, Card<'_>>,
        fallback: &FxHashMap<usize, [Field<'_>; 1]>,
        sink: &mut impl SetSink,
    ) -> Result<(), Error> {
        // Keep each candidate's fields, subtitle and selection metadata together.
        let mut prepared = Vec::new();
        for (slot, choice) in self.slots.iter().enumerate() {
            let mut rows = Vec::new();
            for (id, preview) in &choice.rows {
                let card = cards.get(id).ok_or(InvalidSnapshot)?;
                let fields: Vec<_> = preview
                    .rows
                    .iter()
                    .map(|name| Field {
                        name: name.as_c8_str(),
                        value: None,
                    })
                    .collect();
                // Play's payment sheet hides fields. Include their wording in the subtitle.
                let subtitle = choice.payment.as_ref().and_then(|_| {
                    let text = card
                        .issuer
                        .iter()
                        .chain(&preview.rows)
                        .map(|s| s.as_str())
                        .collect::<Vec<_>>()
                        .join(" · ");
                    (text.len() <= MAX_LABEL && !preview.rows.is_empty())
                        .then(|| C8String::from_str_lossy(&text))
                });
                rows.push((
                    id,
                    card,
                    preview,
                    fields,
                    subtitle,
                    self.hint(set, slot, choice, preview),
                ));
            }
            prepared.push(rows);
        }
        let mut entries = Vec::new();
        for (choice, options) in self.slots.iter().zip(&prepared) {
            let mut alternatives = Vec::new();
            for (id, card, preview, rows, subtitle, hint) in options {
                let mut display = card.display();
                if let Some(title) = &preview.title {
                    display.title = title.as_c8_str();
                }
                let rows: &[Field<'_>] = if rows.is_empty() {
                    fallback.get(id).ok_or(InvalidSnapshot)?
                } else {
                    rows
                };
                let display = match &choice.payment {
                    Some(p) => AnyEntry::Payment(Payment {
                        display: PaymentDisplay {
                            merchant_name: &p.merchant,
                            transaction_amount: &p.amount,
                            payment_method_name: display.title,
                            payment_method_subtitle: subtitle
                                .as_ref()
                                .map(|s| s.as_c8_str())
                                .or(display.subtitle),
                            payment_method_icon: display.icon,
                            bank_icon: None,
                            payment_provider_icon: None,
                        },
                        additional_info: None,
                    }),
                    None => AnyEntry::Verification(display),
                };
                alternatives.extend(card.ids.iter().map(|id| {
                    SetEntry::new(id.as_c8_str(), display)
                        .with_fields(rows)
                        .with_data(hint.as_c8_str())
                        .with_delegation(DelegationType::NoDelegation)
                }));
            }
            entries.push(alternatives);
        }
        let slots: Vec<_> = entries
            .iter()
            .map(|group| {
                let (first, rest) = group.split_first().ok_or(InvalidSnapshot)?;
                Ok(Slot::with_alternatives(first, rest))
            })
            .collect::<Result<_, Error>>()?;
        let (first, rest) = slots.split_first().ok_or(InvalidSnapshot)?;
        let id = C8String::from_str_lossy(&set.to_string());
        sink.add_entry_set(&EntrySet::new(id.as_c8_str(), *first, rest));
        Ok(())
    }
}

/// Offer plausible candidates in slot order, always requiring wallet review.
/// Selection metadata identifies the original request and credential query by
/// zero-based position. `wallet_only` means open a fresh chooser in the wallet.
///
/// # Errors
/// Malformed or incompatible snapshots and oversized result sets are rejected
/// before publishing any entries. Unsupported requests yield no entries.
pub fn discover(
    request: &[u8],
    source: &mut (impl Read + Seek),
    sink: &mut impl SetSink,
) -> Result<(), Error> {
    let plans = query::plans(request);
    if plans.is_empty() {
        return Ok(());
    }
    let directory = Directory::read(source)?;
    // Bound the *expanded* results before reading any icons. An omitted
    // slot invalidates that entire set. No slot can slide into its place.
    let mut remaining = 16_384usize;
    let mut needed = FxHashMap::default();
    let mut sets = Vec::new();
    'plan: for plan in plans {
        let mut slots = Vec::new();
        let mut left = remaining;
        for selector in plan.slots {
            let rows: Vec<_> = directory
                .candidates(&selector)
                .into_iter()
                .filter_map(|id| {
                    let row = directory.index.rows.get(id)?;
                    Some((id, Preview::new(&selector, row, &directory.index)?))
                })
                .collect();
            if rows.is_empty() {
                continue 'plan;
            }
            let mut payment = selector.payment.clone();
            for &(id, _) in &rows {
                let row = directory.index.rows.get(id).ok_or(InvalidSnapshot)?;
                // Untyped rows remain candidates for wallet review only.
                if row.types.is_empty() {
                    payment = None;
                }
                if row.references.1 == 0 || row.references.1 % 16 != 0 {
                    return Err(InvalidSnapshot);
                }
                left = left
                    .checked_sub(row.references.1 as usize / 16)
                    .ok_or(Error::Limit)?;
            }
            slots.push(Choice {
                payment,
                query: selector.query,
                rows,
            });
        }
        remaining = left;
        for &(id, _) in slots.iter().flat_map(|slot| &slot.rows) {
            let _ = needed.insert(id, directory.index.rows.get(id).ok_or(InvalidSnapshot)?);
        }
        sets.push(Set {
            request: plan.request,
            slots,
            wallet_only: plan.wallet_only,
        });
    }
    let pool = Pool::read(source, &directory, needed.values().copied())?;
    let mut seen = FxHashSet::default();
    let mut cards = FxHashMap::default();
    for (id, row) in needed {
        let _ = cards.insert(id, Card::read(row, &directory.index, &pool, &mut seen)?);
    }
    // Play Services drops entries without any field. With no unambiguous
    // schema label, show only the localized type, never a raw claim path.
    let fallback: FxHashMap<_, _> = cards
        .iter()
        .map(|(&id, card)| {
            (
                id,
                [Field {
                    name: card.title.as_c8_str(),
                    value: None,
                }],
            )
        })
        .collect();
    for (position, set) in sets.iter().enumerate() {
        set.emit(position, &cards, &fallback, sink)?;
    }
    Ok(())
}
