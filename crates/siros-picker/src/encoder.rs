// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
use rustc_hash::{FxHashMap, FxHashSet};
use unicode_segmentation::UnicodeSegmentation;

use crate::snapshot::{
    HEADER, Index, Label, MAGIC, MAX_BYTES, MAX_INDEX, MAX_LABEL, Row, Span, safe_text,
};
use crate::{Error, Format, Reference};

/// Static discovery data shared by a type and issuer in the current locale.
///
/// Construct these fields from a trusted type catalogue and issuer branding.
/// Never pass a credential's rendered card, individually delivered text, a
/// portrait, or a claim-derived icon. Personal data belongs in the wallet UI.
pub struct Group<'a> {
    /// The stored format, even when a verifier could request a proof.
    pub format: Format,
    /// The docType or VCT and its known ancestors. Empty means unknown.
    pub types: &'a [&'a str],
    /// Localized, type-level name. Empty falls back to the type identifier.
    pub title: &'a str,
    /// Optional static issuer name.
    pub issuer: Option<&'a str>,
    /// A shared issuer logo or generic wallet icon, in a format Android accepts.
    pub icon: &'a [u8],
    /// Localized public schema labels for this group, keyed by serialized DCQL path.
    pub fields: Vec<(String, Option<String>)>,
    /// None only for legacy registrations with unknown capabilities.
    pub shape: Option<crate::Shape>,
    /// Opaque references only.
    pub references: &'a [Reference],
}

#[derive(Hash, PartialEq, Eq, PartialOrd, Ord)]
struct Card<'a> {
    format: Format,
    types: Vec<&'a str>,
    title: String,
    fields: Vec<(String, Option<String>)>,
    shape: Option<crate::Shape>,
    issuer: Option<String>,
    icon: &'a [u8],
}

// Display one short line. Cut at grapheme boundaries (UAX #29). Every
// selection requires wallet review, including when clipping was unnecessary.
fn label(value: &str) -> Option<String> {
    let value = value.trim();
    if !safe_text(value) {
        return None;
    }
    let mut end = 0;
    for (count, (offset, cluster)) in value.grapheme_indices(true).enumerate() {
        if count == 80 || offset + cluster.len() > MAX_LABEL {
            return value
                .get(..end)
                .filter(|s| !s.is_empty())
                .map(|s| format!("{s}…"));
        }
        if count < 79 && offset + cluster.len() <= MAX_LABEL - '…'.len_utf8() {
            end = offset + cluster.len();
        }
    }
    Some(value.to_owned())
}

impl<'a> Card<'a> {
    fn from_group(group: &Group<'a>) -> Result<Self, Error> {
        if group.icon.is_empty() || group.types.iter().any(|kind| !safe_text(kind)) {
            return Err(Error::InvalidGroup);
        }
        let title = label(group.title)
            .or_else(|| label(group.types.first()?))
            .ok_or(Error::InvalidGroup)?;
        let mut types = group.types.to_vec();
        types.sort_unstable();
        types.dedup();
        let mut fields = group.fields.clone();
        for (_, name) in &mut fields {
            if name
                .as_ref()
                .is_some_and(|s| s.len() > MAX_LABEL || !safe_text(s))
            {
                *name = None;
            }
        }
        fields.sort_unstable();
        fields.dedup();
        let mut shape = group.shape.clone();
        if let Some(shape) = &mut shape {
            shape.systems.sort_unstable();
            shape.systems.dedup();
        }
        Ok(Self {
            fields,
            shape,
            format: group.format,
            types,
            title,
            issuer: group.issuer.and_then(label),
            icon: group.icon,
        })
    }
}

#[derive(Default)]
struct Pool<'a> {
    blobs: FxHashMap<&'a [u8], Span>,
    bytes: Vec<u8>,
}

impl<'a> Pool<'a> {
    fn label(&mut self, text: &'a str, type_id: Option<u32>) -> Result<Label, Error> {
        match type_id {
            Some(id) => Ok(Label::Type(id)),
            None => self.intern(text.as_bytes()).map(Label::Text),
        }
    }

    fn intern(&mut self, data: &'a [u8]) -> Result<Span, Error> {
        if let Some(span) = self.blobs.get(data) {
            return Ok(*span);
        }
        let span = self.append(data)?;
        let _ = self.blobs.insert(data, span);
        Ok(span)
    }

    fn append(&mut self, data: &[u8]) -> Result<Span, Error> {
        let start = self.bytes.len();
        if start.saturating_add(data.len()) > MAX_BYTES {
            return Err(Error::Limit);
        }
        self.bytes.extend_from_slice(data);
        Ok(Span(start as u32, data.len() as u32))
    }
}

/// Encode a versioned value-free snapshot from wallet-local groups.
///
/// Stable bytes make comparison with the last successful publication sufficient
/// to suppress unchanged updates. Empty input signals the host to clear the
/// registry. Reordering groups or references leaves the snapshot unchanged.
///
/// # Errors
/// Rejects duplicate references, groups without a safe title or icon, and
/// registrations outside the Credential Manager size budget.
pub fn encode(groups: &[Group<'_>]) -> Result<Vec<u8>, Error> {
    encode_localized(groups, None)
}

/// Encode the snapshot with the wallet's precomputed labels.
///
/// # Errors
/// Returns the same validation errors as [`encode`], including for invalid labels.
pub fn encode_localized(
    groups: &[Group<'_>],
    labels: Option<crate::PickerLabels>,
) -> Result<Vec<u8>, Error> {
    if let Some(labels) = &labels {
        for label in [
            &labels.title,
            &labels.age,
            &labels.pseudonym,
            &labels.review,
        ] {
            if label.len() > MAX_LABEL || !safe_text(label) {
                return Err(Error::InvalidGroup);
            }
        }
    }
    let mut seen = FxHashSet::default();
    let mut cards: FxHashMap<_, Vec<_>> = FxHashMap::default();
    for group in groups.iter().filter(|g| !g.references.is_empty()) {
        let refs = cards.entry(Card::from_group(group)?).or_default();
        for reference in group.references {
            if !seen.insert(*reference) {
                return Err(Error::InvalidGroup);
            }
            refs.push(reference.0);
        }
    }
    if cards.is_empty() {
        return Ok(Vec::new());
    }
    let mut cards: Vec<_> = cards.into_iter().collect();
    cards.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    let mut types = FxHashMap::default();
    let mut index = Index {
        labels,
        ..Index::default()
    };
    for kind in cards.iter().flat_map(|(card, _)| &card.types) {
        let _ = types.entry(*kind).or_insert_with(|| {
            let id = index.types.len() as u32;
            index.types.push((*kind).to_owned());
            id
        });
    }
    let mut pool = Pool::default();
    let type_id = |text: &str| types.get(text).copied();
    for (card, refs) in &mut cards {
        refs.sort_unstable();
        let ids = card
            .types
            .iter()
            .map(|kind| type_id(kind).ok_or(Error::InvalidGroup))
            .collect::<Result<_, _>>()?;

        index.rows.push(Row {
            format: card.format,
            types: ids,
            fields: std::mem::take(&mut card.fields),
            shape: card.shape.take(),
            title: pool.label(&card.title, type_id(&card.title))?,
            issuer: card
                .issuer
                .as_ref()
                .map(|issuer| pool.label(issuer, type_id(issuer)))
                .transpose()?,
            icon: pool.intern(card.icon)?,
            references: pool.append(refs.as_flattened())?,
        });
    }
    let table = serde_json::to_vec(&index).map_err(|_| Error::InvalidGroup)?;
    let size = HEADER + table.len() + pool.bytes.len();
    if table.len() > MAX_INDEX || size > MAX_BYTES {
        return Err(Error::Limit);
    }
    let mut snapshot = Vec::with_capacity(size);
    snapshot.extend_from_slice(&MAGIC);
    snapshot.extend_from_slice(&(table.len() as u32).to_le_bytes());
    snapshot.extend_from_slice(&(size as u32).to_le_bytes());
    snapshot.extend_from_slice(&table);
    snapshot.extend_from_slice(&pool.bytes);
    Ok(snapshot)
}

/// Untrusted picker routing indices. Approval and feasibility always belong to the wallet.
#[derive(serde::Deserialize)]
pub struct SelectionHint {
    /// Index in the original digital request envelope.
    pub request: usize,
    /// Set identifier emitted by the picker.
    pub set: usize,
    /// Position in that set, in presentation order.
    pub slot: usize,
    /// Index in the original query.
    pub query: u32,
    /// A generic wallet entry has no preselected instance.
    #[serde(default)]
    pub wallet_only: bool,
}

impl SelectionHint {
    /// Read the application data inside Credential Manager's metadata envelope.
    /// Ignore display and delegation flags, even on a host claiming a complete review.
    #[must_use]
    pub fn from_metadata(raw: &str) -> Option<Self> {
        #[derive(serde::Deserialize)]
        struct Metadata {
            data: SelectionHint,
        }
        serde_json::from_str::<Metadata>(raw).ok().map(|m| m.data)
    }
}
