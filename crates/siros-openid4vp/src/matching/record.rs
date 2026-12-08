//! The record a consent entry carries: what choosing it presents and what the response attests of
//! it. The platform returns it as the entry's id when the user picks the entry.

use sha2::{Digest, Sha256};
use siros_explain::Explain;
use siros_i18n::Text;

use crate::claims::Concrete;
use crate::consent::{DrawnCard, HeaderItem, TransactionBlock, UiLabels};
use crate::ids::{CredentialId, FormatId, QueryId};
use crate::json::{JsonError, Node, quote};
use crate::plugins::{Attested, OptionIndex};
use crate::request::{EntryIndex, RequestDigest};
use crate::rows::{DisplayItem, DisplayValue, RawValue};

/// A record's id: the JSON array `[query, credential, option, entries, attested, request,
/// shown]`, `shown` the hexadecimal [`ShownDigest`] of the entry's texts.
/// As an array it differs from "none" and from every static box's id; its pick tells it from
/// every other entry of its slot.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RecordId(String);

impl RecordId {
    /// The id's text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The SHA-256 of what an entry shows, so a record commits to what the End-User read. A matcher
/// that shows plain text and a wallet that shows styled text derive the same digest.
///
/// The hashed bytes encode, in this order:
/// - the format identifier and the card's type;
/// - the card: its title, its subtitle, its description, its icon's alternative text, and its
///   background image's alternative text as a part that may be absent;
/// - the card's items;
/// - the transaction when there is one: its type, its UI labels in identifier order (a count,
///   then each identifier and its label), its items, and its payment header as a part that may be
///   absent: the counterparty's item, then the amount's.
///
/// The payment header shows the payee and the amount apart from the other items (PSD2 RTS Art.
/// 5(1)(a)), so it changes what the End-User reads where.
///
/// Each part is written as follows; every count and length is 8 bytes big-endian, so the encoding
/// is injective:
/// - a part that may be absent: `0` when absent, else `1` and the part;
/// - a text: its UTF-8 length and its UTF-8 bytes, its styles left out;
/// - an id: its count of steps, then per step `0` and the member name, or `1` and the index;
/// - items: their count, then per item its id, its label, its value (`0` for none, `1` for an
///   image, `2` and the text for a text), its kind of value and its JSON value as parts that may
///   be absent, and its items;
/// - a header's item: its id, its label, its text, and its kind of value and its JSON value as
///   parts that may be absent;
/// - a JSON value: `0` for `null`, `1` and `0` or `1` for a boolean, `2` and the literal for a
///   number, `3` and the text for a string.
///
/// Images and colours stay out: the digest commits to texts and to the layout of the items.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ShownDigest([u8; 32]);

impl ShownDigest {
    /// The digest of a card and the transaction it authorizes.
    #[must_use]
    pub fn of(
        format: &FormatId<'_>,
        drawn: &DrawnCard,
        transaction: Option<&TransactionBlock>,
    ) -> Self {
        let mut shown = Shown(Sha256::new());
        shown.str(format.as_str());
        shown.str(&drawn.credential_type);
        let card = &drawn.card;
        shown.text(&card.title);
        shown.optional(card.subtitle.as_ref(), Shown::text);
        shown.optional(card.description.as_ref(), Shown::text);
        shown.optional(card.icon.alt_text.as_deref(), Shown::str);
        shown.optional(card.background_image.as_ref(), |shown, image| {
            shown.optional(image.alt_text.as_deref(), Shown::str);
        });
        shown.items(&drawn.items);
        shown.optional(transaction, |shown, transaction| {
            shown.str(&transaction.r#type);
            shown.ui_labels(&transaction.ui_labels);
            shown.items(&transaction.items);
            shown.optional(transaction.payment.as_ref(), |shown, header| {
                shown.header_item(&header.counterparty);
                shown.header_item(&header.amount);
            });
        });
        Self(shown.0.finalize().into())
    }

    /// The digest in lowercase hexadecimal.
    #[must_use]
    pub fn hex(&self) -> String {
        self.0.iter().map(|byte| format!("{byte:02x}")).collect()
    }
}

/// The encoding [`ShownDigest`] hashes.
struct Shown(Sha256);

impl Shown {
    fn count(&mut self, count: usize) {
        self.0.update((count as u64).to_be_bytes());
    }

    fn str(&mut self, text: &str) {
        self.count(text.len());
        self.0.update(text.as_bytes());
    }

    fn optional<T>(&mut self, part: Option<T>, write: impl FnOnce(&mut Self, T)) {
        match part {
            None => self.0.update([0]),
            Some(part) => {
                self.0.update([1]);
                write(self, part);
            }
        }
    }

    fn text(&mut self, text: &Text) {
        self.str(&text.to_string());
    }

    fn ui_labels(&mut self, labels: &UiLabels) {
        self.count(labels.iter().count());
        for (key, label) in labels.iter() {
            self.str(key);
            self.text(label);
        }
    }

    fn path(&mut self, steps: &[Concrete<'_>]) {
        self.count(steps.len());
        for step in steps {
            match step {
                Concrete::Key(name) => {
                    self.0.update([0]);
                    self.str(name);
                }
                Concrete::Index(index) => {
                    self.0.update([1]);
                    self.count(index.position());
                }
            }
        }
    }

    fn raw(&mut self, value: &RawValue) {
        match value {
            RawValue::Null => self.0.update([0]),
            RawValue::Bool(value) => self.0.update([1, u8::from(*value)]),
            RawValue::Number(literal) => {
                self.0.update([2]);
                self.str(literal.as_str());
            }
            RawValue::String(text) => {
                self.0.update([3]);
                self.str(text);
            }
        }
    }

    fn header_item(&mut self, item: &HeaderItem) {
        self.path(&item.id);
        self.text(&item.label);
        self.text(&item.value);
        self.optional(item.value_type, Shown::str);
        self.optional(item.raw.as_ref(), Shown::raw);
    }

    fn items(&mut self, items: &[DisplayItem]) {
        self.count(items.len());
        for item in items {
            self.path(&item.id);
            self.text(&item.label);
            match &item.value {
                None => self.0.update([0]),
                Some(DisplayValue::Image(_)) => self.0.update([1]),
                Some(DisplayValue::Text(text)) => {
                    self.0.update([2]);
                    self.text(text);
                }
            }
            self.optional(item.value_type, Shown::str);
            self.optional(item.raw.as_ref(), Shown::raw);
            self.items(&item.items);
        }
    }
}

/// What a consent entry presents (the query, the credential, the option), the entries it
/// authorizes, the (name, text) pairs its profile attests of their display, the digest of the
/// request with its Origin the matcher displayed, and the digest of the texts it shows. Phase 2
/// trusts the user's choice of a record alone: it derives every record itself and answers only a
/// record equal to one of them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record<'m> {
    query: &'m QueryId<'m>,
    credential: &'m CredentialId<'m>,
    option: OptionIndex,
    entries: &'m [EntryIndex],
    attested: Option<&'m Attested>,
    request: &'m RequestDigest,
    shown: ShownDigest,
    /// The id's text before its `shown` member.
    head: String,
    id: RecordId,
}

impl<'m> Record<'m> {
    /// The record and its id.
    #[must_use]
    pub fn new(
        query: &'m QueryId<'m>,
        credential: &'m CredentialId<'m>,
        option: OptionIndex,
        entries: &'m [EntryIndex],
        attested: Option<&'m Attested>,
        request: &'m RequestDigest,
        shown: ShownDigest,
    ) -> Self {
        let indexes: Vec<String> = entries
            .iter()
            .map(|entry| entry.get().to_string())
            .collect();
        let pairs: Vec<String> = attested
            .map(|attested| {
                attested
                    .pairs()
                    .iter()
                    .map(|(name, text)| {
                        format!("{}:{}", quote(name.as_str()), quote(text.as_str()))
                    })
                    .collect()
            })
            .unwrap_or_default();
        let head = format!(
            "[{},{},{},[{}],{{{}}},{}",
            quote(query.as_str()),
            quote(credential.as_str()),
            option.position(),
            indexes.join(","),
            pairs.join(","),
            quote(request.as_str()),
        );
        let id = RecordId(format!("{head},{}]", quote(&shown.hex())));
        Self {
            query,
            credential,
            option,
            entries,
            attested,
            request,
            shown,
            head,
            id,
        }
    }

    /// The record's id.
    #[must_use]
    pub fn id(&self) -> &RecordId {
        &self.id
    }

    /// The query.
    #[must_use]
    pub const fn query(&self) -> &'m QueryId<'m> {
        self.query
    }

    /// The credential.
    #[must_use]
    pub const fn credential(&self) -> &'m CredentialId<'m> {
        self.credential
    }

    /// The option.
    #[must_use]
    pub const fn option(&self) -> OptionIndex {
        self.option
    }

    /// The entries it authorizes; empty without a transaction.
    #[must_use]
    pub const fn entries(&self) -> &'m [EntryIndex] {
        self.entries
    }

    /// What it attests.
    #[must_use]
    pub const fn attested(&self) -> Option<&'m Attested> {
        self.attested
    }

    /// The digest of the request.
    #[must_use]
    pub const fn request(&self) -> &'m RequestDigest {
        self.request
    }

    /// The digest of the texts it shows.
    #[must_use]
    pub const fn shown(&self) -> ShownDigest {
        self.shown
    }

    /// Whether `returned` writes this record's every other member as this record's id does,
    /// and another `shown`: the End-User read other texts than this record's.
    #[must_use]
    pub fn shown_differs(&self, returned: &ReturnedRecord<'_>) -> bool {
        returned.as_str() != self.id.as_str()
            && returned
                .as_str()
                .strip_prefix(self.head.as_str())
                .is_some_and(|rest| rest.starts_with(','))
    }
}

/// An id the platform returned that is no record.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Explain)]
pub enum RecordError {
    /// No JSON with unique member names.
    #[error(transparent)]
    Json(#[from] JsonError),
    /// JSON of another shape; the first 80 characters.
    #[error("not a record: {detail}")]
    #[explain(id = "record.shape")]
    Shape {
        /// What breaks the shape.
        detail: String,
    },
}

/// An id returned as a record: a JSON array of two strings, a non-negative integer, an array of
/// non-negative integers, an object of strings and two strings.
#[derive(Debug, Clone, Copy)]
pub struct ReturnedRecord<'t>(&'t str);

impl<'t> ReturnedRecord<'t> {
    /// Parses a returned id.
    pub fn parse(text: &'t str) -> Result<Self, RecordError> {
        let node = Node::parse(text)?;
        let natural = |node: &Node<'_>| matches!(node, Node::Number(n) if n.text().bytes().all(|b| b.is_ascii_digit()) || n.text() == "-0");
        let shaped = match node.as_array() {
            Some([query, credential, option, entries, attested, request, shown]) => {
                query.as_str().is_some()
                    && credential.as_str().is_some()
                    && natural(option)
                    && entries
                        .as_array()
                        .is_some_and(|entries| entries.iter().all(natural))
                    && attested.as_object().is_some_and(|attested| {
                        attested
                            .members()
                            .iter()
                            .all(|m| m.value.as_str().is_some())
                    })
                    && request.as_str().is_some()
                    && shown.as_str().is_some()
            }
            _ => false,
        };
        if shaped {
            Ok(Self(text))
        } else {
            Err(RecordError::Shape {
                detail: text.chars().take(80).collect(),
            })
        }
    }

    /// The id as returned.
    #[must_use]
    pub fn as_str(&self) -> &'t str {
        self.0
    }
}
