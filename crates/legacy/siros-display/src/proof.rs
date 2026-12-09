//! Proof statement rows: what a `zkp_req` option asks the wallet to prove.
//!
//! The wording of a declared feature comes from the RULEBOOK's presentation
//! vocabulary (G9, #198): per-feature, locale-keyed descriptions of what the
//! feature proves — one source, the renderers (the SDKs, the mini-wallet)
//! draw from the ask rows this crate builds. A feature the vocabulary does
//! not word falls back to the honest shape: the `fn_id` as the label, no
//! detail — never this crate's own text for a rulebook's function.

use siros_zkp_req::{QueryOption, ReqItem, ZkpReqQuery};

use crate::error::DisplayError;
use crate::field::{Field, FieldName, FieldText, FIELD_MAX};
use crate::locale::Locale;
use crate::text::{DisplayText, LabelText};

/// The end of every row value. The rows come from a request whose signature nobody has
/// checked, so they state what is asked and nothing more.
const UNVERIFIED: &str = "(unverified request)";

/// One feature's wording in one locale — one entry of the rulebook's
/// presentation vocabulary (G9): the ask row's label and what the feature
/// proves, with the item's parameters as `{name}` slots. The rulebook
/// declares the table; this crate interpolates and clips; the renderers
/// show what the ask carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Wording {
    /// The locale's BCP 47 tag (`"en"`, `"sv"`), matched by RFC 4647 Lookup
    /// against the wallet's language.
    pub tag: &'static str,
    /// The row's label.
    pub label: &'static str,
    /// What the feature proves, with the item's parameters as `{name}` slots:
    /// every slot must name a string parameter the item carries, or the row
    /// shows the label alone.
    pub proves: &'static str,
}

/// The vocabulary of the feature `fn_id`, or `None` for one the caller holds
/// no rulebook wording for — the row falls back to the `fn_id` label.
pub type Vocabulary<'v> = dyn Fn(&str) -> Option<&'static [Wording]> + 'v;

/// One picker field per `_req` item of `option`, in the Verifier's order.
///
/// A worded feature shows its declared label and what it proves, in the
/// locale RFC 4647 Lookup picks from the wallet's `language`; a feature the
/// `vocabulary` holds no wording for shows its `fn_id` as the label, no
/// detail. The detail is clipped to fit with the `(unverified request)`
/// marker in [`FIELD_MAX`] characters, the label to [`FIELD_MAX`], each ending
/// in an ellipsis where clipped. The rows judge nothing: whether the request
/// is acceptable is the wallet's decision.
///
/// # Errors
///
/// - [`DisplayError::OptionItemUnknown`] when `option` names an item `query` lacks: it is
///   another query's option.
/// - [`DisplayError::Text`] when a label or a detail is unsafe to show.
// `inline` makes the matcher compile this function with its own copies of the std functions it
// calls. Compiled here, it brings a second copy of each into matcher.wasm.
#[inline]
pub fn rows(
    query: &ZkpReqQuery,
    option: &QueryOption,
    language: &Locale,
    vocabulary: &Vocabulary<'_>,
) -> Result<Vec<Field>, DisplayError> {
    items(query, option)
        .map(|item| {
            let (label, detail) = statement(item?, language, vocabulary)?;
            // Clipping shortens the detail and keeps the marker.
            let value = match detail {
                None => FieldText::fit(UNVERIFIED),
                Some(detail) => {
                    FieldText::fit_within(detail.as_str(), FIELD_MAX - UNVERIFIED.len() - 1)
                        .marked(UNVERIFIED)
                }
            };
            Ok(Field::new(FieldName::of(&label), Some(value)))
        })
        .collect()
}

/// The `_req` items `option` names, in the Verifier's order.
///
/// # Errors
///
/// [`DisplayError::OptionItemUnknown`] for an item `query` lacks.
#[inline]
fn items<'q>(
    query: &'q ZkpReqQuery,
    option: &'q QueryOption,
) -> impl Iterator<Item = Result<&'q ReqItem, DisplayError>> {
    option.items().iter().map(move |&index| {
        query
            .item(index)
            .ok_or(DisplayError::OptionItemUnknown(index))
    })
}

/// The label of `item` and the detail it shows, as display text: the
/// rulebook's declared wording in the locale Lookup picks, or the honest
/// `fn_id` fallback.
///
/// # Errors
///
/// [`DisplayError::Text`] for a label or a detail that is no display text.
#[inline]
fn statement(
    item: &ReqItem,
    language: &Locale,
    vocabulary: &Vocabulary<'_>,
) -> Result<(LabelText, Option<DisplayText>), DisplayError> {
    let (label, detail) = parts(item, language, vocabulary);
    let label = LabelText::new(label).map_err(DisplayError::Text)?;
    let detail = detail
        .map(|detail| DisplayText::value(&detail))
        .transpose()
        .map_err(DisplayError::Text)?;
    Ok((label, detail))
}

/// The label of `item` and the detail it shows.
#[inline]
fn parts<'a>(
    item: &'a ReqItem,
    language: &Locale,
    vocabulary: &Vocabulary<'_>,
) -> (&'a str, Option<String>) {
    match vocabulary(item.fn_id().as_str()) {
        Some(wordings) => match language.lookup_ranges().find_map(|range| {
            wordings
                .iter()
                .find(|wording| wording.tag.eq_ignore_ascii_case(range))
        }) {
            Some(wording) => (wording.label, interpolated(wording.proves, item)),
            // The vocabulary declares no wording the wallet's language
            // resolves to: the `fn_id` is the fact the rulebook left
            // wordless — never this crate's text.
            None => (item.fn_id().as_str(), None),
        },
        None => (item.fn_id().as_str(), None),
    }
}

/// `proves` with its `{name}` slots filled from `item`'s string parameters;
/// `None` when a slot names no string parameter — the label shows alone.
#[inline]
fn interpolated(proves: &str, item: &ReqItem) -> Option<String> {
    let mut text = String::with_capacity(proves.len());
    let mut rest = proves;
    while let Some((head, tail)) = rest.split_once('{') {
        text.push_str(head);
        let (name, after) = tail.split_once('}')?;
        let value = item.params().get(name)?.as_str()?;
        text.push_str(value);
        rest = after;
    }
    text.push_str(rest);
    Some(text)
}

/// A proof statement row of a request intake verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProofRow {
    label: LabelText,
    value: Option<DisplayText>,
}

impl ProofRow {
    /// The label: the worded feature's declared label.
    pub fn label(&self) -> &LabelText {
        &self.label
    }

    /// What the feature proves; `None` for a feature the vocabulary does not
    /// word or whose slots the item does not fill.
    pub fn value(&self) -> Option<&DisplayText> {
        self.value.as_ref()
    }
}

/// One row per `_req` item of `option`, in the Verifier's order, for a request intake verified.
///
/// Each row has the label and the detail of the picker's row, whole and without the marker.
///
/// # Errors
///
/// - [`DisplayError::OptionItemUnknown`] when `option` names an item `query` lacks: it is
///   another query's option.
/// - [`DisplayError::Text`] when a label or a detail is unsafe to show or too long.
pub fn verified_rows(
    query: &ZkpReqQuery,
    option: &QueryOption,
    language: &Locale,
    vocabulary: &Vocabulary<'_>,
) -> Result<Vec<ProofRow>, DisplayError> {
    items(query, option)
        .map(|item| {
            let (label, value) = statement(item?, language, vocabulary)?;
            Ok(ProofRow { label, value })
        })
        .collect()
}
