//! A text: a resolved message, as [`Context::resolve`](crate::Context::resolve) writes it, or
//! text a [`TextWriter`] composes of resolved messages and given text. With the feature `styled`,
//! a text is styled spans; without it, a text is its characters, and markup styles nothing.

use std::fmt;

#[cfg(feature = "write")]
use siros_syntax::code::Writer as Out;
use siros_syntax::code::{Reader, Undecoded};

/// A style that MF2 markup applies: `{#strong}…{/strong}`, `{#emphasis}…{/emphasis}`,
/// `{#underline}…{/underline}`. A module whose markup names another is refused when it loads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Style {
    /// `strong`.
    Strong,
    /// `emphasis`.
    Emphasis,
    /// `underline`.
    Underline,
}

/// The bits of a span's styles a catalog writes: bit 0 strong, bit 1 emphasis, bit 2 underline.
const STYLE_BITS: u8 = 0b111;

impl Style {
    /// Every style, in the order [`Styles::iter`] gives them.
    #[cfg(feature = "styled")]
    pub const ALL: [Self; 3] = [Self::Strong, Self::Emphasis, Self::Underline];

    /// The style markup of this name applies; `None` for another name.
    #[cfg(feature = "load")]
    pub(crate) fn named(name: &str) -> Option<Self> {
        match name {
            "strong" => Some(Self::Strong),
            "emphasis" => Some(Self::Emphasis),
            "underline" => Some(Self::Underline),
            _ => None,
        }
    }

    /// Its bit in a [`Styles`].
    #[cfg(feature = "styled")]
    const fn bit(self) -> u8 {
        match self {
            Self::Strong => 1,
            Self::Emphasis => 2,
            Self::Underline => 4,
        }
    }

    /// The code a compiled pattern writes its markup with: `0` strong, `1` emphasis, `2`
    /// underline.
    #[cfg(feature = "load")]
    pub(crate) const fn code(self) -> u8 {
        match self {
            Self::Strong => 0,
            Self::Emphasis => 1,
            Self::Underline => 2,
        }
    }

    /// The style of a code [`Style::code`] writes.
    ///
    /// # Errors
    ///
    /// [`Undecoded::Tag`] for a code no style has.
    pub(crate) const fn of(code: u8) -> Result<Self, Undecoded> {
        match code {
            0 => Ok(Self::Strong),
            1 => Ok(Self::Emphasis),
            2 => Ok(Self::Underline),
            tag => Err(Undecoded::Tag { tag }),
        }
    }
}

/// A set of styles: the markup open around a span. Markup nests, so a span can be strong and
/// emphasised at once.
#[cfg(feature = "styled")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Styles(u8);

#[cfg(feature = "styled")]
impl Styles {
    /// No style.
    #[must_use]
    pub const fn empty() -> Self {
        Self(0)
    }

    /// The set with `style` added.
    #[must_use]
    pub const fn with(self, style: Style) -> Self {
        Self(self.0 | style.bit())
    }

    /// Whether the set holds `style`.
    #[must_use]
    pub const fn contains(self, style: Style) -> bool {
        self.0 & style.bit() != 0
    }

    /// The styles in the set: strong, emphasis, underline, in that order.
    pub fn iter(self) -> impl Iterator<Item = Style> {
        Style::ALL
            .into_iter()
            .filter(move |style| self.contains(*style))
    }

    /// The set with `style` removed.
    const fn without(self, style: Style) -> Self {
        Self(self.0 & !style.bit())
    }

    /// The styles of both sets.
    const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

/// A run of text and the styles around it. In a [`Text`] no span is empty and no two adjacent
/// spans have the same styles.
#[cfg(feature = "styled")]
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Span {
    /// The text, as resolved.
    pub text: String,
    /// The styles the markup around it opened.
    pub styles: Styles,
}

/// A text in a context's locale: its spans, in order. Two texts that read the same with the same
/// styles are equal. Its `Display` writes the spans' text, the styles dropped.
#[cfg(feature = "styled")]
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct Text(Vec<Span>);

/// A text in a context's locale: its characters. Two texts that read the same are equal. Its
/// `Display` writes them.
#[cfg(not(feature = "styled"))]
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct Text(String);

impl Text {
    /// The spans, in order.
    #[cfg(feature = "styled")]
    #[must_use]
    pub fn spans(&self) -> &[Span] {
        &self.0
    }

    /// Writes each span: its text, then its styles' bits.
    #[cfg(all(feature = "write", feature = "styled"))]
    pub(crate) fn encode(&self, out: &mut Out) {
        out.list(&self.0, |out, span| {
            out.str(&span.text);
            out.byte(span.styles.0);
        });
    }

    /// Writes the text as one span without styles, none for an empty text.
    #[cfg(all(feature = "write", not(feature = "styled")))]
    pub(crate) fn encode(&self, out: &mut Out) {
        let spans: &[&str] = if self.0.is_empty() { &[] } else { &[&self.0] };
        out.list(spans, |out, text| {
            out.str(text);
            out.byte(0);
        });
    }

    /// Reads a text [`Text::encode`] wrote; without the feature `styled`, the spans' text in
    /// order. The writer checks its spans' shape ([`Text::check`]).
    ///
    /// # Errors
    ///
    /// The [`Undecoded`] rule the bytes break, and [`Undecoded::Value`] for a style no bit
    /// names.
    pub(crate) fn decode(input: &mut Reader<'_>) -> Result<Self, Undecoded> {
        let mut writer = TextWriter::default();
        for _ in 0..input.count()? {
            let text = input.str()?;
            let styles = input.byte()?;
            if styles & !STYLE_BITS != 0 {
                return Err(Undecoded::Value);
            }
            #[cfg(feature = "styled")]
            writer.style(Styles(styles));
            writer.push_str(text);
        }
        Ok(writer.finish())
    }

    /// Checks the spans [`Text::encode`] writes (feature `write`): none empty, each styled by
    /// the bits of styles, none after one of the same styles.
    ///
    /// # Errors
    ///
    /// The [`Undecoded`] rule the bytes break, and [`Undecoded::Value`] for an empty span, a
    /// style no bit names, and two adjacent spans of the same styles.
    #[cfg(feature = "write")]
    pub(crate) fn check(input: &mut Reader<'_>) -> Result<(), Undecoded> {
        let mut last: Option<u8> = None;
        for _ in 0..input.count()? {
            let text = input.str()?;
            let styles = input.byte()?;
            if text.is_empty() || styles & !STYLE_BITS != 0 || last == Some(styles) {
                return Err(Undecoded::Value);
            }
            last = Some(styles);
        }
        Ok(())
    }
}

impl fmt::Display for Text {
    #[cfg(feature = "styled")]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|span| f.write_str(&span.text))
    }

    #[cfg(not(feature = "styled"))]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A text written in order: given text, and the texts of resolved messages. With the feature
/// `styled`, each piece takes the styles set (`TextWriter::style`), a resolved text's spans
/// keeping their own. It merges text under equal styles into one span and drops empty text, so
/// equal texts are equal values.
#[derive(Debug, Default)]
pub struct TextWriter {
    #[cfg(feature = "styled")]
    spans: Vec<Span>,
    #[cfg(feature = "styled")]
    open: Styles,
    #[cfg(not(feature = "styled"))]
    text: String,
}

impl TextWriter {
    /// A writer that holds no text.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Text, as given, under the styles set.
    #[cfg(feature = "styled")]
    pub fn push_str(&mut self, text: &str) {
        self.styled(text, self.open);
    }

    /// Text, as given.
    #[cfg(not(feature = "styled"))]
    pub fn push_str(&mut self, text: &str) {
        self.text.push_str(text);
    }

    /// A resolved text, each span under its styles and the styles set.
    #[cfg(feature = "styled")]
    pub fn push(&mut self, text: &Text) {
        for span in text.spans() {
            self.styled(&span.text, span.styles.union(self.open));
        }
    }

    /// A resolved text.
    #[cfg(not(feature = "styled"))]
    pub fn push(&mut self, text: &Text) {
        self.text.push_str(&text.0);
    }

    /// Sets the styles the text written next takes.
    #[cfg(feature = "styled")]
    pub const fn style(&mut self, styles: Styles) {
        self.open = styles;
    }

    /// Markup that opens `style`.
    #[cfg(feature = "styled")]
    pub(crate) const fn open(&mut self, style: Style) {
        self.open = self.open.with(style);
    }

    /// Markup that closes `style`.
    #[cfg(feature = "styled")]
    pub(crate) const fn close(&mut self, style: Style) {
        self.open = self.open.without(style);
    }

    /// `text` under `styles`, merged into the last span when it has them.
    #[cfg(feature = "styled")]
    fn styled(&mut self, text: &str, styles: Styles) {
        if text.is_empty() {
            return;
        }
        match self.spans.last_mut() {
            Some(last) if last.styles == styles => last.text.push_str(text),
            _ => self.spans.push(Span {
                text: text.to_owned(),
                styles,
            }),
        }
    }

    /// The text written.
    #[cfg(feature = "styled")]
    #[must_use]
    pub fn finish(self) -> Text {
        Text(self.spans)
    }

    /// The text written.
    #[cfg(not(feature = "styled"))]
    #[must_use]
    pub fn finish(self) -> Text {
        Text(self.text)
    }
}
