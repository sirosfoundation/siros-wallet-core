//! PaSO View §3's `mini_markdown`: CommonMark 0.31.2 §6.2 emphasis and strong emphasis, `<u>`
//! underline (§6.6), every other construct literal. Backslash escapes, code spans, raw HTML
//! and autolinks keep their precedence over emphasis and render literally. Each line is its own
//! block: emphasis pairs within a line, in time linear in its length and without recursion, so a
//! line nested to any depth renders.

mod atoms;

use atoms::{Backticks, atom, punctuation, space};
use rustc_hash::FxHashMap;
#[cfg(feature = "styled")]
use siros_i18n::{Style, Styles};
use siros_i18n::{Text, TextWriter};

/// One line's emphasis tree as CommonMark 0.31.2 HTML: a paragraph of `<em>` and `<strong>`
/// elements, text escaped, `<u>` and `</u>` as written. CommonMark's own examples state their
/// expected output in this form.
#[must_use]
pub fn commonmark_html(line: &str) -> String {
    format!("<p>{}</p>\n", html(&inlines(line)))
}

/// The text as a [`Text`]: with the feature `styled`, its emphasis, strong and underline spans;
/// without it, the text of its spans, the markup left out.
#[must_use]
pub fn text(markdown: &str) -> Text {
    let mut out = TextWriter::new();
    let Ok(()) = write(markdown, &mut out, |out, piece| {
        out.push_str(piece);
        Ok::<(), std::convert::Infallible>(())
    });
    out.finish()
}

/// The text of the spans, the markup left out: what a `mini_markdown` value shows (View §3,
/// which lets a value render as plain text).
#[must_use]
pub fn plain(markdown: &str) -> String {
    let mut out = String::with_capacity(markdown.len());
    for (k, line) in markdown.split('\n').enumerate() {
        if k > 0 {
            out.push('\n');
        }
        for (text, _) in line_pieces(line) {
            out.push_str(&text);
        }
    }
    out
}

/// Writes the text's pieces to `out` in order, each by `piece` under its styles (set on `out`
/// with the feature `styled`), each line's pieces after a line feed.
///
/// # Errors
///
/// The first error `piece` gives.
pub(crate) fn write<E>(
    markdown: &str,
    out: &mut TextWriter,
    mut piece: impl FnMut(&mut TextWriter, &str) -> Result<(), E>,
) -> Result<(), E> {
    for (k, line) in markdown.split('\n').enumerate() {
        if k > 0 {
            #[cfg(feature = "styled")]
            out.style(Styles::empty());
            piece(out, "\n")?;
        }
        #[cfg_attr(not(feature = "styled"), expect(unused_variables, reason = "no style"))]
        for (text, styles) in line_pieces(line) {
            #[cfg(feature = "styled")]
            out.style(styles);
            piece(out, &text)?;
        }
    }
    #[cfg(feature = "styled")]
    out.style(Styles::empty());
    Ok(())
}

/// A piece's styles: emphasis, strong and underline with the feature `styled`, none without.
#[cfg(feature = "styled")]
type Styled = Styles;
/// A piece's styles: none without the feature `styled`.
#[cfg(not(feature = "styled"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Styled;

/// A line's styles outside every emphasis and underline.
#[cfg(feature = "styled")]
const UNSTYLED: Styled = Styles::empty();
/// A line's styles outside every emphasis and underline.
#[cfg(not(feature = "styled"))]
const UNSTYLED: Styled = Styled;

/// `styled` with `style` added.
#[cfg(feature = "styled")]
const fn with(styled: Styled, style: Style) -> Styled {
    styled.with(style)
}

/// One line's pieces with their styles: emphasis by its pairs, then `<u>` and `</u>` paired in
/// order across it, a tag without its pair as written. A tag is paired when the line's depth of
/// open tags later falls below its own; a piece is underlined when it later falls below the
/// piece's.
fn line_pieces(line: &str) -> Vec<(String, Styled)> {
    let flat = flatten(inlines(line));
    let mut depth = 0usize;
    let depths: Vec<(usize, usize)> = flat
        .iter()
        .map(|item| {
            let before = depth;
            match item.piece {
                Piece::Open => depth += 1,
                Piece::Close => depth = depth.saturating_sub(1),
                Piece::Text(_) => {}
            }
            (before, depth)
        })
        .collect();
    let mut lowest = usize::MAX;
    let mut later: Vec<usize> = depths
        .iter()
        .rev()
        .map(|&(_, after)| {
            let later = lowest;
            lowest = lowest.min(after);
            later
        })
        .collect();
    later.reverse();
    let mut out: Vec<(String, Styled)> = Vec::new();
    for ((item, (before, after)), later) in flat.into_iter().zip(depths).zip(later) {
        let text = match item.piece {
            Piece::Open if later < after => continue,
            Piece::Close if before > 0 => continue,
            Piece::Open => "<u>".to_owned(),
            Piece::Close => "</u>".to_owned(),
            Piece::Text(text) => text,
        };
        #[cfg(feature = "styled")]
        let styles = if later < after {
            with(item.style, Style::Underline)
        } else {
            item.style
        };
        #[cfg(not(feature = "styled"))]
        let styles = item.style;
        match out.last_mut() {
            Some((last, held)) if *held == styles => last.push_str(&text),
            _ => out.push((text, styles)),
        }
    }
    out
}

/// What a flattened item holds.
enum Piece {
    Text(String),
    Open,
    Close,
}

struct Flat {
    piece: Piece,
    style: Styled,
}

/// An underline tag as written.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Tag {
    Open,
    Close,
}

/// An inline of a line as scanned: text, an underline tag, or a delimiter run.
enum Inline {
    Text(String),
    Underline(Tag),
    Run(Run),
}

/// A delimiter run (CommonMark §6.2): its character, the delimiters it keeps, its length as
/// written, and whether it can open and close emphasis.
struct Run {
    ch: char,
    count: usize,
    original: usize,
    can_open: bool,
    can_close: bool,
}

/// Emphasis a pair of delimiter runs makes: of one delimiter each, or strong of two.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Emphasis {
    Em,
    Strong,
}

impl Emphasis {
    /// The delimiters each run of the pair spends.
    const fn delimiters(self) -> usize {
        match self {
            Self::Em => 1,
            Self::Strong => 2,
        }
    }
}

/// An inline in the line's order, with the emphasis that ends before it and the emphasis that
/// begins after it: `closes` in the order they end, `opens` in the order they were paired, the
/// innermost first.
struct Item {
    inline: Inline,
    closes: Vec<Emphasis>,
    opens: Vec<Emphasis>,
}

impl Item {
    const fn new(inline: Inline) -> Self {
        Self {
            inline,
            closes: Vec::new(),
            opens: Vec::new(),
        }
    }

    /// Pairs the item, a run that opens emphasis `closer` closes, with it: each spends the
    /// pair's delimiters; `None` when it is no such run.
    fn take(&mut self, closer: &mut Run) -> Option<Emphasis> {
        let Inline::Run(opener) = &mut self.inline else {
            return None;
        };
        if !opener.opens(closer) {
            return None;
        }
        let emphasis = if opener.count >= 2 && closer.count >= 2 {
            Emphasis::Strong
        } else {
            Emphasis::Em
        };
        opener.count -= emphasis.delimiters();
        closer.count -= emphasis.delimiters();
        self.opens.push(emphasis);
        Some(emphasis)
    }

    /// Whether the item is a run that kept no delimiter.
    const fn spent(&self) -> bool {
        matches!(&self.inline, Inline::Run(run) if run.count == 0)
    }
}

/// The runs that may still open emphasis, as positions among the line's items, the nearest
/// last; and for each kind of closer, how many of the earliest no closer of its kind can pair
/// with (CommonMark's `openers_bottom`): a closer seeks an opener above it alone.
#[derive(Default)]
struct Openers {
    stack: Vec<usize>,
    bottoms: FxHashMap<CloserKind, usize>,
}

/// What decides which runs a closer pairs with besides the runs': its character, whether it can
/// open, and its length as written modulo 3 (the rule of 3).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct CloserKind {
    ch: char,
    can_open: bool,
    length: usize,
}

impl Openers {
    /// The first position of the stack a closer of the kind seeks an opener at.
    fn bottom(&self, kind: CloserKind) -> usize {
        // No closer of the kind paired with none yet: the stack's first.
        self.bottoms.get(&kind).copied().unwrap_or(0)
    }

    /// The stack cut to its first `len` openers, no bottom above its top: a run pushed later
    /// is above every bottom.
    fn truncate(&mut self, len: usize) {
        self.stack.truncate(len);
        for bottom in self.bottoms.values_mut() {
            *bottom = (*bottom).min(len);
        }
    }
}

/// A line's items, emphasis paired by CommonMark §6.3's "process emphasis" over the whole line:
/// each closer, in order, with the nearest run before it that opens it, again while it keeps
/// delimiters; the runs between them can open no later emphasis.
fn inlines(line: &str) -> Vec<Item> {
    let mut items: Vec<Item> = Vec::new();
    let mut openers = Openers::default();
    for inline in scan(line) {
        match inline {
            Inline::Run(run) if run.can_close => close(&mut items, &mut openers, run),
            Inline::Run(run) => {
                if run.can_open {
                    openers.stack.push(items.len());
                }
                items.push(Item::new(Inline::Run(run)));
            }
            other => items.push(Item::new(other)),
        }
    }
    items
}

/// The line as text, underline tags and delimiter runs, in order.
fn scan(line: &str) -> Vec<Inline> {
    let chars: Vec<char> = line.chars().collect();
    let mut backticks = Backticks::default();
    let mut out = Vec::new();
    let mut text = String::new();
    let mut i = 0;
    while let Some(&c) = chars.get(i) {
        let end = atom(&chars, i, &mut backticks);
        if end > i {
            text.extend(chars.iter().skip(i).take(end - i));
            i = end;
            continue;
        }
        if let Some((tag, len)) = underline_tag(&chars, i) {
            flush(&mut out, &mut text);
            out.push(Inline::Underline(tag));
            i += len;
            continue;
        }
        if c == '*' || c == '_' {
            flush(&mut out, &mut text);
            let run = Run::at(&chars, i, c);
            i += run.count;
            out.push(Inline::Run(run));
            continue;
        }
        text.push(c);
        i += 1;
    }
    flush(&mut out, &mut text);
    out
}

/// Appends the pending text as a text inline.
fn flush(out: &mut Vec<Inline>, text: &mut String) {
    if !text.is_empty() {
        out.push(Inline::Text(std::mem::take(text)));
    }
}

/// Pairs the closer with the nearest opener above its kind's bottom, again while it keeps
/// delimiters, the openers above a paired one leaving the stack; a closer that pairs with none
/// raises its kind's bottom to the stack's top. A closer that keeps delimiters stays a possible
/// opener when it can open.
fn close(items: &mut Vec<Item>, openers: &mut Openers, mut closer: Run) {
    let kind = closer.kind();
    let mut closes = Vec::new();
    while closer.count > 0 {
        let bottom = openers.bottom(kind);
        let paired = openers
            .stack
            .iter()
            .enumerate()
            .skip(bottom)
            .rev()
            .find_map(|(k, &at)| {
                items
                    .get_mut(at)
                    .and_then(|item| item.take(&mut closer))
                    .map(|emphasis| (k, at, emphasis))
            });
        let Some((k, at, emphasis)) = paired else {
            let top = openers.stack.len();
            *openers.bottoms.entry(kind).or_default() = top;
            break;
        };
        closes.push(emphasis);
        let spent = items.get(at).is_some_and(Item::spent);
        openers.truncate(if spent { k } else { k + 1 });
    }
    let opens = closer.count > 0 && closer.can_open;
    items.push(Item {
        inline: Inline::Run(closer),
        closes,
        opens: Vec::new(),
    });
    if opens {
        openers.stack.push(items.len() - 1);
    }
}

/// The inlines as CommonMark HTML.
fn html(items: &[Item]) -> String {
    let tag = |emphasis: Emphasis, closing: bool| {
        let name = match emphasis {
            Emphasis::Em => "em",
            Emphasis::Strong => "strong",
        };
        if closing {
            format!("</{name}>")
        } else {
            format!("<{name}>")
        }
    };
    let mut out = String::new();
    for item in items {
        for &emphasis in &item.closes {
            out.push_str(&tag(emphasis, true));
        }
        match &item.inline {
            Inline::Text(text) => out.push_str(
                &text
                    .replace('&', "&amp;")
                    .replace('<', "&lt;")
                    .replace('>', "&gt;")
                    .replace('"', "&quot;"),
            ),
            Inline::Run(run) => out.push_str(&run.text()),
            Inline::Underline(Tag::Open) => out.push_str("<u>"),
            Inline::Underline(Tag::Close) => out.push_str("</u>"),
        }
        for &emphasis in item.opens.iter().rev() {
            out.push_str(&tag(emphasis, false));
        }
    }
    out
}

/// The items' pieces, each with the styles of the emphasis around it.
fn flatten(items: Vec<Item>) -> Vec<Flat> {
    let mut depth = Depth::default();
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        for emphasis in item.closes {
            depth.close(emphasis);
        }
        let piece = match item.inline {
            Inline::Text(text) => Some(Piece::Text(text)),
            Inline::Run(run) if run.count == 0 => None,
            Inline::Run(run) => Some(Piece::Text(run.text())),
            Inline::Underline(Tag::Open) => Some(Piece::Open),
            Inline::Underline(Tag::Close) => Some(Piece::Close),
        };
        if let Some(piece) = piece {
            out.push(Flat {
                piece,
                style: depth.styled(),
            });
        }
        for emphasis in item.opens {
            depth.open(emphasis);
        }
    }
    out
}

/// How many emphasis and strong emphasis pairs enclose the next piece.
#[derive(Default)]
struct Depth {
    em: usize,
    strong: usize,
}

impl Depth {
    const fn count(&mut self, emphasis: Emphasis) -> &mut usize {
        match emphasis {
            Emphasis::Em => &mut self.em,
            Emphasis::Strong => &mut self.strong,
        }
    }

    const fn open(&mut self, emphasis: Emphasis) {
        *self.count(emphasis) += 1;
    }

    fn close(&mut self, emphasis: Emphasis) {
        let count = self.count(emphasis);
        *count = count.saturating_sub(1);
    }

    /// The styles of a piece the pairs enclose.
    #[cfg(feature = "styled")]
    const fn styled(&self) -> Styled {
        let mut styled = UNSTYLED;
        if self.em > 0 {
            styled = with(styled, Style::Emphasis);
        }
        if self.strong > 0 {
            styled = with(styled, Style::Strong);
        }
        styled
    }

    /// The styles of a piece: none without the feature `styled`.
    #[cfg(not(feature = "styled"))]
    const fn styled(&self) -> Styled {
        UNSTYLED
    }
}

impl Run {
    /// The run of `c` at `i`, whether it can open and close emphasis (CommonMark §6.2: left- and
    /// right-flanking runs; `_` also by the punctuation around it).
    fn at(chars: &[char], i: usize, c: char) -> Self {
        let count = chars.iter().skip(i).take_while(|&&x| x == c).count();
        let before = i.checked_sub(1).and_then(|k| chars.get(k).copied());
        let after = chars.get(i + count).copied();
        let left = !space(after) && (!punctuation(after) || space(before) || punctuation(before));
        let right = !space(before) && (!punctuation(before) || space(after) || punctuation(after));
        let (can_open, can_close) = if c == '*' {
            (left, right)
        } else {
            (
                left && (!right || punctuation(before)),
                right && (!left || punctuation(after)),
            )
        };
        Self {
            ch: c,
            count,
            original: count,
            can_open,
            can_close,
        }
    }

    /// The delimiters the run keeps, as text.
    fn text(&self) -> String {
        self.ch.to_string().repeat(self.count)
    }

    /// The kind of closer it is.
    const fn kind(&self) -> CloserKind {
        CloserKind {
            ch: self.ch,
            can_open: self.can_open,
            length: self.original % 3,
        }
    }

    /// Whether the run opens emphasis `closer` closes: of one character, able to open, holding
    /// delimiters, and no odd match (CommonMark's "rule of 3": a pair one of whose runs can both
    /// open and close does not match when the lengths sum to a multiple of 3, unless both are
    /// multiples of 3).
    fn opens(&self, closer: &Run) -> bool {
        let odd = (self.can_close || closer.can_open)
            && (self.original + closer.original).is_multiple_of(3)
            && !(self.original.is_multiple_of(3) && closer.original.is_multiple_of(3));
        self.ch == closer.ch && self.can_open && self.count > 0 && !odd
    }
}

/// `<u>` or `</u>` at `i`, with its length.
fn underline_tag(chars: &[char], i: usize) -> Option<(Tag, usize)> {
    let starts = |tag: &[char]| chars.iter().skip(i).take(tag.len()).eq(tag);
    if starts(&['<', 'u', '>']) {
        Some((Tag::Open, 3))
    } else if starts(&['<', '/', 'u', '>']) {
        Some((Tag::Close, 4))
    } else {
        None
    }
}
