//! PaSO View §3's `mini_markdown`: CommonMark 0.31.2 §6.2 emphasis and strong emphasis, `<u>`
//! underline (§6.6), every other construct literal. Backslash escapes, code spans, raw HTML
//! and autolinks keep their precedence over emphasis and render literally. Each line is its own
//! block: emphasis pairs within a line.

mod atoms;

use atoms::{atom, punctuation, space};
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

/// `styled` inside an emphasis, strong or not.
#[cfg(feature = "styled")]
const fn emphasised(styled: Styled, strong: bool) -> Styled {
    with(
        styled,
        if strong {
            Style::Strong
        } else {
            Style::Emphasis
        },
    )
}

/// `styled` inside an emphasis, which styles nothing without the feature `styled`.
#[cfg(not(feature = "styled"))]
const fn emphasised(styled: Styled, _strong: bool) -> Styled {
    styled
}

/// One line's pieces with their styles: emphasis by its tree, then `<u>` and `</u>` paired in
/// order across it, a tag without its pair as written.
fn line_pieces(line: &str) -> Vec<(String, Styled)> {
    let mut flat = Vec::new();
    flatten(inlines(line), UNSTYLED, &mut flat);
    let mut open = Vec::new();
    let mut pairs = Vec::new();
    for (k, item) in flat.iter().enumerate() {
        match &item.piece {
            Piece::Open => open.push(k),
            Piece::Close => {
                if let Some(start) = open.pop() {
                    pairs.push((start, k));
                }
            }
            Piece::Text(_) => {}
        }
    }
    let paired = |k: usize| pairs.iter().any(|&(a, b)| a == k || b == k);
    #[cfg(feature = "styled")]
    let underlined = |k: usize| pairs.iter().any(|&(a, b)| a < k && k < b);
    let mut out: Vec<(String, Styled)> = Vec::new();
    for (k, item) in flat.into_iter().enumerate() {
        let text = match item.piece {
            Piece::Open | Piece::Close if paired(k) => continue,
            Piece::Open => "<u>".to_owned(),
            Piece::Close => "</u>".to_owned(),
            Piece::Text(text) => text,
        };
        #[cfg(feature = "styled")]
        let styles = if underlined(k) {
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

/// What a flattened inline item holds.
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

/// An inline of a line: text, an underline tag, the delimiters a run keeps, or emphasis owning
/// the inlines it encloses.
enum Inline {
    Text(String),
    Underline(Tag),
    Run(Run),
    Emphasis { strong: bool, children: Vec<Inline> },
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

/// A line's inlines, emphasis processed (CommonMark §6.3 "process emphasis" over the whole
/// line).
fn inlines(line: &str) -> Vec<Inline> {
    let mut done: Vec<Inline> = Vec::new();
    for inline in scan(line) {
        match inline {
            Inline::Run(run) if run.can_close => close(&mut done, run),
            other => done.push(other),
        }
    }
    done
}

/// The line as text, underline tags and delimiter runs, in order.
fn scan(line: &str) -> Vec<Inline> {
    let chars: Vec<char> = line.chars().collect();
    let mut out = Vec::new();
    let mut text = String::new();
    let mut i = 0;
    while let Some(&c) = chars.get(i) {
        let end = atom(&chars, i);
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

/// Pairs the closer with the nearest opener before it, again while it keeps delimiters; the
/// inlines between them become the emphasis's children. A closer without an opener stays a
/// possible opener when it can open.
fn close(done: &mut Vec<Inline>, mut closer: Run) {
    while let Some((mut opener, children)) = take_opener(done, &closer) {
        let used = if opener.count >= 2 && closer.count >= 2 {
            2
        } else {
            1
        };
        opener.count -= used;
        closer.count -= used;
        done.push(Inline::Run(opener));
        done.push(Inline::Emphasis {
            strong: used == 2,
            children,
        });
        if closer.count == 0 {
            break;
        }
    }
    done.push(Inline::Run(closer));
}

/// The nearest run of `done` that opens emphasis `closer` closes, taken out with the inlines
/// after it; `done` unchanged when none does.
fn take_opener(done: &mut Vec<Inline>, closer: &Run) -> Option<(Run, Vec<Inline>)> {
    let mut after = Vec::new();
    while let Some(inline) = done.pop() {
        match inline {
            Inline::Run(run) if run.opens(closer) => {
                after.reverse();
                return Some((run, after));
            }
            other => after.push(other),
        }
    }
    done.extend(after.into_iter().rev());
    None
}

/// The inlines as CommonMark HTML.
fn html(inlines: &[Inline]) -> String {
    inlines
        .iter()
        .map(|inline| match inline {
            Inline::Text(text) => text
                .replace('&', "&amp;")
                .replace('<', "&lt;")
                .replace('>', "&gt;")
                .replace('"', "&quot;"),
            Inline::Run(run) => run.text(),
            Inline::Underline(Tag::Open) => "<u>".to_owned(),
            Inline::Underline(Tag::Close) => "</u>".to_owned(),
            Inline::Emphasis {
                strong: false,
                children,
            } => format!("<em>{}</em>", html(children)),
            Inline::Emphasis {
                strong: true,
                children,
            } => format!("<strong>{}</strong>", html(children)),
        })
        .collect()
}

/// The inlines' pieces, each with its styles.
fn flatten(inlines: Vec<Inline>, style: Styled, out: &mut Vec<Flat>) {
    for inline in inlines {
        let piece = match inline {
            Inline::Text(text) => Piece::Text(text),
            Inline::Run(run) if run.count == 0 => continue,
            Inline::Run(run) => Piece::Text(run.text()),
            Inline::Underline(Tag::Open) => Piece::Open,
            Inline::Underline(Tag::Close) => Piece::Close,
            Inline::Emphasis { strong, children } => {
                flatten(children, emphasised(style, strong), out);
                continue;
            }
        };
        out.push(Flat { piece, style });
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
