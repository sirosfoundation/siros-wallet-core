//! A `[formats.<name>]` section, written from one pattern for each combination of its
//! selectors' values. The message keeps a selector when some pattern depends on it, and a
//! variant when MF2's variant matching would otherwise resolve its combination to another
//! pattern. A variable is declared when a kept variant or a kept declaration names it.

use rustc_hash::FxHashSet;

use crate::cldr::CldrError;

use super::Out;

/// A part of a variant's pattern.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Piece {
    /// Literal text.
    Text(String),
    /// A variable's value: `{$name}`.
    Var(String),
    /// A format defined before, applied to the value the message writes: `{:call}`.
    Call(String),
}

/// A variant's pattern.
pub(super) type Pattern = Vec<Piece>;

/// The variable `name`.
pub(super) fn var(name: &str) -> Piece {
    Piece::Var(name.to_owned())
}

/// Literal text.
pub(super) fn text(text: &str) -> Piece {
    Piece::Text(text.to_owned())
}

/// A pattern as MF2's quoted pattern writes it, `\`, `{` and `}` escaped, and each character a
/// resource line takes only escaped written as the resource format's escape.
fn quoted(pattern: &[Piece]) -> String {
    let mut out = String::from("{{");
    for piece in pattern {
        match piece {
            Piece::Text(text) => {
                for c in text.chars() {
                    match c {
                        '\\' | '{' | '}' => {
                            out.push('\\');
                            out.push(c);
                        }
                        '\u{0}'..='\u{1F}' | '\u{7F}'..='\u{9F}' | '\u{2028}' | '\u{2029}' => {
                            out.push_str(&format!("\\u{:04X}", u32::from(c)));
                        }
                        c => out.push(c),
                    }
                }
            }
            Piece::Var(name) => out.push_str(&format!("{{${name}}}")),
            Piece::Call(call) => out.push_str(&format!("{{:{call}}}")),
        }
    }
    out.push_str("}}");
    out
}

/// A part of a joining pattern: text, or the slot `{0}` or `{1}`.
pub(super) enum Part {
    Text(String),
    Slot(char),
}

/// A joining pattern's parts, each of `slots` once (icu_pattern's quoting: `''` an apostrophe,
/// quoted text literal); `None` for another form.
pub(super) fn parts(text: &str, slots: &[char]) -> Option<Vec<Part>> {
    let mut parts = Vec::new();
    let mut run = String::new();
    let mut quoted = false;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\'' if chars.next_if_eq(&'\'').is_some() => run.push('\''),
            '\'' => quoted = !quoted,
            '{' if !quoted => {
                let slot = chars.next()?;
                if chars.next() != Some('}') {
                    return None;
                }
                if !run.is_empty() {
                    parts.push(Part::Text(std::mem::take(&mut run)));
                }
                parts.push(Part::Slot(slot));
            }
            c => run.push(c),
        }
    }
    if !run.is_empty() {
        parts.push(Part::Text(run));
    }
    let once = |slot: &char| {
        parts
            .iter()
            .filter(|part| matches!(part, Part::Slot(s) if s == slot))
            .count()
            == 1
    };
    let known = parts
        .iter()
        .all(|part| !matches!(part, Part::Slot(s) if !slots.contains(s)));
    (!quoted && known && slots.iter().all(once)).then_some(parts)
}

/// The pattern of joined parts, each slot's pattern in its place.
pub(super) fn join(parts: &[Part], slot: &dyn Fn(char) -> Pattern) -> Pattern {
    let mut pattern = Pattern::new();
    for part in parts {
        match part {
            Part::Text(run) => pattern.push(text(run)),
            Part::Slot(s) => pattern.extend(slot(*s)),
        }
    }
    pattern
}

/// What a declaration defines.
#[derive(Debug, Clone)]
enum Kind {
    /// A `let` field: `name = expression`.
    Let(String),
    /// An MF2 local: `.local $name = {expression}`.
    Local(String),
}

/// A variable a format declares.
#[derive(Debug, Clone)]
struct Declaration {
    name: String,
    kind: Kind,
    /// The declared variables its definition names.
    needs: Vec<String>,
    /// Whether the format declares it whether or not a pattern names it: a `let` field that
    /// replaces a field of the value.
    kept: bool,
}

/// The variables a format may declare, each definition after those it names.
#[derive(Debug, Default)]
pub(super) struct Declarations {
    list: Vec<Declaration>,
}

impl Declarations {
    fn define(&mut self, name: &str, kind: Kind, needs: &[&str], kept: bool) {
        if self.list.iter().all(|held| held.name != name) {
            self.list.push(Declaration {
                name: name.to_owned(),
                kind,
                needs: needs.iter().map(|need| (*need).to_owned()).collect(),
                kept,
            });
        }
    }

    /// The `let` field `name = expression`, naming the declared variables `needs`. A name
    /// declared before keeps its definition: a name stands for one definition.
    pub(super) fn field(&mut self, name: &str, expression: &str, needs: &[&str]) {
        self.define(name, Kind::Let(expression.to_owned()), needs, false);
    }

    /// The `let` field `name = expression` that replaces the value's field `name`, naming the
    /// declared variables `needs`: the format declares it whether or not a pattern names it.
    pub(super) fn replace(&mut self, name: &str, expression: &str, needs: &[&str]) {
        self.define(name, Kind::Let(expression.to_owned()), needs, true);
    }

    /// The local `.local $name = {expression}`, naming the declared variables `needs`.
    pub(super) fn local(&mut self, name: &str, expression: &str, needs: &[&str]) {
        self.define(name, Kind::Local(expression.to_owned()), needs, false);
    }

    /// The declarations `used` names, those kept, and those their definitions name, in
    /// definition order.
    fn reached(&self, mut used: FxHashSet<String>) -> Vec<&Declaration> {
        let kept = self.list.iter().filter(|declaration| declaration.kept);
        used.extend(kept.map(|declaration| declaration.name.clone()));
        let mut grown = true;
        while grown {
            grown = false;
            for declaration in self.list.iter().rev() {
                if used.contains(&declaration.name) {
                    for need in &declaration.needs {
                        grown |= used.insert(need.clone());
                    }
                }
            }
        }
        self.list
            .iter()
            .filter(|declaration| used.contains(&declaration.name))
            .collect()
    }
}

/// A variable a message selects on, and its values: the one `*` stands for, then the others.
#[derive(Debug, Clone)]
pub(super) struct Selector {
    name: String,
    default: String,
    others: Vec<String>,
    /// Whether the message declares it `.input {$name :string}`: an option or a `let` field. A
    /// number is a declared local.
    text: bool,
}

impl Selector {
    /// A selector on the `let` field `name`, which takes `default` and `others`.
    pub(super) fn field(name: &str, default: &str, others: &[&str]) -> Self {
        Self {
            name: name.to_owned(),
            default: default.to_owned(),
            others: others.iter().map(|value| (*value).to_owned()).collect(),
            text: true,
        }
    }

    /// A selector on an option the format declares.
    pub(super) fn option(choice: &Choice) -> Self {
        Self::field(choice.name, choice.default, choice.others)
    }

    /// A selector on the number local `name` by the plural categories other than `other`.
    pub(super) fn plural(name: &str, categories: &[&str]) -> Self {
        Self {
            name: name.to_owned(),
            default: "other".to_owned(),
            others: categories.iter().map(|value| (*value).to_owned()).collect(),
            text: false,
        }
    }
}

/// An option a format declares: its name, its default value and its other values.
pub(super) struct Choice {
    pub(super) name: &'static str,
    pub(super) default: &'static str,
    pub(super) others: &'static [&'static str],
}

/// A format: its section's settings and its declarations.
pub(super) struct Format<'a> {
    pub(super) name: &'static str,
    pub(super) of: &'static str,
    /// The schema whose values take the format where the wording names no function.
    pub(super) default: Option<&'static str>,
    pub(super) options: &'a [&'a Choice],
    /// Further settings, each key and value, written after the options.
    pub(super) settings: &'a [(&'a str, &'a str)],
    pub(super) declarations: Declarations,
}

/// One selector's value in a combination: its index, 0 for the default, and its text.
struct Dial<'a> {
    selector: &'a Selector,
    at: usize,
    value: &'a str,
}

impl<'a> Dial<'a> {
    fn new(selector: &'a Selector) -> Self {
        Self {
            selector,
            at: 0,
            value: &selector.default,
        }
    }

    /// Turns to the next value; past the last, back to the default, and `true`.
    fn turn(&mut self) -> bool {
        match self.selector.others.get(self.at) {
            Some(next) => {
                self.at += 1;
                self.value = next;
                false
            }
            None => {
                self.at = 0;
                self.value = &self.selector.default;
                true
            }
        }
    }
}

/// One combination of selector values, by index, 0 for the default, and as written, and its
/// pattern.
struct Cell<'a> {
    at: Vec<usize>,
    values: Vec<&'a str>,
    pattern: Pattern,
    written: String,
}

/// Whether `a` and `b` differ in the selector at `position` alone.
fn twins(a: &Cell<'_>, b: &Cell<'_>, position: usize) -> bool {
    a.at.iter()
        .zip(&b.at)
        .enumerate()
        .all(|(at, (x, y))| (at == position) != (x == y))
}

/// Whether some pattern changes with the value of the selector at `position` alone.
fn depends(cells: &[Cell<'_>], position: usize) -> bool {
    cells.iter().any(|a| {
        cells
            .iter()
            .any(|b| twins(a, b, position) && a.written != b.written)
    })
}

/// The cells with the selectors outside `kept` at their default, each keeping the indices and
/// values of `kept`.
fn project<'a>(cells: Vec<Cell<'a>>, kept: &[usize]) -> Vec<Cell<'a>> {
    let keep = |position: &usize| kept.contains(position);
    cells
        .into_iter()
        .filter(|cell| {
            cell.at
                .iter()
                .enumerate()
                .all(|(position, index)| *index == 0 || keep(&position))
        })
        .map(|cell| Cell {
            at: cell
                .at
                .iter()
                .enumerate()
                .filter(|(position, _)| keep(position))
                .map(|(_, index)| *index)
                .collect(),
            values: cell
                .values
                .iter()
                .enumerate()
                .filter(|(position, _)| keep(position))
                .map(|(_, value)| *value)
                .collect(),
            ..cell
        })
        .collect()
}

/// The variant MF2 picks for `at` among `rows` (`*` written as index 0): of those whose keys
/// each match, the one that prefers a key to `*` at the earliest selector.
fn picked<'r, 'a>(rows: &'r [Cell<'a>], at: &[usize]) -> Option<&'r Cell<'a>> {
    rows.iter()
        .filter(|row| {
            row.at
                .iter()
                .zip(at)
                .all(|(key, value)| *key == 0 || key == value)
        })
        .max_by_key(|row| row.at.iter().map(|key| *key != 0).collect::<Vec<bool>>())
}

/// The fewest variants that resolve each cell to its pattern: from the cell of `*` keys alone
/// to those of more keys, a cell becomes a variant when the variants before it resolve it to
/// another pattern. The variants are ordered by each selector's values, `*` last.
fn variants(mut cells: Vec<Cell<'_>>) -> Vec<Cell<'_>> {
    cells.sort_by_key(|cell| cell.at.iter().filter(|index| **index != 0).count());
    let mut rows: Vec<Cell<'_>> = Vec::new();
    for cell in cells {
        let resolved = picked(&rows, &cell.at).map(|row| row.written.as_str());
        if resolved != Some(cell.written.as_str()) {
            rows.push(cell);
        }
    }
    rows.sort_by_key(|row| {
        row.at
            .iter()
            .map(|index| match index {
                0 => usize::MAX,
                index => *index,
            })
            .collect::<Vec<usize>>()
    });
    rows
}

impl Format<'_> {
    /// Writes the section: `of` gives the pattern of each combination of the `selectors`'
    /// values.
    pub(super) fn write<const N: usize>(
        self,
        out: &mut Out,
        selectors: [Selector; N],
        of: &dyn Fn([&str; N]) -> Result<Pattern, CldrError>,
    ) -> Result<(), CldrError> {
        let mut dials = selectors.each_ref().map(Dial::new);
        let mut cells = Vec::new();
        loop {
            let values = dials.each_ref().map(|dial| dial.value);
            let pattern = of(values)?;
            cells.push(Cell {
                at: dials.iter().map(|dial| dial.at).collect(),
                values: values.to_vec(),
                written: quoted(&pattern),
                pattern,
            });
            if dials.iter_mut().rev().all(Dial::turn) {
                break;
            }
        }
        let kept: Vec<usize> = (0..N)
            .filter(|position| depends(&cells, *position))
            .collect();
        let used: Vec<&Selector> = selectors
            .iter()
            .enumerate()
            .filter(|(position, _)| kept.contains(position))
            .map(|(_, selector)| selector)
            .collect();
        let rows = variants(project(cells, &kept));
        self.settings(out, &used, &rows)
    }

    fn settings(
        &self,
        out: &mut Out,
        selectors: &[&Selector],
        rows: &[Cell<'_>],
    ) -> Result<(), CldrError> {
        // A section head writes the `:` of a namespaced name escaped.
        out.section(&format!("formats.{}", self.name.replace(':', "\\:")));
        out.setting("of", self.of)?;
        if let Some(schema) = self.default {
            out.setting("default", schema)?;
        }
        for choice in self.options {
            let mut values = vec![choice.default];
            values.extend(choice.others);
            out.setting(&format!("option.{}", choice.name), &values.join(" "))?;
        }
        for (key, value) in self.settings {
            out.setting(key, value)?;
        }
        let mut used: FxHashSet<String> = selectors.iter().map(|s| s.name.clone()).collect();
        used.extend(
            rows.iter()
                .flat_map(|row| &row.pattern)
                .filter_map(|piece| match piece {
                    Piece::Var(name) => Some(name.clone()),
                    Piece::Text(_) | Piece::Call(_) => None,
                }),
        );
        let declared = self.declarations.reached(used);
        let lets: Vec<String> = declared
            .iter()
            .filter_map(|declaration| match &declaration.kind {
                Kind::Let(expression) => Some(format!("{} = {expression}", declaration.name)),
                Kind::Local(_) => None,
            })
            .collect();
        if !lets.is_empty() {
            out.lines("let", &lets)?;
        }
        out.line("message =");
        for selector in selectors.iter().filter(|selector| selector.text) {
            out.line(&format!("  .input {{${} :string}}", selector.name));
        }
        for declaration in &declared {
            if let Kind::Local(expression) = &declaration.kind {
                out.line(&format!(
                    "  .local ${} = {{{expression}}}",
                    declaration.name
                ));
            }
        }
        if !selectors.is_empty() {
            let names: Vec<String> = selectors.iter().map(|s| format!("${}", s.name)).collect();
            out.line(&format!("  .match {}", names.join(" ")));
        }
        for row in rows {
            let keys: Vec<&str> = row
                .at
                .iter()
                .zip(&row.values)
                .map(|(index, value)| if *index == 0 { "*" } else { value })
                .collect();
            let keys = keys.join(" ");
            let gap = if keys.is_empty() { "" } else { " " };
            out.line(&format!("  {keys}{gap}{}", row.written));
        }
        Ok(())
    }
}
