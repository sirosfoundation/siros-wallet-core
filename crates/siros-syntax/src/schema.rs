//! Schemas: each reads a text into fields, computes fields from them and checks them.
//!
//! A `[schemas.<name>]` section holds:
//!
//! - `read` (required): one pattern per line. The first that reads the whole text gives the
//!   value its fields.
//! - `let`: `field = expression` lines, in order. A field whose expression is absent is absent.
//! - `check`: `field: expression` lines. A check applies to a value that has the field, which
//!   must make the expression 1.
//!
//! A text is refused at the first byte that leaves the form: the earlier of the byte no pattern
//! reads past, and the first byte of a read field whose check gives 0. A `[tables]` section
//! holds a table per setting, each line a key and its text.

use std::fmt;

use siros_explain::Explain;

#[cfg(feature = "write")]
use crate::code::Writer;
use crate::code::{Reader, Undecoded};
use crate::expr::{Expr, Fault, Named};
use crate::number::Field;
use crate::pattern::{self, Leaf, Piece};
use crate::source::{Setting, Source, SourceRule};
use crate::table::Tables;

/// A source that defines no schemas: the rule it breaks.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Explain)]
pub enum SchemaError {
    /// A source that leaves the source syntax.
    #[error("line {line}: {rule}")]
    #[explain(id = "schema.source")]
    Source {
        /// The line, from 1.
        line: usize,
        /// The rule.
        #[source]
        rule: SourceRule,
    },
    /// Metadata, a setting under no section, a section that is neither `tables` nor
    /// `schemas.<name>`, and a schema defined twice.
    #[error("{section} is no section of schemas, or is given twice")]
    #[explain(id = "schema.section")]
    Section {
        /// The section, the metadata or the setting.
        section: String,
    },
    /// A table defined twice, with a line that is no key and text, or with a key given twice.
    #[error("the table {table} is given twice or holds a line that is no entry")]
    #[explain(id = "schema.table")]
    Table {
        /// The table.
        table: String,
    },
    /// A setting a schema does not take, takes once, or lacks.
    #[error("{schema}: the setting {key} is unknown, repeated or missing")]
    #[explain(id = "schema.setting")]
    Setting {
        /// The schema.
        schema: String,
        /// The setting.
        key: String,
    },
    /// A line that is no pattern, no `field = expression` or no `field: expression`.
    #[error("{schema}: {line} leaves the syntax")]
    #[explain(id = "schema.syntax")]
    Syntax {
        /// The schema.
        schema: String,
        /// The line.
        line: String,
    },
    /// A field, a table or a schema that nothing before defines.
    #[error("{schema} names {name}, which nothing before defines")]
    #[explain(id = "schema.unknown")]
    Unknown {
        /// The schema.
        schema: String,
        /// The name.
        name: String,
    },
    /// A field given twice.
    #[error("{schema} gives {field} twice")]
    #[explain(id = "schema.repeated")]
    Repeated {
        /// The schema.
        schema: String,
        /// The field.
        field: String,
    },
}

/// A text a schema refuses: `at` is the offset of the first byte that leaves the form, the
/// text's length when the text ends early.
#[derive(Debug, Clone, PartialEq, Eq, Hash, thiserror::Error, Explain)]
#[error("no {of}: the text leaves the form at byte {at}")]
#[explain(id = "malformed")]
pub struct Malformed {
    /// The schema.
    pub of: String,
    /// The byte offset where the text leaves the form.
    pub at: usize,
}

/// A value whose fields [`Rules::derive`] computed, refused by the rules' check of `field`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, thiserror::Error, Explain)]
#[error("the check of {field} refuses the value")]
#[explain(id = "refused")]
pub struct Refused {
    /// The field.
    pub field: String,
    /// The slots of the fields given before the rules that the check reads, its field's and its
    /// expression's, followed back through the rules before it; in order.
    #[explain(skip)]
    pub reaches: Vec<usize>,
}

/// A text a schema read: the schema's name and the text. Only [`Schema::value`] makes one.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Value {
    schema: Box<str>,
    text: Box<str>,
}

impl Value {
    /// The name of the schema that read it.
    #[must_use]
    pub fn schema(&self) -> &str {
        &self.schema
    }

    /// The text.
    #[must_use]
    pub fn text(&self) -> &str {
        &self.text
    }
}

impl fmt::Display for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}

/// A field in its slot: the field, when the value has it, its value when it is an integer, and
/// where a read field starts in the text.
#[derive(Debug, Clone, Copy)]
struct Cell<'a> {
    field: Option<Field<'a>>,
    int: Option<i64>,
    at: usize,
}

impl<'a> Cell<'a> {
    /// The cell of `field`, which the text holds from `at`.
    fn of(field: Option<Field<'a>>, at: usize) -> Self {
        Self {
            field,
            int: field.and_then(|field| field.int()),
            at,
        }
    }
}

/// The fields of a value, by slot: the schema's fields first, in the order of
/// [`Schema::fields`], then those pushed after them.
#[derive(Debug, Clone, Default)]
pub struct Fields<'a> {
    cells: Vec<Cell<'a>>,
}

impl<'a> Fields<'a> {
    /// No field, with room for `capacity`.
    #[must_use]
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            cells: Vec::with_capacity(capacity),
        }
    }

    /// The number of slots.
    #[must_use]
    pub fn len(&self) -> usize {
        self.cells.len()
    }

    /// Whether it has no slot.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.cells.is_empty()
    }

    /// The field in `slot`; `None` for a field the value lacks.
    #[must_use]
    pub fn get(&self, slot: usize) -> Option<Field<'a>> {
        self.cells.get(slot).and_then(|cell| cell.field)
    }

    /// The field in `slot` as an integer; `None` for a field the value lacks and for one that
    /// is no integer an `i64` holds.
    pub(crate) fn int(&self, slot: usize) -> Option<i64> {
        self.cells.get(slot).and_then(|cell| cell.int)
    }

    /// Adds a slot after the others.
    pub fn push(&mut self, field: Option<Field<'a>>) {
        self.cells.push(Cell::of(field, 0));
    }

    /// Adds the first `count` slots of `from` after the others.
    pub fn extend(&mut self, from: &Self, count: usize) {
        self.cells.extend(from.cells.iter().take(count));
    }

    /// `size` slots, each without a field.
    fn blank(&mut self, size: usize) {
        self.cells.clear();
        self.cells.resize(size, Cell::of(None, 0));
    }

    /// Puts `field`, which the text holds from `at`, in `slot`.
    fn set(&mut self, slot: u16, field: Option<Field<'a>>, at: usize) {
        if let Some(cell) = self.cells.get_mut(usize::from(slot)) {
            *cell = Cell::of(field, at);
        }
    }

    /// Where the field in `slot` starts in the text.
    fn at(&self, slot: u16) -> usize {
        self.cells.get(usize::from(slot)).map_or(0, |cell| cell.at)
    }
}

/// A schema, loaded: its name, its fields' names by slot, its patterns with every include
/// expanded, its lets and its checks.
#[derive(Debug, Clone)]
struct Loaded {
    name: Box<str>,
    fields: Vec<Box<str>>,
    patterns: Vec<Vec<Leaf>>,
    lets: Vec<Line>,
    checks: Vec<Line>,
}

/// A `field = expression` or a `field: expression` line: its field's name and slot, and its
/// expression.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Line {
    field: Box<str>,
    slot: u16,
    expr: Expr,
}

impl Line {
    /// Writes its field, its slot and its expression.
    #[cfg(feature = "write")]
    fn encode(&self, out: &mut Writer) {
        out.str(&self.field);
        out.u16(self.slot);
        self.expr.encode(out);
    }

    /// Reads a line [`Line::encode`] wrote.
    ///
    /// # Errors
    ///
    /// As [`Expr::decode`].
    fn decode(input: &mut Reader<'_>) -> Result<Self, Undecoded> {
        Ok(Self {
            field: input.boxed()?,
            slot: input.u16()?,
            expr: Expr::decode(input)?,
        })
    }

    /// The line with each slot through `to`; `None` for a slot `to` does not move.
    fn moved(&self, to: &dyn Fn(u16) -> Option<u16>) -> Option<Self> {
        Some(Self {
            field: self.field.clone(),
            slot: to(self.slot)?,
            expr: self.expr.moved(to)?,
        })
    }
}

/// A set of schemas and the tables their expressions read.
#[derive(Debug, Clone, Default)]
pub struct Schemas {
    tables: Tables,
    schemas: Vec<Loaded>,
}

/// A schema of a set.
#[derive(Debug, Clone, Copy)]
pub struct Schema<'s> {
    schemas: &'s Schemas,
    loaded: &'s Loaded,
}

/// Fields computed from a value's fields and further known fields: `field = expression` lines,
/// each line's field known to the lines after it, then `field: expression` checks.
///
/// A line that names a field the value's schema reads replaces it. Such lines stand together;
/// after them the schema computes its own fields again and its checks apply.
#[derive(Debug, Clone)]
pub struct Rules {
    /// The names of the slots: the schema's fields, the known fields, the added fields.
    names: Vec<Box<str>>,
    /// How many slots the fields given before the rules take: the schema's and the known.
    given: usize,
    /// The lines before those that replace fields, each adding a field after the others.
    before: Vec<Expr>,
    replacing: Option<Replacing>,
    /// The lines after those that replace fields, each adding a field after the others.
    after: Vec<Expr>,
    checks: Vec<Ruled>,
}

/// The lines that replace fields the schema reads, each with its field's slot, and the schema's
/// lets and checks, which apply again after them.
#[derive(Debug, Clone)]
struct Replacing {
    lines: Vec<(u16, Expr)>,
    lets: Vec<Line>,
    checks: Vec<Ruled>,
}

/// A check, and the slots of the given fields it reads through the rules before it.
#[derive(Debug, Clone)]
struct Ruled {
    check: Line,
    reaches: Box<[usize]>,
}

/// The given fields each slot holds at a point of the rules: a given field holds itself, and a
/// computed one the given fields its expression reads hold.
struct Flow(Vec<Vec<usize>>);

impl Flow {
    /// The given fields `expr` reads, in order; `None` for a slot the flow has not reached.
    fn of(&self, expr: &Expr) -> Option<Vec<usize>> {
        let mut reached = Vec::new();
        let mut outside = false;
        expr.slots(&mut |slot| match self.0.get(usize::from(slot)) {
            Some(held) => reached.extend(held),
            None => outside = true,
        });
        reached.sort_unstable();
        reached.dedup();
        (!outside).then_some(reached)
    }

    /// The slot `slot` holds what `expr` reads.
    fn set(&mut self, slot: u16, expr: &Expr) -> Option<()> {
        let reached = self.of(expr)?;
        *self.0.get_mut(usize::from(slot))? = reached;
        Some(())
    }

    /// A slot after the others holds what `expr` reads.
    fn push(&mut self, expr: &Expr) -> Option<()> {
        let reached = self.of(expr)?;
        self.0.push(reached);
        Some(())
    }

    /// Each check's given fields: its field's and its expression's.
    fn reach(&self, checks: &mut [Ruled]) -> Option<()> {
        for ruled in checks {
            let mut reached = self.of(&ruled.check.expr)?;
            reached.extend(self.0.get(usize::from(ruled.check.slot))?);
            reached.sort_unstable();
            reached.dedup();
            ruled.reaches = reached.into();
        }
        Some(())
    }
}

/// Named conditions: `name: expression` lines over a list of known fields.
#[derive(Debug, Clone)]
pub struct Conditions {
    cases: Vec<(Box<str>, Expr)>,
}

/// The slot of `name` among `fields`.
fn slot_of<S: AsRef<str>>(fields: &[S], name: &str) -> Option<u16> {
    let at = fields.iter().position(|field| field.as_ref() == name)?;
    u16::try_from(at).ok()
}

/// The slot of `name` among `fields`, added after the others when it is new.
fn slot_in(fields: &mut Vec<Box<str>>, name: &str) -> Option<u16> {
    slot_of(fields, name).or_else(|| {
        let at = u16::try_from(fields.len()).ok()?;
        fields.push(name.into());
        Some(at)
    })
}

impl Schemas {
    /// No schema and no table.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            tables: Tables::new(),
            schemas: Vec::new(),
        }
    }

    /// The schemas, with those `source` defines after them.
    ///
    /// # Errors
    ///
    /// The [`SchemaError`] the source breaks.
    pub fn source(mut self, source: &str) -> Result<Self, SchemaError> {
        let section = |section: &str| SchemaError::Section {
            section: section.to_owned(),
        };
        let source = Source::parse(source).map_err(|error| SchemaError::Source {
            line: error.line,
            rule: error.rule,
        })?;
        if let Some(metadata) = source.metadata.first() {
            return Err(section(&metadata.key));
        }
        for part in source.sections {
            match part.name {
                Some(name) => self.section(&name, part.settings)?,
                None => {
                    if let Some(setting) = part.settings.first() {
                        return Err(section(&setting.key));
                    }
                }
            }
        }
        Ok(self)
    }

    /// Adds the section `name`: `tables`, or `schemas.<name>`.
    ///
    /// # Errors
    ///
    /// The [`SchemaError`] the section breaks.
    pub fn section(&mut self, name: &str, settings: Vec<Setting<'_>>) -> Result<(), SchemaError> {
        if name == "tables" {
            return settings.into_iter().try_for_each(|setting| {
                if self.tables.define(&setting.key, setting.text.into_owned()) {
                    Ok(())
                } else {
                    Err(SchemaError::Table {
                        table: setting.key.into_owned(),
                    })
                }
            });
        }
        let schema = name
            .strip_prefix("schemas.")
            .filter(|schema| pattern::is_name(schema) && self.loaded(schema).is_none())
            .ok_or_else(|| SchemaError::Section {
                section: name.to_owned(),
            })?;
        let loaded = self.define(schema, &settings)?;
        self.schemas.push(loaded);
        Ok(())
    }

    /// Writes the schemas and their tables, for [`Schemas::decode`] (feature `write`).
    #[cfg(feature = "write")]
    pub fn encode(&self, out: &mut Writer) {
        self.tables.encode(out);
        out.list(&self.schemas, |out, loaded| loaded.encode(out));
    }

    /// Reads the schemas `Schemas::encode` (feature `write`) wrote.
    ///
    /// # Errors
    ///
    /// The [`Undecoded`] rule the bytes break, and [`Undecoded::Value`] for a schema defined
    /// twice or with an empty name.
    pub fn decode(input: &mut Reader<'_>) -> Result<Self, Undecoded> {
        let tables = Tables::decode(input)?;
        let mut schemas = Self {
            tables,
            schemas: Vec::new(),
        };
        let count = input.count()?;
        for _ in 0..count {
            let loaded = Loaded::decode(input)?;
            if loaded.name.is_empty() || schemas.loaded(&loaded.name).is_some() {
                return Err(Undecoded::Value);
            }
            schemas.schemas.push(loaded);
        }
        Ok(schemas)
    }

    /// The count of its tables.
    #[must_use]
    pub fn tables(&self) -> usize {
        self.tables.len()
    }

    /// The schema `name`.
    #[must_use]
    pub fn schema(&self, name: &str) -> Option<Schema<'_>> {
        self.loaded(name).map(|loaded| Schema {
            schemas: self,
            loaded,
        })
    }

    /// The rules of the `let` lines `text` over a value of the schema `schema`, its fields by
    /// slot, then the fields `known` names. Each rule's field takes the slot after the last, and a
    /// rule that names a field the schema reads replaces it.
    ///
    /// # Errors
    ///
    /// [`SchemaError::Syntax`] for a line that is no `field = expression`, and for a rule that
    /// replaces a field apart from the others that do; [`SchemaError::Unknown`] for a schema, a
    /// field or a table not defined before; and [`SchemaError::Repeated`] for a field given
    /// twice, a field of `known`, and a field the schema computes. Each names `of`.
    pub fn rules(
        &self,
        of: &str,
        schema: &str,
        known: &[&str],
        text: &str,
    ) -> Result<Rules, SchemaError> {
        let repeated = |field: &str| SchemaError::Repeated {
            schema: of.to_owned(),
            field: field.to_owned(),
        };
        let loaded = self.loaded(schema).ok_or_else(|| SchemaError::Unknown {
            schema: of.to_owned(),
            name: schema.to_owned(),
        })?;
        let mut names = loaded.fields.clone();
        names.extend(known.iter().map(|name| Box::from(*name)));
        let given = names.len();
        let (mut before, mut replaced, mut after) = (Vec::new(), Vec::new(), Vec::new());
        for line in text.lines() {
            let (field, expr) = line.split_once('=').ok_or_else(|| syntax(of, line))?;
            let field = field.trim();
            let expr = self.expr(of, line, expr, &|name| slot_of(&names, name))?;
            if !pattern::is_name(field) {
                return Err(syntax(of, line));
            }
            match slot_of(&loaded.fields, field).filter(|at| loaded.reads(*at)) {
                Some(at) if replaced.iter().any(|(held, _)| *held == at) => {
                    return Err(repeated(field));
                }
                // The lines that replace fields stand together.
                Some(_) if !after.is_empty() => return Err(syntax(of, line)),
                Some(at) => replaced.push((at, expr)),
                None if slot_of(&names, field).is_some() => return Err(repeated(field)),
                None => {
                    names.push(field.into());
                    if replaced.is_empty() {
                        before.push(expr);
                    } else {
                        after.push(expr);
                    }
                }
            }
        }
        let replacing = (!replaced.is_empty()).then(|| Replacing {
            lines: replaced,
            lets: loaded.lets.clone(),
            checks: loaded.checks.iter().cloned().map(Ruled::new).collect(),
        });
        let mut rules = Rules {
            names,
            given,
            before,
            replacing,
            after,
            checks: Vec::new(),
        };
        rules.reach().ok_or_else(|| syntax(of, text))?;
        Ok(rules)
    }

    /// The conditions of `text`'s lines, over the fields `known` names by slot.
    ///
    /// # Errors
    ///
    /// [`SchemaError::Syntax`] for a line that is no `name: expression`, and
    /// [`SchemaError::Unknown`] for a field or a table not defined. Each names `of`.
    pub fn conditions(
        &self,
        of: &str,
        known: &[&str],
        text: &str,
    ) -> Result<Conditions, SchemaError> {
        let slot = |name: &str| slot_of(known, name);
        let mut cases = Vec::new();
        for line in text.lines() {
            let (name, expr) = line.split_once(':').ok_or_else(|| syntax(of, line))?;
            let expr = self.expr(of, line, expr, &slot)?;
            cases.push((name.trim().into(), expr));
        }
        Ok(Conditions { cases })
    }

    /// The expression `text` writes on `line`, each field's slot given by `slot`.
    fn expr(
        &self,
        of: &str,
        line: &str,
        text: &str,
        slot: &dyn Fn(&str) -> Option<u16>,
    ) -> Result<Expr, SchemaError> {
        let names = |named: Named<'_>| match named {
            Named::Field(name) => slot(name),
            Named::Table(name) => self.tables.at(name),
        };
        Expr::parse(text, &names).map_err(|fault| match fault {
            Fault::Syntax => syntax(of, line),
            Fault::Unknown(name) => SchemaError::Unknown {
                schema: of.to_owned(),
                name: name.to_owned(),
            },
        })
    }

    fn loaded(&self, name: &str) -> Option<&Loaded> {
        self.schemas.iter().find(|loaded| *loaded.name == *name)
    }

    /// The schema `schema` of `settings`.
    fn define(&self, schema: &str, settings: &[Setting<'_>]) -> Result<Loaded, SchemaError> {
        let setting = |key: &str| SchemaError::Setting {
            schema: schema.to_owned(),
            key: key.to_owned(),
        };
        let unknown = |name: &str| SchemaError::Unknown {
            schema: schema.to_owned(),
            name: name.to_owned(),
        };
        let repeated = |field: &str| SchemaError::Repeated {
            schema: schema.to_owned(),
            field: field.to_owned(),
        };
        let mut texts: [Option<&str>; 3] = [None; 3];
        for held in settings {
            let slot = ["read", "let", "check"]
                .iter()
                .position(|known| *known == held.key)
                .and_then(|at| texts.get_mut(at))
                .ok_or_else(|| setting(&held.key))?;
            if slot.replace(&held.text).is_some() {
                return Err(setting(&held.key));
            }
        }
        let [read, lets, checks] = texts;
        let mut loaded = Loaded {
            name: schema.into(),
            fields: Vec::new(),
            patterns: Vec::new(),
            lets: Vec::new(),
            checks: Vec::new(),
        };
        for line in read.ok_or_else(|| setting("read"))?.lines() {
            let pieces = pattern::parse(line, &mut |name| slot_in(&mut loaded.fields, name))
                .ok_or_else(|| syntax(schema, line))?;
            let mut patterns: Vec<Vec<Leaf>> = vec![Vec::new()];
            for piece in pieces {
                match piece {
                    Piece::Leaf(leaf) => {
                        for pattern in &mut patterns {
                            pattern.push(leaf.clone());
                        }
                    }
                    Piece::Include(name) => {
                        let included = self.loaded(name).ok_or_else(|| unknown(name))?;
                        patterns = loaded
                            .include(included, &patterns)
                            .ok_or_else(|| syntax(schema, line))?;
                    }
                }
            }
            for pattern in &patterns {
                let slots = || pattern.iter().filter_map(Leaf::slot);
                let twice = slots()
                    .enumerate()
                    .find(|(at, slot)| slots().skip(at + 1).any(|later| later == *slot));
                if let Some((_, slot)) = twice {
                    let field = loaded.fields.get(usize::from(slot));
                    return Err(repeated(field.ok_or_else(|| syntax(schema, line))?));
                }
            }
            loaded.patterns.extend(patterns);
        }
        let reads = |loaded: &Loaded, slot: u16| loaded.reads(slot);
        if let Some(line) = loaded.lets.iter().find(|line| reads(&loaded, line.slot)) {
            return Err(repeated(&line.field));
        }
        for line in lets.unwrap_or_default().lines() {
            let (field, expr) = line.split_once('=').ok_or_else(|| syntax(schema, line))?;
            let field = field.trim();
            let expr = self.expr(schema, line, expr, &|name| slot_of(&loaded.fields, name))?;
            if !pattern::is_name(field) {
                return Err(syntax(schema, line));
            }
            if slot_of(&loaded.fields, field).is_some() {
                return Err(repeated(field));
            }
            let slot = slot_in(&mut loaded.fields, field).ok_or_else(|| syntax(schema, line))?;
            loaded.lets.push(Line {
                field: field.into(),
                slot,
                expr,
            });
        }
        for line in checks.unwrap_or_default().lines() {
            let (field, expr) = line.split_once(':').ok_or_else(|| syntax(schema, line))?;
            let field = field.trim();
            let expr = self.expr(schema, line, expr, &|name| slot_of(&loaded.fields, name))?;
            let slot = slot_of(&loaded.fields, field)
                .filter(|slot| reads(&loaded, *slot))
                .ok_or_else(|| unknown(field))?;
            loaded.checks.push(Line {
                field: field.into(),
                slot,
                expr,
            });
        }
        Ok(loaded)
    }
}

/// The refusal of `line` by the schema or the section `of`.
fn syntax(of: &str, line: &str) -> SchemaError {
    SchemaError::Syntax {
        schema: of.to_owned(),
        line: line.to_owned(),
    }
}

impl Loaded {
    /// Writes its name, its fields, its patterns, its lets and its checks.
    #[cfg(feature = "write")]
    fn encode(&self, out: &mut Writer) {
        out.str(&self.name);
        out.list(&self.fields, |out, field| out.str(field));
        out.list(&self.patterns, |out, pattern| {
            out.list(pattern, |out, leaf| leaf.encode(out));
        });
        out.list(&self.lets, |out, line| line.encode(out));
        out.list(&self.checks, |out, line| line.encode(out));
    }

    /// Reads a schema [`Loaded::encode`] wrote.
    ///
    /// # Errors
    ///
    /// The [`Undecoded`] rule the bytes break.
    fn decode(input: &mut Reader<'_>) -> Result<Self, Undecoded> {
        Ok(Self {
            name: input.boxed()?,
            fields: input.list(Reader::boxed)?,
            patterns: input.list(|input| input.list(Leaf::decode))?,
            lets: input.list(Line::decode)?,
            checks: input.list(Line::decode)?,
        })
    }

    /// Whether a pattern reads the field in `slot`.
    fn reads(&self, slot: u16) -> bool {
        self.patterns
            .iter()
            .flatten()
            .any(|leaf| leaf.slot() == Some(slot))
    }

    /// Includes `included` after each of `patterns`: its fields take slots here, its lets and
    /// its checks join this schema's, and each pattern continues with each of its patterns.
    fn include(&mut self, included: &Self, patterns: &[Vec<Leaf>]) -> Option<Vec<Vec<Leaf>>> {
        let slots: Vec<u16> = included
            .fields
            .iter()
            .map(|field| slot_in(&mut self.fields, field))
            .collect::<Option<_>>()?;
        let to = |slot: u16| slots.get(usize::from(slot)).copied();
        for line in &included.lets {
            let line = line.moved(&to)?;
            if !self.lets.contains(&line) {
                self.lets.push(line);
            }
        }
        for line in &included.checks {
            let line = line.moved(&to)?;
            if !self.checks.contains(&line) {
                self.checks.push(line);
            }
        }
        let mut continued = Vec::with_capacity(patterns.len() * included.patterns.len());
        for pattern in patterns {
            for tail in &included.patterns {
                let mut joined = pattern.clone();
                for leaf in tail {
                    joined.push(leaf.moved(&to)?);
                }
                continued.push(joined);
            }
        }
        Some(continued)
    }

    /// Reads `text` by `pattern` into `fields`: where the pattern stops reading when it does not
    /// read the whole text.
    fn run<'a>(&self, pattern: &[Leaf], text: &'a str, fields: &mut Fields<'a>) -> Option<usize> {
        fields.blank(self.fields.len());
        let mut at = 0;
        for leaf in pattern {
            match leaf.read(text, at) {
                Ok(taken) => {
                    if let Some((slot, field)) = taken.field {
                        fields.set(slot, Some(field), at);
                    }
                    at = taken.end;
                }
                Err(stopped) => return Some(stopped),
            }
        }
        (at != text.len()).then_some(at)
    }

    /// Computes the lets into `fields`, then checks them: the start of the first field whose
    /// check fails. A check on a `partial` read fails when it gives 0; on a whole read, unless
    /// it gives 1.
    fn judge<'a>(
        &'a self,
        fields: &mut Fields<'a>,
        tables: &'a Tables,
        partial: bool,
    ) -> Option<usize> {
        for line in &self.lets {
            let value = line.expr.eval(fields, tables);
            fields.set(line.slot, value, 0);
        }
        // A check applies to a value that has its field.
        let applies = |line: &&Line| fields.get(usize::from(line.slot)).is_some();
        let failed = |line: &'a Line| {
            let holds = line.expr.truth(fields, tables);
            let fails = if partial {
                holds == Some(false)
            } else {
                holds != Some(true)
            };
            fails.then(|| fields.at(line.slot))
        };
        self.checks.iter().filter(applies).filter_map(failed).min()
    }
}

impl<'s> Schema<'s> {
    /// Its name.
    #[must_use]
    pub fn name(&self) -> &'s str {
        &self.loaded.name
    }

    /// The names of its fields, by slot: those its patterns read and those it computes.
    pub fn fields(&self) -> impl Iterator<Item = &'s str> + use<'s> {
        self.loaded.fields.iter().map(|field| &**field)
    }

    /// The slot of the field `name`.
    #[must_use]
    pub fn slot(&self, name: &str) -> Option<usize> {
        slot_of(&self.loaded.fields, name).map(usize::from)
    }

    /// Reads `text`: its fields, by slot.
    ///
    /// # Errors
    ///
    /// [`Malformed`] at the first byte that leaves the form.
    pub fn read<'a>(&self, text: &'a str) -> Result<Fields<'a>, Malformed>
    where
        's: 'a,
    {
        let mut fields = Fields::with_capacity(self.loaded.fields.len());
        self.read_into(text, &mut fields)?;
        Ok(fields)
    }

    /// Reads `text` into `fields`, in place of what it holds.
    ///
    /// # Errors
    ///
    /// [`Malformed`] at the first byte that leaves the form.
    pub fn read_into<'a>(&self, text: &'a str, fields: &mut Fields<'a>) -> Result<(), Malformed>
    where
        's: 'a,
    {
        let loaded: &'a Loaded = self.loaded;
        let tables: &'a Tables = &self.schemas.tables;
        let refused = |at: usize| Malformed {
            of: loaded.name.to_string(),
            at,
        };
        let mut furthest: Option<(usize, &[Leaf])> = None;
        for pattern in &loaded.patterns {
            match loaded.run(pattern, text, fields) {
                None => {
                    return loaded
                        .judge(fields, tables, false)
                        .map_or(Ok(()), |at| Err(refused(at)));
                }
                Some(stopped) => {
                    if furthest.is_none_or(|(at, _)| stopped > at) {
                        furthest = Some((stopped, pattern));
                    }
                }
            }
        }
        let (stopped, pattern) = furthest.ok_or_else(|| refused(0))?;
        let _: Option<usize> = loaded.run(pattern, text, fields);
        let failed = loaded.judge(fields, tables, true);
        Err(refused(failed.map_or(stopped, |at| at.min(stopped))))
    }

    /// `text` as a value of the schema.
    ///
    /// # Errors
    ///
    /// [`Malformed`] at the first byte that leaves the form.
    pub fn value(&self, text: &str) -> Result<Value, Malformed> {
        self.read(text).map(|_| Value {
            schema: self.loaded.name.clone(),
            text: text.into(),
        })
    }
}

impl Ruled {
    /// Writes its check and the slots it reaches.
    #[cfg(feature = "write")]
    fn encode(&self, out: &mut Writer) {
        self.check.encode(out);
        out.list(&self.reaches, |out, slot| out.usize(*slot));
    }

    /// Reads a check [`Ruled::encode`] wrote.
    ///
    /// # Errors
    ///
    /// The [`Undecoded`] rule the bytes break.
    fn decode(input: &mut Reader<'_>) -> Result<Self, Undecoded> {
        Ok(Self {
            check: Line::decode(input)?,
            reaches: input.list(Reader::usize)?.into(),
        })
    }

    /// `check`, its given fields not yet followed.
    fn new(check: Line) -> Self {
        Self {
            check,
            reaches: Box::default(),
        }
    }

    /// Whether it refuses `fields`: it applies to fields that have its field, which must make
    /// its expression 1.
    fn refuses(&self, fields: &Fields<'_>, tables: &Tables) -> bool {
        fields.get(usize::from(self.check.slot)).is_some()
            && self.check.expr.truth(fields, tables) != Some(true)
    }

    fn refused(&self) -> Refused {
        Refused {
            field: self.check.field.to_string(),
            reaches: self.reaches.to_vec(),
        }
    }
}

/// The first of `checks` that `judged` takes and that refuses `fields`.
fn judge(
    checks: &[Ruled],
    fields: &Fields<'_>,
    tables: &Tables,
    judged: &dyn Fn(&Ruled) -> bool,
) -> Result<(), Refused> {
    match checks
        .iter()
        .find(|ruled| judged(ruled) && ruled.refuses(fields, tables))
    {
        None => Ok(()),
        Some(ruled) => Err(ruled.refused()),
    }
}

impl Rules {
    /// Writes the rules, for [`Rules::decode`] (feature `write`).
    #[cfg(feature = "write")]
    pub fn encode(&self, out: &mut Writer) {
        out.list(&self.names, |out, name| out.str(name));
        out.usize(self.given);
        out.list(&self.before, |out, expr| expr.encode(out));
        out.option(self.replacing.as_ref(), |out, replacing| {
            out.list(&replacing.lines, |out, (slot, expr)| {
                out.u16(*slot);
                expr.encode(out);
            });
            out.list(&replacing.lets, |out, line| line.encode(out));
            out.list(&replacing.checks, |out, ruled| ruled.encode(out));
        });
        out.list(&self.after, |out, expr| expr.encode(out));
        out.list(&self.checks, |out, ruled| ruled.encode(out));
    }

    /// Reads the rules `Rules::encode` (feature `write`) wrote.
    ///
    /// # Errors
    ///
    /// The [`Undecoded`] rule the bytes break, and [`Undecoded::Value`] for more given slots
    /// than names.
    pub fn decode(input: &mut Reader<'_>) -> Result<Self, Undecoded> {
        let names = input.list(Reader::boxed)?;
        let given = input.usize()?;
        if given > names.len() {
            return Err(Undecoded::Value);
        }
        Ok(Self {
            names,
            given,
            before: input.list(Expr::decode)?,
            replacing: input.option(|input| {
                Ok(Replacing {
                    lines: input.list(|input| Ok((input.u16()?, Expr::decode(input)?)))?,
                    lets: input.list(Line::decode)?,
                    checks: input.list(Ruled::decode)?,
                })
            })?,
            after: input.list(Expr::decode)?,
            checks: input.list(Ruled::decode)?,
        })
    }

    /// The fields the rules add after the known fields, in order.
    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.names.iter().skip(self.given).map(|name| &**name)
    }

    /// The rules with the checks of the `check` lines `text`, over every field the rules know.
    ///
    /// # Errors
    ///
    /// [`SchemaError::Syntax`] for a line that is no `field: expression`, and
    /// [`SchemaError::Unknown`] for a field or a table not defined. Each names `of`.
    pub fn checked(mut self, schemas: &Schemas, of: &str, text: &str) -> Result<Self, SchemaError> {
        for line in text.lines() {
            let (field, expr) = line.split_once(':').ok_or_else(|| syntax(of, line))?;
            let field = field.trim();
            let slot = |name: &str| slot_of(&self.names, name);
            let expr = schemas.expr(of, line, expr, &slot)?;
            let at = slot(field).ok_or_else(|| SchemaError::Unknown {
                schema: of.to_owned(),
                name: field.to_owned(),
            })?;
            self.checks.push(Ruled::new(Line {
                field: field.into(),
                slot: at,
                expr,
            }));
        }
        self.reach().ok_or_else(|| syntax(of, text))?;
        Ok(self)
    }

    /// Follows each check's fields back to the given fields, through the rules before it.
    /// `None` for an expression that reads a slot no rule before it gives.
    fn reach(&mut self) -> Option<()> {
        let mut flow = Flow((0..self.given).map(|slot| vec![slot]).collect());
        for expr in &self.before {
            flow.push(expr)?;
        }
        if let Some(replacing) = &mut self.replacing {
            for (slot, expr) in &replacing.lines {
                flow.set(*slot, expr)?;
            }
            for line in &replacing.lets {
                flow.set(line.slot, &line.expr)?;
            }
            flow.reach(&mut replacing.checks)?;
        }
        for expr in &self.after {
            flow.push(expr)?;
        }
        flow.reach(&mut self.checks)
    }

    /// The slots the rules read: those of their lines and checks, and of the schema's lets and
    /// checks where lines replace fields.
    #[must_use]
    pub fn reads(&self) -> Vec<usize> {
        let mut reads = Vec::new();
        let mut visit = |slot: u16| {
            if !reads.contains(&usize::from(slot)) {
                reads.push(usize::from(slot));
            }
        };
        let mut lines: Vec<&Expr> = self.before.iter().chain(&self.after).collect();
        let mut checks: Vec<&Ruled> = self.checks.iter().collect();
        if let Some(replacing) = &self.replacing {
            lines.extend(replacing.lines.iter().map(|(_, expr)| expr));
            lines.extend(replacing.lets.iter().map(|line| &line.expr));
            checks.extend(&replacing.checks);
        }
        for ruled in checks {
            visit(ruled.check.slot);
            lines.push(&ruled.check.expr);
        }
        for expr in lines {
            expr.slots(&mut visit);
        }
        reads
    }

    /// Computes the rules into `fields`, which hold the value's fields by slot and the known
    /// fields: each replaced field in its slot, each added field after the others, over the
    /// fields before it and the tables of `schemas`. After the lines that replace fields, the
    /// schema computes its own fields again and its checks apply.
    ///
    /// # Errors
    ///
    /// [`Refused`] for the first check, of a field the value has, that does not give 1: a check
    /// of the schema after the lines that replace fields, then a check of the rules.
    pub fn derive<'a>(
        &'a self,
        schemas: &'a Schemas,
        fields: &mut Fields<'a>,
    ) -> Result<(), Refused> {
        self.run(&schemas.tables, fields, &|_| true)
    }

    /// Checks the rules over no given field: a check that reads no given field, through the
    /// rules, judges every value alike.
    ///
    /// # Errors
    ///
    /// [`Refused`] for the first such check that refuses every value.
    pub fn constant(&self, schemas: &Schemas) -> Result<(), Refused> {
        let mut fields = Fields::with_capacity(self.names.len());
        for _ in 0..self.given {
            fields.push(None);
        }
        self.run(&schemas.tables, &mut fields, &|ruled| {
            ruled.reaches.is_empty()
        })
    }

    /// Computes the rules into `fields`, judging the checks `judged` takes.
    fn run<'a>(
        &'a self,
        tables: &'a Tables,
        fields: &mut Fields<'a>,
        judged: &dyn Fn(&Ruled) -> bool,
    ) -> Result<(), Refused> {
        for expr in &self.before {
            let value = expr.eval(fields, tables);
            fields.push(value);
        }
        if let Some(replacing) = &self.replacing {
            for (slot, expr) in &replacing.lines {
                let value = expr.eval(fields, tables);
                fields.set(*slot, value, 0);
            }
            for line in &replacing.lets {
                let value = line.expr.eval(fields, tables);
                fields.set(line.slot, value, 0);
            }
            judge(&replacing.checks, fields, tables, judged)?;
        }
        for expr in &self.after {
            let value = expr.eval(fields, tables);
            fields.push(value);
        }
        judge(&self.checks, fields, tables, judged)
    }
}

impl Conditions {
    /// Writes each case's name and expression, for [`Conditions::decode`] (feature `write`).
    #[cfg(feature = "write")]
    pub fn encode(&self, out: &mut Writer) {
        out.list(&self.cases, |out, (name, expr)| {
            out.str(name);
            expr.encode(out);
        });
    }

    /// Reads the conditions `Conditions::encode` (feature `write`) wrote.
    ///
    /// # Errors
    ///
    /// The [`Undecoded`] rule the bytes break.
    pub fn decode(input: &mut Reader<'_>) -> Result<Self, Undecoded> {
        Ok(Self {
            cases: input.list(|input| Ok((input.boxed()?, Expr::decode(input)?)))?,
        })
    }

    /// The names, in order.
    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.cases.iter().map(|(name, _)| &**name)
    }

    /// The name of the first condition that gives 1 over `fields` and the tables of `schemas`.
    #[must_use]
    pub fn first<'s: 'a, 'a>(
        &'s self,
        schemas: &'a Schemas,
        fields: &Fields<'a>,
    ) -> Option<&'s str> {
        let holds = |expr: &'a Expr| expr.truth(fields, &schemas.tables);
        self.cases
            .iter()
            .find(|(_, expr)| holds(expr) == Some(true))
            .map(|(name, _)| &**name)
    }
}
