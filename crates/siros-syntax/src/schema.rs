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
/// expanded, its lets and its checks, each with its field's slot.
#[derive(Debug, Clone)]
struct Loaded {
    name: Box<str>,
    fields: Vec<Box<str>>,
    patterns: Vec<Vec<Leaf>>,
    lets: Vec<(u16, Expr)>,
    checks: Vec<(u16, Expr)>,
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

/// Fields computed from others: `field = expression` lines over a list of known fields, each
/// line's field known to the lines after it.
#[derive(Debug, Clone)]
pub struct Rules {
    lets: Vec<(Box<str>, Expr)>,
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

    /// The schema `name`.
    #[must_use]
    pub fn schema(&self, name: &str) -> Option<Schema<'_>> {
        self.loaded(name).map(|loaded| Schema {
            schemas: self,
            loaded,
        })
    }

    /// The rules of `text`'s lines, over the fields `known` names by slot. Each rule's field
    /// takes the slot after the last.
    ///
    /// # Errors
    ///
    /// [`SchemaError::Syntax`] for a line that is no `field = expression`,
    /// [`SchemaError::Unknown`] for a field or a table not defined before, and
    /// [`SchemaError::Repeated`] for a field given twice. Each names `of`.
    pub fn rules(&self, of: &str, known: &[&str], text: &str) -> Result<Rules, SchemaError> {
        let mut lets: Vec<(Box<str>, Expr)> = Vec::new();
        for line in text.lines() {
            let (field, expr) = line.split_once('=').ok_or_else(|| syntax(of, line))?;
            let field = field.trim();
            let slot = |name: &str| {
                slot_of(known, name).or_else(|| {
                    let at = lets.iter().position(|(held, _)| **held == *name)?;
                    u16::try_from(known.len() + at).ok()
                })
            };
            let expr = self.expr(of, line, expr, &slot)?;
            if !pattern::is_name(field) {
                return Err(syntax(of, line));
            }
            if slot(field).is_some() {
                return Err(SchemaError::Repeated {
                    schema: of.to_owned(),
                    field: field.to_owned(),
                });
            }
            lets.push((field.into(), expr));
        }
        Ok(Rules { lets })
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
            loaded.patterns.extend(patterns);
        }
        let reads = |loaded: &Loaded, slot: u16| {
            let read = |leaf: &Leaf| leaf.slot() == Some(slot);
            loaded.patterns.iter().flatten().any(read)
        };
        for pattern in &loaded.patterns {
            let slots = || pattern.iter().filter_map(Leaf::slot);
            let twice = slots()
                .enumerate()
                .find(|(at, slot)| slots().skip(at + 1).any(|later| later == *slot));
            if let Some((_, slot)) = twice {
                return Err(repeated(loaded.field(slot)));
            }
        }
        if let Some((slot, _)) = loaded.lets.iter().find(|(slot, _)| reads(&loaded, *slot)) {
            return Err(repeated(loaded.field(*slot)));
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
            loaded.lets.push((slot, expr));
        }
        for line in checks.unwrap_or_default().lines() {
            let (field, expr) = line.split_once(':').ok_or_else(|| syntax(schema, line))?;
            let field = field.trim();
            let expr = self.expr(schema, line, expr, &|name| slot_of(&loaded.fields, name))?;
            let slot = slot_of(&loaded.fields, field)
                .filter(|slot| reads(&loaded, *slot))
                .ok_or_else(|| unknown(field))?;
            loaded.checks.push((slot, expr));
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
    /// The name of the field in `slot`.
    fn field(&self, slot: u16) -> &str {
        self.fields.get(usize::from(slot)).map_or("", |field| field)
    }

    /// Includes `included` after each of `patterns`: its fields take slots here, its lets and
    /// its checks join this schema's, and each pattern continues with each of its patterns.
    fn include(&mut self, included: &Self, patterns: &[Vec<Leaf>]) -> Option<Vec<Vec<Leaf>>> {
        let slots: Vec<u16> = included
            .fields
            .iter()
            .map(|field| slot_in(&mut self.fields, field))
            .collect::<Option<_>>()?;
        let to = |slot: u16| slots.get(usize::from(slot)).copied().unwrap_or(slot);
        for (slot, expr) in &included.lets {
            let rule = (to(*slot), expr.moved(&to));
            if !self.lets.contains(&rule) {
                self.lets.push(rule);
            }
        }
        for (slot, expr) in &included.checks {
            let rule = (to(*slot), expr.moved(&to));
            if !self.checks.contains(&rule) {
                self.checks.push(rule);
            }
        }
        let continued = patterns.iter().flat_map(|pattern| {
            included.patterns.iter().map(|tail| {
                let tail = tail.iter().map(|leaf| leaf.moved(&to));
                pattern.iter().cloned().chain(tail).collect()
            })
        });
        Some(continued.collect())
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
        for (slot, expr) in &self.lets {
            let value = expr.eval(fields, tables);
            fields.set(*slot, value, 0);
        }
        // A check applies to a value that has its field.
        let applies = |(slot, _): &&(u16, Expr)| fields.get(usize::from(*slot)).is_some();
        let failed = |(slot, expr): &'a (u16, Expr)| {
            let holds = expr.truth(fields, tables);
            let fails = if partial {
                holds == Some(false)
            } else {
                holds != Some(true)
            };
            fails.then(|| fields.at(*slot))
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

impl Rules {
    /// The fields the rules give, in order.
    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.lets.iter().map(|(name, _)| &**name)
    }

    /// The slots the rules read.
    #[must_use]
    pub fn reads(&self) -> Vec<usize> {
        let mut reads = Vec::new();
        for (_, expr) in &self.lets {
            expr.slots(&mut |slot| {
                if !reads.contains(&usize::from(slot)) {
                    reads.push(usize::from(slot));
                }
            });
        }
        reads
    }

    /// Adds each rule's field after `fields`, which hold the known fields: its value over the
    /// fields before it and the tables of `schemas`.
    pub fn derive<'a>(&'a self, schemas: &'a Schemas, fields: &mut Fields<'a>) {
        for (_, expr) in &self.lets {
            let value = expr.eval(fields, &schemas.tables);
            fields.push(value);
        }
    }
}

impl Conditions {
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
