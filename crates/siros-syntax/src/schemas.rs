//! The writer's half (feature `write`): schemas, rules and conditions read from their sources,
//! encoded for [`Schema::new`], [`Rules::new`] and [`Conditions::new`], and the checks of the
//! shape a source gives each, which their readers trust.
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

use siros_explain::Explain;

use crate::code::{Reader, Undecoded, Writer};
use crate::expr::{Fault, Named, Tree};
use crate::pattern::{self, Leaf, Piece};
use crate::schema::{Conditions, Rules, Schema};
use crate::source::{Setting, Source, SourceRule};
use crate::table::{HeldTables, Tables};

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
    /// `schemas.<name>`, a schema defined twice, and a schema past the 65,536th.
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

/// Writes the byte string `build` writes.
fn part(out: &mut Writer, build: impl FnOnce(&mut Writer)) {
    let mut inner = Writer::new();
    build(&mut inner);
    out.bytes(&inner.into_bytes());
}

/// What `read` reads of the whole of the byte string `input` holds next.
fn whole<'b, T>(
    input: &mut Reader<'b>,
    read: impl FnOnce(&mut Reader<'b>) -> Result<T, Undecoded>,
) -> Result<T, Undecoded> {
    let mut inner = Reader::new(input.bytes()?);
    let value = read(&mut inner)?;
    inner.finish()?;
    Ok(value)
}

/// `names`, each followed by a space, as [`Schema::new`] and [`Rules::new`] read them.
fn spaced(names: &[Box<str>]) -> String {
    names.iter().flat_map(|name| [&**name, " "]).collect()
}

/// The names `text` holds, each followed by a space.
///
/// # Errors
///
/// [`Undecoded::Value`] for a text that does not end with a space, an empty name and a name
/// that holds a line break.
fn split(text: &str) -> Result<Vec<Box<str>>, Undecoded> {
    let names: Vec<Box<str>> = crate::schema::names(text).map(Box::from).collect();
    let whole = text.is_empty() || text.ends_with(' ');
    if !whole
        || names
            .iter()
            .any(|name| name.is_empty() || name.contains('\n'))
    {
        return Err(Undecoded::Value);
    }
    Ok(names)
}

/// The bytes `encode` writes.
fn bytes_of(encode: impl FnOnce(&mut Writer)) -> Vec<u8> {
    let mut out = Writer::new();
    encode(&mut out);
    out.into_bytes()
}

/// The numbers of the tables `trees` read, ascending, each once.
fn tables_of<'t>(trees: impl IntoIterator<Item = &'t Tree>) -> Result<Vec<u16>, Undecoded> {
    let mut read = Vec::new();
    for tree in trees {
        tree.tables(&mut |table| read.push(table))?;
    }
    read.sort_unstable();
    read.dedup();
    Ok(read)
}

/// Refuses a table of `read` that `tables` does not hold.
///
/// # Errors
///
/// [`Undecoded::Number`] for such a table.
fn held(read: &[[u8; 2]], tables: Tables<'_>) -> Result<(), Undecoded> {
    read.iter()
        .try_for_each(|table| tables.index(u16::from_le_bytes(*table)).map(drop))
}

/// The table numbers `tables`, each a little-endian `u16`, as [`Schema::tables`] and
/// [`Rules::tables`] read them.
fn numbered(tables: &[u16]) -> Vec<u8> {
    tables
        .iter()
        .flat_map(|table| table.to_le_bytes())
        .collect()
}

/// Checks table numbers [`numbered`] wrote: whole `u16`s.
///
/// # Errors
///
/// [`Undecoded::Value`] for an odd count of bytes.
fn unnumbered(bytes: &[u8]) -> Result<(), Undecoded> {
    if bytes.len().is_multiple_of(2) {
        Ok(())
    } else {
        Err(Undecoded::Value)
    }
}

/// Whether no item of `items` is given twice.
fn distinct<'a>(items: impl Iterator<Item = &'a str>) -> bool {
    let mut items: Vec<&str> = items.collect();
    let count = items.len();
    items.sort_unstable();
    items.dedup();
    items.len() == count
}

/// Whether `slots` gives no slot twice.
fn once(slots: impl IntoIterator<Item = u16>) -> bool {
    let mut seen: Vec<u16> = slots.into_iter().collect();
    let count = seen.len();
    seen.sort_unstable();
    seen.dedup();
    seen.len() == count
}

/// The refusal of `line` by the schema or the section `of`.
fn syntax(of: &str, line: &str) -> SchemaError {
    SchemaError::Syntax {
        schema: of.to_owned(),
        line: line.to_owned(),
    }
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

/// A `field = expression` or a `field: expression` line: its field's slot, and its expression.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Line {
    slot: u16,
    tree: Tree,
}

impl Line {
    /// Writes its slot and its expression.
    fn encode(&self, out: &mut Writer) {
        out.u16(self.slot);
        self.tree.encode(out);
    }

    /// Reads a line [`Line::encode`] wrote.
    fn decode(input: &mut Reader<'_>) -> Result<Self, Undecoded> {
        Ok(Self {
            slot: input.u16()?,
            tree: Tree::decode(input)?,
        })
    }

    /// The line with each slot through `to`; `None` for a slot `to` does not move.
    fn moved(&self, to: &dyn Fn(u16) -> Option<u16>) -> Option<Self> {
        Some(Self {
            slot: to(self.slot)?,
            tree: self.tree.moved(to)?,
        })
    }
}

/// The slots of the leaves of `pattern` that give a field, in order.
fn pattern_slots(pattern: &[Vec<u8>]) -> Result<Vec<u16>, Undecoded> {
    let mut slots = Vec::new();
    for leaf in pattern {
        let mut input = Reader::new(leaf);
        slots.extend(Leaf::decode(&mut input)?.slot());
        input.finish()?;
    }
    Ok(slots)
}

/// A schema a source defines: its name, its fields' names by slot, its patterns with every
/// include expanded, each its leaves' bytes, its lets and its checks.
#[derive(Debug, Clone)]
struct Loaded {
    name: Box<str>,
    fields: Vec<Box<str>>,
    patterns: Vec<Vec<Vec<u8>>>,
    lets: Vec<Line>,
    checks: Vec<Line>,
}

impl Loaded {
    /// Its bytes, as [`Schema::new`] reads them; its name stands apart.
    fn encode(&self) -> Result<Vec<u8>, Undecoded> {
        let lines = self.lets.iter().chain(&self.checks);
        let tables = tables_of(lines.map(|line| &line.tree))?;
        Ok(bytes_of(|out| {
            out.bytes(&numbered(&tables));
            out.str(&spaced(&self.fields));
            part(out, |out| {
                out.list(&self.patterns, |out, pattern| {
                    part(out, |out| out.list(pattern, |out, leaf| out.raw(leaf)));
                });
            });
            part(out, |out| {
                out.list(&self.lets, |out, line| line.encode(out))
            });
            part(out, |out| {
                out.list(&self.checks, |out, line| line.encode(out))
            });
        }))
    }

    /// Reads the schema `name` [`Loaded::encode`] wrote.
    fn decode(name: &str, bytes: &[u8]) -> Result<Self, Undecoded> {
        let mut input = Reader::new(bytes);
        unnumbered(input.bytes()?)?;
        let leaf = |input: &mut Reader<'_>| {
            let leaf = Leaf::decode(input)?;
            Ok(bytes_of(|out| leaf.encode(out)))
        };
        let loaded = Self {
            name: name.into(),
            fields: split(input.str()?)?,
            patterns: whole(&mut input, |input| {
                input.list(|input| whole(input, |input| input.list(leaf)))
            })?,
            lets: whole(&mut input, |input| input.list(Line::decode))?,
            checks: whole(&mut input, |input| input.list(Line::decode))?,
        };
        input.finish()?;
        Ok(loaded)
    }

    /// Checks the shape [`Schemas::source`] gives a schema.
    ///
    /// # Errors
    ///
    /// [`Undecoded::Value`] for a name or a field that is no name, a field given twice, more
    /// fields than a `u16` numbers, a leaf of no shape a source writes, a slot past the fields,
    /// a pattern that reads a slot twice, a let of a field a pattern reads or that an earlier
    /// let gives, a let that reads a field neither a pattern nor an earlier let gives, a check
    /// of a field no pattern reads, and a field that neither a pattern reads nor a let gives;
    /// and the rule of an expression that is no tree ([`Tree::check`]).
    fn check(&self) -> Result<(), Undecoded> {
        let named = |field: &str| pattern::is_name(field);
        if !named(&self.name)
            || !self.fields.iter().all(|field| named(field))
            || !distinct(self.fields.iter().map(|field| &**field))
            || u16::try_from(self.fields.len()).is_err()
        {
            return Err(Undecoded::Value);
        }
        let mut read = vec![false; self.fields.len()];
        for pattern in &self.patterns {
            let mut slots = Vec::new();
            for leaf in pattern {
                let mut input = Reader::new(leaf);
                let leaf = Leaf::decode(&mut input)?;
                input.finish()?;
                if !leaf.shaped() {
                    return Err(Undecoded::Value);
                }
                slots.extend(leaf.slot());
            }
            if !once(slots.iter().copied()) {
                return Err(Undecoded::Value);
            }
            for slot in slots {
                *read.get_mut(usize::from(slot)).ok_or(Undecoded::Value)? = true;
            }
        }
        for line in self.lets.iter().chain(&self.checks) {
            line.tree.check()?;
        }
        if self.shaped(&read)? {
            Ok(())
        } else {
            Err(Undecoded::Value)
        }
    }

    /// Whether `slot` is one of its fields'.
    fn holds(&self, slot: u16) -> bool {
        usize::from(slot) < self.fields.len()
    }

    /// Whether its lines have the shape [`Schemas::source`] gives them, `read` saying by slot
    /// whether a pattern reads each field: each let gives a field no pattern reads and no let
    /// before it gives, from fields the patterns read and the lets before it give; each check
    /// is of a field a pattern reads and reads fields of the schema; and every field is read or
    /// given.
    fn shaped(&self, read: &[bool]) -> Result<bool, Undecoded> {
        // Whether a pattern reads or a let gives each field, by slot.
        let mut known = read.to_vec();
        let at = |slots: &[bool], slot: u16| slots.get(usize::from(slot)) == Some(&true);
        for line in &self.lets {
            if !self.holds(line.slot) || at(&known, line.slot) {
                return Ok(false);
            }
            let mut reads_known = true;
            line.tree
                .slots(&mut |slot| reads_known &= at(&known, slot))?;
            if !reads_known {
                return Ok(false);
            }
            if let Some(given) = known.get_mut(usize::from(line.slot)) {
                *given = true;
            }
        }
        for line in &self.checks {
            let mut held = true;
            line.tree.slots(&mut |slot| held &= self.holds(slot))?;
            if !at(read, line.slot) || !held {
                return Ok(false);
            }
        }
        Ok(known.iter().all(|known| *known))
    }

    /// Whether a pattern reads each of its fields, by slot.
    fn reads(&self) -> Result<Vec<bool>, Undecoded> {
        let mut read = vec![false; self.fields.len()];
        for pattern in &self.patterns {
            for slot in pattern_slots(pattern)? {
                if let Some(read) = read.get_mut(usize::from(slot)) {
                    *read = true;
                }
            }
        }
        Ok(read)
    }

    /// Includes `included` after each of `patterns`: its fields take slots here, its lets and
    /// its checks join this schema's, and each pattern continues with each of its patterns.
    fn include(&mut self, included: &Self, patterns: &[Vec<Vec<u8>>]) -> Option<Vec<Vec<Vec<u8>>>> {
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
        let mut tails = Vec::with_capacity(included.patterns.len());
        for tail in &included.patterns {
            let mut moved = Vec::with_capacity(tail.len());
            for leaf in tail {
                let leaf = Leaf::decode(&mut Reader::new(leaf)).ok()?.moved(&to)?;
                moved.push(bytes_of(|out| leaf.encode(out)));
            }
            tails.push(moved);
        }
        let mut continued = Vec::with_capacity(patterns.len() * tails.len());
        for pattern in patterns {
            for tail in &tails {
                let mut joined = pattern.clone();
                joined.extend(tail.iter().cloned());
                continued.push(joined);
            }
        }
        Some(continued)
    }
}

/// A schema a set defines, and its bytes.
#[derive(Debug, Clone)]
struct Defined {
    loaded: Loaded,
    bytes: Box<[u8]>,
}

/// A set of schemas and the tables their expressions read (feature `write`), each schema under
/// the number of its place, each table under its number, and the number of each table a source
/// names.
#[derive(Debug, Clone, Default)]
pub struct Schemas {
    names: Vec<(Box<str>, u16)>,
    tables: HeldTables,
    schemas: Vec<Defined>,
}

impl Schemas {
    /// No schema and no table.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            names: Vec::new(),
            tables: HeldTables::new(),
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
                let named = self.names.iter().any(|(held, _)| **held == *setting.key);
                let number = (!named)
                    .then(|| self.tables.define(&setting.text))
                    .flatten();
                match number {
                    Some(number) => {
                        self.names.push((setting.key.into(), number));
                        Ok(())
                    }
                    None => Err(SchemaError::Table {
                        table: setting.key.into_owned(),
                    }),
                }
            });
        }
        let schema = name
            .strip_prefix("schemas.")
            .filter(|schema| {
                pattern::is_name(schema)
                    && self.loaded(schema).is_none()
                    && u16::try_from(self.schemas.len()).is_ok()
            })
            .ok_or_else(|| SchemaError::Section {
                section: name.to_owned(),
            })?;
        let loaded = self.define(schema, &settings)?;
        let bytes = loaded.encode().map_err(|_| syntax(schema, name))?;
        self.schemas.push(Defined {
            loaded,
            bytes: bytes.into(),
        });
        Ok(())
    }

    /// The names of its schemas, in the order their sources define them.
    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.schemas.iter().map(|defined| &*defined.loaded.name)
    }

    /// The schema `name`, read where its bytes lie.
    ///
    /// # Errors
    ///
    /// The [`Undecoded`] rule its bytes break.
    pub fn schema(&self, name: &str) -> Result<Option<Schema<'_>>, Undecoded> {
        self.number(name).map_or(Ok(None), |number| self.at(number))
    }

    /// The schema numbered `number`, read where its bytes lie.
    ///
    /// # Errors
    ///
    /// The [`Undecoded`] rule its bytes break.
    pub fn at(&self, number: usize) -> Result<Option<Schema<'_>>, Undecoded> {
        self.schemas
            .get(number)
            .map(|defined| Schema::new(&defined.loaded.name, &defined.bytes, self.tables.tables()))
            .transpose()
    }

    /// The name and the bytes of the schema numbered `number`, as [`Schema::new`] reads them.
    #[must_use]
    pub fn bytes(&self, number: usize) -> Option<(&str, &[u8])> {
        self.schemas
            .get(number)
            .map(|defined| (&*defined.loaded.name, &*defined.bytes))
    }

    /// The number of the schema `name`: its place in the order its sources define them.
    #[must_use]
    pub fn number(&self, name: &str) -> Option<usize> {
        self.schemas
            .iter()
            .position(|defined| *defined.loaded.name == *name)
    }

    /// The count of schemas.
    #[must_use]
    pub fn len(&self) -> usize {
        self.schemas.len()
    }

    /// Whether it holds no schema.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.schemas.is_empty()
    }

    /// The tables its schemas read.
    #[must_use]
    pub fn tables(&self) -> Tables<'_> {
        self.tables.tables()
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
    ) -> Result<RuleSet, SchemaError> {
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
        let reads = loaded.reads().map_err(|_| syntax(of, schema))?;
        let (mut before, mut replaced, mut after) = (Vec::new(), Vec::<Line>::new(), Vec::new());
        for line in text.lines() {
            let (field, expr) = line.split_once('=').ok_or_else(|| syntax(of, line))?;
            let field = field.trim();
            let tree = self.expr(of, line, expr, &|name| slot_of(&names, name))?;
            if !pattern::is_name(field) {
                return Err(syntax(of, line));
            }
            let read = slot_of(&loaded.fields, field)
                .filter(|at| reads.get(usize::from(*at)) == Some(&true));
            match read {
                Some(at) if replaced.iter().any(|held| held.slot == at) => {
                    return Err(repeated(field));
                }
                // The lines that replace fields stand together.
                Some(_) if !after.is_empty() => return Err(syntax(of, line)),
                Some(slot) => replaced.push(Line { slot, tree }),
                None if slot_of(&names, field).is_some() => return Err(repeated(field)),
                None => {
                    names.push(field.into());
                    if replaced.is_empty() {
                        before.push(tree);
                    } else {
                        after.push(tree);
                    }
                }
            }
        }
        let replacing = (!replaced.is_empty()).then(|| Replacing {
            lines: replaced,
            lets: loaded.lets.clone(),
            checks: loaded.checks.iter().cloned().map(Ruled::new).collect(),
        });
        let mut rules = RuleSet {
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

    /// The bytes of the conditions of `text`'s lines, over the fields `known` names by slot, as
    /// [`Conditions::new`] reads them: the tables they read, the count of known fields, and each
    /// case's name and expression.
    ///
    /// # Errors
    ///
    /// [`SchemaError::Syntax`] for a line that is no `name: expression`, and
    /// [`SchemaError::Unknown`] for a field or a table not defined. Each names `of`.
    pub fn conditions(&self, of: &str, known: &[&str], text: &str) -> Result<Vec<u8>, SchemaError> {
        let slot = |name: &str| slot_of(known, name);
        let mut cases = Vec::new();
        for line in text.lines() {
            let (name, expr) = line.split_once(':').ok_or_else(|| syntax(of, line))?;
            let tree = self.expr(of, line, expr, &slot)?;
            cases.push((name.trim(), tree));
        }
        let read = tables_of(cases.iter().map(|(_, tree)| tree)).map_err(|_| syntax(of, text))?;
        let held = self
            .tables
            .tables()
            .of(&read)
            .map_err(|_| syntax(of, text))?;
        Ok(bytes_of(|out| {
            out.bytes(&held);
            out.usize(known.len());
            part(out, |out| {
                out.list(&cases, |out, (name, tree)| {
                    out.str(name);
                    tree.encode(out);
                });
            });
        }))
    }

    /// The expression `text` writes on `line`, each field's slot given by `slot`.
    fn expr(
        &self,
        of: &str,
        line: &str,
        text: &str,
        slot: &dyn Fn(&str) -> Option<u16>,
    ) -> Result<Tree, SchemaError> {
        let names = |named: Named<'_>| match named {
            Named::Field(name) => slot(name),
            Named::Table(name) => self
                .names
                .iter()
                .find(|(held, _)| **held == *name)
                .map(|(_, number)| *number),
        };
        Tree::parse(text, &names).map_err(|fault| match fault {
            Fault::Syntax => syntax(of, line),
            Fault::Unknown(name) => SchemaError::Unknown {
                schema: of.to_owned(),
                name: name.to_owned(),
            },
        })
    }

    fn loaded(&self, name: &str) -> Option<&Loaded> {
        self.schemas
            .iter()
            .map(|defined| &defined.loaded)
            .find(|loaded| *loaded.name == *name)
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
            let mut patterns: Vec<Vec<Vec<u8>>> = vec![Vec::new()];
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
                let slots = pattern_slots(pattern).map_err(|_| syntax(schema, line))?;
                let twice = slots
                    .iter()
                    .enumerate()
                    .find(|(at, slot)| slots.iter().skip(at + 1).any(|later| later == *slot));
                if let Some((_, slot)) = twice {
                    let field = loaded.fields.get(usize::from(*slot));
                    return Err(repeated(field.ok_or_else(|| syntax(schema, line))?));
                }
            }
            loaded.patterns.extend(patterns);
        }
        let read = loaded.reads().map_err(|_| syntax(schema, schema))?;
        let reads = |slot: u16| read.get(usize::from(slot)) == Some(&true);
        for line in &loaded.lets {
            if reads(line.slot) {
                let field = loaded.fields.get(usize::from(line.slot));
                return Err(repeated(field.ok_or_else(|| syntax(schema, &loaded.name))?));
            }
        }
        for line in lets.unwrap_or_default().lines() {
            let (field, expr) = line.split_once('=').ok_or_else(|| syntax(schema, line))?;
            let field = field.trim();
            let tree = self.expr(schema, line, expr, &|name| slot_of(&loaded.fields, name))?;
            if !pattern::is_name(field) {
                return Err(syntax(schema, line));
            }
            if slot_of(&loaded.fields, field).is_some() {
                return Err(repeated(field));
            }
            let slot = slot_in(&mut loaded.fields, field).ok_or_else(|| syntax(schema, line))?;
            loaded.lets.push(Line { slot, tree });
        }
        for line in checks.unwrap_or_default().lines() {
            let (field, expr) = line.split_once(':').ok_or_else(|| syntax(schema, line))?;
            let field = field.trim();
            let tree = self.expr(schema, line, expr, &|name| slot_of(&loaded.fields, name))?;
            let slot = match slot_of(&loaded.fields, field) {
                Some(slot) if reads(slot) => slot,
                _ => return Err(unknown(field)),
            };
            loaded.checks.push(Line { slot, tree });
        }
        Ok(loaded)
    }
}

impl Schema<'_> {
    /// Checks the bytes of the schema `name` (feature `write`): the shape a source gives a
    /// schema, which [`Schema::new`] and a read trust, each table it reads held in `tables`,
    /// and the bytes [`Schemas`] writes of that schema.
    ///
    /// # Errors
    ///
    /// The [`Undecoded`] rule the bytes break; [`Undecoded::Value`] for a name or a field that
    /// is no name, a field given twice, more fields than a `u16` numbers, a leaf of no shape a
    /// source writes, a slot past the fields, a pattern that reads a slot twice, a let of a
    /// field a pattern reads or that an earlier let gives, a let that reads a field neither a
    /// pattern nor an earlier let gives, a check of a field no pattern reads, a field that
    /// neither a pattern reads nor a let gives, and other bytes than [`Schemas`] writes;
    /// [`Undecoded::Number`] for a table `tables` lacks; [`Undecoded::Order`] and
    /// [`Undecoded::Depth`] for an expression that is no tree of at most 64 levels.
    pub fn check(name: &str, bytes: &[u8], tables: Tables<'_>) -> Result<(), Undecoded> {
        let loaded = Loaded::decode(name, bytes)?;
        loaded.check()?;
        held(Self::tables(bytes)?, tables)?;
        if loaded.encode()? == bytes {
            Ok(())
        } else {
            Err(Undecoded::Value)
        }
    }
}

/// The lines that replace fields the schema reads, each with its field's slot, and the schema's
/// lets and checks, which apply again after them.
#[derive(Debug, Clone)]
struct Replacing {
    lines: Vec<Line>,
    lets: Vec<Line>,
    checks: Vec<Ruled>,
}

/// A check, and the slots of the given fields it reads through the rules before it.
#[derive(Debug, Clone)]
struct Ruled {
    check: Line,
    reaches: Vec<usize>,
}

impl Ruled {
    /// `check`, its given fields not yet followed.
    const fn new(check: Line) -> Self {
        Self {
            check,
            reaches: Vec::new(),
        }
    }

    /// Writes its line and the slots it reaches.
    fn encode(&self, out: &mut Writer) {
        self.check.encode(out);
        out.list(&self.reaches, |out, slot| out.usize(*slot));
    }

    /// Reads a check [`Ruled::encode`] wrote.
    fn decode(input: &mut Reader<'_>) -> Result<Self, Undecoded> {
        Ok(Self {
            check: Line::decode(input)?,
            reaches: input.list(Reader::usize)?,
        })
    }
}

/// The given fields each slot holds at a point of the rules: a given field holds itself, and a
/// computed one the given fields its expression reads hold.
struct Flow(Vec<Vec<usize>>);

impl Flow {
    /// The given fields `tree` reads, in order; `None` for a slot the flow has not reached.
    fn of(&self, tree: &Tree) -> Option<Vec<usize>> {
        let mut reached = Vec::new();
        let mut outside = false;
        let walked = tree.slots(&mut |slot| match self.0.get(usize::from(slot)) {
            Some(held) => held.iter().for_each(|field| joined(&mut reached, *field)),
            None => outside = true,
        });
        (walked.is_ok() && !outside).then_some(reached)
    }

    /// The slot `slot` holds what `tree` reads.
    fn set(&mut self, slot: u16, tree: &Tree) -> Option<()> {
        let reached = self.of(tree)?;
        *self.0.get_mut(usize::from(slot))? = reached;
        Some(())
    }

    /// A slot after the others holds what `tree` reads.
    fn push(&mut self, tree: &Tree) -> Option<()> {
        let reached = self.of(tree)?;
        self.0.push(reached);
        Some(())
    }

    /// Each check's given fields: its field's and its expression's.
    fn reach(&self, checks: &mut [Ruled]) -> Option<()> {
        for ruled in checks {
            let mut reached = self.of(&ruled.check.tree)?;
            for field in self.0.get(usize::from(ruled.check.slot))? {
                joined(&mut reached, *field);
            }
            ruled.reaches = reached;
        }
        Some(())
    }
}

/// Adds `field` to the ascending fields `reached`, once.
fn joined(reached: &mut Vec<usize>, field: usize) {
    if let Err(at) = reached.binary_search(&field)
        && let Some((before, after)) = reached.split_at_checked(at)
    {
        *reached = [before, &[field], after].concat();
    }
}

/// Rules a source defines (feature `write`): what [`Schemas::rules`] and [`RuleSet::checked`]
/// give, and what [`RuleSet::encode`] writes for [`Rules::new`].
#[derive(Debug, Clone)]
pub struct RuleSet {
    /// The names of the slots: the schema's fields, the known fields, the added fields.
    names: Vec<Box<str>>,
    /// How many slots the fields given before the rules take: the schema's and the known.
    given: usize,
    /// The lines before those that replace fields, each adding a field after the others.
    before: Vec<Tree>,
    replacing: Option<Replacing>,
    /// The lines after those that replace fields, each adding a field after the others.
    after: Vec<Tree>,
    checks: Vec<Ruled>,
}

impl RuleSet {
    /// Every expression of the rules.
    fn trees(&self) -> impl Iterator<Item = &Tree> {
        let replacing = self.replacing.iter().flat_map(|replacing| {
            let lines = replacing.lines.iter().chain(&replacing.lets);
            lines
                .map(|line| &line.tree)
                .chain(replacing.checks.iter().map(|ruled| &ruled.check.tree))
        });
        self.before
            .iter()
            .chain(replacing)
            .chain(&self.after)
            .chain(self.checks.iter().map(|ruled| &ruled.check.tree))
    }

    /// The rules' bytes, as [`Rules::new`] reads them.
    ///
    /// # Errors
    ///
    /// The rule of an expression's encoding that its bytes break.
    pub fn encode(&self) -> Result<Vec<u8>, Undecoded> {
        let tables = tables_of(self.trees())?;
        Ok(bytes_of(|out| {
            out.bytes(&numbered(&tables));
            out.str(&spaced(&self.names));
            out.usize(self.given);
            part(out, |out| {
                out.list(&self.before, |out, tree| tree.encode(out))
            });
            out.option(self.replacing.as_ref(), |out, replacing| {
                part(out, |out| {
                    out.list(&replacing.lines, |out, line| line.encode(out))
                });
                part(out, |out| {
                    out.list(&replacing.lets, |out, line| line.encode(out))
                });
                part(out, |out| {
                    out.list(&replacing.checks, |out, ruled| ruled.encode(out))
                });
            });
            part(out, |out| {
                out.list(&self.after, |out, tree| tree.encode(out))
            });
            part(out, |out| {
                out.list(&self.checks, |out, ruled| ruled.encode(out))
            });
        }))
    }

    /// Reads the rules [`RuleSet::encode`] wrote.
    ///
    /// # Errors
    ///
    /// The [`Undecoded`] rule the bytes break.
    pub fn decode(bytes: &[u8]) -> Result<Self, Undecoded> {
        let mut input = Reader::new(bytes);
        unnumbered(input.bytes()?)?;
        let rules = Self {
            names: split(input.str()?)?,
            given: input.usize()?,
            before: whole(&mut input, |input| input.list(Tree::decode))?,
            replacing: input.option(|input| {
                Ok(Replacing {
                    lines: whole(input, |input| input.list(Line::decode))?,
                    lets: whole(input, |input| input.list(Line::decode))?,
                    checks: whole(input, |input| input.list(Ruled::decode))?,
                })
            })?,
            after: whole(&mut input, |input| input.list(Tree::decode))?,
            checks: whole(&mut input, |input| input.list(Ruled::decode))?,
        };
        input.finish()?;
        Ok(rules)
    }

    /// Checks the shape [`Schemas::rules`] and [`RuleSet::checked`] give rules, which
    /// [`Rules::new`] and a computation trust, each table they read held in `tables`, and that
    /// `bytes` are those [`RuleSet::encode`] writes of them.
    ///
    /// # Errors
    ///
    /// [`Undecoded::Value`] for a name given twice, more given slots than names, more names
    /// than a `u16` numbers, a line that reads a slot no field before it holds, a replacing
    /// line of a slot past the given fields or given twice, no replacing line where they
    /// stand, a check or a let of a slot past the fields before it, slots a check reaches
    /// other than those it reads through the rules, another count of names than of given
    /// fields and lines, and other bytes than [`RuleSet::encode`] writes;
    /// [`Undecoded::Number`] for a table `tables` lacks; and the rule of an expression whose
    /// nodes do not form one tree.
    pub fn check(&self, bytes: &[u8], tables: Tables<'_>) -> Result<(), Undecoded> {
        let value = |holds: bool| if holds { Ok(()) } else { Err(Undecoded::Value) };
        value(
            self.given <= self.names.len()
                && distinct(self.names.iter().map(|name| &**name))
                && u16::try_from(self.names.len()).is_ok()
                && self.names.len() == self.given + self.before.len() + self.after.len(),
        )?;
        if let Some(replacing) = &self.replacing {
            let slots = || replacing.lines.iter().map(|line| line.slot);
            let lines = replacing
                .lets
                .iter()
                .chain(replacing.checks.iter().map(|ruled| &ruled.check));
            value(
                !replacing.lines.is_empty()
                    && once(slots())
                    && slots()
                        .chain(lines.map(|line| line.slot))
                        .all(|slot| usize::from(slot) < self.given),
            )?;
        }
        value(
            self.checks
                .iter()
                .all(|ruled| usize::from(ruled.check.slot) < self.names.len()),
        )?;
        self.trees().try_for_each(Tree::check)?;
        let mut reached = self.clone();
        value(reached.reach().is_some())?;
        let reaches = |rules: &Self| {
            let replacing = rules
                .replacing
                .iter()
                .flat_map(|replacing| &replacing.checks);
            replacing
                .chain(&rules.checks)
                .map(|ruled| ruled.reaches.clone())
                .collect::<Vec<_>>()
        };
        value(reaches(&reached) == reaches(self))?;
        held(Rules::tables(bytes)?, tables)?;
        value(self.encode()? == bytes)
    }

    /// Whether they are rules over a value of `schema` and the known fields `known`, as
    /// [`Schemas::rules`] gives them: the given fields are the schema's, then `known`; a
    /// replacing line replaces a field the schema reads; and the schema's lets and checks apply
    /// after the replacing lines.
    ///
    /// # Errors
    ///
    /// The [`Undecoded`] rule the schema's bytes break.
    pub fn over(&self, schema: &Schema<'_>, known: &[&str]) -> Result<bool, Undecoded> {
        let given = schema.fields().chain(known.iter().copied());
        let named = self.names.get(..self.given).unwrap_or_default();
        if !given.eq(named.iter().map(|name| &**name)) {
            return Ok(false);
        }
        let Some(replacing) = &self.replacing else {
            return Ok(true);
        };
        for line in &replacing.lines {
            if !schema.reads(usize::from(line.slot))? {
                return Ok(false);
            }
        }
        let (lets, checks) = schema.lines();
        let lines = |lines: &mut dyn Iterator<Item = &Line>| {
            let lines: Vec<&Line> = lines.collect();
            bytes_of(|out| out.list(&lines, |out, line| line.encode(out)))
        };
        Ok(lines(&mut replacing.lets.iter()) == lets
            && lines(&mut replacing.checks.iter().map(|ruled| &ruled.check)) == checks)
    }

    /// The count of fields the rules know: the given fields, then those they add.
    #[must_use]
    pub fn size(&self) -> usize {
        self.names.len()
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
            let tree = schemas.expr(of, line, expr, &slot)?;
            let at = slot(field).ok_or_else(|| SchemaError::Unknown {
                schema: of.to_owned(),
                name: field.to_owned(),
            })?;
            self.checks.push(Ruled::new(Line { slot: at, tree }));
        }
        self.reach().ok_or_else(|| syntax(of, text))?;
        Ok(self)
    }

    /// Follows each check's fields back to the given fields, through the rules before it.
    /// `None` for an expression that reads a slot no rule before it gives.
    fn reach(&mut self) -> Option<()> {
        let mut flow = Flow((0..self.given).map(|slot| vec![slot]).collect());
        for tree in &self.before {
            flow.push(tree)?;
        }
        if let Some(replacing) = &mut self.replacing {
            for line in replacing.lines.iter().chain(&replacing.lets) {
                flow.set(line.slot, &line.tree)?;
            }
            flow.reach(&mut replacing.checks)?;
        }
        for tree in &self.after {
            flow.push(tree)?;
        }
        flow.reach(&mut self.checks)
    }

    /// The slots the rules read: those of their lines and checks, and of the schema's lets and
    /// checks where lines replace fields.
    ///
    /// # Errors
    ///
    /// The rule of an expression's encoding that its bytes break.
    pub fn reads(&self) -> Result<Vec<usize>, Undecoded> {
        let mut reads = Vec::new();
        let mut visit = |slot: u16| {
            if !reads.contains(&usize::from(slot)) {
                reads.push(usize::from(slot));
            }
        };
        let replacing = self
            .replacing
            .iter()
            .flat_map(|replacing| &replacing.checks);
        for ruled in replacing.chain(&self.checks) {
            visit(ruled.check.slot);
        }
        for tree in self.trees() {
            tree.slots(&mut visit)?;
        }
        Ok(reads)
    }
}

impl Conditions<'_> {
    /// Checks the bytes of conditions (feature `write`): the tables they hold ([`Tables::check`])
    /// are those their expressions read, each expression a tree of at most 64 levels over the
    /// known fields, and the bytes are those [`Schemas::conditions`] writes.
    ///
    /// # Errors
    ///
    /// The [`Undecoded`] rule the bytes break; [`Undecoded::Value`] for a slot past the known
    /// fields, a table no expression reads, and other bytes than [`Schemas::conditions`]
    /// writes; [`Undecoded::Number`] for a table they lack; and the rule of an expression
    /// whose nodes do not form one tree.
    pub fn check(bytes: &[u8]) -> Result<(), Undecoded> {
        let mut input = Reader::new(bytes);
        let tables = Tables::new(input.bytes()?);
        tables.check()?;
        let known = input.usize()?;
        let cases = whole(&mut input, |input| {
            input.list(|input| Ok((input.str()?, Tree::decode(input)?)))
        })?;
        input.finish()?;
        for (_, tree) in &cases {
            tree.check()?;
            let mut outside = false;
            tree.slots(&mut |slot| outside |= usize::from(slot) >= known)?;
            if outside {
                return Err(Undecoded::Value);
            }
        }
        let read = tables_of(cases.iter().map(|(_, tree)| tree))?;
        let numbers: Vec<[u8; 2]> = read.iter().map(|table| table.to_le_bytes()).collect();
        held(&numbers, tables)?;
        let held = tables.of(&read)?;
        let encoded = bytes_of(|out| {
            out.bytes(&held);
            out.usize(known);
            part(out, |out| {
                out.list(&cases, |out, (name, tree)| {
                    out.str(name);
                    tree.encode(out);
                });
            });
        });
        if encoded == bytes {
            Ok(())
        } else {
            Err(Undecoded::Value)
        }
    }
}
