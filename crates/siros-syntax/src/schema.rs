//! Schemas: each reads a text into fields, computes fields from them and checks them; rules,
//! which compute fields from a value's fields; and conditions, which name the first of their
//! expressions a value makes 1. Each is read where its bytes lie: [`Schema::new`],
//! [`Rules::new`] and [`Conditions::new`] split the bytes into their parts, and a read walks
//! the part it needs.
//!
//! A schema's bytes are five byte strings: the numbers of the tables its expressions read, its
//! fields' names, its patterns (each a byte string of its leaves), its lets and its checks, each
//! line a field's slot and an expression.

use std::fmt;

use siros_explain::Explain;

use crate::code::{Reader, Undecoded};
use crate::expr::Expr;
use crate::number::Field;
use crate::pattern::Leaf;
use crate::table::Tables;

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

/// A text a schema read: the schema's name and the text. Only [`Schema::try_value`] makes one.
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

/// A field a value holds: a field its text, its schema or a table lends, or a text it holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Held<'a> {
    /// A field lent.
    Field(Field<'a>),
    /// A text held.
    Text(Box<str>),
}

impl Held<'_> {
    /// It as a field.
    #[must_use]
    pub fn field(&self) -> Field<'_> {
        match self {
            Self::Field(field) => *field,
            Self::Text(text) => Field::Text(text),
        }
    }
}

impl<'a> From<Field<'a>> for Held<'a> {
    fn from(field: Field<'a>) -> Self {
        Self::Field(field)
    }
}

/// A field in its slot: the field, when the value has it, its value when it is an integer, and
/// where a read field starts in the text.
#[derive(Debug, Clone)]
struct Cell<'a> {
    field: Option<Held<'a>>,
    int: Option<i64>,
    at: usize,
}

impl<'a> Cell<'a> {
    /// The cell of `field`, which the text holds from `at`.
    fn of(field: Option<Held<'a>>, at: usize) -> Self {
        Self {
            int: field.as_ref().and_then(|field| field.field().int()),
            field,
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
    pub fn get(&self, slot: usize) -> Option<Field<'_>> {
        self.cells
            .get(slot)
            .and_then(|cell| cell.field.as_ref())
            .map(Held::field)
    }

    /// The field in `slot` as the value holds it; `None` for a field the value lacks.
    #[must_use]
    pub fn held(&self, slot: usize) -> Option<Held<'a>> {
        self.cells.get(slot).and_then(|cell| cell.field.clone())
    }

    /// The cell in `slot`.
    ///
    /// # Errors
    ///
    /// [`Undecoded::Value`] for a slot past the fields.
    fn cell(&self, slot: u16) -> Result<&Cell<'a>, Undecoded> {
        self.cells.get(usize::from(slot)).ok_or(Undecoded::Value)
    }

    /// The field in `slot`, borrowed as the value holds it; `None` for a field the value lacks.
    ///
    /// # Errors
    ///
    /// As [`Fields::cell`].
    pub(crate) fn slot(&self, slot: u16) -> Result<Option<&Held<'a>>, Undecoded> {
        Ok(self.cell(slot)?.field.as_ref())
    }

    /// The field in `slot` as an integer; `None` for a field the value lacks and for one that
    /// is no integer an `i64` holds.
    ///
    /// # Errors
    ///
    /// As [`Fields::cell`].
    pub(crate) fn int(&self, slot: u16) -> Result<Option<i64>, Undecoded> {
        Ok(self.cell(slot)?.int)
    }

    /// Adds a slot after the others.
    pub fn push(&mut self, field: Option<Field<'a>>) {
        self.push_held(field.map(Held::Field));
    }

    /// Adds a slot after the others, holding `field` as it is held.
    pub fn push_held(&mut self, field: Option<Held<'a>>) {
        self.cells.push(Cell::of(field, 0));
    }

    /// Adds the first `count` slots of `from` after the others.
    pub fn extend(&mut self, from: &Self, count: usize) {
        self.cells.extend(from.cells.iter().take(count).cloned());
    }

    /// `size` slots, each without a field.
    fn blank(&mut self, size: usize) {
        self.cells.clear();
        self.cells.resize(size, Cell::of(None, 0));
    }

    /// Puts `field`, which the text holds from `at`, in `slot`.
    ///
    /// # Errors
    ///
    /// As [`Fields::cell`].
    fn set(&mut self, slot: u16, field: Option<Held<'a>>, at: usize) -> Result<(), Undecoded> {
        let cell = self
            .cells
            .get_mut(usize::from(slot))
            .ok_or(Undecoded::Value)?;
        *cell = Cell::of(field, at);
        Ok(())
    }

    /// Where the field in `slot` starts in the text.
    ///
    /// # Errors
    ///
    /// As [`Fields::cell`].
    fn at(&self, slot: u16) -> Result<usize, Undecoded> {
        Ok(self.cell(slot)?.at)
    }
}

/// The texts of a list `bytes` holds whole.
///
/// # Errors
///
/// The [`Undecoded`] rule the bytes break.
fn texts(bytes: &[u8]) -> Result<Vec<&str>, Undecoded> {
    let mut input = Reader::new(bytes);
    let texts = input.list(Reader::str)?;
    input.finish()?;
    Ok(texts)
}

/// The numbers of the tables a list `bytes` holds whole.
///
/// # Errors
///
/// The [`Undecoded`] rule the bytes break.
fn numbers(bytes: &[u8]) -> Result<Vec<u16>, Undecoded> {
    let mut input = Reader::new(bytes);
    let numbers = input.list(Reader::u16)?;
    input.finish()?;
    Ok(numbers)
}

/// A schema, read where its bytes lie, over the tables it reads by number. Only
/// [`Schema::new`] makes one.
#[derive(Debug, Clone)]
pub struct Schema<'s> {
    name: &'s str,
    fields: Vec<&'s str>,
    patterns: &'s [u8],
    lets: &'s [u8],
    checks: &'s [u8],
    tables: &'s Tables,
}

impl<'s> Schema<'s> {
    /// The schema `name` whose bytes are `bytes`, its expressions reading `tables`, which hold
    /// the tables [`Schema::tables`] names.
    ///
    /// # Errors
    ///
    /// The [`Undecoded`] rule the bytes break: a part that ends past them or a field's name
    /// that is no UTF-8. A read refuses the rest of what it reads.
    pub fn new(name: &'s str, bytes: &'s [u8], tables: &'s Tables) -> Result<Self, Undecoded> {
        let mut input = Reader::new(bytes);
        let _tables: &[u8] = input.bytes()?;
        let fields = texts(input.bytes()?)?;
        let schema = Self {
            name,
            fields,
            patterns: input.bytes()?,
            lets: input.bytes()?,
            checks: input.bytes()?,
            tables,
        };
        input.finish()?;
        Ok(schema)
    }

    /// The numbers of the tables the expressions of the schema whose bytes are `bytes` read.
    ///
    /// # Errors
    ///
    /// The [`Undecoded`] rule the bytes break.
    pub fn tables(bytes: &[u8]) -> Result<Vec<u16>, Undecoded> {
        numbers(Reader::new(bytes).bytes()?)
    }

    /// Its name.
    #[must_use]
    pub const fn name(&self) -> &'s str {
        self.name
    }

    /// The names of its fields, by slot: those its patterns read and those it computes.
    #[must_use]
    pub fn fields(&self) -> std::vec::IntoIter<&'s str> {
        self.fields.clone().into_iter()
    }

    /// The count of its fields.
    #[must_use]
    pub fn size(&self) -> usize {
        self.fields.len()
    }

    /// The slot of the field `name`.
    #[must_use]
    pub fn slot(&self, name: &str) -> Option<usize> {
        self.fields.iter().position(|field| *field == name)
    }

    /// Whether a pattern reads the field in `slot`.
    ///
    /// # Errors
    ///
    /// The [`Undecoded`] rule a pattern's bytes break.
    pub fn reads(&self, slot: usize) -> Result<bool, Undecoded> {
        let mut reads = false;
        self.leaves(|leaf| reads |= leaf.slot().is_some_and(|read| usize::from(read) == slot))?;
        Ok(reads)
    }

    /// Calls `visit` on each leaf of each pattern.
    ///
    /// # Errors
    ///
    /// The [`Undecoded`] rule a pattern's bytes break.
    fn leaves(&self, mut visit: impl FnMut(Leaf<'s>)) -> Result<(), Undecoded> {
        let mut patterns = Reader::new(self.patterns);
        for _ in 0..patterns.count()? {
            let mut leaves = Reader::new(patterns.bytes()?);
            for _ in 0..leaves.count()? {
                visit(Leaf::decode(&mut leaves)?);
            }
            leaves.finish()?;
        }
        patterns.finish()
    }

    /// Its lets' and checks' bytes.
    #[cfg(feature = "write")]
    pub(crate) const fn lines(&self) -> (&'s [u8], &'s [u8]) {
        (self.lets, self.checks)
    }

    /// Reads `text`: its fields, by slot, or the [`Malformed`] at the first byte that leaves the
    /// form.
    ///
    /// # Errors
    ///
    /// The [`Undecoded`] rule the schema's bytes break.
    pub fn try_read<'a>(&self, text: &'a str) -> Result<Result<Fields<'a>, Malformed>, Undecoded>
    where
        's: 'a,
    {
        let mut fields = Fields::with_capacity(self.fields.len());
        Ok(self.try_read_into(text, &mut fields)?.map(|()| fields))
    }

    /// Reads `text` into `fields`, in place of what it holds; the [`Malformed`] at the first
    /// byte that leaves the form.
    ///
    /// # Errors
    ///
    /// The [`Undecoded`] rule the schema's bytes break.
    pub fn try_read_into<'a>(
        &self,
        text: &'a str,
        fields: &mut Fields<'a>,
    ) -> Result<Result<(), Malformed>, Undecoded>
    where
        's: 'a,
    {
        let refused = |at: usize| Malformed {
            of: self.name.to_owned(),
            at,
        };
        let mut patterns = Reader::new(self.patterns);
        let mut furthest: Option<(usize, &[u8])> = None;
        for _ in 0..patterns.count()? {
            let pattern = patterns.bytes()?;
            match self.run(pattern, text, fields)? {
                None => {
                    let failed = self.judge(fields, false)?;
                    return Ok(failed.map_or(Ok(()), |at| Err(refused(at))));
                }
                Some(stopped) => {
                    if furthest.is_none_or(|(at, _)| stopped > at) {
                        furthest = Some((stopped, pattern));
                    }
                }
            }
        }
        patterns.finish()?;
        let Some((stopped, pattern)) = furthest else {
            return Ok(Err(refused(0)));
        };
        let _: Option<usize> = self.run(pattern, text, fields)?;
        let failed = self.judge(fields, true)?;
        Ok(Err(refused(failed.map_or(stopped, |at| at.min(stopped)))))
    }

    /// `text` as a value of the schema, or the [`Malformed`] at the first byte that leaves the
    /// form.
    ///
    /// # Errors
    ///
    /// The [`Undecoded`] rule the schema's bytes break.
    pub fn try_value(&self, text: &str) -> Result<Result<Value, Malformed>, Undecoded> {
        Ok(self.try_read(text)?.map(|_| Value {
            schema: self.name.into(),
            text: text.into(),
        }))
    }

    /// Reads `text` by the pattern whose bytes are `pattern` into `fields`: where the pattern
    /// stops reading when it does not read the whole text.
    fn run<'a>(
        &self,
        pattern: &'s [u8],
        text: &'a str,
        fields: &mut Fields<'a>,
    ) -> Result<Option<usize>, Undecoded> {
        fields.blank(self.fields.len());
        let mut leaves = Reader::new(pattern);
        let mut at = 0;
        for _ in 0..leaves.count()? {
            match Leaf::decode(&mut leaves)?.read(text, at) {
                Ok(taken) => {
                    if let Some((slot, field)) = taken.field {
                        fields.set(slot, Some(Held::Field(field)), at)?;
                    }
                    at = taken.end;
                }
                Err(stopped) => return Ok(Some(stopped)),
            }
        }
        leaves.finish()?;
        Ok((at != text.len()).then_some(at))
    }

    /// Computes the lets into `fields`, then checks them: the start of the first field whose
    /// check fails. A check on a `partial` read fails when it gives 0; on a whole read, unless
    /// it gives 1.
    fn judge<'a>(&self, fields: &mut Fields<'a>, partial: bool) -> Result<Option<usize>, Undecoded>
    where
        's: 'a,
    {
        let mut lets = Reader::new(self.lets);
        for _ in 0..lets.count()? {
            let slot = lets.u16()?;
            let value = Expr::read(&mut lets)?.eval(fields, self.tables)?;
            fields.set(slot, value, 0)?;
        }
        lets.finish()?;
        let mut failed: Option<usize> = None;
        let mut checks = Reader::new(self.checks);
        for _ in 0..checks.count()? {
            let slot = checks.u16()?;
            let expr = Expr::read(&mut checks)?;
            // A check applies to a value that has its field.
            if fields.slot(slot)?.is_none() {
                continue;
            }
            let holds = expr.truth(fields, self.tables)?;
            let fails = if partial {
                holds == Some(false)
            } else {
                holds != Some(true)
            };
            if fails {
                let at = fields.at(slot)?;
                failed = Some(failed.map_or(at, |first| first.min(at)));
            }
        }
        checks.finish()?;
        Ok(failed)
    }
}

/// A check of rules: its field's slot, its expression, and the slots of the given fields it
/// reads through the rules before it.
struct Ruled<'r> {
    slot: u16,
    expr: Expr<'r>,
    reaches: Vec<usize>,
}

impl<'r> Ruled<'r> {
    /// The check whose bytes `input` holds next.
    fn read(input: &mut Reader<'r>) -> Result<Self, Undecoded> {
        Ok(Self {
            slot: input.u16()?,
            expr: Expr::read(input)?,
            reaches: input.list(Reader::usize)?,
        })
    }
}

/// Fields computed from a value's fields and further known fields, read where their bytes lie:
/// `field = expression` lines, each line's field known to the lines after it, then
/// `field: expression` checks. The rules read tables by number, from the tables a computation
/// gives them. Only [`Rules::new`] makes one.
///
/// Lines that replace fields the value's schema reads stand together; after them the schema
/// computes its own fields again and its checks apply.
///
/// The bytes are the numbers of the tables the rules read (a byte string), the names of the
/// slots (a byte string), the count of given fields, the lines before those that replace
/// fields (a byte string), an option of the replacing lines, the schema's lets and the schema's
/// checks (three byte strings), the lines after them (a byte string), and the checks (a byte
/// string). A check is its field's slot, its expression and the slots it reaches.
#[derive(Debug, Clone)]
pub struct Rules<'r> {
    names: Vec<&'r str>,
    #[cfg(feature = "write")]
    given: usize,
    before: &'r [u8],
    replacing: Option<[&'r [u8]; 3]>,
    after: &'r [u8],
    checks: &'r [u8],
}

impl<'r> Rules<'r> {
    /// The rules whose bytes are `bytes`.
    ///
    /// # Errors
    ///
    /// The [`Undecoded`] rule the bytes break: a part that ends past them or a slot's name that
    /// is no UTF-8. A computation refuses the rest of what it reads.
    pub fn new(bytes: &'r [u8]) -> Result<Self, Undecoded> {
        let mut input = Reader::new(bytes);
        let _tables: &[u8] = input.bytes()?;
        let names = texts(input.bytes()?)?;
        let given = input.usize()?;
        #[cfg(not(feature = "write"))]
        let _: usize = given;
        let rules = Self {
            names,
            #[cfg(feature = "write")]
            given,
            before: input.bytes()?,
            replacing: input
                .option(|input| Ok([input.bytes()?, input.bytes()?, input.bytes()?]))?,
            after: input.bytes()?,
            checks: input.bytes()?,
        };
        input.finish()?;
        Ok(rules)
    }

    /// The numbers of the tables the rules whose bytes are `bytes` read.
    ///
    /// # Errors
    ///
    /// The [`Undecoded`] rule the bytes break.
    pub fn tables(bytes: &[u8]) -> Result<Vec<u16>, Undecoded> {
        numbers(Reader::new(bytes).bytes()?)
    }

    /// The count of fields the rules know: the given fields, then those they add.
    #[must_use]
    pub fn size(&self) -> usize {
        self.names.len()
    }

    /// Computes the rules into `fields`, which hold the value's fields by slot and the known
    /// fields: each replaced field in its slot, each added field after the others, over the
    /// fields before it and `tables`, which hold the tables the rules read by number. After the
    /// lines that replace fields, the schema computes its own fields again and its checks apply.
    /// It gives [`Refused`] for the first check, of a field the value has, that does not give 1:
    /// a check of the schema after the lines that replace fields, then a check of the rules.
    ///
    /// # Errors
    ///
    /// The [`Undecoded`] rule the rules' bytes break.
    pub fn derive<'a>(
        &self,
        fields: &mut Fields<'a>,
        tables: &'a Tables,
    ) -> Result<Result<(), Refused>, Undecoded>
    where
        'r: 'a,
    {
        self.run(fields, tables, &|_| true)
    }

    /// Checks the rules over no given field (feature `write`): a check that reads no given
    /// field, through the rules, judges every value alike. It gives [`Refused`] for the first
    /// such check that refuses every value.
    ///
    /// # Errors
    ///
    /// As [`Rules::derive`].
    #[cfg(feature = "write")]
    pub fn constant(&self, tables: &Tables) -> Result<Result<(), Refused>, Undecoded> {
        let mut fields = Fields::with_capacity(self.names.len());
        for _ in 0..self.given {
            fields.push(None);
        }
        self.run(&mut fields, tables, &|reaches| reaches.is_empty())
    }

    /// Computes the lines `bytes` holds into `fields`: each line's field after the others, or in
    /// its slot where the lines name one.
    fn compute<'a>(
        bytes: &'a [u8],
        slotted: bool,
        fields: &mut Fields<'a>,
        tables: &'a Tables,
    ) -> Result<(), Undecoded> {
        let mut input = Reader::new(bytes);
        for _ in 0..input.count()? {
            let slot = slotted.then(|| input.u16()).transpose()?;
            let value = Expr::read(&mut input)?.eval(fields, tables)?;
            match slot {
                Some(slot) => fields.set(slot, value, 0)?,
                None => fields.push_held(value),
            }
        }
        input.finish()
    }

    /// The first of the checks `bytes` holds that `judged` takes and that refuses `fields`.
    fn judge<'a>(
        &self,
        bytes: &'r [u8],
        fields: &Fields<'a>,
        tables: &'a Tables,
        judged: &dyn Fn(&[usize]) -> bool,
    ) -> Result<Result<(), Refused>, Undecoded> {
        let mut input = Reader::new(bytes);
        for _ in 0..input.count()? {
            let ruled = Ruled::read(&mut input)?;
            let refuses = judged(&ruled.reaches)
                && fields.slot(ruled.slot)?.is_some()
                && ruled.expr.truth(fields, tables)? != Some(true);
            if refuses {
                let field = self.names.get(usize::from(ruled.slot));
                return Ok(Err(Refused {
                    field: (*field.ok_or(Undecoded::Value)?).to_owned(),
                    reaches: ruled.reaches,
                }));
            }
        }
        input.finish()?;
        Ok(Ok(()))
    }

    /// Computes the rules into `fields`, judging the checks `judged` takes.
    fn run<'a>(
        &self,
        fields: &mut Fields<'a>,
        tables: &'a Tables,
        judged: &dyn Fn(&[usize]) -> bool,
    ) -> Result<Result<(), Refused>, Undecoded>
    where
        'r: 'a,
    {
        Self::compute(self.before, false, fields, tables)?;
        if let Some([lines, lets, checks]) = self.replacing {
            Self::compute(lines, true, fields, tables)?;
            Self::compute(lets, true, fields, tables)?;
            if let Err(refused) = self.judge(checks, fields, tables, judged)? {
                return Ok(Err(refused));
            }
        }
        Self::compute(self.after, false, fields, tables)?;
        self.judge(self.checks, fields, tables, judged)
    }
}

/// Named conditions, read where their bytes lie: `name: expression` lines over a list of known
/// fields, and the tables they read, which their bytes hold. Only [`Conditions::new`] makes
/// them.
///
/// The bytes are the tables, the count of known fields and the cases (a byte string), each a
/// name and an expression.
#[derive(Debug, Clone)]
pub struct Conditions<'c> {
    tables: Tables,
    known: usize,
    cases: &'c [u8],
}

impl<'c> Conditions<'c> {
    /// The conditions whose bytes are `bytes`.
    ///
    /// # Errors
    ///
    /// The [`Undecoded`] rule the bytes break, the tables' among them. A read refuses the rest
    /// of what it reads.
    pub fn new(bytes: &'c [u8]) -> Result<Self, Undecoded> {
        let mut input = Reader::new(bytes);
        let conditions = Self {
            tables: Tables::decode(&mut input)?,
            known: input.usize()?,
            cases: input.bytes()?,
        };
        input.finish()?;
        Ok(conditions)
    }

    /// The count of known fields its expressions read by slot.
    #[must_use]
    pub const fn known(&self) -> usize {
        self.known
    }

    /// The names, in order.
    ///
    /// # Errors
    ///
    /// The [`Undecoded`] rule the cases' bytes break.
    pub fn names(&self) -> Result<Vec<&'c str>, Undecoded> {
        let mut names = Vec::new();
        let mut input = Reader::new(self.cases);
        for _ in 0..input.count()? {
            names.push(input.str()?);
            let _: Expr<'_> = Expr::read(&mut input)?;
        }
        input.finish()?;
        Ok(names)
    }

    /// The name of the first condition that gives 1 over `fields`, the known fields by slot.
    ///
    /// # Errors
    ///
    /// The [`Undecoded`] rule the cases' bytes break.
    pub fn first(&self, fields: &Fields<'_>) -> Result<Option<&'c str>, Undecoded> {
        let mut input = Reader::new(self.cases);
        for _ in 0..input.count()? {
            let name = input.str()?;
            if Expr::read(&mut input)?.truth(fields, &self.tables)? == Some(true) {
                return Ok(Some(name));
            }
        }
        input.finish()?;
        Ok(None)
    }
}
