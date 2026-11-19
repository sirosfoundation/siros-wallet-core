//! Expressions over a value's fields and the tables.
//!
//! ```text
//! expr     = either *("else" either)
//! either   = both *("or" both)
//! both     = negated *("and" negated)
//! negated  = "not" negated / compared
//! compared = sum [("=" / "!=" / "<" / "<=" / ">" / ">=") sum / "@" table]
//! sum      = product *(("+" / "-") product)
//! product  = signed *(("*" / "/" / "%") signed)
//! signed   = "-" signed / atom
//! atom     = int / "'" text "'" / field ["?"] / table "[" expr "]" / "(" expr ")"
//!          / "if" "(" expr "," expr "," expr ")" / "scale" "(" field ")"
//!          / "key" "(" table "," expr ")"
//! ```
//!
//! An operation on an absent operand is absent. `and` and `or` read their right side only when
//! the left leaves the result open; `if` reads one branch; `a else b` is `b` where `a` is
//! absent. A comparison gives 1 or 0 and compares numbers of any length exactly; two texts
//! compare as texts. Arithmetic is on integers; `/` and `%` are the floored quotient and its
//! remainder, and `%` takes an integer of any length. `field?` is 1 for a field the value
//! has, `key @ table` is 1 for a key of the table, `table[key]` is the entry's text,
//! `scale(field)` is a number's count of fraction digits, and `key(table, text)` is the one key
//! of the table that writes `text` in either case of its ASCII letters.
//!
//! An expression nests at most [`DEPTH`] operations deep: `a + b + c` nests two, `not not a`
//! two. Each of its operations takes its own operands, so its evaluation reads each node once.

#[cfg(feature = "write")]
use crate::code::Writer;
use std::borrow::Cow;

use crate::code::{Reader, Undecoded};
use crate::number::Field;
use crate::schema::{Fields, Held};
use crate::table::Lookups;

/// The deepest an expression nests: its operations on the longest path from its value to a
/// field, a table's operand or a literal, that leaf included.
pub(crate) const DEPTH: usize = 64;

/// What a decoded expression may name: the fields of the slots below `slots`, and the tables
/// whose numbers `tables` holds.
#[derive(Clone, Copy)]
pub(crate) struct Names<'t> {
    pub(crate) slots: usize,
    pub(crate) tables: &'t dyn Fn(u16) -> bool,
}

/// A binary operator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Op {
    Or,
    And,
    Equal,
    Unequal,
    Less,
    LessEqual,
    Greater,
    GreaterEqual,
    Add,
    Subtract,
    Multiply,
    Divide,
    Remainder,
}

impl Op {
    /// Every operator, by its code.
    const ALL: [Self; 13] = [
        Self::Or,
        Self::And,
        Self::Equal,
        Self::Unequal,
        Self::Less,
        Self::LessEqual,
        Self::Greater,
        Self::GreaterEqual,
        Self::Add,
        Self::Subtract,
        Self::Multiply,
        Self::Divide,
        Self::Remainder,
    ];

    /// Its code: its place in [`Op::ALL`].
    #[cfg(feature = "write")]
    fn code(self) -> u8 {
        let at = Self::ALL
            .iter()
            .position(|op| *op == self)
            .unwrap_or_default();
        u8::try_from(at).unwrap_or_default()
    }

    /// Whether it is a comparison.
    const fn orders(self) -> bool {
        matches!(
            self,
            Self::Equal
                | Self::Unequal
                | Self::Less
                | Self::LessEqual
                | Self::Greater
                | Self::GreaterEqual
        )
    }
}

/// A node of an expression. Its last operand is the node before it; it names the place of
/// each operand before that one. Fields are named by slot and tables by number.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Node {
    Int(i64),
    Text(Box<str>),
    Field(u16),
    Present(u16),
    Scale(u16),
    /// The entry of the table whose key is the operand.
    Lookup(u16),
    /// Whether the operand is a key of the table.
    Listed(u16),
    /// The key of the table that equals the operand, ASCII case aside.
    Key(u16),
    Not,
    Negate,
    /// The operator on the node at this place and the operand.
    Binary(Op, usize),
    /// The node at the second place where the node at the first is not 0, else the operand.
    If(usize, usize),
    /// The node at this place, else the operand.
    Else(usize),
}

/// An expression: its nodes, each after its operands, the last one its value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Expr(Box<[Node]>);

/// A name an expression's source writes.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Named<'t> {
    Field(&'t str),
    Table(&'t str),
}

/// Why a text is no expression: it leaves the grammar, or it names a field or a table that is
/// not defined.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Fault<'t> {
    Syntax,
    Unknown(&'t str),
}

/// The value of an option, else `Ok(None)` from the function: an absent operand makes its
/// operation absent.
macro_rules! present {
    ($option:expr) => {
        match $option {
            Some(value) => value,
            None => return Ok(None),
        }
    };
}

impl Expr {
    /// Writes its nodes, in order: each a tag, then its parts.
    #[cfg(feature = "write")]
    pub(crate) fn encode(&self, out: &mut Writer) {
        out.list(&self.0, |out, node| match node {
            Node::Int(value) => {
                out.byte(0);
                out.i64(*value);
            }
            Node::Text(text) => {
                out.byte(1);
                out.str(text);
            }
            Node::Field(slot) => {
                out.byte(2);
                out.u16(*slot);
            }
            Node::Present(slot) => {
                out.byte(3);
                out.u16(*slot);
            }
            Node::Scale(slot) => {
                out.byte(4);
                out.u16(*slot);
            }
            Node::Lookup(table) => {
                out.byte(5);
                out.u16(*table);
            }
            Node::Listed(table) => {
                out.byte(6);
                out.u16(*table);
            }
            Node::Key(table) => {
                out.byte(7);
                out.u16(*table);
            }
            Node::Not => out.byte(8),
            Node::Negate => out.byte(9),
            Node::Binary(op, left) => {
                out.byte(10);
                out.byte(op.code());
                out.usize(*left);
            }
            Node::If(test, then) => {
                out.byte(11);
                out.usize(*test);
                out.usize(*then);
            }
            Node::Else(left) => {
                out.byte(12);
                out.usize(*left);
            }
        });
    }

    /// Reads an expression [`Expr::encode`] wrote, which names what `names` holds.
    ///
    /// # Errors
    ///
    /// [`Undecoded::Tag`] for an unknown node or operator; [`Undecoded::Number`] for a table
    /// `names` lacks; [`Undecoded::Value`] for a slot `names` lacks. The writer checks the tree
    /// ([`Expr::check`]).
    pub(crate) fn decode(input: &mut Reader<'_>, names: Names<'_>) -> Result<Self, Undecoded> {
        let slot = |input: &mut Reader<'_>| {
            let slot = input.u16()?;
            if usize::from(slot) < names.slots {
                Ok(slot)
            } else {
                Err(Undecoded::Value)
            }
        };
        let nodes = input.list(|input| {
            Ok(match input.byte()? {
                0 => Node::Int(input.i64()?),
                1 => Node::Text(input.boxed()?),
                2 => Node::Field(slot(input)?),
                3 => Node::Present(slot(input)?),
                4 => Node::Scale(slot(input)?),
                tag @ 5..=7 => {
                    let table = input.u16()?;
                    if !(names.tables)(table) {
                        return Err(Undecoded::Number);
                    }
                    match tag {
                        5 => Node::Lookup(table),
                        6 => Node::Listed(table),
                        _ => Node::Key(table),
                    }
                }
                8 => Node::Not,
                9 => Node::Negate,
                10 => {
                    let code = input.byte()?;
                    let op = Op::ALL
                        .get(usize::from(code))
                        .copied()
                        .ok_or(Undecoded::Tag { tag: code })?;
                    Node::Binary(op, input.usize()?)
                }
                11 => Node::If(input.usize()?, input.usize()?),
                12 => Node::Else(input.usize()?),
                tag => return Err(Undecoded::Tag { tag }),
            })
        })?;
        Ok(Self(nodes.into()))
    }

    /// Checks the shape a source gives an expression (feature `write`).
    ///
    /// # Errors
    ///
    /// [`Undecoded::Value`] for no node; [`Undecoded::Order`] for nodes that are no tree: a node
    /// whose operands are not the trees just before it, in its order, and nodes left over after
    /// the last; and [`Undecoded::Depth`] for a tree deeper than [`DEPTH`].
    #[cfg(feature = "write")]
    pub(crate) fn check(&self) -> Result<(), Undecoded> {
        if self.0.is_empty() {
            return Err(Undecoded::Value);
        }
        shaped(&self.0)
    }

    /// The expression `text` writes: `names` gives each field's slot and each table's number.
    pub(crate) fn parse<'t>(
        text: &'t str,
        names: &dyn Fn(Named<'_>) -> Option<u16>,
    ) -> Result<Self, Fault<'t>> {
        let tokens = tokens(text).ok_or(Fault::Syntax)?;
        let mut parser = Parser {
            nodes: Vec::with_capacity(tokens.len()),
            tokens,
            at: 0,
            nesting: 0,
            names,
            unknown: None,
        };
        let parsed = parser.expr();
        match (parsed, parser.unknown) {
            (_, Some(name)) => Err(Fault::Unknown(name)),
            (Some(_), None) if parser.at == parser.tokens.len() => {
                shaped(&parser.nodes).map_err(|_| Fault::Syntax)?;
                Ok(Self(parser.nodes.into()))
            }
            _ => Err(Fault::Syntax),
        }
    }

    /// Calls `visit` on the number of each table it reads.
    pub(crate) fn tables(&self, visit: &mut dyn FnMut(u16)) {
        for node in &self.0 {
            if let Node::Lookup(table) | Node::Listed(table) | Node::Key(table) = node {
                visit(*table);
            }
        }
    }

    /// Calls `visit` on the slot of each field it reads.
    pub(crate) fn slots(&self, visit: &mut dyn FnMut(u16)) {
        for node in &self.0 {
            if let Node::Field(slot) | Node::Present(slot) | Node::Scale(slot) = node {
                visit(*slot);
            }
        }
    }

    /// The expression with each field's slot through `to`; `None` for a slot `to` does not
    /// move.
    pub(crate) fn moved(&self, to: &dyn Fn(u16) -> Option<u16>) -> Option<Self> {
        let moved = |node: &Node| {
            Some(match node {
                Node::Field(slot) => Node::Field(to(*slot)?),
                Node::Present(slot) => Node::Present(to(*slot)?),
                Node::Scale(slot) => Node::Scale(to(*slot)?),
                other => other.clone(),
            })
        };
        self.0.iter().map(moved).collect::<Option<_>>().map(Self)
    }

    /// Its value over `fields` and `tables`; `None` when it is absent.
    ///
    /// # Errors
    ///
    /// The failure of a read of a table's text.
    pub(crate) fn eval<'a, L: Lookups + ?Sized>(
        &'a self,
        fields: &Fields<'a>,
        tables: &'a L,
    ) -> Result<Option<Held<'a>>, L::Error> {
        let root = present!(self.0.len().checked_sub(1));
        Ok(self.value(root, fields, tables)?.map(Got::held))
    }

    /// Whether its value is an integer other than 0; `None` when it is absent or no integer.
    ///
    /// # Errors
    ///
    /// As [`Expr::eval`].
    pub(crate) fn truth<'a, L: Lookups + ?Sized>(
        &'a self,
        fields: &Fields<'a>,
        tables: &'a L,
    ) -> Result<Option<bool>, L::Error> {
        let root = present!(self.0.len().checked_sub(1));
        Ok(self.int(root, fields, tables)?.map(|value| value != 0))
    }

    /// The value of the node at `at`.
    fn value<'a, 'v, L: Lookups + ?Sized>(
        &'a self,
        at: usize,
        fields: &'v Fields<'a>,
        tables: &'a L,
    ) -> Result<Option<Got<'a, 'v>>, L::Error> {
        let operand = at.checked_sub(1);
        Ok(Some(match present!(self.0.get(at)) {
            Node::Text(text) => Got::Lent(Field::Text(text)),
            Node::Field(slot) => match present!(fields.cell(usize::from(*slot))) {
                Held::Field(field) => Got::Lent(*field),
                Held::Text(text) => Got::Slot(text),
            },
            Node::Lookup(table) => {
                let key = present!(self.value(present!(operand), fields, tables)?);
                let index = present!(tables.index(*table));
                let entry = present!(index.find(&key.field()));
                Got::of(present!(tables.text(*table, entry)?))
            }
            Node::Key(table) => {
                let key = present!(self.value(present!(operand), fields, tables)?);
                let index = present!(tables.index(*table));
                Got::of(present!(index.folded(&key.field())))
            }
            Node::If(test, then) => {
                let chosen = if present!(self.int(*test, fields, tables)?) == 0 {
                    present!(operand)
                } else {
                    *then
                };
                present!(self.value(chosen, fields, tables)?)
            }
            Node::Else(left) => match self.value(*left, fields, tables)? {
                Some(value) => value,
                None => present!(self.value(present!(operand), fields, tables)?),
            },
            _ => Got::Lent(Field::Int(present!(self.int(at, fields, tables)?))),
        }))
    }

    /// The value of the node at `at` as an integer; `None` when it is absent or no integer an
    /// `i64` holds.
    fn int<'a, L: Lookups + ?Sized>(
        &'a self,
        at: usize,
        fields: &Fields<'a>,
        tables: &'a L,
    ) -> Result<Option<i64>, L::Error> {
        Ok(match present!(self.0.get(at)) {
            Node::Int(value) => Some(*value),
            Node::Field(slot) => fields.int(usize::from(*slot)),
            Node::Not => {
                let value = present!(self.int(present!(at.checked_sub(1)), fields, tables)?);
                Some(i64::from(value == 0))
            }
            Node::Binary(op, left) => {
                let right = present!(at.checked_sub(1));
                let held = self.int(*left, fields, tables)?;
                match (op, held) {
                    (Op::And, Some(0)) => return Ok(Some(0)),
                    (Op::Or, Some(held)) if held != 0 => return Ok(Some(1)),
                    _ => {}
                }
                let (Some(held), Some(given)) = (held, self.int(right, fields, tables)?) else {
                    return self.wide(at, fields, tables);
                };
                if op.orders() && !(self.counts(*left) || self.counts(right)) {
                    return self.wide(at, fields, tables);
                }
                match op {
                    Op::And | Op::Or => Some(i64::from(given != 0)),
                    Op::Equal => Some(i64::from(held == given)),
                    Op::Unequal => Some(i64::from(held != given)),
                    Op::Less => Some(i64::from(held < given)),
                    Op::LessEqual => Some(i64::from(held <= given)),
                    Op::Greater => Some(i64::from(held > given)),
                    Op::GreaterEqual => Some(i64::from(held >= given)),
                    Op::Add => held.checked_add(given),
                    Op::Subtract => held.checked_sub(given),
                    Op::Multiply => held.checked_mul(given),
                    Op::Divide => held.checked_div_euclid(given),
                    Op::Remainder => held.checked_rem_euclid(given),
                }
            }
            _ => return self.wide(at, fields, tables),
        })
    }

    /// Whether the node at `at` is an integer by its form. A comparison with such a side orders
    /// its sides as integers; two sides that may both be texts order as [`Field::compare`]
    /// orders them.
    fn counts(&self, at: usize) -> bool {
        !matches!(
            self.0.get(at),
            None | Some(
                Node::Text(_)
                    | Node::Field(_)
                    | Node::Lookup(_)
                    | Node::Key(_)
                    | Node::If(..)
                    | Node::Else(_)
            )
        )
    }

    /// [`Self::int`] of the forms and the operands it leaves: a number past an `i64`, two
    /// sides that may be texts, a table, a field's presence or scale, a negation.
    #[inline(never)]
    fn wide<'a, L: Lookups + ?Sized>(
        &'a self,
        at: usize,
        fields: &Fields<'a>,
        tables: &'a L,
    ) -> Result<Option<i64>, L::Error> {
        let operand = at.checked_sub(1);
        Ok(Some(match present!(self.0.get(at)) {
            Node::Present(slot) => i64::from(fields.get(usize::from(*slot)).is_some()),
            Node::Listed(table) => {
                let key = present!(self.value(present!(operand), fields, tables)?);
                let index = present!(tables.index(*table));
                i64::from(index.find(&key.field()).is_some())
            }
            Node::Scale(slot) => match present!(fields.get(usize::from(*slot))) {
                Field::Number(number) => present!(i64::try_from(number.fraction().len()).ok()),
                Field::Int(_) => 0,
                Field::Text(_) => return Ok(None),
            },
            Node::Negate => {
                let value = present!(self.int(present!(operand), fields, tables)?);
                present!(value.checked_neg())
            }
            Node::Binary(Op::Remainder, left) => {
                let divisor = present!(self.int(present!(operand), fields, tables)?);
                let held = present!(self.value(*left, fields, tables)?);
                present!(held.field().remainder(divisor))
            }
            Node::Binary(op, left) if op.orders() => {
                let held = present!(self.value(*left, fields, tables)?);
                let given = present!(self.value(present!(operand), fields, tables)?);
                let order = present!(held.field().compare(&given.field()));
                i64::from(match op {
                    Op::Equal => order.is_eq(),
                    Op::Unequal => order.is_ne(),
                    Op::Less => order.is_lt(),
                    Op::LessEqual => order.is_le(),
                    Op::Greater => order.is_gt(),
                    _ => order.is_ge(),
                })
            }
            // An operand of `and`, `or`, `not` or of arithmetic is absent or no integer.
            Node::Int(_) | Node::Field(_) | Node::Not | Node::Binary(..) => return Ok(None),
            Node::Text(_) | Node::Lookup(_) | Node::Key(_) | Node::If(..) | Node::Else(_) => {
                let value = present!(self.value(at, fields, tables)?);
                present!(value.field().int())
            }
        }))
    }
}

/// What a node gives: a field the text, the expression or a table in memory lends, the text a
/// field of the value holds, or a text a read of a table gave.
enum Got<'a, 'v> {
    Lent(Field<'a>),
    Slot(&'v str),
    Owned(Box<str>),
}

impl<'a> Got<'a, '_> {
    /// The text a table gave.
    fn of(text: Cow<'a, str>) -> Self {
        match text {
            Cow::Borrowed(text) => Self::Lent(Field::Text(text)),
            Cow::Owned(text) => Self::Owned(text.into()),
        }
    }

    /// It as a field.
    fn field(&self) -> Field<'_> {
        match self {
            Self::Lent(field) => *field,
            Self::Slot(text) => Field::Text(text),
            Self::Owned(text) => Field::Text(text),
        }
    }

    /// It as a value's field holds it.
    fn held(self) -> Held<'a> {
        match self {
            Self::Lent(field) => Held::Field(field),
            Self::Slot(text) => Held::Text(text.into()),
            Self::Owned(text) => Held::Text(text),
        }
    }
}

/// Refuses `nodes` that are no tree of at most [`DEPTH`] levels: each node takes as its
/// operands the trees that end just before it, the one that ends at the node before it last, and
/// names the place of each other's root; one tree remains, the last node its root.
///
/// # Errors
///
/// [`Undecoded::Order`] for a node whose operands are not those trees and for trees left over,
/// and [`Undecoded::Depth`] for a tree deeper than [`DEPTH`].
fn shaped(nodes: &[Node]) -> Result<(), Undecoded> {
    // Each tree not yet an operand: its root's place and its depth.
    let mut trees: Vec<(usize, usize)> = Vec::with_capacity(DEPTH);
    for (at, node) in nodes.iter().enumerate() {
        let operand = at.checked_sub(1);
        let below = match node {
            Node::Int(_) | Node::Text(_) | Node::Field(_) | Node::Present(_) | Node::Scale(_) => 0,
            Node::Lookup(_) | Node::Listed(_) | Node::Key(_) | Node::Not | Node::Negate => {
                taken(&mut trees, operand)?
            }
            Node::Binary(_, left) | Node::Else(left) => {
                let right = taken(&mut trees, operand)?;
                right.max(taken(&mut trees, Some(*left))?)
            }
            Node::If(test, then) => {
                let otherwise = taken(&mut trees, operand)?;
                let then = taken(&mut trees, Some(*then))?;
                otherwise.max(then).max(taken(&mut trees, Some(*test))?)
            }
        };
        let depth = below + 1;
        if depth > DEPTH {
            return Err(Undecoded::Depth);
        }
        trees.push((at, depth));
    }
    match trees.as_slice() {
        [_] => Ok(()),
        _ => Err(Undecoded::Order),
    }
}

/// The depth of the last of `trees`, taken off, whose root stands at `place`.
///
/// # Errors
///
/// [`Undecoded::Order`] for no tree, no place, and a last tree rooted elsewhere.
fn taken(trees: &mut Vec<(usize, usize)>, place: Option<usize>) -> Result<usize, Undecoded> {
    match (trees.pop(), place) {
        (Some((root, depth)), Some(place)) if root == place => Ok(depth),
        _ => Err(Undecoded::Order),
    }
}

/// A token of an expression's source.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Token<'t> {
    Int(i64),
    Name(&'t str),
    Text(&'t str),
    Symbol(&'static str),
}

/// The symbols, each before any it starts.
const SYMBOLS: [&str; 18] = [
    "!=", "<=", ">=", "=", "<", ">", "+", "-", "*", "/", "%", "(", ")", "[", "]", ",", "?", "@",
];

/// The tokens of `text`.
fn tokens(text: &str) -> Option<Vec<Token<'_>>> {
    let mut tokens = Vec::new();
    let mut rest = text.trim_start();
    while let Some(first) = rest.chars().next() {
        let run = |admitted: fn(char) -> bool| rest.find(|c| !admitted(c)).unwrap_or(rest.len());
        let (token, length) = if first.is_ascii_digit() {
            let length = run(|c| c.is_ascii_digit());
            (Token::Int(rest.get(..length)?.parse().ok()?), length)
        } else if first.is_ascii_lowercase() {
            let length = run(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.'));
            (Token::Name(rest.get(..length)?), length)
        } else if first == '\'' {
            let length = rest.get(1..)?.find('\'')?;
            (Token::Text(rest.get(1..=length)?), length + 2)
        } else {
            let symbol = SYMBOLS
                .into_iter()
                .find(|symbol| rest.starts_with(symbol))?;
            (Token::Symbol(symbol), symbol.len())
        };
        tokens.push(token);
        rest = rest.get(length..)?.trim_start();
    }
    Some(tokens)
}

/// A parse: the tokens, the next one, the nodes written so far, what gives each name its slot
/// or number, and the first name it does not give. Each rule gives the place of its node.
struct Parser<'t, 'n> {
    tokens: Vec<Token<'t>>,
    at: usize,
    /// How many rules that nest the parse is inside.
    nesting: usize,
    nodes: Vec<Node>,
    names: &'n dyn Fn(Named<'_>) -> Option<u16>,
    unknown: Option<&'t str>,
}

impl<'t> Parser<'t, '_> {
    fn peek(&self) -> Option<Token<'t>> {
        self.tokens.get(self.at).copied()
    }

    /// Takes the symbol or the keyword `word` when it is next.
    fn take(&mut self, word: &str) -> bool {
        let next = match self.peek() {
            Some(Token::Symbol(symbol)) => symbol == word,
            Some(Token::Name(name)) => name == word,
            _ => false,
        };
        self.at += usize::from(next);
        next
    }

    /// Writes `node` after its operands.
    fn push(&mut self, node: Node) -> usize {
        self.nodes.push(node);
        self.nodes.len() - 1
    }

    /// Takes the first of `ops` that is next.
    fn op(&mut self, ops: &[(&str, Op)]) -> Option<Op> {
        ops.iter()
            .find_map(|(word, op)| self.take(word).then_some(*op))
    }

    /// A left-associative run of `operand`s joined by `ops`.
    fn chain(
        &mut self,
        operand: fn(&mut Self) -> Option<usize>,
        ops: &[(&str, Op)],
    ) -> Option<usize> {
        let mut left = operand(self)?;
        while let Some(op) = self.op(ops) {
            let _: usize = operand(self)?;
            left = self.push(Node::Binary(op, left));
        }
        Some(left)
    }

    /// `rule` one level deeper; `None` past [`DEPTH`] levels, whose tree [`shaped`] refuses.
    fn nested(&mut self, rule: fn(&mut Self) -> Option<usize>) -> Option<usize> {
        if self.nesting >= DEPTH {
            return None;
        }
        self.nesting += 1;
        let parsed = rule(self);
        self.nesting -= 1;
        parsed
    }

    fn expr(&mut self) -> Option<usize> {
        self.nested(|parser| {
            let mut left = parser.either()?;
            while parser.take("else") {
                let _: usize = parser.either()?;
                left = parser.push(Node::Else(left));
            }
            Some(left)
        })
    }

    fn either(&mut self) -> Option<usize> {
        self.chain(Self::both, &[("or", Op::Or)])
    }

    fn both(&mut self) -> Option<usize> {
        self.chain(Self::negated, &[("and", Op::And)])
    }

    fn negated(&mut self) -> Option<usize> {
        if self.take("not") {
            let _: usize = self.nested(Self::negated)?;
            return Some(self.push(Node::Not));
        }
        let left = self.sum()?;
        if self.take("@") {
            let table = self.name()?;
            let table = self.known(Named::Table(table), table)?;
            return Some(self.push(Node::Listed(table)));
        }
        let ops = [
            ("=", Op::Equal),
            ("!=", Op::Unequal),
            ("<=", Op::LessEqual),
            ("<", Op::Less),
            (">=", Op::GreaterEqual),
            (">", Op::Greater),
        ];
        Some(match self.op(&ops) {
            Some(op) => {
                let _: usize = self.sum()?;
                self.push(Node::Binary(op, left))
            }
            None => left,
        })
    }

    fn sum(&mut self) -> Option<usize> {
        self.chain(Self::product, &[("+", Op::Add), ("-", Op::Subtract)])
    }

    fn product(&mut self) -> Option<usize> {
        let ops = [("*", Op::Multiply), ("/", Op::Divide), ("%", Op::Remainder)];
        self.chain(Self::signed, &ops)
    }

    fn signed(&mut self) -> Option<usize> {
        if self.take("-") {
            let _: usize = self.nested(Self::signed)?;
            return Some(self.push(Node::Negate));
        }
        self.atom()
    }

    /// Takes the name that is next.
    fn name(&mut self) -> Option<&'t str> {
        let Some(Token::Name(name)) = self.peek() else {
            return None;
        };
        self.at += 1;
        Some(name)
    }

    /// The slot or the number of `named`, written `name`; the first name without one is kept.
    fn known(&mut self, named: Named<'_>, name: &'t str) -> Option<u16> {
        let known = (self.names)(named);
        if known.is_none() && self.unknown.is_none() {
            self.unknown = Some(name);
        }
        known
    }

    /// An expression, then the symbol `end`.
    fn part(&mut self, end: &str) -> Option<usize> {
        let part = self.expr()?;
        self.take(end).then_some(part)
    }

    fn atom(&mut self) -> Option<usize> {
        if self.take("(") {
            return self.part(")");
        }
        if self.take("if") {
            if !self.take("(") {
                return None;
            }
            let (test, then) = (self.part(",")?, self.part(",")?);
            let _: usize = self.part(")")?;
            return Some(self.push(Node::If(test, then)));
        }
        if self.take("key") {
            let table = self.take("(").then(|| self.name())??;
            let table = self.known(Named::Table(table), table)?;
            if !self.take(",") {
                return None;
            }
            let _: usize = self.part(")")?;
            return Some(self.push(Node::Key(table)));
        }
        if self.take("scale") {
            let field = self.take("(").then(|| self.name())??;
            let slot = self.known(Named::Field(field), field)?;
            return self.take(")").then(|| self.push(Node::Scale(slot)));
        }
        let token = self.peek()?;
        self.at += 1;
        let node = match token {
            Token::Int(value) => Node::Int(value),
            Token::Text(text) => Node::Text(text.into()),
            Token::Name(name) if self.take("?") => {
                Node::Present(self.known(Named::Field(name), name)?)
            }
            Token::Name(name) if self.take("[") => {
                let table = self.known(Named::Table(name), name)?;
                let _: usize = self.part("]")?;
                Node::Lookup(table)
            }
            Token::Name(name) => Node::Field(self.known(Named::Field(name), name)?),
            Token::Symbol(_) => return None,
        };
        Some(self.push(node))
    }
}
