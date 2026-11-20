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
//!
//! An expression's bytes are read where they lie: the count of its nodes and the length of its
//! literals (2 bytes each, little-endian), then each node in 5 bytes, then the literals. A node
//! is a tag and two little-endian `u16` words, so the evaluator reaches the node at a place
//! without reading the nodes before it. An integer literal is the offset of its 8 little-endian
//! bytes among the literals, a text the offset and the length of its UTF-8.

#[cfg(feature = "write")]
use crate::code::Writer;
use crate::code::{Reader, Undecoded};
use crate::number::Field;
use crate::schema::{Fields, Held};
use crate::table::Tables;

/// The deepest an expression nests: its operations on the longest path from its value to a
/// field, a table's operand or a literal, that leaf included.
#[cfg(feature = "write")]
pub(crate) const DEPTH: usize = 64;

/// The bytes of a node: its tag and two words.
const NODE: usize = 5;

/// A binary operator, its code its place in [`Op::ALL`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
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
    const fn code(self) -> u16 {
        self as u16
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
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Node<'b> {
    Int(i64),
    Text(&'b str),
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

#[cfg(feature = "write")]
impl Node<'_> {
    /// The slot of the field it reads.
    pub(crate) const fn slot(self) -> Option<u16> {
        match self {
            Self::Field(slot) | Self::Present(slot) | Self::Scale(slot) => Some(slot),
            _ => None,
        }
    }

    /// The number of the table it reads.
    pub(crate) const fn table(self) -> Option<u16> {
        match self {
            Self::Lookup(table) | Self::Listed(table) | Self::Key(table) => Some(table),
            _ => None,
        }
    }
}

/// An expression, read where its bytes lie: its nodes, each after its operands, the last one
/// its value, and the literals they name.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Expr<'b> {
    nodes: &'b [u8],
    literals: &'b [u8],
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

/// The word of `bytes` at `at`, little-endian.
fn word(bytes: &[u8], at: usize) -> Option<u16> {
    let &pair = bytes.get(at..)?.first_chunk::<2>()?;
    Some(u16::from_le_bytes(pair))
}

impl<'b> Expr<'b> {
    /// The expression whose bytes `input` holds next.
    ///
    /// # Errors
    ///
    /// [`Undecoded::End`] for bytes that end inside it.
    pub(crate) fn read(input: &mut Reader<'b>) -> Result<Self, Undecoded> {
        let head = input.raw(4)?;
        let (count, literals) = word(head, 0).zip(word(head, 2)).ok_or(Undecoded::End)?;
        Ok(Self {
            nodes: input.raw(usize::from(count) * NODE)?,
            literals: input.raw(usize::from(literals))?,
        })
    }

    /// The count of its nodes.
    pub(crate) const fn len(&self) -> usize {
        self.nodes.len() / NODE
    }

    /// The node at `at`.
    ///
    /// # Errors
    ///
    /// [`Undecoded::End`] past its nodes or for a literal past its literals,
    /// [`Undecoded::Tag`] for an unknown node or operator, [`Undecoded::Text`] for a text that
    /// is no UTF-8, and [`Undecoded::Order`] for an operand at or after the node.
    pub(crate) fn node(&self, at: usize) -> Result<Node<'b>, Undecoded> {
        let start = at.checked_mul(NODE).ok_or(Undecoded::End)?;
        let &[tag, ..] = self
            .nodes
            .get(start..)
            .and_then(<[u8]>::first_chunk::<NODE>)
            .ok_or(Undecoded::End)?;
        let (a, b) = word(self.nodes, start + 1)
            .zip(word(self.nodes, start + 3))
            .ok_or(Undecoded::End)?;
        let before = |place: u16| {
            let place = usize::from(place);
            if place < at {
                Ok(place)
            } else {
                Err(Undecoded::Order)
            }
        };
        let literal = |length: usize| {
            let from = usize::from(a);
            self.literals
                .get(from..from + length)
                .ok_or(Undecoded::End)
        };
        Ok(match tag {
            0 => {
                let &bytes = literal(8)?.first_chunk::<8>().ok_or(Undecoded::End)?;
                Node::Int(i64::from_le_bytes(bytes))
            }
            1 => Node::Text(
                std::str::from_utf8(literal(usize::from(b))?).map_err(|_| Undecoded::Text)?,
            ),
            2 => Node::Field(a),
            3 => Node::Present(a),
            4 => Node::Scale(a),
            5 => Node::Lookup(a),
            6 => Node::Listed(a),
            7 => Node::Key(a),
            8 => Node::Not,
            9 => Node::Negate,
            10 => {
                let op = Op::ALL.get(usize::from(a)).copied();
                Node::Binary(op.ok_or(Undecoded::Tag { tag })?, before(b)?)
            }
            11 => Node::If(before(a)?, before(b)?),
            12 => Node::Else(before(a)?),
            tag => return Err(Undecoded::Tag { tag }),
        })
    }

    /// Calls `visit` on each node, in order.
    ///
    /// # Errors
    ///
    /// As [`Expr::node`].
    #[cfg(feature = "write")]
    pub(crate) fn each(&self, mut visit: impl FnMut(Node<'b>)) -> Result<(), Undecoded> {
        for at in 0..self.len() {
            visit(self.node(at)?);
        }
        Ok(())
    }

    /// The place of its value, the last node.
    ///
    /// # Errors
    ///
    /// [`Undecoded::Value`] for no node.
    fn root(&self) -> Result<usize, Undecoded> {
        self.len().checked_sub(1).ok_or(Undecoded::Value)
    }

    /// Its value over `fields` and `tables`; `None` when it is absent.
    ///
    /// # Errors
    ///
    /// The rule of its encoding a node breaks, and [`Undecoded::Value`] for a slot past
    /// `fields` and [`Undecoded::Number`] for a table `tables` lacks.
    pub(crate) fn eval<'a>(
        &self,
        fields: &Fields<'a>,
        tables: &'a Tables,
    ) -> Result<Option<Held<'a>>, Undecoded>
    where
        'b: 'a,
    {
        let root = self.root()?;
        Ok(self.value(root, fields, tables)?.map(Got::held))
    }

    /// Whether its value is an integer other than 0; `None` when it is absent or no integer.
    ///
    /// # Errors
    ///
    /// As [`Expr::eval`].
    pub(crate) fn truth<'a>(
        &self,
        fields: &Fields<'a>,
        tables: &'a Tables,
    ) -> Result<Option<bool>, Undecoded>
    where
        'b: 'a,
    {
        let root = self.root()?;
        Ok(self.int(root, fields, tables)?.map(|value| value != 0))
    }

    /// The value of the node at `at`.
    fn value<'a, 'v>(
        &self,
        at: usize,
        fields: &'v Fields<'a>,
        tables: &'a Tables,
    ) -> Result<Option<Got<'a, 'v>>, Undecoded>
    where
        'b: 'a,
    {
        let operand = || at.checked_sub(1).ok_or(Undecoded::Order);
        Ok(Some(match self.node(at)? {
            Node::Text(text) => Got::Lent(Field::Text(text)),
            Node::Field(slot) => match present!(fields.slot(slot)?) {
                Held::Field(field) => Got::Lent(*field),
                Held::Text(text) => Got::Slot(text),
            },
            Node::Lookup(table) => {
                let key = present!(self.value(operand()?, fields, tables)?);
                let index = tables.index(table)?;
                let entry = present!(index.find(&key.field())?);
                Got::Lent(Field::Text(tables.text(table, entry)?))
            }
            Node::Key(table) => {
                let key = present!(self.value(operand()?, fields, tables)?);
                let index = tables.index(table)?;
                match present!(index.folded(&key.field())?) {
                    std::borrow::Cow::Borrowed(text) => Got::Lent(Field::Text(text)),
                    std::borrow::Cow::Owned(text) => Got::Owned(text.into()),
                }
            }
            Node::If(test, then) => {
                let chosen = if present!(self.int(test, fields, tables)?) == 0 {
                    operand()?
                } else {
                    then
                };
                present!(self.value(chosen, fields, tables)?)
            }
            Node::Else(left) => match self.value(left, fields, tables)? {
                Some(value) => value,
                None => present!(self.value(operand()?, fields, tables)?),
            },
            _ => Got::Lent(Field::Int(present!(self.int(at, fields, tables)?))),
        }))
    }

    /// The value of the node at `at` as an integer; `None` when it is absent or no integer an
    /// `i64` holds.
    fn int<'a>(
        &self,
        at: usize,
        fields: &Fields<'a>,
        tables: &'a Tables,
    ) -> Result<Option<i64>, Undecoded>
    where
        'b: 'a,
    {
        let operand = || at.checked_sub(1).ok_or(Undecoded::Order);
        Ok(match self.node(at)? {
            Node::Int(value) => Some(value),
            Node::Field(slot) => fields.int(slot)?,
            Node::Not => {
                let value = present!(self.int(operand()?, fields, tables)?);
                Some(i64::from(value == 0))
            }
            Node::Binary(op, left) => {
                let right = operand()?;
                let held = self.int(left, fields, tables)?;
                match (op, held) {
                    (Op::And, Some(0)) => return Ok(Some(0)),
                    (Op::Or, Some(held)) if held != 0 => return Ok(Some(1)),
                    _ => {}
                }
                let (Some(held), Some(given)) = (held, self.int(right, fields, tables)?) else {
                    return self.wide(at, fields, tables);
                };
                if op.orders() && !(self.counts(left)? || self.counts(right)?) {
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
    fn counts(&self, at: usize) -> Result<bool, Undecoded> {
        Ok(!matches!(
            self.node(at)?,
            Node::Text(_)
                | Node::Field(_)
                | Node::Lookup(_)
                | Node::Key(_)
                | Node::If(..)
                | Node::Else(_)
        ))
    }

    /// [`Self::int`] of the forms and the operands it leaves: a number past an `i64`, two
    /// sides that may be texts, a table, a field's presence or scale, a negation.
    #[inline(never)]
    fn wide<'a>(
        &self,
        at: usize,
        fields: &Fields<'a>,
        tables: &'a Tables,
    ) -> Result<Option<i64>, Undecoded>
    where
        'b: 'a,
    {
        let operand = || at.checked_sub(1).ok_or(Undecoded::Order);
        Ok(Some(match self.node(at)? {
            Node::Present(slot) => i64::from(fields.slot(slot)?.is_some()),
            Node::Listed(table) => {
                let key = present!(self.value(operand()?, fields, tables)?);
                i64::from(tables.index(table)?.find(&key.field())?.is_some())
            }
            Node::Scale(slot) => match present!(fields.slot(slot)?).field() {
                Field::Number(number) => present!(i64::try_from(number.fraction().len()).ok()),
                Field::Int(_) => 0,
                Field::Text(_) => return Ok(None),
            },
            Node::Negate => {
                let value = present!(self.int(operand()?, fields, tables)?);
                present!(value.checked_neg())
            }
            Node::Binary(Op::Remainder, left) => {
                let divisor = present!(self.int(operand()?, fields, tables)?);
                let held = present!(self.value(left, fields, tables)?);
                present!(held.field().remainder(divisor))
            }
            Node::Binary(op, left) if op.orders() => {
                let held = present!(self.value(left, fields, tables)?);
                let given = present!(self.value(operand()?, fields, tables)?);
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

/// What a node gives: a field the text, the expression or a table lends, the text a field of
/// the value holds, or a key a counted table writes.
enum Got<'a, 'v> {
    Lent(Field<'a>),
    Slot(&'v str),
    Owned(Box<str>),
}

impl<'a> Got<'a, '_> {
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

/// An expression a source writes, as its bytes: what the writer encodes, moves and checks.
#[cfg(feature = "write")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Tree(Box<[u8]>);

#[cfg(feature = "write")]
impl Tree {
    /// The expression of `nodes`, each after its operands; `None` for more nodes, a longer
    /// literal or literals longer in all than a word counts.
    pub(crate) fn of(nodes: &[Node<'_>]) -> Option<Self> {
        let count = u16::try_from(nodes.len()).ok()?;
        let mut words = Vec::with_capacity(nodes.len() * NODE);
        let mut literals: Vec<u8> = Vec::new();
        for node in nodes {
            let offset = u16::try_from(literals.len()).ok()?;
            let place = |place: usize| u16::try_from(place).ok();
            let (tag, a, b) = match *node {
                Node::Int(value) => {
                    literals.extend_from_slice(&value.to_le_bytes());
                    (0, offset, 0)
                }
                Node::Text(text) => {
                    literals.extend_from_slice(text.as_bytes());
                    (1, offset, u16::try_from(text.len()).ok()?)
                }
                Node::Field(slot) => (2, slot, 0),
                Node::Present(slot) => (3, slot, 0),
                Node::Scale(slot) => (4, slot, 0),
                Node::Lookup(table) => (5, table, 0),
                Node::Listed(table) => (6, table, 0),
                Node::Key(table) => (7, table, 0),
                Node::Not => (8, 0, 0),
                Node::Negate => (9, 0, 0),
                Node::Binary(op, left) => (10, op.code(), place(left)?),
                Node::If(test, then) => (11, place(test)?, place(then)?),
                Node::Else(left) => (12, place(left)?, 0),
            };
            words.push(tag);
            words.extend_from_slice(&a.to_le_bytes());
            words.extend_from_slice(&b.to_le_bytes());
        }
        let length = u16::try_from(literals.len()).ok()?;
        let mut bytes = Vec::with_capacity(4 + words.len() + literals.len());
        bytes.extend_from_slice(&count.to_le_bytes());
        bytes.extend_from_slice(&length.to_le_bytes());
        bytes.extend_from_slice(&words);
        bytes.extend_from_slice(&literals);
        Some(Self(bytes.into()))
    }

    /// The expression whose bytes `input` holds next, as they are.
    ///
    /// # Errors
    ///
    /// As [`Expr::read`].
    pub(crate) fn decode(input: &mut Reader<'_>) -> Result<Self, Undecoded> {
        let expr = Expr::read(input)?;
        let mut bytes = Vec::with_capacity(4 + expr.nodes.len() + expr.literals.len());
        let count = u16::try_from(expr.len()).map_err(|_| Undecoded::Value)?;
        let length = u16::try_from(expr.literals.len()).map_err(|_| Undecoded::Value)?;
        bytes.extend_from_slice(&count.to_le_bytes());
        bytes.extend_from_slice(&length.to_le_bytes());
        bytes.extend_from_slice(expr.nodes);
        bytes.extend_from_slice(expr.literals);
        Ok(Self(bytes.into()))
    }

    /// Writes its bytes.
    pub(crate) fn encode(&self, out: &mut Writer) {
        out.raw(&self.0);
    }

    /// It, read in place.
    pub(crate) fn expr(&self) -> Result<Expr<'_>, Undecoded> {
        let mut input = Reader::new(&self.0);
        let expr = Expr::read(&mut input)?;
        input.finish()?;
        Ok(expr)
    }

    /// Its nodes, in order.
    pub(crate) fn nodes(&self) -> Result<Vec<Node<'_>>, Undecoded> {
        let expr = self.expr()?;
        let mut nodes = Vec::with_capacity(expr.len());
        expr.each(|node| nodes.push(node))?;
        Ok(nodes)
    }

    /// Checks the shape a source gives an expression.
    ///
    /// # Errors
    ///
    /// [`Undecoded::Value`] for no node; [`Undecoded::Order`] for nodes that are no tree: a node
    /// whose operands are not the trees just before it, in its order, and nodes left over after
    /// the last; and [`Undecoded::Depth`] for a tree deeper than [`DEPTH`]; and the rule of its
    /// encoding a node breaks.
    pub(crate) fn check(&self) -> Result<(), Undecoded> {
        let nodes = self.nodes()?;
        if nodes.is_empty() {
            return Err(Undecoded::Value);
        }
        shaped(&nodes)
    }

    /// Calls `visit` on the number of each table it reads.
    pub(crate) fn tables(&self, visit: &mut dyn FnMut(u16)) -> Result<(), Undecoded> {
        self.expr()?.each(|node| node.table().into_iter().for_each(&mut *visit))
    }

    /// Calls `visit` on the slot of each field it reads.
    pub(crate) fn slots(&self, visit: &mut dyn FnMut(u16)) -> Result<(), Undecoded> {
        self.expr()?.each(|node| node.slot().into_iter().for_each(&mut *visit))
    }

    /// The expression with each field's slot through `to`; `None` for a slot `to` does not
    /// move.
    pub(crate) fn moved(&self, to: &dyn Fn(u16) -> Option<u16>) -> Option<Self> {
        let mut moved = self.nodes().ok()?;
        for node in &mut moved {
            *node = match *node {
                Node::Field(slot) => Node::Field(to(slot)?),
                Node::Present(slot) => Node::Present(to(slot)?),
                Node::Scale(slot) => Node::Scale(to(slot)?),
                other => other,
            };
        }
        Self::of(&moved)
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
                Self::of(&parser.nodes).ok_or(Fault::Syntax)
            }
            _ => Err(Fault::Syntax),
        }
    }
}

/// A name an expression's source writes.
#[cfg(feature = "write")]
#[derive(Debug, Clone, Copy)]
pub(crate) enum Named<'t> {
    Field(&'t str),
    Table(&'t str),
}

/// Why a text is no expression: it leaves the grammar, or it names a field or a table that is
/// not defined.
#[cfg(feature = "write")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Fault<'t> {
    Syntax,
    Unknown(&'t str),
}

/// Refuses `nodes` that are no tree of at most [`DEPTH`] levels: each node takes as its
/// operands the trees that end just before it, the one that ends at the node before it last, and
/// names the place of each other's root; one tree remains, the last node its root.
///
/// # Errors
///
/// [`Undecoded::Order`] for a node whose operands are not those trees and for trees left over,
/// and [`Undecoded::Depth`] for a tree deeper than [`DEPTH`].
#[cfg(feature = "write")]
fn shaped(nodes: &[Node<'_>]) -> Result<(), Undecoded> {
    // Each tree not yet an operand: its root's place and its depth.
    let mut trees: Vec<(usize, usize)> = Vec::with_capacity(DEPTH);
    for (at, node) in nodes.iter().enumerate() {
        let operand = at.checked_sub(1);
        let below = match *node {
            Node::Int(_) | Node::Text(_) | Node::Field(_) | Node::Present(_) | Node::Scale(_) => 0,
            Node::Lookup(_) | Node::Listed(_) | Node::Key(_) | Node::Not | Node::Negate => {
                taken(&mut trees, operand)?
            }
            Node::Binary(_, left) | Node::Else(left) => {
                let right = taken(&mut trees, operand)?;
                right.max(taken(&mut trees, Some(left))?)
            }
            Node::If(test, then) => {
                let otherwise = taken(&mut trees, operand)?;
                let then = taken(&mut trees, Some(then))?;
                otherwise.max(then).max(taken(&mut trees, Some(test))?)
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
#[cfg(feature = "write")]
fn taken(trees: &mut Vec<(usize, usize)>, place: Option<usize>) -> Result<usize, Undecoded> {
    match (trees.pop(), place) {
        (Some((root, depth)), Some(place)) if root == place => Ok(depth),
        _ => Err(Undecoded::Order),
    }
}

/// A token of an expression's source.
#[cfg(feature = "write")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Token<'t> {
    Int(i64),
    Name(&'t str),
    Text(&'t str),
    Symbol(&'static str),
}

/// The symbols, each before any it starts.
#[cfg(feature = "write")]
const SYMBOLS: [&str; 18] = [
    "!=", "<=", ">=", "=", "<", ">", "+", "-", "*", "/", "%", "(", ")", "[", "]", ",", "?", "@",
];

/// The tokens of `text`.
#[cfg(feature = "write")]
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
#[cfg(feature = "write")]
struct Parser<'t, 'n> {
    tokens: Vec<Token<'t>>,
    at: usize,
    /// How many rules that nest the parse is inside.
    nesting: usize,
    nodes: Vec<Node<'t>>,
    names: &'n dyn Fn(Named<'_>) -> Option<u16>,
    unknown: Option<&'t str>,
}

#[cfg(feature = "write")]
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
    fn push(&mut self, node: Node<'t>) -> usize {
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
            Token::Text(text) => Node::Text(text),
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
