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

#[cfg(feature = "write")]
use crate::code::Writer;
use crate::code::{Reader, Undecoded};
use crate::number::Field;
use crate::schema::Fields;
use crate::table::Tables;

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

    /// Reads an expression [`Expr::encode`] wrote.
    ///
    /// # Errors
    ///
    /// [`Undecoded::Tag`] for an unknown node or operator, [`Undecoded::Order`] for a node that
    /// names a node at or after its own place, or that takes the node before it as its operand
    /// and stands first, and [`Undecoded::Value`] for no node.
    pub(crate) fn decode(input: &mut Reader<'_>) -> Result<Self, Undecoded> {
        let mut at = 0;
        let nodes = input.list(|input| {
            let before = |place: usize| {
                if place < at {
                    Ok(place)
                } else {
                    Err(Undecoded::Order)
                }
            };
            let operand = || {
                if at > 0 {
                    Ok(())
                } else {
                    Err(Undecoded::Order)
                }
            };
            let node = match input.byte()? {
                0 => Node::Int(input.i64()?),
                1 => Node::Text(input.boxed()?),
                2 => Node::Field(input.u16()?),
                3 => Node::Present(input.u16()?),
                4 => Node::Scale(input.u16()?),
                tag @ 5..=7 => {
                    operand()?;
                    let table = input.u16()?;
                    match tag {
                        5 => Node::Lookup(table),
                        6 => Node::Listed(table),
                        _ => Node::Key(table),
                    }
                }
                8 => {
                    operand()?;
                    Node::Not
                }
                9 => {
                    operand()?;
                    Node::Negate
                }
                10 => {
                    operand()?;
                    let code = input.byte()?;
                    let op = Op::ALL
                        .get(usize::from(code))
                        .copied()
                        .ok_or(Undecoded::Tag { tag: code })?;
                    Node::Binary(op, before(input.usize()?)?)
                }
                11 => {
                    operand()?;
                    let test = before(input.usize()?)?;
                    Node::If(test, before(input.usize()?)?)
                }
                12 => {
                    operand()?;
                    Node::Else(before(input.usize()?)?)
                }
                tag => return Err(Undecoded::Tag { tag }),
            };
            at += 1;
            Ok(node)
        })?;
        if nodes.is_empty() {
            return Err(Undecoded::Value);
        }
        Ok(Self(nodes.into()))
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
            names,
            unknown: None,
        };
        let parsed = parser.expr();
        match (parsed, parser.unknown) {
            (_, Some(name)) => Err(Fault::Unknown(name)),
            (Some(_), None) if parser.at == parser.tokens.len() => Ok(Self(parser.nodes.into())),
            _ => Err(Fault::Syntax),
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
    pub(crate) fn eval<'a>(&'a self, fields: &Fields<'a>, tables: &'a Tables) -> Option<Field<'a>> {
        self.value(self.0.len().checked_sub(1)?, fields, tables)
    }

    /// Whether its value is an integer other than 0; `None` when it is absent or no integer.
    pub(crate) fn truth<'a>(&'a self, fields: &Fields<'a>, tables: &'a Tables) -> Option<bool> {
        let value = self.int(self.0.len().checked_sub(1)?, fields, tables)?;
        Some(value != 0)
    }

    /// The value of the node at `at`.
    fn value<'a>(
        &'a self,
        at: usize,
        fields: &Fields<'a>,
        tables: &'a Tables,
    ) -> Option<Field<'a>> {
        let operand = at.checked_sub(1);
        Some(match self.0.get(at)? {
            Node::Text(text) => Field::Text(text),
            Node::Field(slot) => fields.get(usize::from(*slot))?,
            Node::Lookup(table) => {
                let key = self.value(operand?, fields, tables)?;
                Field::Text(tables.get(*table)?.lookup(&key)?)
            }
            Node::Key(table) => {
                let key = self.value(operand?, fields, tables)?;
                Field::Text(tables.get(*table)?.key_folded(&key)?)
            }
            Node::If(test, then) => {
                let chosen = if self.int(*test, fields, tables)? == 0 {
                    operand?
                } else {
                    *then
                };
                self.value(chosen, fields, tables)?
            }
            Node::Else(left) => match self.value(*left, fields, tables) {
                Some(value) => value,
                None => self.value(operand?, fields, tables)?,
            },
            _ => Field::Int(self.int(at, fields, tables)?),
        })
    }

    /// The value of the node at `at` as an integer; `None` when it is absent or no integer an
    /// `i64` holds.
    fn int<'a>(&'a self, at: usize, fields: &Fields<'a>, tables: &'a Tables) -> Option<i64> {
        match self.0.get(at)? {
            Node::Int(value) => Some(*value),
            Node::Field(slot) => fields.int(usize::from(*slot)),
            Node::Not => Some(i64::from(
                self.int(at.checked_sub(1)?, fields, tables)? == 0,
            )),
            Node::Binary(op, left) => {
                let right = at.checked_sub(1)?;
                let held = self.int(*left, fields, tables);
                match (op, held) {
                    (Op::And, Some(0)) => return Some(0),
                    (Op::Or, Some(held)) if held != 0 => return Some(1),
                    _ => {}
                }
                let (Some(held), Some(given)) = (held, self.int(right, fields, tables)) else {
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
            _ => self.wide(at, fields, tables),
        }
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
    fn wide<'a>(&'a self, at: usize, fields: &Fields<'a>, tables: &'a Tables) -> Option<i64> {
        let operand = at.checked_sub(1);
        Some(match self.0.get(at)? {
            Node::Present(slot) => i64::from(fields.get(usize::from(*slot)).is_some()),
            Node::Listed(table) => {
                let key = self.value(operand?, fields, tables)?;
                i64::from(tables.get(*table)?.lookup(&key).is_some())
            }
            Node::Scale(slot) => match fields.get(usize::from(*slot))? {
                Field::Number(number) => i64::try_from(number.fraction().len()).ok()?,
                Field::Int(_) => 0,
                Field::Text(_) => return None,
            },
            Node::Negate => self.int(operand?, fields, tables)?.checked_neg()?,
            Node::Binary(Op::Remainder, left) => {
                let divisor = self.int(operand?, fields, tables)?;
                self.value(*left, fields, tables)?.remainder(divisor)?
            }
            Node::Binary(op, left) if op.orders() => {
                let held = self.value(*left, fields, tables)?;
                let order = held.compare(&self.value(operand?, fields, tables)?)?;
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
            Node::Int(_) | Node::Field(_) | Node::Not | Node::Binary(..) => return None,
            Node::Text(_) | Node::Lookup(_) | Node::Key(_) | Node::If(..) | Node::Else(_) => {
                self.value(at, fields, tables)?.int()?
            }
        })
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

    fn expr(&mut self) -> Option<usize> {
        let mut left = self.either()?;
        while self.take("else") {
            let _: usize = self.either()?;
            left = self.push(Node::Else(left));
        }
        Some(left)
    }

    fn either(&mut self) -> Option<usize> {
        self.chain(Self::both, &[("or", Op::Or)])
    }

    fn both(&mut self) -> Option<usize> {
        self.chain(Self::negated, &[("and", Op::And)])
    }

    fn negated(&mut self) -> Option<usize> {
        if self.take("not") {
            let _: usize = self.negated()?;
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
            let _: usize = self.signed()?;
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
