//! [`Numbers`]: MF2's number functions, configured by a module's `[number]` section.

use siros_i18n::{
    CatalogError, Direction, Field, Formatter, FunctionId, Operand, OptionValue, Refusal, Refused,
    Resolved, Selection,
};
#[cfg(feature = "write")]
use siros_i18n::{FormatRule, Load, Setting};
#[cfg(feature = "write")]
use siros_syntax::Schemas;
#[cfg(feature = "write")]
use siros_syntax::code::Writer;
use siros_syntax::code::{Reader, Undecoded};
use siros_syntax::{Conditions, Digits, Fields, Number};

use crate::digit::Numerals;
use crate::number::decimal::Fixed;
use crate::number::options::{self, Fraction, Groups, Options, Part, Select, Shown};

/// The plural categories a rule names; a number no rule takes is `other`.
const CATEGORIES: [&str; 5] = ["zero", "one", "two", "few", "many"];

/// The operands a plural rule reads (Unicode TR35 Part 3, "Operands"), of the number as
/// written: `i` its integer digits, `v` and `w` the count of its fraction digits, with and
/// without trailing zeros, `f` and `t` those digits, and `e` its exponent, which is 0.
#[cfg(feature = "write")]
const OPERANDS: [&str; OPERAND_COUNT] = ["i", "v", "w", "f", "t", "e"];

/// The count of operands a plural rule reads.
#[cfg(feature = "write")]
const OPERAND_COUNT: usize = 6;

/// What the plural rules name beside the operands: no schema and no table.
#[cfg(feature = "write")]
static NONE: Schemas = Schemas::new();

/// A `[number]` section a load reads (feature `write`), which [`Locale::encode`] writes as the
/// bytes [`Section::read`] reads.
#[cfg(feature = "write")]
#[derive(Debug, Clone)]
struct Locale {
    direction: Direction,
    numerals: Numerals,
    decimal: Box<str>,
    minus: Box<str>,
    plus: Box<str>,
    /// The text before and after a percentage's digits.
    percent: (Box<str>, Box<str>),
    /// The fewest digits the highest group of a grouped integer holds.
    grouping: u8,
    /// The group sizes and the separator; `None` for a locale that groups no digits.
    groups: Option<(Groups, Box<str>)>,
    /// The bytes of the cardinal and ordinal rules, which [`Conditions::new`] reads.
    cardinal: Option<Box<[u8]>>,
    ordinal: Option<Box<[u8]>>,
}

/// A `[number]` section, read where its bytes lie: the settings [`Locale`] holds, each text and
/// each rule's bytes borrowed.
#[derive(Debug, Clone, Copy)]
struct Section<'s> {
    direction: Direction,
    numerals: Numerals,
    decimal: &'s str,
    minus: &'s str,
    plus: &'s str,
    percent: (&'s str, &'s str),
    grouping: u8,
    groups: Option<(Groups, &'s str)>,
    cardinal: Option<&'s [u8]>,
    ordinal: Option<&'s [u8]>,
}

/// `1` to `9`.
#[cfg(feature = "write")]
fn size(text: &str) -> Option<u8> {
    text.parse().ok().filter(|size| (1..=9).contains(size))
}

/// The [`Formatter`] of `:number`, `:integer`, `:offset` and `:percent` (MF2
/// spec/functions/number.md), which write and select on the number their operand is or writes.
/// The crate's documentation gives the `[number]` section it reads and the options a call takes.
#[derive(Debug, Clone, Default)]
pub struct Numbers {
    /// The bytes of its `[number]` section, which [`Section::read`] reads.
    locale: Option<Box<[u8]>>,
}

/// A number function.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Function {
    Number,
    Integer,
    Offset,
    Percent,
}

/// The functions and their names, by [`FunctionId`].
const FUNCTIONS: [(Function, &str); 4] = [
    (Function::Number, "number"),
    (Function::Integer, "integer"),
    (Function::Offset, "offset"),
    (Function::Percent, "percent"),
];

impl Function {
    /// The function of `id`.
    fn of(id: FunctionId) -> Result<Self, Refusal> {
        let at = usize::try_from(id.0).map_err(|_| Refusal::Operand)?;
        FUNCTIONS
            .get(at)
            .map(|(function, _)| *function)
            .ok_or(Refusal::Operand)
    }

    /// The options a call takes.
    const fn takes(self) -> &'static [&'static str] {
        match self {
            Self::Number => &options::NUMBER,
            Self::Integer => &options::INTEGER,
            Self::Offset => &options::OFFSET,
            Self::Percent => &options::PERCENT,
        }
    }

    /// Whether it keeps the option `name` of its operand's value: a numeric option other than
    /// those it discards. `siros:part` writes a part of one call's text, which no value carries.
    fn keeps(self, name: &str) -> bool {
        let discards = match self {
            Self::Integer => options::INTEGER_DISCARDS.contains(&name),
            Self::Percent => options::PERCENT_DISCARDS.contains(&name),
            Self::Number | Self::Offset => false,
        };
        options::NUMBER.contains(&name) && name != options::PART && !discards
    }

    /// Its default maximum of fraction digits.
    const fn default_max(self) -> Fraction {
        match self {
            Self::Number | Self::Offset => Fraction::Given,
            Self::Integer | Self::Percent => Fraction::Digits(0),
        }
    }
}

/// A call's operand read: its number, the options the call applies, and whether its operand's
/// value sets `select`.
struct Read<'o> {
    number: Fixed,
    options: Vec<(&'o str, &'o str)>,
    selects: bool,
}

/// A number rounded by a call's options.
struct Rounded<'a> {
    locale: Section<'a>,
    part: Option<Part>,
    fixed: Fixed,
    shown: Shown,
    grouping: options::Grouping,
    select: Select,
    integer_keys: bool,
}

/// The option `name`'s refusal.
fn refused(name: &str) -> Refusal {
    Refusal::Option {
        option: name.to_owned(),
    }
}

/// The number `operand` is or writes, and the options its call applies: those of the operand's
/// value `function` keeps, then the call's own `own`, which take priority. `:offset`'s own
/// option applies its offset, and the call applies the value's options alone.
///
/// # Errors
///
/// [`Refusal::Operand`] for an operand that writes no number; [`Refusal::Option`] for a call of
/// `:offset` without exactly one option, or whose option is no digit size.
fn read<'o>(
    function: Function,
    operand: Operand<'o>,
    own: &[(&'o str, &'o str)],
) -> Result<Read<'o>, Refusal> {
    let number = match operand.value {
        Field::Int(value) => Fixed::literal(Digits::of(value).as_str()),
        Field::Number(number) => Fixed::of(
            number.written().starts_with('-'),
            number.integer(),
            number.fraction(),
            0,
        ),
        Field::Text(text) => Fixed::literal(text),
    };
    let mut number = number.ok_or(Refusal::Operand)?;
    let mut options: Vec<(&str, &str)> = Vec::with_capacity(operand.options.len() + own.len());
    let mut selects = false;
    for &(name, text) in operand.options {
        if !function.keeps(name) {
            continue;
        }
        selects |= name == "select";
        let mine = function != Function::Offset && own.iter().any(|(held, _)| *held == name);
        if !mine {
            options.push((name, text));
        }
    }
    if function == Function::Offset {
        // Exactly one of `add` and `subtract` (spec/functions/number.md "`:offset` Options").
        let [(name, text)] = own else {
            return Err(refused(own.first().map_or("add", |(name, _)| name)));
        };
        let size = i64::from(options::digit_size(text).ok_or_else(|| refused(name))?);
        let addend = match *name {
            "add" => size,
            "subtract" => -size,
            _ => return Err(refused(name)),
        };
        number = number.plus(addend).ok_or(Refusal::Operand)?;
    } else {
        options.extend_from_slice(own);
    }
    Ok(Read {
        number,
        options,
        selects,
    })
}

/// The call's options parsed.
///
/// # Errors
///
/// [`Refusal::Option`] for an option text the option does not take.
fn parsed(read: &Read<'_>) -> Result<Options, Refusal> {
    let mut given = Options::new();
    for &(name, text) in &read.options {
        given.set(name, text).ok_or_else(|| refused(name))?;
    }
    Ok(given)
}

impl Numbers {
    /// The formatter, before its `[number]` section loads: it defines no function yet.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The number a call writes: its operand's number, times 100 for `:percent`, rounded by
    /// the function's options under the options the call applies, with the part the call names.
    fn rounded(&self, function: Function, read: Read<'_>) -> Result<Rounded<'_>, Refused> {
        let locale = self.section()?.ok_or(Refusal::Operand)?;
        let given = parsed(&read)?;
        let digits = given.digits(function.default_max()).map_err(refused)?;
        let number = match function {
            Function::Percent => read.number.shifted(2).ok_or(Refusal::Operand)?,
            Function::Number | Function::Integer | Function::Offset => read.number,
        };
        let fixed = digits.round(number);
        let grouping = given.grouping(locale.grouping);
        let select = match function {
            Function::Percent => Select::Plural,
            Function::Number | Function::Integer | Function::Offset => {
                given.select.unwrap_or(Select::Plural)
            }
        };
        Ok(Rounded {
            locale,
            part: given.part,
            shown: given.sign.shown(&fixed),
            grouping,
            select,
            integer_keys: given.integer_keys(),
            fixed,
        })
    }

    /// Its `[number]` section, read where its bytes lie; `None` before one loads.
    ///
    /// # Errors
    ///
    /// [`CatalogError::Undecoded`] for bytes that break a rule of their encoding.
    fn section(&self) -> Result<Option<Section<'_>>, CatalogError> {
        self.locale
            .as_deref()
            .map(|bytes| {
                let mut input = Reader::new(bytes);
                let section = Section::read(&mut input)?;
                input.finish().map(|()| section)
            })
            .transpose()
            .map_err(state)
    }
}

/// The [`CatalogError`] of a formatter's state whose rules break `rule`.
const fn state(rule: Undecoded) -> CatalogError {
    CatalogError::Undecoded {
        part: siros_i18n::Part::Head,
        rule,
    }
}

/// The category the rules whose bytes are `rules` give the number `plain` writes, a rounded
/// number's plain text.
///
/// # Errors
///
/// [`Refusal::Operand`] for digits no field holds, and [`CatalogError::Undecoded`] for rules
/// that break a rule of their encoding.
fn category<'a>(rules: &'a [u8], plain: &str) -> Result<&'a str, Refused> {
    let rules = Conditions::new(rules).map_err(state)?;
    let magnitude = plain.strip_prefix('-').unwrap_or(plain);
    let (integer, fraction) = magnitude.split_once('.').unwrap_or((magnitude, ""));
    let significant = fraction.trim_end_matches('0');
    fn digits(digits: &str) -> Option<Field<'_>> {
        match digits {
            "" => Some(Field::Int(0)),
            digits => Number::parse(digits).map(Field::Number),
        }
    }
    let count = |digits: &str| i64::try_from(digits.len()).ok().map(Field::Int);
    let operands = [
        digits(integer),
        count(fraction),
        count(significant),
        digits(fraction),
        digits(significant),
        Some(Field::Int(0)),
    ];
    let mut fields = Fields::with_capacity(operands.len());
    for operand in operands {
        fields.push(Some(operand.ok_or(Refusal::Operand)?));
    }
    Ok(rules.first(&fields).map_err(state)?.unwrap_or("other"))
}

/// Checks the rules whose bytes are `rules` (feature `write`): their shape
/// ([`Conditions::check`]), read over the operands, each naming a category other than `other`,
/// once.
///
/// # Errors
///
/// The rule of [`Conditions::check`], and [`Undecoded::Value`] for rules over other fields, a
/// name outside the categories and a category named twice.
#[cfg(feature = "write")]
fn categorized(rules: &[u8]) -> Result<(), Undecoded> {
    Conditions::check(rules)?;
    let rules = Conditions::new(rules)?;
    if rules.known() != OPERAND_COUNT {
        return Err(Undecoded::Value);
    }
    let mut seen = [false; CATEGORIES.len()];
    for name in rules.names()? {
        let at = CATEGORIES.iter().position(|category| *category == name);
        match at.and_then(|at| seen.get_mut(at)) {
            Some(seen) if !*seen => *seen = true,
            Some(_) | None => return Err(Undecoded::Value),
        }
    }
    Ok(())
}

/// A direction's byte: `0` left to right, `1` right to left, `2` unknown.
#[cfg(feature = "write")]
const fn direction_code(direction: Direction) -> u8 {
    match direction {
        Direction::Ltr => 0,
        Direction::Rtl => 1,
        Direction::Unknown => 2,
    }
}

#[cfg(feature = "write")]
impl Locale {
    /// The section's settings as [`Section::read`] reads them: the direction, the ten numerals, the
    /// decimal separator, the minus and plus signs, the texts around a percentage's digits, the
    /// grouping minimum, the group sizes and separator, and the cardinal and ordinal rules.
    fn encode(&self) -> Box<[u8]> {
        let mut out = Writer::new();
        out.byte(direction_code(self.direction));
        let numerals: String = self.numerals.chars().iter().collect();
        out.str(&numerals);
        out.str(&self.decimal);
        out.str(&self.minus);
        out.str(&self.plus);
        out.str(&self.percent.0);
        out.str(&self.percent.1);
        out.byte(self.grouping);
        out.option(self.groups.as_ref(), |out, (groups, separator)| {
            out.byte(groups.primary);
            out.byte(groups.secondary);
            out.str(separator);
        });
        out.option(self.cardinal.as_ref(), |out, rules| out.bytes(rules));
        out.option(self.ordinal.as_ref(), |out, rules| out.bytes(rules));
        out.into_bytes().into()
    }
}

impl<'s> Section<'s> {
    /// The settings whose bytes `input` holds next, which [`Locale::encode`] wrote. The writer
    /// checks the rules' shape ([`categorized`]).
    ///
    /// # Errors
    ///
    /// [`Undecoded::Tag`] for a direction past `2`, and [`Undecoded::Value`] for numerals other
    /// than ten and a size outside `1` to `9`.
    fn read(input: &mut Reader<'s>) -> Result<Self, Undecoded> {
        let direction = match input.byte()? {
            0 => Direction::Ltr,
            1 => Direction::Rtl,
            2 => Direction::Unknown,
            tag => return Err(Undecoded::Tag { tag }),
        };
        let numerals = Numerals::parse(input.str()?).ok_or(Undecoded::Value)?;
        let sized = |input: &mut Reader<'_>| {
            let size = input.byte()?;
            (1..=9)
                .contains(&size)
                .then_some(size)
                .ok_or(Undecoded::Value)
        };
        Ok(Self {
            direction,
            numerals,
            decimal: input.str()?,
            minus: input.str()?,
            plus: input.str()?,
            percent: (input.str()?, input.str()?),
            grouping: sized(input)?,
            groups: input.option(|input| {
                let groups = Groups {
                    primary: sized(input)?,
                    secondary: sized(input)?,
                };
                Ok((groups, input.str()?))
            })?,
            cardinal: input.option(Reader::bytes)?,
            ordinal: input.option(Reader::bytes)?,
        })
    }
}

#[cfg(feature = "write")]
impl Load for Numbers {
    fn load(
        &mut self,
        section: &str,
        settings: &[Setting<'_>],
        direction: Direction,
    ) -> Result<(), FormatRule> {
        let repeated = |key: &str| FormatRule::Repeated { key: key.into() };
        let text = |key: &str| FormatRule::Text { key: key.into() };
        if self.locale.is_some() {
            return Err(repeated(section));
        }
        const KEYS: [&str; 10] = [
            "digits",
            "decimal",
            "minus",
            "plus",
            "percent",
            "grouping",
            "groups",
            "group",
            "plural.cardinal",
            "plural.ordinal",
        ];
        let mut texts = [None; 10];
        for setting in settings {
            let slot = KEYS
                .iter()
                .position(|key| **key == *setting.key)
                .and_then(|at| texts.get_mut(at))
                .ok_or_else(|| FormatRule::Undefined {
                    key: setting.key.to_string(),
                })?;
            if slot.replace(&*setting.text).is_some() {
                return Err(repeated(&setting.key));
            }
        }
        let [
            digits,
            decimal,
            minus,
            plus,
            percent,
            grouping,
            groups,
            group,
            cardinal,
            ordinal,
        ] = texts;
        fn required<'t>(text: Option<&'t str>, key: &str) -> Result<&'t str, FormatRule> {
            text.ok_or_else(|| FormatRule::Missing { key: key.into() })
        }
        let groups = match groups {
            None => None,
            Some(sizes) => {
                let (primary, secondary) = sizes.split_once(' ').unwrap_or((sizes, sizes));
                let sizes = size(primary).zip(size(secondary));
                let (primary, secondary) = sizes.ok_or_else(|| text("groups"))?;
                let groups = Groups { primary, secondary };
                Some((groups, required(group, "group")?.into()))
            }
        };
        let rules = |rules: Option<&str>, key: &str| {
            let Some(rules) = rules else {
                return Ok(None);
            };
            let rules = NONE
                .conditions(section, &OPERANDS, rules)
                .map_err(|_| text(key))?;
            categorized(&rules).map_err(|_| text(key))?;
            Ok(Some(rules.into_boxed_slice()))
        };
        let locale = Locale {
            direction,
            numerals: Numerals::parse(required(digits, "digits")?).ok_or_else(|| text("digits"))?,
            decimal: required(decimal, "decimal")?.into(),
            minus: required(minus, "minus")?.into(),
            plus: required(plus, "plus")?.into(),
            percent: required(percent, "percent")?
                .split_once("{0}")
                .filter(|(_, after)| !after.contains("{0}"))
                .map(|(before, after)| (before.into(), after.into()))
                .ok_or_else(|| text("percent"))?,
            grouping: match grouping {
                None => 1,
                Some(grouping) => size(grouping).ok_or_else(|| text("grouping"))?,
            },
            groups,
            cardinal: rules(cardinal, "plural.cardinal")?,
            ordinal: rules(ordinal, "plural.ordinal")?,
        };
        self.locale = Some(locale.encode());
        Ok(())
    }

    fn state(&self) -> Vec<u8> {
        let mut out = Writer::new();
        out.option(self.locale.as_deref(), |out, locale| out.raw(locale));
        out.into_bytes()
    }
}

impl Formatter for Numbers {
    fn reads(&self, section: &str) -> bool {
        section == "number"
    }

    fn restore(&mut self, state: &[u8]) -> Result<(), Undecoded> {
        let mut input = Reader::new(state);
        let locale = input.option(|input| input.span(Section::read))?;
        input.finish()?;
        #[cfg(feature = "write")]
        if let Some((section, _)) = locale {
            for rules in [section.cardinal, section.ordinal].into_iter().flatten() {
                categorized(rules)?;
            }
        }
        self.locale = locale.map(|(_, bytes)| bytes.into());
        Ok(())
    }

    fn function(&self, name: &str) -> Option<FunctionId> {
        self.locale.as_ref().map(drop)?;
        let at = FUNCTIONS.iter().position(|(_, held)| *held == name)?;
        u32::try_from(at).ok().map(FunctionId)
    }

    fn option(
        &self,
        function: FunctionId,
        name: &str,
        value: OptionValue<'_>,
    ) -> Result<(), Refused> {
        let function = Function::of(function)?;
        let locale = self.section()?.ok_or_else(|| refused(name))?;
        if !function.takes().contains(&name) {
            return Err(refused(name).into());
        }
        let rules = |rules: Option<&[u8]>| rules.map(drop).ok_or_else(|| refused(name));
        let checked = match (name, value) {
            // MF2 sets `select` by a literal alone (spec/functions/number.md "Number Selection").
            ("select", OptionValue::Variable(_)) => Err(refused(name)),
            ("select", OptionValue::Literal("plural")) => rules(locale.cardinal),
            ("select", OptionValue::Literal("ordinal")) => rules(locale.ordinal),
            (_, OptionValue::Variable(None)) => Ok(()),
            (
                "add" | "subtract",
                OptionValue::Literal(text) | OptionValue::Variable(Some(text)),
            ) => options::digit_size(text)
                .map(drop)
                .ok_or_else(|| refused(name)),
            (_, OptionValue::Literal(text) | OptionValue::Variable(Some(text))) => {
                Options::new().set(name, text).ok_or_else(|| refused(name))
            }
        };
        Ok(checked?)
    }

    fn literal(&self, _: FunctionId, text: &str) -> Result<(), Refusal> {
        Fixed::literal(text).map(drop).ok_or(Refusal::Operand)
    }

    fn key(&self, _: FunctionId, key: &str) -> Result<(), Refusal> {
        if key == "other" || CATEGORIES.contains(&key) || Fixed::literal(key).is_some() {
            Ok(())
        } else {
            Err(Refusal::Key {
                key: key.to_owned(),
            })
        }
    }

    fn selects(&self, _: FunctionId) -> bool {
        true
    }

    fn resolve(
        &self,
        id: FunctionId,
        operand: Operand<'_>,
        options: &[(&str, &str)],
    ) -> Result<Resolved, Refusal> {
        let function = Function::of(id)?;
        let read = read(function, operand, options)?;
        let given = parsed(&read)?;
        given
            .digits(function.default_max())
            .map(drop)
            .map_err(refused)?;
        // `:integer`'s value is its operand's integer value; `:percent`'s is its operand's,
        // which only its text and its selection multiply by 100.
        let value = match function {
            Function::Integer => given.integer(read.number.clone()),
            Function::Number | Function::Offset | Function::Percent => read.number.clone(),
        };
        let carried = read
            .options
            .iter()
            .filter(|(name, _)| *name != options::PART)
            .map(|(name, text)| ((*name).to_owned(), (*text).to_owned()))
            .collect();
        Ok(Resolved::new(value.plain(), carried))
    }

    fn format(
        &self,
        id: FunctionId,
        operand: Operand<'_>,
        options: &[(&str, &str)],
        out: &mut String,
    ) -> Result<Direction, Refused> {
        let function = Function::of(id)?;
        let mut read = read(function, operand, options)?;
        // `select` changes no text (spec/functions/number.md "Number Selection").
        read.options.retain(|(name, _)| *name != "select");
        let rounded = self.rounded(function, read)?;
        let locale = rounded.locale;
        let writes = |part: Part| rounded.part.is_none_or(|only| only == part);
        let (before, after) = match function {
            Function::Percent if rounded.part.is_none() => locale.percent,
            Function::Percent | Function::Number | Function::Integer | Function::Offset => ("", ""),
        };
        if writes(Part::Sign) {
            match rounded.shown {
                Shown::None => {}
                Shown::Minus => out.push_str(locale.minus),
                Shown::Plus => out.push_str(locale.plus),
            }
        }
        out.push_str(before);
        if writes(Part::Integer) {
            options::write_int(
                &rounded.fixed,
                locale.numerals,
                locale.groups,
                rounded.grouping,
                out,
            );
        }
        if writes(Part::Fraction) {
            options::write_frac(&rounded.fixed, locale.numerals, locale.decimal, out);
        }
        out.push_str(after);
        Ok(locale.direction)
    }

    fn select(
        &self,
        id: FunctionId,
        operand: Operand<'_>,
        options: &[(&str, &str)],
    ) -> Result<Selection<'_>, Refused> {
        let function = Function::of(id)?;
        let read = read(function, operand, options)?;
        // A value that sets `select` selects nothing (spec/functions/number.md "Number
        // Selection").
        if read.selects {
            return Err(refused("select").into());
        }
        let rounded = self.rounded(function, read)?;
        let rules = match rounded.select {
            Select::Exact => None,
            Select::Plural => Some(rounded.locale.cardinal.ok_or(Refusal::Selector)?),
            Select::Ordinal => Some(rounded.locale.ordinal.ok_or(Refusal::Selector)?),
        };
        let plain = rounded.fixed.plain();
        let category = rules.map(|rules| category(rules, &plain)).transpose()?;
        let exact = options::serial(&rounded.fixed, &plain, rounded.integer_keys);
        Ok(Selection::new(exact.to_owned(), category))
    }
}
