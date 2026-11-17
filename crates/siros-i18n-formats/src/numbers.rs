//! [`Numbers`]: MF2's number functions, configured by a module's `[number]` section.

use siros_i18n::{
    Direction, Field, FormatRule, Formatter, FunctionId, Refusal, Selection, Setting,
};
use siros_syntax::{Conditions, Digits, Fields, Number, Schemas};

use crate::digit::Numerals;
use crate::number::decimal::Fixed;
use crate::number::options::{self, Groups, Options, Part, Select, Shown};

/// `:number`.
const NUMBER: FunctionId = FunctionId(0);
/// `:integer`.
const INTEGER: FunctionId = FunctionId(1);

/// The plural categories a rule names; a number no rule takes is `other`.
const CATEGORIES: [&str; 5] = ["zero", "one", "two", "few", "many"];

/// The operands a plural rule reads (Unicode TR35 Part 3, "Operands"), of the number as
/// written: `i` its integer digits, `v` and `w` the count of its fraction digits, with and
/// without trailing zeros, `f` and `t` those digits, and `e` its exponent, which is 0.
const OPERANDS: [&str; 6] = ["i", "v", "w", "f", "t", "e"];

/// What the plural rules name beside the operands: no schema and no table.
static NONE: Schemas = Schemas::new();

/// A `[number]` section.
#[derive(Debug, Clone)]
struct Locale {
    direction: Direction,
    numerals: Numerals,
    decimal: Box<str>,
    minus: Box<str>,
    plus: Box<str>,
    /// The fewest digits the highest group of a grouped integer holds.
    grouping: u8,
    /// The group sizes and the separator; `None` for a locale that groups no digits.
    groups: Option<(Groups, Box<str>)>,
    cardinal: Option<Conditions>,
    ordinal: Option<Conditions>,
}

/// `1` to `9`.
fn size(text: &str) -> Option<u8> {
    text.parse().ok().filter(|size| (1..=9).contains(size))
}

/// The [`Formatter`] of `:number` and `:integer` (MF2 spec/functions/number.md), which write
/// and select on the number their operand is or writes. The crate's documentation gives the
/// `[number]` section it reads and the options a call takes.
#[derive(Debug, Clone, Default)]
pub struct Numbers {
    locale: Option<Locale>,
}

impl Numbers {
    /// The formatter, before its `[number]` section loads: it defines no function yet.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The number a call writes: `value` rounded by the function's options under the call's,
    /// with the part the call names.
    fn rounded<'a>(
        &'a self,
        function: FunctionId,
        value: Field<'_>,
        options: &[(&str, &str)],
    ) -> Result<Rounded<'a>, Refusal> {
        let locale = self.locale.as_ref().ok_or(Refusal::Operand)?;
        let number = match value {
            Field::Int(value) => Fixed::literal(Digits::of(value).as_str()),
            Field::Number(number) => Fixed::of(
                number.written().starts_with('-'),
                number.integer(),
                number.fraction(),
                0,
            ),
            Field::Text(text) => Fixed::literal(text),
        };
        let refused = |name: &str| Refusal::Option {
            option: name.to_owned(),
        };
        let mut given = Options::new();
        for &(name, text) in options {
            given.set(name, text).ok_or_else(|| refused(name))?;
        }
        let digits = given.digits(function == INTEGER).map_err(refused)?;
        let fixed = digits.round(number.ok_or(Refusal::Operand)?);
        Ok(Rounded {
            locale,
            part: given.part,
            shown: given.sign.shown(&fixed),
            grouping: given.grouping(locale.grouping),
            select: given.select.unwrap_or(Select::Plural),
            integer_keys: given.integer_keys(),
            fixed,
        })
    }
}

/// A number rounded by a call's options.
struct Rounded<'a> {
    locale: &'a Locale,
    part: Option<Part>,
    fixed: Fixed,
    shown: Shown,
    grouping: options::Grouping,
    select: Select,
    integer_keys: bool,
}

/// The category the `rules` give the number `plain` writes, a rounded number's plain text.
fn category<'a>(rules: &'a Conditions, plain: &str) -> Result<&'a str, Refusal> {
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
    Ok(rules.first(&NONE, &fields).unwrap_or("other"))
}

impl Formatter for Numbers {
    fn reads(&self, section: &str) -> bool {
        section == "number"
    }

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
        const KEYS: [&str; 9] = [
            "digits",
            "decimal",
            "minus",
            "plus",
            "grouping",
            "groups",
            "group",
            "plural.cardinal",
            "plural.ordinal",
        ];
        let mut texts = [None; 9];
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
        // Each line is a category other than `other`, once, and its condition.
        let rules = |rules: Option<&str>, key: &str| {
            let Some(rules) = rules else {
                return Ok(None);
            };
            let rules = NONE
                .conditions(section, &OPERANDS, rules)
                .map_err(|_| text(key))?;
            let mut seen = [false; CATEGORIES.len()];
            for name in rules.names() {
                let at = CATEGORIES.iter().position(|category| *category == name);
                match at.and_then(|at| seen.get_mut(at)) {
                    Some(seen) if !*seen => *seen = true,
                    Some(_) | None => return Err(text(key)),
                }
            }
            Ok(Some(rules))
        };
        self.locale = Some(Locale {
            direction,
            numerals: Numerals::parse(required(digits, "digits")?).ok_or_else(|| text("digits"))?,
            decimal: required(decimal, "decimal")?.into(),
            minus: required(minus, "minus")?.into(),
            plus: required(plus, "plus")?.into(),
            grouping: match grouping {
                None => 1,
                Some(grouping) => size(grouping).ok_or_else(|| text("grouping"))?,
            },
            groups,
            cardinal: rules(cardinal, "plural.cardinal")?,
            ordinal: rules(ordinal, "plural.ordinal")?,
        });
        Ok(())
    }

    fn function(&self, name: &str) -> Option<FunctionId> {
        match name {
            "number" if self.locale.is_some() => Some(NUMBER),
            "integer" if self.locale.is_some() => Some(INTEGER),
            _ => None,
        }
    }

    fn name(&self, function: FunctionId) -> &str {
        if function == INTEGER {
            "integer"
        } else {
            "number"
        }
    }

    fn option(&self, _: FunctionId, name: &str, text: Option<&str>) -> Result<(), Refusal> {
        let refused = || Refusal::Option {
            option: name.to_owned(),
        };
        let locale = self.locale.as_ref().ok_or_else(refused)?;
        let rules = |rules: &Option<Conditions>| rules.as_ref().map(drop).ok_or_else(refused);
        match (name, text) {
            // MF2 sets `select` by a literal alone.
            ("select", None) => Err(refused()),
            ("select", Some("plural")) => rules(&locale.cardinal),
            ("select", Some("ordinal")) => rules(&locale.ordinal),
            (name, None) if options::NAMES.contains(&name) => Ok(()),
            (_, None) => Err(refused()),
            (name, Some(text)) => Options::new().set(name, text).ok_or_else(refused),
        }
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

    fn format(
        &self,
        function: FunctionId,
        value: Field<'_>,
        options: &[(&str, &str)],
        out: &mut String,
    ) -> Result<siros_i18n::Direction, Refusal> {
        let rounded = self.rounded(function, value, options)?;
        let locale = rounded.locale;
        let writes = |part: Part| rounded.part.is_none_or(|only| only == part);
        if writes(Part::Sign) {
            match rounded.shown {
                Shown::None => {}
                Shown::Minus => out.push_str(&locale.minus),
                Shown::Plus => out.push_str(&locale.plus),
            }
        }
        if writes(Part::Integer) {
            let groups = locale
                .groups
                .as_ref()
                .map(|(groups, separator)| (*groups, &**separator));
            options::write_int(
                &rounded.fixed,
                locale.numerals,
                groups,
                rounded.grouping,
                out,
            );
        }
        if writes(Part::Fraction) {
            options::write_frac(&rounded.fixed, locale.numerals, &locale.decimal, out);
        }
        Ok(locale.direction)
    }

    fn select(
        &self,
        function: FunctionId,
        value: Field<'_>,
        options: &[(&str, &str)],
    ) -> Result<Selection<'_>, Refusal> {
        let rounded = self.rounded(function, value, options)?;
        let rules = match rounded.select {
            Select::Exact => None,
            Select::Plural => Some(rounded.locale.cardinal.as_ref().ok_or(Refusal::Selector)?),
            Select::Ordinal => Some(rounded.locale.ordinal.as_ref().ok_or(Refusal::Selector)?),
        };
        let plain = rounded.fixed.plain();
        let category = rules.map(|rules| category(rules, &plain)).transpose()?;
        let exact = options::serial(&rounded.fixed, &plain, rounded.integer_keys);
        Ok(Selection::new(exact.to_owned(), category))
    }
}
