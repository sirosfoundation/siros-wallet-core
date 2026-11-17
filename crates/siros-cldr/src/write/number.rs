//! The language's number symbols, decimal and percent patterns and plural rules, which the
//! `[number]` section writes, and CLDR's number patterns (TR35 Part 3, "Number Patterns"), which
//! the currency format writes.

use crate::cldr::{Cldr, CldrError, File};

use super::message::{Pattern, Piece, var};
use super::{CATEGORIES, Out, joined};

/// A plural rule: its category, and its condition over siros-i18n-formats' operands.
struct Rule {
    category: &'static str,
    condition: String,
}

/// A CLDR plural relation (TR35 Part 3, "Plural rules syntax") as a condition over the operands
/// `i v w f t e`: `n`, the absolute value, equals an integer where `t = 0` and `i` does; `c` is
/// `e`. `None` for a relation outside `operand [% modulus] (= | !=) values`.
fn relation(text: &str) -> Option<String> {
    let words: Vec<&str> = text.split(' ').collect();
    let (operand, modulus, sign, items) = match words.as_slice() {
        [operand, "%", modulus, sign, items] => (*operand, Some(*modulus), *sign, *items),
        [operand, sign, items] => (*operand, None, *sign, *items),
        _ => return None,
    };
    let digits = |text: &str| !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit());
    if !["n", "i", "v", "w", "f", "t", "c", "e"].contains(&operand)
        || !modulus.is_none_or(digits)
        || !["=", "!="].contains(&sign)
    {
        return None;
    }
    let whole = operand == "n";
    let operand = match operand {
        "n" => "i",
        "c" => "e",
        other => other,
    };
    let left = match modulus {
        Some(modulus) => format!("{operand} % {modulus}"),
        None => operand.to_owned(),
    };
    let mut parts = Vec::new();
    for item in items.split(',') {
        parts.push(match item.split_once("..") {
            Some((low, high)) if digits(low) && digits(high) => {
                (format!("{left} >= {low} and {left} <= {high}"), true)
            }
            None if digits(item) => (format!("{left} = {item}"), false),
            _ => return None,
        });
    }
    let (mut positive, mut joined) = match parts.as_slice() {
        [(part, joined)] => (part.clone(), *joined),
        _ => {
            let alternatives: Vec<String> = parts
                .iter()
                .map(|(part, joined)| {
                    if *joined {
                        format!("({part})")
                    } else {
                        part.clone()
                    }
                })
                .collect();
            (format!("({})", alternatives.join(" or ")), false)
        }
    };
    if whole {
        positive = format!("t = 0 and {positive}");
        joined = true;
    }
    Some(match sign {
        "=" => positive,
        _ if !joined && parts.len() == 1 => format!("{left} != {items}"),
        _ => format!("not ({positive})"),
    })
}

/// A CLDR plural condition, its `or` of `and`s, as a condition of the expression language.
fn condition(text: &str) -> Option<String> {
    let mut alternatives = Vec::new();
    for alternative in text.split(" or ") {
        let relations: Option<Vec<String>> = alternative.split(" and ").map(relation).collect();
        alternatives.push(relations?.join(" and "));
    }
    Some(alternatives.join(" or "))
}

/// A plural rule set's rules other than `other`, in TR35's category order, samples dropped. A
/// language's set names the categories it uses.
fn rules(file: &File, at: &[&str]) -> Result<Vec<Rule>, CldrError> {
    let mut rules = Vec::new();
    for category in CATEGORIES
        .into_iter()
        .filter(|category| *category != "other")
    {
        let key = format!("pluralRule-count-{category}");
        let rule_at = joined(at, &[key.as_str()]);
        let Some(text) = file.optional_text(&rule_at)? else {
            continue;
        };
        let cldr = text
            .split_once('@')
            .map_or(text, |(condition, _samples)| condition)
            .trim();
        let condition = condition(cldr).ok_or_else(|| file.form(&rule_at, text))?;
        rules.push(Rule {
            category,
            condition,
        });
    }
    Ok(rules)
}

/// The plus and minus signs of a number.
pub(super) struct Signs {
    pub(super) plus: String,
    pub(super) minus: String,
}

/// The language's number symbols, decimal and percent patterns and plural rules.
pub(super) struct Numbers {
    pub(super) language: String,
    pub(super) system: String,
    pub(super) file: File,
    pub(super) decimal: NumberPattern,
    /// The percent pattern's prefix and suffix, the percent sign written.
    percent: (String, String),
    digits: String,
    cardinal: Vec<Rule>,
    ordinal: Vec<Rule>,
}

impl Numbers {
    pub(super) fn read(cldr: &Cldr) -> Result<Self, CldrError> {
        let language = cldr.language.clone();
        let file = cldr.main("cldr-numbers-full", "numbers.json")?;
        let system = file
            .text(&["main", &language, "numbers", "defaultNumberingSystem"])?
            .to_owned();
        let systems = cldr.file("cldr-core/supplemental/numberingSystems.json")?;
        let digits_at = ["supplemental", "numberingSystems", &system, "_digits"];
        let digits = systems.text(&digits_at)?;
        if digits.chars().count() != 10 {
            return Err(systems.form(&digits_at, digits));
        }
        let key = format!("decimalFormats-numberSystem-{system}");
        let decimal_at = ["main", &language, "numbers", &key, "standard"];
        let text = file.text(&decimal_at)?;
        // `:number` writes the sign before the digits, and 0 to 3 fraction digits by default.
        let decimal = NumberPattern::parse(text)
            .filter(|decimal| decimal.plain() && decimal.fraction == (0, 3))
            .ok_or_else(|| file.form(&decimal_at, text))?;
        // `:percent` writes the sign before the pattern, groups as `:number` does, and writes no
        // fraction digit by default (spec/functions/number.md "`:percent`").
        let key = format!("percentFormats-numberSystem-{system}");
        let percent_at = ["main", &language, "numbers", &key, "standard"];
        let text = file.text(&percent_at)?;
        let symbols = format!("symbols-numberSystem-{system}");
        let sign_at = ["main", &language, "numbers", &symbols, "percentSign"];
        let sign = file.text(&sign_at)?;
        let percent = percent_signed(text, sign)
            .as_deref()
            .and_then(NumberPattern::parse)
            .filter(|percent| percent.groups == decimal.groups && percent.fraction == (0, 0))
            .and_then(|percent| percent.texts())
            .ok_or_else(|| file.form(&percent_at, text))?;
        let plurals = cldr.file("cldr-core/supplemental/plurals.json")?;
        let ordinals = cldr.file("cldr-core/supplemental/ordinals.json")?;
        let cardinal = rules(
            &plurals,
            &["supplemental", "plurals-type-cardinal", &language],
        )?;
        let ordinal = rules(
            &ordinals,
            &["supplemental", "plurals-type-ordinal", &language],
        )?;
        Ok(Self {
            language,
            system,
            digits: digits.to_owned(),
            file,
            decimal,
            percent,
            cardinal,
            ordinal,
        })
    }

    pub(super) fn numbers<'a>(&'a self, key: &'a str) -> [&'a str; 4] {
        ["main", &self.language, "numbers", key]
    }

    pub(super) fn symbol(&self, name: &str) -> Result<&str, CldrError> {
        let key = format!("symbols-numberSystem-{}", self.system);
        let [a, b, c, d] = self.numbers(&key);
        self.file.text(&[a, b, c, d, name])
    }

    pub(super) fn signs(&self) -> Result<Signs, CldrError> {
        Ok(Signs {
            plus: self.symbol("plusSign")?.to_owned(),
            minus: self.symbol("minusSign")?.to_owned(),
        })
    }

    /// The categories of the cardinal rules, `other` aside.
    pub(super) fn categories(&self) -> Vec<&'static str> {
        self.cardinal.iter().map(|rule| rule.category).collect()
    }

    /// The `[number]` section's settings.
    pub(super) fn section(&self, out: &mut Out) -> Result<(), CldrError> {
        out.setting("digits", &self.digits)?;
        out.setting("decimal", self.symbol("decimal")?)?;
        if self.decimal.groups.is_some() {
            out.setting("group", self.symbol("group")?)?;
        }
        out.setting("minus", self.symbol("minusSign")?)?;
        out.setting("plus", self.symbol("plusSign")?)?;
        // The percent pattern's prefix, `{0}` for the number, and its suffix.
        let (prefix, suffix) = &self.percent;
        out.setting("percent", &format!("{prefix}{{0}}{suffix}"))?;
        let grouping = self.file.text(&self.numbers("minimumGroupingDigits"))?;
        out.setting("grouping", grouping)?;
        match self.decimal.groups {
            Some((primary, secondary)) if primary == secondary => {
                out.setting("groups", &primary.to_string())?;
            }
            Some((primary, secondary)) => {
                out.setting("groups", &format!("{primary} {secondary}"))?;
            }
            None => {}
        }
        let lines = |rules: &[Rule]| -> Vec<String> {
            rules
                .iter()
                .map(|rule| format!("{}: {}", rule.category, rule.condition))
                .collect()
        };
        out.lines("plural.cardinal", &lines(&self.cardinal))?;
        out.lines("plural.ordinal", &lines(&self.ordinal))
    }
}

/// A part of a number pattern's prefix or suffix.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Affix {
    Text(String),
    Minus,
    Plus,
    Currency,
}

/// A subpattern's prefix and suffix.
type Affixes = (Vec<Affix>, Vec<Affix>);

/// A CLDR number pattern: its positive affixes, its explicit negative affixes, its integer
/// grouping sizes, nearest the separator first, and its fewest and most fraction digits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct NumberPattern {
    positive: Affixes,
    negative: Option<Affixes>,
    pub(super) groups: Option<(usize, usize)>,
    fraction: (usize, usize),
}

/// The pieces of `text` between unquoted `separator`s.
fn split_unquoted(text: &str, separator: char) -> impl Iterator<Item = &str> {
    let mut quoted = false;
    text.split(move |c| {
        if c == '\'' {
            quoted = !quoted;
        }
        c == separator && !quoted
    })
}

/// A subpattern's prefix, its number part, and its suffix: the number part is the one run of
/// unquoted `#`, `0`, `,` and `.`.
fn parts(text: &str) -> Option<(Vec<Affix>, String, Vec<Affix>)> {
    let mut quoted = false;
    let mut place = 0;
    let (mut prefix, mut number, mut suffix) = (String::new(), String::new(), String::new());
    for c in text.chars() {
        if c == '\'' {
            quoted = !quoted;
        } else if !quoted && matches!(c, '@' | 'E' | '*') {
            return None;
        }
        let numeric = !quoted && matches!(c, '#' | '0' | ',' | '.');
        place = match (place, numeric) {
            (0 | 1, true) => 1,
            (0, false) => 0,
            (1 | 2, false) => 2,
            _ => return None,
        };
        match place {
            0 => prefix.push(c),
            1 => number.push(c),
            _ => suffix.push(c),
        }
    }
    if place == 0 {
        return None;
    }
    Some((affixes(&prefix)?, number, affixes(&suffix)?))
}

/// The parts of a prefix or suffix: quoted text literal, `''` an apostrophe.
fn affixes(text: &str) -> Option<Vec<Affix>> {
    let mut parts = Vec::new();
    let mut literal = String::new();
    let mut chars = text.chars().peekable();
    let mut quoted = false;
    while let Some(c) = chars.next() {
        let special = match c {
            '\'' => {
                if chars.next_if_eq(&'\'').is_some() {
                    literal.push('\'');
                } else {
                    quoted = !quoted;
                }
                continue;
            }
            _ if quoted => None,
            '-' => Some(Affix::Minus),
            '+' => Some(Affix::Plus),
            '¤' => Some(Affix::Currency),
            '%' | '‰' => return None,
            _ => None,
        };
        match special {
            Some(part) => {
                if !literal.is_empty() {
                    parts.push(Affix::Text(std::mem::take(&mut literal)));
                }
                parts.push(part);
            }
            None => literal.push(c),
        }
    }
    if quoted {
        return None;
    }
    if !literal.is_empty() {
        parts.push(Affix::Text(literal));
    }
    Some(parts)
}

/// `pattern` with each unquoted `%` written as the quoted text `sign`; `None` for a pattern that
/// holds a per-mille sign.
fn percent_signed(pattern: &str, sign: &str) -> Option<String> {
    let quoted_sign = format!("'{}'", sign.replace('\'', "''"));
    let mut quoted = false;
    let mut out = String::new();
    for c in pattern.chars() {
        match c {
            '\'' => {
                quoted = !quoted;
                out.push(c);
            }
            '%' if !quoted => out.push_str(&quoted_sign),
            '‰' if !quoted => return None,
            _ => out.push(c),
        }
    }
    Some(out)
}

/// The integer part's group sizes: `None` without a separator, else the size nearest the
/// decimal separator and the one before it.
fn groups(integer: &str) -> Option<Option<(usize, usize)>> {
    let sizes: Vec<usize> = integer.split(',').map(str::len).collect();
    match sizes.as_slice() {
        [_] => Some(None),
        [.., second, last] if sizes.len() > 2 => Some(Some((*last, *second))),
        [_, last] => Some(Some((*last, *last))),
        _ => None,
    }
}

impl NumberPattern {
    /// The pattern; `None` for a form outside those `:number` writes: one integer digit at
    /// least, fraction digits that are required ones then optional ones.
    pub(super) fn parse(text: &str) -> Option<Self> {
        let mut subpatterns = split_unquoted(text, ';');
        let positive = subpatterns.next()?;
        let negative = subpatterns.next();
        if subpatterns.next().is_some() {
            return None;
        }
        let (prefix, body, suffix) = parts(positive)?;
        let (integer, fraction) = body.split_once('.').unwrap_or((body.as_str(), ""));
        let digits: String = integer.chars().filter(|c| *c != ',').collect();
        let optional = fraction.trim_start_matches('0');
        if digits.trim_start_matches('#') != "0"
            || integer.split(',').skip(1).any(str::is_empty)
            || fraction.contains([',', '.'])
            || optional.contains('0')
        {
            return None;
        }
        let negative = match negative {
            Some(negative) => {
                let (prefix, _, suffix) = parts(negative)?;
                Some((prefix, suffix))
            }
            None => None,
        };
        Some(Self {
            positive: (prefix, suffix),
            negative,
            groups: groups(integer)?,
            fraction: (fraction.len() - optional.len(), fraction.len()),
        })
    }

    /// Whether the pattern is the number alone, its sign before it.
    fn plain(&self) -> bool {
        self.negative.is_none() && self.positive == (Vec::new(), Vec::new())
    }

    /// The prefix and the suffix of a pattern without an explicit negative subpattern whose
    /// affixes are text alone.
    fn texts(&self) -> Option<(String, String)> {
        if self.negative.is_some() {
            return None;
        }
        let text = |parts: &[Affix]| {
            parts
                .iter()
                .map(|part| match part {
                    Affix::Text(text) => Some(text.as_str()),
                    Affix::Minus | Affix::Plus | Affix::Currency => None,
                })
                .collect::<Option<String>>()
        };
        let (prefix, suffix) = &self.positive;
        Some((text(prefix)?, text(suffix)?))
    }

    /// Whether the positive pattern's currency stands before the number and after it.
    pub(super) fn adjacent(&self) -> (bool, bool) {
        let (prefix, suffix) = &self.positive;
        (
            prefix.last() == Some(&Affix::Currency),
            suffix.first() == Some(&Affix::Currency),
        )
    }

    /// The pattern of a negative number, or of another, with `currency` for `¤`: the explicit
    /// negative subpattern, its `-` the sign; else the positive subpattern, the sign before it.
    /// The sign, the integer and the fraction in a row are the number.
    pub(super) fn pattern(&self, negative: bool, currency: &[Piece]) -> Pattern {
        let affix = |parts: &[Affix], pattern: &mut Pattern| {
            for part in parts {
                match part {
                    Affix::Text(text) => pattern.push(Piece::Text(text.clone())),
                    Affix::Minus | Affix::Plus => pattern.push(var("sign")),
                    Affix::Currency => pattern.extend_from_slice(currency),
                }
            }
        };
        let mut pattern = Pattern::new();
        let (prefix, suffix) = match (&self.negative, negative) {
            (Some(subpattern), true) => subpattern,
            _ => {
                pattern.push(var("sign"));
                &self.positive
            }
        };
        affix(prefix, &mut pattern);
        pattern.extend([var("int"), var("frac")]);
        affix(suffix, &mut pattern);
        whole(pattern)
    }
}

/// The pattern with each run of the sign, the integer and the fraction written as the number.
fn whole(pattern: Pattern) -> Pattern {
    let parts = [var("sign"), var("int"), var("frac")];
    let mut out = Pattern::new();
    for piece in pattern {
        out.push(piece);
        if out.ends_with(&parts) {
            out.truncate(out.len().saturating_sub(parts.len()));
            out.push(var("n"));
        }
    }
    out
}
