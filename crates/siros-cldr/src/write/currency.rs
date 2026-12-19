//! The currency tables and the format `currency`: an amount by its currency's symbol, narrow
//! symbol, code or name, or alone, in the standard or the accounting pattern (TR35 Part 3,
//! "Currency Formats").

use icu_properties::CodePointMapData;
use icu_properties::props::{GeneralCategory, GeneralCategoryGroup};
use siros_syntax::{ISO, Schemas};

use crate::cldr::{Cldr, CldrError, File};

use super::message::{Choice, Declarations, Format, Part, Pattern, Selector, join, parts, var};
use super::number::{NumberPattern, Numbers};
use super::{CATEGORIES, Out, joined};

/// How an amount names its currency.
const DISPLAY: Choice = Choice {
    name: "currencyDisplay",
    default: "symbol",
    others: &["narrowSymbol", "code", "name", "never"],
};

/// The pattern an amount takes.
const SIGN: Choice = Choice {
    name: "currencySign",
    default: "standard",
    others: &["accounting"],
};

/// MF2's numeric options of `:currency` (spec/functions/number.md "`:currency` Options") with
/// a default, which its number takes.
const NUMERIC: [Choice; 5] = [
    Choice {
        name: "useGrouping",
        default: "auto",
        others: &["always", "never", "min2"],
    },
    Choice {
        name: "fractionDigits",
        default: "auto",
        others: &[":number=maximumFractionDigits"],
    },
    Choice {
        name: "trailingZeroDisplay",
        default: "auto",
        others: &["stripIfInteger"],
    },
    Choice {
        name: "roundingPriority",
        default: "auto",
        others: &["morePrecision", "lessPrecision"],
    },
    Choice {
        name: "roundingMode",
        default: "halfExpand",
        others: &[
            "ceil",
            "floor",
            "expand",
            "trunc",
            "halfCeil",
            "halfFloor",
            "halfTrunc",
            "halfEven",
        ],
    },
];

/// The further settings of `:currency`: the decimals it takes beside amounts, the option that
/// gives a decimal its currency, and the options without a default its number takes.
const SETTINGS: [(&str, &str); 6] = [
    ("reads", "decimal"),
    ("field.currency", "currency_code"),
    ("optional.minimumIntegerDigits", ":number"),
    ("optional.minimumSignificantDigits", ":number"),
    ("optional.maximumSignificantDigits", ":number"),
    ("optional.roundingIncrement", ":number"),
];

/// The `let` field of the currency's name in `category`.
fn name(category: &str) -> String {
    format!("name_{category}")
}

/// ISO 4217's codes, as siros-syntax's ISO schema `currency` reads them.
struct Iso4217 {
    schemas: Schemas,
}

impl Iso4217 {
    fn load() -> Result<Self, CldrError> {
        let schemas = Schemas::new().source(ISO).map_err(|error| CldrError::Iso {
            cause: error.to_string(),
        })?;
        Ok(Self { schemas })
    }

    /// Whether ISO 4217's table lists a CLDR currency key.
    fn lists(&self, code: &str) -> Result<bool, CldrError> {
        let iso = |cause: String| CldrError::Iso { cause };
        let schema = self
            .schemas
            .schema("currency")
            .map_err(|rule| iso(rule.to_string()))?
            .ok_or_else(|| iso("no schema `currency`".to_owned()))?;
        let read = schema
            .try_read(code)
            .map_err(|rule| iso(rule.to_string()))?;
        Ok(read.is_ok())
    }
}

/// Whether a character is a letter (General Category L).
fn letter(c: Option<char>) -> bool {
    c.is_some_and(|c| {
        GeneralCategoryGroup::Letter.contains(CodePointMapData::<GeneralCategory>::new().get(c))
    })
}

/// The language's currency patterns.
struct Patterns {
    standard: NumberPattern,
    /// The standard pattern of a symbol that starts or ends with a letter on the number's side.
    standard_alpha: NumberPattern,
    accounting: NumberPattern,
    accounting_alpha: NumberPattern,
    /// The standard pattern without the currency.
    plain: NumberPattern,
    plain_accounting: NumberPattern,
}

impl Patterns {
    /// The patterns; TR35 Part 3, "Currency Formats": the `alphaNextToNumber` pattern applies
    /// when the locale gives one, else the pattern it varies. Each groups its digits as the
    /// decimal pattern does, the grouping `:number` writes.
    fn read(numbers: &Numbers) -> Result<Self, CldrError> {
        let key = format!("currencyFormats-numberSystem-{}", numbers.system);
        let at = numbers.numbers(&key);
        let read = |key: &str, fallback: Option<&str>| -> Result<NumberPattern, CldrError> {
            let key_at = joined(&at, &[key]);
            let text = match fallback {
                None => numbers.file.text(&key_at)?,
                Some(fallback) => match numbers.file.optional_text(&key_at)? {
                    Some(text) => text,
                    None => numbers.file.text(&joined(&at, &[fallback]))?,
                },
            };
            NumberPattern::parse(text)
                .filter(|pattern| pattern.groups == numbers.decimal.groups)
                .ok_or_else(|| numbers.file.form(&key_at, text))
        };
        Ok(Self {
            standard: read("standard", None)?,
            standard_alpha: read("standard-alphaNextToNumber", Some("standard"))?,
            accounting: read("accounting", None)?,
            accounting_alpha: read("accounting-alphaNextToNumber", Some("accounting"))?,
            plain: read("standard-noCurrency", None)?,
            plain_accounting: read("accounting-noCurrency", None)?,
        })
    }

    /// The pattern of `display`, in the accounting pattern or the standard one, and with a
    /// symbol that stands against the number or one that does not.
    fn of(&self, display: &str, accounting: bool, tight: bool) -> &NumberPattern {
        match (display, accounting, tight) {
            ("never", false, _) => &self.plain,
            ("never", true, _) => &self.plain_accounting,
            ("code", false, _) | (_, false, false) => &self.standard_alpha,
            ("code", true, _) | (_, true, false) => &self.accounting_alpha,
            (_, false, true) => &self.standard,
            (_, true, true) => &self.accounting,
        }
    }
}

/// A currency's name pattern of a plural category (`unitPattern-count-<category>`): `{0}` the
/// number, `{1}` the name.
struct Unit {
    category: &'static str,
    parts: Vec<Part>,
}

/// The name patterns: `other`'s, and those of the other categories CLDR gives.
struct Units {
    other: Vec<Part>,
    counted: Vec<Unit>,
}

impl Units {
    /// The pattern of `category`, else `other`'s (TR35 Part 3).
    fn of(&self, category: &str) -> &[Part] {
        self.counted
            .iter()
            .find(|unit| unit.category == category)
            .map_or(&self.other, |unit| &unit.parts)
    }
}

/// A currency's text in a table.
struct Entry {
    code: String,
    text: String,
}

impl Entry {
    fn line(&self) -> String {
        format!("{} {}", self.code, self.text)
    }
}

/// The names of the currencies in one plural category.
struct Names {
    category: &'static str,
    entries: Vec<Entry>,
}

/// The language's currency patterns, symbols, names and fraction digits.
pub(super) struct Currencies {
    patterns: Patterns,
    units: Units,
    digits: Vec<String>,
    increments: Vec<String>,
    symbols: Vec<Entry>,
    narrow: Vec<Entry>,
    names: Vec<Names>,
}

/// The unit patterns of the currency formats at `at`.
fn units(file: &File, at: &[&str]) -> Result<Units, CldrError> {
    let mut counted = Vec::new();
    let mut other = None;
    for (key, value) in file.object(at)? {
        let Some(keyword) = key.strip_prefix("unitPattern-count-") else {
            continue;
        };
        let key_at = joined(at, &[key.as_str()]);
        let category = CATEGORIES
            .into_iter()
            .find(|category| *category == keyword)
            .ok_or_else(|| file.form(&key_at, keyword))?;
        let text = value.as_str().ok_or_else(|| file.missing(&key_at))?;
        // ICU4X reads the pattern without quoting.
        let parts = parts(text, &['0', '1'])
            .filter(|_| !text.contains('\''))
            .ok_or_else(|| file.form(&key_at, text))?;
        if category == "other" {
            other = Some(parts);
        } else {
            counted.push(Unit { category, parts });
        }
    }
    let other = other.ok_or_else(|| file.missing(&joined(at, &["unitPattern-count-other"])))?;
    Ok(Units { other, counted })
}

/// Each listed currency's fraction digits and rounding increment (TR35 Part 3, "Supplemental
/// Currency Data": `digits` defaults to 2, `rounding` to 0), `*` the default.
fn fractions(cldr: &Cldr, iso: &Iso4217) -> Result<(Vec<String>, Vec<String>), CldrError> {
    let data = cldr.file("cldr-core/supplemental/currencyData.json")?;
    let at = ["supplemental", "currencyData", "fractions"];
    let (mut digits, mut increments) = (Vec::new(), Vec::new());
    for code in data.object(&at)?.keys() {
        let get = |key: &str, absent: &'static str| -> Result<&str, CldrError> {
            let text = data.optional_text(&joined(&at, &[code.as_str(), key]))?;
            Ok(text.unwrap_or(absent))
        };
        let key = match code.as_str() {
            "DEFAULT" => "*",
            code if iso.lists(code)? => code,
            _ => continue,
        };
        digits.push(format!("{key} {}", get("_digits", "2")?));
        match get("_rounding", "0")? {
            "0" => {}
            rounding => increments.push(format!("{key} {rounding}")),
        }
    }
    if !digits.iter().any(|line| line.starts_with("* ")) {
        return Err(data.missing(&joined(&at, &["DEFAULT"])));
    }
    digits.sort_by_key(|line| !line.starts_with('*'));
    if !increments.is_empty() && !increments.iter().any(|line| line.starts_with('*')) {
        increments.push("* 1".to_owned());
    }
    increments.sort_by_key(|line| !line.starts_with('*'));
    Ok((digits, increments))
}

impl Currencies {
    pub(super) fn read(cldr: &Cldr, numbers: &Numbers) -> Result<Self, CldrError> {
        let iso = Iso4217::load()?;
        let patterns = Patterns::read(numbers)?;
        let key = format!("currencyFormats-numberSystem-{}", numbers.system);
        let units = units(&numbers.file, &numbers.numbers(&key))?;
        let (digits, increments) = fractions(cldr, &iso)?;
        let file = cldr.main("cldr-numbers-full", "currencies.json")?;
        let at = ["main", numbers.language.as_str(), "numbers", "currencies"];
        let (mut symbols, mut narrow) = (Vec::new(), Vec::new());
        let mut names: Vec<Names> = CATEGORIES
            .into_iter()
            .map(|category| Names {
                category,
                entries: Vec::new(),
            })
            .collect();
        for code in file.object(&at)?.keys() {
            if !iso.lists(code)? {
                continue;
            }
            let get = |key: &str| file.optional_text(&joined(&at, &[code.as_str(), key]));
            let entry = |text: &str| Entry {
                code: code.clone(),
                text: text.to_owned(),
            };
            // A symbol equal to the code stays in the table: CLDR sets it.
            let symbol = get("symbol")?;
            symbols.extend(symbol.map(entry));
            // TR35 Part 3: the narrow symbol falls back to the symbol, and a currency without
            // one shows its code.
            narrow.extend(get("symbol-alt-narrow")?.or(symbol).map(entry));
            // TR35 Part 3: the display name of the count, else of `other`, else without a
            // count, else the code.
            let mut other = false;
            for list in &mut names {
                if let Some(name) = get(&format!("displayName-count-{}", list.category))? {
                    other |= list.category == "other";
                    list.entries.push(entry(name));
                }
            }
            if !other
                && let Some(name) = get("displayName")?
                && let Some(list) = names.iter_mut().find(|list| list.category == "other")
            {
                list.entries.push(entry(name));
            }
        }
        names.retain(|list| !list.entries.is_empty());
        Ok(Self {
            patterns,
            units,
            digits,
            increments,
            symbols,
            narrow,
            names,
        })
    }

    /// The entries of `symbols` whose symbol stands against the number in the standard
    /// pattern: one that does not start or end, on the number's side, with a letter.
    fn tight(&self, symbols: &[Entry]) -> Vec<String> {
        let (before, after) = self.patterns.standard.adjacent();
        symbols
            .iter()
            .filter(|entry| {
                let alpha = (before && letter(entry.text.chars().next_back()))
                    || (after && letter(entry.text.chars().next()));
                !alpha
            })
            .map(Entry::line)
            .collect()
    }

    pub(super) fn tables(&self, out: &mut Out) -> Result<(), CldrError> {
        let lines =
            |entries: &[Entry]| -> Vec<String> { entries.iter().map(Entry::line).collect() };
        out.lines("currency.digits", &self.digits)?;
        if !self.increments.is_empty() {
            out.lines("currency.increment", &self.increments)?;
        }
        out.lines("currency.symbol", &lines(&self.symbols))?;
        out.lines("currency.symbol.tight", &self.tight(&self.symbols))?;
        out.lines("currency.narrow", &lines(&self.narrow))?;
        out.lines("currency.narrow.tight", &self.tight(&self.narrow))?;
        for list in &self.names {
            out.lines(
                &format!("currency.name.{}", list.category),
                &lines(&list.entries),
            )?;
        }
        Ok(())
    }

    /// The format's declarations: the digits, the symbols, the names, the sign and the fit, and
    /// the number and its parts.
    fn declarations(&self, categories: &[&str]) -> Declarations {
        let mut declared = Declarations::default();
        // `fractionDigits=auto` takes the currency's digits.
        declared.field(
            "digits",
            "if(fractionDigits = 'auto', currency.digits[currency] else currency.digits['*'], fractionDigits)",
            &[],
        );
        let mut needs = vec!["digits"];
        // A call's `roundingIncrement` stands over the currency's.
        let increment = if self.increments.is_empty() {
            "roundingIncrement"
        } else {
            declared.field(
                "increment",
                "roundingIncrement else currency.increment[currency] else currency.increment['*']",
                &[],
            );
            needs.push("increment");
            "increment"
        };
        let mut rounding = String::new();
        for choice in &NUMERIC {
            if choice.name != "fractionDigits" {
                rounding.push_str(&format!(" {0}=${0}", choice.name));
            }
        }
        for (key, _) in SETTINGS {
            if let Some(name) = key.strip_prefix("optional.")
                && name != "roundingIncrement"
            {
                rounding.push_str(&format!(" {name}=${name}"));
            }
        }
        rounding.push_str(&format!(" roundingIncrement=${increment}"));
        declared.field("symbol", "currency.symbol[currency] else currency", &[]);
        declared.field("narrow", "currency.narrow[currency] else currency", &[]);
        let has = |category: &str| self.names.iter().any(|list| list.category == category);
        let other = if has("other") {
            "currency.name.other[currency] else currency"
        } else {
            "currency"
        };
        declared.field("name_other", other, &[]);
        for category in categories.iter().filter(|category| has(category)) {
            let expression = format!("currency.name.{category}[currency] else name_other");
            declared.field(&name(category), &expression, &["name_other"]);
        }
        declared.field("polarity", "if(number < 0, 'negative', 'positive')", &[]);
        declared.field(
            "fit",
            "if(currencyDisplay = 'narrowSymbol', if(currency @ currency.narrow.tight, 'tight', 'alpha'), if(currency @ currency.symbol.tight, 'tight', 'alpha'))",
            &[],
        );
        declared.local(
            "n",
            &format!(
                "$number :number minimumFractionDigits=$digits maximumFractionDigits=$digits{rounding}"
            ),
            &needs,
        );
        for (part, name) in [("sign", "sign"), ("int", "integer"), ("frac", "fraction")] {
            declared.local(part, &format!("$n :number siros:part={name}"), &["n"]);
        }
        declared
    }

    /// The pattern of an amount: its display, its pattern, whether it is negative, whether its
    /// symbol stands against the number, and its plural category.
    fn pattern(
        &self,
        numbers: &Numbers,
        [display, sign, polarity, fit, category]: [&str; 5],
    ) -> Result<Pattern, CldrError> {
        let negative = polarity == "negative";
        let currency = match display {
            "symbol" => vec![var("symbol")],
            "narrowSymbol" => vec![var("narrow")],
            "code" => vec![var("currency")],
            "name" => return Ok(self.named(numbers, negative, category)),
            _ => Vec::new(),
        };
        let pattern = self
            .patterns
            .of(display, sign == "accounting", fit == "tight");
        Ok(pattern.pattern(negative, &currency))
    }

    /// The name pattern of `category`, else of `other`, around the number and the name.
    fn named(&self, numbers: &Numbers, negative: bool, category: &str) -> Pattern {
        let name = if self.names.iter().any(|list| list.category == category) {
            name(category)
        } else {
            name("other")
        };
        let number = numbers.decimal.pattern(negative, &[]);
        join(self.units.of(category), &|slot| match slot {
            '0' => number.clone(),
            _ => vec![var(&name)],
        })
    }

    /// The section `[formats.currency]`.
    pub(super) fn format(&self, numbers: &Numbers, out: &mut Out) -> Result<(), CldrError> {
        let categories = numbers.categories();
        let mut options = vec![&DISPLAY, &SIGN];
        options.extend(&NUMERIC);
        // `:currency` takes each option of its operand's value (spec/functions/number.md,
        // "`:currency` Options").
        let mut inherited: Vec<&str> = options.iter().map(|choice| choice.name).collect();
        inherited.extend(SETTINGS.iter().filter_map(|(key, _)| {
            key.strip_prefix("optional.")
                .or_else(|| key.strip_prefix("field."))
        }));
        let inherits = inherited.join(" ");
        let mut settings = SETTINGS.to_vec();
        settings.push(("inherits", &inherits));
        let format = Format {
            name: "currency",
            of: "amount",
            default: Some("amount"),
            options: &options,
            settings: &settings,
            declarations: self.declarations(&categories),
        };
        let selectors = [
            Selector::option(&DISPLAY),
            Selector::option(&SIGN),
            Selector::field("polarity", "positive", &["negative"]),
            Selector::field("fit", "tight", &["alpha"]),
            Selector::plural("n", &categories),
        ];
        format.write(out, selectors, &|values| self.pattern(numbers, values))
    }
}
