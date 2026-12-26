//! Numbers and amounts: the cardinal and ordinal categories, the texts and the percentages of
//! the probe's 153 values, and amounts in every ISO 4217 currency by symbol, narrow symbol, code
//! and name.
//! Each value is read by the ISO schema `decimal` or `amount` from the text ICU4X parses.

use fixed_decimal::{Decimal as Fixed, SignedRoundingMode, UnsignedRoundingMode};
use icu_decimal::DecimalFormatter;
use icu_experimental::dimension::currency::formatter::CurrencyFormatter;
use icu_experimental::dimension::percent::formatter::PercentFormatter;
use icu_locale_core::Locale;
use icu_locale_core::preferences::extensions::unicode::keywords::CurrencyType;
use icu_plurals::{PluralCategory, PluralRules};
use siros_i18n::{Bidi, LoadError, Refusal};
use siros_syntax::Value;
use writeable::Writeable as _;

use crate::{Differences, LANGUAGES, cldr, context, plain};

#[derive(siros_i18n::Message)]
enum Probe {
    #[message(id = "cardinal")]
    Cardinal { n: Value },
    #[message(id = "ordinal")]
    Ordinal { n: Value },
    #[message(id = "number")]
    Number { n: Value },
    #[message(id = "percent")]
    Percent { n: Value },
    #[message(id = "percent2")]
    Percent2 { n: Value },
    #[message(id = "symbol")]
    Symbol { a: Value },
    #[message(id = "narrow")]
    Narrow { a: Value },
    #[message(id = "code")]
    Code { a: Value },
    #[message(id = "name")]
    Name { a: Value },
}

const MESSAGES: &str = "\
[probe]
cardinal = .input {$n :number} .match $n zero {{zero}} one {{one}} two {{two}} few {{few}} many {{many}} * {{other}}
ordinal = .input {$n :number select=ordinal} .match $n zero {{zero}} one {{one}} two {{two}} few {{few}} many {{many}} * {{other}}
number = {$n :number}
percent = {$n :percent}
percent2 = {$n :percent maximumFractionDigits=2}
symbol = {$a :currency}
narrow = {$a :currency currencyDisplay=narrowSymbol}
code = {$a :currency currencyDisplay=code}
name = {$a :currency currencyDisplay=name}";

/// The probe's 153 values: 0 to 120, then integers, decimals, negatives and large numbers, and
/// decimals written with trailing zeros or more than three fraction digits, which show as
/// written.
fn values() -> Vec<String> {
    let mut values: Vec<String> = (0..=120).map(|n| n.to_string()).collect();
    values.extend(
        [
            "200",
            "1000",
            "1001",
            "10000",
            "100000",
            "1000000",
            "1000001",
            "0.5",
            "1.5",
            "2.5",
            "0.1",
            "1.1",
            "2.1",
            "3.25",
            "5.75",
            "21.5",
            "101.1",
            "1234.567",
            "-1",
            "-2",
            "-1234.5",
            "0.001",
            "12345.678",
            "999999.5",
            "1.0",
            "1.50",
            "-0.50",
            "0.10",
            "100.000",
            "0.1234",
            "2.00005",
            "1234.5678",
        ]
        .map(str::to_owned),
    );
    values
}

fn keyword(category: PluralCategory) -> &'static str {
    match category {
        PluralCategory::Zero => "zero",
        PluralCategory::One => "one",
        PluralCategory::Two => "two",
        PluralCategory::Few => "few",
        PluralCategory::Many => "many",
        PluralCategory::Other => "other",
    }
}

#[test]
#[ignore = "the per-merge tier: CI's per-merge job runs it with --ignored"]
fn plural_categories_and_number_texts_equal_icu4x() {
    let values = values();
    let mut differences = Differences::default();
    for language in LANGUAGES {
        let context = context(language, MESSAGES);
        let locale: Locale = language.parse().expect("a locale");
        let cardinal = PluralRules::try_new_cardinal((&locale).into()).expect("rules");
        let ordinal = PluralRules::try_new_ordinal((&locale).into()).expect("rules");
        let numbers =
            DecimalFormatter::try_new((&locale).into(), Default::default()).expect("a formatter");
        let percents =
            PercentFormatter::try_new((&locale).into(), Default::default()).expect("a formatter");
        for text in &values {
            // `:number` writes and selects on its number without trailing fraction zeros: its
            // minimum fraction digits is 0 (ECMA-402 SetNumberFormatDigitOptions).
            let mut fixed = Fixed::try_from_str(text).expect("a decimal");
            fixed.absolute.trim_end();
            let n = cldr::read("decimal", text).expect("a decimal");
            let at = format!("{language} {text}");
            let ours = plain(&context, &Probe::Cardinal { n: n.clone() });
            differences.check(
                &format!("{at} cardinal"),
                &ours,
                keyword(cardinal.category_for(&fixed)),
            );
            if !text.contains('.') && !text.starts_with('-') {
                let ours = plain(&context, &Probe::Ordinal { n: n.clone() });
                differences.check(
                    &format!("{at} ordinal"),
                    &ours,
                    keyword(ordinal.category_for(&fixed)),
                );
            }
            let ours = plain(&context, &Probe::Number { n: n.clone() });
            let theirs = numbers.format(&fixed).write_to_string().into_owned();
            differences.check(&format!("{at} text"), &ours, &theirs);
            // `:percent` writes its number times 100 to 0 fraction digits by default, rounding
            // half away from zero (spec/functions/number.md "`:percent`", "Digit Size Options").
            for (digits, probe) in [
                (0, Probe::Percent { n: n.clone() }),
                (2, Probe::Percent2 { n: n.clone() }),
            ] {
                let mut times = Fixed::try_from_str(text).expect("a decimal");
                times.absolute.multiply_pow10(2);
                times.round_with_mode(
                    -digits,
                    SignedRoundingMode::Unsigned(UnsignedRoundingMode::HalfExpand),
                );
                times.absolute.trim_start();
                times.absolute.trim_end();
                let theirs = percents.format(&times).write_to_string().into_owned();
                let ours = plain(&context, &probe);
                differences.check(&format!("{at} percent {digits}"), &ours, &theirs);
            }
        }
    }
    differences.assert_none("numbers");
}

/// A literal operand bounds the text it formats: ICU4X refuses a digit whose power of ten passes
/// `i16`, and the context refuses the operand where ICU4X does and formats it as ICU4X does
/// inside. A literal such as `1e999999999` would otherwise write a billion digits.
#[test]
fn literal_bounds_equal_icu4x() {
    let locale: Locale = "en".parse().expect("a locale");
    let numbers =
        DecimalFormatter::try_new((&locale).into(), Default::default()).expect("a formatter");
    let texts = [
        "1e32767",
        "1e32768",
        "12e32766",
        "12e32767",
        "1e-32768",
        "1e-32769",
        "0.1e-32767",
        "0.1e-32768",
        "1e999999999",
    ];
    for text in texts {
        let loaded = cldr::context(
            "en",
            Bidi::None,
            &format!("[probe]\nliteral = {{|{text}| :number}}"),
        );
        match (Fixed::try_from_str(text), loaded) {
            (Ok(fixed), Ok(context)) => {
                let theirs = numbers.format(&fixed).write_to_string().into_owned();
                let ours = context.resolve(&Literal).expect("the literal resolves");
                assert_eq!(ours.to_string(), theirs, "{text}");
            }
            (
                Err(_),
                Err(LoadError::Call {
                    function, refusal, ..
                }),
            ) => {
                assert_eq!(
                    (function.as_str(), refusal),
                    ("number", Refusal::Operand),
                    "{text}"
                );
            }
            (theirs, ours) => panic!("{text}: ICU4X {:?}, ours {:?}", theirs.is_ok(), ours.err()),
        }
    }
}

/// The message of the literal probe.
#[derive(siros_i18n::Message)]
#[message(id = "literal")]
struct Literal;

/// The code of every currency ISO 4217's table lists.
fn currencies() -> Vec<String> {
    let letters = || b'A'..=b'Z';
    letters()
        .flat_map(|a| letters().flat_map(move |b| letters().map(move |c| [a, b, c])))
        .map(|code| String::from_utf8(code.to_vec()).expect("ASCII"))
        .filter(|code| cldr::read("currency", code).is_some())
        .collect()
}

/// The currencies whose symbol (`symbol`) or narrow symbol (`narrow`) CLDR 49 sets to the
/// currency's code, as the fixture's `currency.symbol` and `currency.narrow` tables give them.
/// ICU4X 2.4's data generator keeps a symbol only when it differs from the code
/// (icu_provider_source 2.4.0, `currency/symbols.rs`), so ICU4X writes the root locale's symbol
/// there; the check compares such a cell with ICU4X's text of the code.
fn code_symbols(language: &str) -> Vec<(String, &'static str)> {
    let module = cldr::formats(language).expect("a fixture");
    let mut cells = Vec::new();
    let mut table = None;
    for line in module.lines() {
        match (line.strip_prefix("  "), line) {
            (Some(entry), _) => {
                if let (Some(display), Some((code, symbol))) = (table, entry.split_once(' '))
                    && code == symbol
                {
                    cells.push((code.to_owned(), display));
                }
            }
            (None, "currency.symbol =") => table = Some("symbol"),
            (None, "currency.narrow =") => table = Some("narrow"),
            (None, _) => table = None,
        }
    }
    cells
}

#[test]
#[ignore = "the per-merge tier: CI's per-merge job runs it with --ignored"]
fn amounts_in_every_currency_equal_icu4x() {
    let currencies = currencies();
    let amounts = ["1234567.891", "-1234.5", "0", "1", "2.5", "0.005"];
    let mut differences = Differences::default();
    for language in LANGUAGES {
        let context = context(language, MESSAGES);
        let locale: Locale = language.parse().expect("a locale");
        let code_symbols = code_symbols(language);
        for code in &currencies {
            let kind = CurrencyType::try_from_str(&code.to_ascii_lowercase()).expect("a code");
            let prefs = (&locale).into();
            let symbol =
                CurrencyFormatter::try_new_symbol(prefs, kind, Default::default()).expect("data");
            let narrow = CurrencyFormatter::try_new_symbol_narrow(prefs, kind, Default::default())
                .expect("data");
            let coded =
                CurrencyFormatter::try_new_code(prefs, kind, Default::default()).expect("data");
            let named = CurrencyFormatter::try_new_name(prefs, kind).expect("data");
            for amount in amounts {
                let a = cldr::read("amount", &format!("{amount} {code}")).expect("an amount");
                let fixed = Fixed::try_from_str(amount).expect("a decimal");
                let at = format!("{language} {code} {amount}");
                let code_text = coded
                    .format_fixed_decimal(&fixed)
                    .write_to_string()
                    .into_owned();
                let pairs = [
                    (
                        "symbol",
                        Probe::Symbol { a: a.clone() },
                        symbol
                            .format_fixed_decimal(&fixed)
                            .write_to_string()
                            .into_owned(),
                    ),
                    (
                        "narrow",
                        Probe::Narrow { a: a.clone() },
                        narrow
                            .format_fixed_decimal(&fixed)
                            .write_to_string()
                            .into_owned(),
                    ),
                    ("code", Probe::Code { a: a.clone() }, code_text.clone()),
                    (
                        "name",
                        Probe::Name { a },
                        named
                            .format_fixed_decimal(&fixed)
                            .write_to_string()
                            .into_owned(),
                    ),
                ];
                for (display, message, theirs) in pairs {
                    let cell = (code.clone(), display);
                    let theirs = if code_symbols.contains(&cell) {
                        code_text.clone()
                    } else {
                        theirs
                    };
                    differences.check(
                        &format!("{at} {display}"),
                        &plain(&context, &message),
                        &theirs,
                    );
                }
            }
        }
    }
    differences.assert_none("currencies");
}
