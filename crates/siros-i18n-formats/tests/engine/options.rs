//! An option written as a variable takes the variable's resolved value (spec/formatting.md,
//! "Option Resolution"), whatever binds it: an argument, a literal, or a call a declaration binds.

use siros_i18n::{Bidi, Context};

use crate::{Given, cldr};

/// Each message, the argument `d` it takes when it reads one, and the text MF2 gives it over
/// 12.5 euros or the number 1.5. CLDR's English names 12.50 euros "euros".
const CASES: [(&str, Option<&str>, &str); 7] = [
    (
        "{$a :currency currencyDisplay=$d}",
        Some("name"),
        "12.50 euros",
    ),
    (
        ".local $c = {$d} {{{$a :currency currencyDisplay=$c}}}",
        Some("name"),
        "12.50 euros",
    ),
    (
        ".local $c = {|name|} {{{$a :currency currencyDisplay=$c}}}",
        None,
        "12.50 euros",
    ),
    (
        ".input {$d :string} {{{$a :currency currencyDisplay=$d}}}",
        Some("name"),
        "12.50 euros",
    ),
    (
        ".local $c = {$d :string} {{{$a :currency currencyDisplay=$c}}}",
        Some("name"),
        "12.50 euros",
    ),
    (
        ".local $c = {|name| :string} {{{$a :currency currencyDisplay=$c}}}",
        None,
        "12.50 euros",
    ),
    ("{$x :number minimumFractionDigits=$d}", Some("3"), "1.500"),
];

/// Each `:currency` call and the text ECMA-402's `Intl.NumberFormat("en", { style: "currency",
/// … })` writes for it, MF2's `fractionDigits` setting both fraction digit bounds
/// (spec/functions/number.md "`:currency` Options").
const CURRENCY: [(&str, &str); 12] = [
    ("{42 :currency currency=EUR}", "€42.00"),
    ("{42 :currency currency=JPY}", "¥42"),
    ("{42 :currency currency=JPY fractionDigits=auto}", "¥42"),
    ("{42.567 :currency currency=EUR fractionDigits=0}", "€43"),
    (
        "{42 :currency currency=EUR trailingZeroDisplay=stripIfInteger}",
        "€42",
    ),
    (
        "{42.5 :currency currency=EUR trailingZeroDisplay=stripIfInteger}",
        "€42.50",
    ),
    (
        "{1234.5 :currency currency=USD useGrouping=never}",
        "$1234.50",
    ),
    (
        "{-5 :currency currency=USD currencySign=accounting}",
        "($5.00)",
    ),
    ("{1.239 :currency currency=USD roundingMode=floor}", "$1.23"),
    (
        "{5 :currency currency=USD minimumIntegerDigits=3}",
        "$005.00",
    ),
    (
        "{1234 :currency currency=USD maximumSignificantDigits=2}",
        "$1,200",
    ),
    (
        ".local $n = {42 :number} {{{$n :currency currency=EUR}}}",
        "€42.00",
    ),
];

#[test]
fn currency_options_write_as_ecma_402() {
    let wrong: Vec<String> = CURRENCY
        .iter()
        .filter_map(|(message, expected)| {
            let resolved = cldr::context("en", Bidi::None, &format!("m = {message}"))
                .map_err(|error| error.to_string())
                .and_then(|context: Context<'static>| {
                    let resolved = context.resolve(&Given::new("m"));
                    resolved.map_err(|error| error.to_string())
                })
                .map(|text| text.to_string());
            (resolved.as_deref() != Ok(*expected))
                .then(|| format!("{message}: {resolved:?}, ECMA-402 {expected:?}"))
        })
        .collect();
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[test]
fn an_option_takes_its_variables_value() {
    let mut wrong = Vec::new();
    for (message, d, expected) in CASES {
        let resolved = cldr::context("en", Bidi::None, &format!("m = {message}"))
            .map_err(|error| error.to_string())
            .and_then(|context: Context<'static>| {
                let mut given = Given::new("m")
                    .with("a", cldr::read("amount", "12.5 EUR").expect("an amount"))
                    .with("x", String::from("1.5"));
                if let Some(d) = d {
                    given = given.with("d", String::from(d));
                }
                context.resolve(&given).map_err(|error| error.to_string())
            })
            .map(|text| text.to_string());
        if resolved.as_deref() != Ok(expected) {
            wrong.push(format!("{message}: {resolved:?}, MF2 {expected:?}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}
