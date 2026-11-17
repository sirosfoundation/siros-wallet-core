//! A value a schema read takes its schema's default format where the wording names no function
//! and any format whose fields it has; any other argument is its text, which `:string` writes
//! and the called function reads; a call on another call's value formats that value by the
//! outer function with the options the value carries that the outer function inherits, the outer
//! call's own over them: every `:currency` option, and the date and time override options
//! `timeZone` and `hour12`, which a function that does not use them carries too
//! (spec/functions/number.md, spec/functions/datetime.md). The expected
//! texts are CLDR 49's English.

use siros_i18n::{Bidi, Context, ResolveError};

use crate::{Given, cldr};

const BODY: &str = "\
bare = {$n}
named = {$n :integer useGrouping=always}
plural = .input {$n :number} .match $n one {{one}} * {{other}}
same = .local $i = {$n :number useGrouping=never} {{{$i :number minimumFractionDigits=1}}}
other = .local $i = {$n :number useGrouping=never} {{{$i :integer}}}
value = {$d}
input = .input {$d} {{{$d}}}
text = {$t :date length=short}
literal = {|2026-11-13| :date length=long}
part = {$both :date fields=year-month-day-weekday length=long}
both = {$both}
length = .local $d = {|2006-01-02| :date length=long} {{{$d :date}}}
style = .local $t = {|2006-01-02T15:04:06Z| :datetime timeZoneStyle=long} {{{$t :time}}}
zone = .local $t = {|2006-01-02T15:04:06Z| :datetime timeZone=|+01:00|} {{{$t :time}}}
cycle = .local $t = {|13:30| :time hour12=false} {{{$t :time precision=second}}}
carried = .local $a = {|2006-01-02T15:04:00Z| :datetime hour12=false} .local $b = {$a :date} {{{$b :time}}}
same_currency = .local $n = {5 :currency currency=EUR} {{{$n :currency currency=eur}}}
sign = .local $n = {5 :currency currency=USD trailingZeroDisplay=stripIfInteger} {{{$n :currency currencySign=accounting}}}";

fn resolve(context: &Context, id: &'static str, n: u32) -> Result<String, ResolveError> {
    let given = Given::new(id)
        .with("n", n)
        .with("d", cldr::read("date", "2026-11-13").expect("a date"))
        .with("t", String::from("2026-11-13"))
        .with(
            "both",
            cldr::read("date_time", "2026-11-13T09:05:00").expect("a date and time"),
        );
    context.resolve(&given).map(|text| text.to_string())
}

#[test]
fn a_value_takes_its_schemas_formats_and_any_other_argument_is_its_text() {
    let context = cldr::context("en", Bidi::None, BODY).expect("the modules load");
    let resolved = [
        ("bare", 1234, "1234"),
        ("named", 1234, "1,234"),
        ("plural", 1, "one"),
        ("plural", 2, "other"),
        ("same", 1234, "1234.0"),
        ("other", 1234, "1234"),
        ("value", 0, "Nov 13, 2026"),
        ("input", 0, "Nov 13, 2026"),
        ("text", 0, "11/13/26"),
        ("literal", 0, "November 13, 2026"),
        ("part", 0, "Friday, November 13, 2026"),
        ("both", 0, "Nov 13, 2026, 9:05\u{202f}AM"),
        ("length", 0, "Jan 2, 2006"),
        ("style", 0, "3:04\u{202f}PM"),
        ("zone", 0, "4:04\u{202f}PM"),
        ("cycle", 0, "13:30:00"),
        // `:date` carries the override option `hour12` it does not use.
        ("carried", 0, "15:04"),
        // A `currency` equal to the value's overrides nothing (spec/functions/number.md).
        ("same_currency", 0, "€5.00"),
        ("sign", 0, "$5"),
    ];
    for (id, n, text) in resolved {
        assert_eq!(
            resolve(&context, id, n).as_deref(),
            Ok(text),
            "{id} over {n}"
        );
    }
}
