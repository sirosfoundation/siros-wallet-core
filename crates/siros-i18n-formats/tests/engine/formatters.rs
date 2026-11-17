//! A value a schema read takes its schema's default format where the wording names no function
//! and any format whose fields it has; any other argument is its text, which `:string` writes
//! and the called function reads; a call on another call's value formats that value by the
//! outer function with the options the value carries, the outer call's own over them. The
//! expected texts are CLDR 49's English.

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
both = {$both}";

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
    ];
    for (id, n, text) in resolved {
        assert_eq!(
            resolve(&context, id, n).as_deref(),
            Ok(text),
            "{id} over {n}"
        );
    }
}
