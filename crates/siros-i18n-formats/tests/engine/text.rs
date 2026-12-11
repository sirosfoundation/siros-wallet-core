//! A formatted value takes its format's module's direction, which MF2's Default Bidi Strategy
//! isolates it by.

use siros_i18n::Bidi;

use crate::{Given, cldr};

/// A module of `dir` that writes numbers, and years by a format.
fn formats(dir: &str) -> String {
    format!(
        "@locale en\n{dir}---\n[number]\ndigits = 0123456789\ndecimal = .\nminus = -\nplus = +\npercent = {{0}}%\n\n\
         [formats.year]\nof = date\nmessage = {{$year :number}}\n"
    )
}

/// MF2's Default Bidi Strategy (spec/formatting.md, "Handling Bidirectional Text"): a value of
/// left-to-right direction stands alone in a left-to-right message, and between U+2066 and
/// U+2069 otherwise; a right-to-left value between U+2067 and U+2069; a value of unknown
/// direction between U+2068 and U+2069. `:string`'s values are of unknown direction; a number
/// and a format's text take the direction of their section's module.
#[test]
fn placeholders_isolate_by_the_default_bidi_strategy() {
    let body = "\
number = {$x :number}
year = {|2026-11-13| :year}
string = {$x}";
    let context = |formats_dir: &str, dir: &str, bidi: Bidi| {
        cldr::empty(bidi)
            .module(&formats(formats_dir))
            .and_then(|context| context.module(&format!("@locale en\n{dir}---\n{body}\n")))
            .expect("the modules load")
    };
    let ltr = context("@dir ltr\n", "@dir ltr\n", Bidi::Default);
    let rtl = context("@dir ltr\n", "@dir rtl\n", Bidi::Default);
    let unknown = context("@dir ltr\n", "", Bidi::Default);
    let rtl_in_ltr = context("@dir rtl\n", "@dir ltr\n", Bidi::Default);
    let none = context("@dir rtl\n", "@dir ltr\n", Bidi::None);
    let cases = [
        (&ltr, "number", "5"),
        (&ltr, "year", "2026"),
        (&ltr, "string", "\u{2068}5\u{2069}"),
        (&rtl, "number", "\u{2066}5\u{2069}"),
        (&rtl, "string", "\u{2068}5\u{2069}"),
        (&unknown, "number", "\u{2066}5\u{2069}"),
        (&rtl_in_ltr, "number", "\u{2067}5\u{2069}"),
        (&rtl_in_ltr, "year", "\u{2067}2026\u{2069}"),
        (&none, "number", "5"),
        (&none, "year", "2026"),
        (&none, "string", "5"),
    ];
    for (context, id, expected) in cases {
        let given = Given::new(id).with("x", String::from("5"));
        let text = context.resolve(&given).expect("a text");
        assert_eq!(text.to_string(), expected, "{id}");
    }
}
