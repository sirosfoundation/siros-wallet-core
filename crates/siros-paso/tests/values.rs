//! PaSO View §3's text rules against their standards' own data: CommonMark 0.31.2's emphasis
//! examples (`data/commonmark-0.31.2-spec.json`, spec.commonmark.org 0.31.2, SHA-256
//! d431b29d97b6f73e69d547109cf5081578fac931e72afe95639ebe766c1b2a20), the value kinds read into
//! the fields ISO 8601 and ISO 4217 give them, and the statement that shows each value alone with
//! its literal.

#[cfg(feature = "styled")]
use serde_json::Value as Json;
#[cfg(feature = "styled")]
use siros_i18n::{Span, Style, Styles};
use siros_paso::frequency::Frequency;
use siros_paso::markdown;
#[cfg(feature = "styled")]
use siros_paso::markdown::commonmark_html;
use siros_paso::value::{Breach, FormattedKind, Kinds, Parsed, SCHEMAS, Shown, Written, formatted};
use siros_syntax::{ISO, Schemas, Value};

/// The spans of a `mini_markdown` text.
#[cfg(feature = "styled")]
fn spans(markdown: &str) -> Vec<Span> {
    markdown::text(markdown).spans().to_vec()
}

#[cfg(feature = "styled")]
fn styled(parts: &[(&str, Styles)]) -> Vec<Span> {
    parts
        .iter()
        .map(|(text, styles)| Span {
            text: (*text).to_owned(),
            styles: *styles,
        })
        .collect()
}

#[cfg(feature = "styled")]
const EM: Styles = Styles::empty().with(Style::Emphasis);
#[cfg(feature = "styled")]
const STRONG: Styles = Styles::empty().with(Style::Strong);
#[cfg(feature = "styled")]
const PLAIN: Styles = Styles::empty();
#[cfg(feature = "styled")]
const UNDERLINE: Styles = Styles::empty().with(Style::Underline);

#[test]
#[cfg(feature = "styled")]
fn commonmark_emphasis_examples_render_as_the_specification_states() {
    let spec: Json =
        serde_json::from_str(include_str!("data/commonmark-0.31.2-spec.json")).expect("spec");
    let chosen: Vec<&Json> = spec
        .as_array()
        .expect("examples")
        .iter()
        .filter(|e| e["section"] == "Emphasis and strong emphasis")
        .filter(|e| {
            let markdown = e["markdown"].as_str().expect("markdown");
            !markdown.contains(['`', '[', ']', '<', '>', '\\', '&', '!'])
                && markdown.matches('\n').count() == 1
        })
        .collect();
    let failures: Vec<String> = chosen
        .iter()
        .filter_map(|e| {
            let markdown = e["markdown"].as_str().expect("markdown");
            let got = commonmark_html(markdown.trim_end_matches('\n'));
            (got != e["html"].as_str().expect("html"))
                .then(|| format!("example {}: {markdown:?} gave {got:?}", e["example"]))
        })
        .collect();
    assert!(!chosen.is_empty());
    assert_eq!(failures, Vec::<String>::new());
    // The section's examples where emphasis nests, which a span carries as one style, and where
    // an escape, raw HTML, a code span or an autolink takes precedence over emphasis, which
    // mini_markdown keeps as written.
    let flattened: [(u64, &[(&str, Styles)]); 13] = [
        (408, &[("foo bar", EM)]),
        (467, &[("foo", EM.with(Style::Strong))]),
        (437, &[("foo ", PLAIN), ("\\*", EM)]),
        (440, &[("foo ", PLAIN), ("\\*", STRONG)]),
        (449, &[("foo ", PLAIN), ("\\_", EM)]),
        (452, &[("foo ", PLAIN), ("\\_", STRONG)]),
        (475, &[(r#"*<img src="foo" title="*"/>"#, PLAIN)]),
        (476, &[(r#"**<a href="**">"#, PLAIN)]),
        (477, &[(r#"__<a href="__">"#, PLAIN)]),
        (478, &[("a `*`", EM)]),
        (479, &[("a `_`", EM)]),
        (480, &[("**a<https://foo.bar/?q=**>", PLAIN)]),
        (481, &[("__a<https://foo.bar/?q=__>", PLAIN)]),
    ];
    let examples = spec.as_array().expect("examples");
    for (number, want) in flattened {
        let example = examples
            .iter()
            .find(|e| e["example"] == number)
            .expect("example");
        let markdown = example["markdown"].as_str().expect("markdown");
        assert_eq!(
            spans(markdown.trim_end_matches('\n')),
            styled(want),
            "example {number}"
        );
    }
    let [strong_em] = spans("***foo***").try_into().expect("one span");
    assert!(strong_em.styles.contains(Style::Emphasis) && strong_em.styles.contains(Style::Strong));
    assert!(!strong_em.styles.contains(Style::Underline));
}

#[test]
#[cfg(feature = "styled")]
fn mini_markdown_keeps_every_other_construct_literal() {
    // <u> underlines; escapes, code spans and raw HTML take precedence and stay literal;
    // emphasis does not pair across lines.
    assert_eq!(
        spans("- a **b** <u>c</u> `*d*` \\*e* <a href='*'>*f*</a>"),
        styled(&[
            ("- a ", PLAIN),
            ("b", STRONG),
            (" ", PLAIN),
            ("c", UNDERLINE),
            (" `*d*` \\*e* <a href='*'>", PLAIN),
            ("f", EM),
            ("</a>", PLAIN)
        ])
    );
    assert_eq!(spans("*a\nb*"), styled(&[("*a\nb*", PLAIN)]));
    // CommonMark §6.1: a backtick run closes only on a run of its length; unclosed, it stays
    // literal, as an unpaired <u> or </u> does. §6.5-6.6: a delimiter inside an autolink or a
    // tag is text. A `<` that starts neither, such as one before a digit, leaves its delimiters
    // free to pair.
    let cases: [(&str, &[(&str, Styles)]); 14] = [
        ("a `b *c*", &[("a `b ", PLAIN), ("c", EM)]),
        ("`a``b *c*", &[("`a``b ", PLAIN), ("c", EM)]),
        ("``a`b *c*`", &[("``a`b *c*`", PLAIN)]),
        ("``a`b`` *c*", &[("``a`b`` ", PLAIN), ("c", EM)]),
        ("a <u>b", &[("a <u>b", PLAIN)]),
        ("a </u>b", &[("a </u>b", PLAIN)]),
        ("`", &[("`", PLAIN)]),
        ("*a <b c=*>", &[("*a <b c=*>", PLAIN)]),
        ("x <br/>*b*", &[("x <br/>", PLAIN), ("b", EM)]),
        ("*x <https://a.b/*>", &[("*x <https://a.b/*>", PLAIN)]),
        ("*x <a*b>", &[("x <a", EM), ("b>", PLAIN)]),
        ("*x <a/*>", &[("x <a/", EM), (">", PLAIN)]),
        ("*x <ab*c>", &[("x <ab", EM), ("c>", PLAIN)]),
        ("*a <1*", &[("a <1", EM)]),
    ];
    for (text, want) in cases {
        assert_eq!(spans(text), styled(want), "{text}");
    }
    // §6.6: CommonMark passes <u> and </u> through as raw HTML.
    assert_eq!(
        commonmark_html("*a <u>b</u>*"),
        "<p><em>a <u>b</u></em></p>\n"
    );
}

/// A `mini_markdown` value is a payload's: a line of emphasis nested 5,000 deep renders, its
/// markup left out.
#[test]
fn a_line_nested_five_thousand_deep_renders() {
    let line = format!("{}{}", "*a ".repeat(5_000), "a* ".repeat(5_000));
    assert_eq!(markdown::plain(&line), "a ".repeat(10_000));
}

/// siros-syntax's ISO schemas and siros-paso's, as a wallet's context holds them.
fn schemas() -> Schemas {
    Schemas::new()
        .source(ISO)
        .and_then(|schemas| schemas.source(SCHEMAS))
        .expect("the schemas")
}

/// A value parsed, or the rule it breaks.
fn shown(schemas: &Schemas, kind: FormattedKind, written: Written<'_>) -> Result<Parsed, Breach> {
    let kinds = Kinds::of(schemas.into()).expect("siros-paso's kinds");
    formatted(kind, written, kinds)
        .expect("the schemas read")
        .map_err(|bad| bad.why)
}

fn text(text: &str) -> Parsed {
    Parsed::Text(text.to_owned())
}

fn url(url: &str) -> Parsed {
    Parsed::Url(url.to_owned())
}

/// The value of a typed kind a parse gave: its schema and its text.
fn value(parsed: &Parsed) -> Option<&Value> {
    match parsed {
        Parsed::Date(value)
        | Parsed::Time(value)
        | Parsed::DateTime(value)
        | Parsed::Currency(value)
        | Parsed::Amount(value) => Some(value),
        Parsed::Text(_)
        | Parsed::Url(_)
        | Parsed::Markdown(_)
        | Parsed::Boolean(_)
        | Parsed::Frequency(_) => None,
    }
}

/// `text`, written without leading zeros when it is digits alone.
fn integer(text: &str) -> String {
    text.parse::<u64>()
        .map_or_else(|_| text.to_owned(), |n| n.to_string())
}

/// The schema that read `parsed` and each of `names` as its fields hold it, digits as their
/// integer; a name the value lacks as `-`.
fn fields(schemas: &Schemas, parsed: &Parsed, names: &[&str]) -> (String, Vec<String>) {
    let value = value(parsed).expect("a typed value");
    let schema = schemas
        .schema(value.schema())
        .expect("the schemas decode")
        .expect("its schema");
    let read = schema
        .try_read(value.text())
        .expect("the schemas decode")
        .expect("its schema reads it");
    let names = names
        .iter()
        .map(|name| {
            schema
                .slot(name)
                .and_then(|slot| read.get(slot))
                .map_or_else(|| "-".to_owned(), |field| integer(&field.to_string()))
        })
        .collect();
    (value.schema().to_owned(), names)
}

/// What a value of a kind parses to: a value of an untyped kind, a typed value's schema and the
/// fields [`names`] gives its kind, or a refusal for the rule it breaks.
enum Want {
    Is(Parsed),
    Reads(&'static str, &'static [&'static str]),
    Refused(Breach),
}

/// The fields a test reads of a typed kind, `-` standing for one the value lacks.
fn names(kind: FormattedKind) -> &'static [&'static str] {
    match kind {
        FormattedKind::Date => &["year", "month", "day"],
        FormattedKind::Time => &["hour", "minute", "second", "offset"],
        FormattedKind::DateTime => &["year", "month", "day", "hour", "minute", "second", "offset"],
        FormattedKind::Currency => &["currency", "units"],
        FormattedKind::CurrencyAmount => &["number", "currency", "units"],
        _ => &[],
    }
}

/// `got` against `want`, for `kind`.
fn check(schemas: &Schemas, kind: FormattedKind, got: Result<Parsed, Breach>, want: Want) -> bool {
    match (got, want) {
        (Ok(got), Want::Is(want)) => got == want,
        (Ok(got), Want::Reads(schema, values)) => {
            fields(schemas, &got, names(kind))
                == (
                    schema.to_owned(),
                    values.iter().map(|v| (*v).to_owned()).collect(),
                )
        }
        (Err(got), Want::Refused(want)) => got == want,
        _ => false,
    }
}

/// PaSO View §3's value kinds: each conforming value parses into the typed value ISO 8601 and
/// ISO 4217 write, the frequency ISO 20022's code names, the boolean answer, or the text as
/// written (a URL's host in RFC 3492's Punycode); each other is refused.
#[test]
fn value_kinds_parse_as_paso_view_section_3_states() {
    use FormattedKind as K;
    use Want::{Is, Reads, Refused};
    use Written::{Boolean as B, Text as T};
    let schemas = schemas();
    let other = siros_openid4vp::json::Node::parse("3").expect("number");
    let raw = |written: &str| Is(text(written));
    let table: [(K, Written<'_>, Want); 31] = [
        (K::Boolean, B(true), Is(Parsed::Boolean(true))),
        (K::Boolean, T("true"), Refused(Breach::NotBoolean)),
        (K::Date, B(true), Refused(Breach::NotString)),
        (
            K::Frequency,
            T("MNTH"),
            Is(Parsed::Frequency(Frequency::Monthly)),
        ),
        (K::Frequency, T("MONTHLY"), Refused(Breach::NotFrequency)),
        (
            K::Date,
            T("2026-09-02"),
            Reads("paso_date", &["2026", "9", "2"]),
        ),
        (
            K::Date,
            T("20260902"),
            Reads("paso_date", &["2026", "9", "2"]),
        ),
        (K::Date, T("2026-02-30"), Refused(Breach::NotDate)),
        (
            K::Time,
            T("10:15:30Z"),
            Reads("paso_time", &["10", "15", "30", "0"]),
        ),
        (K::Time, T("25:00"), Refused(Breach::NotTime)),
        (K::Time, T("10:00+24:00"), Refused(Breach::NotTime)),
        (K::Time, T("10"), Refused(Breach::NotTime)),
        (
            K::DateTime,
            T("2026-06-02T10:15:30+02:00"),
            Reads(
                "paso_date_time",
                &["2026", "6", "2", "10", "15", "30", "120"],
            ),
        ),
        (
            K::DateTime,
            T("2026-06-02 10:15"),
            Refused(Breach::NotDateTime),
        ),
        (K::Currency, T("EUR"), Reads("paso_currency", &["EUR", "2"])),
        (K::Currency, T("EURO"), Refused(Breach::NotCurrency)),
        (
            K::CurrencyAmount,
            T("1234567.50 EUR"),
            Reads("paso_currency_amount", &["1234567.50", "EUR", "2"]),
        ),
        (
            K::CurrencyAmount,
            T("123456.00 EUR"),
            Reads("paso_currency_amount", &["123456.00", "EUR", "2"]),
        ),
        (
            K::CurrencyAmount,
            T("0.50 EUR"),
            Reads("paso_currency_amount", &["0.50", "EUR", "2"]),
        ),
        (
            K::CurrencyAmount,
            T("100 JPY"),
            Reads("paso_currency_amount", &["100", "JPY", "0"]),
        ),
        (
            K::CurrencyAmount,
            T("EUR 45.00"),
            Refused(Breach::NotAmount),
        ),
        (
            K::CurrencyAmount,
            T("49.9 EUR"),
            Refused(Breach::NumberForm { digits: 2 }),
        ),
        (
            K::CurrencyAmount,
            T("49 EUR"),
            Refused(Breach::NumberForm { digits: 2 }),
        ),
        (
            K::CurrencyAmount,
            T("012.00 EUR"),
            Refused(Breach::NumberForm { digits: 2 }),
        ),
        (
            K::CurrencyAmount,
            T("100. JPY"),
            Refused(Breach::NumberForm { digits: 0 }),
        ),
        (
            K::MiniMarkdown,
            T("*a*"),
            Is(Parsed::Markdown("*a*".to_owned())),
        ),
        (
            K::MiniMarkdown,
            Written::Other(&other),
            Refused(Breach::NotString),
        ),
        (K::Text, T("plain"), raw("plain")),
        (
            K::Url,
            T("https://bücher.example/x?q=1"),
            Is(url("https://xn--bcher-kva.example/x?q=1")),
        ),
        (
            K::Url,
            T("https://shop.example/a"),
            Is(url("https://shop.example/a")),
        ),
        (K::Url, T("http://shop.example"), Refused(Breach::NotUrl)),
    ];
    for (kind, written, want) in table {
        let got = shown(&schemas, kind, written);
        let read = got
            .as_ref()
            .ok()
            .filter(|parsed| value(parsed).is_some())
            .map(|parsed| fields(&schemas, parsed, names(kind)));
        assert!(
            check(&schemas, kind, got.clone(), want),
            "{kind:?} {written:?}: {got:?} {read:?}"
        );
    }
}

/// ISO 8601's calendar and clock, RFC 3339 §5.7's leap second at 23:59:60 UTC on a month's last
/// day (IERS Bulletin C 52 placed one at the end of 2016-12-31), and RFC 3492's Punycode.
#[test]
fn calendar_dates_times_and_urls_follow_iso_8601_and_rfc_3492() {
    use FormattedKind as K;
    use Want::{Is, Reads, Refused};
    use Written::Text as T;
    let schemas = schemas();
    let day = |date: &'static [&'static str]| Reads("paso_date", date);
    let cases: [(K, &str, Want); 22] = [
        (K::Date, "2026-01-31", day(&["2026", "1", "31"])),
        (K::Date, "2023-02-28", day(&["2023", "2", "28"])),
        (K::Date, "2026-09/02", Refused(Breach::NotDate)),
        (K::Date, "2026-+1-02", Refused(Breach::NotDate)),
        (K::Date, "2026-13-01", Refused(Breach::NotDate)),
        (K::Date, "2024-02-29", day(&["2024", "2", "29"])),
        (K::Date, "2023-02-29", Refused(Breach::NotDate)),
        (K::Date, "1900-02-29", Refused(Breach::NotDate)),
        (K::Date, "2000-02-29", day(&["2000", "2", "29"])),
        (K::Date, "2026-04-31", Refused(Breach::NotDate)),
        (K::Date, "0000-01-01", Refused(Breach::NotDate)),
        // A leap second needs the date that places it.
        (K::Time, "23:59:60.5-05:30", Refused(Breach::NotTime)),
        (K::Time, "07:05", Reads("paso_time", &["7", "5", "-", "-"])),
        (K::Time, "7:05", Refused(Breach::NotTime)),
        (K::Time, "10:15:30.", Refused(Breach::NotTime)),
        (
            K::DateTime,
            "2016-12-31T23:59:60.5Z",
            Reads(
                "paso_date_time",
                &["2016", "12", "31", "23", "59", "60.5", "0"],
            ),
        ),
        (
            K::DateTime,
            "2016-12-30T23:59:60Z",
            Refused(Breach::NotDateTime),
        ),
        (
            K::DateTime,
            "2016-12-31T23:59:60",
            Refused(Breach::NotDateTime),
        ),
        (
            K::Url,
            "https://user@bücher.example:8443/x",
            Is(url("https://user@xn--bcher-kva.example:8443/x")),
        ),
        (
            K::Url,
            "https://Ü@bücher.example/",
            Is(url("https://Ü@xn--bcher-kva.example/")),
        ),
        (K::Url, "https://shop.example/a b", Refused(Breach::NotUrl)),
        (K::Url, "https://", Refused(Breach::NotUrl)),
    ];
    for (kind, written, want) in cases {
        let got = shown(&schemas, kind, T(written));
        let read = got
            .as_ref()
            .ok()
            .filter(|parsed| value(parsed).is_some())
            .map(|parsed| fields(&schemas, parsed, names(kind)));
        assert!(
            check(&schemas, kind, got.clone(), want),
            "{kind:?} {written:?}: {got:?} {read:?}"
        );
    }
}

/// A value shown alone resolves through a statement carrying its literal as written:
/// siros-openid4vp's statement where one has the kind, else PaSO's.
#[test]
fn a_value_shown_alone_is_a_statement_of_its_literal() {
    use FormattedKind as K;
    use Written::{Boolean as B, Text as T};
    /// A value, the statement's id and its arguments.
    type Case<'a> = (K, Written<'a>, &'a str, &'a [(&'a str, &'a str)]);
    let table: [Case<'_>; 8] = [
        (K::Boolean, B(false), "openid4vp.wallet.no", &[]),
        (K::Frequency, T("QUTR"), "paso.frequency.qutr", &[]),
        (
            K::Date,
            T("20260902"),
            "openid4vp.wallet.date",
            &[("value", "20260902")],
        ),
        (
            K::Time,
            T("07:05"),
            "paso.value.time",
            &[("value", "07:05")],
        ),
        (
            K::DateTime,
            T("2026-06-02T10:15:30+02:00"),
            "openid4vp.wallet.date_time",
            &[("value", "2026-06-02T10:15:30+02:00")],
        ),
        (
            K::Currency,
            T("JPY"),
            "paso.value.currency",
            &[("code", "JPY")],
        ),
        (
            K::CurrencyAmount,
            T("42.50 EUR"),
            "paso.value.amount",
            &[("value", "42.50 EUR")],
        ),
        (
            K::Text,
            T("{0}"),
            "openid4vp.wallet.text",
            &[("value", "{0}")],
        ),
    ];
    let schemas = schemas();
    let kinds = Kinds::of((&schemas).into()).expect("siros-paso's kinds");
    for (kind, written, id, want) in table {
        let Shown::Statement(statement) = formatted(kind, written, kinds)
            .expect("the schemas read")
            .expect("conforms")
            .shown()
        else {
            panic!("{kind:?} {written:?} shows as a statement");
        };
        let args: Vec<(&str, Option<String>)> = want
            .iter()
            .map(|(key, _)| (*key, statement.arg(key).map(ToString::to_string)))
            .collect();
        let want: Vec<(&str, Option<String>)> = want
            .iter()
            .map(|(key, value)| (*key, Some((*value).to_owned())))
            .collect();
        assert_eq!((statement.id(), args), (id, want), "{kind:?} {written:?}");
    }
}
