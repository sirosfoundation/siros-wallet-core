//! One fixture per refusal, each refused for its rule and no other: the settings of a `[number]`
//! and of a `[formats.<name>]` section, a format's message, and a call's refusals when its
//! module loads and when its message resolves.

use siros_i18n::{
    Bidi, CompileError, Context, FormatRule, LoadError, Refusal, ResolveError, SyntaxRule,
};

use crate::{Given, cldr, english};

/// A `[number]` section without groups and plural rules.
const NUMBER: &str =
    "[number]\ndigits = 0123456789\ndecimal = .\nminus = -\nplus = +\npercent = {0}%\n";

/// A context of the ISO schemas with an English module of each of `modules`' bodies.
fn modules(modules: &[&str]) -> Result<Context<'static>, LoadError> {
    modules
        .iter()
        .try_fold(cldr::empty(Bidi::None), |context, body| {
            context.module(&english(body))
        })
}

/// The refusal of `rule` by the section `section`.
fn format(section: &str, rule: FormatRule) -> LoadError {
    LoadError::Format {
        section: section.to_owned(),
        rule,
    }
}

fn key(key: &str) -> String {
    key.to_owned()
}

fn repeated(name: &str) -> FormatRule {
    FormatRule::Repeated { key: key(name) }
}

fn missing(name: &str) -> FormatRule {
    FormatRule::Missing { key: key(name) }
}

fn text(name: &str) -> FormatRule {
    FormatRule::Text { key: key(name) }
}

fn undefined(name: &str) -> FormatRule {
    FormatRule::Undefined { key: key(name) }
}

fn unknown(setting: &str, name: &str) -> FormatRule {
    FormatRule::Unknown {
        key: key(setting),
        name: key(name),
    }
}

/// The refusal of a call of `function` in the message or format `id`.
fn call(id: &str, function: &str, refusal: Refusal) -> LoadError {
    LoadError::Call {
        id: key(id),
        function: function.to_owned(),
        refusal,
    }
}

fn option(option: &str) -> Refusal {
    Refusal::Option {
        option: option.to_owned(),
    }
}

#[test]
fn each_number_rule_refuses_its_fixture() {
    let cases = [
        (modules(&[NUMBER, NUMBER]), repeated("number")),
        (
            modules(&[&format!("{NUMBER}colour = red")]),
            undefined("colour"),
        ),
        (modules(&[&format!("{NUMBER}minus = -")]), repeated("minus")),
        (
            modules(&["[number]\ndigits = 0123456789\nminus = -\nplus = +"]),
            missing("decimal"),
        ),
        (modules(&[&format!("{NUMBER}groups = 3")]), missing("group")),
        (
            modules(&[
                "[number]\ndigits = 0123456789\ndecimal = .\nminus = -\nplus = +\npercent = %",
            ]),
            text("percent"),
        ),
        (
            modules(&[&format!("{NUMBER}group = ,\ngroups = 0")]),
            text("groups"),
        ),
        (
            modules(&[&format!("{NUMBER}grouping = 0")]),
            text("grouping"),
        ),
        (
            modules(&["[number]\ndigits = 012\ndecimal = .\nminus = -\nplus = +"]),
            text("digits"),
        ),
        (
            modules(&[&format!("{NUMBER}plural.cardinal =\n  one: colour = 1")]),
            text("plural.cardinal"),
        ),
    ];
    for (loaded, rule) in cases {
        assert_eq!(loaded.expect_err("refused"), format("number", rule));
    }
}

#[test]
fn each_format_setting_rule_refuses_its_fixture() {
    let day = |settings: &str| modules(&[&format!("{NUMBER}\n[formats.day]\n{settings}")]);
    let cases = [
        (
            modules(&[&format!(
                "{NUMBER}\n[formats.number]\nof = date\nmessage = {{$year}}"
            )]),
            format("formats.number", repeated("formats.number")),
        ),
        (
            day("of = date\ncolour = red\nmessage = {$year}"),
            format("formats.day", undefined("colour")),
        ),
        (
            day("of = date\nof = date\nmessage = {$year}"),
            format("formats.day", repeated("of")),
        ),
        (
            day("message = {$year}"),
            format("formats.day", missing("of")),
        ),
        (day("of = date"), format("formats.day", missing("message"))),
        (
            day("of = colour\nmessage = {$year}"),
            format("formats.day", unknown("of", "colour")),
        ),
        (
            day("of = date\ndefault = maybe\nmessage = {$year}"),
            format("formats.day", unknown("default", "maybe")),
        ),
        (
            day("of = date\ndefault = time\nmessage = {$year}"),
            format("formats.day", text("default")),
        ),
        (
            day(
                "of = date\ndefault = date\nmessage = {$year}\n\n[formats.other]\nof = date\ndefault = date\nmessage = {$year}",
            ),
            format("formats.other", repeated("default")),
        ),
        (
            day("of = date\noption.length = short short\nmessage = {$year}"),
            format("formats.day", text("option.length")),
        ),
        (
            day("of = date\noption.length = short\noption.length = long\nmessage = {$year}"),
            format("formats.day", repeated("option.length")),
        ),
        (
            day("of = date\noption.year = short long\nmessage = {$year}"),
            format("formats.day", repeated("option.year")),
        ),
        (
            day("of = date\nlet = next = year +\nmessage = {$year}"),
            format("formats.day", text("let")),
        ),
        (
            day("of = date\nlet = next = colour + 1\nmessage = {$year}"),
            format("formats.day", unknown("let", "colour")),
        ),
        (
            day("of = date\nlet = name = colours[month]\nmessage = {$year}"),
            format("formats.day", unknown("let", "colours")),
        ),
        (
            day("of = date\noption.mode = a b\ninherits = colour\nmessage = {$year}"),
            format("formats.day", unknown("inherits", "colour")),
        ),
        (
            day("of = date\noptional.zone = {:colour}\nmessage = {$year}"),
            format("formats.day", unknown("optional.zone", "colour")),
        ),
        (
            day("of = date\noptional.zone = {:date}\nmessage = {$year}"),
            format("formats.day", repeated("optional.zone")),
        ),
        (
            day("of = date\ncheck = colour: 1\nmessage = {$year}"),
            format("formats.day", unknown("check", "colour")),
        ),
        (
            day("of = date\nlet = weekday = 1\nmessage = {$year}"),
            format("formats.day", repeated("weekday")),
        ),
        (
            day("of = date\nlet =\n  year = 1\n  next = 2\n  month = 1\nmessage = {$year}"),
            format("formats.day", text("let")),
        ),
        // A replaced field that the schema's check refuses for every value.
        (
            day("of = date\nlet = month = 13\nmessage = {$year}"),
            format("formats.day", text("let")),
        ),
    ];
    for (loaded, expected) in cases {
        assert_eq!(loaded.expect_err("refused"), expected);
    }
}

#[test]
fn each_format_message_rule_refuses_its_fixture() {
    let stamp = |of: &str, message: &str| {
        let body =
            format!("[formats.stamp]\nof = {of}\noption.width = short wide\nmessage = {message}");
        cldr::context("en", Bidi::None, &body)
    };
    let cases = [
        (
            stamp("date", "{$colour}"),
            LoadError::Variable {
                id: key("formats.stamp"),
                variable: key("colour"),
            },
        ),
        (
            stamp("date", "{$hour :number}"),
            LoadError::Variable {
                id: key("formats.stamp"),
                variable: key("hour"),
            },
        ),
        (
            stamp("date", "{$year :colour}"),
            LoadError::Function {
                id: key("formats.stamp"),
                function: key("colour"),
            },
        ),
        (
            stamp("date", "{:number}"),
            call("formats.stamp", "number", Refusal::Operand),
        ),
        (
            stamp("date", "{:date length=$width}"),
            call("formats.stamp", "date", option("length")),
        ),
        (
            stamp("date", "{:date length=$year}"),
            call("formats.stamp", "date", option("length")),
        ),
        (
            cldr::context(
                "en",
                Bidi::None,
                "[formats.stamp]\nof = date\noption.mode = plural ordinal\nmessage = {$year :number select=$mode}",
            ),
            call("formats.stamp", "number", option("select")),
        ),
        // A schema's texts feed only a format's option that takes that schema's texts.
        (
            cldr::context(
                "en",
                Bidi::None,
                "[formats.stamp]\nof = date\noptional.w = {:offset}\nmessage = {$year :number minimumFractionDigits=$w}",
            ),
            call("formats.stamp", "number", option("minimumFractionDigits")),
        ),
        (
            stamp("date", "{#b}{$year}{/b}"),
            // The message is the body's fourth line, after the module's three-line head.
            LoadError::Syntax {
                line: 7,
                rule: SyntaxRule::Markup {
                    id: key("formats.stamp"),
                    markup: key("b"),
                },
            },
        ),
    ];
    for (loaded, expected) in cases {
        assert_eq!(loaded.expect_err("refused"), expected);
    }
}

#[test]
fn each_call_rule_refuses_its_fixture_when_its_module_loads() {
    let cases = [
        (
            "hello = {|abc| :number}",
            call("hello", "number", Refusal::Operand),
        ),
        (
            "hello = .local $c = {|abc| :number} {{{$c :integer}}}",
            call("hello", "integer", Refusal::Operand),
        ),
        (
            "hello = {|1| :number signDisplay=sometimes}",
            call("hello", "number", option("signDisplay")),
        ),
        (
            "hello = {|1| :number colour=red}",
            call("hello", "number", option("colour")),
        ),
        (
            "hello = {$n :number select=$s}",
            call("hello", "number", option("select")),
        ),
        (
            "hello = {$a :currency currencyDisplay=wide}",
            call("hello", "currency", option("currencyDisplay")),
        ),
        (
            "hello = {$a :currency colour=red}",
            call("hello", "currency", option("colour")),
        ),
        (
            "hello = {|2026-13-01| :date}",
            call("hello", "date", Refusal::Operand),
        ),
        ("hello = {:date}", call("hello", "date", Refusal::Operand)),
        // `time_zone` reads `input`, `UTC` and `±hh:mm`.
        (
            "hello = {$d :time timeZone=|Europe/Paris|}",
            call("hello", "time", option("timeZone")),
        ),
        (
            "hello = {$d :date length=$l}",
            call("hello", "date", option("length")),
        ),
        (
            "hello = .input {$n :number} .match $n x {{x}} * {{other}}",
            call("hello", "number", Refusal::Key { key: key("x") }),
        ),
        (
            "hello = .input {$d :date} .match $d x {{x}} * {{other}}",
            call("hello", "date", Refusal::Selector),
        ),
    ];
    for (body, expected) in cases {
        let loaded = cldr::context("en", Bidi::None, body);
        assert_eq!(loaded.expect_err("refused"), expected, "{body}");
    }
}

#[test]
fn each_call_rule_refuses_its_fixture_when_its_message_resolves() {
    let body = "\
day = {$d :date}
clock = {$d :time}
zoned = {$d :time timeZoneStyle=short}
input = {$d :time timeZone=input}
count = {$n :number}
paid = {$a :currency currencyDisplay=$w}
moved = .local $n = {5 :currency currency=EUR} {{{$n :currency currency=USD}}}
bumped = {$d :bump}
coded = {$n :coded currency=XXX}
held = {$a :coded}
zone = {$d :zone z=|+13:00|}

[formats.bump]
of = date
let = day = day + 1
message = {$day}

[formats.coded]
of = amount
reads = decimal
field.currency = currency_code
check = currency: currency != 'XXX'
message = {$number}

[formats.zone]
of = date
optional.z = {:time_zone}
check = to_hours: to_hours < 12
message = {$year}";
    let context = cldr::context("en", Bidi::None, body).expect("the modules load");
    let operand = |id: &str, function: &str| ResolveError::Operand {
        id: key(id),
        function: key(function),
    };
    let euros = cldr::read("amount", "5 EUR").expect("an amount");
    let option = |id: &str, function: &str, option: &str| ResolveError::Option {
        id: key(id),
        function: key(function),
        option: key(option),
    };
    let cases = [
        (
            Given::new("day").with("d", String::from("2026-13-01")),
            operand("day", "date"),
        ),
        (
            Given::new("clock").with("d", cldr::read("amount", "5 EUR").expect("an amount")),
            operand("clock", "time"),
        ),
        // `timeZone=input` on a value without an offset (spec/functions/datetime.md, "Date and
        // Time Override Options").
        (
            Given::new("input").with("d", cldr::read("offset_time", "09:05").expect("a time")),
            operand("input", "time"),
        ),
        (
            Given::new("zoned").with("d", cldr::read("offset_time", "09:05").expect("a time")),
            operand("zoned", "time"),
        ),
        (
            Given::new("count").with("n", String::from("abc")),
            operand("count", "number"),
        ),
        (
            Given::new("paid")
                .with("a", euros)
                .with("w", String::from("wide")),
            option("paid", "currency", "currencyDisplay"),
        ),
        // `currency` overrides the currency of a `:currency` value (spec/functions/number.md
        // "`:currency` Operands").
        (Given::new("moved"), option("moved", "currency", "currency")),
        // A replaced field passes the schema's checks again: 2024-02-30 is no date.
        (
            Given::new("bumped").with("d", cldr::read("date", "2024-02-29").expect("a date")),
            operand("bumped", "bump"),
        ),
        // A check that options alone reach refuses the option: a `field.` option's field and
        // the fields of an option's schema; one the operand reaches refuses the operand.
        (
            Given::new("coded").with("n", 42),
            option("coded", "coded", "currency"),
        ),
        (
            Given::new("held").with("a", cldr::read("amount", "42 XXX").expect("an amount")),
            operand("held", "coded"),
        ),
        (
            Given::new("zone").with("d", cldr::read("date", "2024-02-29").expect("a date")),
            option("zone", "zone", "z"),
        ),
    ];
    for (given, expected) in cases {
        assert_eq!(context.resolve(&given).expect_err("refused"), expected);
    }
    // `moved` names no argument, so a catalog holds its text: the compile raises the refusal
    // the context resolves it to.
    assert_eq!(
        context.compile(&[]),
        Err(CompileError::Unresolved {
            cause: option("moved", "currency", "currency")
        })
    );
}
