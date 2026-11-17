//! The Unicode MessageFormat 2 test suite (unicode-org/message-format-wg `test/tests`) over a
//! context of the CLDR tool's formats, [`Numbers`] and the suite's test functions.

use std::fmt::Write as _;

use serde_json::Value as Json;
use siros_i18n::{
    Arg, Bidi, Context, Direction, Formatter, FunctionId, LoadError, Message, Operand, OptionValue,
    Refusal, Resolved, Selection, Setting,
};
use siros_i18n_formats::Numbers;
use siros_syntax::{Field, ISO, Schemas};

/// `:test:function`, `:test:select` and `:test:format`, as the suite's README defines them.
#[derive(Debug, Clone, Copy)]
struct TestFunctions;

const NAMES: [&str; 3] = ["test:function", "test:select", "test:format"];

/// A `:test:*` call's state: its input, its decimal places, and where it fails.
struct State {
    input: String,
    places: u8,
    fails_format: bool,
    fails_select: bool,
}

impl State {
    /// The value of the input.
    fn number(&self) -> f64 {
        self.input.parse().unwrap_or(f64::NAN)
    }

    /// The options a resolved value carries.
    fn options(&self) -> Vec<(String, String)> {
        let fails = match (self.fails_format, self.fails_select) {
            (true, true) => "always",
            (true, false) => "format",
            (false, true) => "select",
            (false, false) => "never",
        };
        vec![
            ("decimalPlaces".to_owned(), self.places.to_string()),
            ("fails".to_owned(), fails.to_owned()),
        ]
    }
}

impl TestFunctions {
    /// The state of a call: the operand's input, and its options, those its value carries
    /// under the call's own.
    fn state(operand: Operand<'_>, own: &[(&str, &str)]) -> Result<State, Refusal> {
        let input = match operand.value {
            Field::Text(text) => text.to_owned(),
            Field::Number(number) => number.written().to_owned(),
            Field::Int(value) => value.to_string(),
        };
        if !number_literal(&input) {
            return Err(Refusal::Operand);
        }
        let mut state = State {
            input,
            places: 0,
            fails_format: false,
            fails_select: false,
        };
        for &(name, text) in operand.options.iter().chain(own) {
            let bad = || Refusal::Option {
                option: name.to_owned(),
            };
            match name {
                "decimalPlaces" => {
                    state.places = match text {
                        "0" => 0,
                        "1" => 1,
                        _ => return Err(bad()),
                    };
                }
                "fails" => {
                    (state.fails_format, state.fails_select) = match text {
                        "always" => (true, true),
                        "format" => (true, false),
                        "select" => (false, true),
                        "never" => (false, false),
                        _ => return Err(bad()),
                    };
                }
                _ => {}
            }
        }
        Ok(state)
    }
}

/// MF2's `number-literal`.
fn number_literal(text: &str) -> bool {
    let rest = text.strip_prefix('-').unwrap_or(text);
    let (int, rest) = rest.split_at(
        rest.find(|c: char| !c.is_ascii_digit())
            .unwrap_or(rest.len()),
    );
    if int.is_empty() || (int.len() > 1 && int.starts_with('0')) {
        return false;
    }
    let rest = match rest.strip_prefix('.') {
        Some(fraction) => {
            let end = fraction
                .find(|c: char| !c.is_ascii_digit())
                .unwrap_or(fraction.len());
            if end == 0 {
                return false;
            }
            &fraction[end..]
        }
        None => rest,
    };
    match rest.strip_prefix(['e', 'E']) {
        Some(exponent) => {
            let digits = exponent.strip_prefix(['+', '-']).unwrap_or(exponent);
            !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
        }
        None => rest.is_empty(),
    }
}

impl Formatter for TestFunctions {
    fn reads(&self, _section: &str) -> bool {
        false
    }

    fn load(
        &mut self,
        _: &str,
        _: &[Setting<'_>],
        _: Direction,
    ) -> Result<(), siros_i18n::FormatRule> {
        Ok(())
    }

    fn function(&self, name: &str) -> Option<FunctionId> {
        let at = NAMES.iter().position(|held| *held == name)?;
        Some(FunctionId(u32::try_from(at).ok()?))
    }

    fn name(&self, function: FunctionId) -> &str {
        NAMES.get(function.0 as usize).copied().unwrap_or_default()
    }

    fn option(&self, _: FunctionId, name: &str, value: OptionValue<'_>) -> Result<(), Refusal> {
        let bad = || Refusal::Option {
            option: name.to_owned(),
        };
        match (name, value.text()) {
            ("decimalPlaces", Some("0" | "1") | None) => Ok(()),
            ("decimalPlaces", Some(_)) => Err(bad()),
            ("fails", Some("never" | "select" | "format" | "always") | None) => Ok(()),
            ("fails", Some(_)) => Err(bad()),
            _ => Ok(()),
        }
    }

    fn literal(&self, _: FunctionId, text: &str) -> Result<(), Refusal> {
        if number_literal(text) {
            Ok(())
        } else {
            Err(Refusal::Operand)
        }
    }

    fn key(&self, _: FunctionId, _: &str) -> Result<(), Refusal> {
        Ok(())
    }

    fn selects(&self, function: FunctionId) -> bool {
        function.0 != 2
    }

    fn resolve(
        &self,
        _: FunctionId,
        operand: Operand<'_>,
        options: &[(&str, &str)],
    ) -> Result<Resolved, Refusal> {
        let state = Self::state(operand, options)?;
        Ok(Resolved::new(state.input.clone(), state.options()))
    }

    fn format(
        &self,
        function: FunctionId,
        operand: Operand<'_>,
        options: &[(&str, &str)],
        out: &mut String,
    ) -> Result<Direction, Refusal> {
        let state = Self::state(operand, options)?;
        if function.0 == 1 || state.fails_format {
            return Err(Refusal::Option {
                option: "fails".to_owned(),
            });
        }
        let input = state.number();
        if input < 0.0 {
            out.push('-');
        }
        let magnitude = input.abs();
        out.push_str(&magnitude.floor().to_string());
        if state.places == 1 {
            let tenth = ((magnitude - magnitude.floor()) * 10.0).floor();
            out.push('.');
            out.push_str(&tenth.to_string());
        }
        Ok(Direction::Unknown)
    }

    fn select(
        &self,
        function: FunctionId,
        operand: Operand<'_>,
        options: &[(&str, &str)],
    ) -> Result<Selection<'_>, Refusal> {
        let state = Self::state(operand, options)?;
        if function.0 == 2 || state.fails_select {
            return Err(Refusal::Selector);
        }
        let input = state.number();
        Ok(if input == 1.0 && state.places == 1 {
            Selection::new("1.0".to_owned(), Some("1"))
        } else if input == 1.0 {
            Selection::new("1".to_owned(), None)
        } else {
            Selection::new("\u{0}".to_owned(), None)
        })
    }
}

/// A suite case's message: the id `t.m` and the case's parameters.
struct Case {
    args: Vec<(String, Box<dyn Arg>)>,
}

impl Message for Case {
    fn id(&self) -> &str {
        "t.m"
    }

    fn arg(&self, key: &str) -> Option<&dyn Arg> {
        self.args
            .iter()
            .find(|(name, _)| name == key)
            .map(|(_, value)| &**value)
    }
}

/// `message` as a resource value that resolves to its characters: MF2's own escapes kept, any
/// other backslash, every space and tab, and the characters a line takes only escaped written
/// as the resource format's escapes.
fn resource_value(message: &str) -> String {
    let mut value = String::new();
    let mut chars = message.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' => match chars.peek() {
                Some(&next @ ('\\' | '{' | '|' | '}')) => {
                    value.push('\\');
                    value.push(next);
                    chars.next();
                }
                _ => value.push_str("\\x5C"),
            },
            ' ' => value.push_str("\\ "),
            '\t' => value.push_str("\\t"),
            '\n' => value.push_str("\\n"),
            '\r' => value.push_str("\\r"),
            c if c.is_control() || c == '\u{2028}' || c == '\u{2029}' => {
                let code = u32::from(c);
                let _ = write!(value, "\\u{code:04X}");
            }
            c => value.push(c),
        }
    }
    value
}

fn formats(locale: &str) -> Option<String> {
    let language = locale.split('-').next()?;
    let dir = env!("CARGO_MANIFEST_DIR");
    let text = std::fs::read_to_string(format!("{dir}/tests/cldr/{language}.mf2")).ok()?;
    Some(
        text.lines()
            .map(|line| {
                if line.starts_with("@locale") {
                    format!("@locale {locale}\n")
                } else {
                    format!("{line}\n")
                }
            })
            .collect(),
    )
}

/// What the context does with a case.
enum Outcome {
    Load(LoadError),
    Resolve(siros_i18n::ResolveError),
    Text(String),
}

fn run(locale: &str, bidi: Bidi, src: &str, case: &Case) -> Outcome {
    let schemas = Schemas::new().source(ISO).expect("the ISO schemas");
    let mut context = Context::builder()
        .bidi(bidi)
        .schemas(schemas)
        .formatter(Numbers::new())
        .formatter(TestFunctions)
        .build();
    let mut head = format!("@locale {locale}\n");
    if let Some(formats) = formats(locale) {
        if let Some(dir) = formats.lines().find(|line| line.starts_with("@dir")) {
            head.push_str(dir);
            head.push('\n');
        }
        context = match context.module(&formats) {
            Ok(context) => context,
            Err(error) => return Outcome::Load(error),
        };
    }
    let module = format!("{head}---\n[t]\nm = {}\n", resource_value(src));
    match context.module(&module) {
        Err(error) => Outcome::Load(error),
        Ok(context) => match context.resolve(case) {
            Ok(text) => Outcome::Text(text.to_string()),
            Err(error) => Outcome::Resolve(error),
        },
    }
}

fn arg(value: &Json) -> Option<Box<dyn Arg>> {
    match value {
        Json::String(text) => Some(Box::new(text.clone())),
        Json::Number(number) => {
            let schemas = Schemas::new().source(ISO).ok()?;
            let decimal = schemas.schema("decimal")?.value(&number.to_string()).ok()?;
            Some(Box::new(decimal))
        }
        Json::Bool(flag) => Some(Box::new(*flag)),
        _ => None,
    }
}

#[test]
#[ignore = "reads the suite from MF2_SUITE"]
fn the_unicode_suite() {
    let root = std::env::var("MF2_SUITE").expect("MF2_SUITE");
    let report = std::env::var("MF2_REPORT").expect("MF2_REPORT");
    let mut out = String::new();
    let mut files: Vec<_> = walk(std::path::Path::new(&root));
    files.sort();
    for file in files {
        let text = std::fs::read_to_string(&file).expect("the file");
        let json: Json = serde_json::from_str(&text).expect("JSON");
        let defaults = json
            .get("defaultTestProperties")
            .cloned()
            .unwrap_or(Json::Null);
        let name = file
            .strip_prefix(&root)
            .unwrap_or(&file)
            .display()
            .to_string();
        for (at, test) in json["tests"].as_array().expect("tests").iter().enumerate() {
            let get = |key: &str| test.get(key).or_else(|| defaults.get(key)).cloned();
            let locale = get("locale")
                .and_then(|l| l.as_str().map(str::to_owned))
                .unwrap_or("en-US".into());
            let bidi = match get("bidiIsolation").as_ref().and_then(Json::as_str) {
                Some("none") => Bidi::None,
                _ => Bidi::Default,
            };
            let src = test["src"].as_str().expect("src");
            let mut args = Vec::new();
            let mut unsupported = false;
            for param in get("params")
                .and_then(|p| p.as_array().cloned())
                .unwrap_or_default()
            {
                let key = param["name"].as_str().expect("name").to_owned();
                match param.get("value").and_then(arg) {
                    Some(value) => args.push((key, value)),
                    None => unsupported = true,
                }
            }
            let exp = get("exp").and_then(|e| e.as_str().map(str::to_owned));
            let errors: Vec<String> = get("expErrors")
                .and_then(|e| e.as_array().cloned())
                .unwrap_or_default()
                .iter()
                .filter_map(|e| e.get("type").and_then(Json::as_str).map(str::to_owned))
                .collect();
            let tags: Vec<String> = get("tags")
                .and_then(|e| e.as_array().cloned())
                .unwrap_or_default()
                .iter()
                .filter_map(|e| e.as_str().map(str::to_owned))
                .collect();
            let outcome = run(&locale, bidi, src, &Case { args });
            let (kind, got) = match &outcome {
                Outcome::Load(e) => ("load", format!("{e:?}")),
                Outcome::Resolve(e) => ("resolve", format!("{e:?}")),
                Outcome::Text(t) => ("text", t.clone()),
            };
            let row = serde_json::json!({
                "file": name, "at": at, "src": src, "locale": locale,
                "exp": exp, "errors": errors, "tags": tags, "unsupported": unsupported,
                "kind": kind, "got": got,
            });
            out.push_str(&row.to_string());
            out.push('\n');
        }
    }
    std::fs::write(report, out).expect("the report");
}

fn walk(dir: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut files = Vec::new();
    for entry in std::fs::read_dir(dir).expect("the directory") {
        let path = entry.expect("an entry").path();
        if path.is_dir() {
            files.extend(walk(&path));
        } else if path.extension().is_some_and(|e| e == "json") {
            files.push(path);
        }
    }
    files
}
