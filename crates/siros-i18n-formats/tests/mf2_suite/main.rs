//! The Unicode MessageFormat 2 test suite (unicode-org/message-format-wg `test/tests` at
//! 16372a6a, in `suite/` under its license) over a context of the CLDR tool's formats,
//! [`Numbers`] and the suite's test functions. Every case passes except those [`LISTED`]
//! names; each listed case fails as its class says. Each case that loads resolves the same
//! from the catalogs its context compiles: a base that holds the case's text, and a layer over
//! the locale's base.

#[path = "../support/cldr.rs"]
mod cldr;
mod functions;
mod listed;

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use serde_json::Value as Json;
use siros_i18n::{
    Arg, Bidi, CheckError, Context, Functions, LoadError, Message, Refusal, ResolveError,
    SyntaxRule, Window,
};
use siros_i18n_formats::Numbers;
use siros_syntax::{ISO, Schemas};

use functions::TestFunctions;
use listed::{LISTED, Listed};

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
                write!(value, "\\u{:04X}", u32::from(c)).expect("a string takes the text");
            }
            c => value.push(c),
        }
    }
    value
}

/// The context of `locale` and `bidi`, with the CLDR fixture of its language loaded where the
/// tool writes one, else a module of its locale alone, and the `@dir` line its case modules
/// repeat. The suite's `ar` and `und`
/// cases call only `:string` and the test functions.
fn context(locale: &str, bidi: Bidi, schemas: &Schemas) -> (Context<'static>, String) {
    let mut context = Context::builder()
        .bidi(bidi)
        .schemas(schemas.clone())
        .formatter(Numbers::new())
        .formatter(TestFunctions)
        .build();
    let mut head = format!("@locale {locale}\n");
    if let Some(formats) = cldr::formats(locale) {
        if let Some(dir) = formats.lines().find(|line| line.starts_with("@dir")) {
            head.push_str(dir);
            head.push('\n');
        }
        context = context.module(&formats).expect("the CLDR fixture loads");
    } else {
        context = context
            .module(&format!("{head}---\n"))
            .expect("the locale loads");
    }
    (context, head)
}

/// The formatters a catalog opens over: those [`context`] gives.
fn functions() -> Functions {
    Functions::new()
        .formatter(Numbers::new())
        .formatter(TestFunctions)
}

/// What `context` resolves `case` to.
fn resolved(context: &Context<'_>, case: &dyn Message) -> Outcome {
    match context.resolve(case) {
        Ok(text) => Outcome::Text(text.to_string()),
        Err(error) => Outcome::Resolve(error),
    }
}

/// The context the base catalog `window` holds.
fn opened(window: Window<'_>) -> Context<'_> {
    Context::open(window, functions()).expect("the base opens")
}

/// `catalog` with its held table emptied: each resolution decodes its message's body. The
/// header's 32nd to 36th bytes count the held texts.
fn bodies(mut catalog: Vec<u8>) -> Vec<u8> {
    catalog
        .get_mut(32..36)
        .expect("a header")
        .copy_from_slice(&0_u32.to_le_bytes());
    catalog
}

/// How the catalogs resolve a case its context loaded as `loaded`: from the base `loaded`
/// compiles holding the case's text, from that base with no text held, and from the layer of
/// the case's module, with no text held, over the base of the locale, `base` compiled from
/// `context`. `None` where each resolves as the context.
fn differs(
    context: &Context<'static>,
    base: &[u8],
    module: &str,
    loaded: &Context<'static>,
    case: &dyn Message,
) -> Option<String> {
    let expected = format!("{:?}", resolved(loaded, case));
    let whole = loaded.compile(&[case]).expect("the context compiles");
    let window = Window::whole(&whole).expect("a window");
    let from_held = format!("{:?}", resolved(&opened(window), case));
    let whole = bodies(whole);
    let window = Window::whole(&whole).expect("a window");
    let from_body = format!("{:?}", resolved(&opened(window), case));
    let over = Context::over(context)
        .module(module)
        .expect("the case loads over the base");
    let layer = bodies(over.compile(&[]).expect("the layer compiles"));
    let layers = [Window::whole(&layer).expect("a window")];
    let base = opened(Window::whole(&base).expect("a window"));
    let layered = layers
        .into_iter()
        .try_fold(Context::layering(&base), siros_i18n::Layering::layer)
        .expect("the layer opens")
        .context();
    let from_layer = format!("{:?}", resolved(&layered, case));
    let same = [&from_held, &from_body, &from_layer]
        .iter()
        .all(|from| **from == expected);
    (!same).then(|| {
        format!(
            "loaded {expected}, the base held {from_held}, its bodies {from_body}, the layer {from_layer}"
        )
    })
}

/// What the context does with a case.
#[derive(Debug)]
enum Outcome {
    Load(LoadError),
    Resolve(ResolveError),
    Text(String),
}

/// The MF2 error class (test/README.md "Error Codes") a refusal names; `None` for a refusal
/// MF2 defines no class for.
fn class(outcome: &Outcome) -> Option<&'static str> {
    let refusal = |refusal: &Refusal| match refusal {
        Refusal::Operand => "bad-operand",
        Refusal::Option { .. } => "bad-option",
        Refusal::Key { .. } => "bad-variant-key",
        Refusal::Selector => "bad-selector",
    };
    match outcome {
        Outcome::Text(_) => None,
        Outcome::Load(LoadError::Syntax { rule, .. }) => match rule {
            SyntaxRule::Message { .. } => Some("syntax-error"),
            SyntaxRule::VariantKeyMismatch { .. } => Some("variant-key-mismatch"),
            SyntaxRule::MissingFallbackVariant { .. } => Some("missing-fallback-variant"),
            SyntaxRule::MissingSelectorAnnotation { .. } => Some("missing-selector-annotation"),
            SyntaxRule::DuplicateDeclaration { .. } => Some("duplicate-declaration"),
            SyntaxRule::DuplicateOptionName { .. } => Some("duplicate-option-name"),
            SyntaxRule::DuplicateVariant { .. } => Some("duplicate-variant"),
            SyntaxRule::MarkupOption { .. } => Some("bad-option"),
            _ => None,
        },
        Outcome::Load(LoadError::Function { .. }) => Some("unknown-function"),
        Outcome::Load(LoadError::Call { refusal: r, .. }) => Some(refusal(r)),
        Outcome::Load(_) => None,
        Outcome::Resolve(error) => match error {
            ResolveError::Unresolved { .. } => Some("unresolved-variable"),
            ResolveError::Operand { .. } => Some("bad-operand"),
            ResolveError::Option { .. } => Some("bad-option"),
            ResolveError::Selector { .. } => Some("bad-selector"),
            _ => None,
        },
    }
}

/// A suite case, with the test properties its file defaults.
struct Test<'a> {
    file: String,
    index: usize,
    test: &'a Json,
    defaults: &'a Json,
}

impl Test<'_> {
    fn get(&self, key: &str) -> Option<&Json> {
        self.test.get(key).or_else(|| self.defaults.get(key))
    }

    fn src(&self) -> &str {
        self.test["src"].as_str().expect("a source")
    }

    fn exp(&self) -> Option<&str> {
        self.get("exp").map(|exp| exp.as_str().expect("a text"))
    }

    fn errors(&self) -> Vec<&str> {
        let errors = self.get("expErrors").and_then(Json::as_array);
        errors
            .into_iter()
            .flatten()
            .map(|error| error["type"].as_str().expect("an error type"))
            .collect()
    }

    fn locale(&self) -> &str {
        self.get("locale")
            .map_or("en-US", |locale| locale.as_str().expect("a locale"))
    }

    fn bidi(&self) -> Bidi {
        match self
            .get("bidiIsolation")
            .map(|bidi| bidi.as_str().expect("a strategy"))
        {
            None | Some("default") => Bidi::Default,
            Some("none") => Bidi::None,
            Some(other) => panic!("{}#{}: bidiIsolation {other}", self.file, self.index),
        }
    }

    fn case(&self, schemas: &Schemas) -> Case {
        let params = self.get("params").and_then(Json::as_array);
        let args = params.into_iter().flatten().map(|param| {
            let name = param["name"].as_str().expect("a name").to_owned();
            let value: Box<dyn Arg> = match &param["value"] {
                Json::String(text) => Box::new(text.clone()),
                Json::Number(number) => Box::new(
                    schemas
                        .schema("decimal")
                        .expect("the ISO decimal")
                        .value(&number.to_string())
                        .expect("a decimal"),
                ),
                Json::Bool(flag) => Box::new(*flag),
                other => panic!("{}#{}: the parameter {other}", self.file, self.index),
            };
            (name, value)
        });
        Case {
            args: args.collect(),
        }
    }

    /// Whether `outcome` is the case's: its text, or a refusal of a class it expects.
    fn passes(&self, outcome: &Outcome) -> bool {
        let errors = self.errors();
        match (outcome, errors.is_empty()) {
            (Outcome::Text(text), true) => self.exp().is_none_or(|exp| exp == text),
            (Outcome::Text(_), false) => false,
            (refused, false) => {
                self.exp().is_none() && class(refused).is_some_and(|class| errors.contains(&class))
            }
            (_, true) => false,
        }
    }
}

/// The suite's files, relative to `root`, in order.
fn files(root: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    let mut dirs = vec![root.to_path_buf()];
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(&dir).expect("the directory") {
            let path = entry.expect("an entry").path();
            if path.is_dir() {
                dirs.push(path);
            } else if path
                .extension()
                .is_some_and(|extension| extension == "json")
            {
                files.push(
                    path.strip_prefix(root)
                        .expect("under the root")
                        .to_path_buf(),
                );
            }
        }
    }
    files.sort();
    files
}

/// Whether the check tool refuses `src` for a name, identifier, key or literal outside NFC.
fn unnormalized(src: &str) -> bool {
    let module = format!("@locale en\n---\n[t]\nm = {}\n", resource_value(src));
    let checked = Context::new()
        .module(&module)
        .map(|context| context.check());
    matches!(
        checked,
        Ok(Err(CheckError::Name { .. }
            | CheckError::Identifier { .. }
            | CheckError::Key { .. }
            | CheckError::Literal { .. }))
    )
}

/// Whether a listed case fails as `listed` says; the reason it does not otherwise.
fn listed_fails(test: &Test<'_>, outcome: &Outcome, listed: Listed) -> Result<(), String> {
    let class = class(outcome);
    let errors = test.errors();
    match listed {
        Listed::Fallback => match (outcome, test.exp()) {
            (Outcome::Text(_), _) => Err("formats".into()),
            (_, None) => Err("the case expects no fallback text".into()),
            _ if class.is_some_and(|class| errors.contains(&class)) => Ok(()),
            _ => Err(format!("{class:?} is none of {errors:?}")),
        },
        Listed::Refused(expected) => match outcome {
            Outcome::Text(_) => Err("formats".into()),
            _ if !errors.is_empty() => Err("the case expects errors".into()),
            _ if class == expected => Ok(()),
            _ => Err(format!("names {class:?}")),
        },
        Listed::Nfc if test.passes(outcome) => Err("passes".into()),
        Listed::Nfc if unnormalized(test.src()) => Ok(()),
        Listed::Nfc => Err("the check tool accepts the source".into()),
        Listed::Implementation if test.passes(outcome) => Err("passes".into()),
        Listed::Implementation => Ok(()),
    }
}

/// A locale and strategy's context: its CLDR fixture loaded, the frontmatter of its cases'
/// modules, and its base catalog.
type Loaded = (Context<'static>, String, Vec<u8>);

#[test]
fn the_unicode_suite() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/mf2_suite/suite");
    let schemas = Schemas::new().source(ISO).expect("the ISO schemas");
    // The context of each locale and strategy a case names, its CLDR fixture loaded once.
    let mut contexts: Vec<((String, Bidi), Loaded)> = Vec::new();
    let mut wrong = String::new();
    let mut seen = Vec::new();
    for file in files(&root) {
        let text = std::fs::read_to_string(root.join(&file)).expect("the file");
        let json: Json = serde_json::from_str(&text).expect("JSON");
        let defaults = json.get("defaultTestProperties").unwrap_or(&Json::Null);
        let file = file.to_str().expect("a UTF-8 path").replace('\\', "/");
        let tests = json["tests"].as_array().expect("tests");
        let mut passed = 0;
        for (index, test) in tests.iter().enumerate() {
            let test = Test {
                file: file.clone(),
                index,
                test,
                defaults,
            };
            let key = (test.locale().to_owned(), test.bidi());
            let at = match contexts.iter().position(|(held, _)| *held == key) {
                Some(at) => at,
                None => {
                    let (context, head) = context(test.locale(), test.bidi(), &schemas);
                    let base = context.compile(&[]).expect("the locale's context compiles");
                    contexts.push((key, (context, head, base)));
                    contexts.len() - 1
                }
            };
            let (context, head, base) = &contexts[at].1;
            let module = format!("{head}---\n[t]\nm = {}\n", resource_value(test.src()));
            let case = test.case(&schemas);
            let outcome = match context.clone().module(&module) {
                Err(error) => Outcome::Load(error),
                Ok(loaded) => {
                    if let Some(why) = differs(context, base, &module, &loaded, &case) {
                        writeln!(wrong, "{file}#{index}: {why}").expect("a string takes the text");
                    }
                    resolved(&loaded, &case)
                }
            };
            let listed = LISTED
                .iter()
                .find(|(at, number, _)| *at == file && *number == index);
            let verdict = match listed {
                None if test.passes(&outcome) => Ok(()),
                None => Err("fails unlisted".to_owned()),
                Some(&(_, _, listed)) => {
                    seen.push((file.clone(), index));
                    listed_fails(&test, &outcome, listed)
                }
            };
            match verdict {
                Ok(()) => passed += usize::from(listed.is_none()),
                Err(why) => writeln!(
                    wrong,
                    "{file}#{index} {listed:?}: {why}: {:?} gives {outcome:?}",
                    test.src()
                )
                .expect("a string takes the text"),
            }
        }
        println!("{file}: {passed} of {} pass", tests.len());
    }
    for (file, index, _) in LISTED {
        if !seen
            .iter()
            .any(|(at, number)| at == file && number == index)
        {
            writeln!(wrong, "{file}#{index} is listed and absent")
                .expect("a string takes the text");
        }
    }
    assert!(wrong.is_empty(), "{wrong}");
}
