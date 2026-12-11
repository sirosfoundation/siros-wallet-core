//! The CLDR tool's output as a context's formats module.

use std::sync::OnceLock;

use siros_i18n::{Bidi, Context, LoadError};
use siros_i18n_formats::Numbers;
use siros_syntax::{ISO, Schemas, Value};

/// The ISO schemas.
fn iso() -> Schemas {
    Schemas::new().source(ISO).expect("the ISO schemas load")
}

/// The value the ISO schema `kind` reads `text` as; `None` for a text it refuses.
#[allow(dead_code, reason = "each test binary reads its own kinds")]
pub fn read(kind: &str, text: &str) -> Option<Value> {
    static SCHEMAS: OnceLock<Schemas> = OnceLock::new();
    let schemas = SCHEMAS.get_or_init(iso);
    schemas
        .schema(kind)
        .expect("the ISO schemas decode")
        .expect("an ISO schema")
        .try_value(text)
        .expect("the ISO schemas decode")
        .ok()
}

/// The tool's output for `locale`'s language, one of the fixtures in `tests/cldr`, under
/// `@locale {locale}`. `None` for a language without a fixture.
pub fn formats(locale: &str) -> Option<String> {
    let language = locale.split('-').next()?;
    let dir = env!("CARGO_MANIFEST_DIR");
    let text = std::fs::read_to_string(format!("{dir}/tests/cldr/{language}.mf2")).ok()?;
    let mut module = String::with_capacity(text.len());
    for line in text.lines() {
        if line.starts_with("@locale") {
            module.push_str("@locale ");
            module.push_str(locale);
        } else {
            module.push_str(line);
        }
        module.push('\n');
    }
    Some(module)
}

/// A context with `bidi`, the ISO schemas and [`Numbers`], without modules.
#[allow(dead_code, reason = "each test binary builds its own contexts")]
pub fn empty(bidi: Bidi) -> Context<'static> {
    Context::builder()
        .bidi(bidi)
        .schemas(iso())
        .formatter(Numbers::new())
        .build()
}

/// A context in `locale` with `bidi`, the ISO schemas and [`Numbers`]: the fixture's formats when
/// the language has one, then a module of `messages` under the fixture's `@dir`.
#[allow(dead_code, reason = "each test binary builds its own contexts")]
pub fn context(locale: &str, bidi: Bidi, messages: &str) -> Result<Context<'static>, LoadError> {
    let mut context = empty(bidi);
    let mut head = format!("@locale {locale}\n");
    if let Some(formats) = formats(locale) {
        if let Some(dir) = formats.lines().find(|line| line.starts_with("@dir")) {
            head.push_str(dir);
            head.push('\n');
        }
        context = context.module(&formats)?;
    }
    context.module(&format!("{head}---\n{messages}\n"))
}
