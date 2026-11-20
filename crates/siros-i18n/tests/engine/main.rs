//! The context's rules: each load and resolution refusal names its fixture's rule, the writer
//! refuses each message and held text of another shape than a load gives it, `:string`'s values
//! isolate by MF2's Default Bidi Strategy, markup styles the spans and the writer refuses markup
//! that does not nest, a derived statement gives its named fields, and a language tag takes RFC
//! 5646's case.

mod locale;
mod refusals;
mod shapes;
mod statements;
mod text;

use siros_i18n::{Arg, Message};

siros_i18n::scope!("fixture");

/// A message of any id and arguments, each argument's value its text.
pub struct Given {
    pub id: &'static str,
    pub args: Vec<(&'static str, String)>,
}

impl Given {
    /// The message `id` without arguments.
    pub fn bare(id: &'static str) -> Self {
        Self {
            id,
            args: Vec::new(),
        }
    }

    /// The message `id` with one argument.
    pub fn with(id: &'static str, key: &'static str, text: &str) -> Self {
        Self {
            id,
            args: vec![(key, text.to_owned())],
        }
    }
}

impl Message for Given {
    fn id(&self) -> &str {
        self.id
    }

    fn arg(&self, key: &str) -> Option<&dyn Arg> {
        self.args
            .iter()
            .find(|(given, _)| *given == key)
            .map(|(_, text)| text as &dyn Arg)
    }
}

/// A module of `body` in English, left to right.
pub fn english(body: &str) -> String {
    format!("@locale en\n@dir ltr\n---\n{body}\n")
}
