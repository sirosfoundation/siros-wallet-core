//! A context: the modules of one locale, which resolve a message's id and arguments into text.

use crate::args::Args;
use crate::compile;
#[cfg(feature = "check")]
use crate::error::CheckError;
use crate::error::{Fault, LoadError, ResolveError};
use crate::format::Formatters;
use crate::formats::{Format, section_rule};
use crate::formatter::Formatter;
use crate::locale::LocaleTag;
use crate::message::Message;
use crate::messages::{Messages, Prefix};
use crate::mf2;
use crate::resource;
use crate::text::Text;
use siros_syntax::source::Section;

/// How a context isolates a placeholder's text from the text around it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Bidi {
    /// MF2's Default Bidi Strategy (spec/formatting.md "Handling Bidirectional Text"): a
    /// placeholder stands between U+2066, U+2067 or U+2068 and U+2069 by its value's direction.
    /// A left-to-right value in a left-to-right message stands alone.
    #[default]
    Default,
    /// Each placeholder's text as formatted.
    None,
}

/// The formatters and the bidi strategy of a [`Context`] to build.
#[derive(Debug, Clone, Default)]
pub struct Builder {
    bidi: Bidi,
    formatters: Formatters,
}

impl Builder {
    /// The builder, its context isolating placeholders by `bidi`.
    #[must_use]
    pub fn bidi(self, bidi: Bidi) -> Self {
        Self { bidi, ..self }
    }

    /// The builder with `formatter` after the formatters given before: a function name or a
    /// type's default an earlier formatter defines stays the earlier one's.
    #[must_use]
    pub fn formatter(mut self, formatter: impl Formatter) -> Self {
        self.formatters.push(Box::new(formatter));
        self
    }

    /// The builder with `schemas`: the kinds of values the crates of the wallet define, which
    /// the modules' `[tables]`, `[schemas.<name>]` and `[formats.<name>]` sections add to and
    /// write.
    #[must_use]
    pub fn schemas(mut self, schemas: siros_syntax::Schemas) -> Self {
        self.formatters.schemas = schemas;
        self
    }

    /// The context, without modules.
    #[must_use]
    pub fn build(self) -> Context {
        Context {
            locale: None,
            bidi: self.bidi,
            formatters: self.formatters,
            messages: Messages::default(),
            #[cfg(feature = "check")]
            unnormalized: Vec::new(),
        }
    }
}

/// The modules of one locale, each a W3C message resource of MF2 messages and of the settings
/// of its formatters, which define the functions beyond `:string` and the one each argument type
/// takes by default. [`Context::resolve`] resolves a [`Message`]'s id and arguments into a
/// [`Text`].
#[derive(Debug, Clone, Default)]
pub struct Context {
    locale: Option<LocaleTag>,
    bidi: Bidi,
    formatters: Formatters,
    messages: Messages,
    /// Each message, by its id, whose wording writes a name, an identifier, a key or a literal
    /// outside NFC, and the first such text, in load order.
    #[cfg(feature = "check")]
    unnormalized: Vec<(String, crate::mf2::nfc::Unnormalized)>,
}

impl Context {
    /// A context without modules or formatters, which isolates placeholders by MF2's Default
    /// Bidi Strategy: every argument takes `:string`.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The builder of a context with formatters or another bidi strategy.
    #[must_use]
    pub fn builder() -> Builder {
        Builder::default()
    }

    /// The context with the resource `source` loaded whole: its `@locale`, which the first
    /// module sets and every later one repeats, its `@dir`, the sections its formatters read,
    /// and its messages, each id its section's prefix, a dot and the entry's key. A section a
    /// formatter reads gives it its settings before the module's messages compile, so a message
    /// calls the functions of the sections loaded before it or in its own module.
    ///
    /// # Errors
    ///
    /// The [`LoadError`] of the first rule the module breaks: its syntax and MF2's, its
    /// locale, an id the context holds, a section its formatter refuses, a function no
    /// formatter defines, or a call its function refuses.
    pub fn module(mut self, source: &str) -> Result<Self, LoadError> {
        let resource = resource::parse(source)?;
        match (&resource.locale, &self.locale) {
            (Some(locale), None) => self.locale = Some(locale.clone()),
            (Some(locale), Some(context)) if locale == context => {}
            (locale, context) => {
                return Err(LoadError::Locale {
                    locale: locale.clone(),
                    context: context.clone(),
                });
            }
        }
        let mut messages: Vec<Section<'_>> = Vec::with_capacity(resource.sections.len());
        for Section { name, settings } in resource.sections {
            let Some(name) = name else {
                messages.push(Section { name, settings });
                continue;
            };
            let refused = |rule| LoadError::Format {
                section: name.to_string(),
                rule,
            };
            if name == "tables" || name.starts_with("schemas.") {
                self.formatters
                    .schemas
                    .section(&name, settings)
                    .map_err(|error| refused(section_rule(&name, error)))?;
                continue;
            }
            if let Some(format) = name.strip_prefix("formats.") {
                let format = Format::load(format, &settings, resource.direction, &self.formatters)?;
                #[cfg(feature = "check")]
                if let Some(unnormalized) = format.unnormalized.clone() {
                    self.unnormalized.push((name.to_string(), unnormalized));
                }
                self.formatters.define(format);
                continue;
            }
            let read = self
                .formatters
                .load(&name, &settings, resource.direction)
                .map_err(refused)?;
            if !read {
                messages.push(Section {
                    name: Some(name),
                    settings,
                });
            }
        }
        for section in messages {
            let (prefix, name) = match &section.name {
                Some(name) => (self.messages.section(name), Some(name)),
                None => (Prefix::NONE, None),
            };
            for entry in &section.settings {
                let id = || match name {
                    Some(name) => format!("{name}.{}", entry.key),
                    None => entry.key.to_string(),
                };
                let slot = self.messages.slot(prefix, &entry.key);
                if slot.is_some() {
                    return Err(LoadError::Repeated { id: id() });
                }
                let at = |fault: Fault| fault.at(&id(), entry.line);
                let parsed = mf2::parse::parse(&entry.text).map_err(at)?;
                #[cfg(feature = "check")]
                if let Some(unnormalized) = parsed.unnormalized.clone() {
                    self.unnormalized.push((id(), unnormalized));
                }
                let message = mf2::valid::Valid::of(&parsed)
                    .and_then(|valid| {
                        compile::compile(&valid, resource.direction, &self.formatters, None)
                    })
                    .map_err(at)?;
                *slot = Some(Box::new(message));
            }
        }
        Ok(self)
    }

    /// The first module's `@locale`; `None` before the first module.
    #[must_use]
    pub fn locale(&self) -> Option<&LocaleTag> {
        self.locale.as_ref()
    }

    /// The kinds of values the context formats: its builder's schemas and those its modules
    /// define. A crate that makes a [`Value`](siros_syntax::Value) to resolve reads it with
    /// these, so its formats take what the schema read.
    #[must_use]
    pub fn schemas(&self) -> &siros_syntax::Schemas {
        &self.formatters.schemas
    }

    /// The message's id worded by the context's modules, over the arguments the wording names,
    /// each asked for by its key as the wording spells it. A call formats its argument by the
    /// function it names; a placeholder, a declaration or a selector that names none, by the
    /// default function of the argument's type, `:string` where no formatter gives one.
    ///
    /// # Errors
    ///
    /// [`ResolveError`] for an id no module words, an argument whose `Display` fails, an
    /// argument the wording reads and the message lacks, a function that takes no value of the
    /// argument's type, a selector or a key its type's default refuses, and a value or an option
    /// text a function refuses.
    pub fn resolve(&self, message: &dyn Message) -> Result<Text, ResolveError> {
        let id = message.id();
        let unknown = || ResolveError::Unknown { id: id.to_owned() };
        let worded = self.messages.find(id).ok_or_else(unknown)?;
        let args = Args::of(message, worded.arguments()).map_err(|key| ResolveError::Argument {
            id: id.to_owned(),
            key: key.to_owned(),
        })?;
        worded.resolve(id, &args, &self.formatters, self.bidi, None)
    }

    /// The wallet's completeness test: every error and statement the binary links has a wording
    /// that names only its arguments, in its `.input` declarations and in each variable no
    /// declaration binds; and every wording and format writes its variable names, identifiers,
    /// variant keys and literals in NFC, which MF2 compares them in. It reads the rows the derives register
    /// under `check` (siros-explain's for errors, this crate's for statements).
    ///
    /// # Errors
    ///
    /// [`CheckError::Name`], [`CheckError::Identifier`], [`CheckError::Key`] and
    /// [`CheckError::Literal`] for the first
    /// message, in load order, that writes one outside NFC; then the first of
    /// [`CheckError::Repeated`] for two rows of one id, [`CheckError::Unworded`] for a row no
    /// module words, and [`CheckError::Unknown`] for a wording that names an argument its row
    /// lacks, each over the rows in the order of their ids.
    #[cfg(feature = "check")]
    pub fn check(&self) -> Result<(), CheckError> {
        use crate::mf2::nfc::Unnormalized;
        match self.unnormalized.first().cloned() {
            None => {}
            Some((id, Unnormalized::Name(name))) => return Err(CheckError::Name { id, name }),
            Some((id, Unnormalized::Identifier(identifier))) => {
                return Err(CheckError::Identifier { id, identifier });
            }
            Some((id, Unnormalized::Key(key))) => return Err(CheckError::Key { id, key }),
            Some((id, Unnormalized::Literal(literal))) => {
                return Err(CheckError::Literal { id, literal });
            }
        }
        let mut rows: Vec<(&'static str, &'static [&'static str])> = siros_explain::check::rows()
            .map(|row| (row.id, row.keys))
            .chain(crate::check::rows().map(|row| (row.id, row.keys)))
            .collect();
        rows.sort_unstable_by_key(|(id, _)| *id);
        let repeated = rows.windows(2).find_map(|pair| match pair {
            [(a, _), (b, _)] if a == b => Some(*a),
            _ => None,
        });
        if let Some(id) = repeated {
            return Err(CheckError::Repeated { id: id.to_owned() });
        }
        let mut worded = Vec::with_capacity(rows.len());
        for (id, keys) in &rows {
            let found = self.messages.find(id).ok_or_else(|| CheckError::Unworded {
                id: (*id).to_owned(),
            })?;
            worded.push((id, keys, found));
        }
        for (id, keys, found) in worded {
            if let Some(key) = found.arguments().find(|key| !keys.iter().any(|k| k == key)) {
                return Err(CheckError::Unknown {
                    id: (*id).to_owned(),
                    key: key.to_owned(),
                });
            }
        }
        Ok(())
    }
}
