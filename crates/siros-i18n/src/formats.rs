//! A `[formats.<name>]` section: the function `:<name>`, which writes a value by a message
//! whose arguments are the value's fields.
//!
//! - `of` (required): the schema whose values it writes, and which reads a text operand.
//! - `default`: `yes` makes it the format a value of that schema takes where the wording names
//!   no function; one format per schema is.
//! - `option.<name>`: an option a call may give, its values listed, the default first.
//! - `let`: fields computed from the value's fields, the options and the tables, one
//!   `field = expression` per line, in the schema's expression language.
//! - `message` (required): the MessageFormat 2 message. Its variables are the schema's fields,
//!   the options and the `let` fields. A call without an operand, `{:date}`, applies a format
//!   defined before to the same value.
//!
//! The section loads whole: the load refuses a setting it does not take, a schema, field, table
//! or variable that is not defined, and a call the called function refuses.

use siros_syntax::source::Setting;
use siros_syntax::{Field, Fields, Rules, Schema, SchemaError, Schemas};

use crate::args::Args;
use crate::chain::Failure;
use crate::compile::{self, Compiled};
use crate::context::Bidi;
use crate::error::{FormatRule, LoadError, Refusal};
use crate::format::Formatters;
use crate::formatter::Direction;
use crate::mf2;
use crate::scope::Object;

/// An option a format declares: its name and its values, the default first.
pub(crate) type Choice = (Box<str>, Vec<Box<str>>);

/// What a format's message may name.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Frame<'a> {
    /// Every variable: the schema's fields, the options and the `let` fields.
    pub(crate) names: &'a [&'a str],
    /// The schema's fields.
    pub(crate) fields: &'a [&'a str],
    /// The options.
    pub(crate) options: &'a [Choice],
}

/// A format. Its message reads a frame: the fields of its schema by slot, then its options,
/// then its `let` fields.
#[derive(Debug, Clone)]
pub(crate) struct Format {
    pub(crate) name: Box<str>,
    pub(crate) of: Box<str>,
    pub(crate) default: bool,
    direction: Direction,
    options: Vec<Choice>,
    rules: Rules,
    /// The fields of the value it reads, those of the formats it applies included.
    reads: Vec<Box<str>>,
    /// Whether it reads each field of its schema, by slot.
    read: Box<[bool]>,
    /// The frame slot of each argument of its message, in the message's order.
    slots: Box<[usize]>,
    /// The frame's size.
    size: usize,
    message: Compiled,
}

/// What a format writes: a text its schema reads, or the fields a schema read.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Written<'a> {
    Text(&'a str),
    Fields(Schema<'a>, &'a Fields<'a>),
}

/// The rule of a `let` the schema engine refuses.
fn rule(error: SchemaError) -> FormatRule {
    let key = "let".to_owned();
    match error {
        SchemaError::Unknown { name, .. } => FormatRule::Unknown { key, name },
        SchemaError::Repeated { field, .. } => FormatRule::Repeated { key: field },
        SchemaError::Source { .. }
        | SchemaError::Section { .. }
        | SchemaError::Table { .. }
        | SchemaError::Setting { .. }
        | SchemaError::Syntax { .. } => FormatRule::Text { key },
    }
}

/// The rule of a `[tables]` or `[schemas.<name>]` section the schema engine refuses.
pub(crate) fn section_rule(section: &str, error: SchemaError) -> FormatRule {
    match error {
        SchemaError::Unknown { name, .. } => FormatRule::Unknown {
            key: section.to_owned(),
            name,
        },
        SchemaError::Repeated { field: key, .. }
        | SchemaError::Section { section: key }
        | SchemaError::Table { table: key } => FormatRule::Repeated { key },
        SchemaError::Setting { key, .. } => FormatRule::Undefined { key },
        SchemaError::Syntax { line: key, .. } => FormatRule::Text { key },
        SchemaError::Source { .. } => FormatRule::Text {
            key: section.to_owned(),
        },
    }
}

impl Format {
    /// The format `name` of a section's `entries`, in a module of `direction`, over the
    /// schemas, the tables and the functions `formatters` holds.
    ///
    /// # Errors
    ///
    /// [`LoadError::Format`] for a setting the section lacks, repeats or does not take, a
    /// name the context's functions hold, and a schema, field or table that is not defined;
    /// and the load error of its message, which names only the schema's fields, the options
    /// and the `let` fields.
    pub(crate) fn load(
        name: &str,
        settings: &[Setting<'_>],
        direction: Direction,
        formatters: &Formatters,
    ) -> Result<Self, LoadError> {
        let section = format!("formats.{name}");
        let refused = |rule: FormatRule| LoadError::Format {
            section: section.clone(),
            rule,
        };
        let repeated = |key: &str| refused(FormatRule::Repeated { key: key.into() });
        let missing = |key: &str| refused(FormatRule::Missing { key: key.into() });
        let text = |key: &str| refused(FormatRule::Text { key: key.into() });
        if formatters.named(name).is_some() {
            return Err(repeated(&section));
        }
        let [mut of, mut default, mut lets, mut message] = [None; 4];
        let mut options: Vec<Choice> = Vec::new();
        for entry in settings {
            let key = &*entry.key;
            let slot = match key {
                "of" => &mut of,
                "default" => &mut default,
                "let" => &mut lets,
                "message" => &mut message,
                _ => {
                    let option = key
                        .strip_prefix("option.")
                        .filter(|option| !option.is_empty())
                        .ok_or_else(|| refused(FormatRule::Undefined { key: key.into() }))?;
                    let values: Vec<Box<str>> = entry.text.split(' ').map(Into::into).collect();
                    let distinct = values.iter().enumerate().all(|(at, value)| {
                        !value.is_empty() && !values.iter().skip(at + 1).any(|v| v == value)
                    });
                    if !distinct {
                        return Err(text(key));
                    }
                    if options.iter().any(|(held, _)| **held == *option) {
                        return Err(repeated(key));
                    }
                    options.push((option.into(), values));
                    continue;
                }
            };
            if slot.replace(entry).is_some() {
                return Err(repeated(key));
            }
        }
        let of = &*of.ok_or_else(|| missing("of"))?.text;
        let fields: Vec<&str> = formatters
            .schemas
            .schema(of)
            .map(|schema| schema.fields().collect())
            .ok_or_else(|| {
                refused(FormatRule::Unknown {
                    key: "of".to_owned(),
                    name: of.to_owned(),
                })
            })?;
        let default = match default.map(|entry| &*entry.text) {
            None | Some("no") => false,
            Some("yes") if formatters.default_of(of).is_none() => true,
            Some("yes") => return Err(repeated("default")),
            Some(_) => return Err(text("default")),
        };
        if let Some((option, _)) = options
            .iter()
            .find(|(option, _)| fields.contains(&&**option))
        {
            return Err(repeated(&format!("option.{option}")));
        }
        let mut names = fields.clone();
        names.extend(options.iter().map(|(option, _)| &**option));
        let lets = lets.map_or("", |entry| &*entry.text);
        let rules = formatters
            .schemas
            .rules(&section, &names, lets)
            .map_err(|error| refused(rule(error)))?;
        names.extend(rules.names());
        let message = message.ok_or_else(|| missing("message"))?;
        let frame = Frame {
            names: &names,
            fields: &fields,
            options: &options,
        };
        let compiled = mf2::parse::parse(&message.text)
            .and_then(|parsed| {
                let valid = mf2::valid::Valid::of(&parsed)?;
                compile::compile(&valid, direction, formatters, Some(&frame))
            })
            .map_err(|fault| fault.at(&section, message.line))?;
        let slot = |name: &str| names.iter().position(|held| *held == name);
        let slots: Box<[usize]> = compiled.arguments().filter_map(slot).collect();
        let mut reads: Vec<Box<str>> = Vec::new();
        let applied = compiled
            .applied()
            .filter_map(|at| formatters.format(at))
            .flat_map(Self::reads);
        let ruled = rules.reads();
        let ruled = ruled.iter().filter_map(|slot| fields.get(*slot).copied());
        for read in compiled.arguments().chain(ruled).chain(applied) {
            if fields.contains(&read) && reads.iter().all(|held| **held != *read) {
                reads.push(read.into());
            }
        }
        let read = fields
            .iter()
            .map(|field| reads.iter().any(|held| **held == **field))
            .collect();
        Ok(Self {
            name: name.into(),
            of: of.into(),
            default,
            direction,
            read,
            size: names.len(),
            options,
            rules,
            reads,
            slots,
            message: compiled,
        })
    }

    /// The fields of the value it reads.
    pub(crate) fn reads(&self) -> impl Iterator<Item = &str> {
        self.reads.iter().map(|read| &**read)
    }

    /// Checks a call's option `name` when its module loads: `text` its literal, `None` for a
    /// variable's value.
    ///
    /// # Errors
    ///
    /// [`Refusal::Option`] for an option the format does not declare, and a literal outside its
    /// values.
    pub(crate) fn option(&self, name: &str, text: Option<&str>) -> Result<(), Refusal> {
        let listed =
            |values: &[Box<str>]| text.is_none_or(|text| values.iter().any(|v| **v == *text));
        match self.options.iter().find(|(option, _)| **option == *name) {
            Some((_, values)) if listed(values) => Ok(()),
            Some(_) | None => Err(Refusal::Option {
                option: name.to_owned(),
            }),
        }
    }

    /// Whether its schema reads `text`.
    pub(crate) fn reads_text(&self, text: &str, schemas: &Schemas) -> bool {
        schemas
            .schema(&self.of)
            .is_some_and(|schema| schema.read(text).is_ok())
    }

    /// Writes `value` with the call's `options`: its message resolved over the value's fields,
    /// each option's text, the call's or its default, and the `let` fields.
    ///
    /// # Errors
    ///
    /// [`Failure::Option`] for an option it does not declare or a text outside its values, and
    /// [`Failure::Operand`] for a text its schema refuses, a value that lacks a field its
    /// message writes, or one that a function its message calls refuses.
    pub(crate) fn apply<'a>(
        &'a self,
        value: Written<'a>,
        options: &[(&'a str, &'a str)],
        formatters: &'a Formatters,
    ) -> Result<(String, Direction), Failure> {
        let schema = formatters
            .schemas
            .schema(&self.of)
            .ok_or(Failure::Operand)?;
        let mut frame = Fields::with_capacity(self.size);
        match value {
            Written::Text(text) => schema
                .read_into(text, &mut frame)
                .map_err(|_| Failure::Operand)?,
            Written::Fields(from, fields) if *from.name() == *self.of => {
                frame.extend(
                    fields,
                    self.size - self.options.len() - self.rules.names().count(),
                );
            }
            Written::Fields(from, fields) => {
                for (name, read) in schema.fields().zip(&self.read) {
                    let slot = if *read { from.slot(name) } else { None };
                    frame.push(slot.and_then(|slot| fields.get(slot)));
                }
            }
        }
        for &(name, text) in options {
            self.option(name, Some(text))
                .map_err(|_| Failure::Option(name.to_owned()))?;
        }
        for (name, values) in &self.options {
            let given = options.iter().find(|(option, _)| **option == **name);
            let text = match (given, values.first()) {
                (Some((_, text)), _) => *text,
                (None, Some(first)) => &**first,
                (None, None) => return Err(Failure::Option(name.to_string())),
            };
            frame.push(Some(Field::Text(text)));
        }
        self.rules.derive(&formatters.schemas, &mut frame);
        let keys = self.message.arguments().zip(self.slots.iter().copied());
        let args = Args::fields(&frame, keys);
        let object = Object {
            schema,
            fields: &frame,
        };
        let text = self
            .message
            .resolve(&self.name, &args, formatters, Bidi::None, Some(object))
            .map_err(|_| Failure::Operand)?;
        Ok((text.to_string(), self.direction))
    }
}
