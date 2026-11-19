//! A `[formats.<name>]` section: the function `:<name>`, which writes a value by a message
//! whose arguments are the value's fields.
//!
//! - `of` (required): the schema whose values it writes, and which reads a text operand.
//! - `reads`: further schemas, space-separated, whose values and texts it takes as operands:
//!   such a value gives the fields of `of` its own fields of the same names.
//! - `default`: the schemas, space-separated, `of` or `reads` ones, whose values take the format
//!   where the wording names no function; one format per schema.
//! - `option.<name>`: an option a call may give, its values listed, the default first. A value
//!   `:<function>` stands for the values the function's option of the same name takes, and
//!   `:<function>=<option>` for those its option `<option>` takes; one such value per option.
//!   In the message, such an option is the value of that function's option alone. A value
//!   `{:<schema>}` stands for the texts the schema reads; the frame holds the schema's fields of
//!   the option's text after the options. One such value per option. In the message, such an
//!   option is the value of a format's option that takes the same schema's texts alone.
//! - `optional.<name>`: an option a call may give, without a default, its values written as for
//!   `option.<name>`. In the message, a call's option whose value is the variable of such an
//!   option the call leaves out is left out too.
//! - `field.<name>`: an option that gives the operand the field `<name>` of `of`, which the
//!   operand lacks; the schema the setting names reads the option's text and gives the field.
//!   The operand's field is its own, else the one its value carries when the format inherits
//!   the option; a call's option that gives another field is refused (MF2's `:currency`
//!   `currency` option, spec/functions/number.md "`:currency` Operands").
//! - `literal`: the options, space-separated, a call sets by a literal alone (MF2's date and
//!   time options, spec/functions/datetime.md); a format's message sets them by its format's
//!   own options too.
//! - `inherits`: the options, space-separated, `option.`, `optional.` or `field.` ones, a call
//!   takes from its operand's value (MF2's override options, spec/functions/datetime.md, and
//!   every `:currency` option, spec/functions/number.md).
//! - `let`: fields computed from the value's fields, the options and the tables, one
//!   `field = expression` per line, in the schema's expression language. A line that names a
//!   field the schema reads replaces it: such lines stand together, the schema computes its own
//!   fields again after them, and its checks apply. The message and the formats it applies read
//!   the replaced fields.
//! - `check`: `field: expression` lines over the frame, after the `let` lines. A check applies
//!   to a frame that has the field, which must make the expression 1.
//! - `message` (required): the MessageFormat 2 message. Its variables are the schema's fields,
//!   the options, the fields of the options' schemas and the `let` fields. A call without an
//!   operand, `{:date}`, applies a format defined before to the same value.
//!
//! A check that refuses a frame, the schema's after replaced fields or the section's, refuses
//! an option (Bad Option) when options alone reach the fields it reads: its own field and its
//! expression's, followed back through the `let` lines. An option reaches its own field, the
//! fields of its schema, and the field a `field.` option gives an operand that lacks it. The
//! refusal names the first such option in frame order. A check the operand's fields reach, and
//! one nothing reaches, refuses the operand (Bad Operand). The load refuses a check that reads
//! no field the frame is given, through the `let` lines, and refuses every value.
//!
//! A call's operand that is the value of an earlier call carries that call's options: the
//! format takes those it inherits, its call's own over them. The section loads whole: the load
//! refuses a setting it does not take, a schema, field, table or variable that is not defined,
//! and a call the called function refuses.

use std::borrow::Cow;

#[cfg(feature = "write")]
use siros_syntax::SchemaError;
#[cfg(feature = "write")]
use siros_syntax::code::Writer;
use siros_syntax::code::{Reader, Undecoded};
#[cfg(feature = "write")]
use siros_syntax::source::Setting;
use siros_syntax::{Field, Fields, Rules, Schema, Schemas};

use crate::args::Args;
use crate::catalog::CatalogError;
use crate::chain::{Failure, Refused};
use crate::code::Decoding;
#[cfg(feature = "write")]
use crate::compile;
use crate::compile::Compiled;
use crate::context::Bidi;
use crate::error::Refusal;
#[cfg(feature = "write")]
use crate::error::{Fault, FormatRule, LoadError};
use crate::format::{Formatters, Function};
use crate::formatter::{Direction, OptionValue};
#[cfg(feature = "write")]
use crate::mf2;
use crate::scope::Object;

/// The values an option of a format takes: those listed, those a function's option takes, and
/// the texts a schema reads; with a default, the first listed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Values {
    pub(crate) listed: Vec<Box<str>>,
    /// The function whose option's values the option takes.
    pub(crate) of: Option<Of>,
    /// The schema that reads the option's text into fields of the frame.
    read: Option<Box<str>>,
    default: bool,
}

/// A function's option whose values a format's option takes: the function, its name and the
/// option.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Of {
    pub(crate) function: Function,
    pub(crate) name: Box<str>,
    pub(crate) option: Box<str>,
}

impl Values {
    #[cfg(feature = "load")]
    /// The schema whose texts the option takes.
    pub(crate) fn read(&self) -> Option<&str> {
        self.read.as_deref()
    }
}

/// An option a format declares: its name, its values, whether a call sets it by a literal
/// alone, and whether a call takes it from its operand's value.
#[derive(Debug, Clone)]
pub(crate) struct Choice {
    pub(crate) name: Box<str>,
    pub(crate) values: Values,
    pub(crate) literal: bool,
    inherited: bool,
}

impl Choice {
    /// The key of its setting: `option.<name>` with a default, `optional.<name>` without.
    #[cfg(feature = "write")]
    fn key(&self) -> String {
        let kind = if self.values.default {
            "option"
        } else {
            "optional"
        };
        format!("{kind}.{}", self.name)
    }

    /// Whether it takes `text`, which the load or a resolution gives.
    ///
    /// # Errors
    ///
    /// The [`CatalogError`] of a format the check reads.
    fn takes(&self, text: &str, formatters: &Formatters<'_>) -> Result<bool, CatalogError> {
        let values = &self.values;
        if values.listed.iter().any(|value| **value == *text) {
            return Ok(true);
        }
        if let Some(of) = &values.of {
            match formatters.option(of.function, &of.option, OptionValue::Literal(text)) {
                Ok(()) => return Ok(true),
                Err(Refused::Catalog(cause)) => return Err(cause),
                Err(Refused::Refusal(_)) => {}
            }
        }
        Ok(self.read(text, &formatters.schemas).is_some())
    }

    /// The fields its schema reads from `text`; `None` without a schema, and for a text the
    /// schema does not read.
    fn read<'a>(&self, text: &'a str, schemas: &'a Schemas) -> Option<Fields<'a>> {
        let schema = schemas.schema(self.values.read.as_deref()?)?;
        schema.read(text).ok()
    }

    /// Its default value.
    fn default(&self) -> Option<&str> {
        let values = &self.values;
        values
            .listed
            .first()
            .filter(|_| values.default)
            .map(|value| &**value)
    }
}

/// An option that gives the operand a field: the field's name, the schema that reads it, and
/// whether a call takes it from its operand's value.
#[derive(Debug, Clone)]
struct Given {
    field: Box<str>,
    schema: Box<str>,
    inherited: bool,
}

#[cfg(feature = "load")]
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
/// then the fields of its options' schemas, then its `let` fields.
#[derive(Debug, Clone)]
pub(crate) struct Format {
    pub(crate) name: Box<str>,
    pub(crate) of: Box<str>,
    /// The schemas whose values take it where the wording names no function.
    pub(crate) defaults: Vec<Box<str>>,
    /// The further schemas whose values and texts it takes.
    also: Vec<Box<str>>,
    direction: Direction,
    options: Vec<Choice>,
    given: Vec<Given>,
    rules: Rules,
    /// The fields of the value it reads, those of the formats it applies included.
    #[cfg_attr(
        not(feature = "load"),
        expect(
            dead_code,
            reason = "a catalog decodes alike in every build; loading reads it"
        )
    )]
    needs: Vec<Box<str>>,
    /// Whether it reads each field of its schema, by slot.
    read: Box<[bool]>,
    /// The frame slot of each argument of its message, in the message's order.
    slots: Box<[usize]>,
    /// The frame's size.
    size: usize,
    message: Compiled,
}

/// What a format writes: a text one of its schemas reads, or the fields a schema read.
#[derive(Debug, Clone)]
pub(crate) enum Written<'a> {
    Text(&'a str),
    Fields(Schema<'a>, Cow<'a, Fields<'a>>),
}

/// The rule of the `let` or `check` setting `key` the schema engine refuses.
#[cfg(feature = "write")]
fn rule(key: &str, error: SchemaError) -> FormatRule {
    let key = key.to_owned();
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
#[cfg(feature = "write")]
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

/// Why a format's setting does not load: the rule it breaks, or a catalog the context reads
/// that breaks a rule of its format.
#[cfg(feature = "write")]
enum Rejected {
    Rule(FormatRule),
    Catalog(CatalogError),
}

#[cfg(feature = "write")]
impl From<FormatRule> for Rejected {
    fn from(rule: FormatRule) -> Self {
        Self::Rule(rule)
    }
}

/// The settings of a format's section, each read once.
#[cfg(feature = "write")]
#[derive(Default)]
struct Settings<'s, 't> {
    of: Option<&'s Setting<'t>>,
    also: Option<&'s Setting<'t>>,
    default: Option<&'s Setting<'t>>,
    literal: Option<&'s Setting<'t>>,
    inherits: Option<&'s Setting<'t>>,
    lets: Option<&'s Setting<'t>>,
    checks: Option<&'s Setting<'t>>,
    message: Option<&'s Setting<'t>>,
    options: Vec<Choice>,
    given: Vec<Given>,
}

impl Format {
    /// The format `name` of a section's `entries`, in a module of `direction`, over the
    /// schemas, the tables and the functions `formatters` holds.
    ///
    /// # Errors
    ///
    /// [`LoadError::Format`] for a setting the section lacks, repeats or does not take, a
    /// name the context's functions hold, and a schema, field, function or table that is not
    /// defined; and the load error of its message, which names only the schema's fields, the
    /// options and the `let` fields.
    #[cfg(feature = "write")]
    pub(crate) fn load(
        name: &str,
        settings: &[Setting<'_>],
        direction: Direction,
        formatters: &Formatters<'_>,
    ) -> Result<Self, LoadError> {
        let section = format!("formats.{name}");
        let refused = |rule: FormatRule| LoadError::Format {
            section: section.clone(),
            rule,
        };
        let repeated = |key: &str| refused(FormatRule::Repeated { key: key.into() });
        let missing = |key: &str| refused(FormatRule::Missing { key: key.into() });
        let text = |key: &str| refused(FormatRule::Text { key: key.into() });
        let unknown = |key: &str, name: &str| {
            refused(FormatRule::Unknown {
                key: key.into(),
                name: name.into(),
            })
        };
        let catalog = |cause| LoadError::Catalog { cause };
        if formatters.named(name).map_err(catalog)?.is_some() {
            return Err(repeated(&section));
        }
        let mut read = Settings::default();
        for entry in settings {
            read.entry(entry, formatters).map_err(|error| match error {
                Rejected::Rule(rule) => refused(rule),
                Rejected::Catalog(cause) => LoadError::Catalog { cause },
            })?;
        }
        let of = &*read.of.ok_or_else(|| missing("of"))?.text;
        let schema = formatters
            .schemas
            .schema(of)
            .ok_or_else(|| unknown("of", of))?;
        let fields: Vec<&str> = schema.fields().collect();
        let mut also: Vec<Box<str>> = Vec::new();
        if let Some(entry) = read.also {
            for schema in entry.text.split(' ') {
                if formatters.schemas.schema(schema).is_none() {
                    return Err(unknown("reads", schema));
                }
                if schema == of || also.iter().any(|held| **held == *schema) {
                    return Err(text("reads"));
                }
                also.push(schema.into());
            }
        }
        let mut defaults: Vec<Box<str>> = Vec::new();
        for schema in read.default.iter().flat_map(|entry| entry.text.split(' ')) {
            if formatters.schemas.schema(schema).is_none() {
                return Err(unknown("default", schema));
            }
            let held = defaults.iter().any(|held| **held == *schema);
            if held || (schema != of && also.iter().all(|read| **read != *schema)) {
                return Err(text("default"));
            }
            if formatters.default_of(schema).map_err(catalog)?.is_some() {
                return Err(repeated("default"));
            }
            defaults.push(schema.into());
        }
        if let Some(choice) = read
            .options
            .iter()
            .find(|choice| fields.contains(&&*choice.name))
        {
            return Err(repeated(&choice.key()));
        }
        for given in &read.given {
            let key = format!("field.{}", given.field);
            if !fields.contains(&&*given.field) {
                return Err(unknown(&key, &given.field));
            }
            let reads = formatters.schemas.schema(&given.schema);
            if reads.is_none_or(|schema| schema.slot(&given.field).is_none()) {
                return Err(unknown(&key, &given.schema));
            }
            if read.options.iter().any(|choice| choice.name == given.field) {
                return Err(repeated(&key));
            }
        }
        if let Some(entry) = read.literal {
            for option in entry.text.split(' ') {
                let choice = read
                    .options
                    .iter_mut()
                    .find(|choice| *choice.name == *option);
                match choice {
                    Some(choice) if !choice.literal => choice.literal = true,
                    Some(_) => return Err(text("literal")),
                    None => return Err(unknown("literal", option)),
                }
            }
        }
        if let Some(entry) = read.inherits {
            read.inherit(&entry.text).map_err(refused)?;
        }
        let mut known: Vec<&str> = read.options.iter().map(|choice| &*choice.name).collect();
        for choice in &read.options {
            if let Some(schema) = choice.values.read.as_deref() {
                let schema = formatters
                    .schemas
                    .schema(schema)
                    .ok_or_else(|| unknown(&choice.key(), schema))?;
                for field in schema.fields() {
                    if fields.contains(&field) || known.contains(&field) {
                        return Err(repeated(&choice.key()));
                    }
                    known.push(field);
                }
            }
        }
        let lets = read.lets.map_or("", |entry| &*entry.text);
        let checks = read.checks.map_or("", |entry| &*entry.text);
        let rules = formatters
            .schemas
            .rules(&section, of, &known, lets)
            .map_err(|error| refused(rule("let", error)))?
            .checked(&formatters.schemas, &section, checks)
            .map_err(|error| refused(rule("check", error)))?;
        // A check whose fields come from no value refuses every value: the `let` lines that
        // compute them.
        rules
            .constant(&formatters.schemas)
            .map_err(|_| text("let"))?;
        let mut names = fields.clone();
        names.extend(known);
        names.extend(rules.names());
        let message = read.message.ok_or_else(|| missing("message"))?;
        let frame = Frame {
            names: &names,
            fields: &fields,
            options: &read.options,
        };
        let at = |fault: Fault| fault.at(&section, message.line);
        let parsed = mf2::parse::parse(&message.text).map_err(at)?;
        let (compiled, applied) = mf2::valid::Valid::of(&parsed)
            .and_then(|valid| compile::compile_format(&valid, direction, formatters, &frame))
            .map_err(at)?;
        let slot = |name: &str| names.iter().position(|held| *held == name);
        let slots: Box<[usize]> = compiled.arguments().filter_map(slot).collect();
        let mut needs: Vec<Box<str>> = Vec::new();
        let applied = applied
            .into_iter()
            .map(|at| formatters.format(at).map_err(catalog))
            .collect::<Result<Vec<_>, _>>()?;
        let applied = applied.iter().flatten().flat_map(|format| format.needs());
        let ruled = rules.reads();
        let ruled = ruled.iter().filter_map(|slot| fields.get(*slot).copied());
        for need in compiled.arguments().chain(ruled).chain(applied) {
            if fields.contains(&need) && needs.iter().all(|held| **held != *need) {
                needs.push(need.into());
            }
        }
        let read_slots = fields
            .iter()
            .map(|field| needs.iter().any(|held| **held == **field))
            .collect();
        Ok(Self {
            name: name.into(),
            of: of.into(),
            defaults,
            also,
            direction,
            read: read_slots,
            size: names.len(),
            options: read.options,
            given: read.given,
            rules,
            needs,
            slots,
            message: compiled,
        })
    }

    #[cfg(feature = "load")]
    /// The fields of the value it reads.
    pub(crate) fn needs(&self) -> impl Iterator<Item = &str> {
        self.needs.iter().map(|need| &**need)
    }

    /// Whether it declares the option `name`: an option, or one that gives a field.
    fn declares(&self, name: &str) -> bool {
        self.options.iter().any(|choice| *choice.name == *name)
            || self.given.iter().any(|given| *given.field == *name)
    }

    /// The failure of a frame of `schema` whose check reads the given fields in the slots
    /// `reaches`: Bad Option, naming the first in frame order, when options alone reach them;
    /// Bad Operand when a field of the operand reaches them, and when nothing does. An option
    /// reaches its own slot and the fields of its schema; `called` names the fields of the
    /// operand the call's own options alone give.
    fn blame(
        &self,
        schema: Schema<'_>,
        reaches: &[usize],
        called: &[&str],
        schemas: &Schemas,
    ) -> Failure {
        let operand = schema
            .fields()
            .map(|field| called.iter().find(|name| **name == field).copied());
        let own = self.options.iter().map(|choice| Some(&*choice.name));
        let read = self.options.iter().flat_map(|choice| {
            let size = choice
                .values
                .read
                .as_deref()
                .and_then(|read| schemas.schema(read));
            let size = size.map_or(0, |read| read.fields().count());
            std::iter::repeat_n(Some(&*choice.name), size)
        });
        let mut blamed = None;
        for (slot, option) in operand.chain(own).chain(read).enumerate() {
            if reaches.contains(&slot) {
                match option {
                    None => return Failure::Operand,
                    Some(name) => blamed = blamed.or(Some(name)),
                }
            }
        }
        blamed.map_or(Failure::Operand, |name| Failure::Option(name.to_owned()))
    }

    #[cfg(feature = "load")]
    /// The schema whose texts its option `name` takes: an option's `{:<schema>}`, or the
    /// schema of a `field.` option.
    pub(crate) fn schema_of(&self, name: &str) -> Option<&str> {
        let choice = self.options.iter().find(|choice| *choice.name == *name);
        let given = self.given.iter().find(|given| *given.field == *name);
        match (choice, given) {
            (Some(choice), _) => choice.values.read(),
            (None, Some(given)) => Some(&given.schema),
            (None, None) => None,
        }
    }

    /// Whether a call takes its option `name` from its operand's value.
    fn inherits(&self, name: &str) -> bool {
        self.options
            .iter()
            .any(|choice| choice.inherited && *choice.name == *name)
            || self
                .given
                .iter()
                .any(|given| given.inherited && *given.field == *name)
    }

    /// Checks a call's option `name` and its `value` when its module loads.
    ///
    /// # Errors
    ///
    /// [`Refusal::Option`] for an option the format does not declare, a literal outside its
    /// values, a literal the schema of a field's option does not read, and a variable for an
    /// option a call sets by a literal alone.
    pub(crate) fn option(
        &self,
        name: &str,
        value: OptionValue<'_>,
        formatters: &Formatters<'_>,
    ) -> Result<(), Refused> {
        let refused = || -> Refused {
            Refusal::Option {
                option: name.to_owned(),
            }
            .into()
        };
        if let Some(given) = self.given.iter().find(|given| *given.field == *name) {
            return match value.text() {
                Some(text) if given.read(text, &formatters.schemas).is_none() => Err(refused()),
                Some(_) | None => Ok(()),
            };
        }
        let choice = self
            .options
            .iter()
            .find(|choice| *choice.name == *name)
            .ok_or_else(refused)?;
        let literal = matches!(value, OptionValue::Literal(_));
        if choice.literal && !literal {
            return Err(refused());
        }
        match value.text() {
            Some(text) if !choice.takes(text, formatters)? => Err(refused()),
            Some(_) | None => Ok(()),
        }
    }

    /// The options a call applies: its own `own`, then those of `inherited`, the options its
    /// operand's value carries, that it inherits and `own` does not give.
    pub(crate) fn options<'o>(
        &self,
        inherited: &[(&'o str, &'o str)],
        own: &[(&'o str, &'o str)],
    ) -> Vec<(&'o str, &'o str)> {
        let mut options = own.to_vec();
        for &(name, text) in inherited {
            if self.inherits(name) && own.iter().all(|(held, _)| *held != name) {
                options.push((name, text));
            }
        }
        options
    }

    #[cfg(feature = "load")]
    /// Whether one of its schemas reads `text`.
    pub(crate) fn reads_text(&self, text: &str, schemas: &Schemas) -> bool {
        [&self.of]
            .into_iter()
            .chain(&self.also)
            .filter_map(|name| schemas.schema(name))
            .any(|schema| schema.read(text).is_ok())
    }

    /// The frame `value` gives its message with the options its value carries, `inherited`,
    /// and the call's `own`: the value's fields, those options give it, each option's text, the
    /// call's, the inherited one or its default, and the `let` fields. A field an option gives
    /// is the operand's: the value's own, else the one its value carries; a call's option that
    /// gives it must give the same field.
    ///
    /// # Errors
    ///
    /// [`Failure::Option`] for an option it does not declare, a text outside its values, and
    /// an option that gives a field other than the operand's; [`Failure::Operand`] for a value
    /// none of its schemas reads; and the failure of a check, as [`Format::blame`] gives it.
    fn frame<'a>(
        &'a self,
        value: &Written<'a>,
        inherited: &[(&'a str, &'a str)],
        own: &[(&'a str, &'a str)],
        formatters: &'a Formatters<'a>,
    ) -> Result<(Schema<'a>, Fields<'a>), Failure> {
        let schemas = &formatters.schemas;
        let schema = schemas.schema(&self.of).ok_or(Failure::Operand)?;
        let refused = |name: &str| Failure::Option(name.to_owned());
        for &(name, _) in own {
            if !self.declares(name) {
                return Err(refused(name));
            }
        }
        let options = self.options(inherited, own);
        let operand = self.operand(schema, value, schemas)?;
        let mut frame = Fields::with_capacity(self.size);
        let mut called = Vec::new();
        for (slot, field) in schema.fields().enumerate() {
            let mut held = operand.get(slot);
            if let Some(given) = self.given.iter().find(|given| *given.field == *field) {
                let carried = inherited
                    .iter()
                    .filter(|_| given.inherited)
                    .find(|(name, _)| **name == *field);
                if let Some(&(name, text)) = carried {
                    held = Some(
                        given
                            .agreed(held, text, schemas)
                            .ok_or_else(|| refused(name))?,
                    );
                }
                if let Some(&(name, text)) = own.iter().find(|(name, _)| **name == *field) {
                    if held.is_none() {
                        called.push(field);
                    }
                    held = Some(
                        given
                            .agreed(held, text, schemas)
                            .ok_or_else(|| refused(name))?,
                    );
                }
            }
            frame.push(held);
        }
        let mut texts = Vec::with_capacity(self.options.len());
        for choice in &self.options {
            let given = options.iter().find(|(name, _)| **name == *choice.name);
            let taken = |text| choice.takes(text, formatters).map_err(Failure::Catalog);
            let text = match given {
                Some(&(_, text)) if taken(text)? => Some(text),
                Some(&(name, _)) => return Err(refused(name)),
                None => choice.default(),
            };
            frame.push(text.map(Field::Text));
            texts.push(text);
        }
        for (choice, text) in self.options.iter().zip(texts) {
            let Some(read) = choice.values.read.as_deref() else {
                continue;
            };
            let read = schemas.schema(read).ok_or(Failure::Operand)?;
            let fields = text.and_then(|text| choice.read(text, schemas));
            for slot in 0..read.fields().count() {
                frame.push(fields.as_ref().and_then(|fields| fields.get(slot)));
            }
        }
        self.rules
            .derive(schemas, &mut frame)
            .map_err(|refused| self.blame(schema, &refused.reaches, &called, schemas))?;
        Ok((schema, frame))
    }

    /// The fields of `value` by the slots of `schema`, its own: a text its schemas read, or a
    /// value's fields, each of another schema's under its name.
    ///
    /// # Errors
    ///
    /// [`Failure::Operand`] for a text none of its schemas reads.
    fn operand<'a>(
        &self,
        schema: Schema<'a>,
        value: &Written<'a>,
        schemas: &'a Schemas,
    ) -> Result<Fields<'a>, Failure> {
        let mapped = |from: Schema<'_>, fields: &Fields<'a>| {
            let mut mapped = Fields::with_capacity(self.read.len());
            for (name, read) in schema.fields().zip(&self.read) {
                let slot = if *read { from.slot(name) } else { None };
                mapped.push(slot.and_then(|slot| fields.get(slot)));
            }
            mapped
        };
        match value {
            Written::Fields(from, fields) if *from.name() == *self.of => {
                Ok(fields.clone().into_owned())
            }
            Written::Fields(from, fields) => Ok(mapped(*from, fields)),
            Written::Text(text) => {
                if let Ok(fields) = schema.read(text) {
                    return Ok(fields);
                }
                self.also
                    .iter()
                    .filter_map(|name| schemas.schema(name))
                    .find_map(|from| from.read(text).ok().map(|fields| mapped(from, &fields)))
                    .ok_or(Failure::Operand)
            }
        }
    }

    /// Checks `value` with the options it carries, `inherited`, and the call's `own`: the
    /// resolved value of a call of the format keeps its operand's value, with the options.
    ///
    /// # Errors
    ///
    /// As [`Format::frame`].
    pub(crate) fn resolve<'a>(
        &'a self,
        value: Written<'a>,
        inherited: &[(&'a str, &'a str)],
        own: &[(&'a str, &'a str)],
        formatters: &'a Formatters<'a>,
    ) -> Result<(), Failure> {
        self.frame(&value, inherited, own, formatters).map(drop)
    }

    /// Writes `value` with the options it carries, `inherited`, and the call's `own`: its
    /// message resolved over the frame.
    ///
    /// # Errors
    ///
    /// As [`Format::frame`], and [`Failure::Operand`] for a value that lacks a field its
    /// message writes, or one that a function its message calls refuses.
    pub(crate) fn apply<'a>(
        &'a self,
        value: Written<'a>,
        inherited: &[(&'a str, &'a str)],
        own: &[(&'a str, &'a str)],
        formatters: &'a Formatters<'a>,
    ) -> Result<(String, Direction), Failure> {
        let (schema, frame) = self.frame(&value, inherited, own, formatters)?;
        let first = schema.fields().count();
        let omitted = |slot: usize| {
            slot.checked_sub(first)
                .and_then(|at| self.options.get(at))
                .is_some_and(|choice| choice.default().is_none())
        };
        let keys = self.message.arguments().zip(self.slots.iter().copied());
        let args = Args::fields(&frame, keys, omitted);
        let object = Object {
            schema,
            fields: &frame,
        };
        let text = self
            .message
            .resolve(&self.name, &args, formatters, Bidi::None, Some(object))
            .map_err(|error| match error {
                crate::ResolveError::Catalog { cause, .. } => Failure::Catalog(cause),
                _ => Failure::Operand,
            })?;
        Ok((text.to_string(), self.direction))
    }
}

impl Given {
    /// The field `text` gives: the field of its name the schema reads from it; `None` for a
    /// text the schema does not read.
    fn read<'a>(&self, text: &'a str, schemas: &'a Schemas) -> Option<Field<'a>> {
        let schema = schemas.schema(&self.schema)?;
        let fields = schema.read(text).ok()?;
        fields.get(schema.slot(&self.field)?)
    }

    /// The field `text` gives, where the operand holds `held` or no field; `None` for a text
    /// the schema does not read, and for a field other than `held`. An equal field overrides
    /// nothing (MF2's `:currency` `currency` option, spec/functions/number.md "`:currency`
    /// Operands").
    fn agreed<'a>(
        &self,
        held: Option<Field<'a>>,
        text: &'a str,
        schemas: &'a Schemas,
    ) -> Option<Field<'a>> {
        let given = self.read(text, schemas)?;
        match held {
            None => Some(given),
            Some(held) => (held.compare(&given) == Some(std::cmp::Ordering::Equal)).then_some(held),
        }
    }
}

#[cfg(feature = "write")]
impl<'s, 't> Settings<'s, 't> {
    /// Reads one setting of the section.
    ///
    /// # Errors
    ///
    /// The [`FormatRule`] of a setting given twice, a setting the section does not take, an
    /// option's text outside its grammar, and a function no formatter defines.
    fn entry(
        &mut self,
        entry: &'s Setting<'t>,
        formatters: &Formatters<'_>,
    ) -> Result<(), Rejected> {
        let key = &*entry.key;
        let repeated = || Rejected::Rule(FormatRule::Repeated { key: key.into() });
        let slot = match key {
            "of" => &mut self.of,
            "reads" => &mut self.also,
            "default" => &mut self.default,
            "literal" => &mut self.literal,
            "inherits" => &mut self.inherits,
            "let" => &mut self.lets,
            "check" => &mut self.checks,
            "message" => &mut self.message,
            _ => return self.declared(entry, formatters),
        };
        match slot.replace(entry) {
            Some(_) => Err(repeated()),
            None => Ok(()),
        }
    }

    /// Marks each option `text` names, space-separated, as one a call takes from its operand's
    /// value.
    ///
    /// # Errors
    ///
    /// [`FormatRule::Unknown`] for a name the section declares no option of, and
    /// [`FormatRule::Text`] for a name given twice.
    fn inherit(&mut self, text: &str) -> Result<(), FormatRule> {
        let key = "inherits";
        for name in text.split(' ') {
            let choice = self.options.iter_mut().find(|choice| *choice.name == *name);
            let given = self.given.iter_mut().find(|given| *given.field == *name);
            let flag = match (choice, given) {
                (Some(choice), _) => &mut choice.inherited,
                (None, Some(given)) => &mut given.inherited,
                (None, None) => {
                    return Err(FormatRule::Unknown {
                        key: key.into(),
                        name: name.into(),
                    });
                }
            };
            if std::mem::replace(flag, true) {
                return Err(FormatRule::Text { key: key.into() });
            }
        }
        Ok(())
    }

    /// Reads an `option.<name>`, `optional.<name>` or `field.<name>` setting.
    ///
    /// # Errors
    ///
    /// As [`Settings::entry`].
    fn declared(
        &mut self,
        entry: &Setting<'_>,
        formatters: &Formatters<'_>,
    ) -> Result<(), Rejected> {
        let key = &*entry.key;
        let text = || Rejected::Rule(FormatRule::Text { key: key.into() });
        let (kind, name) = key
            .split_once('.')
            .filter(|(_, name)| !name.is_empty())
            .ok_or_else(|| FormatRule::Undefined { key: key.into() })?;
        let held = self.options.iter().any(|choice| *choice.name == *name)
            || self.given.iter().any(|given| *given.field == *name);
        if held {
            return Err(FormatRule::Repeated { key: key.into() }.into());
        }
        let default = match kind {
            "field" => {
                self.given.push(Given {
                    field: name.into(),
                    schema: (*entry.text).into(),
                    inherited: false,
                });
                return Ok(());
            }
            "option" => true,
            "optional" => false,
            _ => return Err(FormatRule::Undefined { key: key.into() }.into()),
        };
        let mut listed: Vec<Box<str>> = Vec::new();
        let mut of = None;
        let mut read = None;
        for value in entry.text.split(' ') {
            if let Some(schema) = value
                .strip_prefix("{:")
                .and_then(|rest| rest.strip_suffix('}'))
            {
                if read.replace(Box::from(schema)).is_some() {
                    return Err(text());
                }
                continue;
            }
            let Some(function) = value.strip_prefix(':') else {
                if value.is_empty() || listed.iter().any(|held| **held == *value) {
                    return Err(text());
                }
                listed.push(value.into());
                continue;
            };
            let (function, option) = function.split_once('=').unwrap_or((function, name));
            let called = formatters
                .named(function)
                .map_err(Rejected::Catalog)?
                .ok_or_else(|| FormatRule::Unknown {
                    key: key.into(),
                    name: function.into(),
                })?;
            let taken = Of {
                function: called,
                name: function.into(),
                option: option.into(),
            };
            if of.replace(taken).is_some() {
                return Err(text());
            }
        }
        // An option's default is its first value, a listed one.
        let first_listed = entry
            .text
            .split(' ')
            .next()
            .is_some_and(|v| !v.starts_with(':') && !v.starts_with('{'));
        if default && !first_listed {
            return Err(text());
        }
        let values = Values {
            listed,
            of,
            read,
            default,
        };
        self.options.push(Choice {
            name: name.into(),
            values,
            literal: false,
            inherited: false,
        });
        Ok(())
    }
}

impl Format {
    /// Writes the format: its name, schemas, direction, options, field options, rules, the
    /// fields it needs, the slots it reads, its frame and its message.
    #[cfg(feature = "write")]
    pub(crate) fn encode(&self, out: &mut Writer) {
        let strs =
            |out: &mut Writer, items: &[Box<str>]| out.list(items, |out, item| out.str(item));
        out.str(&self.name);
        out.str(&self.of);
        strs(out, &self.defaults);
        strs(out, &self.also);
        crate::code::encode_direction(out, self.direction);
        out.list(&self.options, |out, choice| {
            out.str(&choice.name);
            strs(out, &choice.values.listed);
            out.option(choice.values.of.as_ref(), |out, of| {
                crate::code::encode_function(out, of.function, &of.name);
                out.str(&of.option);
            });
            out.option(choice.values.read.as_ref(), |out, read| out.str(read));
            out.bool(choice.values.default);
            out.bool(choice.literal);
            out.bool(choice.inherited);
        });
        out.list(&self.given, |out, given| {
            out.str(&given.field);
            out.str(&given.schema);
            out.bool(given.inherited);
        });
        self.rules.encode(out);
        strs(out, &self.needs);
        out.list(&self.read, |out, read| out.bool(*read));
        out.list(&self.slots, |out, slot| out.usize(*slot));
        out.usize(self.size);
        self.message.encode(out);
    }

    /// Reads a format [`Format::encode`] wrote, whose calls name the formats `decoding` numbers
    /// below its own.
    ///
    /// # Errors
    ///
    /// The [`Undecoded`] rule the bytes break, and [`Undecoded::Value`] for an empty name and a
    /// slot outside its frame.
    pub(crate) fn decode(
        input: &mut Reader<'_>,
        decoding: &Decoding<'_>,
    ) -> Result<Self, Undecoded> {
        let name = input.boxed()?;
        let of = input.boxed()?;
        let defaults = input.list(Reader::boxed)?;
        let also = input.list(Reader::boxed)?;
        let direction = crate::code::decode_direction(input)?;
        let options = input.list(|input| {
            Ok(Choice {
                name: input.boxed()?,
                values: Values {
                    listed: input.list(Reader::boxed)?,
                    of: input.option(|input| {
                        let (function, name) = decoding.function(input)?;
                        Ok(Of {
                            function,
                            name,
                            option: input.boxed()?,
                        })
                    })?,
                    read: input.option(Reader::boxed)?,
                    default: input.bool()?,
                },
                literal: input.bool()?,
                inherited: input.bool()?,
            })
        })?;
        let given = input.list(|input| {
            Ok(Given {
                field: input.boxed()?,
                schema: input.boxed()?,
                inherited: input.bool()?,
            })
        })?;
        let rules = Rules::decode(input)?;
        let needs = input.list(Reader::boxed)?;
        let read: Vec<bool> = input.list(Reader::bool)?;
        let slots: Vec<usize> = input.list(Reader::usize)?;
        let size = input.usize()?;
        let message = Compiled::decode(input, decoding)?;
        if name.is_empty() || slots.iter().any(|slot| *slot >= size) {
            return Err(Undecoded::Value);
        }
        Ok(Self {
            name,
            of,
            defaults,
            also,
            direction,
            options,
            given,
            rules,
            needs,
            read: read.into(),
            slots: slots.into(),
            size,
            message,
        })
    }
}
