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
use std::cmp::Ordering;

#[cfg(feature = "write")]
use siros_syntax::RuleSet;
#[cfg(feature = "write")]
use siros_syntax::SchemaError;
#[cfg(feature = "write")]
use siros_syntax::code::Writer;
use siros_syntax::code::{Reader, Undecoded};
#[cfg(feature = "write")]
use siros_syntax::source::Setting;
use siros_syntax::{Field, Fields, Held, Rules, Schema, Tables};

use crate::args::Args;
#[cfg(feature = "write")]
use crate::catalog::Part;
use crate::catalog::{CatalogError, Table, decoded};
use crate::chain::Failure;
use crate::code::Decoding;
use crate::compile;
#[cfg(feature = "write")]
use crate::compile::Compiled;
use crate::compile::Message;
use crate::context::Bidi;
#[cfg(feature = "write")]
use crate::error::{Fault, FormatRule, LoadError};
use crate::error::{Refusal, Refused};
use crate::format::{Formatters, Function};
use crate::formatter::{Direction, OptionValue};
#[cfg(feature = "write")]
use crate::mf2;
use crate::schemas::{self, Kind, Schemas};
use crate::scope::Object;

/// A schema of a context, with the tables it reads.
pub(crate) type Over<'f> = Kind<'f>;

/// The values an option of a format takes: those listed, those a function's option takes, and
/// the texts a schema reads; with a default, the first listed.
#[cfg(feature = "load")]
#[derive(Debug, Clone)]
pub(crate) struct Values {
    pub(crate) listed: Vec<Box<str>>,
    /// The function whose option's values the option takes.
    pub(crate) of: Option<Of>,
    /// The number of the schema that reads the option's text into fields of the frame.
    pub(crate) read: Option<usize>,
    #[cfg(feature = "write")]
    default: bool,
}

/// A function's option whose values a format's option takes: the function, its name and the
/// option.
#[cfg(feature = "load")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Of {
    pub(crate) function: Function,
    pub(crate) name: Box<str>,
    pub(crate) option: Box<str>,
}

/// An option a format's section declares: its name, its values, whether a call sets it by a
/// literal alone, and whether a call takes it from its operand's value.
#[cfg(feature = "load")]
#[derive(Debug, Clone)]
pub(crate) struct Choice {
    pub(crate) name: Box<str>,
    pub(crate) values: Values,
    pub(crate) literal: bool,
    #[cfg(feature = "write")]
    inherited: bool,
}

#[cfg(feature = "write")]
impl Choice {
    /// The key of its setting: `option.<name>` with a default, `optional.<name>` without.
    fn key(&self) -> String {
        let kind = if self.values.default {
            "option"
        } else {
            "optional"
        };
        format!("{kind}.{}", self.name)
    }
}

/// An option of a format's section that gives the operand a field: the field's name, the
/// number of the schema that reads it, and whether a call takes it from its operand's value.
#[cfg(feature = "write")]
#[derive(Debug, Clone)]
struct Given {
    field: Box<str>,
    schema: usize,
    inherited: bool,
}

/// A `field.<name>` setting before its section's schema is known: the field's name, and the
/// name of the schema that reads it.
#[cfg(feature = "write")]
#[derive(Debug, Clone)]
struct Pending {
    field: Box<str>,
    schema: Box<str>,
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

/// A format a section defines (feature `write`): what [`Loaded::body`] encodes as a format's
/// body, which [`Format::new`] reads.
#[cfg(feature = "write")]
#[derive(Debug, Clone)]
pub(crate) struct Loaded {
    pub(crate) name: Box<str>,
    of: usize,
    also: Vec<usize>,
    direction: Direction,
    options: Vec<Choice>,
    given: Vec<Given>,
    rules: Vec<u8>,
    needs: Vec<Box<str>>,
    read: Box<[bool]>,
    slots: Box<[u16]>,
    message: Compiled,
    applied: Vec<usize>,
}

/// A format's name, the fields it needs (feature `load`) and its body, as a catalog or a load
/// holds them: what [`Format::new`] reads.
#[derive(Debug, Clone)]
pub(crate) struct Body<'f> {
    pub(crate) name: Cow<'f, str>,
    #[cfg(feature = "load")]
    pub(crate) needs: Cow<'f, [u8]>,
    pub(crate) body: Cow<'f, [u8]>,
}

impl Body<'_> {
    /// It, borrowed.
    pub(crate) fn borrowed(&self) -> Body<'_> {
        Body {
            name: Cow::Borrowed(&self.name),
            #[cfg(feature = "load")]
            needs: Cow::Borrowed(&self.needs),
            body: Cow::Borrowed(&self.body),
        }
    }

    /// The fields the format needs.
    ///
    /// # Errors
    ///
    /// The [`Undecoded`] rule their bytes break.
    #[cfg(feature = "load")]
    pub(crate) fn needs(&self) -> Result<Vec<&str>, Undecoded> {
        let mut input = Reader::new(&self.needs);
        let needs = input.list(Reader::str)?;
        input.finish()?;
        Ok(needs)
    }
}

/// An option a format declares, read where its bytes lie: its name, the values it lists, the
/// function and the option whose values it takes, the number of the schema that reads its
/// text, whether its first listed value is its default, whether a call sets it by a literal
/// alone, and whether a call takes it from its operand's value.
#[derive(Debug, Clone)]
pub(crate) struct Opt<'b> {
    name: &'b str,
    /// The values it lists, space-separated.
    listed: &'b str,
    of: Option<(Function, &'b str)>,
    read: Option<usize>,
    default: bool,
    literal: bool,
    inherited: bool,
}

impl<'b> Opt<'b> {
    /// The option whose bytes `input` holds next, naming what `decoding` holds.
    fn read(input: &mut Reader<'b>, decoding: &Decoding<'_>) -> Result<Self, Undecoded> {
        Ok(Self {
            name: input.str()?,
            listed: input.str()?,
            of: input.option(|input| {
                let (function, _) = decoding.function(input)?;
                Ok((function, input.str()?))
            })?,
            read: input.option(|input| decoding.schema(input))?,
            default: input.bool()?,
            literal: input.bool()?,
            inherited: input.bool()?,
        })
    }

    /// Its default value.
    fn default(&self) -> Option<&'b str> {
        self.listed.split(' ').next().filter(|_| self.default)
    }

    /// Whether it lists `text`.
    fn lists(&self, text: &str) -> bool {
        !self.listed.is_empty() && self.listed.split(' ').any(|value| value == text)
    }
}

/// An option that gives the operand a field, read where its bytes lie: the field's name, the
/// number of the schema that reads it, and whether a call takes it from its operand's value.
#[derive(Debug, Clone, Copy)]
struct Gives<'b> {
    field: &'b str,
    schema: usize,
    inherited: bool,
}

/// A format, read where its body lies, naming the schemas it reads by number. Its message reads
/// a frame: the fields of its schema by slot, then its options, then the fields of its options'
/// schemas, then its `let` fields; the rules know the frame's fields. Only [`Format::new`]
/// makes one.
#[derive(Debug, Clone)]
pub(crate) struct Format<'b> {
    name: &'b str,
    /// The numbers of the further schemas whose values and texts it takes, each a
    /// little-endian `u16`.
    also: &'b [[u8; 2]],
    direction: Direction,
    options: Vec<Opt<'b>>,
    given: Vec<Gives<'b>>,
    /// The rules' bytes, which [`Rules::new`] reads.
    rules: &'b [u8],
    /// Whether it reads each field of its schema, by slot: `1` where it does.
    read: &'b [u8],
    /// The frame slot of each argument of its message, in the message's order, each a
    /// little-endian `u16`.
    slots: &'b [[u8; 2]],
    /// The message's bytes.
    message: &'b [u8],
}

/// The bind a format's body begins with, which the writer computes: the number of its schema,
/// the numbers of the other schemas it reads, each once, and its rules' bytes.
///
/// # Errors
///
/// The [`Undecoded`] rule the bytes break: [`Undecoded::Number`] for a schema past those
/// `decoding` holds.
fn bind<'b>(
    input: &mut Reader<'b>,
    decoding: &Decoding<'_>,
) -> Result<(usize, &'b [[u8; 2]], &'b [u8]), Undecoded> {
    Ok((decoding.schema(input)?, numbers(input)?, input.bytes()?))
}

/// The schema numbers a byte string `input` holds next, each a little-endian `u16`.
///
/// # Errors
///
/// As [`Reader::bytes`].
fn numbers<'b>(input: &mut Reader<'b>) -> Result<&'b [[u8; 2]], Undecoded> {
    Ok(input.bytes()?.as_chunks::<2>().0)
}

/// The schema number `number` holds.
const fn number(number: [u8; 2]) -> usize {
    u16::from_le_bytes(number) as usize
}

/// A format with the schemas it reads: its own, and each other one once, ascending by number,
/// and the tables its rules read.
#[derive(Clone)]
pub(crate) struct Bound<'f> {
    body: Body<'f>,
    decoding: Decoding<'f>,
    /// The number of the schema whose values it writes.
    number: usize,
    /// The tables its rules read.
    tables: Cow<'f, Tables>,
    of: Over<'f>,
    others: Vec<(usize, Over<'f>)>,
}

/// What a format writes: a text one of its schemas reads, the fields of the value a format's
/// message writes with its schema's number and the schema, or the text of a value of another
/// schema and that schema.
#[derive(Debug, Clone)]
pub(crate) enum Written<'a> {
    Text(&'a str),
    Fields(usize, &'a Over<'a>, &'a Fields<'a>),
    Value(Over<'a>, &'a str),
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
    given: Vec<Pending>,
}

/// Whether no name of `names` is given twice.
#[cfg(feature = "write")]
fn distinct<T: PartialEq>(names: impl Iterator<Item = T>) -> bool {
    let mut seen: Vec<T> = Vec::new();
    for name in names {
        if seen.contains(&name) {
            return false;
        }
        seen.push(name);
    }
    true
}

/// Where a format's frame takes its fields from: whether it reads each field of its schema, by
/// slot, and the frame slot of each argument of its message, in the message's order.
#[cfg(feature = "write")]
struct Layout {
    read: Box<[bool]>,
    slots: Box<[u16]>,
}

/// The layout of a format of the schema whose fields are `fields` that needs `needs`, its
/// frame naming `names`; `None` for an argument of `message` outside the frame or in a slot
/// past a `u16`.
#[cfg(feature = "write")]
fn layout(
    fields: &[&str],
    needs: &[Box<str>],
    names: &[&str],
    message: &Compiled,
) -> Option<Layout> {
    let read = fields
        .iter()
        .map(|field| needs.iter().any(|need| **need == **field))
        .collect();
    let slots = message
        .arguments()
        .map(|name| {
            let slot = names.iter().position(|held| *held == name)?;
            u16::try_from(slot).ok()
        })
        .collect::<Option<_>>()?;
    Some(Layout { read, slots })
}

/// The names the options `options` add to the frame after the fields `fields`: the options,
/// then the fields of their schemas, each schema's fields as `fields_of` gives them.
///
/// # Errors
///
/// The first option whose schema gives a field of `fields` or a name before it, or whose
/// schema `fields_of` lacks.
#[cfg(feature = "write")]
fn known<'a, I: Iterator<Item = &'a str>>(
    fields: &[&str],
    options: &'a [Choice],
    fields_of: impl Fn(usize) -> Option<I>,
) -> Result<Vec<&'a str>, &'a Choice> {
    let mut known: Vec<&str> = options.iter().map(|choice| &*choice.name).collect();
    for choice in options {
        let Some(number) = choice.values.read else {
            continue;
        };
        for field in fields_of(number).ok_or(choice)? {
            if fields.contains(&field) || known.contains(&field) {
                return Err(choice);
            }
            known.push(field);
        }
    }
    Ok(known)
}

/// The schemas a format reads beside its own, `of`, as `at` gives them, each once, in the order
/// `numbers` first gives them.
///
/// # Errors
///
/// The error of `at`, and [`CatalogError::Number`] for a number of no schema.
#[cfg(feature = "write")]
fn others<'f>(
    numbers: impl Iterator<Item = usize>,
    of: usize,
    at: impl Fn(usize) -> Result<Option<Over<'f>>, CatalogError>,
) -> Result<Vec<(usize, Over<'f>)>, CatalogError> {
    let mut others: Vec<(usize, Over<'f>)> = Vec::new();
    for number in numbers {
        if number == of || others.iter().any(|(known, _)| *known == number) {
            continue;
        }
        let schema = at(number)?.ok_or(CatalogError::Number {
            table: Table::Schemas,
            number,
        })?;
        others.push((number, schema));
    }
    Ok(others)
}

#[cfg(feature = "write")]
impl Loaded {
    /// The format `name` of a section's `entries`, in a module of `direction`, over the
    /// schemas, the tables and the functions `formatters` holds; and the numbers of the schemas
    /// whose default it is.
    ///
    /// # Errors
    ///
    /// [`LoadError::Format`] for a setting the section lacks, repeats or does not take, a
    /// name the context's functions hold, and a schema, field, function or table that is not
    /// defined; and the load error of its message, which names only the schema's fields, the
    /// options and the `let` fields.
    pub(crate) fn load(
        name: &str,
        settings: &[Setting<'_>],
        direction: Direction,
        formatters: &Formatters<'_>,
    ) -> Result<(Self, Vec<usize>), LoadError> {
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
        if formatters.named(name).is_some() {
            return Err(repeated(&section));
        }
        let mut read = Settings::default();
        for entry in settings {
            read.entry(entry, formatters).map_err(refused)?;
        }
        let of_name = &*read.of.ok_or_else(|| missing("of"))?.text;
        let number = |key: &str, name: &str| {
            formatters
                .schemas
                .number(name)
                .ok_or_else(|| unknown(key, name))
        };
        let of = number("of", of_name)?;
        let mut also: Vec<usize> = Vec::new();
        if let Some(entry) = read.also {
            for name in entry.text.split(' ') {
                let reads = number("reads", name)?;
                if reads == of || also.contains(&reads) {
                    return Err(text("reads"));
                }
                also.push(reads);
            }
        }
        let mut defaults: Vec<usize> = Vec::new();
        for name in read.default.iter().flat_map(|entry| entry.text.split(' ')) {
            let schema = number("default", name)?;
            if defaults.contains(&schema) || (schema != of && !also.contains(&schema)) {
                return Err(text("default"));
            }
            if formatters.default_of(schema).is_some() {
                return Err(repeated("default"));
            }
            defaults.push(schema);
        }
        let handle = formatters.schemas.handle();
        let of_kind = handle
            .at(of)
            .map_err(catalog)?
            .ok_or_else(|| unknown("of", of_name))?;
        let of_schema = of_kind.schema().map_err(catalog)?;
        let fields: Vec<&str> = of_schema.fields().collect();
        if let Some(choice) = read
            .options
            .iter()
            .find(|choice| fields.contains(&&*choice.name))
        {
            return Err(repeated(&choice.key()));
        }
        let mut given = Vec::with_capacity(read.given.len());
        for pending in &read.given {
            let key = format!("field.{}", pending.field);
            if !fields.contains(&&*pending.field) {
                return Err(unknown(&key, &pending.field));
            }
            let gives = match formatters.schemas.number(&pending.schema) {
                Some(number) => {
                    let kind = handle.at(number).map_err(catalog)?;
                    let schema = kind
                        .as_ref()
                        .map(Kind::schema)
                        .transpose()
                        .map_err(catalog)?;
                    schema
                        .filter(|schema| schema.slot(&pending.field).is_some())
                        .map(|_| number)
                }
                None => None,
            };
            let schema = gives.ok_or_else(|| unknown(&key, &pending.schema))?;
            if read
                .options
                .iter()
                .any(|choice| choice.name == pending.field)
            {
                return Err(repeated(&key));
            }
            given.push(Given {
                field: pending.field.clone(),
                schema,
                inherited: false,
            });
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
            inherit(&mut read.options, &mut given, &entry.text).map_err(refused)?;
        }
        let numbers = also
            .iter()
            .copied()
            .chain(read.options.iter().filter_map(|choice| choice.values.read))
            .chain(given.iter().map(|given| given.schema));
        let others = others(numbers, of, |number| handle.at(number)).map_err(catalog)?;
        let others = others
            .iter()
            .map(|(number, kind)| Ok((*number, kind.schema()?)))
            .collect::<Result<Vec<_>, CatalogError>>()
            .map_err(catalog)?;
        let known = known(&fields, &read.options, |number| {
            if number == of {
                return Some(of_schema.fields());
            }
            others
                .iter()
                .find(|(held, _)| *held == number)
                .map(|(_, schema)| schema.fields())
        })
        .map_err(|choice| repeated(&choice.key()))?;
        let lets = read.lets.map_or("", |entry| &*entry.text);
        let checks = read.checks.map_or("", |entry| &*entry.text);
        let schemas = formatters
            .schemas
            .held()
            .ok_or_else(|| LoadError::Configured {
                section: section.clone(),
            })?;
        let rules = schemas
            .rules(&section, of_name, &known, lets)
            .map_err(|error| refused(rule("let", error)))?
            .checked(schemas, &section, checks)
            .map_err(|error| refused(rule("check", error)))?;
        // A check whose fields come from no value refuses every value: the `let` lines that
        // compute them.
        let encoded = rules.encode().map_err(|_| text("let"))?;
        let constant = Rules::new(&encoded).and_then(|ruled| ruled.constant(schemas.tables()));
        constant
            .map_err(|_| text("let"))?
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
        let mut needs: Vec<Box<str>> = Vec::new();
        let bodies = applied
            .iter()
            .map(|at| formatters.format(*at).map_err(catalog))
            .collect::<Result<Vec<_>, _>>()?;
        let applying = bodies
            .iter()
            .flatten()
            .map(|body| body.needs().map_err(|rule| catalog(ruled(rule))))
            .collect::<Result<Vec<_>, _>>()?;
        let applying = applying.iter().flatten().copied();
        let ruled = rules.reads().map_err(|_| text("let"))?;
        let ruled = ruled.iter().filter_map(|slot| fields.get(*slot).copied());
        for need in compiled.arguments().chain(ruled).chain(applying) {
            if fields.contains(&need) && needs.iter().all(|held| **held != *need) {
                needs.push(need.into());
            }
        }
        let Layout {
            read: read_slots,
            slots,
        } = layout(&fields, &needs, &names, &compiled).ok_or_else(|| text("message"))?;
        let format = Self {
            name: name.into(),
            of,
            also,
            direction,
            read: read_slots,
            options: read.options,
            given,
            rules: encoded,
            needs,
            slots,
            message: compiled,
            applied,
        };
        Ok((format, defaults))
    }

    /// Whether it writes the values of the schema numbered `schema`: its own, or a further
    /// one.
    pub(crate) fn writes(&self, schema: usize) -> bool {
        self.of == schema || self.also.contains(&schema)
    }

    /// The formats its message applies to the value it writes, by number.
    pub(crate) fn applied(&self) -> &[usize] {
        &self.applied
    }
    /// The fields of the value it reads.
    pub(crate) fn needs(&self) -> impl Iterator<Item = &str> {
        self.needs.iter().map(|need| &**need)
    }
}

impl<'b> Format<'b> {
    /// The format of `body`, read where its bytes lie, whose calls name what `decoding` holds.
    /// The writer checks its shape ([`Loaded::check`], [`Bound::check`]).
    ///
    /// # Errors
    ///
    /// The [`Undecoded`] rule the bytes break: [`Undecoded::Number`] for a schema or a format
    /// past those `decoding` holds.
    pub(crate) fn new(body: &'b Body<'_>, decoding: &Decoding<'_>) -> Result<Self, Undecoded> {
        let mut input = Reader::new(&body.body);
        let (_, _, rules) = bind(&mut input, decoding)?;
        let also = numbers(&mut input)?;
        let direction = crate::code::decode_direction(&mut input)?;
        let options = input.list(|input| Opt::read(input, decoding))?;
        let given = input.list(|input| {
            Ok(Gives {
                field: input.str()?,
                schema: decoding.schema(input)?,
                inherited: input.bool()?,
            })
        })?;
        let read = input.bytes()?;
        let slots = input.bytes()?.as_chunks::<2>().0;
        let message = input.raw(input.remaining())?;
        Ok(Self {
            name: &body.name,
            also,
            direction,
            options,
            given,
            rules,
            read,
            slots,
            message,
        })
    }

    /// Whether it declares the option `name`: an option, or one that gives a field.
    fn declares(&self, name: &str) -> bool {
        self.options.iter().any(|choice| choice.name == name)
            || self.given.iter().any(|given| given.field == name)
    }

    #[cfg(feature = "load")]
    /// The number of the schema whose texts its option `name` takes: an option's
    /// `{:<schema>}`, or the schema of a `field.` option.
    pub(crate) fn schema_of(&self, name: &str) -> Option<usize> {
        let choice = self.options.iter().find(|choice| choice.name == name);
        let given = self.given.iter().find(|given| given.field == name);
        match (choice, given) {
            (Some(choice), _) => choice.read,
            (None, Some(given)) => Some(given.schema),
            (None, None) => None,
        }
    }

    /// Whether a call takes its option `name` from its operand's value.
    fn inherits(&self, name: &str) -> bool {
        self.options
            .iter()
            .any(|choice| choice.inherited && choice.name == name)
            || self
                .given
                .iter()
                .any(|given| given.inherited && given.field == name)
    }

    /// The options a call applies: its own `own`, then those of `inherited`, the options its
    /// operand's value carries, that it inherits and `own` does not give.
    fn options<'o>(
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
}

impl<'f> Bound<'f> {
    /// The format of `body`, whose calls name what `decoding` holds, with the schemas it reads,
    /// from `schemas`, whose tables `schemas` reads.
    ///
    /// # Errors
    ///
    /// [`CatalogError::Number`] for a schema `schemas` lacks, and the [`CatalogError`] of a
    /// format or a schema that breaks a rule of its encoding.
    pub(crate) fn new(
        body: Body<'f>,
        decoding: Decoding<'f>,
        schemas: Schemas<'f>,
    ) -> Result<Self, CatalogError> {
        let missing = |number| CatalogError::Number {
            table: Table::Schemas,
            number,
        };
        let (number, numbers, rules) =
            bind(&mut Reader::new(&body.body), &decoding).map_err(ruled)?;
        let of = schemas.at(number)?.ok_or(missing(number))?;
        let mut others = Vec::with_capacity(numbers.len());
        for &held in numbers {
            let held = self::number(held);
            others.push((held, schemas.at(held)?.ok_or(missing(held))?));
        }
        let tables = schemas.tables(Rules::tables(rules).map_err(ruled)?)?;
        Ok(Self {
            body,
            decoding,
            number,
            tables,
            of,
            others,
        })
    }

    /// The format, read where its body lies.
    ///
    /// # Errors
    ///
    /// [`CatalogError::Undecoded`] for a body that breaks a rule of its encoding.
    fn format(&self) -> Result<Format<'_>, CatalogError> {
        Format::new(&self.body, &self.decoding).map_err(ruled)
    }

    /// The number of the schema whose values it writes.
    pub(crate) const fn number(&self) -> usize {
        self.number
    }

    /// The options a call applies: its own `own`, then those of `inherited`, the options its
    /// operand's value carries, that it inherits and `own` does not give.
    ///
    /// # Errors
    ///
    /// As [`Bound::format`].
    pub(crate) fn options<'o>(
        &self,
        inherited: &[(&'o str, &'o str)],
        own: &[(&'o str, &'o str)],
    ) -> Result<Vec<(&'o str, &'o str)>, CatalogError> {
        Ok(self.format()?.options(inherited, own))
    }

    /// The schema numbered `number` among those it reads.
    ///
    /// # Errors
    ///
    /// [`CatalogError::Number`] for a schema it does not read.
    fn schema(&self, number: usize) -> Result<&Over<'f>, CatalogError> {
        if number == self.number {
            return Ok(&self.of);
        }
        self.others
            .iter()
            .find(|(held, _)| *held == number)
            .map(|(_, schema)| schema)
            .ok_or(CatalogError::Number {
                table: Table::Schemas,
                number,
            })
    }

    /// The schema numbered `number` among those it reads, read where its bytes lie.
    ///
    /// # Errors
    ///
    /// As [`Bound::schema`], and the [`CatalogError`] of a schema that breaks a rule of its
    /// encoding.
    fn view(&self, number: usize) -> Result<Schema<'_>, CatalogError> {
        self.schema(number)?.schema()
    }

    /// Checks the shape a load gives `format`, its own, against the schemas it reads: each field option
    /// of a field of its schema, which the option's schema gives; options named apart from
    /// its fields, whose schemas give names the frame does not hold; rules over its frame,
    /// with no check that refuses every value; needed fields of its schema, among them each its
    /// message or its rules read; a layout of the frame its message reads (feature `write`).
    ///
    /// # Errors
    ///
    /// [`CatalogError::Undecoded`] for another shape, and the [`CatalogError`] of a read of a
    /// table.
    #[cfg(feature = "write")]
    pub(crate) fn check(&self, format: &Loaded) -> Result<(), CatalogError> {
        let of = self.of.schema()?;
        let fields: Vec<&str> = of.fields().collect();
        let view = |number: usize| self.schema(number).ok().and_then(|kind| kind.schema().ok());
        let given = format.given.iter().all(|given| {
            fields.contains(&&*given.field)
                && view(given.schema).is_some_and(|schema| schema.slot(&given.field).is_some())
        });
        let options = format
            .options
            .iter()
            .all(|choice| !fields.contains(&&*choice.name));
        let known = known(&fields, &format.options, |number| {
            view(number).map(|schema| schema.fields())
        });
        let undecoded = || CatalogError::Undecoded {
            part: Part::Format,
            rule: Undecoded::Value,
        };
        let known = known.map_err(|_| undecoded())?;
        let undecoded_rules = |rule| CatalogError::Undecoded {
            part: Part::Format,
            rule,
        };
        let set = RuleSet::decode(&format.rules).map_err(undecoded_rules)?;
        set.check(&format.rules, &self.tables)
            .map_err(undecoded_rules)?;
        let constant = Rules::new(&format.rules)
            .and_then(|rules| rules.constant(&self.tables))
            .map_err(undecoded_rules)?
            .is_ok();
        let rules = set.over(&of, &known).map_err(schemas::undecoded)? && constant;
        let mut names = fields.clone();
        names.extend(known.iter().copied());
        names.extend(set.names());
        let ruled = set.reads().map_err(undecoded_rules)?;
        let ruled = ruled.iter().filter_map(|slot| fields.get(*slot).copied());
        let needed = format.needs.iter().all(|need| fields.contains(&&**need))
            && format
                .message
                .arguments()
                .chain(ruled)
                .filter(|name| fields.contains(name))
                .all(|name| format.needs.iter().any(|need| **need == *name));
        let laid = layout(&fields, &format.needs, &names, &format.message)
            .is_some_and(|layout| layout.read == format.read && layout.slots == format.slots);
        if !(given && options && rules && needed && laid) {
            return Err(undecoded());
        }
        Ok(())
    }

    /// The schema numbered `number` among those whose values and texts it takes beside its
    /// own.
    ///
    /// # Errors
    ///
    /// As [`Bound::format`] and [`Bound::schema`].
    pub(crate) fn reading(&self, number: usize) -> Result<Option<&Over<'f>>, CatalogError> {
        let format = self.format()?;
        if format.also.iter().any(|held| self::number(*held) == number) {
            self.schema(number).map(Some)
        } else {
            Ok(None)
        }
    }

    /// Whether the option `choice` takes `text`, which the load or a resolution gives.
    ///
    /// # Errors
    ///
    /// The [`CatalogError`] of a format the check reads or of a read of a table.
    fn takes(
        &self,
        choice: &Opt<'_>,
        text: &str,
        formatters: &Formatters<'_>,
    ) -> Result<bool, CatalogError> {
        if choice.lists(text) {
            return Ok(true);
        }
        if let Some((function, option)) = choice.of {
            match formatters.option(function, option, OptionValue::Literal(text)) {
                Ok(()) => return Ok(true),
                Err(Refused::Catalog(cause)) => return Err(cause),
                Err(Refused::Refusal(_)) => {}
            }
        }
        match choice.read {
            Some(number) => {
                let schema = self.view(number)?;
                Ok(schema.try_read(text).map_err(schemas::undecoded)?.is_ok())
            }
            None => Ok(false),
        }
    }

    /// The field `text` gives through the field option `given`: the field of its name the
    /// option's schema reads from it; `None` for a text the schema does not read.
    ///
    /// # Errors
    ///
    /// The [`CatalogError`] of a read of a table.
    fn given<'a>(
        &'a self,
        given: &Gives<'_>,
        text: &'a str,
    ) -> Result<Option<Held<'a>>, CatalogError> {
        let schema = self.view(given.schema)?;
        let Ok(fields) = schema.try_read(text).map_err(schemas::undecoded)? else {
            return Ok(None);
        };
        Ok(schema.slot(given.field).and_then(|slot| fields.held(slot)))
    }

    /// The field `text` gives through `given`, where the operand holds `held` or no field;
    /// `None` for a text the schema does not read, and for a field other than `held`. An equal
    /// field overrides nothing (MF2's `:currency` `currency` option, spec/functions/number.md
    /// "`:currency` Operands").
    ///
    /// # Errors
    ///
    /// As [`Bound::given`].
    fn agreed<'a>(
        &'a self,
        given: &Gives<'_>,
        held: Option<Held<'a>>,
        text: &'a str,
    ) -> Result<Option<Held<'a>>, CatalogError> {
        let Some(read) = self.given(given, text)? else {
            return Ok(None);
        };
        Ok(match held {
            None => Some(read),
            Some(held) => {
                let equal = held.field().compare(&read.field()) == Some(Ordering::Equal);
                equal.then_some(held)
            }
        })
    }

    /// The failure of a frame whose check reads the given fields in the slots `reaches`: Bad
    /// Option, naming the first in frame order, when options alone reach them; Bad Operand when
    /// a field of the operand reaches them, and when nothing does. An option reaches its own
    /// slot and the fields of its schema; `called` names the fields of the operand the call's
    /// own options alone give.
    fn blame(
        &self,
        format: &Format<'_>,
        of: &Schema<'_>,
        reaches: &[usize],
        called: &[&str],
    ) -> Failure {
        let operand = of
            .fields()
            .map(|field| called.iter().find(|name| **name == field).copied());
        let own = format.options.iter().map(|choice| Some(choice.name));
        let mut read = Vec::new();
        for choice in &format.options {
            let size = match choice.read.map(|number| self.view(number)) {
                None => 0,
                Some(Ok(schema)) => schema.size(),
                Some(Err(cause)) => return Failure::Catalog(cause),
            };
            read.extend(std::iter::repeat_n(Some(choice.name), size));
        }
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
        let format = self.format()?;
        let refused = || -> Refused {
            Refusal::Option {
                option: name.to_owned(),
            }
            .into()
        };
        if let Some(given) = format.given.iter().find(|given| given.field == name) {
            return match value.text() {
                Some(text) if self.given(given, text)?.is_none() => Err(refused()),
                Some(_) | None => Ok(()),
            };
        }
        let choice = format
            .options
            .iter()
            .find(|choice| choice.name == name)
            .ok_or_else(refused)?;
        let literal = matches!(value, OptionValue::Literal(_));
        if choice.literal && !literal {
            return Err(refused());
        }
        match value.text() {
            Some(text) if !self.takes(choice, text, formatters)? => Err(refused()),
            Some(_) | None => Ok(()),
        }
    }

    #[cfg(feature = "load")]
    /// Whether one of its schemas reads `text`.
    ///
    /// # Errors
    ///
    /// The [`CatalogError`] of a read of a table.
    pub(crate) fn reads_text(&self, text: &str) -> Result<bool, CatalogError> {
        let reads = |kind: &Over<'_>| -> Result<bool, CatalogError> {
            let read = kind.schema()?.try_read(text).map_err(schemas::undecoded)?;
            Ok(read.is_ok())
        };
        if reads(&self.of)? {
            return Ok(true);
        }
        for &held in self.format()?.also {
            if reads(self.schema(number(held))?)? {
                return Ok(true);
            }
        }
        Ok(false)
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
    /// none of its schemas reads; and the failure of a check, as [`Bound::blame`] gives it.
    fn frame<'a>(
        &'a self,
        format: &Format<'a>,
        of: &Schema<'a>,
        value: &'a Written<'a>,
        inherited: &[(&'a str, &'a str)],
        own: &[(&'a str, &'a str)],
        formatters: &'a Formatters<'a>,
    ) -> Result<Fields<'a>, Failure> {
        let refused = |name: &str| Failure::Option(name.to_owned());
        for &(name, _) in own {
            if !format.declares(name) {
                return Err(refused(name));
            }
        }
        let options = format.options(inherited, own);
        let operand = self.operand(format, of, value)?;
        let rules = Rules::new(format.rules).map_err(|rule| Failure::Catalog(ruled(rule)))?;
        let mut frame = Fields::with_capacity(rules.size());
        let mut called = Vec::new();
        for (slot, field) in of.fields().enumerate() {
            let mut held = operand.held(slot);
            if let Some(given) = format.given.iter().find(|given| given.field == field) {
                let carried = inherited
                    .iter()
                    .filter(|_| given.inherited)
                    .find(|(name, _)| **name == *field);
                if let Some(&(name, text)) = carried {
                    let agreed = self.agreed(given, held, text).map_err(Failure::Catalog)?;
                    held = Some(agreed.ok_or_else(|| refused(name))?);
                }
                if let Some(&(name, text)) = own.iter().find(|(name, _)| **name == *field) {
                    if held.is_none() {
                        called.push(field);
                    }
                    let agreed = self.agreed(given, held, text).map_err(Failure::Catalog)?;
                    held = Some(agreed.ok_or_else(|| refused(name))?);
                }
            }
            frame.push_held(held);
        }
        let mut texts = Vec::with_capacity(format.options.len());
        for choice in &format.options {
            let given = options.iter().find(|(name, _)| *name == choice.name);
            let taken = |text| {
                self.takes(choice, text, formatters)
                    .map_err(Failure::Catalog)
            };
            let text = match given {
                Some(&(_, text)) if taken(text)? => Some(text),
                Some(&(name, _)) => return Err(refused(name)),
                None => choice.default(),
            };
            frame.push(text.map(Field::Text));
            texts.push(text);
        }
        for (choice, text) in format.options.iter().zip(texts) {
            let Some(number) = choice.read else {
                continue;
            };
            let read = self.view(number).map_err(Failure::Catalog)?;
            let fields = match text {
                Some(text) => read
                    .try_read(text)
                    .map_err(|rule| Failure::Catalog(schemas::undecoded(rule)))?
                    .ok(),
                None => None,
            };
            for slot in 0..read.size() {
                frame.push_held(fields.as_ref().and_then(|fields| fields.held(slot)));
            }
        }
        rules
            .derive(&mut frame, &self.tables)
            .map_err(|rule| Failure::Catalog(ruled(rule)))?
            .map_err(|refused| self.blame(format, of, &refused.reaches, &called))?;
        Ok(frame)
    }

    /// The fields of `value` by the slots of its own schema: a text its schemas read, or a
    /// value's fields, each of another schema's under its name.
    ///
    /// # Errors
    ///
    /// [`Failure::Operand`] for a text none of its schemas reads.
    fn operand<'a>(
        &'a self,
        format: &Format<'_>,
        of: &Schema<'a>,
        value: &'a Written<'a>,
    ) -> Result<Fields<'a>, Failure> {
        let catalog = |rule| Failure::Catalog(schemas::undecoded(rule));
        let mapped = |from: &Schema<'_>, fields: &Fields<'a>| {
            let mut mapped = Fields::with_capacity(format.read.len());
            for (name, read) in of.fields().zip(format.read) {
                let slot = if *read == 1 { from.slot(name) } else { None };
                mapped.push_held(slot.and_then(|slot| fields.held(slot)));
            }
            mapped
        };
        match value {
            Written::Fields(number, _, fields) if *number == self.number => Ok((*fields).clone()),
            Written::Fields(_, from, fields) => {
                let from = from.schema().map_err(Failure::Catalog)?;
                Ok(mapped(&from, fields))
            }
            Written::Value(from, text) => {
                let from = from.schema().map_err(Failure::Catalog)?;
                let fields = from
                    .try_read(text)
                    .map_err(catalog)?
                    .map_err(|_| Failure::Operand)?;
                Ok(mapped(&from, &fields))
            }
            Written::Text(text) => {
                if let Ok(fields) = of.try_read(text).map_err(catalog)? {
                    return Ok(fields);
                }
                for &held in format.also {
                    let from = self.view(number(held)).map_err(Failure::Catalog)?;
                    if let Ok(fields) = from.try_read(text).map_err(catalog)? {
                        return Ok(mapped(&from, &fields));
                    }
                }
                Err(Failure::Operand)
            }
        }
    }

    /// Checks `value` with the options it carries, `inherited`, and the call's `own`: the
    /// resolved value of a call of the format keeps its operand's value, with the options.
    ///
    /// # Errors
    ///
    /// As [`Bound::frame`].
    pub(crate) fn resolve<'a>(
        &'a self,
        value: &'a Written<'a>,
        inherited: &[(&'a str, &'a str)],
        own: &[(&'a str, &'a str)],
        formatters: &'a Formatters<'a>,
    ) -> Result<(), Failure> {
        let format = self.format().map_err(Failure::Catalog)?;
        let of = self.of.schema().map_err(Failure::Catalog)?;
        self.frame(&format, &of, value, inherited, own, formatters)
            .map(drop)
    }

    /// Writes `value` with the options it carries, `inherited`, and the call's `own`: its
    /// message resolved over the frame.
    ///
    /// # Errors
    ///
    /// As [`Bound::frame`], and [`Failure::Operand`] for a value that lacks a field its
    /// message writes, or one that a function its message calls refuses.
    pub(crate) fn apply<'a>(
        &'a self,
        value: &'a Written<'a>,
        inherited: &[(&'a str, &'a str)],
        own: &[(&'a str, &'a str)],
        formatters: &'a Formatters<'a>,
    ) -> Result<(String, Direction), Failure> {
        let format = self.format().map_err(Failure::Catalog)?;
        let of = self.of.schema().map_err(Failure::Catalog)?;
        let frame = self.frame(&format, &of, value, inherited, own, formatters)?;
        let (keys, message) = decoded(format.message, crate::catalog::Part::Format, |input| {
            Ok((
                compile::arguments(input)?,
                Message::read(input, self.decoding)?,
            ))
        })
        .map_err(Failure::Catalog)?;
        let first = of.size();
        let omitted = |slot: usize| {
            slot.checked_sub(first)
                .and_then(|at| format.options.get(at))
                .is_some_and(|choice| choice.default().is_none())
        };
        let slots = format
            .slots
            .iter()
            .map(|slot| usize::from(u16::from_le_bytes(*slot)));
        let keys = keys.into_iter().zip(slots);
        let args = Args::fields(&frame, keys, omitted);
        let object = Object {
            number: self.number,
            schema: &self.of,
            fields: &frame,
        };
        let text = message
            .resolve(format.name, &args, formatters, Bidi::None, Some(object))
            .map_err(|error| match error {
                crate::ResolveError::Catalog { cause, .. } => Failure::Catalog(cause),
                _ => Failure::Operand,
            })?;
        Ok((text.to_string(), format.direction))
    }
}

/// The [`CatalogError`] of a format's rules that break `rule`.
const fn ruled(rule: Undecoded) -> CatalogError {
    CatalogError::Undecoded {
        part: crate::catalog::Part::Format,
        rule,
    }
}

/// `numbers`, each a little-endian `u16`; `None` for a number past a `u16`.
#[cfg(feature = "write")]
fn wide(numbers: &[usize]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(numbers.len() * 2);
    for number in numbers {
        out.extend_from_slice(&u16::try_from(*number).ok()?.to_le_bytes());
    }
    Some(out)
}

/// Marks each option `text` names, space-separated, among `options` and `given`, as one a call
/// takes from its operand's value.
///
/// # Errors
///
/// [`FormatRule::Unknown`] for a name the section declares no option of, and
/// [`FormatRule::Text`] for a name given twice.
#[cfg(feature = "write")]
fn inherit(options: &mut [Choice], given: &mut [Given], text: &str) -> Result<(), FormatRule> {
    let key = "inherits";
    for name in text.split(' ') {
        let choice = options.iter_mut().find(|choice| *choice.name == *name);
        let field = given.iter_mut().find(|given| *given.field == *name);
        let flag = match (choice, field) {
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
    ) -> Result<(), FormatRule> {
        let key = &*entry.key;
        let repeated = || FormatRule::Repeated { key: key.into() };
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

    /// Reads an `option.<name>`, `optional.<name>` or `field.<name>` setting.
    ///
    /// # Errors
    ///
    /// As [`Settings::entry`].
    fn declared(
        &mut self,
        entry: &Setting<'_>,
        formatters: &Formatters<'_>,
    ) -> Result<(), FormatRule> {
        let key = &*entry.key;
        let text = || FormatRule::Text { key: key.into() };
        let (kind, name) = key
            .split_once('.')
            .filter(|(_, name)| !name.is_empty())
            .ok_or_else(|| FormatRule::Undefined { key: key.into() })?;
        let held = self.options.iter().any(|choice| *choice.name == *name)
            || self.given.iter().any(|given| *given.field == *name);
        if held {
            return Err(FormatRule::Repeated { key: key.into() });
        }
        let default = match kind {
            "field" => {
                self.given.push(Pending {
                    field: name.into(),
                    schema: (*entry.text).into(),
                });
                return Ok(());
            }
            "option" => true,
            "optional" => false,
            _ => return Err(FormatRule::Undefined { key: key.into() }),
        };
        let mut listed: Vec<Box<str>> = Vec::new();
        let mut of = None;
        let mut read = None;
        for value in entry.text.split(' ') {
            if let Some(schema) = value
                .strip_prefix("{:")
                .and_then(|rest| rest.strip_suffix('}'))
            {
                let unknown = || FormatRule::Unknown {
                    key: key.into(),
                    name: schema.into(),
                };
                let reads = formatters.schemas.number(schema).ok_or_else(unknown)?;
                if read.replace(reads).is_some() {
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

#[cfg(feature = "write")]
impl Loaded {
    /// The numbers of the schemas it reads beside its own, each once: the further schemas,
    /// those its options read, then those its field options read; each a little-endian `u16`.
    /// `None` for a number past a `u16`.
    fn others(&self) -> Option<Vec<u8>> {
        let mut others: Vec<usize> = Vec::new();
        let numbers = self
            .also
            .iter()
            .copied()
            .chain(self.options.iter().filter_map(|choice| choice.values.read))
            .chain(self.given.iter().map(|given| given.schema));
        for number in numbers {
            if number != self.of && !others.contains(&number) {
                others.push(number);
            }
        }
        wide(&others)
    }

    /// Its name, the fields it needs and its body, which [`Format::new`] reads: its bind (the
    /// numbers of its schema and of the other schemas it reads, and its rules), the numbers of
    /// its further schemas, its direction, options, field options, which slots of its schema
    /// it reads, the frame slots of its message's arguments and its message.
    /// `None` for a schema number past a `u16`.
    pub(crate) fn body(&self) -> Option<Body<'static>> {
        let strs =
            |out: &mut Writer, items: &[Box<str>]| out.list(items, |out, item| out.str(item));
        let mut needs = Writer::new();
        strs(&mut needs, &self.needs);
        let mut out = Writer::new();
        out.usize(self.of);
        out.bytes(&self.others()?);
        out.bytes(&self.rules);
        out.bytes(&wide(&self.also)?);
        crate::code::encode_direction(&mut out, self.direction);
        out.list(&self.options, |out, choice| {
            out.str(&choice.name);
            out.str(&choice.values.listed.join(" "));
            out.option(choice.values.of.as_ref(), |out, of| {
                crate::code::encode_function(out, of.function, &of.name);
                out.str(&of.option);
            });
            out.option(choice.values.read.as_ref(), |out, read| out.usize(*read));
            out.bool(choice.values.default);
            out.bool(choice.literal);
            out.bool(choice.inherited);
        });
        out.list(&self.given, |out, given| {
            out.str(&given.field);
            out.usize(given.schema);
            out.bool(given.inherited);
        });
        let read: Vec<u8> = self.read.iter().map(|read| u8::from(*read)).collect();
        out.bytes(&read);
        let slots: Vec<u8> = self
            .slots
            .iter()
            .flat_map(|slot| slot.to_le_bytes())
            .collect();
        out.bytes(&slots);
        self.message.encode(&mut out);
        Some(Body {
            name: Cow::Owned(self.name.to_string()),
            needs: Cow::Owned(needs.into_bytes()),
            body: Cow::Owned(out.into_bytes()),
        })
    }

    /// The format of `body`, whose calls name what `decoding` holds, decoded for the writer's
    /// checks.
    ///
    /// # Errors
    ///
    /// The [`Undecoded`] rule the bytes break, as [`Format::new`] reads them:
    /// [`Undecoded::Number`] for a schema past those `decoding` holds, and
    /// [`Undecoded::Value`] for other bytes than [`Loaded::body`] writes of the format they
    /// give.
    pub(crate) fn decode(body: &Body<'_>, decoding: &Decoding<'_>) -> Result<Self, Undecoded> {
        let mut input = Reader::new(&body.body);
        let schema = |input: &mut Reader<'_>| decoding.schema(input);
        let boxed = |input: &mut Reader<'_>| input.boxed();
        let (of, others, rules) = bind(&mut input, decoding)?;
        let rules = rules.to_vec();
        let held = |numbers: &[[u8; 2]]| -> Result<Vec<usize>, Undecoded> {
            let numbers: Vec<usize> = numbers.iter().map(|held| number(*held)).collect();
            match numbers.iter().all(|number| *number < decoding.schemas) {
                true => Ok(numbers),
                false => Err(Undecoded::Number),
            }
        };
        let _: Vec<usize> = held(others)?;
        let also = held(numbers(&mut input)?)?;
        let direction = crate::code::decode_direction(&mut input)?;
        let options: Vec<Choice> = input.list(|input| {
            let name = input.boxed()?;
            let listed = input.str()?;
            let listed = match listed.is_empty() {
                true => Vec::new(),
                false => listed.split(' ').map(Box::from).collect(),
            };
            Ok(Choice {
                name,
                values: Values {
                    listed,
                    of: input.option(|input| {
                        let (function, name) = decoding.function(input)?;
                        Ok(Of {
                            function,
                            name: name.into(),
                            option: input.boxed()?,
                        })
                    })?,
                    read: input.option(schema)?,
                    default: input.bool()?,
                },
                literal: input.bool()?,
                inherited: input.bool()?,
            })
        })?;
        let given: Vec<Given> = input.list(|input| {
            Ok(Given {
                field: input.boxed()?,
                schema: schema(input)?,
                inherited: input.bool()?,
            })
        })?;
        let read = input.bytes()?.iter().map(|read| *read == 1).collect();
        let slots = input.bytes()?.as_chunks::<2>().0;
        let slots = slots.iter().map(|slot| u16::from_le_bytes(*slot)).collect();
        let message = Compiled::decode(&mut input)?;
        let applied = message.applied(*decoding)?;
        let mut needs = Reader::new(&body.needs);
        let needs_read = needs.list(boxed)?;
        needs.finish()?;
        let format = Self {
            name: (*body.name).into(),
            of,
            also,
            direction,
            options,
            given,
            rules,
            needs: needs_read,
            read,
            slots,
            message,
            applied,
        };
        let written = format.body().ok_or(Undecoded::Value)?;
        if *written.body != *body.body {
            return Err(Undecoded::Value);
        }
        Ok(format)
    }

    /// Checks the shape [`Loaded::load`] gives a format apart from its schemas, which
    /// [`Format::new`] trusts, its message's calls naming what `decoding` holds.
    ///
    /// # Errors
    ///
    /// [`Undecoded::Value`] for an empty name; a further schema named twice or named as its
    /// own; an option named twice, without a value to default to, with an empty value or a
    /// value listed twice; a field option named twice or named as an option; a needed field
    /// named twice; and the rule its message breaks.
    pub(crate) fn check(&self, decoding: Decoding<'_>) -> Result<(), Undecoded> {
        let options = &self.options;
        let schemas_shaped = distinct(self.also.iter().chain([&self.of]));
        let options_shaped = distinct(options.iter().map(|choice| &*choice.name))
            && options.iter().all(|choice| {
                !choice.name.is_empty()
                    && choice.values.listed.iter().all(|value| !value.is_empty())
                    && distinct(choice.values.listed.iter().map(|value| &**value))
                    && (!choice.values.default || !choice.values.listed.is_empty())
            });
        let given_shaped = distinct(self.given.iter().map(|given| &*given.field))
            && self
                .given
                .iter()
                .all(|given| options.iter().all(|choice| choice.name != given.field));
        let shaped = !self.name.is_empty()
            && schemas_shaped
            && options_shaped
            && given_shaped
            && distinct(self.needs.iter().map(|need| &**need));
        if !shaped {
            return Err(Undecoded::Value);
        }
        self.message.check(decoding)
    }
}
