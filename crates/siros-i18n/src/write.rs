//! The catalog writer (feature `write`): a loaded context's wording and formats as the bytes
//! [`Context::open`] reads, with the texts of its constant messages and of the given messages
//! resolved.

use rustc_hash::FxHashSet;
use siros_syntax::code::Writer;

use crate::args::Args;
use crate::catalog::{
    CatalogError, Functions, HEADER, MAGIC, NO_DEFAULT, Part, ReadAt, Table, VERSION, Window,
};
use crate::compile::Compiled;
use crate::context::Context;
use crate::error::{CompileError, ResolveError};
use crate::format::Formatters;
use crate::message::Message;

/// A key and its value, before the data's place is known.
struct Keyed {
    key: Vec<u8>,
    value: Vec<u8>,
}

/// A record table: its records, the data offsets among their words counting from the data's
/// start.
struct Out<const N: usize> {
    records: Vec<[u32; N]>,
    /// Which words of a record are data offsets.
    offsets: [bool; N],
}

/// The bytes after the tables: keys and values.
#[derive(Default)]
struct Data(Vec<u8>);

impl Data {
    /// Appends `bytes`, and gives their offset in the data and their length.
    fn put(&mut self, bytes: &[u8]) -> Result<[u32; 2], CompileError> {
        let offset = u32::try_from(self.0.len()).map_err(|_| CompileError::Size)?;
        let length = u32::try_from(bytes.len()).map_err(|_| CompileError::Size)?;
        self.0.extend_from_slice(bytes);
        Ok([offset, length])
    }

    /// Appends each of `keys` after the others, and gives each one's offset and length: a
    /// table's keys stand together, which a reader reads in one span.
    fn keys<'k>(
        &mut self,
        keys: impl Iterator<Item = &'k [u8]>,
    ) -> Result<Vec<[u32; 2]>, CompileError> {
        keys.map(|key| self.put(key)).collect()
    }
}

impl<const N: usize> Out<N> {
    /// No record; `offsets` marks the words of a record that are data offsets.
    const fn new(offsets: [bool; N]) -> Self {
        Self {
            records: Vec::new(),
            offsets,
        }
    }

    /// The count of records.
    fn count(&self) -> Result<u32, CompileError> {
        u32::try_from(self.records.len()).map_err(|_| CompileError::Size)
    }

    /// The records' bytes.
    fn length(&self) -> Result<u32, CompileError> {
        let size = u32::try_from(4 * N).map_err(|_| CompileError::Size)?;
        self.count()?.checked_mul(size).ok_or(CompileError::Size)
    }

    /// Writes the records to `out`, each data offset moved by `start`.
    fn write(&self, out: &mut Vec<u8>, start: u32) -> Result<(), CompileError> {
        for record in &self.records {
            for (word, offset) in record.iter().zip(self.offsets) {
                let word = if offset {
                    word.checked_add(start).ok_or(CompileError::Size)?
                } else {
                    *word
                };
                out.extend_from_slice(&word.to_le_bytes());
            }
        }
        Ok(())
    }
}

/// What a base catalog holds beside its wording, encoded: its head's locale, bidi strategy and
/// formatters' states, each format by number, each schema by number, and each table its
/// schemas and formats read, by number.
struct Configuration<'f> {
    head: Vec<u8>,
    formats: Vec<Encoded<'f>>,
    schemas: Vec<Kind>,
    tables: Vec<(u16, &'f [u8], &'f [u8])>,
}

/// A format, encoded: its name, the fields it needs and its body.
struct Encoded<'f> {
    name: &'f str,
    needs: &'f [u8],
    body: &'f [u8],
}

/// A schema, encoded: its name, its bytes and the number of the format that is its default, or
/// [`NO_DEFAULT`].
struct Kind {
    name: Box<str>,
    bytes: Vec<u8>,
    default: u32,
}

/// The tables of a base catalog's configuration, as the writer fills them.
struct Parts {
    formats: Out<3>,
    names: Out<3>,
    schemas: Out<3>,
    schema_names: Out<3>,
    tables: Out<3>,
}

impl<'f> Configuration<'f> {
    /// The configuration of a base of `locale` and `bidi` over `formatters`, which its modules
    /// loaded.
    ///
    /// # Errors
    ///
    /// [`CompileError::Opened`] for formatters a catalog gave, and [`CompileError::Size`] for a
    /// format number past a `u32`.
    fn of(
        locale: Option<&str>,
        bidi: crate::Bidi,
        formatters: &'f Formatters<'_>,
    ) -> Result<Self, CompileError> {
        let mut head = Writer::new();
        head.option(locale, |out, tag| out.str(tag));
        head.byte(bidi.code());
        let mut states = Vec::with_capacity(formatters.coded().len());
        for coded in formatters.coded() {
            states.push(coded.state().ok_or(CompileError::Opened)?);
        }
        head.list(&states, |out, (sections, state)| {
            out.list(sections, |out, section| out.str(section));
            out.bytes(state);
        });
        let loaded = formatters.formats().ok_or(CompileError::Opened)?;
        let formats = loaded
            .iter()
            .map(|format| Encoded {
                name: &format.name,
                needs: &format.needs,
                body: &format.body,
            })
            .collect();
        let defaults = formatters.defaults().ok_or(CompileError::Opened)?;
        let held = formatters.schemas.held().ok_or(CompileError::Opened)?;
        let mut schemas = Vec::with_capacity(held.len());
        for number in 0..held.len() {
            let (name, bytes) = held.bytes(number).ok_or(CompileError::Opened)?;
            let default = match defaults.iter().find(|(of, _)| *of == number) {
                Some((_, format)) => u32::try_from(*format).map_err(|_| CompileError::Size)?,
                None => NO_DEFAULT,
            };
            schemas.push(Kind {
                name: name.into(),
                bytes: bytes.to_vec(),
                default,
            });
        }
        let tables = held
            .tables()
            .each()
            .map(|table| table.map(|(number, index, texts)| (number, index.bytes(), texts)))
            .collect::<Result<_, _>>()
            .map_err(|rule| CompileError::Catalog {
                cause: CatalogError::Undecoded {
                    part: Part::Table,
                    rule,
                },
            })?;
        Ok(Self {
            head: head.into_bytes(),
            formats,
            schemas,
            tables,
        })
    }
}

impl Context<'_> {
    /// The catalog of the context's wording, for [`Context::open`] (feature `write`): of a context
    /// its modules loaded, its formatters' states, its schemas, its formats and its messages. It
    /// holds the text of each message that names no argument, and of each message of `held` its own
    /// modules word, under its id and arguments. Equal contexts and messages give equal bytes.
    ///
    /// # Errors
    ///
    /// [`CompileError::Opened`] for a context that opened a catalog,
    /// [`CompileError::Unresolved`] for such a message that does not resolve,
    /// [`CompileError::Size`] for a catalog past 4,294,967,295 bytes, and
    /// [`CompileError::Catalog`] for a catalog that [`Context::verify`] refuses.
    pub fn compile(&self, held: &[&dyn Message]) -> Result<Vec<u8>, CompileError> {
        let formatters = self.compiling().ok_or(CompileError::Opened)?;
        let mut own = self.own();
        own.sort_unstable_by(|(a, _), (b, _)| a.cmp(b));
        let texts = self.texts(&own, held, formatters)?;
        let holding: FxHashSet<&str> = texts.iter().map(|(id, _)| *id).collect();
        let mut data = Data::default();
        let mut messages = Out::new([true, false, true, false, false]);
        let ids = data.keys(own.iter().map(|(id, _)| id.as_bytes()))?;
        for ((id, compiled), [key, key_length]) in own.iter().zip(ids) {
            let mut head = Writer::new();
            head.bool(holding.contains(id.as_str()));
            compiled.encode_arguments(&mut head);
            let [value, head_length] = data.put(&head.into_bytes())?;
            let [_, body_length] = data.put(compiled.rest())?;
            messages
                .records
                .push([key, key_length, value, head_length, body_length]);
        }
        let mut held_out = Out::new([true, false, true, false]);
        let keys = data.keys(texts.iter().map(|(_, keyed)| keyed.key.as_slice()))?;
        for ((_, keyed), [key, key_length]) in texts.iter().zip(keys) {
            let [value, length] = data.put(&keyed.value)?;
            held_out.records.push([key, key_length, value, length]);
        }
        let mut parts = Parts {
            formats: Out::new([true, false, false]),
            names: Out::new([true, false, false]),
            schemas: Out::new([true, false, false]),
            schema_names: Out::new([true, false, false]),
            tables: Out::new([true, false, true]),
        };
        let locale = self.locale().map(crate::LocaleTag::as_str);
        let configuration = Configuration::of(locale, self.bidi(), formatters)?;
        let mut head = Writer::new();
        head.raw(&configuration.head);
        configuration.write(&mut data, &mut parts)?;
        let head = head.into_bytes();
        let tables = [
            (messages.length()?, messages.count()?),
            (held_out.length()?, held_out.count()?),
            (parts.formats.length()?, parts.formats.count()?),
            (parts.names.length()?, parts.names.count()?),
            (parts.schemas.length()?, parts.schemas.count()?),
            (parts.schema_names.length()?, parts.schema_names.count()?),
            (parts.tables.length()?, parts.tables.count()?),
        ];
        let head_length = u32::try_from(head.len()).map_err(|_| CompileError::Size)?;
        let mut at = HEADER.checked_add(head_length).ok_or(CompileError::Size)?;
        let mut placed = Vec::with_capacity(tables.len());
        for (length, count) in tables {
            placed.push((at, count));
            at = at.checked_add(length).ok_or(CompileError::Size)?;
        }
        let start = at;
        let fits = u32::try_from(data.0.len())
            .ok()
            .and_then(|length| start.checked_add(length))
            .is_some();
        if !fits {
            return Err(CompileError::Size);
        }
        let mut out = Vec::new();
        out.extend_from_slice(&MAGIC);
        out.extend_from_slice(&VERSION.to_le_bytes());
        out.extend_from_slice(&HEADER.to_le_bytes());
        out.extend_from_slice(&head_length.to_le_bytes());
        for (offset, count) in placed {
            out.extend_from_slice(&offset.to_le_bytes());
            out.extend_from_slice(&count.to_le_bytes());
        }
        out.extend_from_slice(&head);
        messages.write(&mut out, start)?;
        held_out.write(&mut out, start)?;
        parts.formats.write(&mut out, start)?;
        parts.names.write(&mut out, start)?;
        parts.schemas.write(&mut out, start)?;
        parts.schema_names.write(&mut out, start)?;
        parts.tables.write(&mut out, start)?;
        out.extend_from_slice(&data.0);
        Context::verify(&out, formatters.functions())
            .map_err(|cause| CompileError::Catalog { cause })?;
        Ok(out)
    }

    /// Checks the catalog `source` holds, opened over `functions`, against every rule of the
    /// catalog format (feature `write`): those [`Context::open`] and each read check, and those
    /// they trust: keys that ascend strictly; tables of names that name each part once;
    /// table numbers that ascend strictly; each table's index; each part within the catalog;
    /// defaults among the formats; and each message, format, schema and expression of the
    /// shape its source gives it. [`Context::compile`] refuses a catalog it refuses.
    ///
    /// # Errors
    ///
    /// The [`CatalogError`] of the first rule the catalog breaks.
    pub fn verify(source: &dyn ReadAt, functions: Functions) -> Result<(), CatalogError> {
        Context::open(Window::whole(source)?, functions)?.verified()
    }

    /// The texts the catalog holds, each with its message's id, ascending by key, each key once:
    /// those of the messages that name no argument, and of each message of `held` the context's
    /// own modules word.
    ///
    /// # Errors
    ///
    /// [`CompileError::Unresolved`] for the first such message that does not resolve.
    fn texts<'m>(
        &self,
        own: &'m [(String, &'m Compiled)],
        held: &[&dyn Message],
        formatters: &Formatters<'_>,
    ) -> Result<Vec<(&'m str, Keyed)>, CompileError> {
        let unresolved = |cause| CompileError::Unresolved { cause };
        let mut texts = Vec::new();
        let none = Args::none();
        for (id, compiled) in own.iter().filter(|(_, compiled)| compiled.constant()) {
            let text = compiled
                .resolve(id, &none, formatters, self.bidi())
                .map_err(unresolved)?;
            let mut value = Writer::new();
            text.encode(&mut value);
            let key = none.key(id, []);
            texts.push((
                id.as_str(),
                Keyed {
                    key,
                    value: value.into_bytes(),
                },
            ));
        }
        for message in held {
            let id = message.id();
            let worded = own
                .binary_search_by(|(held, _)| held.as_str().cmp(id))
                .ok()
                .and_then(|at| own.get(at));
            // A message another context words holds no text here.
            let Some((id, compiled)) = worded else {
                continue;
            };
            let args = Args::of(*message, compiled.arguments()).map_err(|key| {
                unresolved(ResolveError::Argument {
                    id: id.clone(),
                    key: key.to_owned(),
                })
            })?;
            let text = compiled
                .resolve(id, &args, formatters, self.bidi())
                .map_err(unresolved)?;
            let mut value = Writer::new();
            text.encode(&mut value);
            let key = args.key(id, compiled.arguments());
            texts.push((
                id.as_str(),
                Keyed {
                    key,
                    value: value.into_bytes(),
                },
            ));
        }
        texts.sort_unstable_by(|(_, a), (_, b)| a.key.cmp(&b.key));
        texts.dedup_by(|(_, a), (_, b)| a.key == b.key);
        Ok(texts)
    }
}

impl Configuration<'_> {
    /// Writes the formats by number and their numbers by name, the schemas by number and their
    /// numbers by name, and the tables by number: their indexes together, then their texts.
    fn write(&self, data: &mut Data, parts: &mut Parts) -> Result<(), CompileError> {
        let number = |at: usize| u32::try_from(at).map_err(|_| CompileError::Size);
        let mut named: Vec<(&str, u32)> = Vec::with_capacity(self.formats.len());
        for (at, format) in self.formats.iter().enumerate() {
            let [offset, needs] = data.put(format.needs)?;
            let [_, body] = data.put(format.body)?;
            parts.formats.records.push([offset, needs, body]);
            named.push((format.name, number(at)?));
        }
        let mut schema_named: Vec<(&str, u32)> = Vec::with_capacity(self.schemas.len());
        for (at, schema) in self.schemas.iter().enumerate() {
            let [offset, length] = data.put(&schema.bytes)?;
            parts.schemas.records.push([offset, length, schema.default]);
            schema_named.push((&schema.name, number(at)?));
        }
        for (table, mut keyed) in [
            (&mut parts.names, named),
            (&mut parts.schema_names, schema_named),
        ] {
            keyed.sort_unstable();
            let keys = data.keys(keyed.iter().map(|(key, _)| key.as_bytes()))?;
            for ((_, number), [offset, length]) in keyed.iter().zip(keys) {
                table.records.push([offset, length, *number]);
            }
        }
        let indexes = data.keys(self.tables.iter().map(|(_, index, _)| *index))?;
        for (at, ((number, _, texts), [index, length])) in
            self.tables.iter().zip(indexes).enumerate()
        {
            // A table's number is its record's place.
            if usize::from(*number) != at {
                return Err(CompileError::Catalog {
                    cause: CatalogError::Order {
                        table: Table::Tables,
                    },
                });
            }
            let [texts, _] = data.put(texts)?;
            parts.tables.records.push([index, length, texts]);
        }
        Ok(())
    }
}
