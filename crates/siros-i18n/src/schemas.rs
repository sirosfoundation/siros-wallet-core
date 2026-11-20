//! The kinds of values a context formats: the schemas its builder and modules define, or those
//! of the base catalog it opened, each read where its bytes lie, with the tables it reads.

use std::borrow::Cow;

use siros_syntax::code::Undecoded;
use siros_syntax::{Malformed, Schema, Tables, Value};

use crate::catalog::{CatalogError, Part, SchemaTable};

/// The [`CatalogError`] of a schema's bytes that break `rule`.
pub(crate) const fn undecoded(rule: Undecoded) -> CatalogError {
    CatalogError::Undecoded {
        part: Part::Schema,
        rule,
    }
}

/// A context's schemas: loaded (feature `write`), or the table of the catalog it opened.
#[derive(Debug, Clone)]
pub(crate) enum Kinds<'a> {
    #[cfg(feature = "write")]
    Loaded(siros_syntax::Schemas),
    Compiled(SchemaTable<'a>),
    /// No schema: a context no catalog opened, without the `write` feature.
    #[cfg(not(feature = "write"))]
    None,
}

impl Default for Kinds<'_> {
    fn default() -> Self {
        #[cfg(feature = "write")]
        return Self::Loaded(siros_syntax::Schemas::default());
        #[cfg(not(feature = "write"))]
        return Self::None;
    }
}

impl<'a> Kinds<'a> {
    /// The schemas a module adds to; `None` for those of a catalog.
    #[cfg(feature = "write")]
    pub(crate) const fn loaded(&mut self) -> Option<&mut siros_syntax::Schemas> {
        match self {
            Self::Loaded(schemas) => Some(schemas),
            Self::Compiled(_) => None,
        }
    }

    /// The schemas, loaded; `None` for those of a catalog.
    #[cfg(feature = "write")]
    pub(crate) const fn held(&self) -> Option<&siros_syntax::Schemas> {
        match self {
            Self::Loaded(schemas) => Some(schemas),
            Self::Compiled(_) => None,
        }
    }

    /// The handle a reader of values takes.
    pub(crate) const fn handle(&self) -> Schemas<'_> {
        Schemas(match self {
            #[cfg(feature = "write")]
            Self::Loaded(schemas) => Held::Loaded(schemas),
            Self::Compiled(table) => Held::Compiled(table),
            #[cfg(not(feature = "write"))]
            Self::None => Held::None,
        })
    }

    /// The schema numbered `number`, with the tables it reads; `None` past the schemas.
    ///
    /// # Errors
    ///
    /// As [`Schemas::at`].
    pub(crate) fn at(&self, number: usize) -> Result<Option<Kind<'_>>, CatalogError> {
        self.handle().at(number)
    }

    /// The number of the schema `name`.
    pub(crate) fn number(&self, name: &str) -> Option<usize> {
        self.handle().number(name)
    }

    /// The count of schemas.
    pub(crate) fn count(&self) -> usize {
        match self {
            #[cfg(feature = "write")]
            Self::Loaded(schemas) => schemas.len(),
            Self::Compiled(table) => table.count(),
            #[cfg(not(feature = "write"))]
            Self::None => 0,
        }
    }

    /// The number of the format a catalog names the default of the schema numbered `number`;
    /// `None` for loaded schemas, whose defaults the formats hold.
    pub(crate) fn default_of(&self, number: usize) -> Option<usize> {
        match self {
            Self::Compiled(table) => table.default_of(number),
            #[cfg(feature = "write")]
            Self::Loaded(_) => None,
            #[cfg(not(feature = "write"))]
            Self::None => None,
        }
    }
}

/// The schemas a reader of values takes them from: a set in memory, or a catalog's table.
#[derive(Debug, Clone, Copy)]
enum Held<'c> {
    #[cfg(feature = "schemas")]
    Loaded(&'c siros_syntax::Schemas),
    Compiled(&'c SchemaTable<'c>),
    #[cfg(not(feature = "write"))]
    None,
}

/// The kinds of values a context formats, by name: what [`Context::schemas`](crate::Context::schemas)
/// gives, or a set in memory (`Schemas::from`, feature `schemas`). A catalog's schema is read
/// each time it is asked for, with the tables it reads.
#[derive(Debug, Clone, Copy)]
pub struct Schemas<'c>(Held<'c>);

#[cfg(feature = "schemas")]
impl<'c> From<&'c siros_syntax::Schemas> for Schemas<'c> {
    fn from(schemas: &'c siros_syntax::Schemas) -> Self {
        Self(Held::Loaded(schemas))
    }
}

/// A schema of a context's [`Schemas`], by its number. Each read reads the schema and the
/// tables it reads where they lie.
#[derive(Debug, Clone, Copy)]
pub struct Named<'c> {
    schemas: Schemas<'c>,
    number: usize,
}

impl<'c> Named<'c> {
    /// The schema, with the tables it reads.
    ///
    /// # Errors
    ///
    /// The [`CatalogError`] of a read of a catalog's schema or tables that fails.
    fn kind(self) -> Result<Kind<'c>, CatalogError> {
        self.schemas
            .at(self.number)?
            .ok_or(undecoded(Undecoded::Number))
    }

    /// `text` as a value of the schema, or the [`Malformed`] at the first byte that leaves the
    /// form.
    ///
    /// # Errors
    ///
    /// The [`CatalogError`] of a read of a catalog's schema or tables that fails.
    #[inline(never)]
    pub fn value(self, text: &str) -> Result<Result<Value, Malformed>, CatalogError> {
        self.kind()?.value(text)
    }

    /// The text of the field `field` of `text` read as a value of the schema: `None` for a
    /// field the schema lacks or the value does not have; the [`Malformed`] at the first byte
    /// that leaves the form.
    ///
    /// # Errors
    ///
    /// As [`Named::value`].
    #[inline(never)]
    pub fn field(
        self,
        text: &str,
        field: &str,
    ) -> Result<Result<Option<String>, Malformed>, CatalogError> {
        self.kind()?.field(text, field)
    }
}

/// A schema of a context's [`Schemas`]: its name, its bytes and the tables it reads, which a
/// read walks where they lie.
#[derive(Debug, Clone)]
pub(crate) struct Kind<'c> {
    name: Cow<'c, str>,
    bytes: Cow<'c, [u8]>,
    tables: Cow<'c, [u8]>,
}

impl<'c> Kind<'c> {
    /// The schema `name` of `bytes`, over the tables whose bytes are `tables`
    /// ([`Tables::new`]).
    pub(crate) const fn new(
        name: Cow<'c, str>,
        bytes: Cow<'c, [u8]>,
        tables: Cow<'c, [u8]>,
    ) -> Self {
        Self {
            name,
            bytes,
            tables,
        }
    }

    /// It, borrowed.
    #[must_use]
    pub(crate) fn borrowed(&self) -> Kind<'_> {
        Kind::new(
            Cow::Borrowed(&self.name),
            Cow::Borrowed(&self.bytes),
            Cow::Borrowed(&self.tables),
        )
    }

    /// The schema, read where its bytes lie.
    ///
    /// # Errors
    ///
    /// [`CatalogError::Undecoded`] for bytes that break a rule of their encoding.
    pub(crate) fn schema(&self) -> Result<Schema<'_>, CatalogError> {
        Schema::new(&self.name, &self.bytes, Tables::new(&self.tables)).map_err(undecoded)
    }

    /// `text` as a value of the schema, or the [`Malformed`] at the first byte that leaves the
    /// form.
    ///
    /// # Errors
    ///
    /// [`CatalogError::Undecoded`] for a schema or a table that breaks a rule of its encoding.
    fn value(&self, text: &str) -> Result<Result<Value, Malformed>, CatalogError> {
        self.schema()?.try_value(text).map_err(undecoded)
    }

    /// The text of the field `field` of `text` read as a value of the schema: `None` for a
    /// field the schema lacks or the value does not have; the [`Malformed`] at the first byte
    /// that leaves the form.
    ///
    /// # Errors
    ///
    /// As [`Kind::value`].
    fn field(
        &self,
        text: &str,
        field: &str,
    ) -> Result<Result<Option<String>, Malformed>, CatalogError> {
        let schema = self.schema()?;
        let fields = match schema.try_read(text).map_err(undecoded)? {
            Ok(fields) => fields,
            Err(malformed) => return Ok(Err(malformed)),
        };
        Ok(Ok(schema
            .slot(field)
            .and_then(|slot| fields.get(slot))
            .map(|value| value.to_string())))
    }
}

impl<'c> Schemas<'c> {
    /// The schema numbered `number`, with the tables it reads; `None` past the schemas.
    ///
    /// # Errors
    ///
    /// The [`CatalogError`] of a read of a catalog's schema or tables that fails.
    pub(crate) fn at(self, number: usize) -> Result<Option<Kind<'c>>, CatalogError> {
        match self.0 {
            #[cfg(feature = "schemas")]
            Held::Loaded(schemas) => Ok(schemas.bytes(number).map(|(name, bytes)| {
                Kind::new(
                    Cow::Borrowed(name),
                    Cow::Borrowed(bytes),
                    Cow::Borrowed(schemas.tables().bytes()),
                )
            })),
            Held::Compiled(table) => table.schema(number),
            #[cfg(not(feature = "write"))]
            Held::None => Ok(None),
        }
    }

    /// The tables numbered `read`, each a little-endian `u16`: those of the set in memory, or
    /// those a catalog holds under them.
    ///
    /// # Errors
    ///
    /// The [`CatalogError`] of a read of a catalog's tables that fails, and
    /// [`CatalogError::Undecoded`] for a number of a context without schemas.
    pub(crate) fn tables(self, read: &[[u8; 2]]) -> Result<Cow<'c, [u8]>, CatalogError> {
        match self.0 {
            #[cfg(feature = "schemas")]
            Held::Loaded(schemas) => Ok(Cow::Borrowed(schemas.tables().bytes())),
            Held::Compiled(table) => table.store().tables(read).map(Cow::Owned),
            #[cfg(not(feature = "write"))]
            Held::None => match read.is_empty() {
                true => Ok(Cow::Borrowed(&[])),
                false => Err(undecoded(Undecoded::Number)),
            },
        }
    }

    /// The number of the schema `name`.
    pub(crate) fn number(self, name: &str) -> Option<usize> {
        match self.0 {
            #[cfg(feature = "schemas")]
            Held::Loaded(schemas) => schemas.number(name),
            Held::Compiled(table) => table.number(name),
            #[cfg(not(feature = "write"))]
            Held::None => None,
        }
    }

    /// The schema `name`, unread; `None` for a name no schema has.
    #[must_use]
    pub fn named(&self, name: &str) -> Option<Named<'c>> {
        self.number(name).map(|number| Named {
            schemas: *self,
            number,
        })
    }

    /// Whether a schema is named `name`.
    #[must_use]
    pub fn holds(&self, name: &str) -> bool {
        self.number(name).is_some()
    }
}
