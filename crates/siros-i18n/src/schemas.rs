//! The kinds of values a context formats: the schemas its builder and modules define, or those
//! of the base catalog it opened, each decoded where it is asked for, and the tables they read.

use std::borrow::Cow;

use siros_syntax::code::Undecoded;
use siros_syntax::{Index, Lookups, Malformed, Schema, Tables, Value};

use crate::catalog::{CatalogError, Part, SchemaTable, Store};

/// The tables an expression reads: tables in memory, or those of the base catalog a context
/// opened. Every expression a context or a formatter evaluates reads its tables through it, so
/// one copy of the evaluator serves them all; a read of tables in memory never fails.
#[derive(Debug, Clone, Copy)]
pub struct Source<'c>(Origin<'c>);

#[derive(Debug, Clone, Copy)]
enum Origin<'c> {
    Memory(&'c Tables),
    Catalog(&'c Store<'c>),
}

impl<'c> Source<'c> {
    /// The tables of `tables`.
    #[must_use]
    pub const fn memory(tables: &'c Tables) -> Self {
        Self(Origin::Memory(tables))
    }

    /// The tables of the catalog `store` reads.
    pub(crate) const fn catalog(store: &'c Store<'c>) -> Self {
        Self(Origin::Catalog(store))
    }
}

impl Lookups for Source<'_> {
    type Error = CatalogError;

    fn index(&self, table: u16) -> Option<&Index> {
        match self.0 {
            Origin::Memory(tables) => tables.index(table),
            Origin::Catalog(store) => store.index(table),
        }
    }

    fn text(&self, table: u16, entry: usize) -> Result<Option<Cow<'_, str>>, CatalogError> {
        match self.0 {
            Origin::Memory(tables) => match tables.text(table, entry) {
                Ok(text) => Ok(text),
                Err(never) => match never {},
            },
            Origin::Catalog(store) => store.text(table, entry),
        }
    }

    fn texts(&self, table: u16) -> Result<Option<Cow<'_, str>>, CatalogError> {
        match self.0 {
            Origin::Memory(tables) => match tables.texts(table) {
                Ok(texts) => Ok(texts),
                Err(never) => match never {},
            },
            Origin::Catalog(store) => store.texts(table),
        }
    }
}

/// A context's schemas: loaded, or the table of the catalog it opened.
#[derive(Debug, Clone)]
pub(crate) enum Kinds<'a> {
    Loaded(siros_syntax::Schemas),
    Compiled(SchemaTable<'a>),
}

impl Default for Kinds<'_> {
    fn default() -> Self {
        Self::Loaded(siros_syntax::Schemas::default())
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
        match self {
            Self::Loaded(schemas) => Schemas(Held::Loaded(schemas)),
            Self::Compiled(table) => Schemas(Held::Compiled(table)),
        }
    }

    /// The tables the schemas and the formats read.
    pub(crate) const fn source(&self) -> Source<'_> {
        self.handle().source()
    }

    /// The schema numbered `number`, its tables read from [`Kinds::source`]; `None` past the
    /// schemas.
    ///
    /// # Errors
    ///
    /// The [`CatalogError`] of a catalog's schema that breaks a rule of its format, or of a
    /// read that fails.
    pub(crate) fn at(&self, number: usize) -> Result<Option<Schema<'_, Source<'_>>>, CatalogError> {
        self.handle().at(number)
    }

    /// The number of the schema `name`.
    pub(crate) fn number(&self, name: &str) -> Option<usize> {
        self.handle().number(name)
    }

    /// The count of schemas.
    pub(crate) fn count(&self) -> usize {
        match self {
            Self::Loaded(schemas) => schemas.len(),
            Self::Compiled(table) => table.count(),
        }
    }

    /// The numbers of the schemas a catalog names the format numbered `format` the default of;
    /// none for loaded schemas, whose defaults the formats hold.
    pub(crate) fn defaulted(&self, format: usize) -> impl Iterator<Item = usize> {
        let table = match self {
            Self::Loaded(_) => None,
            Self::Compiled(table) => Some(table),
        };
        table
            .into_iter()
            .flat_map(move |table| table.defaulted(format))
    }

    /// The number of the format a catalog names the default of the schema numbered `number`;
    /// `None` for loaded schemas, whose defaults the formats hold.
    pub(crate) fn default_of(&self, number: usize) -> Option<usize> {
        match self {
            Self::Loaded(_) => None,
            Self::Compiled(table) => table.default_of(number),
        }
    }
}

/// The schemas a reader of values takes them from: a set in memory, or a catalog's table.
#[derive(Debug, Clone, Copy)]
enum Held<'c> {
    Loaded(&'c siros_syntax::Schemas),
    Compiled(&'c SchemaTable<'c>),
}

/// The kinds of values a context formats, by name: what [`Context::schemas`](crate::Context::schemas)
/// gives, or a set in memory ([`Schemas::from`]). A catalog's schema decodes each time it is
/// asked for, and reads its tables where the catalog lies.
#[derive(Debug, Clone, Copy)]
pub struct Schemas<'c>(Held<'c>);

impl<'c> From<&'c siros_syntax::Schemas> for Schemas<'c> {
    fn from(schemas: &'c siros_syntax::Schemas) -> Self {
        Self(Held::Loaded(schemas))
    }
}

/// A schema of a context's [`Schemas`], by its number: [`Named::kind`] decodes it.
#[derive(Debug, Clone, Copy)]
pub struct Named<'c> {
    schemas: Schemas<'c>,
    number: usize,
}

impl<'c> Named<'c> {
    /// The schema, decoded.
    ///
    /// # Errors
    ///
    /// The [`CatalogError`] of a catalog's schema that breaks a rule of its format, or of a
    /// read that fails.
    pub fn kind(self) -> Result<Kind<'c>, CatalogError> {
        let schema = self
            .schemas
            .at(self.number)?
            .ok_or(CatalogError::Undecoded {
                part: Part::Schema,
                rule: Undecoded::Number,
            })?;
        Ok(Kind(schema))
    }
}

/// A schema of a context's [`Schemas`], which reads its tables where they lie.
#[derive(Debug, Clone)]
pub struct Kind<'c>(Schema<'c, Source<'c>>);

impl Kind<'_> {
    /// Its name.
    #[must_use]
    pub fn name(&self) -> &str {
        self.0.name()
    }

    /// `text` as a value of the schema, or the [`Malformed`] at the first byte that leaves the
    /// form.
    ///
    /// # Errors
    ///
    /// The [`CatalogError`] of a read of a table that fails.
    pub fn value(&self, text: &str) -> Result<Result<Value, Malformed>, CatalogError> {
        self.0.try_value(text)
    }

    /// The text of the field `field` of `text` read as a value of the schema: `None` for a
    /// field the schema lacks or the value does not have; the [`Malformed`] at the first byte
    /// that leaves the form.
    ///
    /// # Errors
    ///
    /// The [`CatalogError`] of a read of a table that fails.
    pub fn field(
        &self,
        text: &str,
        field: &str,
    ) -> Result<Result<Option<String>, Malformed>, CatalogError> {
        let fields = match self.0.try_read(text)? {
            Ok(fields) => fields,
            Err(malformed) => return Ok(Err(malformed)),
        };
        Ok(Ok(self
            .0
            .slot(field)
            .and_then(|slot| fields.get(slot))
            .map(|value| value.to_string())))
    }
}

impl<'c> Schemas<'c> {
    /// The tables the schemas read.
    pub(crate) const fn source(self) -> Source<'c> {
        match self.0 {
            Held::Loaded(schemas) => Source::memory(schemas.tables()),
            Held::Compiled(table) => Source::catalog(table.store()),
        }
    }

    /// The schema numbered `number`; `None` past the schemas.
    ///
    /// # Errors
    ///
    /// The [`CatalogError`] of a catalog's schema that breaks a rule of its format, or of a
    /// read that fails.
    pub(crate) fn at(self, number: usize) -> Result<Option<Schema<'c, Source<'c>>>, CatalogError> {
        match self.0 {
            Held::Loaded(schemas) => {
                Ok(schemas.at(number).map(|schema| schema.over(self.source())))
            }
            Held::Compiled(table) => table.schema(number),
        }
    }

    /// The number of the schema `name`.
    pub(crate) fn number(self, name: &str) -> Option<usize> {
        match self.0 {
            Held::Loaded(schemas) => schemas.number(name),
            Held::Compiled(table) => table.number(name),
        }
    }

    /// The schema `name`; `None` for a name no schema has.
    ///
    /// # Errors
    ///
    /// The [`CatalogError`] of a catalog's schema that breaks a rule of its format, or of a
    /// read that fails.
    pub fn schema(&self, name: &str) -> Result<Option<Kind<'c>>, CatalogError> {
        self.named(name).map(Named::kind).transpose()
    }

    /// The schema `name`, undecoded; `None` for a name no schema has.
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
