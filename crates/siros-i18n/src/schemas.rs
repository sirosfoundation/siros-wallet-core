//! The kinds of values a context formats: the schemas its builder and modules define, or those
//! of the base catalog it opened, each decoded where it is asked for.

use siros_syntax::Schema;

use crate::catalog::{CatalogError, SchemaTable};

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
}

/// The schemas a reader of values takes them from: a set in memory, or a catalog's table.
#[derive(Debug, Clone, Copy)]
enum Held<'c> {
    Loaded(&'c siros_syntax::Schemas),
    Compiled(&'c SchemaTable<'c>),
}

/// The kinds of values a context formats, by name: what [`Context::schemas`](crate::Context::schemas)
/// gives, or a set in memory ([`Schemas::from`]). A catalog's schema decodes each time it is
/// asked for.
#[derive(Debug, Clone, Copy)]
pub struct Schemas<'c>(Held<'c>);

impl<'c> From<&'c siros_syntax::Schemas> for Schemas<'c> {
    fn from(schemas: &'c siros_syntax::Schemas) -> Self {
        Self(Held::Loaded(schemas))
    }
}

impl<'c> Schemas<'c> {
    /// The schema `name`; `None` for a name no schema has.
    ///
    /// # Errors
    ///
    /// The [`CatalogError`] of a catalog's schema that breaks a rule of its format, or of a
    /// read that fails.
    pub fn schema(&self, name: &str) -> Result<Option<Schema<'c>>, CatalogError> {
        match self.0 {
            Held::Loaded(schemas) => Ok(schemas.schema(name)),
            Held::Compiled(table) => table.schema(name),
        }
    }

    /// Whether a schema is named `name`.
    #[must_use]
    pub fn holds(&self, name: &str) -> bool {
        match self.0 {
            Held::Loaded(schemas) => schemas.schema(name).is_some(),
            Held::Compiled(table) => table.holds(name),
        }
    }
}
