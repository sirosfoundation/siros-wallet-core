//! What a registration holds, and the constants of its format (the crate README's "Format").

use std::fmt;

#[cfg(feature = "register")]
use siros_explain::Explain;
use siros_i18n::LocaleTag;
#[cfg(feature = "register")]
use siros_i18n::{Bidi, Builder, Context, LoadError};
#[cfg(feature = "register")]
use siros_syntax::AllOf;

/// The bytes a registration starts with.
pub(crate) const MAGIC: [u8; 8] = [0x89, b'S', b'C', b'M', b'\r', b'\n', 0x1a, b'\n'];

/// The version this crate writes and reads.
pub(crate) const VERSION: u32 = 1;

/// The header's bytes: the magic, the version and the directory's length.
pub(crate) const HEADER: u32 = 16;

/// The separator between two tags of the priority list.
pub(crate) const COMMA: char = ',';

/// A kind of entry, which the directory writes as its code. Kinds order as their codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Kind {
    /// The End-User's ranked language tags. Code 1, one entry.
    Priority,
    /// The matcher's wording: the base catalog. Code 2, one entry.
    Wording,
    /// A registered transaction type's converted View source, a layer over the wording. Code 3,
    /// any number of entries.
    Transaction,
}

impl Kind {
    /// Every kind, in the directory's order.
    const ALL: [Self; 3] = [Self::Priority, Self::Wording, Self::Transaction];

    /// The code the directory writes.
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::Priority => 1,
            Self::Wording => 2,
            Self::Transaction => 3,
        }
    }

    /// The kind of a code; `None` for a code version 1 does not define.
    pub(crate) fn of(code: u8) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.code() == code)
    }
}

impl fmt::Display for Kind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Priority => "priority",
            Self::Wording => "wording",
            Self::Transaction => "transaction",
        })
    }
}

/// The tag `text` writes; `None` for a text that is no tag, or that writes one outside its
/// canonical case.
pub(crate) fn canonical_tag(text: &str) -> Option<LocaleTag> {
    LocaleTag::parse(text)
        .ok()
        .filter(|tag| tag.as_str() == text)
}

/// The wallet's side of a registration (feature `register`): the End-User's ranked language
/// tags, and the matcher's context of the wallet's sources, which the writer compiles. Only
/// [`Base::load`] makes one, so a base's sources load.
#[cfg(feature = "register")]
#[derive(Debug, Clone)]
pub struct Base {
    priority: AllOf<LocaleTag>,
    context: Context<'static>,
}

#[cfg(feature = "register")]
impl Base {
    /// The base whose context loads `sources` in their order under `bidi`, in the locale
    /// `locale`, over the formatters and the schemas of `builder`, the wallet's. The wallet
    /// registers anew when its language changes.
    ///
    /// # Errors
    ///
    /// [`ContextError::Source`] for the first source the context refuses, and
    /// [`ContextError::Locale`] when the sources declare another locale than `locale`.
    pub fn load(
        locale: LocaleTag,
        priority: AllOf<LocaleTag>,
        bidi: Bidi,
        builder: Builder,
        sources: AllOf<String>,
    ) -> Result<Self, ContextError> {
        let context = sources.items().iter().enumerate().try_fold(
            builder.bidi(bidi).build(),
            |context, (at, source)| {
                context
                    .module(source)
                    .map_err(|cause| ContextError::Source { at, cause })
            },
        )?;
        if context.locale() != Some(&locale) {
            return Err(ContextError::Locale {
                declared: context.locale().cloned(),
                locale,
            });
        }
        Ok(Self { priority, context })
    }

    /// The End-User's ranked language tags: the matcher's `Env::priority`, over which the claims
    /// kit picks a display entry (`format_entry`) and siros-paso runs PaSO View §4's Lookup.
    #[must_use]
    pub const fn priority(&self) -> &AllOf<LocaleTag> {
        &self.priority
    }

    /// The matcher's context before a request: the sources loaded.
    #[must_use]
    pub const fn context(&self) -> &Context<'static> {
        &self.context
    }
}

/// Why the wallet's sources do not load into the matcher's context (feature `register`).
#[cfg(feature = "register")]
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Explain)]
pub enum ContextError {
    /// A base source the context refuses.
    #[error("source {at} of the registration does not load")]
    #[explain(id = "context.source")]
    Source {
        /// Its position in load order, from 0.
        at: usize,
        /// The refusal.
        #[source]
        cause: LoadError,
    },
    /// The sources declare another locale than the registration's.
    #[error("the sources declare another locale than the registration's {locale}")]
    #[explain(id = "context.locale")]
    Locale {
        /// The registration's locale.
        locale: LocaleTag,
        /// The sources' `@locale`; `None` for a context without one.
        declared: Option<LocaleTag>,
    },
}
