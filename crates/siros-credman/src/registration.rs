//! What a registration holds, and the constants of its format (the crate README's "Format").

use std::fmt;

#[cfg(feature = "register")]
use siros_explain::Explain;
use siros_i18n::LocaleTag;
#[cfg(feature = "register")]
use siros_i18n::{Bidi, Builder, Context, LoadError};
use siros_openid4vp::rows::{Choice, Preselection};
#[cfg(feature = "register")]
use siros_syntax::AllOf;

/// The bytes a registration starts with.
pub(crate) const MAGIC: [u8; 8] = [0x89, b'S', b'C', b'M', b'\r', b'\n', 0x1a, b'\n'];

/// The version this crate writes and reads.
pub(crate) const VERSION: u32 = 2;

/// The header's bytes: the magic, the version, the directory's length, the offer shape's code and
/// the preselection's code.
pub(crate) const HEADER: u32 = 18;

/// A directory record's bytes: the kind, the offset and the length.
#[cfg(feature = "register")]
pub(crate) const ENTRY: u32 = 9;

/// The separator between two tags of the priority list.
pub(crate) const COMMA: char = ',';

/// A kind of entry, which the directory writes as its code. Kinds order as their codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Kind {
    /// The End-User's ranked language tags. Code 1, one entry.
    Priority,
    /// The matcher's wording: a catalog of siros-i18n's format. Code 2, one entry.
    Wording,
}

impl Kind {
    /// Every kind, in the directory's order.
    const ALL: [Self; 2] = [Self::Priority, Self::Wording];

    /// The code the directory writes.
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::Priority => 1,
            Self::Wording => 2,
        }
    }

    /// The kind of a code; `None` for a code version 2 does not define.
    pub(crate) fn of(code: u8) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.code() == code)
    }
}

impl fmt::Display for Kind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Priority => "priority",
            Self::Wording => "wording",
        })
    }
}

/// The code the header writes for an offer shape.
pub(crate) const fn choice_code(choice: Choice) -> u8 {
    match choice {
        Choice::First => 1,
        Choice::LetChoose => 2,
    }
}

/// The offer shape of a code; `None` for a code version 2 does not define.
pub(crate) fn choice_of(code: u8) -> Option<Choice> {
    [Choice::First, Choice::LetChoose]
        .into_iter()
        .find(|choice| choice_code(*choice) == code)
}

/// The code the header writes for what a `multiple` slot preselects.
pub(crate) const fn preselection_code(preselection: Preselection) -> u8 {
    match preselection {
        Preselection::Nothing => 1,
        Preselection::First => 2,
        Preselection::All => 3,
    }
}

/// The preselection of a code; `None` for a code version 2 does not define.
pub(crate) fn preselection_of(code: u8) -> Option<Preselection> {
    [
        Preselection::Nothing,
        Preselection::First,
        Preselection::All,
    ]
    .into_iter()
    .find(|preselection| preselection_code(*preselection) == code)
}

/// The tag `text` writes; `None` for a text that is no tag, or that writes one outside its
/// canonical case.
pub(crate) fn canonical_tag(text: &str) -> Option<LocaleTag> {
    LocaleTag::parse(text)
        .ok()
        .filter(|tag| tag.as_str() == text)
}

/// The wallet's side of a registration (feature `register`): the End-User's ranked language
/// tags, the wallet's offer shape and preselection, and the matcher's context of the wallet's
/// sources, which the writer compiles. Only [`Base::load`] makes one, so a base's sources load.
#[cfg(feature = "register")]
#[derive(Debug, Clone)]
pub struct Base {
    priority: AllOf<LocaleTag>,
    choice: Choice,
    preselection: Preselection,
    context: Context<'static>,
}

#[cfg(feature = "register")]
impl Base {
    /// The base whose context loads `sources` in their order under `bidi`, in the locale
    /// `locale`, over the formatters and the schemas of `builder`, the wallet's. `choice` and
    /// `preselection` are the wallet's settings, which the matcher's `Env` takes. The wallet
    /// registers anew when its language or one of these settings changes.
    ///
    /// # Errors
    ///
    /// [`ContextError::Source`] for the first source the context refuses, and
    /// [`ContextError::Locale`] when the sources declare another locale than `locale`.
    pub fn load(
        locale: LocaleTag,
        priority: AllOf<LocaleTag>,
        choice: Choice,
        preselection: Preselection,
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
        Ok(Self {
            priority,
            choice,
            preselection,
            context,
        })
    }

    /// The End-User's ranked language tags: the matcher's `Env::priority`, over which the claims
    /// kit picks a display entry (`format_entry`) and siros-paso runs PaSO View §4's Lookup.
    #[must_use]
    pub const fn priority(&self) -> &AllOf<LocaleTag> {
        &self.priority
    }

    /// The offer shape: the matcher's `Env::choice`.
    #[must_use]
    pub const fn choice(&self) -> Choice {
        self.choice
    }

    /// What a `multiple` slot preselects: the matcher's `Env::preselection`.
    #[must_use]
    pub const fn preselection(&self) -> Preselection {
        self.preselection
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
