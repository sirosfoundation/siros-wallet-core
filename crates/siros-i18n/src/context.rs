//! A context: the modules of one locale, which resolve a message's id and arguments into text.
//! Its wording comes from modules it loads, from a catalog it opens, or from a context it lies
//! over; a resolution reads each the same way.

use siros_syntax::code::{Reader, Undecoded};
#[cfg(feature = "load")]
use siros_syntax::source::{Section, Setting};

use crate::args::Args;
use crate::catalog::{
    self, Catalog, CatalogError, Entry, FormatTable, Functions, Header, Part, SchemaTable, Window,
};
#[cfg(feature = "load")]
use crate::compile;
#[cfg(any(feature = "load", feature = "write"))]
use crate::compile::Compiled;
use crate::compile::Message as Worded;
#[cfg(feature = "check")]
use crate::error::CheckError;
use crate::error::ResolveError;
#[cfg(feature = "load")]
use crate::error::{Fault, LoadError};
use crate::format::{Coded, Formats, Formatters};
#[cfg(feature = "write")]
use crate::formats::{Loaded, section_rule};
#[cfg(feature = "load")]
use crate::formatter::Direction;
#[cfg(feature = "write")]
use crate::formatter::{Formatter, Load};
use crate::locale::LocaleTag;
use crate::message::Message;
#[cfg(feature = "load")]
use crate::messages::{Messages, Prefix};
#[cfg(feature = "load")]
use crate::mf2;
#[cfg(feature = "load")]
use crate::resource;
use crate::schemas::{Kinds, Schemas};
use crate::text::Text;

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

impl Bidi {
    /// The byte a catalog writes: `0` the default strategy, `1` none.
    #[cfg(feature = "write")]
    pub(crate) const fn code(self) -> u8 {
        match self {
            Self::Default => 0,
            Self::None => 1,
        }
    }

    /// The strategy of a code [`Bidi::code`] writes.
    pub(crate) const fn of(code: u8) -> Option<Self> {
        match code {
            0 => Some(Self::Default),
            1 => Some(Self::None),
            _ => None,
        }
    }
}

/// The formatters and the bidi strategy of a [`Context`] to build.
#[derive(Debug, Clone, Default)]
pub struct Builder {
    bidi: Bidi,
    formatters: Formatters<'static>,
}

impl Builder {
    /// The builder, its context isolating placeholders by `bidi`.
    #[must_use]
    pub fn bidi(self, bidi: Bidi) -> Self {
        Self { bidi, ..self }
    }

    /// The builder with `formatter` after the formatters given before (feature `write`): a
    /// function name or a type's default an earlier formatter defines stays the earlier one's.
    #[cfg(feature = "write")]
    #[must_use]
    pub fn formatter<F: Formatter + Load + Clone>(mut self, formatter: F) -> Self {
        self.formatters.push(Coded::loading(formatter));
        self
    }

    /// The builder with `schemas` (feature `write`): the kinds of values the crates of the
    /// wallet define, which the modules' `[tables]`, `[schemas.<name>]` and `[formats.<name>]`
    /// sections add to and write.
    #[cfg(feature = "write")]
    #[must_use]
    pub fn schemas(mut self, schemas: siros_syntax::Schemas) -> Self {
        self.formatters.schemas = Kinds::Loaded(schemas);
        self
    }

    /// The context, without modules.
    #[must_use]
    pub fn build(self) -> Context<'static> {
        Context {
            locale: None,
            bidi: self.bidi,
            formatters: self.formatters,
            #[cfg(feature = "load")]
            messages: Messages::default(),
            below: Below::None,
            #[cfg(feature = "check")]
            worded: Vec::new(),
        }
    }
}

/// The wording below a context's own modules: none, or the catalog it opened.
#[derive(Debug, Clone)]
enum Below<'a> {
    None,
    Catalog(Catalog<'a>),
}

/// A message a context words: compiled from a module, or in a catalog.
enum Found<'c> {
    #[cfg(feature = "load")]
    Loaded(&'c Compiled),
    Catalog(&'c Catalog<'c>, Entry),
}

/// The modules of one locale, each a W3C message resource of MF2 messages and of the settings
/// of its formatters, which define the functions beyond `:string` and the one each argument type
/// takes by default. [`Context::resolve`] resolves a [`Message`]'s id and arguments into a
/// [`Text`].
///
/// A context loads modules (`Context::module`, feature `load`), or opens a catalog that
/// `Context::compile` wrote ([`Context::open`]). A context that opened a catalog loads messages
/// alone; so does every context in a build without the feature `write`.
#[derive(Debug, Clone)]
pub struct Context<'a> {
    locale: Option<LocaleTag>,
    bidi: Bidi,
    formatters: Formatters<'a>,
    #[cfg(feature = "load")]
    messages: Messages,
    below: Below<'a>,
    /// Each wording the modules loaded, by its message's id or its format's section, in load
    /// order: what [`Context::check`] reads for NFC.
    #[cfg(feature = "check")]
    worded: Vec<(String, String)>,
}

impl Default for Context<'_> {
    fn default() -> Self {
        Builder::default().build()
    }
}

impl<'a> Context<'a> {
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

    /// The context a base catalog holds, over `functions`, the formatters the wallet's builder
    /// gave in its order: the locale, the bidi strategy and each formatter's state read from
    /// the catalog's head, and the indexes of its tables read whole; each message, held text,
    /// format and schema read as resolutions and readers of values need it.
    ///
    /// # Errors
    ///
    /// The [`CatalogError`] of the first rule the catalog's header or head breaks, or of a read
    /// that fails.
    pub fn open(base: Window<'a>, functions: Functions) -> Result<Self, CatalogError> {
        let header = Header::read(&base)?;
        let head = header.head(&base)?;
        let given = functions.into_vec();
        let (locale, bidi, coded) = catalog::decoded(&head, Part::Head, |input| {
            let locale = input.option(Reader::boxed)?;
            let bidi = Bidi::of(input.byte()?).ok_or(Undecoded::Value)?;
            let states =
                input.list(|input| Ok((input.list(Reader::boxed)?, input.bytes()?.to_vec())))?;
            Ok((locale, bidi, states))
        })?;
        let locale = locale
            .map(|tag| LocaleTag::parse(&tag).map_err(|_| CatalogError::Locale))
            .transpose()?;
        if coded.len() != given.len() {
            return Err(CatalogError::Formatters {
                catalog: coded.len(),
                given: given.len(),
            });
        }
        let mut restored = Vec::with_capacity(coded.len());
        for (at, ((sections, state), formatter)) in coded.into_iter().zip(given).enumerate() {
            if let Some(section) = sections.iter().find(|section| !formatter.reads(section)) {
                return Err(CatalogError::Section {
                    formatter: at,
                    section: section.to_string(),
                });
            }
            let coded =
                Coded::restored(formatter, &state).map_err(|rule| CatalogError::Undecoded {
                    part: Part::Head,
                    rule,
                })?;
            restored.push(coded);
        }
        let formats = Formats::Compiled(FormatTable::new(base, &header)?);
        let schemas = Kinds::Compiled(SchemaTable::new(base, &header)?);
        let formatters = Formatters::new(restored, schemas, formats);
        Ok(Self {
            locale,
            bidi,
            formatters,
            #[cfg(feature = "load")]
            messages: Messages::default(),
            below: Below::Catalog(Catalog::new(base, &header)?),
            #[cfg(feature = "check")]
            worded: Vec::new(),
        })
    }

    /// The context with the resource `source` loaded whole (feature `load`): its `@locale`,
    /// which the first module sets and every later one repeats, and which a module over a
    /// catalog repeats from the catalog, its `@dir`, the sections its formatters read,
    /// and its messages, each id its section's prefix, a dot and the entry's key. A section a
    /// formatter reads gives it its settings before the module's messages compile, so a message
    /// calls the functions of the sections loaded before it or in its own module.
    ///
    /// # Errors
    ///
    /// The [`LoadError`] of the first rule the module breaks: its syntax and MF2's, its
    /// locale, an id the context holds, a section its formatter refuses, a section that
    /// configures a context that takes messages alone, a function no formatter defines, or a
    /// call its function refuses.
    #[cfg(feature = "load")]
    pub fn module(self, source: &str) -> Result<Self, LoadError> {
        self.load_module(resource::parse(source)?)
    }

    /// Load one language from a multilingual bundle, in source order. Try each
    /// preferred locale and its parents, then the bundle's first language.
    ///
    /// # Errors
    ///
    /// Returns a [`LoadError`] for malformed resources, missing locale tags,
    /// or a selected module that fails to compile.
    #[cfg(feature = "load")]
    pub fn localized_modules<'s>(
        self,
        priority: &[LocaleTag],
        sources: impl IntoIterator<Item = &'s str>,
    ) -> Result<Self, LoadError> {
        let modules = sources
            .into_iter()
            .map(resource::parse)
            .collect::<Result<Vec<_>, _>>()?;
        if modules.iter().any(|m| m.locale.is_none()) {
            return Err(LoadError::Locale {
                locale: None,
                context: self.locale.clone(),
            });
        }
        let selected = priority
            .iter()
            .flat_map(LocaleTag::truncations)
            .find(|tag| modules.iter().any(|m| m.locale.as_ref() == Some(tag)))
            .or_else(|| modules.first()?.locale.clone());
        modules
            .into_iter()
            .filter(|m| m.locale == selected)
            .try_fold(self, Self::load_module)
    }

    #[cfg(feature = "load")]
    fn load_module(mut self, resource: resource::Resource<'_>) -> Result<Self, LoadError> {
        let owns = matches!(self.below, Below::None);
        match (&resource.locale, &self.locale) {
            (Some(locale), None) if owns => self.locale = Some(locale.clone()),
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
            if let Some(settings) = self.configures(&name, settings, resource.direction)? {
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
                let below = self
                    .below(&id())
                    .map_err(|cause| LoadError::Catalog { cause })?
                    .is_some();
                let slot = self.messages.slot(prefix, &entry.key);
                if below || slot.is_some() {
                    return Err(LoadError::Repeated { id: id() });
                }
                let at = |fault: Fault| fault.at(&id(), entry.line);
                let parsed = mf2::parse::parse(&entry.text).map_err(at)?;
                let message = mf2::valid::Valid::of(&parsed)
                    .and_then(|valid| {
                        compile::compile(&valid, resource.direction, &self.formatters)
                    })
                    .map_err(at)?;
                *slot = Some(Box::new(message));
                #[cfg(feature = "check")]
                self.worded.push((id(), entry.text.to_string()));
            }
        }
        Ok(self)
    }

    /// Loads the section `name`, when it configures the context: its tables, its schemas, a
    /// format, or a formatter's settings; its `settings` back for a section of messages.
    ///
    /// # Errors
    ///
    /// [`LoadError::Configured`] for a context that takes messages alone, and the rule the
    /// section breaks.
    #[cfg(feature = "load")]
    fn configures<'s>(
        &mut self,
        name: &str,
        settings: Vec<Setting<'s>>,
        direction: Direction,
    ) -> Result<Option<Vec<Setting<'s>>>, LoadError> {
        let configuring = name == "tables"
            || name.starts_with("schemas.")
            || name.starts_with("formats.")
            || self.formatters.reads_section(name);
        if !configuring {
            return Ok(Some(settings));
        }
        self.configure(name, settings, direction)?;
        Ok(None)
    }

    /// Loads the section `name`, which configures the context.
    ///
    /// # Errors
    ///
    /// As [`Context::configures`].
    #[cfg(feature = "write")]
    fn configure(
        &mut self,
        name: &str,
        settings: Vec<Setting<'_>>,
        direction: Direction,
    ) -> Result<(), LoadError> {
        let configured = || LoadError::Configured {
            section: name.to_owned(),
        };
        let formatters = &mut self.formatters;
        if !formatters.loads() {
            return Err(configured());
        }
        if name == "tables" || name.starts_with("schemas.") {
            return formatters
                .schemas
                .loaded()
                .ok_or_else(configured)?
                .section(name, settings)
                .map_err(|error| LoadError::Format {
                    section: name.to_owned(),
                    rule: section_rule(name, error),
                });
        }
        if let Some(format) = name.strip_prefix("formats.") {
            let (format, defaults) = Loaded::load(format, &settings, direction, formatters)?;
            #[cfg(feature = "check")]
            if let Some(message) = settings.iter().find(|setting| *setting.key == *"message") {
                self.worded
                    .push((name.to_owned(), message.text.to_string()));
            }
            formatters
                .define(&format, &defaults)
                .ok_or_else(configured)?;
            return Ok(());
        }
        match formatters.load(name, &settings, direction)? {
            Some(true) => Ok(()),
            Some(false) | None => Err(configured()),
        }
    }

    /// Refuses the section `name`, which configures the context: a build without the feature
    /// `write` loads messages alone.
    ///
    /// # Errors
    ///
    /// [`LoadError::Configured`].
    #[cfg(all(feature = "load", not(feature = "write")))]
    fn configure(
        &mut self,
        name: &str,
        #[expect(unused_variables, reason = "a build without `write` reads no setting")]
        settings: Vec<Setting<'_>>,
        #[expect(unused_variables, reason = "a build without `write` reads no setting")]
        direction: Direction,
    ) -> Result<(), LoadError> {
        Err(LoadError::Configured {
            section: name.to_owned(),
        })
    }

    /// The message of `id`: the context's own, else the wording's below it.
    ///
    /// # Errors
    ///
    /// The [`CatalogError`] of a catalog the search reads.
    fn find(&self, id: &str) -> Result<Option<Found<'_>>, CatalogError> {
        #[cfg(feature = "load")]
        if let Some(compiled) = self.messages.find(id) {
            return Ok(Some(Found::Loaded(compiled)));
        }
        self.below(id)
    }

    /// The message of `id` in the wording below the context's own modules.
    ///
    /// # Errors
    ///
    /// The [`CatalogError`] of a catalog the search reads.
    fn below(&self, id: &str) -> Result<Option<Found<'_>>, CatalogError> {
        match &self.below {
            Below::None => Ok(None),
            Below::Catalog(catalog) => Ok(catalog
                .message(id)
                .map(|entry| Found::Catalog(catalog, entry))),
        }
    }

    /// The first module's `@locale`; `None` before the first module.
    #[must_use]
    pub fn locale(&self) -> Option<&LocaleTag> {
        self.locale.as_ref()
    }

    /// The bidi strategy.
    #[must_use]
    pub const fn bidi(&self) -> Bidi {
        self.bidi
    }

    /// Checks every rule a catalog's reader trusts of the catalog the context opened (feature
    /// `write`); a context its modules loaded holds what its loads checked.
    ///
    /// # Errors
    ///
    /// The [`CatalogError`] of the first rule the catalog breaks.
    #[cfg(feature = "write")]
    pub(crate) fn verified(&self) -> Result<(), CatalogError> {
        self.formatters.check()?;
        match &self.below {
            Below::Catalog(catalog) => catalog.check(&self.formatters),
            Below::None => Ok(()),
        }
    }

    /// The kinds of values the context formats: its builder's schemas and those its modules
    /// define, or those of the base catalog it opened. A crate that makes a
    /// [`Value`](siros_syntax::Value) to resolve reads it with these, so its formats take what
    /// the schema read.
    #[must_use]
    pub fn schemas(&self) -> Schemas<'_> {
        self.formatters.schemas.handle()
    }

    /// The message's id worded by the context's modules, over the arguments the wording names,
    /// each asked for by its key as the wording spells it. A call formats its argument by the
    /// function it names; a placeholder, a declaration or a selector that names none, by the
    /// default function of the argument's type, `:string` where no formatter gives one. A
    /// catalog's text held for the message's arguments is the text.
    ///
    /// # Errors
    ///
    /// [`ResolveError`] for an id no module words, an argument whose `Display` fails, an
    /// argument the wording reads and the message lacks, a function that takes no value of the
    /// argument's type, a selector or a key its type's default refuses, a value or an option
    /// text a function refuses, and a catalog that breaks a rule of its format.
    pub fn resolve(&self, message: &dyn Message) -> Result<Text, ResolveError> {
        let id = message.id();
        self.resolved(message, id).map_err(|stop| match stop {
            Stop::Catalog(cause) => ResolveError::Catalog {
                id: id.to_owned(),
                cause,
            },
            Stop::Unknown => ResolveError::Unknown { id: id.to_owned() },
            Stop::Argument(key) => ResolveError::Argument {
                id: id.to_owned(),
                key,
            },
            Stop::Refused(error) => error,
        })
    }

    /// The text [`Context::resolve`] gives `message`, whose id is `id`.
    fn resolved(&self, message: &dyn Message, id: &str) -> Result<Text, Stop> {
        match self.find(id)?.ok_or(Stop::Unknown)? {
            #[cfg(feature = "load")]
            Found::Loaded(worded) => {
                let args = Args::of(message, worded.arguments()).map_err(Stop::argument)?;
                Ok(worded.resolve(id, &args, &self.formatters, self.bidi)?)
            }
            Found::Catalog(found, entry) => {
                let head = found.head(entry)?;
                let (held, keys) = crate::catalog::head(&head)?;
                let args = Args::of(message, keys.clone()).map_err(Stop::argument)?;
                if held && let Some(text) = found.held(&args.key(id, keys))? {
                    return Ok(text);
                }
                let body = found.body(entry)?;
                let decoding = self.formatters.decoding(self.formatters.count());
                let worded = Worded::read(&mut Reader::new(&body), decoding)
                    .map_err(crate::chain::undecoded)?;
                Ok(worded.resolve(id, &args, &self.formatters, self.bidi, None)?)
            }
        }
    }

    /// The context's own messages, each with its id: what a catalog it compiles holds.
    #[cfg(feature = "write")]
    pub(crate) fn own(&self) -> Vec<(String, &Compiled)> {
        self.messages.entries()
    }

    /// The formatters of a context its modules loaded, which compiles to a catalog.
    #[cfg(feature = "write")]
    pub(crate) fn compiling(&self) -> Option<&Formatters<'a>> {
        match &self.below {
            Below::None => self.formatters.formats().map(|_| &self.formatters),
            Below::Catalog(_) => None,
        }
    }

    /// The wallet's completeness test: every error and statement the binary links has a wording
    /// that names only its arguments, in its `.input` declarations and in each variable no
    /// declaration binds; and every wording and format writes its variable names, identifiers,
    /// variant keys and literals in NFC, which MF2 compares them in. It reads the rows the derives
    /// register under `check` (siros-explain's for errors, this crate's for statements), and the
    /// wordings the context's modules loaded: a catalog's were checked where they loaded.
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
        self.normalized()?;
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
        let catalog = |cause| CheckError::Catalog { cause };
        let mut worded = Vec::with_capacity(rows.len());
        for (id, keys) in &rows {
            let found = self
                .find(id)
                .map_err(catalog)?
                .ok_or_else(|| CheckError::Unworded {
                    id: (*id).to_owned(),
                })?;
            let arguments: Vec<Box<str>> = match found {
                Found::Loaded(compiled) => compiled.arguments().map(Box::from).collect(),
                Found::Catalog(found, entry) => {
                    let head = found.head(entry).map_err(catalog)?;
                    let (_, keys) = crate::catalog::head(&head).map_err(catalog)?;
                    keys.map(Box::from).collect()
                }
            };
            worded.push((id, keys, arguments));
        }
        for (id, keys, arguments) in worded {
            if let Some(key) = arguments.iter().find(|key| !keys.contains(&&***key)) {
                return Err(CheckError::Unknown {
                    id: (*id).to_owned(),
                    key: key.to_string(),
                });
            }
        }
        Ok(())
    }

    /// Refuses the first wording, in load order, that writes a name, an identifier, a key or a
    /// literal outside NFC.
    #[cfg(feature = "check")]
    fn normalized(&self) -> Result<(), CheckError> {
        use crate::mf2::nfc::Unnormalized;
        for (id, text) in &self.worded {
            let id = id.clone();
            let found = mf2::parse::unnormalized(text)
                .map_err(|_| CheckError::Syntax { id: id.clone() })?;
            match found {
                None => {}
                Some(Unnormalized::Name(name)) => return Err(CheckError::Name { id, name }),
                Some(Unnormalized::Identifier(identifier)) => {
                    return Err(CheckError::Identifier { id, identifier });
                }
                Some(Unnormalized::Key(key)) => return Err(CheckError::Key { id, key }),
                Some(Unnormalized::Literal(literal)) => {
                    return Err(CheckError::Literal { id, literal });
                }
            }
        }
        Ok(())
    }
}

/// What stops [`Context::resolve`]: a catalog that breaks a rule of its format, an id no
/// module words, an argument the wording reads and the message lacks, or a refusal.
enum Stop {
    Catalog(CatalogError),
    Unknown,
    Argument(String),
    Refused(ResolveError),
}

impl Stop {
    /// The stop at the argument `key`.
    fn argument(key: &str) -> Self {
        Self::Argument(key.to_owned())
    }
}

impl From<CatalogError> for Stop {
    fn from(cause: CatalogError) -> Self {
        Self::Catalog(cause)
    }
}

impl From<ResolveError> for Stop {
    fn from(error: ResolveError) -> Self {
        Self::Refused(error)
    }
}
