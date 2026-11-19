//! A context: the modules of one locale, which resolve a message's id and arguments into text.
//! Its wording comes from modules it loads, from a catalog it opens, or from a context it lies
//! over; a resolution reads each the same way.

use siros_syntax::code::{Reader, Undecoded};
use siros_syntax::source::{Section, Setting};

use crate::args::Args;
use crate::catalog::{
    self, Catalog, CatalogError, Entry, FormatTable, Functions, Header, IDENTITY, Part,
    SchemaTable, Window,
};
use crate::compile::{self, Compiled};
#[cfg(feature = "check")]
use crate::error::CheckError;
use crate::error::{Fault, LoadError, ResolveError};
use crate::format::{Coded, Formats, Formatters};
#[cfg(feature = "write")]
use crate::formats::{Format, section_rule};
use crate::formatter::Direction;
#[cfg(feature = "write")]
use crate::formatter::{Formatter, Load};
use crate::locale::LocaleTag;
use crate::message::Message;
use crate::messages::{Messages, Prefix};
use crate::mf2;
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

    /// The builder with `schemas`: the kinds of values the crates of the wallet define, which
    /// the modules' `[tables]`, `[schemas.<name>]` and `[formats.<name>]` sections add to and
    /// write.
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
            formatters: Shared::Owned(Box::new(self.formatters)),
            messages: Messages::default(),
            below: Below::None,
            #[cfg(feature = "check")]
            worded: Vec::new(),
        }
    }
}

/// A context's formatters: its own, or those of the context it lies over.
#[derive(Debug, Clone)]
enum Shared<'a> {
    Owned(Box<Formatters<'a>>),
    Borrowed(&'a Formatters<'a>),
}

impl<'a> std::ops::Deref for Shared<'a> {
    type Target = Formatters<'a>;

    fn deref(&self) -> &Formatters<'a> {
        match self {
            Self::Owned(formatters) => formatters,
            Self::Borrowed(formatters) => formatters,
        }
    }
}

/// The wording below a context's own modules: none, a context it lies over with the layers it
/// opened over it, or the base catalog it opened.
#[derive(Debug, Clone)]
enum Below<'a> {
    None,
    Over {
        base: &'a Context<'a>,
        layers: Vec<Catalog<'a>>,
    },
    Catalog(Catalog<'a>),
}

/// Layers opened over a base context: what [`Context::layering`] gives.
#[derive(Debug, Clone)]
pub struct Layering<'a> {
    base: &'a Context<'a>,
    layers: Vec<Catalog<'a>>,
}

impl<'a> Layering<'a> {
    /// The layering with the layer `window` holds after the layers before it.
    ///
    /// # Errors
    ///
    /// The [`CatalogError`] of the first rule the layer's header or head breaks,
    /// [`CatalogError::Layer`] for a layer compiled over another base or over a base no catalog
    /// holds, and [`CatalogError::Repeated`] for an id the base or an earlier layer words.
    pub fn layer(mut self, window: Window<'a>) -> Result<Self, CatalogError> {
        let catalog = Context::layer(window, self.base.locale.as_ref(), &self.base.formatters)?;
        for id in catalog.ids() {
            let id = std::str::from_utf8(id).map_err(|_| CatalogError::Undecoded {
                part: Part::Message,
                rule: Undecoded::Text,
            })?;
            let earlier = self.layers.iter().any(|layer| layer.message(id).is_some());
            if earlier || self.base.find(id)?.is_some() {
                return Err(CatalogError::Repeated { id: id.to_owned() });
            }
        }
        self.layers.push(catalog);
        Ok(self)
    }

    /// The context over the base with the layers.
    #[must_use]
    pub fn context(self) -> Context<'a> {
        let mut context = Context::over(self.base);
        context.below = Below::Over {
            base: self.base,
            layers: self.layers,
        };
        context
    }
}

/// A message a context words: compiled from a module, or in a catalog.
enum Found<'c> {
    Loaded(&'c Compiled),
    Catalog(&'c Catalog<'c>, Entry),
}

/// The modules of one locale, each a W3C message resource of MF2 messages and of the settings
/// of its formatters, which define the functions beyond `:string` and the one each argument type
/// takes by default. [`Context::resolve`] resolves a [`Message`]'s id and arguments into a
/// [`Text`].
///
/// A context loads modules ([`Context::module`]), opens a base catalog that `Context::compile`
/// wrote ([`Context::open`]), or lies over another context, whose wording and formatters it
/// borrows ([`Context::over`]), with the layers compiled over it ([`Context::layering`]). A
/// context that opened a catalog or lies over another loads messages alone; so does every
/// context in a build without the feature `write`.
#[derive(Debug, Clone)]
pub struct Context<'a> {
    locale: Option<LocaleTag>,
    bidi: Bidi,
    formatters: Shared<'a>,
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

    /// A context over `base`: its locale, its bidi strategy, its formatters and its wording,
    /// borrowed, and no module of its own. Its modules hold messages alone.
    #[must_use]
    pub fn over(base: &'a Self) -> Self {
        Self {
            locale: base.locale.clone(),
            bidi: base.bidi,
            formatters: Shared::Borrowed(&base.formatters),
            messages: Messages::default(),
            below: Below::Over {
                base,
                layers: Vec::new(),
            },
            #[cfg(feature = "check")]
            worded: Vec::new(),
        }
    }

    /// The layering of catalogs over `base`, each compiled over a context of the base's wording
    /// (`Context::compile` of a context over it): [`Layering::context`] words them, the first
    /// layer's first, then the base's. A layer's ids are its own: the writer refuses an id the
    /// base and a layer, or two layers, word.
    #[must_use]
    pub const fn layering(base: &'a Self) -> Layering<'a> {
        Layering {
            base,
            layers: Vec::new(),
        }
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
        let Some((&catalog::BASE, head)) = head.split_first() else {
            return Err(CatalogError::Kind { expected: "base" });
        };
        let given = functions.into_vec();
        let (locale, bidi, coded, identity) = catalog::decoded(head, Part::Head, |input| {
            let locale = input.option(Reader::boxed)?;
            let bidi = Bidi::of(input.byte()?).ok_or(Undecoded::Value)?;
            let states =
                input.list(|input| Ok((input.list(Reader::boxed)?, input.bytes()?.to_vec())))?;
            Ok((locale, bidi, states, identity(input)?))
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
        let formatters = Formatters::restored(restored, schemas, formats, identity);
        Ok(Self {
            locale,
            bidi,
            formatters: Shared::Owned(Box::new(formatters)),
            messages: Messages::default(),
            below: Below::Catalog(Catalog::new(base, &header)?),
            #[cfg(feature = "check")]
            worded: Vec::new(),
        })
    }

    /// The messages of the layer `window` holds, over a base of `locale` and `formatters`.
    ///
    /// # Errors
    ///
    /// [`CatalogError::Kind`] for a base catalog, [`CatalogError::Layer`] for a layer compiled
    /// over another base or over formatters no base catalog gave, and the rule its header or
    /// head breaks.
    fn layer(
        window: Window<'a>,
        locale: Option<&LocaleTag>,
        formatters: &Formatters<'_>,
    ) -> Result<Catalog<'a>, CatalogError> {
        let header = Header::read(&window)?;
        let head = header.head(&window)?;
        let Some((&catalog::LAYER, head)) = head.split_first() else {
            return Err(CatalogError::Kind { expected: "layer" });
        };
        let (tag, over) = catalog::decoded(head, Part::Head, |input| {
            Ok((input.option(Reader::boxed)?, identity(input)?))
        })?;
        let same = tag.as_deref() == locale.map(LocaleTag::as_str)
            && formatters.identity() == Some(&over)
            && !header.formats();
        if !same {
            return Err(CatalogError::Layer);
        }
        Catalog::new(window, &header)
    }

    /// The context with the resource `source` loaded whole: its `@locale`, which the first
    /// module sets and every later one repeats, and which a module over a base or a catalog
    /// repeats from the base, its `@dir`, the sections its formatters read,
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
    pub fn module(mut self, source: &str) -> Result<Self, LoadError> {
        let resource = resource::parse(source)?;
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
        let Shared::Owned(formatters) = &mut self.formatters else {
            return Err(configured());
        };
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
            let (format, defaults) = Format::load(format, &settings, direction, formatters)?;
            #[cfg(feature = "check")]
            if let Some(message) = settings.iter().find(|setting| *setting.key == *"message") {
                self.worded
                    .push((name.to_owned(), message.text.to_string()));
            }
            formatters
                .define(format, &defaults)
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
    #[cfg(not(feature = "write"))]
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
        let (layers, base): (&[Catalog<'a>], _) = match &self.below {
            Below::None => return Ok(None),
            Below::Catalog(catalog) => {
                return Ok(catalog
                    .message(id)
                    .map(|entry| Found::Catalog(catalog, entry)));
            }
            Below::Over { base, layers } => (layers, base),
        };
        for layer in layers {
            if let Some(entry) = layer.message(id) {
                return Ok(Some(Found::Catalog(layer, entry)));
            }
        }
        base.find(id)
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
        let catalog = |cause| ResolveError::Catalog {
            id: id.to_owned(),
            cause,
        };
        let unknown = || ResolveError::Unknown { id: id.to_owned() };
        let argument = |key: &str| ResolveError::Argument {
            id: id.to_owned(),
            key: key.to_owned(),
        };
        match self.find(id).map_err(catalog)?.ok_or_else(unknown)? {
            Found::Loaded(worded) => {
                let args = Args::of(message, worded.arguments()).map_err(argument)?;
                worded.resolve(id, &args, &self.formatters, self.bidi, None)
            }
            Found::Catalog(found, entry) => {
                let head = found.head(entry).map_err(catalog)?;
                let keys = head.arguments.iter().map(|key| &**key);
                let args = Args::of(message, keys.clone()).map_err(argument)?;
                if head.held
                    && let Some(text) = found.held(&args.key(id, keys)).map_err(catalog)?
                {
                    return Ok(text);
                }
                let worded = found
                    .body(entry, head.arguments.clone(), &self.formatters)
                    .map_err(catalog)?;
                worded.resolve(id, &args, &self.formatters, self.bidi, None)
            }
        }
    }

    /// The context's own messages, each with its id: what a catalog it compiles holds.
    #[cfg(feature = "write")]
    pub(crate) fn own(&self) -> Vec<(String, &Compiled)> {
        self.messages.entries()
    }

    /// The formatters, and whether the context lies over a context its modules loaded: the
    /// catalog it compiles is a layer then.
    #[cfg(feature = "write")]
    pub(crate) fn compiling(&self) -> Option<(&Formatters<'a>, bool)> {
        match (&self.formatters, &self.below) {
            (Shared::Owned(formatters), Below::None) => {
                formatters.formats().map(|_| (&**formatters, false))
            }
            (Shared::Borrowed(formatters), Below::Over { base, layers })
                if layers.is_empty() && matches!(base.below, Below::None) =>
            {
                formatters.formats().map(|_| (*formatters, true))
            }
            _ => None,
        }
    }

    /// The wallet's completeness test: every error and statement the binary links has a wording
    /// that names only its arguments, in its `.input` declarations and in each variable no
    /// declaration binds; and every wording and format writes its variable names, identifiers,
    /// variant keys and literals in NFC, which MF2 compares them in. It reads the rows the derives register
    /// under `check` (siros-explain's for errors, this crate's for statements), and the wordings
    /// the context's modules and those of the context it lies over loaded: a catalog's were
    /// checked where they loaded.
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
                    found.head(entry).map_err(catalog)?.arguments.into_vec()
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
    /// literal outside NFC: those of the context it lies over first.
    #[cfg(feature = "check")]
    fn normalized(&self) -> Result<(), CheckError> {
        use crate::mf2::nfc::Unnormalized;
        if let Below::Over { base, .. } = &self.below {
            base.normalized()?;
        }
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

/// A base catalog's identity, as a head holds it.
///
/// # Errors
///
/// [`Undecoded::End`] for fewer bytes than an identity holds.
fn identity(input: &mut Reader<'_>) -> Result<[u8; IDENTITY], Undecoded> {
    input
        .raw(IDENTITY)?
        .first_chunk()
        .copied()
        .ok_or(Undecoded::End)
}
