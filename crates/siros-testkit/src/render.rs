//! The test app's texts, as a wallet app loads them: per language, siros-cldr's settings and
//! formats, then its wording of every crate's statements and of the errors a test shows, each
//! module a resource whose keys are full ids, over the app's [`builder`].

use siros_explain::Explain;
use siros_i18n::{Bidi, Builder, Context, Functions, LoadError};
use siros_i18n_formats::Numbers;
use siros_openid4vp::rows::Env;
use siros_syntax::{ISO, SchemaError, Schemas};

/// siros-cldr's en settings and formats.
const CLDR_EN: &str = include_str!("../locales/cldr/en.mf2");
/// siros-cldr's de settings and formats.
const CLDR_DE: &str = include_str!("../locales/cldr/de.mf2");

/// The test app's English wording of siros-openid4vp.
pub const ENGLISH_OPENID4VP: &str = include_str!("../locales/en/openid4vp.mf2");
/// The test app's German wording of siros-openid4vp.
pub const GERMAN_OPENID4VP: &str = include_str!("../locales/de/openid4vp.mf2");
/// The test app's English wording of siros-paso.
pub const ENGLISH_PASO: &str = include_str!("../locales/en/paso.mf2");
/// The test app's German wording of siros-paso.
pub const GERMAN_PASO: &str = include_str!("../locales/de/paso.mf2");
/// The test app's English wording of siros-qes.
pub const ENGLISH_QES: &str = include_str!("../locales/en/qes.mf2");
/// The test app's German wording of siros-qes.
pub const GERMAN_QES: &str = include_str!("../locales/de/qes.mf2");
/// The test app's English wording of siros-zkp-catalogues.
pub const ENGLISH_ZKP: &str = include_str!("../locales/en/zkp.mf2");
/// The test app's German wording of siros-zkp-catalogues.
pub const GERMAN_ZKP: &str = include_str!("../locales/de/zkp.mf2");
/// The test app's English wording of the test doubles.
pub const ENGLISH_TESTKIT: &str = include_str!("../locales/en/testkit.mf2");
/// The test app's German wording of the test doubles.
pub const GERMAN_TESTKIT: &str = include_str!("../locales/de/testkit.mf2");

thread_local! {
    /// The English context, loaded once per thread.
    static ENGLISH: Result<&'static Context<'static>, AppError> = Language::English.context().map(leak);
    /// The German context, loaded once per thread.
    static GERMAN: Result<&'static Context<'static>, AppError> = Language::German.context().map(leak);
    /// The English context with amounts as written, loaded once per thread.
    static ENGLISH_WRITTEN: Result<&'static Context<'static>, AppError> =
        Language::English.written().map(leak);
    /// The German context with amounts as written, loaded once per thread.
    static GERMAN_WRITTEN: Result<&'static Context<'static>, AppError> =
        Language::German.written().map(leak);
}

/// The test app's wording of PaSO's amount: formatted in its currency (`€49.99`).
const AMOUNT_FORMATTED: &str = "amount = {$value :currency}";
/// A wallet's wording of PaSO's amount as written (View §3 MAY): the number, a space, the code
/// (`49.99 EUR`).
const AMOUNT_WRITTEN: &str = "amount = {$value}";

/// Why the test app's context does not load.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Explain)]
pub enum AppError {
    /// A schema source the build refuses.
    #[error(transparent)]
    Schema(#[from] SchemaError),
    /// A source the context refuses.
    #[error(transparent)]
    Load(#[from] LoadError),
    /// The test app's PaSO wording without its amount formatted in the currency.
    #[error("the test app's PaSO wording formats no amount in its currency")]
    #[explain(id = "render.amount")]
    Amount,
}

/// The test app's builder: siros-i18n-formats' [`Numbers`], and the schemas of siros-syntax's
/// [`ISO`] kinds and, with the `paso` feature, of siros-paso's value types.
///
/// # Errors
///
/// The [`SchemaError`] of a schema source.
pub fn builder() -> Result<Builder, SchemaError> {
    let schemas = Schemas::new().source(ISO)?;
    #[cfg(feature = "paso")]
    let schemas = schemas.source(siros_paso::value::SCHEMAS)?;
    Ok(Context::builder()
        .formatter(Numbers::new())
        .schemas(schemas))
}

/// The formatters the matcher of the test app opens a catalog over: its [`builder`]'s.
#[must_use]
pub fn functions() -> Functions {
    Functions::new().formatter(Numbers::new())
}

/// The test app's context of `sources`, loaded in their order under `bidi`.
///
/// # Errors
///
/// [`AppError::Schema`] for the app's [`builder`], and the [`LoadError`] of the first source
/// the context refuses.
pub fn loaded<S: AsRef<str>>(
    bidi: Bidi,
    sources: impl IntoIterator<Item = S>,
) -> Result<Context<'static>, AppError> {
    let context = builder()?.bidi(bidi).build();
    Ok(sources
        .into_iter()
        .try_fold(context, |context, source| context.module(source.as_ref()))?)
}

/// The context, for the rest of the thread's tests.
fn leak(context: Context<'static>) -> &'static Context<'static> {
    Box::leak(Box::new(context))
}

/// A language the test app speaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Language {
    /// `en`.
    English,
    /// `de`.
    German,
}

impl Language {
    /// Both, English first.
    pub const ALL: [Self; 2] = [Self::English, Self::German];

    /// Its tag.
    #[must_use]
    pub const fn tag(self) -> &'static str {
        match self {
            Self::English => "en",
            Self::German => "de",
        }
    }

    /// The test app's sources in the language, in load order: siros-cldr's options of its
    /// formats, then its wording of each crate.
    #[must_use]
    pub const fn sources(self) -> [&'static str; 6] {
        match self {
            Self::English => [
                CLDR_EN,
                ENGLISH_OPENID4VP,
                ENGLISH_PASO,
                ENGLISH_QES,
                ENGLISH_ZKP,
                ENGLISH_TESTKIT,
            ],
            Self::German => [
                CLDR_DE,
                GERMAN_OPENID4VP,
                GERMAN_PASO,
                GERMAN_QES,
                GERMAN_ZKP,
                GERMAN_TESTKIT,
            ],
        }
    }

    /// The test app's context in the language: its [`sources`](Self::sources) [`loaded`] without
    /// bidi isolation.
    ///
    /// # Errors
    ///
    /// The [`AppError`] of [`loaded`].
    pub fn context(self) -> Result<Context<'static>, AppError> {
        loaded(Bidi::None, self.sources())
    }

    /// The test app's context in the language, loaded once per thread.
    ///
    /// # Errors
    ///
    /// The [`AppError`] of [`loaded`].
    pub fn shared(self) -> Result<&'static Context<'static>, AppError> {
        match self {
            Self::English => ENGLISH.with(Clone::clone),
            Self::German => GERMAN.with(Clone::clone),
        }
    }

    /// The language a wallet presents in under `env`: the first tag of its priority list whose
    /// primary language the test app speaks, English when it speaks none.
    #[must_use]
    pub fn of(env: &Env) -> Self {
        env.priority()
            .iter()
            .find_map(|tag| {
                let primary = tag.as_str().split('-').next()?;
                Self::ALL
                    .into_iter()
                    .find(|language| language.tag().eq_ignore_ascii_case(primary))
            })
            .unwrap_or(Self::English)
    }

    /// The test app's context in the language, its PaSO amounts worded as written: a wallet's
    /// choice (View §3 MAY). Loaded once per thread.
    ///
    /// # Errors
    ///
    /// [`AppError::Amount`] for a PaSO wording without the amount it rewords, and the
    /// [`AppError`] of [`loaded`].
    pub fn amounts_written(self) -> Result<&'static Context<'static>, AppError> {
        match self {
            Self::English => ENGLISH_WRITTEN.with(Clone::clone),
            Self::German => GERMAN_WRITTEN.with(Clone::clone),
        }
    }

    /// The context of [`Self::amounts_written`].
    fn written(self) -> Result<Context<'static>, AppError> {
        let paso = match self {
            Self::English => ENGLISH_PASO,
            Self::German => GERMAN_PASO,
        };
        if !paso.contains(AMOUNT_FORMATTED) {
            return Err(AppError::Amount);
        }
        let written = paso.replace(AMOUNT_FORMATTED, AMOUNT_WRITTEN);
        let sources = self.sources().map(|source| {
            if source == paso {
                written.clone()
            } else {
                source.to_owned()
            }
        });
        loaded(Bidi::None, sources)
    }
}

/// The test app: its context in each language it speaks.
#[derive(Debug, Clone)]
pub struct App {
    english: Context<'static>,
    german: Context<'static>,
}

impl App {
    /// The app, its contexts loaded.
    ///
    /// # Errors
    ///
    /// The [`AppError`] of [`loaded`].
    pub fn new() -> Result<Self, AppError> {
        Ok(Self {
            english: Language::English.context()?,
            german: Language::German.context()?,
        })
    }

    /// The context in `language`.
    #[must_use]
    pub const fn context(&self, language: Language) -> &Context<'static> {
        match language {
            Language::English => &self.english,
            Language::German => &self.german,
        }
    }
}
