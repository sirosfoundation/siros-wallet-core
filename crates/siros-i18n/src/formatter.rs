//! The extension point for functions written in code: a [`Formatter`] defines functions from the
//! sections of the locale files it reads, and resolves, formats and selects on the values they
//! are called on. A context holds the formatters its builder gives it; `:string` and the formats
//! its modules define are the context's own.

use siros_syntax::Field;
use siros_syntax::code::Undecoded;
pub use siros_syntax::source::Setting;

#[cfg(feature = "write")]
use crate::error::FormatRule;
use crate::error::{Refusal, Refused};

/// A text's directionality: a message's, by its module's `@dir`, and a formatted value's, which
/// MF2's Default Bidi Strategy isolates it by.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Direction {
    /// Left to right.
    Ltr,
    /// Right to left.
    Rtl,
    /// Not known.
    Unknown,
}

/// A function a formatter defines, by the number the formatter gives it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FunctionId(pub u32);

/// A call's option value as the load sees it (spec/formatting.md "Resolved Values": a resolved
/// option value tells whether a literal set it).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OptionValue<'a> {
    /// A literal, written as the option's value.
    Literal(&'a str),
    /// A variable: the literal a declaration binds to it, `None` when its value comes at
    /// resolution.
    Variable(Option<&'a str>),
}

impl<'a> OptionValue<'a> {
    /// The text the load knows: a literal's, written or bound to the variable.
    #[must_use]
    pub const fn text(self) -> Option<&'a str> {
        match self {
            Self::Literal(text) | Self::Variable(Some(text)) => Some(text),
            Self::Variable(None) => None,
        }
    }
}

/// A call's operand at resolution: the value it applies to, and the options the resolution of
/// that value gave it, each name and text (spec/functions/number.md "`:number` Options": an
/// operand that is a resolved value carries its options). An operand that is an argument, a
/// literal or a field carries none.
#[derive(Debug, Clone, Copy)]
pub struct Operand<'a> {
    /// The value: a field of a value a format writes as it is, any other value as its text.
    pub value: Field<'a>,
    /// The resolved options of the value.
    pub options: &'a [(&'a str, &'a str)],
}

/// A call's resolved value (spec/formatting.md "Function Resolution"): the value a later call
/// takes as its operand, as a text, and the resolved options it carries to that call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resolved {
    value: String,
    options: Vec<(String, String)>,
}

impl Resolved {
    /// The resolved value `value` with its resolved `options`, each name and text.
    #[must_use]
    pub const fn new(value: String, options: Vec<(String, String)>) -> Self {
        Self { value, options }
    }

    /// The value, as a text.
    pub(crate) fn value(&self) -> &str {
        &self.value
    }

    /// The resolved options, each name and text.
    pub(crate) fn options(&self) -> impl Iterator<Item = (&str, &str)> {
        self.options
            .iter()
            .map(|(name, text)| (name.as_str(), text.as_str()))
    }
}

/// What a value selects with: a variant key equal to its exact text matches first, then a key
/// equal to its category.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Selection<'a> {
    exact: String,
    category: Option<&'a str>,
}

impl<'a> Selection<'a> {
    /// The selection by `exact`, then by `category` when it has one.
    #[must_use]
    pub const fn new(exact: String, category: Option<&'a str>) -> Self {
        Self { exact, category }
    }

    /// The rank of `key` among the keys the value matches, from 0 for the best; `None` for a key
    /// it does not match.
    pub(crate) fn rank(&self, key: &str) -> Option<usize> {
        if self.exact == key {
            Some(0)
        } else if self.category == Some(key) {
            Some(1)
        } else {
            None
        }
    }
}

/// A family of functions written in code: the sections it reads define them, and it resolves,
/// formats and selects on the values its functions are called on. Its state is what the loads
/// of its sections gave, as bytes its `Load` half writes (feature `write`): a context restores
/// it from those bytes, the wallet's after each section loads and the matcher's from a catalog.
/// The context asks it, in this order: which sections it reads and its state; which function a
/// name calls, and how a call's options, literal operand and selector keys check, as a message
/// compiles; and the resolved value, the text or the selection of a value, as a message
/// resolves. A clone of the context holds a clone of it.
///
/// A call's operand is an [`Operand`]: a declared variable's value reaches a later call as the
/// [`Resolved`] value the formatter or the format that resolved it gave, with its options. The
/// function decides which of the operand's options it takes; its call's own options come over
/// them. The context removes the options of MF2's `u:` namespace before it asks.
pub trait Formatter: dyn_clone::DynClone + 'static {
    /// Whether it reads the section `section` (the name between the brackets).
    fn reads(&self, section: &str) -> bool;

    /// Takes the state `state`, which `Load::state` wrote, in place of its own.
    ///
    /// # Errors
    ///
    /// The [`Undecoded`] rule the bytes break.
    fn restore(&mut self, state: &[u8]) -> Result<(), Undecoded>;

    /// The function the sections loaded so far define under `name`, without its colon.
    fn function(&self, name: &str) -> Option<FunctionId>;

    /// Checks a call's option `name` and its `value` when a module loads.
    ///
    /// # Errors
    ///
    /// [`Refusal::Option`] for an option the function does not take, a literal it refuses, or
    /// a variable where it takes a literal alone; and the
    /// [`CatalogError`](crate::CatalogError) of a state that breaks a rule of its encoding.
    fn option(
        &self,
        function: FunctionId,
        name: &str,
        value: OptionValue<'_>,
    ) -> Result<(), Refused>;

    /// Checks `text`, a literal operand of a call of `function`, when a module loads.
    ///
    /// # Errors
    ///
    /// [`Refusal::Operand`] for a literal the function does not read.
    fn literal(&self, function: FunctionId, text: &str) -> Result<(), Refusal>;

    /// Checks `key`, a variant key of a selector that calls `function`.
    ///
    /// # Errors
    ///
    /// [`Refusal::Selector`] for a function that does not select, [`Refusal::Key`] for a key its
    /// selection never matches.
    fn key(&self, function: FunctionId, key: &str) -> Result<(), Refusal>;

    /// Whether `function` selects.
    fn selects(&self, function: FunctionId) -> bool;

    /// The resolved value of a call of `function` on `operand` with the call's `options`, each
    /// name and text: what a later call that names the call's variable takes as its operand.
    ///
    /// # Errors
    ///
    /// [`Refusal::Operand`] for an operand the function refuses, [`Refusal::Option`] for an
    /// option text, or an option of the operand, it refuses.
    fn resolve(
        &self,
        function: FunctionId,
        operand: Operand<'_>,
        options: &[(&str, &str)],
    ) -> Result<Resolved, Refusal>;

    /// Writes `operand` formatted by `function` with the call's `options` to `out`, and gives
    /// the formatted text's direction.
    ///
    /// # Errors
    ///
    /// The refusal of [`Formatter::resolve`], and the [`CatalogError`](crate::CatalogError) of
    /// a state that breaks a rule of its encoding.
    fn format(
        &self,
        function: FunctionId,
        operand: Operand<'_>,
        options: &[(&str, &str)],
        out: &mut String,
    ) -> Result<Direction, Refused>;

    /// What `operand` selects with under `function` and the call's `options`.
    ///
    /// # Errors
    ///
    /// The refusal of [`Formatter::resolve`], [`Refusal::Selector`] for a value that does not
    /// select, and the [`CatalogError`](crate::CatalogError) of a state that breaks a rule of
    /// its encoding.
    fn select(
        &self,
        function: FunctionId,
        operand: Operand<'_>,
        options: &[(&str, &str)],
    ) -> Result<Selection<'_>, Refused>;
}

dyn_clone::clone_trait_object!(Formatter);

/// The wallet's half of a [`Formatter`] (feature `write`): it loads the settings of the sections
/// the formatter reads, and writes the state they give as the bytes [`Formatter::restore`] takes.
///
/// # Implementing
///
/// `state` writes every setting a later call of the formatter reads, deterministically: equal
/// loads give equal bytes. A formatter restored from them resolves, formats and selects as the
/// formatter that loaded the sections would.
#[cfg(feature = "write")]
pub trait Load: dyn_clone::DynClone + 'static {
    /// Loads the settings of the section `section`, of a module whose direction is `direction`.
    ///
    /// # Errors
    ///
    /// The [`FormatRule`] the settings break.
    fn load(
        &mut self,
        section: &str,
        settings: &[Setting<'_>],
        direction: Direction,
    ) -> Result<(), FormatRule>;

    /// The state the sections loaded so far give.
    fn state(&self) -> Vec<u8>;
}

#[cfg(feature = "write")]
dyn_clone::clone_trait_object!(Load);
