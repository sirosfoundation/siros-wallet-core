//! MF2's numeric options (spec/functions/number.md) over a number: the function gives their
//! defaults, the options its operand's value carries override them, and a call's own override
//! those. The digit options resolve after ECMA-402's SetNumberFormatDigitOptions, and the number
//! rounds once.

use std::num::NonZeroU32;

use crate::digit::Numerals;
use crate::number::decimal::{Fixed, RoundingMode};

/// The option that writes one part of a number, in the implementation's namespace.
pub(crate) const PART: &str = "siros:part";

/// The options a call of `:number` takes.
pub(crate) const NUMBER: [&str; 13] = [
    PART,
    "select",
    "signDisplay",
    "useGrouping",
    "minimumIntegerDigits",
    "minimumFractionDigits",
    "maximumFractionDigits",
    "minimumSignificantDigits",
    "maximumSignificantDigits",
    "trailingZeroDisplay",
    "roundingPriority",
    "roundingIncrement",
    "roundingMode",
];

/// The options a call of `:integer` takes.
pub(crate) const INTEGER: [&str; 6] = [
    PART,
    "select",
    "signDisplay",
    "useGrouping",
    "minimumIntegerDigits",
    "maximumSignificantDigits",
];

/// The options of its operand's value `:integer` discards.
pub(crate) const INTEGER_DISCARDS: [&str; 3] = [
    "minimumFractionDigits",
    "maximumFractionDigits",
    "minimumSignificantDigits",
];

/// The options a call of `:percent` takes.
pub(crate) const PERCENT: [&str; 10] = [
    PART,
    "signDisplay",
    "useGrouping",
    "minimumFractionDigits",
    "maximumFractionDigits",
    "minimumSignificantDigits",
    "maximumSignificantDigits",
    "trailingZeroDisplay",
    "roundingPriority",
    "roundingMode",
];

/// The options of its operand's value `:percent` discards.
pub(crate) const PERCENT_DISCARDS: [&str; 3] =
    ["minimumIntegerDigits", "roundingIncrement", "select"];

/// The options a call of `:offset` takes, of which it takes exactly one.
pub(crate) const OFFSET: [&str; 2] = ["add", "subtract"];

/// The rounding increments `roundingIncrement` takes.
const INCREMENTS: [u16; 15] = [
    1, 2, 5, 10, 20, 25, 50, 100, 200, 250, 500, 1000, 2000, 2500, 5000,
];

/// `digit-size-option = "0" / (("1"-"9") [DIGIT])`.
pub(crate) fn digit_size(text: &str) -> Option<u8> {
    match *text.as_bytes() {
        [units @ b'0'..=b'9'] => Some(units - b'0'),
        [tens @ b'1'..=b'9', units @ b'0'..=b'9'] => Some((tens - b'0') * 10 + (units - b'0')),
        _ => None,
    }
}

/// A digit size from 1 to 21: a count of integer or significant digits.
fn digit_count(text: &str) -> Option<u8> {
    digit_size(text).filter(|n| (1..=21).contains(n))
}

/// The part of a number a call writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Part {
    Sign,
    Integer,
    Fraction,
}

/// `roundingPriority`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Priority {
    Auto,
    More,
    Less,
}

/// `signDisplay`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SignDisplay {
    Auto,
    Always,
    ExceptZero,
    Negative,
    Never,
}

impl SignDisplay {
    fn named(name: &str) -> Option<Self> {
        Some(match name {
            "auto" => Self::Auto,
            "always" => Self::Always,
            "exceptZero" => Self::ExceptZero,
            "negative" => Self::Negative,
            "never" => Self::Never,
            _ => return None,
        })
    }

    /// The sign a rounded number shows (ECMA-402's `signDisplay`): negative zero shows its
    /// minus under `auto` and `always`.
    pub(crate) fn shown(self, fixed: &Fixed) -> Shown {
        let (negative, zero) = (fixed.is_negative(), fixed.is_zero());
        match self {
            Self::Auto | Self::Always if negative => Shown::Minus,
            Self::Always => Shown::Plus,
            Self::ExceptZero | Self::Negative if zero => Shown::None,
            Self::ExceptZero | Self::Negative if negative => Shown::Minus,
            Self::ExceptZero => Shown::Plus,
            Self::Auto | Self::Negative | Self::Never => Shown::None,
        }
    }
}

/// The sign a number shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Shown {
    None,
    Minus,
    Plus,
}

/// Whether and when the integer digits group: never, or from this many digits in the highest
/// group.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Grouping {
    Never,
    From(u8),
}

/// How a selector matches its keys: exact keys, then the cardinal or ordinal category, or
/// exact keys alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Select {
    Plural,
    Ordinal,
    Exact,
}

/// A count of fraction digits: fixed, or those the number is written with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Fraction {
    Digits(u8),
    Given,
}

/// How a number rounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Rounding {
    /// To fraction digits: `min` to `max`, by multiples of `increment` at the last.
    Fraction {
        min: Fraction,
        max: Fraction,
        increment: NonZeroU32,
    },
    /// To significant digits.
    Significant { min: u8, max: u8 },
    /// Both, the result of the smaller rounding magnitude kept, significant digits on a tie.
    More {
        fraction: (Fraction, Fraction),
        significant: (u8, u8),
    },
    /// Both, the result of the larger rounding magnitude kept, fraction digits on a tie.
    Less {
        fraction: (Fraction, Fraction),
        significant: (u8, u8),
    },
}

/// The digit options of a number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Digits {
    min_integer: u8,
    rounding: Rounding,
    mode: RoundingMode,
    strip_if_integer: bool,
}

/// The options of one call, each read from its text once.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Options {
    /// The part the call writes; every part when it names none.
    pub(crate) part: Option<Part>,
    /// How a selector matches; by the plural category when the call does not say.
    pub(crate) select: Option<Select>,
    /// `signDisplay`.
    pub(crate) sign: SignDisplay,
    /// `useGrouping`; the locale's when the call does not say or says `auto`.
    grouping: Option<Grouping>,
    min_integer: Option<u8>,
    min_fraction: Option<u8>,
    max_fraction: Option<u8>,
    min_significant: Option<u8>,
    max_significant: Option<u8>,
    strip_if_integer: bool,
    priority: Priority,
    increment: NonZeroU32,
    mode: RoundingMode,
}

/// The option whose combination with the others a call refuses.
pub(crate) type Refused = &'static str;

impl Options {
    /// No option.
    pub(crate) const fn new() -> Self {
        Self {
            part: None,
            select: None,
            sign: SignDisplay::Auto,
            grouping: None,
            min_integer: None,
            min_fraction: None,
            max_fraction: None,
            min_significant: None,
            max_significant: None,
            strip_if_integer: false,
            priority: Priority::Auto,
            increment: NonZeroU32::MIN,
            mode: RoundingMode::HalfExpand,
        }
    }

    /// Gives the option `name` the call's `text`; `None` for a name that is no option and a
    /// text the option does not take.
    pub(crate) fn set(&mut self, name: &str, text: &str) -> Option<()> {
        match name {
            PART => {
                self.part = Some(match text {
                    "sign" => Part::Sign,
                    "integer" => Part::Integer,
                    "fraction" => Part::Fraction,
                    _ => return None,
                });
            }
            "select" => {
                self.select = Some(match text {
                    "plural" => Select::Plural,
                    "ordinal" => Select::Ordinal,
                    "exact" => Select::Exact,
                    _ => return None,
                });
            }
            "signDisplay" => self.sign = SignDisplay::named(text)?,
            "useGrouping" => {
                self.grouping = match text {
                    "auto" => None,
                    "always" => Some(Grouping::From(1)),
                    "min2" => Some(Grouping::From(2)),
                    "never" => Some(Grouping::Never),
                    _ => return None,
                };
            }
            "minimumIntegerDigits" => self.min_integer = Some(digit_count(text)?),
            "minimumFractionDigits" => self.min_fraction = Some(digit_size(text)?),
            "maximumFractionDigits" => self.max_fraction = Some(digit_size(text)?),
            "minimumSignificantDigits" => self.min_significant = Some(digit_count(text)?),
            "maximumSignificantDigits" => self.max_significant = Some(digit_count(text)?),
            "trailingZeroDisplay" => {
                self.strip_if_integer = match text {
                    "auto" => false,
                    "stripIfInteger" => true,
                    _ => return None,
                };
            }
            "roundingPriority" => {
                self.priority = match text {
                    "auto" => Priority::Auto,
                    "morePrecision" => Priority::More,
                    "lessPrecision" => Priority::Less,
                    _ => return None,
                };
            }
            "roundingIncrement" => {
                let increment = text.parse::<u16>().ok()?;
                self.increment = INCREMENTS
                    .contains(&increment)
                    .then(|| NonZeroU32::new(increment.into()))??;
            }
            "roundingMode" => self.mode = RoundingMode::named(text)?,
            _ => return None,
        }
        Some(())
    }

    /// `number` rounded to an integer by `roundingMode`: `:integer`'s value.
    pub(crate) fn integer(&self, mut number: Fixed) -> Fixed {
        number.round(number.integer().len(), NonZeroU32::MIN, self.mode);
        number.truncate();
        number
    }

    /// `useGrouping` over the locale's minimum grouping digits.
    pub(crate) fn grouping(&self, locale: u8) -> Grouping {
        self.grouping.unwrap_or(Grouping::From(locale))
    }

    /// Whether an integer serializes as one for exact keys: no option sets a count of digits.
    pub(crate) const fn integer_keys(&self) -> bool {
        self.min_fraction.is_none()
            && self.min_integer.is_none()
            && self.min_significant.is_none()
            && self.max_significant.is_none()
    }

    /// The minimum and maximum fraction digits (ECMA-402 SetNumberFormatDigitOptions): the
    /// options over the function's default maximum, `default_max`, and a minimum of none.
    fn fraction(&self, default_max: Fraction) -> Result<(u8, Fraction), Refused> {
        Ok(match (self.min_fraction, self.max_fraction) {
            (None, None) => (0, default_max),
            (Some(min), None) => (
                min,
                match default_max {
                    Fraction::Digits(max) => Fraction::Digits(max.max(min)),
                    Fraction::Given => Fraction::Given,
                },
            ),
            (None, Some(max)) => (0, Fraction::Digits(max)),
            (Some(min), Some(max)) if min > max => return Err("maximumFractionDigits"),
            (Some(min), Some(max)) => (min, Fraction::Digits(max)),
        })
    }

    /// The digit options of a call whose function's default maximum of fraction digits is
    /// `default_max`: `:number`'s are those its number is written with, `:integer`'s and
    /// `:percent`'s none.
    pub(crate) fn digits(&self, default_max: Fraction) -> Result<Digits, Refused> {
        let has_significant = self.min_significant.is_some() || self.max_significant.is_some();
        let significant = (
            self.min_significant.unwrap_or(1),
            self.max_significant.unwrap_or(21),
        );
        if significant.0 > significant.1 {
            return Err("maximumSignificantDigits");
        }
        let (min, max) = self.fraction(default_max)?;
        let fraction = (Fraction::Digits(min), max);
        let increment = self.increment;
        let rounding = match self.priority {
            Priority::Auto if has_significant => Rounding::Significant {
                min: significant.0,
                max: significant.1,
            },
            Priority::Auto => Rounding::Fraction {
                min: fraction.0,
                max: fraction.1,
                increment,
            },
            Priority::More => Rounding::More {
                fraction,
                significant,
            },
            Priority::Less => Rounding::Less {
                fraction,
                significant,
            },
        };
        if increment != NonZeroU32::MIN {
            let fraction_only = matches!(rounding, Rounding::Fraction { .. });
            let fixed = fraction.0 == fraction.1 && fraction.0 != Fraction::Given;
            if !fraction_only || !fixed {
                return Err("roundingIncrement");
            }
        }
        Ok(Digits {
            min_integer: self.min_integer.unwrap_or(1),
            rounding,
            mode: self.mode,
            strip_if_integer: self.strip_if_integer,
        })
    }
}

impl Digits {
    /// `number` rounded by the options, its integer digits padded to their minimum.
    pub(crate) fn round(&self, mut number: Fixed) -> Fixed {
        let scale = number.fraction().len();
        // An option given beside a default of the number's scale bounds that default.
        let bounds = |min: Fraction, max: Fraction| -> (usize, usize) {
            match (min, max) {
                (Fraction::Given, Fraction::Given) => (scale, scale),
                (Fraction::Given, Fraction::Digits(max)) => (scale.min(max.into()), max.into()),
                (Fraction::Digits(min), Fraction::Given) => (min.into(), scale.max(min.into())),
                (Fraction::Digits(min), Fraction::Digits(max)) => (min.into(), max.into()),
            }
        };
        // Rounds to fraction digits, and gives their maximum.
        let fraction = |number: &mut Fixed, min, max, increment| {
            let (min, max) = bounds(min, max);
            number.round(number.integer().len() + max, increment, self.mode);
            number.scale(min);
            max
        };
        // Rounds to significant digits. Zero's first is its last integer digit: ECMA-402
        // ToRawPrecision (16.5.7), step 2.b.
        let significant = |number: &mut Fixed, min: u8, max: u8| {
            number.round(
                number.leading() + usize::from(max),
                NonZeroU32::MIN,
                self.mode,
            );
            let written = number.leading() + usize::from(min);
            number.scale(written.saturating_sub(number.integer().len()));
        };
        // Rounds `number` to fraction digits and a copy to significant digits, and gives the
        // copy, and whether its rounding ends at the end of the fraction digits or after it.
        let both = |number: &mut Fixed, f: (Fraction, Fraction), s: (u8, u8)| {
            let mut other = number.clone();
            let max = fraction(number, f.0, f.1, NonZeroU32::MIN);
            significant(&mut other, s.0, s.1);
            let finer = other.integer().len() + max <= other.leading() + usize::from(s.1);
            (other, finer)
        };
        match self.rounding {
            Rounding::Fraction {
                min,
                max,
                increment,
            } => drop(fraction(&mut number, min, max, increment)),
            Rounding::Significant { min, max } => significant(&mut number, min, max),
            Rounding::More {
                fraction: f,
                significant: s,
            } => {
                let (other, finer) = both(&mut number, f, s);
                if finer {
                    number = other;
                }
            }
            Rounding::Less {
                fraction: f,
                significant: s,
            } => {
                let (other, finer) = both(&mut number, f, s);
                if !finer {
                    number = other;
                }
            }
        }
        if self.strip_if_integer && number.is_integer() {
            number.truncate();
        }
        number.pad(self.min_integer.into());
        number
    }
}

/// The serialization of a rounded number an exact key equals, in its `plain` text: an integer
/// as one when `integer_keys`, else its digits as rounded.
pub(crate) fn serial<'a>(fixed: &Fixed, plain: &'a str, integer_keys: bool) -> &'a str {
    match plain.split_once('.') {
        Some((integer, _)) if integer_keys && fixed.is_integer() => integer,
        Some(_) | None => plain,
    }
}

/// Grouping sizes: the group nearest the decimal separator's, and each group's before it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Groups {
    pub(crate) primary: u8,
    pub(crate) secondary: u8,
}

impl Groups {
    /// Whether a group separator stands before the digit with `left` digits from it to the end.
    fn boundary(self, left: usize) -> bool {
        let primary = usize::from(self.primary);
        let secondary = usize::from(self.secondary);
        left == primary || (left > primary && (left - primary).is_multiple_of(secondary))
    }
}

/// Writes the integer digits of `fixed`, grouped by `groups` under `grouping` with `separator`.
pub(crate) fn write_int(
    fixed: &Fixed,
    numerals: Numerals,
    groups: Option<(Groups, &str)>,
    grouping: Grouping,
    out: &mut String,
) {
    let integer = fixed.integer();
    let len = integer.len();
    let groups = match grouping {
        Grouping::Never => None,
        Grouping::From(minimum) => {
            groups.filter(|(groups, _)| len >= usize::from(groups.primary) + usize::from(minimum))
        }
    };
    for (index, digit) in integer.iter().enumerate() {
        if let Some((groups, separator)) = groups
            && index > 0
            && groups.boundary(len - index)
        {
            out.push_str(separator);
        }
        out.push(numerals.digit(*digit));
    }
}

/// Writes the fraction digits of `fixed` after `separator`; nothing for a number without any.
pub(crate) fn write_frac(fixed: &Fixed, numerals: Numerals, separator: &str, out: &mut String) {
    let fraction = fixed.fraction();
    if !fraction.is_empty() {
        out.push_str(separator);
        out.extend(fraction.iter().map(|digit| numerals.digit(*digit)));
    }
}
