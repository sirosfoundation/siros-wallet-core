//! A number as its digits, of any length, and a field of a value.

use std::borrow::Cow;
use std::cmp::Ordering;
use std::fmt;
use std::num::NonZeroU128;
use std::ops::Rem;

/// A number a text holds: its sign, its integer digits without leading zeros, and its fraction
/// digits as written. Zero has no sign.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Number<'a> {
    negative: bool,
    integer: &'a str,
    fraction: &'a str,
    written: &'a str,
}

impl<'a> Number<'a> {
    /// The number `written` writes with the digits `integer`, at least one, and `fraction`.
    pub(crate) fn new(
        negative: bool,
        integer: &'a str,
        fraction: &'a str,
        written: &'a str,
    ) -> Self {
        let integer = match integer.trim_start_matches('0') {
            "" => "0",
            significant => significant,
        };
        let zero = integer == "0" && fraction.bytes().all(|digit| digit == b'0');
        Self {
            negative: negative && !zero,
            integer,
            fraction,
            written,
        }
    }

    /// The number `text` writes as `["-"] 1*DIGIT ["." 1*DIGIT]`.
    #[must_use]
    pub fn parse(text: &'a str) -> Option<Self> {
        let digits =
            |part: &str| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit());
        let (negative, magnitude) = match text.strip_prefix('-') {
            Some(magnitude) => (true, magnitude),
            None => (false, text),
        };
        let (integer, fraction) = match magnitude.split_once('.') {
            Some((integer, fraction)) if digits(fraction) => (integer, fraction),
            Some(_) => return None,
            None => (magnitude, ""),
        };
        digits(integer).then(|| Self::new(negative, integer, fraction, text))
    }

    /// Whether it is below zero.
    #[must_use]
    pub const fn is_negative(&self) -> bool {
        self.negative
    }

    /// Its integer digits: `0`, or digits that start with another digit.
    #[must_use]
    pub const fn integer(&self) -> &'a str {
        self.integer
    }

    /// Its fraction digits, as written.
    #[must_use]
    pub const fn fraction(&self) -> &'a str {
        self.fraction
    }

    /// The text that writes it.
    #[must_use]
    pub const fn written(&self) -> &'a str {
        self.written
    }

    /// Its value, when it is an integer an `i64` holds.
    #[must_use]
    pub fn to_i64(&self) -> Option<i64> {
        if !self.fraction.is_empty() {
            return None;
        }
        let magnitude = self.integer.bytes().try_fold(0u64, |value, digit| {
            value
                .checked_mul(10)?
                .checked_add(u64::from(digit.wrapping_sub(b'0')))
        })?;
        if self.negative {
            0i64.checked_sub_unsigned(magnitude)
        } else {
            i64::try_from(magnitude).ok()
        }
    }

    /// The remainder of an integer of any length by `divisor`, from 0 to below its size.
    fn remainder(&self, divisor: i64) -> Option<i64> {
        let size = NonZeroU128::new(u128::from(divisor.unsigned_abs()))?;
        if !self.fraction.is_empty() {
            return None;
        }
        let rest = self.integer.bytes().fold(0u128, |rest, digit| {
            (rest * 10 + u128::from(digit.wrapping_sub(b'0'))).rem(size)
        });
        let rest = if self.negative && rest != 0 {
            size.get() - rest
        } else {
            rest
        };
        i64::try_from(rest).ok()
    }

    /// Its order against `other`, exact at any length.
    #[must_use]
    pub fn compare(&self, other: &Number<'_>) -> Ordering {
        let magnitude = || {
            self.integer
                .len()
                .cmp(&other.integer.len())
                .then_with(|| self.integer.cmp(other.integer))
                .then_with(|| {
                    self.fraction
                        .trim_end_matches('0')
                        .cmp(other.fraction.trim_end_matches('0'))
                })
        };
        match (self.negative, other.negative) {
            (false, false) => magnitude(),
            (true, true) => magnitude().reverse(),
            (true, false) => Ordering::Less,
            (false, true) => Ordering::Greater,
        }
    }
}

/// An `i64` as its decimal text.
#[derive(Debug, Clone, Copy)]
pub struct Digits {
    bytes: [u8; 20],
    start: usize,
}

impl Digits {
    /// The text of `value`.
    #[must_use]
    pub fn of(value: i64) -> Self {
        let mut bytes = [b'0'; 20];
        let mut start = bytes.len();
        let mut rest = value.unsigned_abs();
        loop {
            start = start.saturating_sub(1);
            if let Some(byte) = bytes.get_mut(start) {
                *byte = b'0' + u8::try_from(rest % 10).unwrap_or(0);
            }
            rest /= 10;
            if rest == 0 {
                break;
            }
        }
        if value < 0 {
            start = start.saturating_sub(1);
            if let Some(byte) = bytes.get_mut(start) {
                *byte = b'-';
            }
        }
        Self { bytes, start }
    }

    /// The text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.bytes
            .get(self.start..)
            .and_then(|bytes| std::str::from_utf8(bytes).ok())
            .unwrap_or("0")
    }
}

/// A field of a value: an integer a rule computes, a number a text holds, or a text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Field<'a> {
    /// An integer.
    Int(i64),
    /// A number, as its digits.
    Number(Number<'a>),
    /// A text.
    Text(&'a str),
}

impl<'a> Field<'a> {
    /// Its value as an integer: an integer, a number or a text that writes one.
    pub(crate) fn int(&self) -> Option<i64> {
        match self {
            Self::Int(value) => Some(*value),
            Self::Number(number) => number.to_i64(),
            Self::Text(text) => text.parse().ok(),
        }
    }

    /// Its remainder by `divisor`, from 0 to below the divisor's size: exact for an integer of
    /// any length.
    pub(crate) fn remainder(&self, divisor: i64) -> Option<i64> {
        match self {
            Self::Number(number) => number.remainder(divisor),
            Self::Int(_) | Self::Text(_) => self.int()?.checked_rem_euclid(divisor),
        }
    }

    /// Its order against `other`: two texts as texts, any other pair as numbers; `None` where
    /// one is a text that writes no integer and the other is no text.
    #[must_use]
    pub fn compare(&self, other: &Field<'_>) -> Option<Ordering> {
        if let (Self::Text(a), Field::Text(b)) = (self, other) {
            return Some(a.cmp(b));
        }
        if let (Some(a), Some(b)) = (self.int(), other.int()) {
            return Some(a.cmp(&b));
        }
        let (mine, theirs) = (self.digits(), other.digits());
        Some(self.number(&mine)?.compare(&other.number(&theirs)?))
    }

    /// The digits of an integer or of a text that writes one.
    fn digits(&self) -> Option<Digits> {
        match self {
            Self::Number(_) => None,
            Self::Int(_) | Self::Text(_) => self.int().map(Digits::of),
        }
    }

    /// It as a number: a number, or the one `digits` writes.
    fn number<'d>(&'d self, digits: &'d Option<Digits>) -> Option<Number<'d>> {
        match self {
            Self::Number(number) => Some(*number),
            Self::Int(_) | Self::Text(_) => digits
                .as_ref()
                .and_then(|digits| Number::parse(digits.as_str())),
        }
    }

    /// The integer whose digits are its text as a table's key.
    pub(crate) fn index(&self) -> Option<i64> {
        match self {
            Self::Int(value) => Some(*value),
            Self::Number(number) => number.to_i64(),
            Self::Text(text) => {
                let value: i64 = text.parse().ok()?;
                (Digits::of(value).as_str() == *text).then_some(value)
            }
        }
    }

    /// Its text as a table's key: a text, an integer's digits, a number's sign, integer digits
    /// and fraction.
    #[inline(never)]
    pub(crate) fn key(&self) -> Cow<'a, str> {
        match *self {
            Self::Text(text) => Cow::Borrowed(text),
            Self::Int(value) => Cow::Owned(Digits::of(value).as_str().to_owned()),
            Self::Number(number) if !number.negative && number.fraction.is_empty() => {
                Cow::Borrowed(number.integer)
            }
            Self::Number(number) => Cow::Owned(number.to_string()),
        }
    }
}

impl fmt::Display for Number<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.negative {
            f.write_str("-")?;
        }
        f.write_str(self.integer)?;
        if self.fraction.is_empty() {
            Ok(())
        } else {
            write!(f, ".{}", self.fraction)
        }
    }
}

impl fmt::Display for Field<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Int(value) => f.write_str(Digits::of(*value).as_str()),
            Self::Number(number) => f.write_str(number.written),
            Self::Text(text) => f.write_str(text),
        }
    }
}
