//! A decimal of any length written out in digits, and its rounding at a digit.

use std::cmp::Ordering;
use std::iter::repeat_n;
use std::num::{NonZeroU32, NonZeroU64};
use std::ops::{Div, Rem};

use crate::digit::{Digit, Numerals};

/// A rounding mode (MF2's `roundingMode`, after ECMA-402's).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RoundingMode {
    /// Toward positive infinity.
    Ceil,
    /// Toward negative infinity.
    Floor,
    /// Away from zero.
    Expand,
    /// Toward zero.
    Trunc,
    /// To the nearest, a tie toward positive infinity.
    HalfCeil,
    /// To the nearest, a tie toward negative infinity.
    HalfFloor,
    /// To the nearest, a tie away from zero.
    HalfExpand,
    /// To the nearest, a tie toward zero.
    HalfTrunc,
    /// To the nearest, a tie to the even neighbour.
    HalfEven,
}

impl RoundingMode {
    /// The mode MF2's option value names.
    pub(crate) fn named(name: &str) -> Option<Self> {
        Some(match name {
            "ceil" => Self::Ceil,
            "floor" => Self::Floor,
            "expand" => Self::Expand,
            "trunc" => Self::Trunc,
            "halfCeil" => Self::HalfCeil,
            "halfFloor" => Self::HalfFloor,
            "halfExpand" => Self::HalfExpand,
            "halfTrunc" => Self::HalfTrunc,
            "halfEven" => Self::HalfEven,
            _ => return None,
        })
    }

    /// Whether a value of this sign, `exact` or not, whose remainder compares to half a unit as
    /// `half`, rounds away from zero; `odd` for an odd quotient.
    fn away(self, negative: bool, exact: bool, half: Ordering, odd: bool) -> bool {
        if exact {
            return false;
        }
        match self {
            Self::Ceil => !negative,
            Self::Floor => negative,
            Self::Expand => true,
            Self::Trunc => false,
            _ => match half {
                Ordering::Less => false,
                Ordering::Greater => true,
                Ordering::Equal => match self {
                    Self::HalfCeil => !negative,
                    Self::HalfFloor => negative,
                    Self::HalfExpand => true,
                    Self::HalfTrunc => false,
                    _ => odd,
                },
            },
        }
    }
}

/// A decimal written out: its sign, which zero keeps, its integer digits, one or more, then its
/// fraction digits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Fixed {
    negative: bool,
    digits: Vec<Digit>,
    /// The count of integer digits.
    int: usize,
}

impl Fixed {
    /// The decimal of a sign, `integer` digits, one or more, and `fraction` digits, times ten to
    /// the power `shift`; `None` for a character that is no digit.
    pub(crate) fn of(negative: bool, integer: &str, fraction: &str, shift: i64) -> Option<Self> {
        let written = integer.len() + fraction.len();
        let mut digits = Vec::with_capacity(written + 4);
        for byte in integer.bytes().chain(fraction.bytes()) {
            digits.push(Digit::of(char::from(byte))?);
        }
        let point = i64::try_from(integer.len()).ok()?.checked_add(shift)?;
        let int = match usize::try_from(point) {
            Ok(int) if int > written => {
                digits.resize(int, Digit::Zero);
                int
            }
            Ok(int) if int > 0 => int,
            Ok(_) | Err(_) => {
                let zeros = usize::try_from(1i64.checked_sub(point)?).ok()?;
                drop(digits.splice(0..0, repeat_n(Digit::Zero, zeros)));
                1
            }
        };
        let leading = digits
            .iter()
            .take(int.checked_sub(1)?)
            .take_while(|digit| **digit == Digit::Zero)
            .count();
        let mut place = 0usize;
        digits.retain(|_| {
            place += 1;
            place > leading
        });
        Some(Self {
            negative,
            digits,
            int: int - leading,
        })
    }

    /// The number a `number-literal` writes (MF2 spec/functions/number.md); `None` for another
    /// text or a written digit at a power of ten outside `i16`'s range, which ICU4X's
    /// `fixed_decimal` refuses too.
    pub(crate) fn literal(text: &str) -> Option<Self> {
        let (negative, rest) = match text.strip_prefix('-') {
            Some(rest) => (true, rest),
            None => (false, text),
        };
        let (mantissa, exponent) = match rest.split_once(['e', 'E']) {
            Some((mantissa, exponent)) => (mantissa, Some(exponent)),
            None => (rest, None),
        };
        let (whole, fraction) = match mantissa.split_once('.') {
            Some((_, "")) => return None,
            Some(parts) => parts,
            None => (mantissa, ""),
        };
        if whole.is_empty() || (whole.len() > 1 && whole.starts_with('0')) {
            return None;
        }
        let shift = match exponent {
            None => 0,
            Some(power) => {
                let (down, power) = match power.strip_prefix('-') {
                    Some(power) => (true, power),
                    None => (false, power.strip_prefix('+').unwrap_or(power)),
                };
                if power.is_empty() {
                    return None;
                }
                let power = power.chars().try_fold(0i64, |power, digit| {
                    let digit = Digit::of(digit)?;
                    power.checked_mul(10)?.checked_add(i64::from(digit.value()))
                })?;
                if down { -power } else { power }
            }
        };
        // A literal past `i16` would write a text of up to its exponent's value in digits.
        let top = shift.checked_add(i64::try_from(whole.len()).ok()? - 1)?;
        let last = shift.checked_sub(i64::try_from(fraction.len()).ok()?)?;
        let (Ok(_), Ok(_)) = (i16::try_from(top), i16::try_from(last)) else {
            return None;
        };
        Self::of(negative, whole, fraction, shift)
    }

    /// It times ten to the power `shift`.
    pub(crate) fn shifted(&self, shift: i64) -> Option<Self> {
        let ascii = |digits: &[Digit]| -> String {
            digits
                .iter()
                .map(|&digit| Numerals::ASCII.digit(digit))
                .collect()
        };
        Self::of(
            self.negative,
            &ascii(self.integer()),
            &ascii(self.fraction()),
            shift,
        )
    }

    /// It plus `addend`, its fraction digits kept; a zero sum has no minus.
    pub(crate) fn plus(&self, addend: i64) -> Option<Self> {
        let other = addend.unsigned_abs().to_string();
        let other: Vec<u8> = other.bytes().map(|byte| byte - b'0').collect();
        let places = self.fraction().len();
        let width = self.int.max(other.len()) + 1;
        // Both magnitudes, aligned at the decimal separator, `width` integer digits each.
        let mine: Vec<u8> = repeat_n(0, width - self.int)
            .chain(self.digits.iter().map(|digit| digit.value()))
            .collect();
        let theirs: Vec<u8> = repeat_n(0, width - other.len())
            .chain(other)
            .chain(repeat_n(0, places))
            .collect();
        let (negative, digits) = if self.negative == (addend < 0) || addend == 0 {
            (self.negative, sum(&mine, &theirs))
        } else if mine >= theirs {
            (self.negative, difference(&mine, &theirs))
        } else {
            (!self.negative, difference(&theirs, &mine))
        };
        let text: String = digits
            .iter()
            .map(|digit| char::from(b'0' + digit))
            .collect();
        let (integer, fraction) = text.split_at_checked(width)?;
        let zero = digits.iter().all(|digit| *digit == 0);
        Self::of(negative && !zero, integer, fraction, 0)
    }

    /// Whether it is below zero or a zero written with a minus.
    pub(crate) const fn is_negative(&self) -> bool {
        self.negative
    }

    /// The integer digits.
    pub(crate) fn integer(&self) -> &[Digit] {
        self.digits.get(..self.int).unwrap_or(&self.digits)
    }

    /// The fraction digits.
    pub(crate) fn fraction(&self) -> &[Digit] {
        self.digits.get(self.int..).unwrap_or(&[])
    }

    /// Whether every digit is zero.
    pub(crate) fn is_zero(&self) -> bool {
        self.digits.iter().all(|&digit| digit == Digit::Zero)
    }

    /// Whether the fraction digits are all zero.
    pub(crate) fn is_integer(&self) -> bool {
        self.fraction().iter().all(|&digit| digit == Digit::Zero)
    }

    /// The place of its first digit other than zero, counted from its first digit; its last
    /// integer digit's for zero.
    pub(crate) fn leading(&self) -> usize {
        let first = self.digits.iter().position(|&digit| digit != Digit::Zero);
        first.unwrap_or(self.int.saturating_sub(1))
    }

    /// Rounds it to its first `keep` digits by `mode`, the kept digits to a multiple of
    /// `increment`.
    pub(crate) fn round(&mut self, keep: usize, increment: NonZeroU32, mode: RoundingMode) {
        let first = self.digits.get(keep).copied().unwrap_or(Digit::Zero);
        let more = self
            .digits
            .iter()
            .skip(keep + 1)
            .any(|&digit| digit != Digit::Zero);
        let below = more || first != Digit::Zero;
        self.digits.resize(keep, Digit::Zero);
        let divisor = NonZeroU64::from(increment);
        let size = divisor.get();
        let mut remainder = 0u64;
        if size > 1 {
            for digit in &mut self.digits {
                let value = remainder * 10 + u64::from(digit.value());
                *digit = Digit::last(value.div(divisor));
                remainder = value.rem(divisor);
            }
        }
        let twice = remainder * 2;
        let half = if twice >= size {
            twice.cmp(&size).then(below.cmp(&false))
        } else if twice + 1 < size {
            Ordering::Less
        } else {
            first.cmp(&Digit::Five).then(more.cmp(&false))
        };
        let exact = remainder == 0 && !below;
        let odd = self
            .digits
            .last()
            .is_some_and(|digit| digit.value() % 2 == 1);
        let mut add = u64::from(mode.away(self.negative, exact, half, odd));
        let mut carry = 0u64;
        for digit in self.digits.iter_mut().rev() {
            let sum = u64::from(digit.value()) + add;
            add = sum / 10;
            let value = (sum % 10) * size + carry;
            *digit = Digit::last(value);
            carry = value / 10;
        }
        carry += add * size;
        while carry > 0 {
            drop(self.digits.splice(0..0, [Digit::last(carry)]));
            self.int += 1;
            carry /= 10;
        }
        if self.digits.len() < self.int {
            self.digits.resize(self.int, Digit::Zero);
        }
    }

    /// Writes its fraction with `min` digits, and with those it holds down to its last digit
    /// other than zero.
    pub(crate) fn scale(&mut self, min: usize) {
        let last = self.digits.iter().rposition(|&digit| digit != Digit::Zero);
        let held = last.map_or(0, |last| last + 1);
        self.digits.resize(held.max(self.int + min), Digit::Zero);
    }

    /// Drops its fraction digits.
    pub(crate) fn truncate(&mut self) {
        self.digits.truncate(self.int);
    }

    /// Writes its integer with `min` digits or more, zeros before its own.
    pub(crate) fn pad(&mut self, min: usize) {
        let zeros = min.saturating_sub(self.int);
        drop(self.digits.splice(0..0, repeat_n(Digit::Zero, zeros)));
        self.int += zeros;
    }

    /// The decimal in ASCII digits: `-` below zero, the integer digits, then `.` and the
    /// fraction digits when it has some.
    pub(crate) fn plain(&self) -> String {
        let mut plain = String::with_capacity(self.digits.len() + 2);
        if self.negative && !self.is_zero() {
            plain.push('-');
        }
        plain.extend(
            self.integer()
                .iter()
                .map(|&digit| Numerals::ASCII.digit(digit)),
        );
        if self.digits.len() > self.int {
            plain.push('.');
            plain.extend(
                self.fraction()
                    .iter()
                    .map(|&digit| Numerals::ASCII.digit(digit)),
            );
        }
        plain
    }
}

/// The sum of two magnitudes of one length, the first digit of either zero.
fn sum(a: &[u8], b: &[u8]) -> Vec<u8> {
    let mut digits = vec![0; a.len()];
    let mut carry = 0;
    for ((out, a), b) in digits.iter_mut().zip(a).zip(b).rev() {
        let digit = a + b + carry;
        *out = digit % 10;
        carry = digit / 10;
    }
    digits
}

/// `a` less `b`, two magnitudes of one length, `a` the larger.
fn difference(a: &[u8], b: &[u8]) -> Vec<u8> {
    let mut digits = vec![0; a.len()];
    let mut borrow = 0;
    for ((out, a), b) in digits.iter_mut().zip(a).zip(b).rev() {
        let taken = b + borrow;
        (*out, borrow) = if *a >= taken {
            (a - taken, 0)
        } else {
            (a + 10 - taken, 1)
        };
    }
    digits
}
