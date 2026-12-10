//! Dates and date-times as the hash circuits compare them: as digit strings
//! (`systems/longfellow-nym_auth-0.7.md`, Sections 4 and 6).
//!
//! A date-time `YYYY-MM-DDThh:mm:ssZ` gives the integer YYYYMMDDhhmmss of its 14 digits, and a
//! date `YYYY-MM-DD` gives YYYYMMDD. Integer order is date order. The circuit reads each digit
//! as its ASCII byte, 48 + d, so a run of n digits reads as its value plus 48·(10^n − 1)/9. The
//! public slots of T, E and C carry x to that power (Section 4).

use core_algebra::SupportsU128Conversions as _;
use runtime_algebra::gf2_128::Gf2_128Field;
use runtime_algebra::AlgebraicField as _;

use super::HashInput;

/// What 14 digit characters add to their value: 48·(10^14 − 1)/9 (Section 4, slot 1).
pub const TIME_EXCESS: u64 = 533_333_333_333_328;

/// What 8 digit characters add to their value: 48·(10^8 − 1)/9 (Section 4, slots 260 and 261).
pub const DATE_EXCESS: u64 = 533_333_328;

/// The 14 digits of a date-time `YYYY-MM-DDThh:mm:ssZ`, as the integer YYYYMMDDhhmmss.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct DigitTime(u64);

impl DigitTime {
    /// Reads `YYYY-MM-DDThh:mm:ssZ` with a digit at each Y, M, D, h, m and s (Section 2). The
    /// digits need not form a calendar date, as the circuit compares digits alone.
    #[must_use]
    pub fn read(text: &[u8; 20]) -> Option<Self> {
        read_digits(text, b"DDDD-DD-DDTDD:DD:DDZ").map(Self)
    }

    /// The date-time of the fields, each within its digits.
    #[must_use]
    pub fn of(date: DigitDate, hour: u8, minute: u8, second: u8) -> Option<Self> {
        [hour, minute, second]
            .into_iter()
            .try_fold(date.0, |value, field| {
                (field <= 99).then(|| value * 100 + u64::from(field))
            })
            .map(Self)
    }

    /// YYYYMMDDhhmmss.
    #[must_use]
    pub fn value(self) -> u64 {
        self.0
    }

    /// x^(YYYYMMDDhhmmss + [`TIME_EXCESS`]), the hash circuit's public slot of T (Section 4,
    /// slot 1).
    #[must_use]
    pub fn slot(self, field: &Gf2_128Field) -> HashInput {
        power_of_x(field, self.0 + TIME_EXCESS)
    }
}

/// The 8 digits of a date `YYYY-MM-DD`, as the integer YYYYMMDD.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct DigitDate(u64);

impl DigitDate {
    /// E without a bound: 0 (Section 4, slot 260).
    pub const EARLIEST: Self = Self(0);
    /// C without a bound: 99,999,999 (Section 4, slot 261).
    pub const LATEST: Self = Self(99_999_999);

    /// Reads `YYYY-MM-DD` with a digit at each Y, M and D (Section 9, `seed_mismatch`).
    #[must_use]
    pub fn read(text: &[u8; 10]) -> Option<Self> {
        read_digits(text, b"DDDD-DD-DD").map(Self)
    }

    /// The date of the fields, each within its digits.
    #[must_use]
    pub fn of(year: u16, month: u8, day: u8) -> Option<Self> {
        let fits = year <= 9_999 && month <= 99 && day <= 99;
        fits.then(|| Self((u64::from(year) * 100 + u64::from(month)) * 100 + u64::from(day)))
    }

    /// YYYYMMDD.
    #[must_use]
    pub fn value(self) -> u64 {
        self.0
    }

    /// x^(YYYYMMDD + [`DATE_EXCESS`]), the hash circuit's public slot of a bound (Section 4,
    /// slots 260 and 261).
    #[must_use]
    pub fn slot(self, field: &Gf2_128Field) -> HashInput {
        power_of_x(field, self.0 + DATE_EXCESS)
    }
}

/// The value of the digits of `text`, where `pattern` holds `D` at each digit and the byte
/// itself elsewhere.
fn read_digits(text: &[u8], pattern: &[u8]) -> Option<u64> {
    if text.len() != pattern.len() {
        return None;
    }
    text.iter()
        .zip(pattern)
        .try_fold(0u64, |value, (byte, expected)| match expected {
            b'D' if byte.is_ascii_digit() => value
                .checked_mul(10)
                .and_then(|value| value.checked_add(u64::from(byte - b'0'))),
            b'D' => None,
            _ => (byte == expected).then_some(value),
        })
}

/// x^`exponent` in GF(2^128), x the element 2 (Section 4, "Encodings").
fn power_of_x(field: &Gf2_128Field, exponent: u64) -> HashInput {
    let x = field.u128_to_element(2);
    (0..u64::BITS).rev().fold(field.one(), |power, bit| {
        let square = field.mulf(&power, &power);
        if exponent >> bit & 1 == 1 {
            field.mulf(&square, &x)
        } else {
            square
        }
    })
}
