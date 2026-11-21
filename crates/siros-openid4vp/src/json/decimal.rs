//! A JSON number's exact decimal value (RFC 8259 §6), read from its text without a binary
//! floating-point value.

use super::Number;

/// A JSON number's exact decimal value: a sign, the digits before the point without a leading
/// zero (`0` for none), and the digits after it as the number's text and exponent place them.
/// `0.5e1` is `5` with no fraction digits, `1.50` is `1` and `50`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decimal {
    negative: bool,
    whole: String,
    fraction: String,
}

impl Number<'_> {
    /// The number's exact decimal value; `None` past an `i32` exponent, 38 zeros an exponent
    /// appends or 255 fraction digits.
    #[must_use]
    pub fn decimal(&self) -> Option<Decimal> {
        let text = self.text();
        let (mantissa, exponent) = match text.split_once(['e', 'E']) {
            Some((mantissa, exponent)) => (mantissa, exponent.parse::<i32>().ok()?),
            None => (text, 0),
        };
        let (negative, unsigned) = match mantissa.strip_prefix('-') {
            Some(unsigned) => (true, unsigned),
            None => (false, mantissa),
        };
        let (whole, fraction) = unsigned.split_once('.').unwrap_or((unsigned, ""));
        let scale = i64::try_from(fraction.len())
            .ok()?
            .checked_sub(i64::from(exponent))?;
        let mut digits = format!("{whole}{fraction}");
        if scale < 0 {
            let zeros = usize::try_from(scale.unsigned_abs())
                .ok()
                .filter(|zeros| *zeros <= 38)?;
            digits.push_str(&"0".repeat(zeros));
        }
        let scale = usize::from(u8::try_from(scale.max(0)).ok()?);
        if let Some(missing) = (scale + 1).checked_sub(digits.len()) {
            digits = format!("{}{digits}", "0".repeat(missing));
        }
        let (whole, fraction) = digits.split_at_checked(digits.len().checked_sub(scale)?)?;
        let whole = match whole.trim_start_matches('0') {
            "" => "0",
            whole => whole,
        };
        Some(Decimal {
            negative,
            whole: whole.to_owned(),
            fraction: fraction.to_owned(),
        })
    }
}

impl Decimal {
    /// The value's literal: its whole digits, a point before its fraction digits, a minus sign
    /// before a number other than zero.
    #[must_use]
    pub fn literal(&self) -> String {
        let zero = self.whole == "0" && self.fraction.bytes().all(|digit| digit == b'0');
        let sign = if self.negative && !zero { "-" } else { "" };
        let point = if self.fraction.is_empty() { "" } else { "." };
        format!("{sign}{}{point}{}", self.whole, self.fraction)
    }

    /// The value with exactly `digits` fraction digits: zeros appended, or trailing zeros
    /// dropped; `None` when dropping them would drop a digit other than zero.
    #[must_use]
    pub fn at_scale(&self, digits: u8) -> Option<Self> {
        let digits = usize::from(digits);
        let fraction = match digits.checked_sub(self.fraction.len()) {
            Some(more) => format!("{}{}", self.fraction, "0".repeat(more)),
            None => {
                let (kept, dropped) = self.fraction.split_at_checked(digits)?;
                if dropped.bytes().any(|digit| digit != b'0') {
                    return None;
                }
                kept.to_owned()
            }
        };
        Some(Self {
            negative: self.negative,
            whole: self.whole.clone(),
            fraction,
        })
    }
}
