//! A JSON number's exact decimal value, read from its text (RFC 8259 §6) without a binary
//! floating-point value: the text a scheme's value template inserts for a number.

/// The digits a number's decimal text holds at most, before and after its point together, so
/// that an exponent cannot expand the text without bound.
const MAX_DIGITS: usize = 38;

/// A JSON number's exact decimal value: its sign as written, its significant digits without
/// leading or trailing zeros, and how many of the value's digits stand before its point.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Exact {
    negative: bool,
    significant: String,
    point: i64,
}

impl Exact {
    /// The value of a JSON number's text; `None` when its decimal text holds more than
    /// [`MAX_DIGITS`] digits.
    pub(crate) fn of(text: &str) -> Option<Self> {
        let (negative, unsigned) = match text.strip_prefix('-') {
            Some(unsigned) => (true, unsigned),
            None => (false, text),
        };
        let (mantissa, exponent) = match unsigned.split_once(['e', 'E']) {
            Some((mantissa, exponent)) => (mantissa, exponent.parse::<i64>().ok()?),
            None => (unsigned, 0),
        };
        let (whole, fraction) = mantissa.split_once('.').unwrap_or((mantissa, ""));
        let digits = format!("{whole}{fraction}");
        let significant = digits.trim_start_matches('0');
        let leading = i64::try_from(digits.len() - significant.len()).ok()?;
        let significant = significant.trim_end_matches('0').to_owned();
        let point = if significant.is_empty() {
            0
        } else {
            i64::try_from(whole.len())
                .ok()?
                .checked_add(exponent)?
                .checked_sub(leading)?
        };
        let exact = Self {
            negative,
            significant,
            point,
        };
        exact.text(exact.fraction_digits()?).map(|_| exact)
    }

    /// The digits the value holds after its point.
    pub(crate) fn fraction_digits(&self) -> Option<usize> {
        let digits = i64::try_from(self.significant.len()).ok()?;
        usize::try_from(digits.saturating_sub(self.point).max(0)).ok()
    }

    /// The value's decimal text with exactly `fraction` digits after its point, none and no
    /// point for 0; `None` when `fraction` is below the value's own or the text would hold
    /// more than [`MAX_DIGITS`] digits.
    pub(crate) fn text(&self, fraction: usize) -> Option<String> {
        if fraction < self.fraction_digits()? {
            return None;
        }
        let before = usize::try_from(self.point.max(0)).ok()?;
        if before.checked_add(fraction)? > MAX_DIGITS {
            return None;
        }
        let zeros = usize::try_from(self.point.min(0).checked_neg()?).ok()?;
        let digits = format!("{}{}", "0".repeat(zeros), self.significant);
        let (units, cents) = digits.split_at_checked(before.min(digits.len()))?;
        let mut text = String::with_capacity(before + fraction + 2);
        if self.negative {
            text.push('-');
        }
        if units.is_empty() {
            text.push('0');
        } else {
            text.push_str(units);
            text.push_str(&"0".repeat(before - units.len()));
        }
        if fraction > 0 {
            text.push('.');
            text.push_str(cents);
            text.push_str(&"0".repeat(fraction - cents.len()));
        }
        Some(text)
    }
}
