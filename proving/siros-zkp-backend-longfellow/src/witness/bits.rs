//! Bit strings in the order the circuits read them (`systems/longfellow-nym_auth-0.7.md`,
//! Section 4, "Encodings").
//!
//! - In the bits of a byte string, bit j of byte d is at offset 8d + j.
//! - A word or an integer gives its bits least significant first.
//! - A bit is the element 0 or 1 of the circuit's field.

use runtime_algebra::{AlgebraicField, ElementOf};

/// A value does not fit the bits the circuit gives it. The value is a private input, such as a
/// position (Section 4.1: "Nothing public depends on the positions"), so the error names the
/// width alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("a value needs more than {width} bits")]
pub struct WidthError {
    /// The bits the circuit gives the value.
    pub width: u32,
}

/// A string of bits, appended in the order a circuit reads them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BitString(Vec<bool>);

impl BitString {
    /// An empty string with room for `bits`.
    #[must_use]
    pub fn with_capacity(bits: usize) -> Self {
        Self(Vec::with_capacity(bits))
    }

    /// Appends one bit.
    pub fn push_bit(&mut self, bit: bool) {
        self.0.push(bit);
    }

    /// Appends the bits of `bytes`, bit j of byte d at offset 8d + j of the run.
    pub fn push_bytes(&mut self, bytes: &[u8]) {
        for byte in bytes {
            self.0.extend((0..8).map(|j| byte >> j & 1 == 1));
        }
    }

    /// Appends the 32 bits of each word.
    pub fn push_words(&mut self, words: &[u32]) {
        for word in words {
            self.0.extend((0..32).map(|j| word >> j & 1 == 1));
        }
    }

    /// Appends the 128 bits of `value`.
    pub fn push_u128(&mut self, value: u128) {
        self.0.extend((0..128).map(|j| value >> j & 1 == 1));
    }

    /// Appends the low `width` bits of `value`, at most 64.
    ///
    /// # Errors
    ///
    /// [`WidthError`] when `value` is 2^`width` or more.
    pub fn push_low_bits(&mut self, value: u64, width: u32) -> Result<(), WidthError> {
        let fits = match value.checked_shr(width) {
            Some(rest) => rest == 0,
            None => width == u64::BITS,
        };
        if !fits {
            return Err(WidthError { width });
        }
        self.0.extend((0..width).map(|j| value >> j & 1 == 1));
        Ok(())
    }

    /// Appends `other`.
    pub fn append(&mut self, other: &Self) {
        self.0.extend_from_slice(&other.0);
    }

    /// The number of bits.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether the string holds no bit.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The bits, in order.
    #[must_use]
    pub fn as_slice(&self) -> &[bool] {
        &self.0
    }

    /// Each bit as the element 0 or 1 of `field`.
    pub fn elements<F: AlgebraicField>(&self, field: &F) -> Vec<ElementOf<F>> {
        let (zero, one) = (field.zero(), field.one());
        self.0
            .iter()
            .map(|bit| if *bit { one.clone() } else { zero.clone() })
            .collect()
    }
}
