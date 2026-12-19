//! The hints with which check 4 counts the occurrences of `'elementIdentifier'` in I_b
//! (`systems/longfellow-nym_auth-0.7-item.md`, Section 7.1, group H14).
//!
//! For each start d, the circuit compares the 17 bytes at d with `'elementIdentifier'` as two
//! differences Δ_1(d) and Δ_2(d), and checks u_d·Δ_1(d) + w_d·Δ_2(d) = v(d). The target v(d)
//! is 0 at d = q_b alone, so a match elsewhere leaves no hint that satisfies the check.

use core_algebra::SupportsU128Conversions as _;
use runtime_algebra::gf2_128::Gf2_128Field;
use runtime_algebra::AlgebraicField as _;

use crate::witness::HashInput;

/// The key `elementIdentifier` of an `IssuerSignedItem`: λ_0 … λ_16.
pub const ELEMENT_IDENTIFIER: &[u8; 17] = b"elementIdentifier";

/// The starts d = 0 … 175 that the count reads.
pub const STARTS: usize = 176;

/// The bytes of 𝔅_b the count reads: t = 0 … 191.
pub const COUNTED: usize = 192;

/// Why the hints of check 4 cannot be written.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum HintError {
    /// The buffer is no 𝔅_b of [`COUNTED`] bytes: it holds `len`.
    #[error("the buffer holds {len} bytes, and the count reads {COUNTED}")]
    Buffer {
        /// The buffer's length.
        len: usize,
    },
    /// An offset does not fit the exponent of x.
    #[error("an offset does not fit the exponent of x")]
    Offset,
    /// The 17 bytes at start `start` leave 𝔅_b.
    #[error("the window at {start} leaves the buffer")]
    Window {
        /// The start d.
        start: usize,
    },
}

/// The starts d of a window of `'elementIdentifier'`'s 17 bytes in 𝔅_b's [`COUNTED`] bytes.
const _: () = assert!(COUNTED - ELEMENT_IDENTIFIER.len() + 1 == STARTS);

/// u_0 … u_175, then w_0 … w_175, for the buffer `buffer` of I_b, its length `len` = L_b and the
/// offset `q_b` of `'elementIdentifier'` (Section 7.1, group H14):
///
/// - ρ(t) has the bits of `𝔅_b[t]` at x^0 … x^7, and x^8 when t ≥ L_b;
/// - Δ_1(d) = Σ (ρ(d + k) + λ_k)·x^(9k) for k = 0 … 13;
/// - Δ_2(d) = Σ (ρ(d + 14 + k) + λ_(14+k))·x^(9k) for k = 0 … 2;
/// - v(d) = x^(q_b − 16·⌊d/16⌋) + x^(d mod 16), a negative power being the inverse of the
///   positive one;
/// - w_d = v(d)/Δ_2(d) and u_d = 0 when Δ_2(d) ≠ 0, otherwise u_d = v(d)/Δ_1(d) and w_d = 0
///   when Δ_1(d) ≠ 0, otherwise both are 0.
///
/// # Errors
///
/// [`HintError`]: the buffer is no 𝔅_b of [`COUNTED`] bytes, or an offset does not fit the
/// exponent of x.
pub fn count_hints(
    field: &Gf2_128Field,
    buffer: &[u8],
    len: usize,
    q_b: usize,
) -> Result<Vec<HashInput>, HintError> {
    let buffer =
        <&[u8; COUNTED]>::try_from(buffer).map_err(|_| HintError::Buffer { len: buffer.len() })?;
    let mut rho = [0_u128; COUNTED];
    for (t, (slot, byte)) in rho.iter_mut().zip(buffer).enumerate() {
        *slot = u128::from(*byte) | if t >= len { 1 << 8 } else { 0 };
    }
    let x = field.u128_to_element(2);
    let x_inverse = field.invert(&x);
    // x^n by squaring and multiplying, over the bits of |n|.
    let power = |exponent: i128| {
        let base = if exponent < 0 { &x_inverse } else { &x };
        let magnitude = exponent.unsigned_abs();
        (0..u128::BITS).rev().fold(field.one(), |power, bit| {
            let square = field.mulf(&power, &power);
            if magnitude >> bit & 1 == 1 {
                field.mulf(&square, base)
            } else {
                square
            }
        })
    };
    let signed = |value: usize| i128::try_from(value).map_err(|_| HintError::Offset);
    let q_b = signed(q_b)?;
    let mut u = Vec::with_capacity(STARTS);
    let mut w = Vec::with_capacity(STARTS);
    for d in 0..STARTS {
        let window = d
            .checked_add(ELEMENT_IDENTIFIER.len())
            .and_then(|end| rho.get(d..end))
            .ok_or(HintError::Window { start: d })?;
        // ρ + λ has at most 9 bits, and x^(9k) shifts it by 9k bits: 9·13 + 8 < 128, so no
        // product reduces.
        let difference = |first: usize, count: usize| -> u128 {
            window
                .iter()
                .zip(ELEMENT_IDENTIFIER)
                .skip(first)
                .take(count)
                .enumerate()
                .fold(0, |sum, (k, (rho, lambda))| {
                    sum ^ (rho ^ u128::from(*lambda)) << (9 * k)
                })
        };
        let delta_1 = field.u128_to_element(difference(0, 14));
        let delta_2 = field.u128_to_element(difference(14, 3));
        let v = field.addf(
            &power(q_b - signed(16 * (d / 16))?),
            &power(signed(d % 16)?),
        );
        let divide = |by: &HashInput| field.mulf(&v, &field.invert(by));
        let (u_d, w_d) = if !field.is_zero(&delta_2) {
            (field.zero(), divide(&delta_2))
        } else if !field.is_zero(&delta_1) {
            (divide(&delta_1), field.zero())
        } else {
            (field.zero(), field.zero())
        };
        u.push(u_d);
        w.push(w_d);
    }
    u.extend(w);
    Ok(u)
}
