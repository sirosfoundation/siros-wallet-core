//! Four bits in one input of the hash circuit: the packing that the circuit's 4-bit bit plucker
//! unpacks (`systems/longfellow-nym_auth-0.7-item.md`, Section 7.1, "Packing").
//!
//! pack(c_0, …, c_{4k−1}) maps 4k bits to k GF(2^128) elements. Element i is
//! c_{4i}·β_0 + c_{4i+1}·β_1 + c_{4i+2}·β_2 + c_{4i+3}·β_3. The β_k are the first four entries of
//! Longfellow's Cantor basis, `CANTOR_BASIS` of google/longfellow-zk at
//! `61a8a735964d1b22bccf79bf14ef6767249cdf92`. They span a subfield GF(16), so every packed
//! input lies below the circuit's subfield boundary.
//!
//! > The plain recurrence β_(i−1) = β_i² + β_i gives another β_3, and a witness packed with it
//! > fails (Section 7.1). The `GF2_16_BASIS_V1` of `longfellow-libzk-v1`, "Field contexts", spans
//! > the commitment's subfield, and packs other elements too.

use core_algebra::SupportsU128Conversions as _;
use runtime_algebra::gf2_128::Gf2_128Field;

use super::bits::BitString;
use super::HashInput;

/// β_0 to β_3, as Section 7.1's table writes them: bit i of each integer is the coefficient of
/// x^i.
const BASIS: [u128; 4] = [
    0x0000_0000_0000_0000_0000_0000_0000_0001,
    0x295a_c0b1_f473_1af9_676a_ac9f_a4b2_0b08,
    0xa213_4422_cd40_54c9_ff10_99c3_1bbe_8f22,
    0x5003_17bd_159d_73bb_34d2_f7fb_a603_e341,
];

/// A bit string whose length is no multiple of four.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("{0} bits do not pack four to an input")]
pub struct PackError(pub usize);

/// The packed inputs of `bits`, four bits to an input, in order.
///
/// # Errors
///
/// [`PackError`] when the length of `bits` is no multiple of four.
pub fn pack(field: &Gf2_128Field, bits: &BitString) -> Result<Vec<HashInput>, PackError> {
    let (groups, []) = bits.as_slice().as_chunks::<4>() else {
        return Err(PackError(bits.len()));
    };
    Ok(groups
        .iter()
        .map(|group| {
            let sum = group
                .iter()
                .zip(BASIS)
                .filter(|(bit, _)| **bit)
                .fold(0, |sum, (_, beta)| sum ^ beta);
            field.u128_to_element(sum)
        })
        .collect())
}
