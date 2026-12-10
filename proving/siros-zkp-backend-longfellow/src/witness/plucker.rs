//! Four bits in one input of the hash circuit: the packing that the circuit's 4-bit bit plucker
//! unpacks.
//!
//! The circuit's input layout fixes the points. Bits b_0, b_1, b_2, b_3 pack as the GF(2^128)
//! element b_0·β_0 + b_1·β_1 + b_2·β_2 + b_3·β_3. The β_k are the first four elements of
//! Longfellow's Cantor basis (`core_algebra::proto::CANTOR_BASIS`). They span a subfield GF(16),
//! so every packed input lies below the circuit's subfield boundary. The runtime field's
//! `HasLookupPoints::lookup_point` gives that sum for the value b_0 + 2·b_1 + 4·b_2 + 8·b_3.
//!
//! > The `GF2_16_BASIS_V1` of `longfellow-libzk-v1`, "Field contexts", spans the commitment's
//! > subfield. Its β_1 to β_3 differ from the Cantor basis's, so it packs other elements.

use core_algebra::HasLookupPoints as _;
use runtime_algebra::gf2_128::Gf2_128Field;

use super::bits::BitString;
use super::HashInput;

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
            let value = group
                .iter()
                .rev()
                .fold(0, |value, bit| value << 1 | usize::from(*bit));
            field.lookup_point(16, value)
        })
        .collect())
}
