//! The input vectors of the hash circuit `18d504fe…b073` (`systems/longfellow-nym_auth-0.7.md`,
//! Sections 4 and 7).

use core_algebra::SupportsU128Conversions as _;
use runtime_algebra::gf2_128::Gf2_128Field;
use runtime_algebra::AlgebraicField as _;

use super::{halves, DecoyCredential, DecoyStatement, DecoyWitness, Differences, WitnessError};
use crate::witness::aes128::SboxTrace;
use crate::witness::bits::BitString;
use crate::witness::mac::{Challenge, LinkedValues, MacKeys, Tags};
use crate::witness::plucker::pack;
use crate::witness::sha256::{compress_blocks, padded_blocks, ChainingValue, TRACE_BITS};
use crate::witness::HashInput;

/// The circuit's private inputs (Section 7, step 2).
pub const HASH_PRIVATE_INPUTS: usize = 8_916;

/// The circuit's public inputs, the constant 1 included (Section 4).
pub const HASH_PUBLIC_INPUTS: usize = 267;

/// SHA-256's chaining value after the `Sig_structure`'s first 128 bytes, two blocks that every
/// credential shares (nym_auth, Compact profile). The circuit compresses the other four blocks
/// from it.
const PREFIX: ChainingValue = ChainingValue([
    0xfebc8c27, 0x7c5c6819, 0x24462151, 0x3093dd16, 0x7da7b2c2, 0xb3a3340b, 0x9fdcd160, 0xbba633fd,
]);

/// The blocks before [`PREFIX`].
const PREFIX_BLOCKS: usize = 2;

/// The bits of a validity difference: 10^14 < 2^47 (Section 7, step 2).
const VALIDITY_BITS: u32 = 47;

/// The bits of an age difference: 10^8 < 2^27 (Section 7, step 2).
const AGE_BITS: u32 = 27;

/// The bytes after the 680 inverses. The circuit's input layout holds 704 bytes of AES trace,
/// and the last 24 are zero.
const AES_TRACE_TAIL: [u8; 24] = [0; 24];

/// What the private inputs before the MAC keys hold.
pub(super) struct Committed<'a> {
    pub(super) secret_seed: &'a [u8; 16],
    pub(super) birth_date: &'a [u8; 10],
    pub(super) credential: &'a DecoyCredential,
    pub(super) valid: Differences,
    pub(super) age: Differences,
    pub(super) e: &'a [u8; 32],
    pub(super) sboxes: &'a SboxTrace,
    pub(super) linked: &'a LinkedValues,
}

/// The private inputs before the MAC keys.
///
/// The circuit reads each digit as its ASCII byte. Both sides of a comparison carry the same
/// excess (`witness::digits`), so the differences are those of the digits' values.
pub(super) fn committed_inputs(
    field: &Gf2_128Field,
    values: &Committed<'_>,
) -> Result<Vec<HashInput>, WitnessError> {
    let mut bits = BitString::with_capacity(1_612);
    bits.push_bytes(values.secret_seed);
    bits.push_bytes(values.birth_date);
    bits.push_bytes(&values.credential.field_bytes());
    for (difference, width) in [
        (values.valid.above_lower, VALIDITY_BITS),
        (values.valid.below_upper, VALIDITY_BITS),
        (values.age.above_lower, AGE_BITS),
        (values.age.below_upper, AGE_BITS),
    ] {
        bits.push_low_bits(difference, width)
            .map_err(WitnessError::Width)?;
    }

    let blocks = padded_blocks(values.credential.sig_structure()).map_err(WitnessError::Padding)?;
    let compressions = compress_blocks(PREFIX, blocks.iter().skip(PREFIX_BLOCKS));
    let digest = compressions
        .last()
        .map(|compression| compression.after().to_bytes());
    if digest.as_ref() != Some(values.e) {
        return Err(WitnessError::Digest);
    }
    let mut traces = BitString::with_capacity(4 * TRACE_BITS + 704 * 8);
    for compression in &compressions {
        compression.push_trace(&mut traces);
    }
    traces.push_bytes(values.sboxes.as_bytes());
    traces.push_bytes(&AES_TRACE_TAIL);

    let mut inputs = Vec::with_capacity(HASH_PRIVATE_INPUTS);
    inputs.extend(bits.elements(field));
    inputs.extend(pack(field, &traces).map_err(WitnessError::Pack)?);
    inputs.extend(values.linked.hash_inputs(field));
    Ok(inputs)
}

impl DecoyWitness {
    /// The [`HASH_PRIVATE_INPUTS`] private inputs, in the circuit's order (Section 7, step 2):
    ///
    /// 1. the 208 bits of `secret_seed` ‖ `birth_date`;
    /// 2. the 1,256 bits of the `Sig_structure`'s 157 field bytes;
    /// 3. T − `validFrom` and `validUntil` − T, 47 bits each;
    /// 4. `birth_date` − E and C − `birth_date`, 27 bits each;
    /// 5. the traces of the padded `Sig_structure`'s blocks 2 to 5, 1,472 packed inputs each;
    /// 6. the AES trace, 1,408 packed inputs;
    /// 7. m_1 … m_4;
    /// 8. a_1 … a_4.
    ///
    /// The AES trace holds the inverses of the key schedule's 40 S-boxes, then of the 160 of
    /// each encryption: `bsc`'s two blocks, then the pseudonym's two.
    #[must_use]
    pub fn hash_private(&self, field: &Gf2_128Field, keys: &MacKeys) -> Vec<HashInput> {
        let mut inputs = Vec::with_capacity(HASH_PRIVATE_INPUTS);
        inputs.extend_from_slice(&self.committed);
        inputs.extend(keys.hash_inputs(field));
        inputs
    }
}

impl DecoyStatement {
    /// The [`HASH_PUBLIC_INPUTS`] public inputs, in slot order (Section 4):
    ///
    /// 1. the constant 1;
    /// 2. x^(T + 533,333,333,333,328);
    /// 3. the 256 bits of H;
    /// 4. the pseudonym's bytes 0–15 and 16–31, each a GF(2^128) element;
    /// 5. x^(E + 533,333,328) and x^(C + 533,333,328);
    /// 6. c;
    /// 7. t_1 … t_4.
    #[must_use]
    pub fn hash_public(
        &self,
        field: &Gf2_128Field,
        pseudonym: &[u8; 32],
        c: &Challenge,
        tags: &Tags,
    ) -> Vec<HashInput> {
        let mut h = BitString::with_capacity(256);
        h.push_bytes(&self.aes_block);
        let mut inputs = Vec::with_capacity(HASH_PUBLIC_INPUTS);
        inputs.extend([field.one(), self.time.slot(field)]);
        inputs.extend(h.elements(field));
        inputs
            .extend(halves(pseudonym).map(|half| field.u128_to_element(u128::from_le_bytes(half))));
        inputs.extend([
            self.earliest.slot(field),
            self.cutoff.slot(field),
            c.hash_input(field),
        ]);
        inputs.extend(tags.hash_inputs(field));
        inputs
    }
}
