//! SHA-256's compression function (FIPS 180-4, Section 6.2.2), with the values a hash circuit
//! takes as the trace of one block.

use super::bits::BitString;

/// K_0 to K_63 (FIPS 180-4, Section 4.2.2).
const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// The bits of one block's trace.
pub const TRACE_BITS: usize = 5_888;

/// A chaining value H^(i): eight 32-bit words (FIPS 180-4, Section 6.2.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChainingValue(pub [u32; 8]);

impl ChainingValue {
    /// H^(0) (FIPS 180-4, Section 5.3.3).
    pub const INITIAL: Self = Self([
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ]);

    /// The 32 bytes of the value, each word big-endian. The last chaining value of a message is
    /// its digest in this form (FIPS 180-4, Section 6.2.2).
    #[must_use]
    pub fn to_bytes(&self) -> [u8; 32] {
        let mut bytes = [0; 32];
        for (to, from) in bytes
            .iter_mut()
            .zip(self.0.iter().flat_map(|word| word.to_be_bytes()))
        {
            *to = from;
        }
        bytes
    }
}

/// The working variables a and e that one round computes (FIPS 180-4, Section 6.2.2, step 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RoundOutput {
    /// a = T1 + T2.
    pub a: u32,
    /// e = d + T1.
    pub e: u32,
}

/// The compression of one block, with its trace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Compression {
    after: ChainingValue,
    expanded: [u32; 48],
    rounds: [RoundOutput; 64],
}

impl Compression {
    /// Compresses `block` from `before` (FIPS 180-4, Section 6.2.2, steps 1 to 4).
    #[must_use]
    pub fn run(before: &ChainingValue, block: &[u8; 64]) -> Self {
        let (first, expanded) = schedule(block);
        let mut variables = before.0;
        let mut rounds = [RoundOutput { a: 0, e: 0 }; 64];
        let words = first.iter().chain(&expanded);
        for ((output, k), w) in rounds.iter_mut().zip(K).zip(words) {
            let [a, b, c, d, e, f, g, h] = variables;
            let t1 = h
                .wrapping_add(big_sigma1(e))
                .wrapping_add(ch(e, f, g))
                .wrapping_add(k)
                .wrapping_add(*w);
            let t2 = big_sigma0(a).wrapping_add(maj(a, b, c));
            *output = RoundOutput {
                a: t1.wrapping_add(t2),
                e: d.wrapping_add(t1),
            };
            variables = [output.a, a, b, c, output.e, e, f, g];
        }
        let mut after = before.0;
        for (word, variable) in after.iter_mut().zip(variables) {
            *word = word.wrapping_add(variable);
        }
        Self {
            after: ChainingValue(after),
            expanded,
            rounds,
        }
    }

    /// H^(i), the chaining value after the block.
    #[must_use]
    pub fn after(&self) -> &ChainingValue {
        &self.after
    }

    /// Appends the [`TRACE_BITS`] bits of the trace in the order of the hash circuit's input layout:
    /// the 32 bytes of H^(i), then W_16 to W_63, then each round's e, then each round's a.
    pub fn push_trace(&self, bits: &mut BitString) {
        bits.push_bytes(&self.after.to_bytes());
        bits.push_words(&self.expanded);
        bits.push_words(&self.rounds.map(|round| round.e));
        bits.push_words(&self.rounds.map(|round| round.a));
    }
}

/// The compressions of `blocks` in order, the first from `start` and each next from the last's
/// value.
#[must_use]
pub fn compress_blocks<'a>(
    start: ChainingValue,
    blocks: impl IntoIterator<Item = &'a [u8; 64]>,
) -> Vec<Compression> {
    let mut chaining = start;
    blocks
        .into_iter()
        .map(|block| {
            let compression = Compression::run(&chaining, block);
            chaining = compression.after;
            compression
        })
        .collect()
}

/// A message of 2^61 bytes or more, whose length in bits SHA-256 cannot encode (FIPS 180-4,
/// Section 5.1.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("a message of {0} bytes is too long for SHA-256")]
pub struct LengthError(pub usize);

/// The blocks of `message` after padding (FIPS 180-4, Section 5.1.1): the message, the bit 1, the
/// fewest zero bits, and the message's length in bits as a 64-bit big-endian integer.
///
/// # Errors
///
/// [`LengthError`] when the length in bits needs more than 64 bits.
pub fn padded_blocks(message: &[u8]) -> Result<Vec<[u8; 64]>, LengthError> {
    let too_long = LengthError(message.len());
    let length_bits = u64::try_from(message.len())
        .ok()
        .and_then(|bytes| bytes.checked_mul(8))
        .ok_or(too_long)?;
    let padded_bytes = message.len().checked_add(9).ok_or(too_long)?;
    let mut blocks = vec![[0; 64]; padded_bytes.div_ceil(64)];
    for (to, from) in blocks
        .iter_mut()
        .flatten()
        .zip(message.iter().chain(&[0x80]))
    {
        *to = *from;
    }
    for (to, from) in blocks
        .iter_mut()
        .flatten()
        .rev()
        .zip(length_bits.to_be_bytes().iter().rev())
    {
        *to = *from;
    }
    Ok(blocks)
}

/// W_0 to W_15 from the block, and W_16 to W_63 (FIPS 180-4, Section 6.2.2, step 1).
fn schedule(block: &[u8; 64]) -> ([u32; 16], [u32; 48]) {
    let mut first = [0; 16];
    for (word, bytes) in first.iter_mut().zip(block.as_chunks::<4>().0) {
        *word = u32::from_be_bytes(*bytes);
    }
    // W_{t-16} to W_{t-1}.
    let mut window = first;
    let mut expanded = [0; 48];
    for word in &mut expanded {
        let [w16, w15, _, _, _, _, _, _, _, w7, _, _, _, _, w2, _] = window;
        *word = small_sigma1(w2)
            .wrapping_add(w7)
            .wrapping_add(small_sigma0(w15))
            .wrapping_add(w16);
        let [_, rest @ ..] = window;
        window = [*word; 16];
        for (to, from) in window.iter_mut().zip(rest) {
            *to = from;
        }
    }
    (first, expanded)
}

/// Ch (FIPS 180-4, Section 4.1.2, (4.2)).
fn ch(x: u32, y: u32, z: u32) -> u32 {
    (x & y) ^ (!x & z)
}

/// Maj (FIPS 180-4, Section 4.1.2, (4.3)).
fn maj(x: u32, y: u32, z: u32) -> u32 {
    (x & y) ^ (x & z) ^ (y & z)
}

/// Σ0 (FIPS 180-4, Section 4.1.2, (4.4)).
fn big_sigma0(x: u32) -> u32 {
    x.rotate_right(2) ^ x.rotate_right(13) ^ x.rotate_right(22)
}

/// Σ1 (FIPS 180-4, Section 4.1.2, (4.5)).
fn big_sigma1(x: u32) -> u32 {
    x.rotate_right(6) ^ x.rotate_right(11) ^ x.rotate_right(25)
}

/// σ0 (FIPS 180-4, Section 4.1.2, (4.6)).
fn small_sigma0(x: u32) -> u32 {
    x.rotate_right(7) ^ x.rotate_right(18) ^ (x >> 3)
}

/// σ1 (FIPS 180-4, Section 4.1.2, (4.7)).
fn small_sigma1(x: u32) -> u32 {
    x.rotate_right(17) ^ x.rotate_right(19) ^ (x >> 10)
}
