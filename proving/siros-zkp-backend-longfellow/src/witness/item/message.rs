//! A message the hash circuit hashes, in its buffer (`systems/longfellow-nym_auth-0.7-item.md`,
//! Section 7.1, "Buffers", and groups H2 to H4 and H10).

use sha2::{Digest as _, Sha256};

use crate::witness::bits::BitString;
use crate::witness::sha256::{compress_blocks, ChainingValue, Compression};

/// A message too long for its cap: L + 9 > 64·B (Section 7.1, "Buffers").
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("a message of {len} bytes does not pad within {blocks} blocks")]
pub struct TooLong {
    /// L.
    pub len: usize,
    /// B.
    pub blocks: usize,
}

/// A message M of L bytes in its buffer 𝔅(M) of 64·B bytes:
///
/// 1. M;
/// 2. the byte 80;
/// 3. zero bytes up to the last 8 bytes of block f = ⌊(L + 8) / 64⌋;
/// 4. 8·L as a 64-bit big-endian integer, which ends block f;
/// 5. zero bytes up to 64·B bytes.
///
/// Items 1 to 4 are the padded message of FIPS 180-4, Section 5.1.1.
#[derive(Clone, PartialEq, Eq)]
pub struct Message {
    buffer: Vec<u8>,
    len: usize,
    blocks: usize,
}

/// Shows the cap alone: the length and the bytes are private inputs.
impl std::fmt::Debug for Message {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Message")
            .field("blocks", &self.blocks)
            .finish_non_exhaustive()
    }
}

impl Message {
    /// `message` in its buffer of `blocks` blocks.
    ///
    /// # Errors
    ///
    /// [`TooLong`] when L + 9 > 64·`blocks`.
    pub fn new(message: &[u8], blocks: usize) -> Result<Self, TooLong> {
        let len = message.len();
        let too_long = TooLong { len, blocks };
        let size = blocks.checked_mul(64).ok_or(too_long)?;
        if len.checked_add(9).is_none_or(|padded| padded > size) {
            return Err(too_long);
        }
        let length_bits = u64::try_from(len)
            .ok()
            .and_then(|len| len.checked_mul(8))
            .ok_or(too_long)?;
        let end_of_f = (len + 8) / 64 * 64 + 64;
        let mut buffer = Vec::with_capacity(size);
        buffer.extend_from_slice(message);
        buffer.push(0x80);
        buffer.resize(end_of_f - 8, 0);
        buffer.extend_from_slice(&length_bits.to_be_bytes());
        buffer.resize(size, 0);
        Ok(Self {
            buffer,
            len,
            blocks,
        })
    }

    /// L.
    #[must_use]
    pub fn len(&self) -> usize {
        self.len
    }

    /// Whether M is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// 𝔅(M), 64·B bytes.
    #[must_use]
    pub fn buffer(&self) -> &[u8] {
        &self.buffer
    }

    /// M.
    #[must_use]
    pub fn message(&self) -> &[u8] {
        self.buffer.get(..self.len).unwrap_or_default()
    }

    /// SHA-256(M).
    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        Sha256::digest(self.message()).into()
    }

    /// The `N` bytes of the buffer at `at`; `None` past its end.
    #[must_use]
    pub fn read<const N: usize>(&self, at: usize) -> Option<[u8; N]> {
        self.buffer
            .get(at..at.checked_add(N)?)
            .and_then(|bytes| bytes.try_into().ok())
    }

    /// The compressions of every block of the buffer in order, the first from the initial hash
    /// value of FIPS 180-4, the zero blocks after block f included (group H10).
    #[must_use]
    pub fn compressions(&self) -> Vec<Compression> {
        compress_blocks(
            ChainingValue::INITIAL,
            self.buffer.as_chunks::<64>().0.iter(),
        )
    }

    /// The chaining value after block f = ⌊(L + 8) / 64⌋ of `compressions`: SHA-256(M).
    #[must_use]
    pub fn digest_of(&self, compressions: &[Compression]) -> Option<[u8; 32]> {
        compressions
            .get((self.len + 8) / 64)
            .map(|compression| compression.after().to_bytes())
    }

    /// Appends the message's group of the hash circuit (groups H2 to H4): the bits of
    /// SHA-256(M), [`length_parts`] of L, and the bits of the buffer.
    pub fn push_group(&self, bits: &mut BitString) {
        bits.push_bytes(&self.digest());
        bits.append(&length_parts(self.len, self.blocks));
        bits.push_bytes(&self.buffer);
    }
}

/// The parts of a length L with a cap of B blocks, with o = L mod 64 and l = ⌊L / 64⌋
/// (groups H2 to H4):
///
/// - the one-hot of o: ε_i = 1 if i = o, for i = 0 … 63;
/// - the suffix of o: γ_i = 1 if i ≥ o, for i = 0 … 63;
/// - the one-hot of l: η_k = 1 if k = l, for k = 0 … B − 1;
/// - the suffix of l: π_k = 1 if k > l, for k = 0 … B.
#[must_use]
pub fn length_parts(len: usize, blocks: usize) -> BitString {
    let (o, l) = (len % 64, len / 64);
    let mut bits = BitString::with_capacity(128 + 2 * blocks + 1);
    for i in 0..64 {
        bits.push_bit(i == o);
    }
    for i in 0..64 {
        bits.push_bit(i >= o);
    }
    for k in 0..blocks {
        bits.push_bit(k == l);
    }
    for k in 0..=blocks {
        bits.push_bit(k > l);
    }
    bits
}
