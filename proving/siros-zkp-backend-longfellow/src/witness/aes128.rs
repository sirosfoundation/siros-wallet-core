//! AES-128 (FIPS 197), with the trace a hash circuit checks: the inverse of each S-box input in
//! GF(2^8), in the order the S-boxes run.
//!
//! The S-box is the affine map of the inverse (FIPS 197, Section 5.1.1). Given the inverse v of
//! an S-box input u, the circuit checks that v inverts u, and the S-box becomes linear over
//! GF(2). The key is the holder's secret seed. So the code computes the inverse as u^254, with no
//! branch and no table lookup on a secret.

/// The S-box inputs' inverses, in the order the S-boxes run.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct SboxTrace(Vec<u8>);

impl SboxTrace {
    /// An empty trace with room for `sboxes` inverses.
    #[must_use]
    pub fn with_capacity(sboxes: usize) -> Self {
        Self(Vec::with_capacity(sboxes))
    }

    /// The inverses, one byte each.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// The S-box of `input`, its inverse appended.
    fn sbox(&mut self, input: u8) -> u8 {
        let inverse = gf256_inverse(input);
        self.0.push(inverse);
        affine_transform(inverse)
    }
}

/// Shows the length only: the trace determines the key.
impl std::fmt::Debug for SboxTrace {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("SboxTrace").field(&self.0.len()).finish()
    }
}

/// Rcon's first bytes for the ten derived round keys (FIPS 197, Section 5.2): x^(i-1) in GF(2^8).
const RCON: [u8; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];

/// The round keys of an AES-128 key.
#[derive(Clone, PartialEq, Eq)]
pub struct RoundKeys {
    initial: [u8; 16],
    rounds: [[u8; 16]; 10],
}

/// Shows nothing: the round keys determine the key.
impl std::fmt::Debug for RoundKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RoundKeys").finish_non_exhaustive()
    }
}

impl RoundKeys {
    /// KeyExpansion (FIPS 197, Section 5.2). Each round key's first word passes
    /// SubWord(RotWord(w[i − 1])), so `trace` receives the inverses of bytes 1, 2, 3 and 0 of
    /// w[i − 1], for i = 4, 8, …, 40: 40 S-boxes.
    #[must_use]
    pub fn expand(key: &[u8; 16], trace: &mut SboxTrace) -> Self {
        let mut rounds = [*key; 10];
        let mut previous = *key;
        for (round, rcon) in rounds.iter_mut().zip(RCON) {
            previous = next_round_key(&previous, rcon, trace);
            *round = previous;
        }
        Self {
            initial: *key,
            rounds,
        }
    }

    /// Cipher (FIPS 197, Section 5.1) of one block. Rounds 1 to 10 each pass the 16 state bytes
    /// through SubBytes in byte order, so `trace` receives 160 inverses.
    #[must_use]
    pub fn encrypt(&self, block: &[u8; 16], trace: &mut SboxTrace) -> [u8; 16] {
        let [middle @ .., last] = &self.rounds;
        let mut state = xor(block, &self.initial);
        for key in middle {
            state = xor(&mix_columns(shift_rows(state.map(|b| trace.sbox(b)))), key);
        }
        xor(&shift_rows(state.map(|b| trace.sbox(b))), last)
    }
}

/// The round key after `previous` (FIPS 197, Section 5.2): w[i] = w[i − 4] ⊕ temp, with temp the
/// last word, or SubWord(RotWord(last word)) ⊕ Rcon for the first word.
fn next_round_key(previous: &[u8; 16], rcon: u8, trace: &mut SboxTrace) -> [u8; 16] {
    let [w0, w1, w2, w3] = words(previous);
    let [b0, b1, b2, b3] = w3;
    let [t0, t1, t2, t3] = [b1, b2, b3, b0].map(|b| trace.sbox(b));
    let n0 = xor(&w0, &[t0 ^ rcon, t1, t2, t3]);
    let n1 = xor(&w1, &n0);
    let n2 = xor(&w2, &n1);
    let n3 = xor(&w3, &n2);
    join([n0, n1, n2, n3])
}

/// The four words of a block: the state's columns (FIPS 197, Section 3.5).
fn words(block: &[u8; 16]) -> [[u8; 4]; 4] {
    let [a, b, c, d, e, f, g, h, i, j, k, l, m, n, o, p] = *block;
    [[a, b, c, d], [e, f, g, h], [i, j, k, l], [m, n, o, p]]
}

/// The block of four words.
fn join(columns: [[u8; 4]; 4]) -> [u8; 16] {
    let [[a, b, c, d], [e, f, g, h], [i, j, k, l], [m, n, o, p]] = columns;
    [a, b, c, d, e, f, g, h, i, j, k, l, m, n, o, p]
}

fn xor<const N: usize>(a: &[u8; N], b: &[u8; N]) -> [u8; N] {
    let mut out = *a;
    for (to, from) in out.iter_mut().zip(b) {
        *to ^= from;
    }
    out
}

/// ShiftRows (FIPS 197, Section 5.1.2): s'[r, c] = s[r, (c + r) mod 4], byte r + 4c of the block
/// holding s[r, c].
fn shift_rows(state: [u8; 16]) -> [u8; 16] {
    let [s00, s10, s20, s30, s01, s11, s21, s31, s02, s12, s22, s32, s03, s13, s23, s33] = state;
    [
        s00, s11, s22, s33, s01, s12, s23, s30, s02, s13, s20, s31, s03, s10, s21, s32,
    ]
}

/// MixColumns (FIPS 197, Section 5.1.3): each column times {03}x³ + {01}x² + {01}x + {02}.
fn mix_columns(state: [u8; 16]) -> [u8; 16] {
    join(words(&state).map(|[s0, s1, s2, s3]| {
        [
            double(s0) ^ triple(s1) ^ s2 ^ s3,
            s0 ^ double(s1) ^ triple(s2) ^ s3,
            s0 ^ s1 ^ double(s2) ^ triple(s3),
            triple(s0) ^ s1 ^ s2 ^ double(s3),
        ]
    }))
}

/// {02}·b, xtime (FIPS 197, Section 4.2.1): a shift, then the reduction by
/// x^8 + x^4 + x^3 + x + 1 when the top bit was set. The product by the top bit replaces a
/// branch.
fn double(b: u8) -> u8 {
    (b << 1) ^ ((b >> 7) * 0x1b)
}

/// {03}·b = {02}·b ⊕ b.
fn triple(b: u8) -> u8 {
    double(b) ^ b
}

/// a·b in GF(2^8) (FIPS 197, Section 4.2), with no branch on either operand.
fn gf256_mul(a: u8, b: u8) -> u8 {
    let mut product = 0;
    let mut multiple = a;
    for k in 0..8 {
        product ^= multiple * (b >> k & 1);
        multiple = double(multiple);
    }
    product
}

/// u^254 in GF(2^8): the inverse of u, and 0 for 0 (FIPS 197, Section 5.1.1). The exponent's
/// bits 11111110 give six steps of squaring and multiplying by u, then one squaring.
fn gf256_inverse(u: u8) -> u8 {
    let mut power = u;
    for _ in 0..6 {
        power = gf256_mul(gf256_mul(power, power), u);
    }
    gf256_mul(power, power)
}

/// The S-box's affine map of the inverse b (FIPS 197, Section 5.1.1, (5.1)):
/// b'_i = b_i ⊕ b_(i+4) ⊕ b_(i+5) ⊕ b_(i+6) ⊕ b_(i+7) ⊕ c_i, indices mod 8 and c = {63}.
fn affine_transform(b: u8) -> u8 {
    b ^ b.rotate_right(4) ^ b.rotate_right(5) ^ b.rotate_right(6) ^ b.rotate_right(7) ^ 0x63
}
