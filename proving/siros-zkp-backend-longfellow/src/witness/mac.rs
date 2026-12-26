//! The message authentication that links the two circuits (`systems/longfellow-nym_auth-0.7.md`,
//! Section 3; `longfellow-libzk-v1`, "Transcript").
//!
//! The circuits link T = 4 values m_1 … m_4 of 128 bits. The prover draws the MAC keys
//! a_1 … a_4, and the transcript gives the challenge c. Each tag is t_k = a_k + c·m_k in
//! GF(2^128). Both circuits take the m_k and the a_k as private inputs and c and the t_k as public
//! inputs, and both check the tags, so they read the same m.
//!
//! A 128-bit value is a GF(2^128) element whose integer bit i is the coefficient of x^i, 16 bytes
//! little-endian (Section 4, "Encodings").

use core_algebra::SupportsU128Conversions as _;
use runtime_algebra::gf2_128::Gf2_128Field;
use runtime_algebra::AlgebraicField as _;

use super::bits::BitString;
use super::HashInput;

/// T, the number of linked values (Section 3).
pub const LINKED: usize = 4;

/// m_1 … m_4: [e mod 2^128, e >> 128, x mod 2^128, x >> 128], e the SHA-256 of the issuer's
/// `Sig_structure` and x the device key's x-coordinate, each a big-endian integer (Section 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinkedValues([u128; LINKED]);

impl LinkedValues {
    /// The values of e and x, each 32 bytes big-endian.
    #[must_use]
    pub fn new(e: &[u8; 32], x: &[u8; 32]) -> Self {
        let [e_high, e_low] = halves(e);
        let [x_high, x_low] = halves(x);
        Self([e_low, e_high, x_low, x_high].map(u128::from_be_bytes))
    }

    /// m_1 … m_4.
    #[must_use]
    pub fn values(&self) -> &[u128; LINKED] {
        &self.0
    }

    /// m_1 … m_4 as inputs of the hash circuit.
    #[must_use]
    pub fn hash_inputs(&self, field: &Gf2_128Field) -> [HashInput; LINKED] {
        self.0.map(|m| field.u128_to_element(m))
    }

    /// Appends the 512 bits of m_1 … m_4, each least significant first: the bits of e, then the
    /// bits of x, as the signature circuit reads them.
    pub fn push_bits(&self, bits: &mut BitString) {
        for m in self.0 {
            bits.push_u128(m);
        }
    }
}

/// The MAC keys a_1 … a_4, drawn by the prover from a CSPRNG (`longfellow-libzk-v1`,
/// "Transcript", step 1).
#[derive(Clone, PartialEq, Eq)]
pub struct MacKeys([u128; LINKED]);

/// Shows nothing: the keys hide m behind the tags.
impl std::fmt::Debug for MacKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MacKeys").finish_non_exhaustive()
    }
}

impl MacKeys {
    /// The keys of 16 random bytes each, little-endian.
    #[must_use]
    pub fn from_le_bytes(keys: [[u8; 16]; LINKED]) -> Self {
        Self(keys.map(u128::from_le_bytes))
    }

    /// a_1 … a_4 as inputs of the hash circuit.
    #[must_use]
    pub fn hash_inputs(&self, field: &Gf2_128Field) -> [HashInput; LINKED] {
        self.0.map(|a| field.u128_to_element(a))
    }

    /// Appends the 512 bits of a_1 … a_4, each least significant first.
    pub fn push_bits(&self, bits: &mut BitString) {
        for a in self.0 {
            bits.push_u128(a);
        }
    }

    /// t_k = a_k + c·m_k in GF(2^128) (Section 3).
    #[must_use]
    pub fn tags(&self, field: &Gf2_128Field, linked: &LinkedValues, c: &Challenge) -> Tags {
        let c = field.u128_to_element(c.0);
        let mut tags = self.0;
        for (tag, m) in tags.iter_mut().zip(linked.0) {
            let product = field.mulf(&c, &field.u128_to_element(m));
            *tag ^= product.to_u128();
        }
        Tags(tags)
    }
}

/// The challenge c: the transcript's 16 bytes after both commitments, little-endian
/// (`longfellow-libzk-v1`, "Transcript", step 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Challenge(u128);

impl Challenge {
    /// The challenge of the transcript's 16 bytes.
    #[must_use]
    pub fn from_le_bytes(bytes: [u8; 16]) -> Self {
        Self(u128::from_le_bytes(bytes))
    }

    /// c as an input of the hash circuit.
    #[must_use]
    pub fn hash_input(&self, field: &Gf2_128Field) -> HashInput {
        field.u128_to_element(self.0)
    }

    /// Appends the 128 bits of c, least significant first.
    pub fn push_bits(&self, bits: &mut BitString) {
        bits.push_u128(self.0);
    }
}

/// The tags t_1 … t_4.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tags([u128; LINKED]);

impl Tags {
    /// The tags as `zk_proof` starts: t_1 ‖ … ‖ t_4, 16 bytes each, little-endian
    /// (`longfellow-libzk-v1`, "Proof format").
    #[must_use]
    pub fn from_le_bytes(bytes: &[u8; 16 * LINKED]) -> Self {
        let mut tags = [0; LINKED];
        for (tag, chunk) in tags.iter_mut().zip(bytes.as_chunks::<16>().0) {
            *tag = u128::from_le_bytes(*chunk);
        }
        Self(tags)
    }

    /// t_1 ‖ … ‖ t_4, 16 bytes each, little-endian.
    #[must_use]
    pub fn to_le_bytes(&self) -> [u8; 16 * LINKED] {
        let mut bytes = [0; 16 * LINKED];
        for (to, from) in bytes
            .iter_mut()
            .zip(self.0.iter().flat_map(|tag| tag.to_le_bytes()))
        {
            *to = from;
        }
        bytes
    }

    /// t_1 … t_4 as inputs of the hash circuit.
    #[must_use]
    pub fn hash_inputs(&self, field: &Gf2_128Field) -> [HashInput; LINKED] {
        self.0.map(|t| field.u128_to_element(t))
    }

    /// Appends the 512 bits of t_1 … t_4, each least significant first.
    pub fn push_bits(&self, bits: &mut BitString) {
        for t in self.0 {
            bits.push_u128(t);
        }
    }
}

/// The first and the last 16 bytes.
fn halves(bytes: &[u8; 32]) -> [[u8; 16]; 2] {
    let mut halves = [[0; 16]; 2];
    for (to, from) in halves.iter_mut().flatten().zip(bytes) {
        *to = *from;
    }
    halves
}
