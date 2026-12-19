//! The opening of `bsc` and, when requested, the pseudonym under one AES-128 key schedule
//! (nym_auth, Attributes and PRF `aes-128`), and the ECDSA checks of the
//! prover's tests (Section 7, step 1).

use p256::ecdsa::signature::hazmat::PrehashVerifier as _;
use p256::ecdsa::{Signature, VerifyingKey};
use p256::PublicKey;

use super::aes128::{RoundKeys, SboxTrace};

/// The S-boxes of the four encryptions and the key schedule: 40 + 4 × 160.
pub const SBOXES: usize = 680;

/// Just the two opening blocks under one key schedule. No verifier input or
/// pseudonym encryptions are needed by either age-only circuit.
#[cfg(feature = "v2")]
pub(crate) fn opening_trace(
    seed: &[u8; 16],
    birth: &[u8; 10],
    bsc: &[u8; 32],
) -> Option<SboxTrace> {
    let mut trace = SboxTrace::with_capacity(40 + 2 * 160);
    let keys = RoundKeys::expand(seed, &mut trace);
    let opened = bsc_plaintexts(birth).map(|block| keys.encrypt(&block, &mut trace));
    (join(opened) == *bsc).then_some(trace)
}

/// The four encryptions of the hash circuit under one key schedule (Section 4).
pub struct Aes {
    /// `bsc`.
    pub bsc: [u8; 32],
    /// The pseudonym.
    pub pseudonym: [u8; 32],
}

impl Aes {
    /// The key schedule of `secret_seed`, then the two blocks of `bsc` and the two blocks of
    /// the pseudonym, in that order (nym_auth, Attributes and PRF `aes-128`).
    #[must_use]
    pub fn run(
        secret_seed: &[u8; 16],
        birth_date: &[u8; 10],
        aes_block: &[u8; 32],
        trace: &mut SboxTrace,
    ) -> Self {
        let keys = RoundKeys::expand(secret_seed, trace);
        let [first, second] = bsc_plaintexts(birth_date);
        let [low, high] = halves(aes_block);
        let mut encrypt = |block: &[u8; 16]| keys.encrypt(block, trace);
        let bsc = [encrypt(&first), encrypt(&second)];
        let pseudonym = [encrypt(&low), encrypt(&high)];
        Self {
            bsc: join(bsc),
            pseudonym: join(pseudonym),
        }
    }
}

/// Shows nothing: `bsc` and the pseudonym follow from the seed.
impl std::fmt::Debug for Aes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Aes").finish_non_exhaustive()
    }
}

/// `"nym/b"` ‖ 0x01 ‖ `birth_date` and `"nym/b"` ‖ 0x02 ‖ 0x00×10 (nym_auth, Attributes).
fn bsc_plaintexts(birth_date: &[u8; 10]) -> [[u8; 16]; 2] {
    let mut first = *b"nym/b\x01\0\0\0\0\0\0\0\0\0\0";
    for (to, from) in first.iter_mut().skip(6).zip(birth_date) {
        *to = *from;
    }
    [first, *b"nym/b\x02\0\0\0\0\0\0\0\0\0\0"]
}

/// The first and the last 16 bytes.
#[must_use]
pub fn halves(bytes: &[u8; 32]) -> [[u8; 16]; 2] {
    let mut halves = [[0; 16]; 2];
    for (to, from) in halves.iter_mut().flatten().zip(bytes) {
        *to = *from;
    }
    halves
}

fn join(halves: [[u8; 16]; 2]) -> [u8; 32] {
    let mut bytes = [0; 32];
    for (to, from) in bytes.iter_mut().zip(halves.iter().flatten()) {
        *to = *from;
    }
    bytes
}

/// Whether `signature` (r ‖ s) verifies under `key` on the SHA-256 output `digest` (FIPS 186-5,
/// Section 6.4.2).
#[must_use]
pub fn verifies(key: &PublicKey, digest: &[u8; 32], signature: &[u8; 64]) -> bool {
    Signature::from_slice(signature).is_ok_and(|signature| {
        VerifyingKey::from(key)
            .verify_prehash(digest, &signature)
            .is_ok()
    })
}
