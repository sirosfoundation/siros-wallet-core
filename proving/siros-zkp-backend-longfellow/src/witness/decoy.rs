//! nym_auth 0.7's decoy-digest layout on Longfellow (`systems/longfellow-nym_auth-0.7.md`): the
//! public values of Section 4, the credential of Section 2, the tests of Section 7, step 1, and
//! the input vectors of Section 7, step 2.
//!
//! 1. [`DecoyStatement::new`] takes the public values from the statement both sides build.
//! 2. [`DecoyCredential::read`] reads the credential in the form of Section 2.
//! 3. [`DecoyWitness::check`] runs the tests and builds every trace.
//! 4. [`DecoyWitness::hash_private`] and [`DecoyWitness::sig_private`] give the private inputs
//!    under the MAC keys.
//! 5. [`DecoyStatement::hash_public`] and [`DecoyStatement::sig_public`] give the public inputs
//!    under the challenge and the tags.

mod form;
mod hash_circuit;

pub use form::{DecoyCredential, FormError, FIELD_BYTES, SIG_STRUCTURE_LEN};
pub use hash_circuit::{HASH_PRIVATE_INPUTS, HASH_PUBLIC_INPUTS};

use p256::ecdsa::signature::hazmat::PrehashVerifier as _;
use p256::ecdsa::{Signature, VerifyingKey};
use p256::PublicKey;
use runtime_algebra::p256::P256Field;
use sha2::{Digest as _, Sha256};
use siros_zkp_catalogues::catalogue::Config;
use siros_zkp_catalogues::date::{Date, DateTime};
use siros_zkp_catalogues::prover::Statement;
use siros_zkp_catalogues::system::NymAuthSystem;
use siros_zkp_catalogues::verifier_id::{aes_block, ProverInput};

use super::aes128::{RoundKeys, SboxTrace};
use super::bits::WidthError;
use super::digits::{DigitDate, DigitTime};
use super::ecdsa_advice::{AdviceError, Verification};
use super::mac::{Challenge, LinkedValues, MacKeys, Tags};
use super::plucker::PackError;
use super::sha256::LengthError;
use super::signature_circuit::{KeyAtInfinity, SignatureStatement, SignatureWitness};
use super::{CircuitFields, HashInput, SignatureInput};

/// Why the statement has no public values of Section 4.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum StatementError {
    /// T, E or C lies outside the years 0000 to 9999.
    #[error("a date lies outside the years 0000 to 9999")]
    Date,
    /// The issuer key is no P-256 point.
    #[error("the issuer key is no P-256 point")]
    IssuerKey,
    /// e2 has another length than SHA-256's.
    #[error("e2 is no SHA-256 digest")]
    ChallengeDigest,
}

/// The public values of Section 4, as both sides compute them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecoyStatement {
    time: DigitTime,
    earliest: DigitDate,
    cutoff: DigitDate,
    aes_block: [u8; 32],
    issuer_key: PublicKey,
    e2: [u8; 32],
    signature: SignatureStatement,
}

impl DecoyStatement {
    /// The values of `statement`:
    ///
    /// - T, the digits of `proof_time`;
    /// - E and C, with 0 and 99,999,999 for a missing bound;
    /// - H = SHA-256(`"nym_auth/v1/aes-128/known-offender-matching-ssc"` ‖ 32 zero bytes ‖
    ///   `verifier_input`), the one configuration of Section 2 (nym_auth, PRF `aes-128`);
    /// - the issuer key Q of `issuer_key_set[0]` (Section 6);
    /// - e2 (Section 5).
    ///
    /// # Errors
    ///
    /// [`StatementError`]: the first value outside its form.
    pub fn new(statement: &Statement<NymAuthSystem>) -> Result<Self, StatementError> {
        let bound = |date: Option<Date>, widest: DigitDate| {
            date.map_or(Some(widest), digit_date)
                .ok_or(StatementError::Date)
        };
        let issuer_key = PublicKey::from_sec1_bytes(&statement.issuer.key().sec1())
            .map_err(|_| StatementError::IssuerKey)?;
        let e2: [u8; 32] = statement
            .challenge_digest
            .as_bytes()
            .try_into()
            .map_err(|_| StatementError::ChallengeDigest)?;
        Ok(Self {
            time: digit_time(statement.proof_time).ok_or(StatementError::Date)?,
            earliest: bound(statement.earliest, DigitDate::EARLIEST)?,
            cutoff: bound(statement.cutoff, DigitDate::LATEST)?,
            aes_block: aes_block(
                &Config::KnownOffenderMatchingSsc,
                &ProverInput::ZEROS,
                &statement.verifier_input,
            ),
            signature: SignatureStatement::new(&issuer_key, &e2)
                .map_err(|KeyAtInfinity| StatementError::IssuerKey)?,
            issuer_key,
            e2,
        })
    }

    /// H, the two blocks the pseudonym encrypts.
    #[must_use]
    pub fn aes_block(&self) -> &[u8; 32] {
        &self.aes_block
    }

    /// e2, which also seeds the transcript (Section 3).
    #[must_use]
    pub fn e2(&self) -> &[u8; 32] {
        &self.e2
    }

    /// The signature circuit's public inputs (Section 4).
    ///
    /// # Errors
    ///
    /// [`AdviceError::Field`] when the field refuses a coordinate of Q.
    pub fn sig_public(
        &self,
        field: &P256Field,
        c: &Challenge,
        tags: &Tags,
    ) -> Result<Vec<SignatureInput>, AdviceError> {
        self.signature.public_inputs(field, c, tags)
    }
}

/// T as the digits of a date-time.
fn digit_time(time: DateTime) -> Option<DigitTime> {
    let second_of_day = time.unix().rem_euclid(86_400);
    let part = |value: i64| u8::try_from(value).ok();
    DigitTime::of(
        digit_date(time.date())?,
        part(second_of_day / 3_600)?,
        part(second_of_day / 60 % 60)?,
        part(second_of_day % 60)?,
    )
}

/// A bound as the digits of a date.
fn digit_date(date: Date) -> Option<DigitDate> {
    DigitDate::of(u16::try_from(date.year()).ok()?, date.month(), date.day())
}

/// Why the prover has no witness: a test of Section 7, step 1, fails with its code of
/// Section 9, or the circuit cannot take a value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum WitnessError {
    /// `issuer_signature`: `issuerAuth` fails under the issuer key.
    #[error("issuer_signature")]
    IssuerSignature,
    /// `seed_mismatch`: `birth_date` is no `YYYY-MM-DD`, or the opening fails on `bsc`.
    #[error("seed_mismatch")]
    SeedMismatch,
    /// `validity`: T lies outside [`validFrom`, `validUntil`].
    #[error("validity")]
    Validity,
    /// `age_out_of_range`: the birth date lies outside [E, C].
    #[error("age_out_of_range")]
    AgeOutOfRange,
    /// `device_binding`: the device signature fails under the MSO's device key.
    #[error("device_binding")]
    DeviceBinding,
    /// An ECDSA verification has no advice the circuit takes.
    #[error("no ECDSA advice")]
    Advice(#[source] AdviceError),
    /// A difference needs more bits than the circuit gives it.
    #[error("a difference does not fit")]
    Width(#[source] WidthError),
    /// The trace's bits do not pack.
    #[error("the trace does not pack")]
    Pack(#[source] PackError),
    /// The `Sig_structure` does not pad.
    #[error("the Sig_structure does not pad")]
    Padding(#[source] LengthError),
    /// The compressions from the circuit's prefix state miss the SHA-256 of the `Sig_structure`.
    #[error("the compressions miss e")]
    Digest,
}

/// The prover's witness: the tests of Section 7, step 1, passed, and every trace built.
pub struct DecoyWitness {
    committed: Vec<HashInput>,
    pseudonym: [u8; 32],
    signature: SignatureWitness,
}

/// Shows nothing: the witness holds the opening.
impl std::fmt::Debug for DecoyWitness {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DecoyWitness").finish_non_exhaustive()
    }
}

impl DecoyWitness {
    /// Runs the tests of Section 7, step 1, in its order, on `credential`, the opening of `bsc`
    /// (`secret_seed` and `birth_date`) and the device signature r ‖ s. The credential's form
    /// is [`DecoyCredential::read`]'s. Then builds the traces of both circuits.
    ///
    /// # Errors
    ///
    /// [`WitnessError`]: the first test that fails, or the first value the circuit cannot
    /// take.
    pub fn check(
        fields: &CircuitFields,
        statement: &DecoyStatement,
        credential: &DecoyCredential,
        secret_seed: &[u8; 16],
        birth_date: &[u8; 10],
        device_signature: &[u8; 64],
    ) -> Result<Self, WitnessError> {
        let e: [u8; 32] = Sha256::digest(credential.sig_structure()).into();
        if !verifies(&statement.issuer_key, &e, credential.issuer_signature()) {
            return Err(WitnessError::IssuerSignature);
        }
        let birth = DigitDate::read(birth_date).ok_or(WitnessError::SeedMismatch)?;
        let mut sboxes = SboxTrace::with_capacity(680);
        let aes = Aes::run(secret_seed, birth_date, &statement.aes_block, &mut sboxes);
        if aes.bsc != *credential.bsc() {
            return Err(WitnessError::SeedMismatch);
        }
        let valid = Differences::of(
            statement.time.value(),
            credential.valid_from().value(),
            credential.valid_until().value(),
        )
        .ok_or(WitnessError::Validity)?;
        let age = Differences::of(
            birth.value(),
            statement.earliest.value(),
            statement.cutoff.value(),
        )
        .ok_or(WitnessError::AgeOutOfRange)?;
        if !verifies(credential.device_key(), &statement.e2, device_signature) {
            return Err(WitnessError::DeviceBinding);
        }

        let signature = SignatureWitness::new(
            fields,
            &Verification {
                digest: &e,
                key: &statement.issuer_key,
                signature: credential.issuer_signature(),
            },
            &Verification {
                digest: &statement.e2,
                key: credential.device_key(),
                signature: device_signature,
            },
        )
        .map_err(WitnessError::Advice)?;
        let committed = hash_circuit::committed_inputs(
            fields.gf2(),
            &hash_circuit::Committed {
                secret_seed,
                birth_date,
                credential,
                valid,
                age,
                e: &e,
                sboxes: &sboxes,
                linked: signature.linked(),
            },
        )?;
        Ok(Self {
            committed,
            pseudonym: aes.pseudonym,
            signature,
        })
    }

    /// The pseudonym AES-128-Enc(`secret_seed`, H[0..16]) ‖ AES-128-Enc(`secret_seed`, H[16..32])
    /// (Section 4).
    #[must_use]
    pub fn pseudonym(&self) -> &[u8; 32] {
        &self.pseudonym
    }

    /// m_1 … m_4: e and the device key's x (Section 3).
    #[must_use]
    pub fn linked(&self) -> &LinkedValues {
        self.signature.linked()
    }

    /// The signature circuit's private inputs (Section 7, step 2).
    #[must_use]
    pub fn sig_private(&self, field: &P256Field, keys: &MacKeys) -> Vec<SignatureInput> {
        self.signature.private_inputs(field, keys)
    }
}

/// Whether `signature` (r ‖ s) verifies under `key` on the SHA-256 output `digest` (FIPS 186-5,
/// Section 6.4.2).
fn verifies(key: &PublicKey, digest: &[u8; 32], signature: &[u8; 64]) -> bool {
    Signature::from_slice(signature).is_ok_and(|signature| {
        VerifyingKey::from(key)
            .verify_prehash(digest, &signature)
            .is_ok()
    })
}

/// A value's distances to both ends of a range: the circuit tests the range by taking each
/// distance in its bits (Section 7, step 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Differences {
    above_lower: u64,
    below_upper: u64,
}

impl Differences {
    /// `value` − `lower` and `upper` − `value`, when `lower` ≤ `value` ≤ `upper`.
    fn of(value: u64, lower: u64, upper: u64) -> Option<Self> {
        Some(Self {
            above_lower: value.checked_sub(lower)?,
            below_upper: upper.checked_sub(value)?,
        })
    }
}

/// The four encryptions of the hash circuit under one key schedule (Section 4).
struct Aes {
    bsc: [u8; 32],
    pseudonym: [u8; 32],
}

impl Aes {
    /// The key schedule of `secret_seed`, then the two blocks of `bsc` and the two blocks of
    /// the pseudonym, in that order (nym_auth, Attributes and PRF `aes-128`).
    fn run(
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

/// `"nym/b"` ‖ 0x01 ‖ `birth_date` and `"nym/b"` ‖ 0x02 ‖ 0x00×10 (nym_auth, Attributes).
fn bsc_plaintexts(birth_date: &[u8; 10]) -> [[u8; 16]; 2] {
    let mut first = *b"nym/b\x01\0\0\0\0\0\0\0\0\0\0";
    for (to, from) in first.iter_mut().skip(6).zip(birth_date) {
        *to = *from;
    }
    [first, *b"nym/b\x02\0\0\0\0\0\0\0\0\0\0"]
}

fn halves(bytes: &[u8; 32]) -> [[u8; 16]; 2] {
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
