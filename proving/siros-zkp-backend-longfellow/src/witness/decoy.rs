//! nym_auth 0.7's decoy-digest layout on Longfellow (`systems/longfellow-nym_auth-0.7.md`): the
//! public values of Section 4, the credential of Section 2, the tests of Section 7, step 1, and
//! the input vectors of Section 7, step 2.
//!
//! 1. [`V07Statement::new`] takes the public values from the statement both sides build.
//! 2. [`DecoyCredential::read`] reads the credential in the form of Section 2.
//! 3. [`DecoyWitness::check`] runs the tests and builds every trace.
//! 4. [`DecoyWitness::hash_private`] and [`DecoyWitness::sig_private`] give the private inputs
//!    under the MAC keys.
//! 5. [`V07Statement::hash_public`] and [`V07Statement::sig_public`] give the public inputs
//!    under the challenge and the tags.

mod form;
mod hash_circuit;

pub use form::{DecoyCredential, FormError, FIELD_BYTES, SIG_STRUCTURE_LEN};
pub use hash_circuit::HASH_PRIVATE_INPUTS;

use runtime_algebra::p256::P256Field;
use sha2::{Digest as _, Sha256};

use super::aes128::SboxTrace;
use super::bits::WidthError;
use super::digits::DigitDate;
use super::ecdsa_advice::{AdviceError, Verification};
use super::mac::{LinkedValues, MacKeys};
use super::opening::{verifies, Aes, SBOXES};
use super::plucker::PackError;
use super::sha256::LengthError;
use super::signature_circuit::SignatureWitness;
use super::statement::V07Statement;
use super::{CircuitFields, HashInput, SignatureInput};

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

/// Credential checks shared by the old witness encoder and the v2 compact prover.
pub(crate) struct Checked {
    pub(crate) sboxes: SboxTrace,
    pub(crate) aes: Aes,
    e: [u8; 32],
    valid: Differences,
    age: Differences,
}

pub(crate) fn preflight(
    statement: &V07Statement,
    credential: &DecoyCredential,
    secret_seed: &[u8; 16],
    birth_date: &[u8; 10],
    device_signature: &[u8; 64],
) -> Result<Checked, WitnessError> {
    let e: [u8; 32] = Sha256::digest(credential.sig_structure()).into();
    if !verifies(&statement.issuer_key, &e, credential.issuer_signature()) {
        return Err(WitnessError::IssuerSignature);
    }
    let birth = DigitDate::read(birth_date).ok_or(WitnessError::SeedMismatch)?;
    let mut sboxes = SboxTrace::with_capacity(SBOXES);
    let aes = Aes::run(secret_seed, birth_date, statement.aes_block(), &mut sboxes);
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

    Ok(Checked {
        e,
        sboxes,
        aes,
        valid,
        age,
    })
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
        statement: &V07Statement,
        credential: &DecoyCredential,
        secret_seed: &[u8; 16],
        birth_date: &[u8; 10],
        device_signature: &[u8; 64],
    ) -> Result<Self, WitnessError> {
        let Checked {
            e,
            sboxes,
            aes,
            valid,
            age,
        } = preflight(
            statement,
            credential,
            secret_seed,
            birth_date,
            device_signature,
        )?;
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
