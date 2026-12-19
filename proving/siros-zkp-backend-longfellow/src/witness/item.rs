//! nym_auth 0.7's item layout on Longfellow (`systems/longfellow-nym_auth-0.7-item.md`): the
//! input vectors of Section 7.1, and the prover's tests of Section 7, step 1.
//!
//! 1. [`V07Statement`] holds the public values of Section 4, which both layouts share.
//! 2. [`ItemParts`] holds what the prover reads: S, I_b and I_p, the positions of Section 4.1,
//!    the opening of `bsc`, the device key's y and both signatures.
//! 3. [`ItemWitness::check`] runs the tests of Section 7, step 1, then builds the witness.
//!    [`ItemWitness::build`] builds it by Section 7.1's formulas alone, for any parts: the
//!    witness of a prover that chooses every value, which the circuits judge.
//! 4. [`ItemWitness::hash_private`] and [`ItemWitness::sig_private`] give the private inputs
//!    under the MAC keys, in Section 7.1's layout.
//!
//! The positions stay private (Section 4.1). They enter the hash circuit's private inputs
//! alone, and no `Debug` output of this module shows them.

mod hints;
mod message;

pub use hints::{count_hints, HintError, COUNTED, ELEMENT_IDENTIFIER, STARTS};
pub use message::{length_parts, Message, TooLong};

use std::ops::Range;

use p256::elliptic_curve::sec1::FromEncodedPoint as _;
use p256::{AffinePoint, EncodedPoint, PublicKey};
use runtime_algebra::gf2_128::Gf2_128Field;
use runtime_algebra::p256::P256Field;

use siros_zkp_catalogues::{
    attestation::Opening,
    layout::Attested,
    prover::{ProofJob, ProverFailure},
    rulebook::NymAuthRulebook,
};

use super::aes128::SboxTrace;
use super::bits::{BitString, WidthError};
use super::digits::{DigitDate, DigitTime, DATE_EXCESS, TIME_EXCESS};
use super::ecdsa_advice::{AdviceError, Verification};
use super::mac::{LinkedValues, MacKeys};
use super::opening::{verifies, Aes, SBOXES};
use super::plucker::{pack, PackError};
use super::sha256::TRACE_BITS;
use super::signature_circuit::SignatureWitness;
use super::statement::{V07Statement, HASH_PUBLIC_INPUTS};
use super::{CircuitFields, HashInput, SignatureInput};

/// B_S: the cap of S in SHA-256 blocks (Section 7.1, "Notation").
pub const S_BLOCKS: usize = 128;

/// B_I: the cap of I_b and I_p in SHA-256 blocks.
pub const ITEM_BLOCKS: usize = 3;

/// L_S,max = 64·B_S − 9: 8,183 bytes (Section 2).
pub const SIG_STRUCTURE_MAX: usize = 64 * S_BLOCKS - 9;

/// L_I,max = 64·B_I − 9: 183 bytes (Section 2).
pub const ITEM_MAX: usize = 64 * ITEM_BLOCKS - 9;

/// The hash circuit's private inputs (Section 7.1): slots 267 to 271,315.
pub const HASH_PRIVATE_INPUTS: usize = 271_049;

/// The groups of the hash circuit's private inputs, as ranges of the private input vector
/// (Section 7.1, "Hash circuit: private slots 267 to 271,315"). Slot s is index s − 267.
pub mod group {
    use std::ops::Range;

    use super::HASH_PUBLIC_INPUTS as PUBLIC;

    /// The slots `first` to `last` as indexes of the private input vector.
    const fn slots(first: usize, last: usize) -> Range<usize> {
        first - PUBLIC..last + 1 - PUBLIC
    }

    /// H1, the opening.
    pub const OPENING: Range<usize> = slots(267, 474);
    /// H2, S.
    pub const S: Range<usize> = slots(475, 66_651);
    /// H3, I_b.
    pub const BSC_ITEM: Range<usize> = slots(66_652, 68_578);
    /// H4, I_p.
    pub const PSC_ITEM: Range<usize> = slots(68_579, 70_505);
    /// H5, the bytes read at the positions.
    pub const READS: Range<usize> = slots(70_506, 72_049);
    /// H6, the positions in S.
    pub const S_POSITIONS: Range<usize> = slots(72_050, 72_124);
    /// H7, the validity differences.
    pub const VALIDITY: Range<usize> = slots(72_125, 72_218);
    /// H8, the positions in I_b and I_p.
    pub const ITEM_POSITIONS: Range<usize> = slots(72_219, 72_245);
    /// H9, the age differences.
    pub const AGE: Range<usize> = slots(72_246, 72_299);
    /// H10, the SHA-256 traces.
    pub const TRACES: Range<usize> = slots(72_300, 269_547);
    /// H11, the AES trace.
    pub const AES: Range<usize> = slots(269_548, 270_955);
    /// H12, m_1 … m_4.
    pub const LINKED: Range<usize> = slots(270_956, 270_959);
    /// H13, a_1 … a_4.
    pub const MAC_KEYS: Range<usize> = slots(270_960, 270_963);
    /// H14, the hints of check 4.
    pub const HINTS: Range<usize> = slots(270_964, 271_315);
}

/// Inside a message's group (H2 to H4): the one-hots and suffixes of o and l, after the 256
/// digest bits.
#[must_use]
pub fn length_parts_range(blocks: usize) -> Range<usize> {
    256..256 + 128 + 2 * blocks + 1
}

/// The bits of a position in S, which the circuit takes (group H6): 2^15 > 64·B_S.
const S_POSITION_BITS: u32 = 15;

/// The bits of a position in I_b or I_p (group H8): 2^9 > 64·B_I.
const ITEM_POSITION_BITS: u32 = 9;

/// The bits of a validity difference (group H7): 10^14 < 2^47.
const VALIDITY_BITS: u32 = 47;

/// The bits of an age difference (group H9): 10^8 < 2^27.
const AGE_BITS: u32 = 27;

/// The bytes before p_f that check 8 reads: `69 'validFrom' C0 74`.
const VALID_FROM_LABEL: usize = 12;

/// The bytes before p_u that check 9 reads: `6A 'validUntil' C0 74`.
const VALID_UNTIL_LABEL: usize = 13;

/// The bytes before p_ib and p_ip that checks 5 and 7 read: `'elementIdentifier' 63`.
const IDENTIFIER_LABEL: usize = 18;

/// The bytes after the 680 inverses: the AES trace holds 704 bytes, and the last 24 are zero
/// (group H11).
const AES_TRACE_TAIL: [u8; 24] = [0; 24];

/// The character offsets of a date-time's 14 digits in `YYYY-MM-DDThh:mm:ssZ` (group H7).
const TIME_DIGITS: [usize; 14] = [0, 1, 2, 3, 5, 6, 8, 9, 11, 12, 14, 15, 17, 18];

/// The character offsets of a date's 8 digits in `YYYY-MM-DD` (group H9).
const DATE_DIGITS: [usize; 8] = [0, 1, 2, 3, 5, 6, 8, 9];

/// The positions of Section 4.1: offsets into the buffers of S, I_b and I_p.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Positions {
    /// p_db: the digest of I_b, 32 bytes, in S.
    pub bsc_digest: usize,
    /// p_dp: the digest of I_p, 32 bytes, in S.
    pub psc_digest: usize,
    /// p_x: the device key's x, 32 bytes, in S.
    pub device_key_x: usize,
    /// p_f: the 20 characters of `validFrom`, in S.
    pub valid_from: usize,
    /// p_u: the 20 characters of `validUntil`, in S.
    pub valid_until: usize,
    /// p_ib: `'bsc'`, the identifier of I_b, in I_b.
    pub bsc_identifier: usize,
    /// p_vb: the 32 bytes of `bsc`, in I_b.
    pub bsc_value: usize,
    /// p_ip: `'psc'`, the identifier of I_p, in I_p.
    pub psc_identifier: usize,
}

/// Shows nothing: the positions stay private (Section 4.1).
impl std::fmt::Debug for Positions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Positions").finish_non_exhaustive()
    }
}

/// What the prover reads: the credential's bytes, the positions, the opening, the device key's
/// y and both signatures (Section 7).
#[derive(Clone, Copy)]
pub struct ItemParts<'a> {
    /// S, the issuer's `Sig_structure`.
    pub sig_structure: &'a [u8],
    /// I_b, the `IssuerSignedItemBytes` of `bsc`.
    pub bsc_item: &'a [u8],
    /// I_p, the `IssuerSignedItemBytes` of `psc`.
    pub psc_item: &'a [u8],
    /// The positions of Section 4.1.
    pub positions: Positions,
    /// `secret_seed`.
    pub secret_seed: &'a [u8; 16],
    /// `birth_date`, 10 bytes.
    pub birth_date: &'a [u8; 10],
    /// y, the device key's y-coordinate, 32 bytes big-endian.
    pub device_y: &'a [u8; 32],
    /// The issuer's signature r ‖ s on e.
    pub issuer_signature: &'a [u8; 64],
    /// The device signature r ‖ s on e2.
    pub device_signature: &'a [u8; 64],
}

impl<'a> ItemParts<'a> {
    /// The two-item pseudonym relation requires both bsc and psc in every
    /// backend (nym_auth 0.7 item layout, Section 2).
    pub(crate) fn of_job(job: &'a ProofJob<NymAuthRulebook>) -> Result<Self, ProverFailure> {
        let (Attested::Item(item), Opening::Bsc(birth_date)) = (job.attestation(), job.opening())
        else {
            return Err(ProverFailure::CredentialForm);
        };
        let issuer_signature = item
            .issuer_signature()
            .as_bytes()
            .try_into()
            .map_err(|_| ProverFailure::Failed)?;
        let device_signature = job
            .device_signature()
            .as_bytes()
            .try_into()
            .map_err(|_| ProverFailure::Failed)?;
        let device_y = item
            .device_key()
            .as_ec()
            .and_then(|key| <&[u8; 32]>::try_from(key.y()).ok())
            .ok_or(ProverFailure::CredentialForm)?;
        let recorded = item.positions();
        Ok(Self {
            sig_structure: item.sig_structure(),
            bsc_item: item.bsc_item(),
            psc_item: item.psc_item().ok_or(ProverFailure::CredentialForm)?,
            positions: Positions {
                bsc_digest: recorded.bsc_digest(),
                psc_digest: recorded.psc_digest().ok_or(ProverFailure::CredentialForm)?,
                device_key_x: recorded.device_key_x(),
                valid_from: recorded.valid_from(),
                valid_until: recorded.valid_until(),
                bsc_identifier: recorded.bsc_identifier(),
                bsc_value: recorded.bsc_value(),
                psc_identifier: recorded
                    .psc_identifier()
                    .ok_or(ProverFailure::CredentialForm)?,
            },
            secret_seed: job.secret_seed(),
            birth_date: birth_date.as_bytes(),
            device_y,
            issuer_signature,
            device_signature,
        })
    }
}

/// Shows nothing: the parts hold the opening and the positions.
impl std::fmt::Debug for ItemParts<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ItemParts").finish_non_exhaustive()
    }
}

/// A read of the circuit, by its position.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Read {
    /// 32 bytes at p_db of S.
    BscDigest,
    /// 32 bytes at p_dp of S.
    PscDigest,
    /// 32 bytes at p_x of S.
    DeviceKeyX,
    /// The label and the 20 characters at p_f − 12 of S.
    ValidFrom,
    /// The label and the 20 characters at p_u − 13 of S.
    ValidUntil,
    /// The label and `'bsc'` at p_ib − 18 of I_b.
    BscIdentifier,
    /// 32 bytes at p_vb of I_b.
    BscValue,
    /// The label and `'psc'` at p_ip − 18 of I_p.
    PscIdentifier,
}

/// Why the parts give no witness of Section 7.1's layout.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum BuildError {
    /// S, I_b or I_p does not pad within its cap.
    #[error("a message does not pad within its cap")]
    Length(#[source] TooLong),
    /// A read starts before its buffer, ends after it, or its position needs more bits than
    /// the circuit gives.
    #[error("the read {0:?} leaves its buffer")]
    Position(Read),
    /// x at p_x and y form no P-256 point.
    #[error("the device key is no P-256 point")]
    DeviceKey,
    /// An ECDSA verification has no advice.
    #[error("no ECDSA advice")]
    Advice(#[source] AdviceError),
    /// A value does not fit its bits.
    #[error("a value does not fit its bits")]
    Width(#[source] WidthError),
    /// A date or a date-time read holds no character at an offset of its digits (groups H7 and
    /// H9).
    #[error("a date read holds no character at an offset of its digits")]
    Digits,
    /// The hints of check 4 cannot be written (group H14).
    #[error("the hints of check 4")]
    Hints(#[source] HintError),
    /// The trace's bits do not pack.
    #[error("the trace does not pack")]
    Pack(#[source] PackError),
    /// The compressions of a buffer miss its message's SHA-256.
    #[error("the compressions miss the digest")]
    Digest,
}

/// Why the prover has no witness: a test of Section 7, step 1, fails with its code of
/// Section 9, or the parts give no witness.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum WitnessError {
    /// `credential_form`: the credential lies outside the form of Section 2.
    #[error("credential_form")]
    CredentialForm,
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
    /// The parts give no witness.
    #[error("no witness")]
    Build(#[source] BuildError),
}

/// The prover's witness of Section 7.1.
pub struct ItemWitness {
    /// H1 to H11.
    committed: Vec<HashInput>,
    /// H14.
    hints: Vec<HashInput>,
    pseudonym: [u8; 32],
    signature: SignatureWitness,
}

/// Shows nothing: the witness holds the opening and the positions.
impl std::fmt::Debug for ItemWitness {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ItemWitness").finish_non_exhaustive()
    }
}

impl ItemWitness {
    /// Runs the tests of Section 7, step 1, in their order on `parts`, then builds the witness
    /// ([`Self::build`]). The form of Section 2 is the caller's reader's, and the caps of S, I_b
    /// and I_p this function's.
    ///
    /// # Errors
    ///
    /// [`WitnessError`]: the first test that fails, or why the parts give no witness.
    pub fn check(
        fields: &CircuitFields,
        statement: &V07Statement,
        parts: &ItemParts<'_>,
    ) -> Result<Self, WitnessError> {
        Self::preflight(statement, parts, S_BLOCKS)?;
        Self::build(fields, statement, parts).map_err(WitnessError::Build)
    }

    /// Check the credential before generating a proof. The v2 item backend reuses the AES
    /// output and the 680 S-box inverses directly, without constructing v1 witness vectors.
    pub(crate) fn preflight(
        statement: &V07Statement,
        parts: &ItemParts<'_>,
        signed_blocks: usize,
    ) -> Result<([u8; 32], SboxTrace), WitnessError> {
        let s = Message::new(parts.sig_structure, signed_blocks)
            .map_err(|_| WitnessError::CredentialForm)?;
        let bsc_item =
            Message::new(parts.bsc_item, ITEM_BLOCKS).map_err(|_| WitnessError::CredentialForm)?;
        Message::new(parts.psc_item, ITEM_BLOCKS).map_err(|_| WitnessError::CredentialForm)?;
        let e = s.digest();
        if !verifies(&statement.issuer_key, &e, parts.issuer_signature) {
            return Err(WitnessError::IssuerSignature);
        }
        // Section 2: the point R of each ECDSA signature has x(R) = r.
        let issuer = Verification {
            digest: &e,
            key: &statement.issuer_key,
            signature: parts.issuer_signature,
        };
        if !issuer
            .r_is_x_of_r()
            .map_err(|e| WitnessError::Build(BuildError::Advice(e)))?
        {
            return Err(WitnessError::CredentialForm);
        }
        let birth = DigitDate::read(parts.birth_date).ok_or(WitnessError::SeedMismatch)?;
        let mut sboxes = SboxTrace::with_capacity(SBOXES);
        let aes = Aes::run(
            parts.secret_seed,
            parts.birth_date,
            statement.aes_block(),
            &mut sboxes,
        );
        let positions = &parts.positions;
        let bsc = bsc_item
            .read::<32>(positions.bsc_value)
            .ok_or(WitnessError::Build(BuildError::Position(Read::BscValue)))?;
        if aes.bsc != bsc {
            return Err(WitnessError::SeedMismatch);
        }
        let time = |at: usize, read: Read| {
            let text = s
                .read::<20>(at)
                .ok_or(WitnessError::Build(BuildError::Position(read)))?;
            DigitTime::read(&text).ok_or(WitnessError::CredentialForm)
        };
        let valid_from = time(positions.valid_from, Read::ValidFrom)?;
        let valid_until = time(positions.valid_until, Read::ValidUntil)?;
        if !(valid_from <= statement.time && statement.time <= valid_until) {
            return Err(WitnessError::Validity);
        }
        if !(statement.earliest <= birth && birth <= statement.cutoff) {
            return Err(WitnessError::AgeOutOfRange);
        }
        let device_key = device_key(&s, positions, parts.device_y).map_err(WitnessError::Build)?;
        if !verifies(&device_key, &statement.e2, parts.device_signature) {
            return Err(WitnessError::DeviceBinding);
        }
        Ok((aes.pseudonym, sboxes))
    }

    /// The witness of `parts` by Section 7.1's formulas alone. It runs none of the prover's
    /// tests, so the circuits judge it.
    ///
    /// # Errors
    ///
    /// [`BuildError`]: the parts do not fit the layout.
    pub fn build(
        fields: &CircuitFields,
        statement: &V07Statement,
        parts: &ItemParts<'_>,
    ) -> Result<Self, BuildError> {
        let field = fields.gf2();
        let s = Message::new(parts.sig_structure, S_BLOCKS).map_err(BuildError::Length)?;
        let bsc_item = Message::new(parts.bsc_item, ITEM_BLOCKS).map_err(BuildError::Length)?;
        let psc_item = Message::new(parts.psc_item, ITEM_BLOCKS).map_err(BuildError::Length)?;
        let positions = &parts.positions;
        let e = s.digest();
        let device_key = device_key(&s, positions, parts.device_y)?;
        let signature = SignatureWitness::new(
            fields,
            &Verification {
                digest: &e,
                key: &statement.issuer_key,
                signature: parts.issuer_signature,
            },
            &Verification {
                digest: &statement.e2,
                key: &device_key,
                signature: parts.device_signature,
            },
        )
        .map_err(BuildError::Advice)?;
        let mut sboxes = SboxTrace::with_capacity(SBOXES);
        let aes = Aes::run(
            parts.secret_seed,
            parts.birth_date,
            statement.aes_block(),
            &mut sboxes,
        );

        let mut bits = BitString::with_capacity(group::AGE.end);
        // H1.
        bits.push_bytes(parts.secret_seed);
        bits.push_bytes(parts.birth_date);
        // H2 to H4.
        for message in [&s, &bsc_item, &psc_item] {
            message.push_group(&mut bits);
        }
        // H5.
        let reads = Reads::of(&s, &bsc_item, &psc_item, positions)?;
        for read in [
            &reads.bsc_digest[..],
            &reads.psc_digest,
            &reads.device_key_x,
            &reads.valid_from,
            &reads.valid_until,
            &reads.bsc_value,
        ] {
            bits.push_bytes(read);
        }
        // H6.
        for at in [
            positions.bsc_digest,
            positions.psc_digest,
            positions.device_key_x,
            reads.valid_from_label,
            reads.valid_until_label,
        ] {
            push_position(&mut bits, at, S_POSITION_BITS)?;
        }
        // H7: T − `validFrom` and `validUntil` − T, over the characters' byte values.
        let tau = i128::from(statement.time.value()) + i128::from(TIME_EXCESS);
        push_modular(&mut bits, tau - nu(&reads.valid_from)?, VALIDITY_BITS)?;
        push_modular(&mut bits, nu(&reads.valid_until)? - tau, VALIDITY_BITS)?;
        // H8.
        for at in [
            reads.bsc_identifier_label,
            reads.psc_identifier_label,
            positions.bsc_value,
        ] {
            push_position(&mut bits, at, ITEM_POSITION_BITS)?;
        }
        // H9: `birth_date` − E and C − `birth_date`, over the characters' byte values.
        let mu = weighted(parts.birth_date, &DATE_DIGITS)?;
        let earliest = i128::from(statement.earliest.value()) + i128::from(DATE_EXCESS);
        let cutoff = i128::from(statement.cutoff.value()) + i128::from(DATE_EXCESS);
        push_modular(&mut bits, mu - earliest, AGE_BITS)?;
        push_modular(&mut bits, cutoff - mu, AGE_BITS)?;

        // H10 and H11.
        let mut traces =
            BitString::with_capacity((S_BLOCKS + 2 * ITEM_BLOCKS) * TRACE_BITS + 704 * 8);
        for message in [&s, &bsc_item, &psc_item] {
            let compressions = message.compressions();
            if message.digest_of(&compressions) != Some(message.digest()) {
                return Err(BuildError::Digest);
            }
            for compression in &compressions {
                compression.push_trace(&mut traces);
            }
        }
        traces.push_bytes(sboxes.as_bytes());
        traces.push_bytes(&AES_TRACE_TAIL);

        let mut committed = Vec::with_capacity(group::LINKED.end);
        committed.extend(bits.elements(field));
        committed.extend(pack(field, &traces).map_err(BuildError::Pack)?);
        let hints = count_hints(
            field,
            bsc_item.buffer(),
            bsc_item.len(),
            reads.bsc_identifier_label,
        )
        .map_err(BuildError::Hints)?;
        Ok(Self {
            committed,
            hints,
            pseudonym: aes.pseudonym,
            signature,
        })
    }

    /// The pseudonym AES-128-Enc(`secret_seed`, H[0..16]) ‖ AES-128-Enc(`secret_seed`,
    /// H[16..32]) (Section 4).
    #[must_use]
    pub fn pseudonym(&self) -> &[u8; 32] {
        &self.pseudonym
    }

    /// m_1 … m_4: e and the device key's x (Section 3).
    #[must_use]
    pub fn linked(&self) -> &LinkedValues {
        self.signature.linked()
    }

    /// The [`HASH_PRIVATE_INPUTS`] private inputs of the hash circuit, in [`group`] order: H1 to
    /// H11, m_1 … m_4, a_1 … a_4, then the hints of check 4.
    #[must_use]
    pub fn hash_private(&self, field: &Gf2_128Field, keys: &MacKeys) -> Vec<HashInput> {
        let mut inputs = Vec::with_capacity(HASH_PRIVATE_INPUTS);
        inputs.extend_from_slice(&self.committed);
        inputs.extend(self.linked().hash_inputs(field));
        inputs.extend(keys.hash_inputs(field));
        inputs.extend_from_slice(&self.hints);
        inputs
    }

    /// The signature circuit's private inputs (Section 7.1, groups S1 to S5).
    #[must_use]
    pub fn sig_private(&self, field: &P256Field, keys: &MacKeys) -> Vec<SignatureInput> {
        self.signature.private_inputs(field, keys)
    }
}

/// The bytes the checks of Section 4.1 read at the positions (group H5), and the offsets of the
/// labels before them.
struct Reads {
    bsc_digest: [u8; 32],
    psc_digest: [u8; 32],
    device_key_x: [u8; 32],
    valid_from: [u8; 32],
    valid_until: [u8; 33],
    bsc_value: [u8; 32],
    valid_from_label: usize,
    valid_until_label: usize,
    bsc_identifier_label: usize,
    psc_identifier_label: usize,
}

impl Reads {
    fn of(
        s: &Message,
        bsc_item: &Message,
        psc_item: &Message,
        positions: &Positions,
    ) -> Result<Self, BuildError> {
        let before = |at: usize, label: usize, read: Read| {
            at.checked_sub(label).ok_or(BuildError::Position(read))
        };
        let valid_from_label = before(positions.valid_from, VALID_FROM_LABEL, Read::ValidFrom)?;
        let valid_until_label = before(positions.valid_until, VALID_UNTIL_LABEL, Read::ValidUntil)?;
        let bsc_identifier_label = before(
            positions.bsc_identifier,
            IDENTIFIER_LABEL,
            Read::BscIdentifier,
        )?;
        let psc_identifier_label = before(
            positions.psc_identifier,
            IDENTIFIER_LABEL,
            Read::PscIdentifier,
        )?;
        // Checks 5 and 7 read the label and the 3-byte identifier inside the buffer.
        bsc_item
            .read::<21>(bsc_identifier_label)
            .ok_or(BuildError::Position(Read::BscIdentifier))?;
        psc_item
            .read::<21>(psc_identifier_label)
            .ok_or(BuildError::Position(Read::PscIdentifier))?;
        Ok(Self {
            bsc_digest: s
                .read(positions.bsc_digest)
                .ok_or(BuildError::Position(Read::BscDigest))?,
            psc_digest: s
                .read(positions.psc_digest)
                .ok_or(BuildError::Position(Read::PscDigest))?,
            device_key_x: s
                .read(positions.device_key_x)
                .ok_or(BuildError::Position(Read::DeviceKeyX))?,
            valid_from: s
                .read(valid_from_label)
                .ok_or(BuildError::Position(Read::ValidFrom))?,
            valid_until: s
                .read(valid_until_label)
                .ok_or(BuildError::Position(Read::ValidUntil))?,
            bsc_value: bsc_item
                .read(positions.bsc_value)
                .ok_or(BuildError::Position(Read::BscValue))?,
            valid_from_label,
            valid_until_label,
            bsc_identifier_label,
            psc_identifier_label,
        })
    }
}

/// The device key: x, the 32 bytes at p_x of S, and y.
fn device_key(s: &Message, positions: &Positions, y: &[u8; 32]) -> Result<PublicKey, BuildError> {
    let x = s
        .read::<32>(positions.device_key_x)
        .ok_or(BuildError::Position(Read::DeviceKeyX))?;
    let mut uncompressed = [0x04; 65];
    for (to, from) in uncompressed.iter_mut().skip(1).zip(x.iter().chain(y)) {
        *to = *from;
    }
    let encoded = EncodedPoint::from_bytes(uncompressed).map_err(|_| BuildError::DeviceKey)?;
    let point = Option::<AffinePoint>::from(AffinePoint::from_encoded_point(&encoded))
        .ok_or(BuildError::DeviceKey)?;
    PublicKey::from_affine(point).map_err(|_| BuildError::DeviceKey)
}

/// ν(t) of the 20 characters that end `read`, a label and a date-time (group H7).
///
/// # Errors
///
/// [`BuildError::Digits`]: the read holds fewer than 20 characters.
fn nu(read: &[u8]) -> Result<i128, BuildError> {
    let date = read.last_chunk::<20>().ok_or(BuildError::Digits)?;
    weighted(date, &TIME_DIGITS)
}

/// Σ c_k·10^(n−1−k) over the bytes c_k of `text` at `digits`: a digit string's value plus its
/// excess, as the circuit reads ASCII digits (groups H7 and H9).
///
/// # Errors
///
/// [`BuildError::Digits`]: an offset of `digits` lies past `text`.
fn weighted(text: &[u8], digits: &[usize]) -> Result<i128, BuildError> {
    digits.iter().try_fold(0, |value, at| {
        let digit = text.get(*at).ok_or(BuildError::Digits)?;
        Ok(value * 10 + i128::from(*digit))
    })
}

/// Appends the `width` low bits of `value` modulo 2^`width`. In two's complement, the low bits of
/// a negative value are its residue modulo 2^`width`.
fn push_modular(bits: &mut BitString, value: i128, width: u32) -> Result<(), BuildError> {
    let reduced = value & ((1_i128 << width) - 1);
    let reduced = u64::try_from(reduced).map_err(|_| BuildError::Width(WidthError { width }))?;
    bits.push_low_bits(reduced, width)
        .map_err(BuildError::Width)
}

/// Appends a position's `width` bits.
fn push_position(bits: &mut BitString, at: usize, width: u32) -> Result<(), BuildError> {
    let at = u64::try_from(at).map_err(|_| BuildError::Width(WidthError { width }))?;
    bits.push_low_bits(at, width).map_err(BuildError::Width)
}
