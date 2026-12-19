//! The public values of nym_auth 0.7's Longfellow systems (`systems/longfellow-nym_auth-0.7.md`
//! and `systems/longfellow-nym_auth-0.7-item.md`, Section 4), as both sides compute them. Both
//! layouts give their two circuits the same public slots.

use core_algebra::SupportsU128Conversions as _;
use p256::PublicKey;
use runtime_algebra::gf2_128::Gf2_128Field;
use runtime_algebra::p256::P256Field;
use runtime_algebra::AlgebraicField as _;
use siros_zkp_catalogues::attestation::DocumentSigner;
use siros_zkp_catalogues::catalogue::Config;
use siros_zkp_catalogues::date::{Date, DateTime};
use siros_zkp_catalogues::prover::Statement;
use siros_zkp_catalogues::system::NymAuthSystem;
use siros_zkp_catalogues::verifier_id::{aes_block, ProverInput};

use super::bits::BitString;
use super::digits::{DigitDate, DigitTime};
use super::ecdsa_advice::AdviceError;
use super::mac::{Challenge, Tags};
use super::opening::halves;
use super::signature_circuit::{KeyAtInfinity, SignatureStatement};
use super::{HashInput, SignatureInput};

/// The hash circuit's public inputs, the constant 1 included (Section 4).
pub const HASH_PUBLIC_INPUTS: usize = 267;

/// Why the statement has no public values of Section 4.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum StatementError {
    /// T, E or C lies outside the years 0000 to 9999.
    #[error("a date lies outside the years 0000 to 9999")]
    Date,
    /// The issuer key is no P-256 point.
    #[error("the issuer key is no P-256 point")]
    IssuerKey,
    /// The request mixes a pseudonym input with the age-only proof or omits a required input.
    #[error("the public inputs differ from the requested proof")]
    Inputs,
    /// e2 has another length than SHA-256's.
    #[error("e2 is no SHA-256 digest")]
    ChallengeDigest,
}

/// The public values of Section 4, as both sides compute them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct V07Statement {
    pub(super) time: DigitTime,
    pub(super) earliest: DigitDate,
    pub(super) cutoff: DigitDate,
    aes_block: [u8; 32],
    pub(super) issuer_key: PublicKey,
    pub(super) e2: [u8; 32],
    signature: SignatureStatement,
}

/// The values of a statement, before their encodings.
#[derive(Debug, Clone)]
pub struct StatementValues<'a> {
    /// T: `proof_time`.
    pub proof_time: DateTime,
    /// E; `None` for the widest bound.
    pub earliest: Option<Date>,
    /// C; `None` for the widest bound.
    pub cutoff: Option<Date>,
    /// H = SHA-256(`"nym_auth/v1/aes-128/known-offender-matching-ssc"` ‖ 32 zero bytes ‖
    /// `verifier_input`).
    pub aes_block: [u8; 32],
    /// `issuer_key_set[0]`, with the issuer key Q.
    pub issuer: &'a DocumentSigner,
    /// e2 (Section 5).
    pub e2: [u8; 32],
}

impl V07Statement {
    /// The values of `statement`:
    ///
    /// - T, the digits of `proof_time`;
    /// - E and C, with 0 and 99,999,999 for a missing bound;
    /// - H for the one configuration of Section 2 (nym_auth, PRF `aes-128`);
    /// - the issuer key Q of `issuer_key_set[0]` (Section 6);
    /// - e2 (Section 5).
    ///
    /// # Errors
    ///
    /// [`StatementError`]: the first value outside its form.
    pub fn new(statement: &Statement<NymAuthSystem>) -> Result<Self, StatementError> {
        Self::of(&StatementValues {
            proof_time: statement.proof_time,
            earliest: statement.earliest,
            cutoff: statement.cutoff,
            aes_block: aes_block(
                &Config::KnownOffenderMatchingSsc,
                &ProverInput::ZEROS,
                statement
                    .verifier_input
                    .as_ref()
                    .ok_or(StatementError::Inputs)?,
            ),
            issuer: &statement.issuer,
            e2: statement
                .challenge_digest
                .as_bytes()
                .try_into()
                .map_err(|_| StatementError::ChallengeDigest)?,
        })
    }

    /// The statement of `values`.
    ///
    /// # Errors
    ///
    /// [`StatementError`]: the first value outside its form.
    pub fn of(values: &StatementValues<'_>) -> Result<Self, StatementError> {
        let issuer_key = PublicKey::from_sec1_bytes(&values.issuer.key().sec1())
            .map_err(|_| StatementError::IssuerKey)?;
        Ok(Self {
            time: digit_time(values.proof_time).ok_or(StatementError::Date)?,
            earliest: bound(values.earliest, DigitDate::EARLIEST)?,
            cutoff: bound(values.cutoff, DigitDate::LATEST)?,
            aes_block: values.aes_block,
            signature: SignatureStatement::new(&issuer_key, &values.e2)
                .map_err(|KeyAtInfinity| StatementError::IssuerKey)?,
            issuer_key,
            e2: values.e2,
        })
    }

    /// Bind the same catalogue inputs to the experimental two-item proof.
    #[cfg(feature = "v2")]
    pub(crate) fn joint(&self, pseudonym: [u8; 32]) -> Result<nym2::Statement, StatementError> {
        use p256::elliptic_curve::sec1::ToEncodedPoint as _;

        let point = self.issuer_key.to_encoded_point(false);
        let issuer = point
            .as_bytes()
            .strip_prefix(&[4])
            .and_then(|xy| xy.try_into().ok())
            .ok_or(StatementError::IssuerKey)?;
        Ok(nym2::Statement {
            issuer,
            e2: self.e2,
            time: digits(self.time.value())?,
            earliest: digits(self.earliest.value())?,
            cutoff: digits(self.cutoff.value())?,
            h: self.aes_block,
            pseudonym,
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

    /// The [`HASH_PUBLIC_INPUTS`] public inputs of the hash circuit, in slot order (Section 4):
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

fn bound(date: Option<Date>, widest: DigitDate) -> Result<DigitDate, StatementError> {
    date.map_or(Some(widest), digit_date)
        .ok_or(StatementError::Date)
}

#[cfg(feature = "v2")]
fn digits<const N: usize>(mut value: u64) -> Result<[u8; N], StatementError> {
    let mut out = [b'0'; N];
    for digit in out.iter_mut().rev() {
        *digit += u8::try_from(value % 10).map_err(|_| StatementError::Date)?;
        value /= 10;
    }
    if value != 0 {
        return Err(StatementError::Date);
    }
    Ok(out)
}

/// Public inputs shared by both age-only relations. No pseudonym or PRF input
/// can enter the proof, and a request without any age bound is refused.
#[cfg(feature = "v2")]
pub(crate) fn age_statement(
    statement: &Statement<NymAuthSystem>,
) -> Result<nym2::AgeStatement, StatementError> {
    if statement.verifier_input.is_some()
        || (statement.earliest.is_none() && statement.cutoff.is_none())
    {
        return Err(StatementError::Inputs);
    }
    let issuer = statement.issuer.key().sec1();
    PublicKey::from_sec1_bytes(&issuer).map_err(|_| StatementError::IssuerKey)?;
    Ok(nym2::AgeStatement {
        issuer: issuer
            .strip_prefix(&[4])
            .and_then(|xy| xy.try_into().ok())
            .ok_or(StatementError::IssuerKey)?,
        e2: statement
            .challenge_digest
            .as_bytes()
            .try_into()
            .map_err(|_| StatementError::ChallengeDigest)?,
        time: digits(
            digit_time(statement.proof_time)
                .ok_or(StatementError::Date)?
                .value(),
        )?,
        earliest: digits(bound(statement.earliest, DigitDate::EARLIEST)?.value())?,
        cutoff: digits(bound(statement.cutoff, DigitDate::LATEST)?.value())?,
    })
}
