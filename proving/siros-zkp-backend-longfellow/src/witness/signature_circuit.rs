//! The input vectors of the signature circuit `55cd9b6e…a344` (`systems/longfellow-nym_auth-0.7.md`,
//! Sections 4, 5 and 7), which every layout of nym_auth 0.7 proves.
//!
//! The circuit verifies the issuer's signature on e under Q, and the device signature on e2
//! under the device key (x, y). The linked values carry e and x. y is a private input, and the
//! curve equation limits it to the two points with that x (Section 5).

use core_algebra::SerializableField as _;
use p256::elliptic_curve::sec1::ToEncodedPoint as _;
use p256::PublicKey;
use runtime_algebra::p256::P256Field;
use runtime_algebra::AlgebraicField as _;

use super::bits::BitString;
use super::ecdsa_advice::{AdviceError, Verification, VerificationAdvice};
use super::mac::{Challenge, LinkedValues, MacKeys, Tags};
use super::{CircuitFields, SignatureInput};

/// The circuit's private inputs (Section 7).
pub const PRIVATE_INPUTS: usize = 3_609;

/// The circuit's public inputs, the constant 1 included (Section 4).
pub const PUBLIC_INPUTS: usize = 899;

/// The private values of the signature circuit: the linked values, the device key's y and the
/// advice of both verifications.
#[derive(Debug, Clone)]
pub struct SignatureWitness {
    linked: LinkedValues,
    device_y: SignatureInput,
    issuer: VerificationAdvice,
    device: VerificationAdvice,
}

impl SignatureWitness {
    /// The witness of the issuer's verification of e and the device's verification of e2. The
    /// linked values are e and the device key's x.
    ///
    /// # Errors
    ///
    /// [`AdviceError`]: the first value the circuit cannot take.
    pub fn new(
        fields: &CircuitFields,
        issuer: &Verification<'_>,
        device: &Verification<'_>,
    ) -> Result<Self, AdviceError> {
        let point = device.key.to_encoded_point(false);
        let (Some(x), Some(y)) = (point.x(), point.y()) else {
            return Err(AdviceError::Infinity);
        };
        let x: [u8; 32] = (*x).into();
        let mut y: [u8; 32] = (*y).into();
        y.reverse();
        Ok(Self {
            linked: LinkedValues::new(issuer.digest, &x),
            device_y: fields
                .p256()
                .bytes_to_element(&y)
                .map_err(|_| AdviceError::Field)?,
            issuer: VerificationAdvice::new(fields, issuer)?,
            device: VerificationAdvice::new(fields, device)?,
        })
    }

    /// m_1 … m_4.
    #[must_use]
    pub fn linked(&self) -> &LinkedValues {
        &self.linked
    }

    /// The [`PRIVATE_INPUTS`] private inputs, in the circuit's order (Section 7): the 512 bits of
    /// m, the 512 bits of the MAC keys, y, the issuer's advice, then the device's.
    #[must_use]
    pub fn private_inputs(&self, field: &P256Field, keys: &MacKeys) -> Vec<SignatureInput> {
        let mut bits = BitString::with_capacity(1_024);
        self.linked.push_bits(&mut bits);
        keys.push_bits(&mut bits);
        let mut inputs = Vec::with_capacity(PRIVATE_INPUTS);
        inputs.extend(bits.elements(field));
        inputs.push(self.device_y);
        self.issuer.append_to(field, &mut inputs);
        self.device.append_to(field, &mut inputs);
        inputs
    }
}

/// The public values of the signature circuit: the issuer key Q and e2 (Section 4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureStatement {
    issuer_x: [u8; 32],
    issuer_y: [u8; 32],
    e2: [u8; 32],
}

/// The issuer key is the point at infinity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the issuer key has no affine coordinates")]
pub struct KeyAtInfinity;

impl SignatureStatement {
    /// The statement of the issuer key Q and e2.
    ///
    /// # Errors
    ///
    /// [`KeyAtInfinity`] when Q has no affine coordinates.
    pub fn new(issuer: &PublicKey, e2: &[u8; 32]) -> Result<Self, KeyAtInfinity> {
        let point = issuer.to_encoded_point(false);
        let (Some(x), Some(y)) = (point.x(), point.y()) else {
            return Err(KeyAtInfinity);
        };
        Ok(Self {
            issuer_x: (*x).into(),
            issuer_y: (*y).into(),
            e2: *e2,
        })
    }

    /// The [`PUBLIC_INPUTS`] public inputs, in slot order (Section 4): 1, Q's x and y, the 256
    /// bits of e2 as a big-endian integer, the 128 bits of c, and the 128 bits of each tag.
    ///
    /// # Errors
    ///
    /// [`AdviceError::Field`] when the field refuses a coordinate of Q.
    pub fn public_inputs(
        &self,
        field: &P256Field,
        c: &Challenge,
        tags: &Tags,
    ) -> Result<Vec<SignatureInput>, AdviceError> {
        let coordinate = |big_endian: &[u8; 32]| {
            let mut little_endian = *big_endian;
            little_endian.reverse();
            field
                .bytes_to_element(&little_endian)
                .map_err(|_| AdviceError::Field)
        };
        let mut e2 = self.e2;
        e2.reverse();
        let mut bits = BitString::with_capacity(896);
        bits.push_bytes(&e2);
        c.push_bits(&mut bits);
        tags.push_bits(&mut bits);
        let mut inputs = Vec::with_capacity(PUBLIC_INPUTS);
        inputs.extend([
            field.one(),
            coordinate(&self.issuer_x)?,
            coordinate(&self.issuer_y)?,
        ]);
        inputs.extend(bits.elements(field));
        Ok(inputs)
    }
}
