//! The advice of one ECDSA P-256 verification in the signature circuit (SEC 1 v2.0,
//! Section 4.1.4; FIPS 186-5, Section 6.4.2).
//!
//! The circuit proves the verification equation as one sum of three multiples,
//! e·G + r·Q + m·R = O. Here m = n − s, and R is the point of x-coordinate r with
//! s·R = e·G + r·Q. It evaluates the sum with Straus's simultaneous ladder over the eight sums of
//! G, Q and R:
//!
//! 1. The ladder starts at the point at infinity O = (0 : 1 : 0).
//! 2. For bit j from 255 down to 0, it doubles the accumulator, then adds the table entry of the
//!    digit e_j + 2·r_j + 4·m_j.
//!
//! Points are projective (X : Y : Z). The circuit checks every accumulator coordinate by
//! coordinate, so the advice uses the circuit's formulas: the complete addition and doubling of
//! Renes, Costello and Batina (EUROCRYPT 2016, Algorithms 1 and 3), which
//! `core_algebra::ec::{add, double}` implement.
//!
//! The circuit's input layout fixes the order of the advice:
//!
//! 1. the 256 bits of r, then the 256 bits of m, least significant first;
//! 2. R's y, 1/r, 1/m, then the affine points G + Q, G + R, R + Q and G + R + Q, x before y;
//! 3. the 256 accumulators, the one after bit 0 first, X, Y and Z each;
//! 4. 1/x_Q².

use core_algebra::ec::{self, Pt2, Pt3};
use core_algebra::{Curve as _, SerializableField as _};
use p256::elliptic_curve::ops::Reduce;
use p256::elliptic_curve::sec1::ToEncodedPoint as _;
use p256::elliptic_curve::Group as _;
use p256::{FieldBytes, NonZeroScalar, ProjectivePoint, PublicKey, Scalar, U256};
use runtime_algebra::p256::P256Field;
use runtime_algebra::AlgebraicField;

use super::bits::BitString;
use super::{CircuitFields, SignatureInput};

/// The inputs of one verification's advice.
pub const ADVICE_INPUTS: usize = 1_292;

/// Why a verification has no advice the circuit accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AdviceError {
    /// r or s lies outside [1, n − 1] (SEC 1 v2.0, Section 4.1.4, step 1).
    #[error("r or s lies outside [1, n - 1]")]
    Scalar,
    /// R, or a sum of the table, is the point at infinity.
    #[error("a point of the table is the point at infinity")]
    Infinity,
    /// x(R) differs from r: the signature does not verify, or x(R) = r + n, which the circuit
    /// cannot prove (`systems/longfellow-nym_auth-0.7.md`, Section 2).
    #[error("x(R) differs from r")]
    RCoordinate,
    /// x_Q is 0, so 1/x_Q² does not exist.
    #[error("the key's x-coordinate is 0")]
    KeyCoordinate,
    /// The ladder ends away from the point at infinity: the signature does not verify.
    #[error("the ladder ends away from the point at infinity")]
    LadderEnd,
    /// The runtime field refused a coordinate.
    #[error("the field refused a coordinate")]
    Field,
}

/// One ECDSA verification, as the signature circuit takes it.
#[derive(Debug, Clone, Copy)]
pub struct Verification<'a> {
    /// The digest the signature signs: SHA-256 output, read as a big-endian integer e.
    pub digest: &'a [u8; 32],
    /// The public key Q.
    pub key: &'a PublicKey,
    /// The signature r ‖ s, each half 32 bytes big-endian.
    pub signature: &'a [u8; 64],
}

/// The advice of one verification.
#[derive(Debug, Clone)]
pub struct VerificationAdvice {
    scalar_bits: BitString,
    r_y: SignatureInput,
    r_inverse: SignatureInput,
    m_inverse: SignatureInput,
    sums: [Pt2<P256Field>; 4],
    ladder: Vec<Pt3<P256Field>>,
    key_hint: SignatureInput,
}

impl VerificationAdvice {
    /// The advice of `verification`.
    ///
    /// # Errors
    ///
    /// [`AdviceError`]: the first value the circuit cannot take.
    pub fn new(
        fields: &CircuitFields,
        verification: &Verification<'_>,
    ) -> Result<Self, AdviceError> {
        let field = fields.p256();
        let curve = fields.curve();
        let scalars = Scalars::of(verification)?;
        let (q_x, q_y) = coordinates(&verification.key.to_encoded_point(false))?;
        let element = |big_endian: &[u8; 32]| big_endian_element(field, big_endian);
        let r_x = element(&scalars.r)?;
        let r_y = element(&scalars.r_y)?;
        let q_x = element(&q_x)?;
        let one = field.one();
        let g = ec::projective(curve, field, curve.g());
        let q = (q_x, element(&q_y)?, one);
        let r = (r_x, r_y, one);
        let sum = |a: &Pt3<P256Field>, b: &Pt3<P256Field>| {
            normalized(field, &ec::add(curve, field, a, b))
        };
        let g_q = sum(&g, &q)?;
        let g_r = sum(&g, &r)?;
        let r_q = sum(&r, &q)?;
        let g_r_q = sum(&g, &lift(field, r_q))?;
        let table = Table {
            infinity: ec::zero(field),
            g,
            q,
            g_q: lift(field, g_q),
            r,
            g_r: lift(field, g_r),
            r_q: lift(field, r_q),
            g_r_q: lift(field, g_r_q),
        };

        let digits = integer_bits(verification.digest)
            .into_iter()
            .zip(integer_bits(&scalars.r))
            .zip(integer_bits(&scalars.m));
        let mut accumulator = ec::zero(field);
        let mut ladder = Vec::with_capacity(256);
        for ((e_j, r_j), m_j) in digits.rev() {
            let doubled = ec::double(curve, field, &accumulator);
            accumulator = ec::add(curve, field, &doubled, table.entry(e_j, r_j, m_j));
            ladder.push(accumulator);
        }
        let (x, _, z) = accumulator;
        if !field.is_zero(&x) || !field.is_zero(&z) {
            return Err(AdviceError::LadderEnd);
        }
        ladder.reverse();

        let mut bits = BitString::with_capacity(512);
        bits.push_bytes(&little_endian(&scalars.r));
        bits.push_bytes(&little_endian(&scalars.m));
        Ok(Self {
            scalar_bits: bits,
            r_y,
            r_inverse: inverse(field, &r_x).ok_or(AdviceError::Scalar)?,
            m_inverse: inverse(field, &element(&scalars.m)?).ok_or(AdviceError::Scalar)?,
            sums: [g_q, g_r, r_q, g_r_q],
            ladder,
            key_hint: inverse(field, &field.mulf(&q_x, &q_x)).ok_or(AdviceError::KeyCoordinate)?,
        })
    }

    /// Appends the [`ADVICE_INPUTS`] inputs in the circuit's order.
    pub fn append_to(&self, field: &P256Field, inputs: &mut Vec<SignatureInput>) {
        inputs.extend(self.scalar_bits.elements(field));
        inputs.extend([self.r_y, self.r_inverse, self.m_inverse]);
        for (x, y) in self.sums {
            inputs.extend([x, y]);
        }
        for (x, y, z) in &self.ladder {
            inputs.extend([*x, *y, *z]);
        }
        inputs.push(self.key_hint);
    }
}

/// The eight sums of G, Q and R, by the digit that selects each.
struct Table {
    infinity: Pt3<P256Field>,
    g: Pt3<P256Field>,
    q: Pt3<P256Field>,
    g_q: Pt3<P256Field>,
    r: Pt3<P256Field>,
    g_r: Pt3<P256Field>,
    r_q: Pt3<P256Field>,
    g_r_q: Pt3<P256Field>,
}

impl Table {
    /// The entry of the digit e_j + 2·r_j + 4·m_j.
    fn entry(&self, e_j: bool, r_j: bool, m_j: bool) -> &Pt3<P256Field> {
        match (e_j, r_j, m_j) {
            (false, false, false) => &self.infinity,
            (true, false, false) => &self.g,
            (false, true, false) => &self.q,
            (true, true, false) => &self.g_q,
            (false, false, true) => &self.r,
            (true, false, true) => &self.g_r,
            (false, true, true) => &self.r_q,
            (true, true, true) => &self.g_r_q,
        }
    }
}

/// The integers of one verification, each 32 bytes big-endian.
struct Scalars {
    /// r, and x(R).
    r: [u8; 32],
    /// y(R).
    r_y: [u8; 32],
    /// m = n − s.
    m: [u8; 32],
}

impl Scalars {
    /// R = s⁻¹·(e·G + r·Q), whose x must be r (SEC 1 v2.0, Section 4.1.4, steps 4 to 7), and
    /// m = n − s.
    fn of(verification: &Verification<'_>) -> Result<Self, AdviceError> {
        let [r_bytes, s_bytes] = halves(verification.signature);
        let r: Scalar = *nonzero_scalar(&r_bytes)?;
        let s: Scalar = *nonzero_scalar(&s_bytes)?;
        let s_inverse = Option::<Scalar>::from(s.invert()).ok_or(AdviceError::Scalar)?;
        let e = <Scalar as Reduce<U256>>::reduce_bytes(&FieldBytes::from(*verification.digest));
        let q = ProjectivePoint::from(*verification.key.as_affine());
        let big_r = ProjectivePoint::GENERATOR * (e * s_inverse) + q * (r * s_inverse);
        if bool::from(big_r.is_identity()) {
            return Err(AdviceError::Infinity);
        }
        let (r_x, r_y) = coordinates(&big_r.to_affine().to_encoded_point(false))?;
        if r_x != r_bytes {
            return Err(AdviceError::RCoordinate);
        }
        Ok(Self {
            r: r_bytes,
            r_y,
            m: (-s).to_bytes().into(),
        })
    }
}

/// The scalar of 32 big-endian bytes, in [1, n − 1].
fn nonzero_scalar(big_endian: &[u8; 32]) -> Result<NonZeroScalar, AdviceError> {
    Option::from(NonZeroScalar::from_repr(FieldBytes::from(*big_endian))).ok_or(AdviceError::Scalar)
}

/// The affine coordinates of a finite point, each 32 bytes big-endian.
fn coordinates(point: &p256::EncodedPoint) -> Result<([u8; 32], [u8; 32]), AdviceError> {
    match (point.x(), point.y()) {
        (Some(x), Some(y)) => Ok(((*x).into(), (*y).into())),
        _ => Err(AdviceError::Infinity),
    }
}

/// The base-field element of a big-endian integer below p.
fn big_endian_element(
    field: &P256Field,
    big_endian: &[u8; 32],
) -> Result<SignatureInput, AdviceError> {
    field
        .bytes_to_element(&little_endian(big_endian))
        .map_err(|_| AdviceError::Field)
}

/// The affine point of (X : Y : Z), Z nonzero.
fn normalized(field: &P256Field, point: &Pt3<P256Field>) -> Result<Pt2<P256Field>, AdviceError> {
    let (x, y, z) = point;
    let z_inverse = inverse(field, z).ok_or(AdviceError::Infinity)?;
    Ok((field.mulf(x, &z_inverse), field.mulf(y, &z_inverse)))
}

/// (x : y : 1).
fn lift(field: &P256Field, (x, y): Pt2<P256Field>) -> Pt3<P256Field> {
    (x, y, field.one())
}

/// 1/a, for a nonzero.
fn inverse<F: AlgebraicField>(field: &F, a: &F::E) -> Option<F::E> {
    (!field.is_zero(a)).then(|| field.invert(a))
}

/// The bytes in reverse order: a big-endian integer's little-endian bytes.
fn little_endian(big_endian: &[u8; 32]) -> [u8; 32] {
    let mut bytes = *big_endian;
    bytes.reverse();
    bytes
}

/// The 256 bits of a big-endian integer, least significant first.
fn integer_bits(big_endian: &[u8; 32]) -> [bool; 256] {
    let mut bits = [false; 256];
    let mut string = BitString::with_capacity(256);
    string.push_bytes(&little_endian(big_endian));
    for (to, from) in bits.iter_mut().zip(string.as_slice()) {
        *to = *from;
    }
    bits
}

/// r and s.
fn halves(signature: &[u8; 64]) -> [[u8; 32]; 2] {
    let mut halves = [[0; 32]; 2];
    for (to, from) in halves.iter_mut().flatten().zip(signature) {
        *to = *from;
    }
    halves
}
