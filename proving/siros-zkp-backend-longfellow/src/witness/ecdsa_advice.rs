//! The advice of one ECDSA P-256 verification in the signature circuit
//! (`systems/longfellow-nym_auth-0.7-item.md`, Section 7.1, "A verification V(z, K, r, s)"; SEC 1
//! v2.0, Section 4.1.4).
//!
//! The circuit proves the verification equation as one sum of three multiples,
//! z·G + r·K + σ·R = O. Here σ = n − s, and R = u_1·G + u_2·K with u_1 = z·s⁻¹ and u_2 = r·s⁻¹.
//! It evaluates the sum with Straus's simultaneous ladder over the eight sums Γ_0 … Γ_7 of G, K
//! and R:
//!
//! 1. The ladder starts at the point at infinity A_256 = (0 : 1 : 0).
//! 2. For bit j from 255 down to 0, A_j = Add(Dbl(A_{j+1}), Γ_{d_j}), with the digit
//!    d_j = z_j + 2·r_j + 4·σ_j.
//!
//! Points are projective (X : Y : Z). The circuit checks every accumulator coordinate by
//! coordinate, so the advice uses the circuit's formulas: the complete addition and doubling of
//! Renes, Costello and Batina (EUROCRYPT 2016, Algorithms 1 and 3), which
//! `core_algebra::ec::{add, double}` implement.
//!
//! The advice follows Section 7.1's formulas for every signature in range, so that the circuit
//! judges it. For a signature of Section 2, x(R) = r and the ladder ends at the point at
//! infinity. Otherwise the advice still exists, and the circuit refuses it:
//!
//! - a sum of points at infinity has both affine coordinates 0;
//! - an inverse of 0 is 0.
//!
//! The circuit's input layout fixes the order of the advice:
//!
//! 1. the 256 bits of r, then the 256 bits of σ, least significant first;
//! 2. y(R), 1/r, 1/σ, then the affine points G + K, G + R, R + K and G + R + K, x before y;
//! 3. the 256 accumulators A_0 … A_255, X, Y and Z each;
//! 4. 1/x_K².

use core_algebra::ec::{self, Pt3};
use core_algebra::{Curve as _, SerializableField as _};
use p256::elliptic_curve::ops::Reduce;
use p256::elliptic_curve::point::AffineCoordinates as _;
use p256::elliptic_curve::sec1::ToEncodedPoint as _;
use p256::elliptic_curve::Group as _;
use p256::{FieldBytes, NonZeroScalar, ProjectivePoint, PublicKey, Scalar, U256};
use runtime_algebra::p256::P256Field;
use runtime_algebra::AlgebraicField;

use super::bits::BitString;
use super::{CircuitFields, SignatureInput};

/// The inputs of one verification's advice.
pub const ADVICE_INPUTS: usize = 1_292;

/// Why a verification has no advice.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AdviceError {
    /// r or s lies outside [1, n − 1] (SEC 1 v2.0, Section 4.1.4, step 1): no ECDSA signature.
    #[error("r or s lies outside [1, n - 1]")]
    Scalar,
    /// A key has no affine coordinates.
    #[error("a key is the point at infinity")]
    Infinity,
    /// The runtime field refused a coordinate.
    #[error("the field refused a coordinate")]
    Field,
}

/// One ECDSA verification, as the signature circuit takes it.
#[derive(Debug, Clone, Copy)]
pub struct Verification<'a> {
    /// The digest the signature signs: SHA-256 output, read as a big-endian integer z.
    pub digest: &'a [u8; 32],
    /// The public key K.
    pub key: &'a PublicKey,
    /// The signature r ‖ s, each half 32 bytes big-endian.
    pub signature: &'a [u8; 64],
}

impl Verification<'_> {
    /// Whether R = u_1·G + u_2·K has the x-coordinate r. A signature that verifies with
    /// x(R) = r + n cannot be proven (`systems/longfellow-nym_auth-0.7-item.md`, Section 2).
    ///
    /// # Errors
    ///
    /// [`AdviceError::Scalar`] when r or s lies outside [1, n − 1].
    pub fn r_is_x_of_r(&self) -> Result<bool, AdviceError> {
        let scalars = Scalars::of(self)?;
        Ok(scalars.big_r.to_affine().x() == FieldBytes::from(scalars.r)
            && !bool::from(scalars.big_r.is_identity()))
    }
}

/// The advice of one verification.
#[derive(Debug, Clone)]
pub struct VerificationAdvice {
    scalar_bits: BitString,
    r_y: SignatureInput,
    r_inverse: SignatureInput,
    sigma_inverse: SignatureInput,
    sums: [(SignatureInput, SignatureInput); 4],
    ladder: Vec<Pt3<P256Field>>,
    key_hint: SignatureInput,
}

impl VerificationAdvice {
    /// The advice of `verification`, by Section 7.1's formulas.
    ///
    /// # Errors
    ///
    /// [`AdviceError`]: r or s out of range, or a coordinate the field refuses.
    pub fn new(
        fields: &CircuitFields,
        verification: &Verification<'_>,
    ) -> Result<Self, AdviceError> {
        let field = fields.p256();
        let curve = fields.curve();
        let scalars = Scalars::of(verification)?;
        let k = ProjectivePoint::from(*verification.key.as_affine());
        let big_r = scalars.big_r;
        let g = ProjectivePoint::GENERATOR;
        let affine = |point: ProjectivePoint| affine_coordinates(field, point);
        let (k_x, k_y) = affine(k)?;
        let (r_x, r_y) = affine(big_r)?;
        let lift = |(x, y): (SignatureInput, SignatureInput)| (x, y, field.one());
        let sums = [
            affine(g + k)?,
            affine(g + big_r)?,
            affine(big_r + k)?,
            affine(g + big_r + k)?,
        ];
        let [g_k, g_r, r_k, g_r_k] = sums.map(lift);
        let table = Table {
            infinity: ec::zero(field),
            g: ec::projective(curve, field, curve.g()),
            k: lift((k_x, k_y)),
            g_k,
            r: lift((r_x, r_y)),
            g_r,
            r_k,
            g_r_k,
        };

        let digits = integer_bits(verification.digest)
            .into_iter()
            .zip(integer_bits(&scalars.r))
            .zip(integer_bits(&scalars.sigma));
        let mut accumulator = ec::zero(field);
        let mut ladder = Vec::with_capacity(256);
        for ((z_j, r_j), sigma_j) in digits.rev() {
            let doubled = ec::double(curve, field, &accumulator);
            accumulator = ec::add(curve, field, &doubled, table.entry(z_j, r_j, sigma_j));
            ladder.push(accumulator);
        }
        ladder.reverse();

        let element = |big_endian: &[u8; 32]| big_endian_element(field, big_endian);
        let mut bits = BitString::with_capacity(512);
        bits.push_bytes(&little_endian(&scalars.r));
        bits.push_bytes(&little_endian(&scalars.sigma));
        Ok(Self {
            scalar_bits: bits,
            r_y,
            r_inverse: inverse(field, &element(&scalars.r)?),
            sigma_inverse: inverse(field, &element(&scalars.sigma)?),
            sums,
            ladder,
            key_hint: inverse(field, &field.mulf(&k_x, &k_x)),
        })
    }

    /// Appends the [`ADVICE_INPUTS`] inputs in the circuit's order.
    pub fn append_to(&self, field: &P256Field, inputs: &mut Vec<SignatureInput>) {
        inputs.extend(self.scalar_bits.elements(field));
        inputs.extend([self.r_y, self.r_inverse, self.sigma_inverse]);
        for (x, y) in self.sums {
            inputs.extend([x, y]);
        }
        for (x, y, z) in &self.ladder {
            inputs.extend([*x, *y, *z]);
        }
        inputs.push(self.key_hint);
    }
}

/// Γ_0 … Γ_7: the eight sums of G, K and R, by the digit that selects each.
struct Table {
    infinity: Pt3<P256Field>,
    g: Pt3<P256Field>,
    k: Pt3<P256Field>,
    g_k: Pt3<P256Field>,
    r: Pt3<P256Field>,
    g_r: Pt3<P256Field>,
    r_k: Pt3<P256Field>,
    g_r_k: Pt3<P256Field>,
}

impl Table {
    /// Γ_d for the digit d = z_j + 2·r_j + 4·σ_j.
    fn entry(&self, z_j: bool, r_j: bool, sigma_j: bool) -> &Pt3<P256Field> {
        match (z_j, r_j, sigma_j) {
            (false, false, false) => &self.infinity,
            (true, false, false) => &self.g,
            (false, true, false) => &self.k,
            (true, true, false) => &self.g_k,
            (false, false, true) => &self.r,
            (true, false, true) => &self.g_r,
            (false, true, true) => &self.r_k,
            (true, true, true) => &self.g_r_k,
        }
    }
}

/// The integers and the point R of one verification.
struct Scalars {
    /// r, 32 bytes big-endian.
    r: [u8; 32],
    /// σ = n − s, 32 bytes big-endian.
    sigma: [u8; 32],
    /// R = u_1·G + u_2·K.
    big_r: ProjectivePoint,
}

impl Scalars {
    /// u_1 = z·s⁻¹ and u_2 = r·s⁻¹ modulo n, with z the digest reduced modulo n (SEC 1 v2.0,
    /// Section 4.1.4, steps 4 to 5), and R = u_1·G + u_2·K.
    fn of(verification: &Verification<'_>) -> Result<Self, AdviceError> {
        let [r_bytes, s_bytes] = halves(verification.signature);
        let r: Scalar = *nonzero_scalar(&r_bytes)?;
        let s: Scalar = *nonzero_scalar(&s_bytes)?;
        let s_inverse = Option::<Scalar>::from(s.invert()).ok_or(AdviceError::Scalar)?;
        let z = <Scalar as Reduce<U256>>::reduce_bytes(&FieldBytes::from(*verification.digest));
        let k = ProjectivePoint::from(*verification.key.as_affine());
        Ok(Self {
            r: r_bytes,
            sigma: (-s).to_bytes().into(),
            big_r: ProjectivePoint::GENERATOR * (z * s_inverse) + k * (r * s_inverse),
        })
    }
}

/// The scalar of 32 big-endian bytes, in [1, n − 1].
fn nonzero_scalar(big_endian: &[u8; 32]) -> Result<NonZeroScalar, AdviceError> {
    Option::from(NonZeroScalar::from_repr(FieldBytes::from(*big_endian))).ok_or(AdviceError::Scalar)
}

/// The affine coordinates of `point` as base-field elements; (0, 0) for the point at infinity
/// (Section 7.1).
fn affine_coordinates(
    field: &P256Field,
    point: ProjectivePoint,
) -> Result<(SignatureInput, SignatureInput), AdviceError> {
    let encoded = point.to_affine().to_encoded_point(false);
    match (encoded.x(), encoded.y()) {
        (Some(x), Some(y)) => Ok((
            big_endian_element(field, &(*x).into())?,
            big_endian_element(field, &(*y).into())?,
        )),
        _ => Ok((field.zero(), field.zero())),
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

/// 1/a, and 0 for 0 (Section 7.1).
fn inverse<F: AlgebraicField>(field: &F, a: &F::E) -> F::E {
    if field.is_zero(a) {
        field.zero()
    } else {
        field.invert(a)
    }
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
