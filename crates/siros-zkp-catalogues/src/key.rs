//! Public keys that carry their algorithm: a holder's device key or `cnf` key.
//!
//! The key type is data: a key is an EC2 key on a named curve today, and another key type (such
//! as the JWK `kty` `AKP`) is another variant of [`PublicKey`], never a reshaped EC key. No
//! coordinate has a fixed size in the type; the curve gives it.

use crate::signature::SignatureAlgorithm;

/// A named elliptic curve of an EC2 key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EcCurve {
    /// P-256.
    P256,
    /// P-384.
    P384,
}

impl EcCurve {
    /// Every curve this crate knows.
    pub const ALL: [Self; 2] = [Self::P256, Self::P384];

    /// The JWK `crv` (RFC 7518, Section 6.2.1.1).
    #[must_use]
    pub const fn jwk_crv(self) -> &'static str {
        match self {
            Self::P256 => "P-256",
            Self::P384 => "P-384",
        }
    }

    /// The curve whose JWK `crv` is `crv`.
    #[must_use]
    pub fn from_jwk_crv(crv: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|c| c.jwk_crv() == crv)
    }

    /// The COSE `crv` (RFC 9053, Section 7.1, Table 18).
    #[must_use]
    pub const fn cose_crv(self) -> i64 {
        match self {
            Self::P256 => 1,
            Self::P384 => 2,
        }
    }

    /// The curve whose COSE `crv` is `crv`.
    #[must_use]
    pub fn from_cose_crv(crv: i64) -> Option<Self> {
        Self::ALL.into_iter().find(|c| c.cose_crv() == crv)
    }

    /// The bytes of a coordinate (SEC 1, Section 2.3.5).
    #[must_use]
    pub const fn coordinate_length(self) -> usize {
        match self {
            Self::P256 => 32,
            Self::P384 => 48,
        }
    }

    /// The signature algorithm of a key on the curve (RFC 7518, Section 3.4): ES256 for P-256,
    /// ES384 for P-384.
    #[must_use]
    pub const fn algorithm(self) -> SignatureAlgorithm {
        match self {
            Self::P256 => SignatureAlgorithm::Es256,
            Self::P384 => SignatureAlgorithm::Es384,
        }
    }
}

/// Why bytes are no public key on a curve.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
#[error("{}", self.code())]
pub enum PointError {
    /// The bytes are not an uncompressed SEC 1 point with coordinates of the curve's size.
    NotUncompressed,
}

impl PointError {
    /// A stable identifier.
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            Self::NotUncompressed => "point_not_uncompressed",
        }
    }
}

/// An EC2 public key: its curve and its big-endian coordinates.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct EcKey {
    curve: EcCurve,
    x: Vec<u8>,
    y: Vec<u8>,
}

impl EcKey {
    /// The key on `curve` with the big-endian coordinates `x` and `y`.
    ///
    /// # Errors
    ///
    /// [`PointError::NotUncompressed`] when a coordinate does not have the curve's size.
    pub fn new(curve: EcCurve, x: &[u8], y: &[u8]) -> Result<Self, PointError> {
        let length = curve.coordinate_length();
        if x.len() != length || y.len() != length {
            return Err(PointError::NotUncompressed);
        }
        Ok(Self {
            curve,
            x: x.to_vec(),
            y: y.to_vec(),
        })
    }

    /// The key on `curve` of the uncompressed SEC 1 point `point`: `0x04`, then x and y.
    ///
    /// # Errors
    ///
    /// [`PointError::NotUncompressed`] for another encoding or another size.
    pub fn from_sec1(curve: EcCurve, point: &[u8]) -> Result<Self, PointError> {
        let [0x04, coordinates @ ..] = point else {
            return Err(PointError::NotUncompressed);
        };
        let (x, y) = coordinates
            .split_at_checked(curve.coordinate_length())
            .ok_or(PointError::NotUncompressed)?;
        Self::new(curve, x, y)
    }

    /// The curve.
    #[must_use]
    pub fn curve(&self) -> EcCurve {
        self.curve
    }

    /// The x-coordinate, big-endian.
    #[must_use]
    pub fn x(&self) -> &[u8] {
        &self.x
    }

    /// The y-coordinate, big-endian.
    #[must_use]
    pub fn y(&self) -> &[u8] {
        &self.y
    }

    /// The uncompressed SEC 1 point.
    #[must_use]
    pub fn sec1(&self) -> Vec<u8> {
        [&[0x04][..], &self.x, &self.y].concat()
    }
}

/// A public key of any key type, with the signature algorithm it verifies.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum PublicKey {
    /// An EC2 key (JWK `kty` `EC`, COSE `kty` 2).
    Ec2(EcKey),
}

impl PublicKey {
    /// The signature algorithm the key verifies.
    #[must_use]
    pub fn algorithm(&self) -> SignatureAlgorithm {
        match self {
            Self::Ec2(key) => key.curve().algorithm(),
        }
    }

    /// The EC2 key, for code that only an EC2 key serves.
    #[must_use]
    pub fn as_ec(&self) -> Option<&EcKey> {
        match self {
            Self::Ec2(key) => Some(key),
        }
    }
}

impl From<EcKey> for PublicKey {
    fn from(key: EcKey) -> Self {
        Self::Ec2(key)
    }
}
