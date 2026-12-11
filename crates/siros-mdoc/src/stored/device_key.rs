//! The device key of the MSO: a `COSE_Key` on a curve of ISO/IEC 18013-5 Table 22 (RFC 9053,
//! Section 7.1), or an AKP key of an ML-DSA parameter set (RFC 9964 §8.1).

use siros_openid4vp::cbor::Value;

use super::item::Read as _;

use crate::cose::{Curve, SignatureAlgorithm};

use super::error::DeviceKeyFault;

/// The device key: its curve, the algorithm it signs with, and its public key: its point on
/// P-256, which may be in compressed form, or its public bytes. An AKP key has no curve and signs
/// with its ML-DSA parameter set.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DeviceKey {
    point: DevicePoint,
    alg: Option<SignatureAlgorithm>,
    encoded: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum DevicePoint {
    P256(P256Key),
    P256Compressed(CompressedP256),
    /// A key on another curve of Table 22, with its public bytes.
    Other {
        curve: Curve,
        public: Vec<u8>,
    },
    /// An AKP key (RFC 9964 §8.1): no curve; its algorithm is the key's; its `pub`.
    Akp {
        public: Vec<u8>,
    },
}

/// `kty` (RFC 9053, Section 7.1): 2 for an EC2 key, 1 for an OKP key; 7 for an AKP key (RFC 9964
/// §8.1.2).
const EC2: i64 = 2;
const OKP: i64 = 1;
const AKP: i64 = 7;

impl DeviceKey {
    /// `COSE_Key` of a Table 22 curve: `{1: kty, -1: crv, ? 3: alg, ...}`, with the `x` of the
    /// curve's [`Curve::key_length`] and, for an EC2 key, its `y`: as many bytes, or the sign bit
    /// as a boolean (RFC 9053 §7.1.1).
    /// ISO/IEC 18013-5 §9.1.2.4 defines `deviceKey` as an RFC 8152 `COSE_Key`, which admits both. `alg` restricts the key (RFC 9052 §7.1): one of no signature algorithm
    /// leaves it signing nothing, and a signature algorithm its curve does not make is refused
    /// ([`SignatureAlgorithm::made_on`]). Without it the curve's signature algorithm holds, and
    /// X25519 and X448 sign nothing (RFC 9053 §7.1).
    pub(crate) fn read(key: Option<&Value>) -> Result<Self, DeviceKeyFault> {
        let key = key.ok_or(DeviceKeyFault::Absent)?;
        let encoded = siros_openid4vp::cbor::encode(key).map_err(|_| DeviceKeyFault::Encoding)?;
        let (point, alg) = Self::parts(key)?;
        Ok(Self {
            point,
            alg,
            encoded,
        })
    }

    /// The device key of an encoded `COSE_Key`, read as [`Mso::device_key`](super::Mso::device_key)
    /// reads the MSO's: a caller that receives a key as [`DeviceKey::encoded`] writes it, such as
    /// a verifier of the device's signature.
    ///
    /// # Errors
    ///
    /// [`DeviceKeyFault`]: the bytes are no CBOR data item, or the key a rule refuses.
    pub fn of_cose(encoded: &[u8]) -> Result<Self, DeviceKeyFault> {
        let key = siros_openid4vp::cbor::decode(encoded).map_err(|_| DeviceKeyFault::Encoding)?;
        Self::read(Some(&key))
    }

    /// The key's `COSE_Key`, encoded.
    #[must_use]
    pub fn encoded(&self) -> &[u8] {
        &self.encoded
    }

    /// The point and the algorithm of a `COSE_Key`.
    fn parts(key: &Value) -> Result<(DevicePoint, Option<SignatureAlgorithm>), DeviceKeyFault> {
        let int = |label: i64| key.get_int(label).and_then(|v| v.as_int());
        if int(1) == Some(AKP) {
            return Self::akp(key);
        }
        let (curve, kty) = match int(-1) {
            Some(1) => (Curve::P256, EC2),
            Some(2) => (Curve::P384, EC2),
            Some(3) => (Curve::P521, EC2),
            Some(4) => (Curve::X25519, OKP),
            Some(5) => (Curve::X448, OKP),
            Some(6) => (Curve::Ed25519, OKP),
            Some(7) => (Curve::Ed448, OKP),
            Some(256) => (Curve::BrainpoolP256r1, EC2),
            Some(257) => (Curve::BrainpoolP320r1, EC2),
            Some(258) => (Curve::BrainpoolP384r1, EC2),
            Some(259) => (Curve::BrainpoolP512r1, EC2),
            _ => return Err(DeviceKeyFault::Curve),
        };
        if int(1) != Some(kty) {
            return Err(DeviceKeyFault::KeyType);
        }
        let point = if curve == Curve::P256 {
            match key.get_int(-3) {
                Some(Value::Bool(y_odd)) => DevicePoint::P256Compressed(CompressedP256 {
                    x: P256Key::coordinate(key, -2)?,
                    y_odd: *y_odd,
                }),
                _ => DevicePoint::P256(P256Key::read(key)?),
            }
        } else {
            let sized = |label: i64| {
                key.get_int(label)
                    .and_then(|v| v.bytes())
                    .filter(|bytes| bytes.len() == curve.key_length())
            };
            let x = sized(-2).ok_or(DeviceKeyFault::Coordinate)?;
            // RFC 9053 §7.2: an OKP key's public key is its `x`. §7.1.1: an EC2 key's is its
            // point, the SEC 1 encoding of `x` and `y`, or of `x` and the sign bit of `y`.
            let public = match (kty, key.get_int(-3)) {
                (OKP, _) => x.to_vec(),
                (_, Some(Value::Bool(y_odd))) => {
                    let mut point = vec![if *y_odd { 0x03 } else { 0x02 }];
                    point.extend_from_slice(x);
                    point
                }
                _ => {
                    let y = sized(-3).ok_or(DeviceKeyFault::Coordinate)?;
                    let mut point = vec![0x04];
                    point.extend_from_slice(x);
                    point.extend_from_slice(y);
                    point
                }
            };
            DevicePoint::Other { curve, public }
        };
        let alg = match key.get_int(3) {
            Some(stated) => match stated.as_int().and_then(SignatureAlgorithm::parse) {
                Some(alg) if !alg.made_on(curve) => return Err(DeviceKeyFault::Algorithm),
                alg => alg,
            },
            None => signature_algorithm(curve),
        };
        Ok((point, alg))
    }

    /// An AKP `COSE_Key` (RFC 9964 §8.1): `{1: 7, 3: alg, -1: pub}`. `alg` is required and names
    /// the ML-DSA parameter set the key signs with (§8.1.1). `pub` holds the public key, of the
    /// size §5's Table 1 gives the set.
    fn akp(key: &Value) -> Result<(DevicePoint, Option<SignatureAlgorithm>), DeviceKeyFault> {
        let alg = key
            .get_int(3)
            .and_then(|v| v.as_int())
            .and_then(SignatureAlgorithm::parse)
            .ok_or(DeviceKeyFault::Algorithm)?;
        let size = alg.akp_public_length().ok_or(DeviceKeyFault::Algorithm)?;
        let public = key
            .get_int(-1)
            .and_then(|v| v.bytes())
            .ok_or(DeviceKeyFault::Public)?;
        if public.len() != size {
            return Err(DeviceKeyFault::Public);
        }
        Ok((
            DevicePoint::Akp {
                public: public.to_vec(),
            },
            Some(alg),
        ))
    }

    /// The point, on P-256 with both coordinates.
    #[must_use]
    pub fn p256(&self) -> Option<&P256Key> {
        match &self.point {
            DevicePoint::P256(key) => Some(key),
            DevicePoint::P256Compressed(_)
            | DevicePoint::Other { .. }
            | DevicePoint::Akp { .. } => None,
        }
    }

    /// The point, on P-256 in compressed form.
    #[must_use]
    pub fn p256_compressed(&self) -> Option<&CompressedP256> {
        match &self.point {
            DevicePoint::P256Compressed(key) => Some(key),
            DevicePoint::P256(_) | DevicePoint::Other { .. } | DevicePoint::Akp { .. } => None,
        }
    }

    /// The curve; `None` for an AKP key.
    #[must_use]
    pub fn curve(&self) -> Option<Curve> {
        match &self.point {
            DevicePoint::P256(_) | DevicePoint::P256Compressed(_) => Some(Curve::P256),
            DevicePoint::Other { curve, .. } => Some(*curve),
            DevicePoint::Akp { .. } => None,
        }
    }

    /// The public bytes of a key on a curve other than P-256, or of an AKP key: an OKP key's `x`
    /// (RFC 9053 §7.2), an EC2 key's SEC 1 point (§7.1.1), an AKP key's `pub` (RFC 9964 §8.1).
    /// `None` for a P-256 key, whose point [`DeviceKey::p256`] and [`DeviceKey::p256_compressed`]
    /// give.
    #[must_use]
    pub fn public_bytes(&self) -> Option<&[u8]> {
        match &self.point {
            DevicePoint::P256(_) | DevicePoint::P256Compressed(_) => None,
            DevicePoint::Other { public, .. } | DevicePoint::Akp { public } => Some(public),
        }
    }

    /// The algorithm the key signs with. `None` for a key that signs nothing, which authenticates
    /// by device MAC alone (ISO/IEC 18013-5 §9.1.3.5), whose header holds HMAC 256/256.
    #[must_use]
    pub fn algorithm(&self) -> Option<SignatureAlgorithm> {
        self.alg
    }
}

/// The signature algorithm of a curve; `None` on a curve RFC 9053 §7.1 keeps to ECDH.
fn signature_algorithm(curve: Curve) -> Option<SignatureAlgorithm> {
    match curve {
        Curve::P256 | Curve::BrainpoolP256r1 => Some(SignatureAlgorithm::Es256),
        Curve::P384 | Curve::BrainpoolP320r1 | Curve::BrainpoolP384r1 => {
            Some(SignatureAlgorithm::Es384)
        }
        Curve::P521 | Curve::BrainpoolP512r1 => Some(SignatureAlgorithm::Es512),
        Curve::Ed25519 | Curve::Ed448 => Some(SignatureAlgorithm::EdDsa),
        Curve::X25519 | Curve::X448 => None,
    }
}

/// Why bytes are no P-256 key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error, siros_explain::Explain)]
#[error("{}", self.code())]
pub enum PointError {
    /// The bytes are not an uncompressed SEC 1 point of 32-byte coordinates.
    #[explain(id = "stored.point_error.not_uncompressed")]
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

/// A P-256 public key: its coordinates, big-endian.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct P256Key {
    x: [u8; 32],
    y: [u8; 32],
}

impl P256Key {
    /// The key of the big-endian coordinates `x` and `y`.
    #[must_use]
    pub fn new(x: [u8; 32], y: [u8; 32]) -> Self {
        Self { x, y }
    }

    /// The x-coordinate.
    #[must_use]
    pub fn x(&self) -> &[u8; 32] {
        &self.x
    }

    /// The y-coordinate.
    #[must_use]
    pub fn y(&self) -> &[u8; 32] {
        &self.y
    }

    /// The key of the uncompressed SEC 1 point `point`: `0x04`, then x and y.
    ///
    /// # Errors
    ///
    /// [`PointError::NotUncompressed`] for another encoding.
    pub fn from_sec1(point: &[u8]) -> Result<Self, PointError> {
        let [0x04, coordinates @ ..] = point else {
            return Err(PointError::NotUncompressed);
        };
        let (x, y) = coordinates
            .split_first_chunk::<32>()
            .ok_or(PointError::NotUncompressed)?;
        let y = <[u8; 32]>::try_from(y).map_err(|_| PointError::NotUncompressed)?;
        Ok(Self { x: *x, y })
    }

    /// The uncompressed SEC 1 point.
    #[must_use]
    pub fn sec1(&self) -> [u8; 65] {
        let mut point = [0x04; 65];
        for (to, from) in point.iter_mut().skip(1).zip(self.x.iter().chain(&self.y)) {
            *to = *from;
        }
        point
    }

    /// The coordinates of a `COSE_Key`: `{-2: x, -3: y}`.
    fn read(key: &Value) -> Result<Self, DeviceKeyFault> {
        Ok(Self {
            x: Self::coordinate(key, -2)?,
            y: Self::coordinate(key, -3)?,
        })
    }

    /// The 32-byte coordinate of a `COSE_Key` under `label`.
    fn coordinate(key: &Value, label: i64) -> Result<[u8; 32], DeviceKeyFault> {
        key.get_int(label)
            .and_then(|v| v.bytes())
            .and_then(|c| <[u8; 32]>::try_from(c).ok())
            .ok_or(DeviceKeyFault::Coordinate)
    }
}

/// A P-256 public key in compressed form (RFC 9053 §7.1.1): x, big-endian, and the sign bit of
/// y. The x of a valid key is that of a point on the curve; a reader decompresses it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CompressedP256 {
    x: [u8; 32],
    y_odd: bool,
}

impl CompressedP256 {
    /// The x-coordinate.
    #[must_use]
    pub fn x(&self) -> &[u8; 32] {
        &self.x
    }

    /// Whether y is odd: `-3` is `true`.
    #[must_use]
    pub fn y_odd(&self) -> bool {
        self.y_odd
    }

    /// The compressed SEC 1 point: `0x03` for an odd y, else `0x02`, then x.
    #[must_use]
    pub fn sec1(&self) -> [u8; 33] {
        let mut point = [if self.y_odd { 0x03 } else { 0x02 }; 33];
        for (to, from) in point.iter_mut().skip(1).zip(self.x.iter()) {
            *to = *from;
        }
        point
    }
}
