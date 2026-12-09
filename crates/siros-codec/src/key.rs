//! Public keys that carry their algorithm: a holder's device key or `cnf` key.
//!
//! The key type is data: a key is an EC2 key on a named curve, an OKP key on a named `crv`
//! (RFC 8037, Section 2) or an AKP key on a named `alg` (RFC 9964, Section 3) — another key
//! type is another variant of [`PublicKey`], never a reshaped EC key. No key material has a
//! fixed size in the type; the curve or the parameter set gives it.
//!
//! Every variant knows both wire forms of its key, the JWK (RFC 7517) and the `COSE_Key`
//! (RFC 9053, Section 13; RFC 9964, Section 8.1), and [`rfc7638_thumbprint`] is the one JWK
//! SHA-256 thumbprint (RFC 7638) every site that names a key by its thumbprint calls,
//! whatever the key type.

use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::base64url;
use crate::cbor::{Item, Value as Cbor};
use crate::signature::SignatureAlgorithm;
use crate::Base64Error;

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

/// A named `crv` of an OKP key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OkpCurve {
    /// `Ed25519`.
    Ed25519,
    /// `Ed448`.
    Ed448,
}

impl OkpCurve {
    /// Every curve this crate knows.
    pub const ALL: [Self; 2] = [Self::Ed25519, Self::Ed448];

    /// The JWK `crv` (RFC 8037, Section 3.1).
    #[must_use]
    pub const fn jwk_crv(self) -> &'static str {
        match self {
            Self::Ed25519 => "Ed25519",
            Self::Ed448 => "Ed448",
        }
    }

    /// The curve whose JWK `crv` is `crv`.
    #[must_use]
    pub fn from_jwk_crv(crv: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|c| c.jwk_crv() == crv)
    }

    /// The COSE `crv` (RFC 9053, Section 7.1).
    #[must_use]
    pub const fn cose_crv(self) -> i64 {
        match self {
            Self::Ed25519 => 6,
            Self::Ed448 => 7,
        }
    }

    /// The curve whose COSE `crv` is `crv`.
    #[must_use]
    pub fn from_cose_crv(crv: i64) -> Option<Self> {
        Self::ALL.into_iter().find(|c| c.cose_crv() == crv)
    }

    /// The bytes of the public key (RFC 8032, Sections 5.1.1 and 5.2.1).
    #[must_use]
    pub const fn public_length(self) -> usize {
        match self {
            Self::Ed25519 => 32,
            Self::Ed448 => 57,
        }
    }

    /// The signature algorithm of a key on the curve (RFC 9053, Section 2): Ed25519 for
    /// `Ed25519`, Ed448 for `Ed448`.
    #[must_use]
    pub const fn algorithm(self) -> SignatureAlgorithm {
        match self {
            Self::Ed25519 => SignatureAlgorithm::Ed25519,
            Self::Ed448 => SignatureAlgorithm::Ed448,
        }
    }
}

/// An ML-DSA parameter set: the `alg` of an AKP key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MlDsa {
    /// `ML-DSA-44`.
    MlDsa44,
    /// `ML-DSA-65`.
    MlDsa65,
    /// `ML-DSA-87`.
    MlDsa87,
}

impl MlDsa {
    /// Every parameter set this crate knows.
    pub const ALL: [Self; 3] = [Self::MlDsa44, Self::MlDsa65, Self::MlDsa87];

    /// The JOSE `alg` (RFC 9964, Section 8.1.4).
    #[must_use]
    pub const fn jose_alg(self) -> &'static str {
        match self {
            Self::MlDsa44 => "ML-DSA-44",
            Self::MlDsa65 => "ML-DSA-65",
            Self::MlDsa87 => "ML-DSA-87",
        }
    }

    /// The parameter set whose JOSE `alg` is `alg`.
    #[must_use]
    pub fn from_jose_alg(alg: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|a| a.jose_alg() == alg)
    }

    /// The COSE algorithm value (RFC 9964, Section 8.1.1).
    #[must_use]
    pub const fn cose_alg(self) -> i64 {
        match self {
            Self::MlDsa44 => -48,
            Self::MlDsa65 => -49,
            Self::MlDsa87 => -50,
        }
    }

    /// The parameter set whose COSE algorithm value is `alg`.
    #[must_use]
    pub fn from_cose_alg(alg: i64) -> Option<Self> {
        Self::ALL.into_iter().find(|a| a.cose_alg() == alg)
    }

    /// The bytes of the public key (RFC 9964, Section 5, Table 1).
    #[must_use]
    pub const fn public_length(self) -> usize {
        match self {
            Self::MlDsa44 => 1312,
            Self::MlDsa65 => 1952,
            Self::MlDsa87 => 2592,
        }
    }

    /// The signature algorithm of a key on the parameter set.
    #[must_use]
    pub const fn algorithm(self) -> SignatureAlgorithm {
        match self {
            Self::MlDsa44 => SignatureAlgorithm::MlDsa44,
            Self::MlDsa65 => SignatureAlgorithm::MlDsa65,
            Self::MlDsa87 => SignatureAlgorithm::MlDsa87,
        }
    }
}

/// Why bytes are no public key of their type's size.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
#[error("{}", self.code())]
pub enum KeySizeError {
    /// The bytes are not the size the curve or the parameter set gives its public key.
    Size,
}

impl KeySizeError {
    /// A stable identifier.
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            Self::Size => "key_size",
        }
    }
}

/// An OKP public key: its `crv` and its public key bytes.
///
/// The JWK `x` and the COSE label -2 carry the public key itself (RFC 8037, Section 2;
/// RFC 9053, Section 13.2) — one byte string, never a coordinate pair.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct OkpKey {
    curve: OkpCurve,
    x: Vec<u8>,
}

impl OkpKey {
    /// The key on `curve` with the public key `x`.
    ///
    /// # Errors
    ///
    /// [`KeySizeError::Size`] when `x` is not the size the curve gives its public key.
    pub fn new(curve: OkpCurve, x: &[u8]) -> Result<Self, KeySizeError> {
        if x.len() != curve.public_length() {
            return Err(KeySizeError::Size);
        }
        Ok(Self {
            curve,
            x: x.to_vec(),
        })
    }

    /// The curve.
    #[must_use]
    pub fn curve(&self) -> OkpCurve {
        self.curve
    }

    /// The public key, the JWK `x` (RFC 8037, Section 2).
    #[must_use]
    pub fn x(&self) -> &[u8] {
        &self.x
    }
}

/// An AKP public key: its ML-DSA parameter set and its public key bytes.
///
/// The JWK `pub` and the COSE label -1 carry the public key itself (RFC 9964, Sections 3 and
/// 8.1.3). The `alg` member is required and carries the key's algorithm (RFC 9964,
/// Section 3): an AKP key is its algorithm, never a key without one.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct AkpKey {
    algorithm: MlDsa,
    public: Vec<u8>,
}

impl AkpKey {
    /// The key on `algorithm` with the public key `public`.
    ///
    /// # Errors
    ///
    /// [`KeySizeError::Size`] when `public` is not the size the parameter set gives its
    /// public key (RFC 9964, Section 5, Table 1).
    pub fn new(algorithm: MlDsa, public: &[u8]) -> Result<Self, KeySizeError> {
        if public.len() != algorithm.public_length() {
            return Err(KeySizeError::Size);
        }
        Ok(Self {
            algorithm,
            public: public.to_vec(),
        })
    }

    /// The ML-DSA parameter set.
    #[must_use]
    pub fn algorithm(&self) -> MlDsa {
        self.algorithm
    }

    /// The public key, the JWK `pub` (RFC 9964, Section 3).
    #[must_use]
    pub fn public(&self) -> &[u8] {
        &self.public
    }
}

/// A byte member of a key's JWK or `COSE_Key` form that a fault is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeyMember {
    /// The EC2 `x` coordinate or the OKP public key: JWK `x`, COSE label -2.
    X,
    /// The EC2 `y` coordinate: JWK `y`, COSE label -3.
    Y,
    /// The AKP public key: JWK `pub`, COSE label -1.
    Pub,
}

impl KeyMember {
    /// The member's JWK name.
    #[must_use]
    pub const fn jwk_name(self) -> &'static str {
        match self {
            Self::X => "x",
            Self::Y => "y",
            Self::Pub => "pub",
        }
    }
}

/// Why a byte member of a key's form is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
#[error("{}", self.code())]
pub enum KeyMemberFault {
    /// It is absent, or is not the text a JWK carries it in or the byte string a `COSE_Key`
    /// does.
    Absent,
    /// The JWK member is not base64url (RFC 7515, Section 2).
    Base64(#[source] Base64Error),
    /// The bytes are not the size the key type gives the member.
    Length(usize),
}

impl KeyMemberFault {
    /// A stable identifier.
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            Self::Absent => "key_member_absent",
            Self::Base64(_) => "key_member_base64",
            Self::Length(_) => "key_member_length",
        }
    }
}

/// Why a JWK or a `COSE_Key` is no public key this crate reads.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{}", self.code())]
pub enum KeyFault {
    /// The key type is none of EC2 (JWK `kty` `EC`, COSE `kty` 2 — RFC 7518, Section 6.2),
    /// OKP (`OKP`, 1 — RFC 8037, Section 2) and AKP (`AKP`, 7 — RFC 9964, Section 8.1.2).
    KeyType,
    /// The `crv` names no curve the key type reads (RFC 7518, Section 6.2.1.1; RFC 8037,
    /// Section 5).
    Curve,
    /// The AKP `alg` names no ML-DSA parameter set (RFC 9964, Section 5).
    Algorithm,
    /// A byte member the key type requires.
    Member(KeyMember, KeyMemberFault),
}

impl KeyFault {
    /// A stable identifier.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::KeyType => "key_type",
            Self::Curve => "key_curve",
            Self::Algorithm => "key_algorithm",
            Self::Member(..) => "key_member",
        }
    }
}

/// A public key of any key type, with the signature algorithm it verifies.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum PublicKey {
    /// An EC2 key (JWK `kty` `EC`, COSE `kty` 2).
    Ec2(EcKey),
    /// An OKP key (JWK `kty` `OKP`, COSE `kty` 1; RFC 8037, Section 2).
    Okp(OkpKey),
    /// An AKP key (JWK `kty` `AKP`, COSE `kty` 7; RFC 9964, Section 3).
    Akp(AkpKey),
}

impl PublicKey {
    /// The signature algorithm the key verifies.
    #[must_use]
    pub fn algorithm(&self) -> SignatureAlgorithm {
        match self {
            Self::Ec2(key) => key.curve().algorithm(),
            Self::Okp(key) => key.curve().algorithm(),
            Self::Akp(key) => key.algorithm().algorithm(),
        }
    }

    /// The EC2 key, for code that only an EC2 key serves.
    #[must_use]
    pub fn as_ec(&self) -> Option<&EcKey> {
        match self {
            Self::Ec2(key) => Some(key),
            _ => None,
        }
    }

    /// The OKP key, for code that only an OKP key serves.
    #[must_use]
    pub fn as_okp(&self) -> Option<&OkpKey> {
        match self {
            Self::Okp(key) => Some(key),
            _ => None,
        }
    }

    /// The AKP key, for code that only an AKP key serves.
    #[must_use]
    pub fn as_akp(&self) -> Option<&AkpKey> {
        match self {
            Self::Akp(key) => Some(key),
            _ => None,
        }
    }

    /// The public key of the JWK `jwk`: an EC2 key (`kty` `EC`, RFC 7518, Section 6.2.1), an
    /// OKP key (`OKP`, RFC 8037, Section 2) or an AKP key (`AKP`, RFC 9964, Section 3).
    ///
    /// # Errors
    ///
    /// [`KeyFault`] for any other `kty`, a `crv` or `alg` no known key carries, or a byte
    /// member that is absent, not base64url, or not the size its type gives it.
    pub fn from_jwk(jwk: &Value) -> Result<Self, KeyFault> {
        let text = |name: &str| jwk.get(name).and_then(Value::as_str);
        match text("kty") {
            Some("EC") => {
                let curve = text("crv")
                    .and_then(EcCurve::from_jwk_crv)
                    .ok_or(KeyFault::Curve)?;
                let length = curve.coordinate_length();
                let x = jwk_member(jwk, "x", KeyMember::X, length)?;
                let y = jwk_member(jwk, "y", KeyMember::Y, length)?;
                EcKey::new(curve, &x, &y)
                    .map_err(|_| KeyFault::Member(KeyMember::X, KeyMemberFault::Length(x.len())))
                    .map(Self::Ec2)
            }
            Some("OKP") => {
                let curve = text("crv")
                    .and_then(OkpCurve::from_jwk_crv)
                    .ok_or(KeyFault::Curve)?;
                let x = jwk_member(jwk, "x", KeyMember::X, curve.public_length())?;
                OkpKey::new(curve, &x)
                    .map_err(|_| KeyFault::Member(KeyMember::X, KeyMemberFault::Length(x.len())))
                    .map(Self::Okp)
            }
            Some("AKP") => {
                let algorithm = text("alg")
                    .and_then(MlDsa::from_jose_alg)
                    .ok_or(KeyFault::Algorithm)?;
                let public = jwk_member(jwk, "pub", KeyMember::Pub, algorithm.public_length())?;
                AkpKey::new(algorithm, &public)
                    .map_err(|_| {
                        KeyFault::Member(KeyMember::Pub, KeyMemberFault::Length(public.len()))
                    })
                    .map(Self::Akp)
            }
            _ => Err(KeyFault::KeyType),
        }
    }

    /// The JWK of the key, its public members only, base64url (RFC 7517): `{kty, crv, x, y}`
    /// for an EC2 key (RFC 7518, Section 6.2.1), `{kty, crv, x}` for an OKP key (RFC 8037,
    /// Section 2), `{kty, alg, pub}` for an AKP key (RFC 9964, Section 3).
    #[must_use]
    pub fn to_jwk(&self) -> Value {
        let b64 = |bytes: &[u8]| Value::String(base64url::encode(bytes).into_string());
        match self {
            Self::Ec2(key) => serde_json::json!({
                "kty": "EC",
                "crv": key.curve().jwk_crv(),
                "x": b64(key.x()),
                "y": b64(key.y()),
            }),
            Self::Okp(key) => serde_json::json!({
                "kty": "OKP",
                "crv": key.curve().jwk_crv(),
                "x": b64(key.x()),
            }),
            Self::Akp(key) => serde_json::json!({
                "kty": "AKP",
                "alg": key.algorithm().jose_alg(),
                "pub": b64(key.public()),
            }),
        }
    }

    /// The public key of the `COSE_Key` `key`: an EC2 key (`kty` 2, RFC 9053, Section 13.1),
    /// an OKP key (`kty` 1, RFC 9053, Section 13.2) or an AKP key (`kty` 7, RFC 9964,
    /// Section 8.1.2).
    ///
    /// # Errors
    ///
    /// [`KeyFault`] for any other `kty`, a `crv` or `alg` no known key carries, or a byte
    /// member that is absent or not the size its type gives it.
    pub fn from_cose_key(key: &Item<'_>) -> Result<Self, KeyFault> {
        match key.get_int(1).and_then(Item::as_int) {
            Some(2) => {
                let curve = key
                    .get_int(-1)
                    .and_then(Item::as_int)
                    .and_then(EcCurve::from_cose_crv)
                    .ok_or(KeyFault::Curve)?;
                let length = curve.coordinate_length();
                let x = cose_member(key, -2, KeyMember::X, length)?;
                let y = cose_member(key, -3, KeyMember::Y, length)?;
                EcKey::new(curve, &x, &y)
                    .map_err(|_| KeyFault::Member(KeyMember::X, KeyMemberFault::Length(x.len())))
                    .map(Self::Ec2)
            }
            Some(1) => {
                let curve = key
                    .get_int(-1)
                    .and_then(Item::as_int)
                    .and_then(OkpCurve::from_cose_crv)
                    .ok_or(KeyFault::Curve)?;
                let x = cose_member(key, -2, KeyMember::X, curve.public_length())?;
                OkpKey::new(curve, &x)
                    .map_err(|_| KeyFault::Member(KeyMember::X, KeyMemberFault::Length(x.len())))
                    .map(Self::Okp)
            }
            Some(7) => {
                let algorithm = key
                    .get_int(3)
                    .and_then(Item::as_int)
                    .and_then(MlDsa::from_cose_alg)
                    .ok_or(KeyFault::Algorithm)?;
                let public = cose_member(key, -1, KeyMember::Pub, algorithm.public_length())?;
                AkpKey::new(algorithm, &public)
                    .map_err(|_| {
                        KeyFault::Member(KeyMember::Pub, KeyMemberFault::Length(public.len()))
                    })
                    .map(Self::Akp)
            }
            _ => Err(KeyFault::KeyType),
        }
    }

    /// The `COSE_Key` of the key, its public members only (RFC 9053, Section 13; RFC 9964,
    /// Section 8.1): `{1: 2, -1: crv, -2: x, -3: y}` for an EC2 key, `{1: 1, -1: crv,
    /// -2: x}` for an OKP key, `{1: 7, 3: alg, -1: pub}` for an AKP key.
    #[must_use]
    pub fn to_cose_key(&self) -> Cbor {
        // The COSE label of an integer value: negative labels as major type 1.
        let label = |value: i64| {
            if value < 0 {
                Cbor::Negative((-1 - value) as u64)
            } else {
                Cbor::Unsigned(value as u64)
            }
        };
        match self {
            Self::Ec2(key) => Cbor::Map(vec![
                (label(1), label(2)),
                (label(-1), label(key.curve().cose_crv())),
                (label(-2), Cbor::Bytes(key.x().to_vec())),
                (label(-3), Cbor::Bytes(key.y().to_vec())),
            ]),
            Self::Okp(key) => Cbor::Map(vec![
                (label(1), label(1)),
                (label(-1), label(key.curve().cose_crv())),
                (label(-2), Cbor::Bytes(key.x().to_vec())),
            ]),
            Self::Akp(key) => Cbor::Map(vec![
                (label(1), label(7)),
                (label(3), label(key.algorithm().cose_alg())),
                (label(-1), Cbor::Bytes(key.public().to_vec())),
            ]),
        }
    }
}

impl From<EcKey> for PublicKey {
    fn from(key: EcKey) -> Self {
        Self::Ec2(key)
    }
}

impl From<OkpKey> for PublicKey {
    fn from(key: OkpKey) -> Self {
        Self::Okp(key)
    }
}

impl From<AkpKey> for PublicKey {
    fn from(key: AkpKey) -> Self {
        Self::Akp(key)
    }
}

/// The JWK member `name`, base64url of exactly `length` bytes, as the byte member `member`.
fn jwk_member(
    jwk: &Value,
    name: &str,
    member: KeyMember,
    length: usize,
) -> Result<Vec<u8>, KeyFault> {
    jwk.get(name)
        .and_then(Value::as_str)
        .ok_or(KeyMemberFault::Absent)
        .and_then(|text| base64url::decode(text).map_err(KeyMemberFault::Base64))
        .and_then(|bytes| {
            if bytes.len() == length {
                Ok(bytes)
            } else {
                Err(KeyMemberFault::Length(bytes.len()))
            }
        })
        .map_err(|fault| KeyFault::Member(member, fault))
}

/// The `COSE_Key` byte-string member at `label`, of exactly `length` bytes, as `member`.
fn cose_member(
    key: &Item<'_>,
    label: i64,
    member: KeyMember,
    length: usize,
) -> Result<Vec<u8>, KeyFault> {
    key.get_int(label)
        .and_then(Item::as_bytes)
        .ok_or(KeyMemberFault::Absent)
        .and_then(|bytes| {
            if bytes.len() == length {
                Ok(bytes.to_vec())
            } else {
                Err(KeyMemberFault::Length(bytes.len()))
            }
        })
        .map_err(|fault| KeyFault::Member(member, fault))
}

/// Why a JWK has no RFC 7638 thumbprint.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ThumbprintFault {
    /// The `kty` is none of the key types whose required members a thumbprint hashes: EC,
    /// RSA and `oct` (RFC 7638, Section 3.2), OKP (RFC 8037, Section 2) and AKP (RFC 9964,
    /// Section 6).
    #[error("no thumbprint members for the key type {kty:?} (RFC 7638, Section 3.2)")]
    KeyType {
        /// The `kty`, as the JWK carries it — `""` when the JWK has none.
        kty: String,
    },
    /// A member the key type's thumbprint hashes is missing.
    #[error("the {kty:?} JWK has no {member:?} member (RFC 7638, Section 3.2)")]
    Member {
        /// The `kty`.
        kty: String,
        /// The missing member.
        member: String,
    },
    /// The canonical form does not serialize: a member no JSON writer takes (RFC 7638,
    /// Section 3.3).
    #[error("the canonical form does not serialize: {0}")]
    Serialize(String),
}

impl ThumbprintFault {
    /// A stable identifier.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::KeyType { .. } => "thumbprint_key_type",
            Self::Member { .. } => "thumbprint_member",
            Self::Serialize(_) => "thumbprint_serialize",
        }
    }
}

/// The JWK SHA-256 thumbprint (RFC 7638): the digest of the key's required members only, in
/// lexicographic order, with no whitespace — the one thumbprint helper every site that names
/// a key by its RFC 7638 thumbprint calls, whatever the key type.
///
/// The required members are the key type's own: EC, RSA and `oct` per RFC 7638, Section 3.2,
/// OKP per RFC 8037, Section 2 (`crv`, `kty`, `x`), AKP per RFC 9964, Section 6 (`alg`,
/// `kty`, `pub`). A JWK of any other key type has no thumbprint, and a JWK missing one of
/// its type's members has no thumbprint at all — never one over the members that remain.
///
/// # Errors
///
/// [`ThumbprintFault`] for a key type whose members no thumbprint names, a missing member,
/// or a canonical form no serializer writes.
pub fn rfc7638_thumbprint(jwk: &Value) -> Result<[u8; 32], ThumbprintFault> {
    let text = |name: &str| jwk.get(name).and_then(Value::as_str);
    let kty = text("kty").unwrap_or_default().to_owned();
    let required: &[&str] = match kty.as_str() {
        "EC" => &["crv", "kty", "x", "y"],
        "RSA" => &["e", "kty", "n"],
        "oct" => &["k", "kty"],
        "OKP" => &["crv", "kty", "x"],
        "AKP" => &["alg", "kty", "pub"],
        _ => return Err(ThumbprintFault::KeyType { kty }),
    };
    // The canonical form (RFC 7638, Sections 3.1 and 3.3): the required members only, in
    // their lexicographic order — the table above is that order — with no whitespace, and
    // every one of them present. The members are inserted in that order and serialized by
    // serde_json, so the bytes are the same whatever map type the build carries, and a member
    // needing escaping is written escaped, not mangled.
    let mut canonical = serde_json::Map::with_capacity(required.len());
    for name in required {
        let member = jwk
            .get(name)
            .cloned()
            .ok_or_else(|| ThumbprintFault::Member {
                kty: kty.clone(),
                member: (*name).to_owned(),
            })?;
        canonical.insert((*name).to_owned(), member);
    }
    let bytes = serde_json::to_vec(&Value::Object(canonical))
        .map_err(|fault| ThumbprintFault::Serialize(fault.to_string()))?;
    Ok(Sha256::digest(&bytes).into())
}
