//! The curves of a circuit: the curve of the issuer's key and the curve of the device key it
//! is built for, as the circuit catalog records them (go-zk-circuits `catalog/manifest.json`):
//! the top-level `issuerAlg`/`deviceAlg` of every entry (go-zk-circuits#49, fully-specified
//! identifiers per RFC 9864), with the `params` members of entries written before them.
//!
//! A credential is ZK-eligible only when a system of the rulebook has a circuit for its pair
//! of curves. No curve is assumed: a pair no system lists is refused, never proved with a
//! circuit for another curve.

use serde_json::{Map, Value};

/// An elliptic curve a circuit is built for, by the name the catalog gives it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Curve {
    /// P-256 (NIST P-256, `secp256r1`).
    P256,
    /// P-384 (NIST P-384, `secp384r1`).
    P384,
}

impl Curve {
    /// Every curve a catalog entry may name.
    pub const ALL: [Self; 2] = [Self::P256, Self::P384];

    /// The name in the catalog: the JOSE `crv` (RFC 7518, Section 6.2.1.1).
    #[must_use]
    pub const fn catalog_name(self) -> &'static str {
        match self {
            Self::P256 => "P-256",
            Self::P384 => "P-384",
        }
    }

    /// The curve the catalog names `name`.
    #[must_use]
    pub fn of_catalog_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|c| c.catalog_name() == name)
    }

    /// The curve of the ECDSA COSE algorithm `value` (RFC 9053, Section 2.1): P-256 for ES256
    /// (-7), P-384 for ES384 (-35). `None` for any other algorithm.
    #[must_use]
    pub const fn of_cose_algorithm(value: i64) -> Option<Self> {
        match value {
            -7 => Some(Self::P256),
            -35 => Some(Self::P384),
            _ => None,
        }
    }
}

impl Curve {
    /// The curve a fully-specified signature identifier (RFC 9864) of the catalog's
    /// vocabulary names (go-zk-circuits `pkg/sigalg/algorithms.json`, served at
    /// `GET /v1/algorithms.json`): `ESP256` for P-256, `ESP384` for P-384. `None` for
    /// every other identifier: `ESP512`'s P-521, `ES256K`'s secp256k1, the Brainpool
    /// `ESB*`, the Edwards, RSA and ML-DSA families name curves and keys this crate
    /// does not model yet. A `None` is refused, never read as P-256.
    #[must_use]
    pub fn of_sigalg(name: &str) -> Option<Self> {
        match name {
            "ESP256" => Some(Self::P256),
            "ESP384" => Some(Self::P384),
            _ => None,
        }
    }
}

/// The curves a circuit is built for: the issuer's key, which signs the MSO, and the device
/// key, which signs the session. They may differ (a P-384 issuer with a P-256 device key).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CircuitCurves {
    /// The curve of the issuer's key.
    pub issuer: Curve,
    /// The curve of the device key.
    pub device: Curve,
}

/// The catalog member that names the issuer's curve.
pub const ISSUER_CURVE: &str = "issuer_curve";
/// The catalog member that names the device key's curve.
pub const DEVICE_CURVE: &str = "device_curve";
/// The catalog member that names one curve for both keys, in entries written before the
/// catalog recorded the two apart.
pub const CURVE: &str = "curve";

/// The top-level catalog member that names the issuer's signature algorithm, a
/// fully-specified identifier (RFC 9864) such as `ESP256` (go-zk-circuits#49).
pub const ISSUER_ALG: &str = "issuerAlg";
/// The top-level catalog member that names the device key's signature algorithm.
pub const DEVICE_ALG: &str = "deviceAlg";
/// The catalog member that carries an entry's parameters, where the curve members of
/// entries written before the algorithms live.
pub const CATALOG_PARAMS: &str = "params";

/// Why a catalog entry's `params` name no pair of curves.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CatalogCurveError {
    /// The member is not a string.
    #[error("`{0}` is not a string")]
    NotText(&'static str),
    /// The member names a curve this crate does not know.
    #[error("`{0}` names the curve {1:?}, which this crate does not know")]
    Unknown(&'static str, String),
    /// The top-level algorithm member names an algorithm no curve of this crate backs.
    #[error("`{0}` names the algorithm {1:?}, which names no curve this crate knows")]
    AlgorithmUnknown(&'static str, String),
    /// One of the pair of top-level algorithm members is present without the other.
    #[error("`{0}` names an algorithm while its pair member is absent")]
    Unpaired(&'static str),
    /// The entry names a mixed pair of algorithms, which the catalog's consumer rule
    /// refuses until the mixed-pair decision (sirosfoundation/go-zk-circuits#48).
    #[error("the entry names the mixed pair {issuer}/{device}, which the catalog's consumer rule refuses")]
    MixedPair {
        /// The issuer's fully-specified identifier.
        issuer: String,
        /// The device key's fully-specified identifier.
        device: String,
    },
}

impl CircuitCurves {
    /// P-256 for the issuer and for the device: every circuit catalogued before the catalog
    /// recorded curves.
    pub const P256: Self = Self {
        issuer: Curve::P256,
        device: Curve::P256,
    };

    /// The curves of the catalog entry whose `params` are `params`: [`ISSUER_CURVE`] and
    /// [`DEVICE_CURVE`] (sirosfoundation/go-zk-circuits#48). Either one, when absent, is the
    /// entry's single [`CURVE`], and P-256 when that is absent too.
    ///
    /// # Errors
    ///
    /// [`CatalogCurveError`]: a member that is present and names no curve this crate knows.
    /// It is refused rather than read as P-256.
    pub fn from_catalog(params: &Map<String, Value>) -> Result<Self, CatalogCurveError> {
        let named = |member: &'static str| {
            params
                .get(member)
                .map(|value| match value {
                    Value::String(name) => Curve::of_catalog_name(name)
                        .ok_or_else(|| CatalogCurveError::Unknown(member, name.clone())),
                    _ => Err(CatalogCurveError::NotText(member)),
                })
                .transpose()
        };
        let both = named(CURVE)?.unwrap_or(Curve::P256);
        Ok(Self {
            issuer: named(ISSUER_CURVE)?.unwrap_or(both),
            device: named(DEVICE_CURVE)?.unwrap_or(both),
        })
    }
}

impl CircuitCurves {
    /// The curves of the catalog entry `entry`: its top-level [`ISSUER_ALG`] and
    /// [`DEVICE_ALG`] (sirosfoundation/go-zk-circuits#49), fully-specified identifiers
    /// (RFC 9864) mapped by [`Curve::of_sigalg`]. An entry that names neither falls
    /// back to its [`CATALOG_PARAMS`] as [`Self::from_catalog`] reads them.
    ///
    /// A mixed pair — an `ESP384` issuer with an `ESP256` device key — is refused
    /// ([`CatalogCurveError::MixedPair`]) until the catalog decides whether such
    /// circuits prove both fields natively or emulate one (go-zk-circuits#48); the
    /// caller names the entry.
    ///
    /// # Errors
    ///
    /// [`CatalogCurveError`]: an algorithm member that is no string, names no curve
    /// this crate knows, or comes without its pair; or a mixed pair.
    pub fn of_entry(entry: &Map<String, Value>) -> Result<Self, CatalogCurveError> {
        let alg = |member: &'static str| {
            entry
                .get(member)
                .map(|value| match value {
                    Value::String(name) => Curve::of_sigalg(name)
                        .ok_or_else(|| CatalogCurveError::AlgorithmUnknown(member, name.clone())),
                    _ => Err(CatalogCurveError::NotText(member)),
                })
                .transpose()
        };
        match (alg(ISSUER_ALG)?, alg(DEVICE_ALG)?) {
            (None, None) => {
                let empty = Map::new();
                let params = entry
                    .get(CATALOG_PARAMS)
                    .and_then(Value::as_object)
                    .unwrap_or(&empty);
                Self::from_catalog(params)
            }
            (Some(curve), Some(device)) => {
                if curve == device {
                    return Ok(Self {
                        issuer: curve,
                        device,
                    });
                }
                let name = |member: &'static str| {
                    entry
                        .get(member)
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_owned()
                };
                Err(CatalogCurveError::MixedPair {
                    issuer: name(ISSUER_ALG),
                    device: name(DEVICE_ALG),
                })
            }
            (Some(_), None) => Err(CatalogCurveError::Unpaired(ISSUER_ALG)),
            (None, Some(_)) => Err(CatalogCurveError::Unpaired(DEVICE_ALG)),
        }
    }
}
