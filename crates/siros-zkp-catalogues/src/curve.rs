//! The curves of a circuit: the curve of the issuer's key and the curve of the device key it
//! is built for, as the circuit catalog records them (go-zk-circuits `catalog/manifest.json`,
//! the `params` of an entry).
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

/// Why a catalog entry's `params` name no pair of curves.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CatalogCurveError {
    /// The member is not a string.
    #[error("`{0}` is not a string")]
    NotText(&'static str),
    /// The member names a curve this crate does not know.
    #[error("`{0}` names the curve {1:?}, which this crate does not know")]
    Unknown(&'static str, String),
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
