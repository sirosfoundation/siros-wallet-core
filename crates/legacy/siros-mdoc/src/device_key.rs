//! The device key of the MSO: an EC2 `COSE_Key` on P-256 or P-384 (RFC 9053, Section 7.1).

use siros_codec::cbor::Item;
use siros_codec::key::{EcCurve, EcKey, PublicKey};

use crate::error::DeviceKeyFault;

/// `COSE_Key` of an EC2 key: `{1: 2, -1: crv, -2: x, -3: y}`, `crv` 1 (P-256) or 2 (P-384)
/// with coordinates of the curve's size (RFC 9053, Section 7.1.1).
pub(crate) fn read(key: Option<&Item<'_>>) -> Result<PublicKey, DeviceKeyFault> {
    let key = key.ok_or(DeviceKeyFault::Absent)?;
    let int = |label: i64| key.get_int(label).and_then(Item::as_int);
    if int(1) != Some(2) {
        return Err(DeviceKeyFault::KeyType);
    }
    let curve = int(-1)
        .and_then(EcCurve::from_cose_crv)
        .ok_or(DeviceKeyFault::Curve)?;
    let coordinate = |label: i64| key.get_int(label).and_then(Item::as_bytes);
    let (Some(x), Some(y)) = (coordinate(-2), coordinate(-3)) else {
        return Err(DeviceKeyFault::Coordinate);
    };
    EcKey::new(curve, x, y)
        .map(PublicKey::Ec2)
        .map_err(|_| DeviceKeyFault::Coordinate)
}
