//! The device key of the MSO: a `COSE_Key` of an EC2, OKP or AKP key (RFC 9053, Section 13;
//! RFC 9964, Section 8.1).

use siros_codec::cbor::Item;
use siros_codec::key::{KeyFault, PublicKey};

use crate::error::DeviceKeyFault;

/// `COSE_Key` of a public key: an EC2 key `{1: 2, -1: crv, -2: x, -3: y}` (RFC 9053,
/// Section 13.1), an OKP key `{1: 1, -1: crv, -2: x}` (RFC 9053, Section 13.2), an AKP key
/// `{1: 7, 3: alg, -1: pub}` (RFC 9964, Section 8.1) — read by the one reader of the codec's
/// key module, never a copy of it here.
pub(crate) fn read(key: Option<&Item<'_>>) -> Result<PublicKey, DeviceKeyFault> {
    let key = key.ok_or(DeviceKeyFault::Absent)?;
    PublicKey::from_cose_key(key).map_err(|fault| match fault {
        KeyFault::KeyType => DeviceKeyFault::KeyType,
        KeyFault::Curve => DeviceKeyFault::Curve,
        KeyFault::Algorithm => DeviceKeyFault::Algorithm,
        KeyFault::Member(..) => DeviceKeyFault::Coordinate,
    })
}
