//! The positions of the values an item-layout circuit reads, in the bytes the issuer signed
//! (nym_auth 0.7, "Item layout"; `systems/longfellow-nym_auth-0.7-item.md`, Section 4.1).
//!
//! S is the issuer's `Sig_structure`. I_b and I_p are the `IssuerSignedItemBytes` of the `bsc`
//! and `psc` items, as `IssuerSigned` holds them. Each position is a byte offset into S, I_b
//! or I_p. The positions are private witness inputs: public positions reveal the issuer's MSO
//! layout and fingerprint the credential (Section 4.1). No `Debug` output shows them.

use std::fmt;

use siros_openid4vp::cbor::{self, Content, Value, Written};

use super::mdoc::{IssuerSignedItem, StoredMdoc};
use super::names::NameSpace;

/// The positions of Section 4.1.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ItemPositions {
    bsc_digest: usize,
    psc: Option<PscPositions>,
    device_key_x: usize,
    valid_from: usize,
    valid_until: usize,
    bsc_identifier: usize,
    bsc_value: usize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct PscPositions {
    digest: usize,
    identifier: usize,
}

impl ItemPositions {
    /// p_db: the digest of I_b, 32 bytes, in S.
    #[must_use]
    pub fn bsc_digest(&self) -> usize {
        self.bsc_digest
    }

    /// p_dp: the digest of I_p, 32 bytes, in S, if the credential carries I_p.
    #[must_use]
    pub fn psc_digest(&self) -> Option<usize> {
        self.psc.map(|p| p.digest)
    }

    /// p_x: the device key's x, 32 bytes, in S.
    #[must_use]
    pub fn device_key_x(&self) -> usize {
        self.device_key_x
    }

    /// p_f: the 20 characters of `validFrom`, in S.
    #[must_use]
    pub fn valid_from(&self) -> usize {
        self.valid_from
    }

    /// p_u: the 20 characters of `validUntil`, in S.
    #[must_use]
    pub fn valid_until(&self) -> usize {
        self.valid_until
    }

    /// p_ib: `'bsc'`, the identifier of I_b, in I_b.
    #[must_use]
    pub fn bsc_identifier(&self) -> usize {
        self.bsc_identifier
    }

    /// p_vb: the 32 bytes of `bsc`, in I_b.
    #[must_use]
    pub fn bsc_value(&self) -> usize {
        self.bsc_value
    }

    /// p_ip: `'psc'`, the identifier of I_p, in I_p, if present.
    #[must_use]
    pub fn psc_identifier(&self) -> Option<usize> {
        self.psc.map(|p| p.identifier)
    }
}

/// Shows nothing: the positions stay private (Section 4.1).
impl fmt::Debug for ItemPositions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ItemPositions").finish_non_exhaustive()
    }
}

/// What the positions could not be found in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error, siros_explain::Explain)]
pub enum PositionFault {
    /// S, the MSO it holds, or one of its members has another structure.
    #[error("the Sig_structure holds no MSO of the item layout's members")]
    #[explain(id = "stored.position_fault.sig_structure")]
    SigStructure,
    /// The MSO lists no digest under the namespace and the item's `digestID`.
    #[error("the MSO lists no digest of the item")]
    #[explain(id = "stored.position_fault.digest")]
    Digest,
    /// An item has another structure, or names another element.
    #[error("an item has another structure")]
    #[explain(id = "stored.position_fault.item")]
    Item,
    /// The device key's `COSE_Key` holds other labels than 1, -1, -2 and -3.
    #[error("the device key holds other labels than 1, -1, -2 and -3")]
    #[explain(id = "stored.position_fault.device_key_labels")]
    DeviceKeyLabels,
    /// A data item of the MSO, I_b or I_p has a head longer than the shortest, or an
    /// indefinite length (nym_auth 0.7, "Item layout", issuer duties, rule 1).
    #[error("a data item has a head longer than the shortest")]
    #[explain(id = "stored.position_fault.heads")]
    Heads,
}

impl StoredMdoc {
    /// The positions of Section 4.1 for `bsc` and, when present, `psc` in the issuer's bytes.
    /// The experimental age-only circuit uses just `bsc`. Section 2 requires definite lengths
    /// and shortest heads in the MSO and each supplied item (issuer rule 1), and exactly the
    /// device key labels 1, -1, -2 and -3.
    ///
    /// # Errors
    ///
    /// [`PositionFault`]: the first part that has another structure.
    pub fn item_positions<'a>(
        &self,
        namespace: &NameSpace,
        bsc: &IssuerSignedItem,
        psc: impl Into<Option<&'a IssuerSignedItem>>,
    ) -> Result<ItemPositions, PositionFault> {
        let s = self.issuer_auth().sig_structure().as_bytes();
        let mso = mso(s).ok_or(PositionFault::SigStructure)?;
        if !preferred(&mso) {
            return Err(PositionFault::Heads);
        }
        let digest = |item: &IssuerSignedItem| -> Result<usize, PositionFault> {
            let digests = member(&mso, "valueDigests").ok_or(PositionFault::SigStructure)?;
            let space = entry(
                digests,
                |key| matches!(key, Value::Text(t) if *t == namespace.as_str()),
            )
            .ok_or(PositionFault::Digest)?;
            let id = item.digest_id().value();
            let at = entry(space, |key| *key == Value::Integer(id.into()))
                .ok_or(PositionFault::Digest)?;
            at_content(s, at).ok_or(PositionFault::Digest)
        };
        let key = member(&mso, "deviceKeyInfo")
            .and_then(|info| member(info, "deviceKey"))
            .ok_or(PositionFault::SigStructure)?;
        if !four_labels(key) {
            return Err(PositionFault::DeviceKeyLabels);
        }
        let device = entry(key, |label| *label == Value::Integer((-2).into()))
            .and_then(|x| at_content(s, x))
            .ok_or(PositionFault::SigStructure)?;
        let validity = |name: &str| {
            member(&mso, "validityInfo")
                .and_then(|info| member(info, name))
                .and_then(|time| match time.content() {
                    Content::Tag(0, text) => at_content(s, text),
                    _ => None,
                })
                .ok_or(PositionFault::SigStructure)
        };
        let (bsc_identifier, bsc_value) = item_positions(bsc.bytes(), "bsc")?;
        let psc = match psc.into() {
            Some(item) => Some(PscPositions {
                digest: digest(item)?,
                identifier: item_positions(item.bytes(), "psc")?.0,
            }),
            None => None,
        };
        Ok(ItemPositions {
            bsc_digest: digest(bsc)?,
            psc,
            device_key_x: device,
            valid_from: validity("validFrom")?,
            valid_until: validity("validUntil")?,
            bsc_identifier,
            bsc_value,
        })
    }
}

/// The MSO S holds: `["Signature1", protected, external_aad, payload]`, the payload
/// `#6.24(bstr .cbor MobileSecurityObject)`, read where S holds it.
fn mso(s: &[u8]) -> Option<Written<'_>> {
    let sig_structure = Written::read(s).ok()?;
    let Content::Array(parts) = sig_structure.content() else {
        return None;
    };
    let [_, _, _, payload] = parts.as_slice() else {
        return None;
    };
    let tagged = Written::read(string(payload)?).ok()?;
    let Content::Tag(24, mso) = tagged.content() else {
        return None;
    };
    Written::read(string(mso)?).ok()
}

/// The positions of the element identifier and, for a byte string value, of the value's
/// content, in `item`: `#6.24(bstr .cbor IssuerSignedItem)` as written. The identifier must be
/// `identifier`.
fn item_positions(item: &[u8], identifier: &str) -> Result<(usize, usize), PositionFault> {
    let tagged = Written::read(item).map_err(|_| PositionFault::Item)?;
    if !preferred(&tagged) {
        return Err(PositionFault::Heads);
    }
    let Content::Tag(24, encoded) = tagged.content() else {
        return Err(PositionFault::Item);
    };
    let fields = Written::read(string(encoded).ok_or(PositionFault::Item)?)
        .map_err(|_| PositionFault::Item)?;
    if !preferred(&fields) {
        return Err(PositionFault::Heads);
    }
    let named = member(&fields, "elementIdentifier").ok_or(PositionFault::Item)?;
    if !matches!(named.content(), Content::Scalar(Value::Text(text)) if text == identifier) {
        return Err(PositionFault::Item);
    }
    let value = member(&fields, "elementValue").ok_or(PositionFault::Item)?;
    Ok((
        at_content(item, named).ok_or(PositionFault::Item)?,
        at_content(item, value).ok_or(PositionFault::Item)?,
    ))
}

/// Whether every data item of `written` has definite length and the shortest head (RFC 8949,
/// Section 4.1): its preferred serialization, in the order written, is its encoding.
fn preferred(written: &Written<'_>) -> bool {
    cbor::encode(&written.to_value()).is_ok_and(|encoding| encoding == written.encoding())
}

/// Whether the `COSE_Key` map holds exactly the labels 1, -1, -2 and -3.
fn four_labels(key: &Written<'_>) -> bool {
    let Content::Map(pairs) = key.content() else {
        return false;
    };
    let labels: [i64; 4] = [1, -1, -2, -3];
    pairs.len() == labels.len()
        && labels.iter().all(|label| {
            pairs.iter().any(|(key, _)| {
                matches!(key.content(), Content::Scalar(Value::Integer(at)) if i64::try_from(*at).ok() == Some(*label))
            })
        })
}

/// The member of a map under the text key `name`.
fn member<'a, 'b>(map: &'a Written<'b>, name: &str) -> Option<&'a Written<'b>> {
    entry(map, |key| matches!(key, Value::Text(text) if text == name))
}

/// The member of a map under the first key `matches` takes.
fn entry<'a, 'b>(
    map: &'a Written<'b>,
    matches: impl Fn(&Value) -> bool,
) -> Option<&'a Written<'b>> {
    let Content::Map(pairs) = map.content() else {
        return None;
    };
    pairs.iter().find_map(|(key, value)| match key.content() {
        Content::Scalar(key) if matches(key) => Some(value),
        _ => None,
    })
}

/// The content of a byte or text string, where its encoding holds it: the bytes after its head.
fn string<'b>(written: &Written<'b>) -> Option<&'b [u8]> {
    let len = match written.content() {
        Content::Scalar(Value::Bytes(bytes)) => bytes.len(),
        Content::Scalar(Value::Text(text)) => text.len(),
        _ => return None,
    };
    let encoding = written.encoding();
    encoding.get(encoding.len().checked_sub(len)?..)
}

/// The offset in `base` of the content of the byte or text string `written`, which `base`
/// holds.
fn at_content(base: &[u8], written: &Written<'_>) -> Option<usize> {
    let content = string(written)?;
    let start = (content.as_ptr() as usize).checked_sub(base.as_ptr() as usize)?;
    (start.checked_add(content.len())? <= base.len()).then_some(start)
}
