//! The layouts of a nym_auth attestation in the ISO/IEC 18013-5 form, and the reader of nym_auth
//! 0.7's decoy-digest layout.
//!
//! nym_auth 0.7, "Layouts": the item layout holds `bsc` and `psc` as data elements, and the
//! decoy-digest layout holds them as the MSO's digests. A Wallet Unit "selects a system whose
//! rulebook names the version and the layout of its attestation" (nym_auth 0.7, "Systems"). The
//! v1 attestations of rulebook 0.5 hold `birth_date`, `ssc` and `psc` as data elements of the
//! `docType`'s namespace.

use std::fmt;

use siros_mdoc::stored::{ItemPositions, NameSpace, PositionFault, StoredMdoc};

use crate::catalogue::MDOC_DOCTYPE;
use crate::date::DateTime;
use crate::key::{EcCurve, EcKey, PublicKey};
use crate::mdoc::NymAuthMdoc;
use crate::signature::{Signature, SignatureAlgorithm};
use crate::system::NymAuthSystem;

/// The namespace of `bsc` and `psc` in both layouts of nym_auth 0.7 ("Document type and
/// namespace").
pub const V07_NAMESPACE: &str = "eu.nym_auth.v1";

/// The layout of a nym_auth attestation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Layout {
    /// The v1 items of rulebook 0.5: `birth_date`, `ssc` and `psc` under the `docType`'s
    /// namespace.
    V1Items,
    /// nym_auth 0.7's decoy-digest layout: `bsc` and `psc` as the MSO's digests, in the compact
    /// profile.
    DecoyDigest,
    /// nym_auth 0.7's item layout in a credential of any `docType`. The age-only extension
    /// requires just `bsc` in [`V07_NAMESPACE`]. The pseudonym circuit also requires `psc`.
    Item,
}

impl Layout {
    /// The layout of `mdoc`; `None` for an mdoc that holds no nym_auth attestation.
    ///
    /// An mdoc of any `docType` whose [`V07_NAMESPACE`] holds a `bsc` item is in the item
    /// layout. An mdoc of the nym_auth `docType` without `nameSpaces`, whose MSO holds a digest
    /// under [`V07_NAMESPACE`], is in the decoy-digest layout. Every other mdoc of that
    /// `docType` is read as the v1 items, whose reader names what it lacks.
    #[must_use]
    pub fn of(mdoc: &StoredMdoc) -> Option<Self> {
        let items = mdoc
            .name_spaces()
            .iter()
            .filter(|space| *space.name() == V07_NAMESPACE)
            .flat_map(|space| space.items());
        if items.into_iter().any(|item| *item.identifier() == "bsc") {
            return Some(Self::Item);
        }
        if *mdoc.doc_type() != MDOC_DOCTYPE {
            return None;
        }
        let decoy = mdoc.name_spaces().is_empty()
            && mdoc
                .mso()
                .value_digest(
                    &siros_mdoc::stored::NameSpace::new(V07_NAMESPACE),
                    siros_mdoc::stored::DigestId::new(0),
                )
                .is_some();
        Some(if decoy {
            Self::DecoyDigest
        } else {
            Self::V1Items
        })
    }

    /// The systems that read the layout.
    #[must_use]
    pub fn systems(self) -> &'static [NymAuthSystem] {
        match self {
            Self::V1Items => &[NymAuthSystem::LongfellowV1, NymAuthSystem::VegaV1],
            Self::DecoyDigest => &[
                NymAuthSystem::LongfellowV07,
                NymAuthSystem::LongfellowV2Compact,
                NymAuthSystem::LongfellowV2CompactAge,
            ],
            Self::Item => &[
                NymAuthSystem::LongfellowV07Item,
                NymAuthSystem::LongfellowV2Item,
                NymAuthSystem::LongfellowV2ItemAge,
            ],
        }
    }
}

/// Why no system reads an attestation for the Verifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
#[error("{}", self.code())]
pub enum Selection {
    /// The Verifier lists no system that reads the layout on a listed proof backend.
    NotListed,
}

impl Selection {
    /// A stable identifier: `system_not_listed`.
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            Self::NotListed => "system_not_listed",
        }
    }
}

impl Layout {
    /// The system that proves over an attestation of this layout for the Verifier: the first
    /// of the Verifier's `system_id_values` that reads the layout and runs on one of its
    /// `proof_backend_values` (`zkp_req`, Section 1.3; nym_auth 0.7, "Systems").
    ///
    /// # Errors
    ///
    /// [`Selection`]: the Verifier lists no system that reads the layout.
    pub fn select(self, formats: &siros_zkp_req::ZkpFormats) -> Result<NymAuthSystem, Selection> {
        self.select_with(formats, |_| true)
    }

    /// Select within the chosen option. An offer may list both circuits for
    /// this layout, and only the pseudonym item circuit requires a PSC item.
    #[cfg(feature = "request")]
    pub(crate) fn for_option(
        self,
        mdoc: &StoredMdoc,
        formats: &siros_zkp_req::ZkpFormats,
        option: crate::pair::NymAuthOption<'_>,
        date: Option<crate::date::Date>,
    ) -> Result<NymAuthSystem, Selection> {
        // A PID and a dedicated credential can both use the item layout.
        // Match the exact docType before choosing a system or requesting consent.
        if option.query().doc_type().as_ref() != Some(mdoc.doc_type()) {
            return Err(Selection::NotListed);
        }
        let item = match self {
            Self::V1Items => None,
            Self::DecoyDigest => {
                DecoyMdoc::read(mdoc).map_err(|_| Selection::NotListed)?;
                None
            }
            Self::Item => Some(ItemMdoc::read(mdoc).map_err(|_| Selection::NotListed)?),
        };
        self.select_with(formats, |system| {
            if item.as_ref().is_some_and(|item| !item.supports(system)) {
                return false;
            }
            match date {
                Some(date) => option.pair(formats, system, date).is_ok(),
                None => option.pairs_with(formats, system).is_ok(),
            }
        })
    }

    /// The first listed system under [`Self::select`] that also meets the caller's conditions.
    /// This lets an age-only request skip a pseudonym circuit for the same credential layout.
    ///
    /// # Errors
    ///
    /// [`Selection`] when no listed system meets all conditions.
    fn select_with(
        self,
        formats: &siros_zkp_req::ZkpFormats,
        accepts: impl Fn(NymAuthSystem) -> bool,
    ) -> Result<NymAuthSystem, Selection> {
        let systems = self.systems();
        formats
            .systems()
            .iter()
            .filter_map(|listed| {
                systems
                    .iter()
                    .copied()
                    .find(|system| system.id() == *listed)
            })
            .filter(|system| accepts(*system))
            .find(|system| {
                formats
                    .proof_backends()
                    .iter()
                    .any(|backend| system.runs_on(backend))
            })
            .ok_or(Selection::NotListed)
    }
}

/// Why an mdoc of the nym_auth `docType` is out of the compact profile
/// (`systems/longfellow-nym_auth-0.7.md`, Section 2).
#[derive(Debug, Clone, PartialEq, Eq, Hash, thiserror::Error)]
#[error("decoy-digest layout: {}", self.code())]
pub enum DecoyFault {
    /// `IssuerSigned` holds another member than `issuerAuth`.
    IssuerSigned,
    /// `x5chain` holds this many certificates, where the profile holds one.
    X5Chain(usize),
    /// The issuer's `Sig_structure` has this many bytes, where the profile has 375.
    Length(usize),
    /// The byte at this offset of the `Sig_structure` differs from Section 2's.
    Byte(usize),
    /// A validity field is no date-time `YYYY-MM-DDThh:mm:ssZ`.
    Validity,
    /// The device key's x is the x-coordinate of no P-256 point.
    DeviceKey,
    /// The issuer's signature has another length than ES256's.
    Signature,
}

impl DecoyFault {
    /// A stable identifier.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::IssuerSigned => "issuer_signed_members",
            Self::X5Chain(_) => "x5chain_length",
            Self::Length(_) => "sig_structure_length",
            Self::Byte(_) => "compact_profile",
            Self::Validity => "validity",
            Self::DeviceKey => "device_key_curve",
            Self::Signature => "issuer_signature_length",
        }
    }
}

/// The length of the issuer's `Sig_structure` in the compact profile.
const SIG_STRUCTURE_LEN: usize = 375;

/// The fields of the compact profile's `Sig_structure`, at the offsets of Section 2.
#[derive(Clone, PartialEq, Eq)]
struct Fields {
    bsc: [u8; 32],
    psc: [u8; 32],
    x: [u8; 32],
    sign: u8,
    signed: [u8; 20],
    valid_from: [u8; 20],
    valid_until: [u8; 20],
}

impl Fields {
    /// The fields at Section 2's offsets: `bsc` 133, `psc` 168, `x` 233, `sign` 266, `signed`
    /// 290, `validFrom` 322, `validUntil` 355.
    fn at(s: &[u8]) -> Option<Self> {
        let bytes = |at: usize| -> Option<[u8; 32]> { s.get(at..at + 32)?.try_into().ok() };
        let text = |at: usize| -> Option<[u8; 20]> { s.get(at..at + 20)?.try_into().ok() };
        Some(Self {
            bsc: bytes(133)?,
            psc: bytes(168)?,
            x: bytes(233)?,
            sign: *s.get(266)?,
            signed: text(290)?,
            valid_from: text(322)?,
            valid_until: text(355)?,
        })
    }

    /// The `Sig_structure` Section 2 gives with these fields, its grammar transcribed:
    /// `84 6A 'Signature1' 43 A1 01 26 40 59 01 63 D8 18 59 01 5E ‖ MSO`.
    fn sig_structure(&self) -> Vec<u8> {
        let mut s = Vec::with_capacity(SIG_STRUCTURE_LEN);
        s.extend_from_slice(b"\x84\x6aSignature1\x43\xa1\x01\x26\x40\x59\x01\x63");
        s.extend_from_slice(b"\xd8\x18\x59\x01\x5e");
        s.extend_from_slice(b"\xa6\x67version\x631.0\x6fdigestAlgorithm\x67SHA-256");
        s.extend_from_slice(b"\x67docType\x78\x1ceu.europa.ec.eudi.nym_auth.1");
        s.extend_from_slice(b"\x6cvalueDigests\xa1\x6eeu.nym_auth.v1\xa2\x00\x58\x20");
        s.extend_from_slice(&self.bsc);
        s.extend_from_slice(b"\x01\x58\x20");
        s.extend_from_slice(&self.psc);
        s.extend_from_slice(b"\x6ddeviceKeyInfo\xa1\x69deviceKey");
        s.extend_from_slice(b"\xa4\x01\x02\x20\x01\x21\x58\x20");
        s.extend_from_slice(&self.x);
        s.extend_from_slice(&[0x22, self.sign]);
        s.extend_from_slice(b"\x6cvalidityInfo\xa3\x66signed\xc0\x74");
        s.extend_from_slice(&self.signed);
        s.extend_from_slice(b"\x69validFrom\xc0\x74");
        s.extend_from_slice(&self.valid_from);
        s.extend_from_slice(b"\x6avalidUntil\xc0\x74");
        s.extend_from_slice(&self.valid_until);
        s
    }
}

/// A nym_auth 0.7 attestation in the decoy-digest layout, in the compact profile.
#[derive(Clone, PartialEq, Eq)]
pub struct DecoyMdoc {
    issuer_signed: Vec<u8>,
    sig_structure: Vec<u8>,
    issuer_signature: Signature,
    device_key: PublicKey,
    valid_from: DateTime,
    valid_until: DateTime,
    bsc: [u8; 32],
    psc: [u8; 32],
}

impl DecoyMdoc {
    /// Reads `mdoc` in the compact profile of `systems/longfellow-nym_auth-0.7.md`, Section 2:
    /// `IssuerSigned` holds `issuerAuth` alone, with one certificate in `x5chain`; the issuer's
    /// `Sig_structure` is Section 2's, byte for byte outside its seven fields; the validity
    /// fields are date-times; the device key's x lies on P-256.
    ///
    /// # Errors
    ///
    /// [`DecoyFault`]: the first rule the mdoc breaks.
    pub fn read(mdoc: &StoredMdoc) -> Result<Self, DecoyFault> {
        let issuer_signed = mdoc.issuer_signed();
        // A map of one pair whose key is the text "issuerAuth".
        if !issuer_signed.starts_with(b"\xa1\x6aissuerAuth") {
            return Err(DecoyFault::IssuerSigned);
        }
        let auth = mdoc.issuer_auth();
        let certificates = auth.x5chain().certificates().count();
        if certificates != 1 {
            return Err(DecoyFault::X5Chain(certificates));
        }
        let sig_structure = auth.sig_structure().as_bytes();
        if sig_structure.len() != SIG_STRUCTURE_LEN {
            return Err(DecoyFault::Length(sig_structure.len()));
        }
        let fields = Fields::at(sig_structure).ok_or(DecoyFault::Length(sig_structure.len()))?;
        if let Some(offset) = fields
            .sig_structure()
            .iter()
            .zip(sig_structure)
            .position(|(expected, byte)| expected != byte)
        {
            return Err(DecoyFault::Byte(offset));
        }
        let time = |text: &[u8; 20]| {
            std::str::from_utf8(text)
                .ok()
                .and_then(DateTime::parse)
                .ok_or(DecoyFault::Validity)
        };
        let device_key = match fields.sign {
            0xf4 => decompress(&fields.x, false),
            0xf5 => decompress(&fields.x, true),
            _ => None,
        }
        .ok_or(DecoyFault::DeviceKey)?;
        Ok(Self {
            issuer_signed: issuer_signed.to_vec(),
            sig_structure: sig_structure.to_vec(),
            issuer_signature: Signature::parse(
                SignatureAlgorithm::Es256,
                auth.signature().as_bytes(),
            )
            .map_err(|_| DecoyFault::Signature)?,
            device_key,
            valid_from: time(&fields.valid_from)?,
            valid_until: time(&fields.valid_until)?,
            bsc: fields.bsc,
            psc: fields.psc,
        })
    }

    /// The `IssuerSigned` structure, as issued.
    #[must_use]
    pub fn issuer_signed(&self) -> &[u8] {
        &self.issuer_signed
    }

    /// The issuer's 375-byte `Sig_structure`.
    #[must_use]
    pub fn sig_structure(&self) -> &[u8] {
        &self.sig_structure
    }

    /// The issuer's ES256 signature.
    #[must_use]
    pub fn issuer_signature(&self) -> &Signature {
        &self.issuer_signature
    }

    /// The device key, decompressed.
    #[must_use]
    pub fn device_key(&self) -> &PublicKey {
        &self.device_key
    }

    /// `validityInfo.validFrom`.
    #[must_use]
    pub fn valid_from(&self) -> DateTime {
        self.valid_from
    }

    /// `validityInfo.validUntil`.
    #[must_use]
    pub fn valid_until(&self) -> DateTime {
        self.valid_until
    }

    /// `bsc`: digestID 0.
    #[must_use]
    pub fn bsc(&self) -> &[u8; 32] {
        &self.bsc
    }

    /// `psc`: digestID 1.
    #[must_use]
    pub fn psc(&self) -> &[u8; 32] {
        &self.psc
    }
}

/// Shows the device key and the validity: the commitments are undisclosable.
impl fmt::Debug for DecoyMdoc {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DecoyMdoc")
            .field("device_key", &self.device_key)
            .field("valid_from", &self.valid_from)
            .field("valid_until", &self.valid_until)
            .finish_non_exhaustive()
    }
}

/// The P-256 point of x and the parity of y (SEC 1, Section 2.3.4).
fn decompress(x: &[u8; 32], y_odd: bool) -> Option<PublicKey> {
    use p256::elliptic_curve::sec1::{EncodedPoint, FromEncodedPoint, ToEncodedPoint};
    let mut compressed = [if y_odd { 0x03 } else { 0x02 }; 33];
    for (to, from) in compressed.iter_mut().skip(1).zip(x) {
        *to = *from;
    }
    let encoded = EncodedPoint::<p256::NistP256>::from_bytes(compressed).ok()?;
    let point: Option<p256::PublicKey> = p256::PublicKey::from_encoded_point(&encoded).into();
    let uncompressed = point?.to_encoded_point(false);
    EcKey::from_sec1(EcCurve::P256, uncompressed.as_bytes())
        .ok()
        .map(PublicKey::from)
}

/// Why an mdoc is out of the item layout's form (`systems/longfellow-nym_auth-0.7-item.md`,
/// Section 2; nym_auth 0.7, "Item layout").
#[derive(Debug, Clone, PartialEq, Eq, Hash, thiserror::Error)]
#[error("item layout: {}", self.code())]
pub enum ItemFault {
    /// `issuerAuth` signs with another algorithm than ES256.
    Algorithm,
    /// [`V07_NAMESPACE`] lacks this element.
    Element(&'static str),
    /// This element's value is no 32-byte string.
    Commitment(&'static str),
    /// The device key is no P-256 key.
    DeviceKey,
    /// The positions of Section 4.1 could not be recorded, or a head is not the shortest.
    Positions(#[source] PositionFault),
    /// A validity field is no date-time `YYYY-MM-DDThh:mm:ssZ`.
    Validity,
    /// The issuer's signature has another length than ES256's.
    Signature,
    /// S, I_b or I_p has more bytes than the circuits read.
    TooLong(ItemPart),
}

/// A byte string the item system's circuits hash (`systems/longfellow-nym_auth-0.7-item.md`,
/// Section 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ItemPart {
    /// S, the issuer's `Sig_structure`: up to 8,183 bytes for v1 or 1,015 bytes for v2.
    SigStructure,
    /// I_b, the `IssuerSignedItemBytes` of `bsc`: at most L_I,max = 183 bytes.
    BscItem,
    /// I_p, the `IssuerSignedItemBytes` of `psc`: at most L_I,max = 183 bytes.
    PscItem,
}

impl ItemPart {
    /// The legacy ceiling: 128 SHA-256 blocks for S and 3 for an item, less the
    /// 9 bytes of padding (`systems/longfellow-nym_auth-0.7-item.md`, Section 2).
    #[must_use]
    pub fn max_len(self) -> usize {
        match self {
            Self::SigStructure => 8_183,
            Self::BscItem | Self::PscItem => 183,
        }
    }
}

/// The v2 item circuits allocate 16 SHA-256 blocks for the issuer message
/// (`nym2::CAPS`), including the 0x80 byte and the eight-byte length.
const V2_ITEM_SIGNED_LIMIT: usize = 16 * 64 - 9;

impl ItemFault {
    /// A stable identifier.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::Algorithm => "issuer_algorithm",
            Self::Element(_) => "nym_auth_element",
            Self::Commitment(_) => "commitment",
            Self::DeviceKey => "device_key_curve",
            Self::Positions(PositionFault::Heads) => "shortest_heads",
            Self::Positions(PositionFault::DeviceKeyLabels) => "device_key_labels",
            Self::Positions(_) => "item_layout",
            Self::Validity => "validity",
            Self::Signature => "issuer_signature_length",
            Self::TooLong(_) => "item_length",
        }
    }
}

/// A nym_auth 0.7 attestation in the item layout: a credential of any `docType` whose
/// [`V07_NAMESPACE`] holds `bsc` and optionally `psc`. Only the experimental age-only
/// circuit can use the credential without `psc` (see [`Attested::supports`]).
#[derive(Clone, PartialEq, Eq)]
pub struct ItemMdoc {
    issuer_signed: Vec<u8>,
    doc_type: String,
    sig_structure: Vec<u8>,
    issuer_signature: Signature,
    device_key: PublicKey,
    valid_from: DateTime,
    valid_until: DateTime,
    bsc: [u8; 32],
    bsc_item: Vec<u8>,
    psc: Option<PscItem>,
    positions: ItemPositions,
}

#[derive(Clone, PartialEq, Eq)]
struct PscItem {
    commitment: [u8; 32],
    bytes: Vec<u8>,
}

impl ItemMdoc {
    /// Apply the system-specific bounds on top of the checks shared by all
    /// item credentials. Only the SSC age relation can omit the PSC witness.
    #[must_use]
    pub fn supports(&self, system: NymAuthSystem) -> bool {
        match system {
            NymAuthSystem::LongfellowV07Item => self.psc.is_some(),
            NymAuthSystem::LongfellowV2Item | NymAuthSystem::LongfellowV2ItemAge => {
                self.sig_structure.len() <= V2_ITEM_SIGNED_LIMIT
                    && (system.age_only() || self.psc.is_some())
            }
            _ => false,
        }
    }

    /// Reads `mdoc` in the item layout, as Section 2 gives its form: `issuerAuth` in ES256, a
    /// P-256 device key with exactly the labels 1, -1, -2 and -3, `bsc` and any supplied
    /// `psc` with shortest heads throughout the items and MSO, S and these items within
    /// the lengths the circuits hash, and the validity fields as date-times. It records
    /// the positions of Section 4.1 where the issuer's bytes hold the values.
    ///
    /// # Errors
    ///
    /// [`ItemFault`]: the first rule the mdoc breaks.
    pub fn read(mdoc: &StoredMdoc) -> Result<Self, ItemFault> {
        let auth = mdoc.issuer_auth();
        if auth.algorithm().value() != SignatureAlgorithm::Es256.cose_value() {
            return Err(ItemFault::Algorithm);
        }
        let namespace = NameSpace::new(V07_NAMESPACE);
        let item = |name: &'static str| {
            mdoc.name_spaces()
                .iter()
                .filter(|space| *space.name() == namespace)
                .flat_map(|space| space.items())
                .find(|item| *item.identifier() == name)
        };
        let bsc_item = item("bsc").ok_or(ItemFault::Element("bsc"))?;
        let bsc = commitment(bsc_item.value()).ok_or(ItemFault::Commitment("bsc"))?;
        let psc_item = item("psc");
        let psc = match psc_item {
            Some(item) => {
                if item.bytes().len() > ItemPart::PscItem.max_len() {
                    return Err(ItemFault::TooLong(ItemPart::PscItem));
                }
                Some(PscItem {
                    commitment: commitment(item.value()).ok_or(ItemFault::Commitment("psc"))?,
                    bytes: item.bytes().to_vec(),
                })
            }
            None => None,
        };
        let positions = mdoc
            .item_positions(&namespace, bsc_item, psc_item)
            .map_err(ItemFault::Positions)?;
        let device = mdoc.mso().device_key();
        let device_key = match (device.p256(), device.p256_compressed()) {
            (Some(key), _) => EcKey::from_sec1(EcCurve::P256, &key.sec1())
                .ok()
                .map(PublicKey::from),
            (None, Some(key)) => decompress(key.x(), key.y_odd()),
            (None, None) => None,
        }
        .ok_or(ItemFault::DeviceKey)?;
        let sig_structure = auth.sig_structure().as_bytes();
        // Without I_p no legacy circuit can consume this attestation.
        let signed_limit = if psc.is_some() {
            ItemPart::SigStructure.max_len()
        } else {
            V2_ITEM_SIGNED_LIMIT
        };
        if sig_structure.len() > signed_limit {
            return Err(ItemFault::TooLong(ItemPart::SigStructure));
        }
        if bsc_item.bytes().len() > ItemPart::BscItem.max_len() {
            return Err(ItemFault::TooLong(ItemPart::BscItem));
        }
        let time = |at: usize| {
            sig_structure
                .get(at..at + 20)
                .and_then(|text| std::str::from_utf8(text).ok())
                .and_then(DateTime::parse)
                .ok_or(ItemFault::Validity)
        };
        Ok(Self {
            issuer_signed: mdoc.issuer_signed().to_vec(),
            doc_type: mdoc.doc_type().as_str().to_owned(),
            sig_structure: sig_structure.to_vec(),
            issuer_signature: Signature::parse(
                SignatureAlgorithm::Es256,
                auth.signature().as_bytes(),
            )
            .map_err(|_| ItemFault::Signature)?,
            device_key,
            valid_from: time(positions.valid_from())?,
            valid_until: time(positions.valid_until())?,
            bsc,
            psc,
            bsc_item: bsc_item.bytes().to_vec(),
            positions,
        })
    }

    /// The `IssuerSigned` structure, as issued.
    #[must_use]
    pub fn issuer_signed(&self) -> &[u8] {
        &self.issuer_signed
    }

    /// The credential's `docType`.
    #[must_use]
    pub fn doc_type(&self) -> &str {
        &self.doc_type
    }

    /// S, the issuer's `Sig_structure`.
    #[must_use]
    pub fn sig_structure(&self) -> &[u8] {
        &self.sig_structure
    }

    /// The issuer's ES256 signature.
    #[must_use]
    pub fn issuer_signature(&self) -> &Signature {
        &self.issuer_signature
    }

    /// The device key.
    #[must_use]
    pub fn device_key(&self) -> &PublicKey {
        &self.device_key
    }

    /// `validityInfo.validFrom`.
    #[must_use]
    pub fn valid_from(&self) -> DateTime {
        self.valid_from
    }

    /// `validityInfo.validUntil`.
    #[must_use]
    pub fn valid_until(&self) -> DateTime {
        self.valid_until
    }

    /// `bsc`.
    #[must_use]
    pub fn bsc(&self) -> &[u8; 32] {
        &self.bsc
    }

    /// `psc` when the issuer supplied it.
    #[must_use]
    pub fn psc(&self) -> Option<&[u8; 32]> {
        self.psc.as_ref().map(|item| &item.commitment)
    }

    /// I_b, the `IssuerSignedItemBytes` of `bsc`, a private input of the hash circuit.
    #[must_use]
    pub fn bsc_item(&self) -> &[u8] {
        &self.bsc_item
    }

    /// I_p, a private input of the pseudonym circuit when the credential carries `psc`.
    #[must_use]
    pub fn psc_item(&self) -> Option<&[u8]> {
        self.psc.as_ref().map(|item| item.bytes.as_slice())
    }

    /// The positions of Section 4.1, private inputs of the hash circuit.
    #[must_use]
    pub fn positions(&self) -> &ItemPositions {
        &self.positions
    }
}

/// Shows the `docType`, the device key and the validity: the commitments, the items and the
/// positions stay private.
impl fmt::Debug for ItemMdoc {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ItemMdoc")
            .field("doc_type", &self.doc_type)
            .field("device_key", &self.device_key)
            .field("valid_from", &self.valid_from)
            .field("valid_until", &self.valid_until)
            .finish_non_exhaustive()
    }
}

/// A 32-byte string.
fn commitment(value: &siros_openid4vp::cbor::Value) -> Option<[u8; 32]> {
    match value {
        siros_openid4vp::cbor::Value::Bytes(bytes) => bytes.as_slice().try_into().ok(),
        _ => None,
    }
}

/// A nym_auth attestation in one of its layouts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Attested {
    /// The v1 items.
    V1(Box<NymAuthMdoc>),
    /// The decoy-digest layout.
    Decoy(Box<DecoyMdoc>),
    /// The item layout.
    Item(Box<ItemMdoc>),
}

impl Attested {
    /// Whether this credential carries every item the system needs. The original 0.7 item
    /// circuit (Section 4.1) checks both item digests. The age-only extension checks I_b alone.
    #[must_use]
    pub fn supports(&self, system: NymAuthSystem) -> bool {
        match self {
            Self::Item(item) => item.supports(system),
            Self::V1(_) | Self::Decoy(_) => self.layout().systems().contains(&system),
        }
    }

    /// The layout.
    #[must_use]
    pub fn layout(&self) -> Layout {
        match self {
            Self::V1(_) => Layout::V1Items,
            Self::Decoy(_) => Layout::DecoyDigest,
            Self::Item(_) => Layout::Item,
        }
    }

    /// The `IssuerSigned` structure, as issued.
    #[must_use]
    pub fn issuer_signed(&self) -> &[u8] {
        match self {
            Self::V1(mdoc) => mdoc.issuer_signed(),
            Self::Decoy(mdoc) => mdoc.issuer_signed(),
            Self::Item(mdoc) => mdoc.issuer_signed(),
        }
    }

    /// The `Sig_structure` the issuer signed.
    #[must_use]
    pub fn sig_structure(&self) -> &[u8] {
        match self {
            Self::V1(mdoc) => mdoc.sig_structure().as_bytes(),
            Self::Decoy(mdoc) => mdoc.sig_structure(),
            Self::Item(mdoc) => mdoc.sig_structure(),
        }
    }

    /// The issuer's signature.
    #[must_use]
    pub fn issuer_signature(&self) -> &Signature {
        match self {
            Self::V1(mdoc) => mdoc.issuer_signature(),
            Self::Decoy(mdoc) => mdoc.issuer_signature(),
            Self::Item(mdoc) => mdoc.issuer_signature(),
        }
    }

    /// The device key.
    #[must_use]
    pub fn device_key(&self) -> &PublicKey {
        match self {
            Self::V1(mdoc) => mdoc.device_key(),
            Self::Decoy(mdoc) => mdoc.device_key(),
            Self::Item(mdoc) => mdoc.device_key(),
        }
    }

    /// The birth date the attestation states as a data element: the v1 items' `birth_date`.
    /// nym_auth 0.7 commits to it in `bsc` alone.
    #[must_use]
    pub fn stated_birth_date(&self) -> Option<crate::date::Date> {
        match self {
            Self::V1(mdoc) => Some(*mdoc.birth_date().value()),
            Self::Decoy(_) | Self::Item(_) => None,
        }
    }

    /// Whether the attestation is valid at `t`. The v1 systems take `validFrom` ≤ T <
    /// `validUntil`. nym_auth 0.7 includes both bounds ("Mobile Security Object").
    #[must_use]
    pub fn valid_at(&self, t: DateTime) -> bool {
        match self {
            Self::V1(mdoc) => mdoc.valid_from() <= t && t < mdoc.valid_until(),
            Self::Decoy(mdoc) => mdoc.valid_from() <= t && t <= mdoc.valid_until(),
            Self::Item(mdoc) => mdoc.valid_from() <= t && t <= mdoc.valid_until(),
        }
    }
}
