//! The credentials the decoy-digest circuits read (`systems/longfellow-nym_auth-0.7.md`,
//! Section 2): an `IssuerSigned` of one fixed form, byte for byte outside its fields.

use p256::elliptic_curve::sec1::FromEncodedPoint as _;
use p256::{AffinePoint, EncodedPoint, PublicKey};

use crate::witness::digits::DigitTime;

/// The head of the issuer's `Sig_structure` before the MSO (Section 2):
/// `84 6A 'Signature1' 43 A1 01 26 40 59 01 63 D8 18 59 01 5E`.
const SIG_STRUCTURE_HEAD: &[u8; 25] =
    b"\x84\x6aSignature1\x43\xa1\x01\x26\x40\x59\x01\x63\xd8\x18\x59\x01\x5e";

/// The bytes of the issuer's `Sig_structure` (Section 2).
pub const SIG_STRUCTURE_LEN: usize = 375;

/// The bytes of the MSO (Section 2).
const MSO_LEN: usize = 350;

/// The bytes of the `Sig_structure`'s seven fields (Section 7).
pub const FIELD_BYTES: usize = 157;

/// How an `IssuerSigned` departs from the form of Section 2: `credential_form` (Section 9).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum FormError {
    /// The byte at this offset of `IssuerSigned` differs from the form.
    #[error("byte {0} differs from the form")]
    Byte(usize),
    /// `IssuerSigned` ends before the form does.
    #[error("the credential ends before the form")]
    Truncated,
    /// Bytes follow the form.
    #[error("{0} bytes follow the form")]
    Trailing(usize),
    /// `x5chain` is no `bstr` of 24 to 65,535 bytes with the shortest head.
    #[error("x5chain is no certificate of 24 to 65,535 bytes with the shortest head")]
    X5Chain,
    /// `signed`, `validFrom` or `validUntil` is no `YYYY-MM-DDThh:mm:ssZ`.
    #[error("a validity field is no YYYY-MM-DDThh:mm:ssZ")]
    Validity,
    /// `sign` is no CBOR boolean, or x is the x-coordinate of no P-256 point.
    #[error("the device key is no compressed P-256 point")]
    DeviceKey,
}

/// A credential of the form of Section 2.
#[derive(Clone, PartialEq, Eq)]
pub struct DecoyCredential {
    sig_structure: [u8; SIG_STRUCTURE_LEN],
    issuer_signature: [u8; 64],
    fields: Fields,
    device_key: PublicKey,
    valid_from: DigitTime,
    valid_until: DigitTime,
}

/// The seven fields of the MSO, in the order the `Sig_structure` holds them.
#[derive(Clone, PartialEq, Eq)]
struct Fields {
    bsc: [u8; 32],
    psc: [u8; 32],
    device_x: [u8; 32],
    device_sign: u8,
    signed: [u8; 20],
    valid_from: [u8; 20],
    valid_until: [u8; 20],
}

impl DecoyCredential {
    /// Reads `issuer_signed` in the form of Section 2.
    ///
    /// # Errors
    ///
    /// [`FormError`]: the first departure from the form.
    pub fn read(issuer_signed: &[u8]) -> Result<Self, FormError> {
        let mut input = Reader::new(issuer_signed);
        // { "issuerAuth": [ h'A10126', { 33: x5chain }, …
        input.literal(b"\xa1\x6aissuerAuth\x84\x43\xa1\x01\x26\xa1\x18\x21")?;
        // A one-byte length from 24, a two-byte length from 256 (RFC 8949, Section 4.2.1).
        let certificate = match input.array::<1>()? {
            [0x58] => Some(u16::from(u8::from_be_bytes(input.array()?))).filter(|n| *n >= 24),
            [0x59] => Some(u16::from_be_bytes(input.array()?)).filter(|n| *n >= 256),
            _ => None,
        }
        .ok_or(FormError::X5Chain)?;
        input.skip(usize::from(certificate))?;
        // … tag 24 on the MSO, …
        input.literal(b"\x59\x01\x63\xd8\x18\x59\x01\x5e")?;
        let mso_offset = input.offset;
        let mso: [u8; MSO_LEN] = input.array()?;
        // … h(r ‖ s) ]}
        input.literal(b"\x58\x40")?;
        let issuer_signature = input.array()?;
        input.finish()?;

        let fields = Fields::read(Reader::at(&mso, mso_offset))?;
        let time = |text: &[u8; 20]| DigitTime::read(text).ok_or(FormError::Validity);
        time(&fields.signed)?;
        let valid_from = time(&fields.valid_from)?;
        let valid_until = time(&fields.valid_until)?;
        let device_key = fields.device_key()?;
        let mut sig_structure = [0; SIG_STRUCTURE_LEN];
        for (to, from) in sig_structure
            .iter_mut()
            .zip(SIG_STRUCTURE_HEAD.iter().chain(&mso))
        {
            *to = *from;
        }
        Ok(Self {
            sig_structure,
            issuer_signature,
            fields,
            device_key,
            valid_from,
            valid_until,
        })
    }

    /// The issuer's `Sig_structure`: the head of Section 2, then the MSO.
    #[must_use]
    pub fn sig_structure(&self) -> &[u8; SIG_STRUCTURE_LEN] {
        &self.sig_structure
    }

    /// The issuer's signature r ‖ s.
    #[must_use]
    pub fn issuer_signature(&self) -> &[u8; 64] {
        &self.issuer_signature
    }

    /// `bsc`, digestID 0.
    #[must_use]
    pub fn bsc(&self) -> &[u8; 32] {
        &self.fields.bsc
    }

    /// The device key: x, and the y of the parity `sign` gives.
    #[must_use]
    pub fn device_key(&self) -> &PublicKey {
        &self.device_key
    }

    /// `validFrom`.
    #[must_use]
    pub fn valid_from(&self) -> DigitTime {
        self.valid_from
    }

    /// `validUntil`.
    #[must_use]
    pub fn valid_until(&self) -> DigitTime {
        self.valid_until
    }

    /// The [`FIELD_BYTES`] bytes of the seven fields, in `Sig_structure` order: `bsc`, `psc`, x,
    /// `sign`, `signed`, `validFrom`, `validUntil`.
    #[must_use]
    pub fn field_bytes(&self) -> Vec<u8> {
        let f = &self.fields;
        [
            &f.bsc[..],
            &f.psc,
            &f.device_x,
            &[f.device_sign],
            &f.signed,
            &f.valid_from,
            &f.valid_until,
        ]
        .concat()
    }
}

/// Shows the device key and the validity: the commitments stay undisclosed.
impl std::fmt::Debug for DecoyCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DecoyCredential")
            .field("device_key", &self.device_key)
            .field("valid_from", &self.valid_from)
            .field("valid_until", &self.valid_until)
            .finish_non_exhaustive()
    }
}

impl Fields {
    /// The fields of the MSO of Section 2.
    fn read(mut mso: Reader<'_>) -> Result<Self, FormError> {
        mso.literal(b"\xa6\x67version\x631.0\x6fdigestAlgorithm\x67SHA-256")?;
        mso.literal(b"\x67docType\x78\x1ceu.europa.ec.eudi.nym_auth.1")?;
        mso.literal(b"\x6cvalueDigests\xa1\x6eeu.nym_auth.v1\xa2\x00\x58\x20")?;
        let bsc = mso.array()?;
        mso.literal(b"\x01\x58\x20")?;
        let psc = mso.array()?;
        mso.literal(b"\x6ddeviceKeyInfo\xa1\x69deviceKey\xa4\x01\x02\x20\x01\x21\x58\x20")?;
        let device_x = mso.array()?;
        mso.literal(b"\x22")?;
        let [device_sign] = mso.array()?;
        mso.literal(b"\x6cvalidityInfo\xa3\x66signed\xc0\x74")?;
        let signed = mso.array()?;
        mso.literal(b"\x69validFrom\xc0\x74")?;
        let valid_from = mso.array()?;
        mso.literal(b"\x6avalidUntil\xc0\x74")?;
        let valid_until = mso.array()?;
        mso.finish()?;
        Ok(Self {
            bsc,
            psc,
            device_x,
            device_sign,
            signed,
            valid_from,
            valid_until,
        })
    }

    /// The P-256 point of x and the parity of y: `F5` odd and `F4` even (Section 2; SEC 1 v2.0,
    /// Section 2.3.4).
    fn device_key(&self) -> Result<PublicKey, FormError> {
        let tag = match self.device_sign {
            0xf4 => 0x02,
            0xf5 => 0x03,
            _ => return Err(FormError::DeviceKey),
        };
        let mut compressed = [tag; 33];
        for (to, from) in compressed.iter_mut().skip(1).zip(&self.device_x) {
            *to = *from;
        }
        let encoded = EncodedPoint::from_bytes(compressed).map_err(|_| FormError::DeviceKey)?;
        let point = Option::<AffinePoint>::from(AffinePoint::from_encoded_point(&encoded))
            .ok_or(FormError::DeviceKey)?;
        PublicKey::from_affine(point).map_err(|_| FormError::DeviceKey)
    }
}

/// A reader over bytes that reports offsets in the whole `IssuerSigned`.
struct Reader<'a> {
    rest: &'a [u8],
    offset: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self::at(bytes, 0)
    }

    fn at(bytes: &'a [u8], offset: usize) -> Self {
        Self {
            rest: bytes,
            offset,
        }
    }

    /// Consumes `expected`.
    fn literal(&mut self, expected: &[u8]) -> Result<(), FormError> {
        if let Some(position) = self
            .rest
            .iter()
            .zip(expected)
            .position(|(byte, wanted)| byte != wanted)
        {
            return Err(FormError::Byte(self.offset + position));
        }
        self.skip(expected.len())
    }

    /// Consumes the next `N` bytes.
    fn array<const N: usize>(&mut self) -> Result<[u8; N], FormError> {
        let (bytes, rest) = self
            .rest
            .split_first_chunk::<N>()
            .ok_or(FormError::Truncated)?;
        self.rest = rest;
        self.offset += N;
        Ok(*bytes)
    }

    /// Consumes `count` bytes.
    fn skip(&mut self, count: usize) -> Result<(), FormError> {
        let (_, rest) = self
            .rest
            .split_at_checked(count)
            .ok_or(FormError::Truncated)?;
        self.rest = rest;
        self.offset += count;
        Ok(())
    }

    /// Ends the form.
    fn finish(self) -> Result<(), FormError> {
        match self.rest.len() {
            0 => Ok(()),
            trailing => Err(FormError::Trailing(trailing)),
        }
    }
}
