//! `issuerAuth`: the issuer's `COSE_Sign1` over the MSO (ISO/IEC 18013-5, 9.1.2.4).

use siros_openid4vp::cbor::cose::read_sign1;
use siros_openid4vp::cbor::{Item, Value, Written};
use siros_openid4vp::wallet::DerCertificate;

use super::error::{ArrayIndex, MemberFault};
use super::item::Read as _;

use super::error::{AlgorithmFault, IssuerAuthFault, MdocError};
use super::signature::{CoseAlgorithm, IssuerSignature, SigStructure};

/// The COSE label of `alg` (RFC 9052 §3.1).
const ALG: i64 = 1;
/// The COSE label of `x5chain` (RFC 9360 §2).
const X5CHAIN: i64 = 33;

/// `issuerAuth`, as the issuer wrote it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssuerAuth {
    encoded: Item,
    algorithm: CoseAlgorithm,
    x5chain: CertificateChain,
    sig_structure: SigStructure,
    signature: Vec<u8>,
}

impl IssuerAuth {
    /// An untagged `COSE_Sign1` the core's `cose::read_sign1` reads by RFC 9052's rules, and its
    /// payload. ISO/IEC 18013-5:2021 §9.1.2.4 puts `alg` in the protected bucket and `x5chain` in
    /// the unprotected one.
    pub(crate) fn read(item: &Written<'_>) -> Result<(Self, Vec<u8>), MdocError> {
        let sign1 = read_sign1(item.to_value())
            .map_err(|fault| MdocError::IssuerAuth(IssuerAuthFault::Cose(fault.into())))?;
        let alg = sign1
            .protected()
            .get(ALG)
            .ok_or(MdocError::Algorithm(AlgorithmFault::Absent))?;
        let algorithm = alg
            .as_int()
            .map(CoseAlgorithm::new)
            .ok_or(MdocError::Algorithm(AlgorithmFault::NotI64))?;
        let x5chain = x5chain(sign1.unprotected().get(X5CHAIN)).map_err(MdocError::X5chain)?;
        let payload = sign1
            .payload()
            .ok_or(MdocError::IssuerAuth(IssuerAuthFault::Detached))?;
        // RFC 9052 §4.4 with ISO/IEC 18013-5:2021 §9.1.2.4's empty external_aad.
        let sig_structure = SigStructure::new(sign1.sig_structure(&[], payload));
        let auth = Self {
            encoded: Item::from(item),
            algorithm,
            x5chain,
            sig_structure,
            signature: sign1.signature().to_vec(),
        };
        Ok((auth, payload.to_vec()))
    }

    /// The `COSE_Sign1`, as the issuer wrote it.
    #[must_use]
    pub fn as_cbor(&self) -> &[u8] {
        self.encoded.as_bytes()
    }

    /// The `COSE_Sign1` as a data item a presentation holds.
    pub(crate) fn item(&self) -> &Item {
        &self.encoded
    }

    /// The COSE algorithm of the protected header.
    #[must_use]
    pub fn algorithm(&self) -> CoseAlgorithm {
        self.algorithm
    }

    /// `x5chain` (RFC 9360): the issuer's certificates, the Document Signer's first.
    #[must_use]
    pub fn x5chain(&self) -> &CertificateChain {
        &self.x5chain
    }

    /// The COSE `Sig_structure` the signature covers.
    #[must_use]
    pub fn sig_structure(&self) -> &SigStructure {
        &self.sig_structure
    }

    /// The signature, in the form [`IssuerAuth::algorithm`] defines.
    #[must_use]
    pub fn signature(&self) -> IssuerSignature<'_> {
        IssuerSignature(&self.signature)
    }
}

/// `x5chain`: one certificate, or a non-empty array of them, the signer's first (RFC 9360 §2).
fn x5chain(item: Option<&Value>) -> Result<CertificateChain, MemberFault> {
    let item = item.ok_or(MemberFault::Absent)?;
    match (item.bytes(), item.items()) {
        (Some(der), _) => Ok(CertificateChain::new(der.to_vec(), Vec::new())),
        (_, Some(certificates)) => {
            let mut ders = certificates.iter().enumerate().map(|(index, certificate)| {
                certificate
                    .bytes()
                    .map(<[u8]>::to_vec)
                    .ok_or(MemberFault::Entry {
                        position: ArrayIndex::new(index),
                    })
            });
            let document_signer = ders.next().ok_or(MemberFault::Empty)??;
            Ok(CertificateChain::new(
                document_signer,
                ders.collect::<Result<_, _>>()?,
            ))
        }
        _ => Err(MemberFault::WrongType),
    }
}

/// A DER certificate chain, the signer's certificate first: an mdoc's `x5chain` (RFC 9360,
/// Section 2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertificateChain {
    first: Vec<u8>,
    rest: Vec<Vec<u8>>,
}

impl CertificateChain {
    /// The chain of `first` and `rest` after it.
    #[must_use]
    pub(crate) fn new(first: Vec<u8>, rest: Vec<Vec<u8>>) -> Self {
        Self { first, rest }
    }

    /// The signer's certificate.
    #[must_use]
    pub fn first(&self) -> DerCertificate<'_> {
        DerCertificate::new(&self.first)
    }

    /// Every certificate, the signer's first.
    pub fn certificates(&self) -> impl Iterator<Item = DerCertificate<'_>> {
        std::iter::once(self.first.as_slice())
            .chain(self.rest.iter().map(Vec::as_slice))
            .map(DerCertificate::new)
    }
}
