//! COSE signers and the identifiers of `vp_formats_supported` they match (B.2.4), the curves of
//! ISO/IEC 18013-5 Table 22, and B.2.4's identifiers of the device MAC per curve. Phase 2 builds
//! DeviceSignature and DeviceMac over coset.

/// An elliptic curve a device or issuer key is on (ISO/IEC 18013-5 Table 22).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Curve {
    /// P-256.
    P256,
    /// P-384.
    P384,
    /// P-521.
    P521,
    /// X25519.
    X25519,
    /// X448.
    X448,
    /// Ed25519.
    Ed25519,
    /// Ed448.
    Ed448,
    /// brainpoolP256r1.
    BrainpoolP256r1,
    /// brainpoolP320r1.
    BrainpoolP320r1,
    /// brainpoolP384r1.
    BrainpoolP384r1,
    /// brainpoolP512r1.
    BrainpoolP512r1,
}

impl Curve {
    const ALL: [Self; 11] = [
        Self::P256,
        Self::P384,
        Self::P521,
        Self::X25519,
        Self::X448,
        Self::Ed25519,
        Self::Ed448,
        Self::BrainpoolP256r1,
        Self::BrainpoolP320r1,
        Self::BrainpoolP384r1,
        Self::BrainpoolP512r1,
    ];

    /// The curve of a name; `None` for a name outside Table 22.
    #[must_use]
    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|curve| curve.name() == name)
    }

    /// The curve's name: its COSE and JOSE registry name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::P256 => "P-256",
            Self::P384 => "P-384",
            Self::P521 => "P-521",
            Self::X25519 => "X25519",
            Self::X448 => "X448",
            Self::Ed25519 => "Ed25519",
            Self::Ed448 => "Ed448",
            Self::BrainpoolP256r1 => "brainpoolP256r1",
            Self::BrainpoolP320r1 => "brainpoolP320r1",
            Self::BrainpoolP384r1 => "brainpoolP384r1",
            Self::BrainpoolP512r1 => "brainpoolP512r1",
        }
    }
}

/// A signature algorithm a device key states: the polymorphic ECDSA and EdDSA identifiers (RFC 9053
/// §2.1, §2.2) and their fully-specified forms on the curves of ISO/IEC 18013-5 Table 22 (RFC 9864
/// §2). An identifier outside them, an ECDH one for instance, restricts its key to something other
/// than signing (RFC 9052 §7.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SignatureAlgorithm {
    /// ES256.
    Es256,
    /// ES384.
    Es384,
    /// ES512.
    Es512,
    /// EdDSA.
    EdDsa,
    /// ESP256.
    Esp256,
    /// ESP384.
    Esp384,
    /// ESP512.
    Esp512,
    /// ESB256.
    Esb256,
    /// ESB320.
    Esb320,
    /// ESB384.
    Esb384,
    /// ESB512.
    Esb512,
    /// Ed25519.
    Ed25519,
    /// Ed448.
    Ed448,
}

impl SignatureAlgorithm {
    const ALL: [Self; 13] = [
        Self::Es256,
        Self::Es384,
        Self::Es512,
        Self::EdDsa,
        Self::Esp256,
        Self::Esp384,
        Self::Esp512,
        Self::Esb256,
        Self::Esb320,
        Self::Esb384,
        Self::Esb512,
        Self::Ed25519,
        Self::Ed448,
    ];

    /// The algorithm of a COSE identifier; `None` for an identifier of anything else.
    #[must_use]
    pub fn parse(value: i64) -> Option<Self> {
        Self::ALL.into_iter().find(|alg| alg.value() == value)
    }

    /// The name IANA's COSE Algorithms registry gives it, which is its JOSE name (RFC 9053 §2.1,
    /// RFC 9864 §2): what a device signature's ask names (feature `resolve`).
    #[cfg(feature = "resolve")]
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Es256 => "ES256",
            Self::Es384 => "ES384",
            Self::Es512 => "ES512",
            Self::EdDsa => "EdDSA",
            Self::Esp256 => "ESP256",
            Self::Esp384 => "ESP384",
            Self::Esp512 => "ESP512",
            Self::Esb256 => "ESB256",
            Self::Esb320 => "ESB320",
            Self::Esb384 => "ESB384",
            Self::Esb512 => "ESB512",
            Self::Ed25519 => "Ed25519",
            Self::Ed448 => "Ed448",
        }
    }

    /// The COSE identifier.
    #[must_use]
    pub const fn value(self) -> i64 {
        match self {
            Self::Es256 => -7,
            Self::Es384 => -35,
            Self::Es512 => -36,
            Self::EdDsa => -8,
            Self::Esp256 => -9,
            Self::Esp384 => -51,
            Self::Esp512 => -52,
            Self::Esb256 => -265,
            Self::Esb320 => -266,
            Self::Esb384 => -267,
            Self::Esb512 => -268,
            Self::Ed25519 => -19,
            Self::Ed448 => -53,
        }
    }

    /// Whether a key on `curve` makes this algorithm.
    ///
    /// - ES256, ES384, ES512: every EC2 curve. RFC 9053 §2.1 requires `kty` EC2 and only suggests
    ///   a hash per curve; IANA's COSE Elliptic Curves registers each brainpool curve as EC2.
    /// - EdDSA: Ed25519 and Ed448 (RFC 9053 §2.2, §7.1 "for use w/ EdDSA only").
    /// - ESP256, ESP384, ESP512, ESB256, ESB320, ESB384, ESB512: the one curve of its name
    ///   (RFC 9864 §2.1; IANA's COSE Algorithms).
    /// - Ed25519, Ed448: the curve of its name (RFC 9864 §2.2; IANA's COSE Algorithms).
    ///
    /// X25519 and X448 make none: RFC 9053 §7.1 keeps them "for use w/ ECDH only".
    pub(crate) const fn made_on(self, curve: Curve) -> bool {
        match self {
            Self::Es256 | Self::Es384 | Self::Es512 => matches!(
                curve,
                Curve::P256
                    | Curve::P384
                    | Curve::P521
                    | Curve::BrainpoolP256r1
                    | Curve::BrainpoolP320r1
                    | Curve::BrainpoolP384r1
                    | Curve::BrainpoolP512r1
            ),
            Self::EdDsa => matches!(curve, Curve::Ed25519 | Curve::Ed448),
            Self::Esp256 => matches!(curve, Curve::P256),
            Self::Esp384 => matches!(curve, Curve::P384),
            Self::Esp512 => matches!(curve, Curve::P521),
            Self::Esb256 => matches!(curve, Curve::BrainpoolP256r1),
            Self::Esb320 => matches!(curve, Curve::BrainpoolP320r1),
            Self::Esb384 => matches!(curve, Curve::BrainpoolP384r1),
            Self::Esb512 => matches!(curve, Curve::BrainpoolP512r1),
            Self::Ed25519 => matches!(curve, Curve::Ed25519),
            Self::Ed448 => matches!(curve, Curve::Ed448),
        }
    }
}

/// The `alg` of a DeviceMac's COSE header: HMAC 256/256 (RFC 9053 §3.1; ISO/IEC 18013-5 §9.1.3.5),
/// which B.2.2's rule 1 lists.
pub(crate) const HMAC_256_256: i64 = 5;

/// B.2.2's Table 2: the identifier of a device MAC on the device key's curve; `None` for a curve no
/// ECDH agrees a key on.
pub(crate) fn mac_row(curve: Curve) -> Option<i64> {
    match curve {
        Curve::P256 => Some(-65537),
        Curve::P384 => Some(-65538),
        Curve::P521 => Some(-65539),
        Curve::X25519 => Some(-65540),
        Curve::X448 => Some(-65541),
        Curve::BrainpoolP256r1 => Some(-65542),
        Curve::BrainpoolP320r1 => Some(-65543),
        Curve::BrainpoolP384r1 => Some(-65544),
        Curve::BrainpoolP512r1 => Some(-65545),
        Curve::Ed25519 | Curve::Ed448 => None,
    }
}

/// A device key as the view states it: the `alg` it signs with, when it signs, and its curve.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DeviceKeyView {
    alg: Option<SignatureAlgorithm>,
    curve: Curve,
}

impl DeviceKeyView {
    /// The key of `curve` signing with `alg`; `None` for an algorithm the curve does not make
    /// ([`SignatureAlgorithm::made_on`]).
    pub(crate) fn new(alg: Option<SignatureAlgorithm>, curve: Curve) -> Option<Self> {
        alg.is_none_or(|alg| alg.made_on(curve))
            .then_some(Self { alg, curve })
    }

    /// The algorithm; `None` for a key that signs nothing.
    #[cfg(feature = "resolve")]
    pub(crate) const fn alg(self) -> Option<SignatureAlgorithm> {
        self.alg
    }

    /// The key's curve.
    pub(crate) const fn curve(self) -> Curve {
        self.curve
    }

    /// The identifiers a device signature matches; none for a key that signs nothing.
    pub(crate) fn signature_identifiers(self) -> Vec<i64> {
        self.alg.map_or_else(Vec::new, |alg| {
            Signer {
                alg: alg.value(),
                curve: self.curve,
            }
            .identifiers()
        })
    }
}

/// A COSE signer: the `alg` of its COSE header and its key's curve.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Signer {
    /// The COSE algorithm identifier.
    pub(crate) alg: i64,
    /// The key's curve.
    pub(crate) curve: Curve,
}

/// RFC 9864 §2: the fully-specified algorithm each polymorphic COSE algorithm becomes on a curve:
/// ES256 (-7), ES384 (-35), ES512 (-36) and EdDSA (-8).
const FULLY_SPECIFIED: [(i64, Curve, i64); 9] = [
    (-7, Curve::P256, -9),
    (-35, Curve::P384, -51),
    (-36, Curve::P521, -52),
    (-7, Curve::BrainpoolP256r1, -265),
    (-35, Curve::BrainpoolP320r1, -266),
    (-35, Curve::BrainpoolP384r1, -267),
    (-36, Curve::BrainpoolP512r1, -268),
    (-8, Curve::Ed25519, -19),
    (-8, Curve::Ed448, -53),
];

impl Signer {
    /// B.2.4: the identifiers a signature matches, its `alg` and the fully-specified algorithm
    /// of its `alg` on its key's curve.
    pub(crate) fn identifiers(self) -> Vec<i64> {
        std::iter::once(self.alg)
            .chain(
                FULLY_SPECIFIED
                    .iter()
                    .filter(|(alg, curve, _)| *alg == self.alg && *curve == self.curve)
                    .map(|(_, _, specified)| *specified),
            )
            .collect()
    }
}

#[cfg(feature = "resolve")]
use siros_openid4vp::cbor::cose::coset::{
    CoseMac0, CoseMac0Builder, CoseSign1, CoseSign1Builder, HeaderBuilder, MacContext,
    ProtectedHeader, SignatureContext, iana, mac_structure_data, sig_structure_data,
};
#[cfg(feature = "resolve")]
use siros_openid4vp::plugins::Fault;

#[cfg(feature = "resolve")]
/// The registry entry of a device key's algorithm.
pub(crate) const fn registered(alg: SignatureAlgorithm) -> iana::Algorithm {
    match alg {
        SignatureAlgorithm::Es256 => iana::Algorithm::ES256,
        SignatureAlgorithm::Es384 => iana::Algorithm::ES384,
        SignatureAlgorithm::Es512 => iana::Algorithm::ES512,
        SignatureAlgorithm::EdDsa => iana::Algorithm::EdDSA,
        SignatureAlgorithm::Esp256 => iana::Algorithm::ESP256,
        SignatureAlgorithm::Esp384 => iana::Algorithm::ESP384,
        SignatureAlgorithm::Esp512 => iana::Algorithm::ESP512,
        SignatureAlgorithm::Esb256 => iana::Algorithm::ESB256,
        SignatureAlgorithm::Esb320 => iana::Algorithm::ESB320,
        SignatureAlgorithm::Esb384 => iana::Algorithm::ESB384,
        SignatureAlgorithm::Esb512 => iana::Algorithm::ESB512,
        SignatureAlgorithm::Ed25519 => iana::Algorithm::Ed25519,
        SignatureAlgorithm::Ed448 => iana::Algorithm::Ed448,
    }
}

#[cfg(feature = "resolve")]
/// DeviceSignature (ISO/IEC 18013-5 §9.1.3.6) before its signature: a COSE_Sign1 with the device
/// key's `alg` protected, nothing unprotected, the payload detached (nil) and no signature yet;
/// and what the key signs, RFC 9052 §4.4's Sig_structure of DeviceAuthenticationBytes with an
/// empty external_aad.
pub(crate) fn device_signature(alg: SignatureAlgorithm, detached: &[u8]) -> (CoseSign1, Vec<u8>) {
    let sign1 = CoseSign1Builder::new()
        .protected(HeaderBuilder::new().algorithm(registered(alg)).build())
        .build();
    let input = sig_structure_data(
        SignatureContext::CoseSign1,
        sign1.protected.clone(),
        None,
        b"",
        detached,
    );
    (sign1, input)
}

#[cfg(feature = "resolve")]
/// DeviceMac (ISO/IEC 18013-5 §9.1.3.5): a COSE_Mac0 with HMAC 256/256 (5) protected, nothing
/// unprotected and the payload detached; the tag over RFC 9052 §6.3's MAC_structure of
/// DeviceAuthenticationBytes. coset's builder MACs a set payload alone, so the MAC_structure
/// comes from its `mac_structure_data`.
pub(crate) fn device_mac(
    detached: &[u8],
    mac: impl FnOnce(&[u8]) -> Result<Vec<u8>, Fault>,
) -> Result<CoseMac0, Fault> {
    let protected = HeaderBuilder::new()
        .algorithm(iana::Algorithm::HMAC_256_256)
        .build();
    let to_be_maced = mac_structure_data(
        MacContext::CoseMac0,
        ProtectedHeader {
            original_data: None,
            header: protected.clone(),
        },
        b"",
        detached,
    );
    Ok(CoseMac0Builder::new()
        .protected(protected)
        .tag(mac(&to_be_maced)?)
        .build())
}
