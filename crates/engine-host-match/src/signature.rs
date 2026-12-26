//! The signatures the engine verifies under a public key: a host's signature under the holder key
//! a credential binds (RFC 9901 §4.3; ISO/IEC 18013-5 §9.1.3.6), and a PaSO metadata JWT's under
//! its issuer's key (Proof Metadata §7 step 2). [`SignatureCheck::of`] reads an algorithm and a
//! key. [`register`](crate::register) refuses a credential whose holder key it does not read, so
//! a host's signature never meets an unverifiable key after the End-User's consent.
//!
//! The algorithms, by the key's form:
//! - a JWK (RFC 7517): ES256 on P-256, ES384 on P-384 and ES512 on P-521 (RFC 7518 §3.4); ES256K
//!   on secp256k1 (RFC 8812 §3.2); EdDSA on Ed25519 or Ed448 (RFC 8037 §3.1); Ed25519 and Ed448
//!   on their curves (RFC 9864 §2.2); ML-DSA-44, ML-DSA-65 and ML-DSA-87 on an AKP key (RFC 9964
//!   §3).
//! - a `COSE_Key` (RFC 9052 §7): ES256, ES384 and ES512 on each EC2 curve of ISO/IEC 18013-5
//!   Table 22 (RFC 9053 §2.1); ESP256, ESP384, ESP512, ESB256, ESB320, ESB384 and ESB512 on their curve
//!   (RFC 9864 §2.1); EdDSA, Ed25519 and Ed448 as for a JWK; the ML-DSA sets on an AKP key
//!   (RFC 9964 §8.1).
//!
//! ECDSA's signature is R ‖ S, each of the curve's size (RFC 7518 §3.4; RFC 9053 §2.1). Its hash
//! becomes an integer as FIPS 186-5 §6.4.1 says: truncated to the order's bits, or zero-padded,
//! so ES256 verifies on P-521 too. ECDSA on brainpoolP320r1 and brainpoolP512r1, which no
//! RustCrypto crate implements, is siros-brainpool's.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ecdsa::elliptic_curve::CurveArithmetic;
use ecdsa::signature::hazmat::PrehashVerifier as _;
use ecdsa::{EcdsaCurve, Signature as EcdsaSignature, VerifyingKey as EcdsaKey};
use ed25519_dalek::Verifier as _;
use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa44, MlDsa65, MlDsa87, MlDsaParams};
use sha2::{Digest as _, Sha256, Sha384, Sha512};
use siros_mdoc::stored::{Curve as CoseCurve, DeviceKey};
use siros_openid4vp::host::HolderKey;
use siros_openid4vp::jose::VerificationKey;
use siros_openid4vp::json::Node;

/// Why the engine verifies no signature of an algorithm under a key.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unverifiable {
    /// An algorithm the engine verifies no signature under.
    #[error("the engine verifies no signature under {alg}")]
    Algorithm {
        /// The algorithm's name.
        alg: String,
    },
    /// A key the algorithm does not sign with: another type or curve.
    #[error("{alg} signs with no {key} key")]
    KeyKind {
        /// The algorithm's name.
        alg: String,
        /// The key's type, curve or parameter set.
        key: String,
    },
    /// The key does not read: a member absent or malformed, a `COSE_Key` its reader refuses, or a
    /// point off its curve.
    #[error("the key does not read: {reason}")]
    Key {
        /// Why.
        reason: String,
    },
}

/// A signature the key does not verify.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the signature does not verify under the key")]
pub struct BadSignature;

/// An algorithm and the key a signature of it verifies under, both read.
pub struct SignatureCheck(Check);

impl std::fmt::Debug for SignatureCheck {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match &self.0 {
            Check::Ecdsa(..) => "SignatureCheck(ECDSA)",
            Check::Ed25519(_) => "SignatureCheck(Ed25519)",
            Check::Ed448(_) => "SignatureCheck(Ed448)",
            Check::MlDsa44(_) => "SignatureCheck(ML-DSA-44)",
            Check::MlDsa65(_) => "SignatureCheck(ML-DSA-65)",
            Check::MlDsa87(_) => "SignatureCheck(ML-DSA-87)",
        })
    }
}

impl SignatureCheck {
    /// The check of a signature under `alg` by the holder key `key`.
    ///
    /// # Errors
    ///
    /// [`Unverifiable`]: an algorithm the engine does not verify, a key it does not sign with,
    /// a curve the engine does not compute on, or a key that does not read.
    pub fn of(alg: &str, key: &HolderKey) -> Result<Self, Unverifiable> {
        match key {
            HolderKey::Jwk(key) => Self::of_jwk(alg, key),
            HolderKey::Cose(encoded) => {
                let key = DeviceKey::of_cose(encoded).map_err(|e| Unverifiable::Key {
                    reason: e.to_string(),
                })?;
                Ok(Self(Check::of(alg, Form::Cose, Public::of_cose(&key)?)?))
            }
        }
    }

    /// The check of a signature under `alg` by the JWK `key`.
    ///
    /// # Errors
    ///
    /// As [`SignatureCheck::of`].
    pub fn of_jwk(alg: &str, key: &VerificationKey) -> Result<Self, Unverifiable> {
        Ok(Self(Check::of(alg, Form::Jose, Public::of_jwk(key)?)?))
    }

    /// Whether `signature` signs `input`.
    ///
    /// # Errors
    ///
    /// [`BadSignature`]: the signature is of another size or does not verify.
    pub fn verify(&self, input: &[u8], signature: &[u8]) -> Result<(), BadSignature> {
        self.0.verify(input, signature)
    }
}

/// The hash an ECDSA algorithm takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Hash {
    Sha256,
    Sha384,
    Sha512,
}

impl Hash {
    fn digest(self, input: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha256 => Sha256::digest(input).to_vec(),
            Self::Sha384 => Sha384::digest(input).to_vec(),
            Self::Sha512 => Sha512::digest(input).to_vec(),
        }
    }
}

/// The Weierstrass curves of the registries (RFC 7518 §6.2.1.1; RFC 8812 §3.1; RFC 9053 §7.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Curve {
    P256,
    P384,
    P521,
    Secp256k1,
    BrainpoolP256r1,
    BrainpoolP320r1,
    BrainpoolP384r1,
    BrainpoolP512r1,
}

impl Curve {
    const ALL: [Self; 8] = [
        Self::P256,
        Self::P384,
        Self::P521,
        Self::Secp256k1,
        Self::BrainpoolP256r1,
        Self::BrainpoolP320r1,
        Self::BrainpoolP384r1,
        Self::BrainpoolP512r1,
    ];

    /// The registries' name.
    const fn name(self) -> &'static str {
        match self {
            Self::P256 => "P-256",
            Self::P384 => "P-384",
            Self::P521 => "P-521",
            Self::Secp256k1 => "secp256k1",
            Self::BrainpoolP256r1 => "brainpoolP256r1",
            Self::BrainpoolP320r1 => "brainpoolP320r1",
            Self::BrainpoolP384r1 => "brainpoolP384r1",
            Self::BrainpoolP512r1 => "brainpoolP512r1",
        }
    }

    /// The octets of a coordinate (SEC 1 §2.3.3).
    const fn size(self) -> usize {
        match self {
            Self::P256 | Self::Secp256k1 | Self::BrainpoolP256r1 => 32,
            Self::BrainpoolP320r1 => 40,
            Self::P384 | Self::BrainpoolP384r1 => 48,
            Self::BrainpoolP512r1 => 64,
            Self::P521 => 66,
        }
    }

    /// The curve JOSE's polymorphic name fixes for a hash (RFC 7518 §3.4).
    const fn jose(hash: Hash) -> Self {
        match hash {
            Hash::Sha256 => Self::P256,
            Hash::Sha384 => Self::P384,
            Hash::Sha512 => Self::P521,
        }
    }
}

/// The Edwards curves (RFC 8037 §2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Edwards {
    Ed25519,
    Ed448,
}

/// The ML-DSA parameter sets (FIPS 204; RFC 9964 §2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MlDsa {
    MlDsa44,
    MlDsa65,
    MlDsa87,
}

impl MlDsa {
    fn of(name: &str) -> Option<Self> {
        match name {
            "ML-DSA-44" => Some(Self::MlDsa44),
            "ML-DSA-65" => Some(Self::MlDsa65),
            "ML-DSA-87" => Some(Self::MlDsa87),
            _ => None,
        }
    }

    const fn name(self) -> &'static str {
        match self {
            Self::MlDsa44 => "ML-DSA-44",
            Self::MlDsa65 => "ML-DSA-65",
            Self::MlDsa87 => "ML-DSA-87",
        }
    }
}

/// A signature algorithm, by its name in JOSE's or COSE's registry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Algorithm {
    /// ES256, ES384, ES512: one curve each in JOSE (RFC 7518 §3.4), any EC2 curve in COSE
    /// (RFC 9053 §2.1).
    Polymorphic(Hash),
    /// A fully-specified ECDSA algorithm: ESP256, ESP384, ESP512, ESB256, ESB320, ESB384, ESB512
    /// (RFC 9864 §2.1), ES256K (RFC 8812 §3.2).
    Fixed(Curve, Hash),
    /// EdDSA, on either Edwards curve (RFC 8037 §3.1).
    EdDsa,
    /// Ed25519 or Ed448 (RFC 9864 §2.2).
    Pure(Edwards),
    /// An ML-DSA parameter set (RFC 9964 §3).
    MlDsa(MlDsa),
}

impl Algorithm {
    fn of(name: &str) -> Option<Self> {
        Some(match name {
            "ES256" => Self::Polymorphic(Hash::Sha256),
            "ES384" => Self::Polymorphic(Hash::Sha384),
            "ES512" => Self::Polymorphic(Hash::Sha512),
            "ESP256" => Self::Fixed(Curve::P256, Hash::Sha256),
            "ESP384" => Self::Fixed(Curve::P384, Hash::Sha384),
            "ESP512" => Self::Fixed(Curve::P521, Hash::Sha512),
            "ESB256" => Self::Fixed(Curve::BrainpoolP256r1, Hash::Sha256),
            "ESB320" => Self::Fixed(Curve::BrainpoolP320r1, Hash::Sha384),
            "ESB384" => Self::Fixed(Curve::BrainpoolP384r1, Hash::Sha384),
            "ESB512" => Self::Fixed(Curve::BrainpoolP512r1, Hash::Sha512),
            "ES256K" => Self::Fixed(Curve::Secp256k1, Hash::Sha256),
            "EdDSA" => Self::EdDsa,
            "Ed25519" => Self::Pure(Edwards::Ed25519),
            "Ed448" => Self::Pure(Edwards::Ed448),
            other => Self::MlDsa(MlDsa::of(other)?),
        })
    }
}

/// The registry a key's form follows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Form {
    /// A JWK: JOSE's algorithms.
    Jose,
    /// A `COSE_Key`: COSE's algorithms.
    Cose,
}

/// A public key as its form writes it, its point and its curve read.
enum Public {
    /// A Weierstrass curve's SEC 1 point.
    Ec { curve: Curve, sec1: Vec<u8> },
    /// An Edwards curve's public key.
    Okp { curve: Edwards, x: Vec<u8> },
    /// An AKP key: its parameter set and its `pub` (RFC 9964 §3, §8.1).
    Akp { set: MlDsa, public: Vec<u8> },
}

impl Public {
    /// A JWK's key (RFC 7518 §6.2.1; RFC 8037 §2; RFC 9964 §3).
    fn of_jwk(key: &VerificationKey) -> Result<Self, Unverifiable> {
        let jwk = key.jwk();
        let text = |name: &'static str| {
            jwk.member(name)
                .and_then(Node::as_str)
                .ok_or_else(|| Unverifiable::Key {
                    reason: format!("no string {name}"),
                })
        };
        let bytes = |name: &'static str| {
            URL_SAFE_NO_PAD
                .decode(text(name)?)
                .map_err(|_| Unverifiable::Key {
                    reason: format!("{name} is no base64url"),
                })
        };
        match text("kty")? {
            "EC" => {
                let crv = text("crv")?;
                let curve = Curve::ALL
                    .into_iter()
                    .find(|curve| curve.name() == crv)
                    .ok_or_else(|| Unverifiable::KeyKind {
                        alg: "ECDSA".to_owned(),
                        key: crv.to_owned(),
                    })?;
                let (x, y) = (bytes("x")?, bytes("y")?);
                if x.len() != curve.size() || y.len() != curve.size() {
                    return Err(Unverifiable::Key {
                        reason: format!("a coordinate is no {} octets", curve.size()),
                    });
                }
                let mut sec1 = vec![0x04];
                sec1.extend(x);
                sec1.extend(y);
                Ok(Self::Ec { curve, sec1 })
            }
            "OKP" => {
                let curve = match text("crv")? {
                    "Ed25519" => Edwards::Ed25519,
                    "Ed448" => Edwards::Ed448,
                    other => {
                        return Err(Unverifiable::KeyKind {
                            alg: "EdDSA".to_owned(),
                            key: other.to_owned(),
                        });
                    }
                };
                Ok(Self::Okp {
                    curve,
                    x: bytes("x")?,
                })
            }
            "AKP" => {
                let alg = text("alg")?;
                let set = MlDsa::of(alg).ok_or_else(|| Unverifiable::Algorithm {
                    alg: alg.to_owned(),
                })?;
                Ok(Self::Akp {
                    set,
                    public: bytes("pub")?,
                })
            }
            other => Err(Unverifiable::KeyKind {
                alg: "a signature".to_owned(),
                key: other.to_owned(),
            }),
        }
    }

    /// A `COSE_Key`'s key, as siros-mdoc reads it (RFC 9053 §7.1, §7.2; RFC 9964 §8.1).
    fn of_cose(key: &DeviceKey) -> Result<Self, Unverifiable> {
        let unread = || Unverifiable::Key {
            reason: "the COSE_Key holds no public key".to_owned(),
        };
        let Some(curve) = key.curve() else {
            let set = key
                .algorithm()
                .and_then(|alg| MlDsa::of(alg.name()))
                .ok_or_else(unread)?;
            return Ok(Self::Akp {
                set,
                public: key.public_bytes().ok_or_else(unread)?.to_vec(),
            });
        };
        let weierstrass = match curve {
            CoseCurve::P256 => Curve::P256,
            CoseCurve::P384 => Curve::P384,
            CoseCurve::P521 => Curve::P521,
            CoseCurve::BrainpoolP256r1 => Curve::BrainpoolP256r1,
            CoseCurve::BrainpoolP320r1 => Curve::BrainpoolP320r1,
            CoseCurve::BrainpoolP384r1 => Curve::BrainpoolP384r1,
            CoseCurve::BrainpoolP512r1 => Curve::BrainpoolP512r1,
            CoseCurve::Ed25519 | CoseCurve::Ed448 => {
                let edwards = if curve == CoseCurve::Ed25519 {
                    Edwards::Ed25519
                } else {
                    Edwards::Ed448
                };
                return Ok(Self::Okp {
                    curve: edwards,
                    x: key.public_bytes().ok_or_else(unread)?.to_vec(),
                });
            }
            CoseCurve::X25519 | CoseCurve::X448 => {
                return Err(Unverifiable::KeyKind {
                    alg: "a signature".to_owned(),
                    key: curve.name().to_owned(),
                });
            }
        };
        let sec1 = match (key.p256(), key.p256_compressed(), key.public_bytes()) {
            (Some(point), _, _) => point.sec1().to_vec(),
            (_, Some(point), _) => point.sec1().to_vec(),
            (_, _, Some(point)) => point.to_vec(),
            (None, None, None) => return Err(unread()),
        };
        Ok(Self::Ec {
            curve: weierstrass,
            sec1,
        })
    }

    /// The key's type, curve or set, as an error names it.
    fn kind(&self) -> &'static str {
        match self {
            Self::Ec { curve, .. } => curve.name(),
            Self::Okp {
                curve: Edwards::Ed25519,
                ..
            } => "Ed25519",
            Self::Okp {
                curve: Edwards::Ed448,
                ..
            } => "Ed448",
            Self::Akp { set, .. } => set.name(),
        }
    }
}

/// An ECDSA key on a curve the engine computes on.
enum Ecdsa {
    P256(EcdsaKey<p256::NistP256>),
    P384(EcdsaKey<p384::NistP384>),
    P521(EcdsaKey<p521::NistP521>),
    Secp256k1(EcdsaKey<k256::Secp256k1>),
    BrainpoolP256r1(EcdsaKey<bp256::BrainpoolP256r1>),
    BrainpoolP320r1(EcdsaKey<siros_brainpool::p320::BrainpoolP320r1>),
    BrainpoolP384r1(EcdsaKey<bp384::BrainpoolP384r1>),
    BrainpoolP512r1(EcdsaKey<siros_brainpool::p512::BrainpoolP512r1>),
}

impl Ecdsa {
    /// The key of the SEC 1 point `sec1` on `curve`.
    fn of(curve: Curve, sec1: &[u8]) -> Result<Self, Unverifiable> {
        let off = |_| Unverifiable::Key {
            reason: format!("no point of {}", curve.name()),
        };
        Ok(match curve {
            Curve::P256 => Self::P256(EcdsaKey::from_sec1_bytes(sec1).map_err(off)?),
            Curve::P384 => Self::P384(EcdsaKey::from_sec1_bytes(sec1).map_err(off)?),
            Curve::P521 => Self::P521(EcdsaKey::from_sec1_bytes(sec1).map_err(off)?),
            Curve::Secp256k1 => Self::Secp256k1(EcdsaKey::from_sec1_bytes(sec1).map_err(off)?),
            Curve::BrainpoolP256r1 => {
                Self::BrainpoolP256r1(EcdsaKey::from_sec1_bytes(sec1).map_err(off)?)
            }
            Curve::BrainpoolP320r1 => {
                Self::BrainpoolP320r1(EcdsaKey::from_sec1_bytes(sec1).map_err(off)?)
            }
            Curve::BrainpoolP384r1 => {
                Self::BrainpoolP384r1(EcdsaKey::from_sec1_bytes(sec1).map_err(off)?)
            }
            Curve::BrainpoolP512r1 => {
                Self::BrainpoolP512r1(EcdsaKey::from_sec1_bytes(sec1).map_err(off)?)
            }
        })
    }

    /// Whether R ‖ S verifies over `prehash`. secp256k1's implementation refuses a high S
    /// (BIP 62), which RFC 8812 does not: the check takes S as written or as n − S.
    fn verify(&self, prehash: &[u8], signature: &[u8]) -> Result<(), BadSignature> {
        match self {
            Self::P256(key) => verified(key, prehash, parsed(signature)?),
            Self::P384(key) => verified(key, prehash, parsed(signature)?),
            Self::P521(key) => verified(key, prehash, parsed(signature)?),
            Self::Secp256k1(key) => {
                let signature: EcdsaSignature<k256::Secp256k1> = parsed(signature)?;
                verified(key, prehash, signature.normalize_s())
            }
            Self::BrainpoolP256r1(key) => verified(key, prehash, parsed(signature)?),
            Self::BrainpoolP320r1(key) => verified(key, prehash, parsed(signature)?),
            Self::BrainpoolP384r1(key) => verified(key, prehash, parsed(signature)?),
            Self::BrainpoolP512r1(key) => verified(key, prehash, parsed(signature)?),
        }
    }
}

/// R ‖ S, each of the curve's size.
fn parsed<C: EcdsaCurve>(signature: &[u8]) -> Result<EcdsaSignature<C>, BadSignature> {
    EcdsaSignature::from_slice(signature).map_err(|_| BadSignature)
}

/// Whether `signature` verifies over `prehash` under `key`.
fn verified<C>(
    key: &EcdsaKey<C>,
    prehash: &[u8],
    signature: EcdsaSignature<C>,
) -> Result<(), BadSignature>
where
    C: EcdsaCurve + CurveArithmetic,
{
    key.verify_prehash(prehash, &signature)
        .map_err(|_| BadSignature)
}

/// A check, its key read.
enum Check {
    Ecdsa(Ecdsa, Hash),
    Ed25519(ed25519_dalek::VerifyingKey),
    Ed448(Box<ed448_goldilocks::VerifyingKey>),
    MlDsa44(Box<ml_dsa::VerifyingKey<MlDsa44>>),
    MlDsa65(Box<ml_dsa::VerifyingKey<MlDsa65>>),
    MlDsa87(Box<ml_dsa::VerifyingKey<MlDsa87>>),
}

impl Check {
    /// The check of `alg` under `public`, the key of form `form`.
    fn of(alg: &str, form: Form, public: Public) -> Result<Self, Unverifiable> {
        let algorithm = Algorithm::of(alg).ok_or_else(|| Unverifiable::Algorithm {
            alg: alg.to_owned(),
        })?;
        let other = |public: &Public| Unverifiable::KeyKind {
            alg: alg.to_owned(),
            key: public.kind().to_owned(),
        };
        match (algorithm, public) {
            (Algorithm::Polymorphic(hash), Public::Ec { curve, sec1 })
                if (form == Form::Jose && curve == Curve::jose(hash))
                    || (form == Form::Cose && curve != Curve::Secp256k1) =>
            {
                Ok(Self::Ecdsa(Ecdsa::of(curve, &sec1)?, hash))
            }
            (Algorithm::Fixed(fixed, hash), Public::Ec { curve, sec1 }) if fixed == curve => {
                Ok(Self::Ecdsa(Ecdsa::of(curve, &sec1)?, hash))
            }
            (
                Algorithm::EdDsa | Algorithm::Pure(Edwards::Ed25519),
                Public::Okp {
                    curve: Edwards::Ed25519,
                    x,
                },
            ) => {
                let x = <[u8; 32]>::try_from(x.as_slice()).map_err(|_| Unverifiable::Key {
                    reason: "an Ed25519 key is no 32 octets".to_owned(),
                })?;
                ed25519_dalek::VerifyingKey::from_bytes(&x)
                    .map(Self::Ed25519)
                    .map_err(|e| Unverifiable::Key {
                        reason: e.to_string(),
                    })
            }
            (
                Algorithm::EdDsa | Algorithm::Pure(Edwards::Ed448),
                Public::Okp {
                    curve: Edwards::Ed448,
                    x,
                },
            ) => {
                let x = <[u8; 57]>::try_from(x.as_slice()).map_err(|_| Unverifiable::Key {
                    reason: "an Ed448 key is no 57 octets".to_owned(),
                })?;
                ed448_goldilocks::VerifyingKey::from_bytes(&x)
                    .map(|key| Self::Ed448(Box::new(key)))
                    .map_err(|e| Unverifiable::Key {
                        reason: e.to_string(),
                    })
            }
            (Algorithm::MlDsa(set), Public::Akp { set: own, public }) if set == own => {
                Ok(match set {
                    MlDsa::MlDsa44 => Self::MlDsa44(Box::new(ml_dsa_key(&public)?)),
                    MlDsa::MlDsa65 => Self::MlDsa65(Box::new(ml_dsa_key(&public)?)),
                    MlDsa::MlDsa87 => Self::MlDsa87(Box::new(ml_dsa_key(&public)?)),
                })
            }
            (_, public) => Err(other(&public)),
        }
    }

    fn verify(&self, input: &[u8], signature: &[u8]) -> Result<(), BadSignature> {
        match self {
            Self::Ecdsa(key, hash) => key.verify(&hash.digest(input), signature),
            Self::Ed25519(key) => {
                let signature =
                    ed25519_dalek::Signature::from_slice(signature).map_err(|_| BadSignature)?;
                key.verify(input, &signature).map_err(|_| BadSignature)
            }
            Self::Ed448(key) => {
                let signature =
                    ed448_goldilocks::Signature::try_from(signature).map_err(|_| BadSignature)?;
                key.verify_raw(&signature, input).map_err(|_| BadSignature)
            }
            Self::MlDsa44(key) => ml_dsa_verifies(key, input, signature),
            Self::MlDsa65(key) => ml_dsa_verifies(key, input, signature),
            Self::MlDsa87(key) => ml_dsa_verifies(key, input, signature),
        }
    }
}

/// The ML-DSA key of an AKP key's `pub` (RFC 9964 §3; FIPS 204 §7.2).
fn ml_dsa_key<P: MlDsaParams>(public: &[u8]) -> Result<ml_dsa::VerifyingKey<P>, Unverifiable> {
    let encoded = EncodedVerifyingKey::<P>::try_from(public).map_err(|_| Unverifiable::Key {
        reason: "an ML-DSA key of another size".to_owned(),
    })?;
    Ok(ml_dsa::VerifyingKey::decode(&encoded))
}

/// Whether the signature verifies under pure ML-DSA with an empty context (RFC 9964 §3; FIPS 204
/// §5.3).
fn ml_dsa_verifies<P: MlDsaParams>(
    key: &ml_dsa::VerifyingKey<P>,
    input: &[u8],
    signature: &[u8],
) -> Result<(), BadSignature> {
    let encoded = EncodedSignature::<P>::try_from(signature).map_err(|_| BadSignature)?;
    let signature = ml_dsa::Signature::<P>::decode(&encoded).ok_or(BadSignature)?;
    key.verify_with_context(input, &[], &signature)
        .then_some(())
        .ok_or(BadSignature)
}
