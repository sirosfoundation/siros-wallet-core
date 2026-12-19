// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
//! `SignatureCheck` verifies a host's signature under each holder algorithm and curve the formats
//! register: siros-sdjwt's `cnf.jwk` (RFC 7800 §3.2) and siros-mdoc's `deviceKey` (ISO/IEC
//! 18013-5 §9.1.2.4). Each row's key and signatures come from its algorithm's crate. An honest
//! signature verifies. A signature of another input is refused.

use std::fmt::Write as _;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use ecdsa::signature::hazmat::PrehashSigner as _;
use engine_host_match::signature::{BadSignature, SignatureCheck};
use serde_json::{json, Value};
use sha2::Digest as _;
use siros_brainpool::p320::BrainpoolP320r1;
use siros_brainpool::p512::BrainpoolP512r1;
use siros_openid4vp::cbor::{self, Value as Cbor};
use siros_openid4vp::host::HolderKey;
use siros_openid4vp::jose::{PublicJwk, VerificationKey};
use siros_openid4vp::json::Node;

/// The input each honest signature signs.
const INPUT: &[u8] = b"the signing input of a Key Binding JWT or a DeviceAuthentication";

/// The input a forging keystore signs instead.
const OTHER: &[u8] = b"another input than the ask's";

/// A keystore's signature of an input.
type Signer = Box<dyn Fn(&[u8]) -> Vec<u8>>;

/// A holder key a row makes: its public half, and the keystore that signs with it.
struct Key {
    public: Public,
    signs: Signer,
}

/// A public key's parts, as both forms write them.
enum Public {
    /// A Weierstrass curve's coordinates: the curve's JOSE and COSE names, `x` and `y`.
    Ec {
        jose: &'static str,
        cose: i64,
        x: Vec<u8>,
        y: Vec<u8>,
    },
    /// An Edwards curve's public key: the curve's JOSE and COSE names, and `x`.
    Okp {
        jose: &'static str,
        cose: i64,
        x: Vec<u8>,
    },
    /// An ML-DSA key: its set's name and COSE identifier, and `pub` (RFC 9964 §3, §8.1).
    Akp {
        alg: &'static str,
        cose: i64,
        public: Vec<u8>,
    },
}

impl Public {
    /// The key as a JWK (RFC 7518 §6.2.1; RFC 8037 §2; RFC 9964 §3).
    fn jwk(&self) -> HolderKey {
        let b64 = |bytes: &[u8]| URL_SAFE_NO_PAD.encode(bytes);
        let jwk: Value = match self {
            Self::Ec { jose, x, y, .. } => {
                json!({"kty": "EC", "crv": jose, "x": b64(x), "y": b64(y)})
            }
            Self::Okp { jose, x, .. } => json!({"kty": "OKP", "crv": jose, "x": b64(x)}),
            Self::Akp { alg, public, .. } => json!({"kty": "AKP", "alg": alg, "pub": b64(public)}),
        };
        let text = jwk.to_string();
        let node = Node::parse(&text).expect("the JWK");
        HolderKey::Jwk(VerificationKey::of(
            PublicJwk::parse(node).expect("a public JWK"),
        ))
    }

    /// The key as an encoded `COSE_Key` (RFC 9053 §7.1, §7.2; RFC 9964 §8.1). An EC2 or OKP key
    /// states `alg` when given; an AKP key always states its set.
    fn cose(&self, alg: Option<i64>) -> HolderKey {
        let int = |value: i64| Cbor::Integer(value.into());
        let mut key = match self {
            Self::Ec { cose, x, y, .. } => vec![
                (int(1), int(2)),
                (int(-1), int(*cose)),
                (int(-2), Cbor::Bytes(x.clone())),
                (int(-3), Cbor::Bytes(y.clone())),
            ],
            Self::Okp { cose, x, .. } => vec![
                (int(1), int(1)),
                (int(-1), int(*cose)),
                (int(-2), Cbor::Bytes(x.clone())),
            ],
            Self::Akp { cose, public, .. } => vec![
                (int(1), int(7)),
                (int(3), int(*cose)),
                (int(-1), Cbor::Bytes(public.clone())),
            ],
        };
        if let (Some(alg), false) = (alg, matches!(self, Self::Akp { .. })) {
            key.push((int(3), int(alg)));
        }
        HolderKey::Cose(cbor::encode(&Cbor::Map(key)).expect("the COSE_Key"))
    }
}

/// A scalar the test fixes: 42, in `size` octets.
fn scalar(size: usize) -> Vec<u8> {
    let mut d = vec![0; size];
    if let Some(last) = d.last_mut() {
        *last = 42;
    }
    d
}

/// The hash of an ECDSA algorithm (RFC 7518 §3.4; RFC 9053 §2.1; RFC 9864 §2.1).
#[derive(Clone, Copy)]
enum Hash {
    Sha256,
    Sha384,
    Sha512,
}

impl Hash {
    fn digest(self, input: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha256 => sha2::Sha256::digest(input).to_vec(),
            Self::Sha384 => sha2::Sha384::digest(input).to_vec(),
            Self::Sha512 => sha2::Sha512::digest(input).to_vec(),
        }
    }
}

/// An ECDSA key on the curve `C` from the crate itself, its signatures R ‖ S over `hash`.
macro_rules! ecdsa_key {
    ($curve:ty, $size:expr, $jose:expr, $cose:expr, $hash:expr) => {{
        let key = ecdsa::SigningKey::<$curve>::from_slice(&scalar($size)).expect("a scalar");
        let point = key.verifying_key().to_sec1_point(false);
        let (x, y) = (&point.as_bytes()[1..=$size], &point.as_bytes()[$size + 1..]);
        let hash: Hash = $hash;
        Key {
            public: Public::Ec {
                jose: $jose,
                cose: $cose,
                x: x.to_vec(),
                y: y.to_vec(),
            },
            signs: Box::new(move |input: &[u8]| {
                let signature: ecdsa::Signature<$curve> =
                    key.sign_prehash(&hash.digest(input)).expect("signs");
                signature.to_bytes().to_vec()
            }),
        }
    }};
}

/// An ECDSA key on a curve siros-brainpool defines, its signatures R ‖ S over the digest `D`,
/// made by the ecdsa crate's RFC 6979 signing over the curve's arithmetic. No other crate signs on
/// these curves; Wycheproof's vectors are siros-brainpool's oracle, and these rows check the
/// check's choice of curve and hash.
macro_rules! brainpool_key {
    ($curve:ty, $size:expr, $jose:expr, $cose:expr, $digest:ty) => {{
        let d = elliptic_curve::NonZeroScalar::<$curve>::try_from(scalar($size).as_slice())
            .expect("a scalar");
        let point = elliptic_curve::sec1::ToSec1Point::to_sec1_point(
            &elliptic_curve::PublicKey::<$curve>::from_secret_scalar(&d),
            false,
        );
        let (x, y) = (&point.as_bytes()[1..=$size], &point.as_bytes()[$size + 1..]);
        Key {
            public: Public::Ec {
                jose: $jose,
                cose: $cose,
                x: x.to_vec(),
                y: y.to_vec(),
            },
            signs: Box::new(move |input: &[u8]| {
                let (signature, _) = ecdsa::hazmat::sign_prehashed_rfc6979::<$curve, $digest>(
                    &d,
                    &<$digest>::digest(input),
                    &[],
                );
                signature.to_bytes().to_vec()
            }),
        }
    }};
}

fn ed25519() -> Key {
    use ed25519_dalek::Signer as _;
    let key = ed25519_dalek::SigningKey::from_bytes(&[7; 32]);
    Key {
        public: Public::Okp {
            jose: "Ed25519",
            cose: 6,
            x: key.verifying_key().to_bytes().to_vec(),
        },
        signs: Box::new(move |input: &[u8]| key.sign(input).to_bytes().to_vec()),
    }
}

fn ed448() -> Key {
    let secret = ed448_goldilocks::SecretKey::try_from(&[7_u8; 57][..]).expect("57 octets");
    let key = ed448_goldilocks::SigningKey::from(secret);
    Key {
        public: Public::Okp {
            jose: "Ed448",
            cose: 7,
            x: key.verifying_key().as_bytes().to_vec(),
        },
        signs: Box::new(move |input: &[u8]| key.sign_raw(input).to_bytes().to_vec()),
    }
}

/// An ML-DSA key of the set `P` from a fixed seed, its signatures deterministic with an empty
/// context (FIPS 204 §5.2).
fn ml_dsa<P: ml_dsa::MlDsaParams + 'static>(alg: &'static str, cose: i64) -> Key {
    let seed = ml_dsa::Seed::try_from(&[7_u8; 32][..]).expect("32 octets");
    let key = ml_dsa::SigningKey::<P>::from_seed(&seed)
        .expanded_key()
        .clone();
    Key {
        public: Public::Akp {
            alg,
            cose,
            public: key.verifying_key().encode().to_vec(),
        },
        signs: Box::new(move |input: &[u8]| {
            key.sign_deterministic(input, &[])
                .expect("signs")
                .encode()
                .to_vec()
        }),
    }
}

/// A row: its name, the algorithm the registration names, the holder key in its form, and the
/// keystore.
struct Row {
    name: &'static str,
    alg: &'static str,
    key: HolderKey,
    signs: Signer,
}

/// An SD-JWT VC's row: the key as `cnf.jwk`.
fn jwk(name: &'static str, alg: &'static str, key: Key) -> Row {
    Row {
        name,
        alg,
        key: key.public.jwk(),
        signs: key.signs,
    }
}

/// An mdoc's row: the key as `deviceKey`, stating the COSE algorithm `stated` when given (RFC
/// 9052 §7.1), or leaving the curve to fix it (RFC 9053 §7.1).
fn cose(name: &'static str, alg: &'static str, stated: Option<i64>, key: Key) -> Row {
    Row {
        name,
        alg,
        key: key.public.cose(stated),
        signs: key.signs,
    }
}

/// Each holder algorithm the formats register: siros-sdjwt's `cnf.jwk` (RFC 7518 §3.4; RFC 8812
/// §3.2; RFC 8037 §3.1; RFC 9864 §2.2; RFC 9964 §3) and siros-mdoc's `deviceKey` (RFC 9053 §2.1,
/// §2.2; RFC 9864 §2.1, §2.2; RFC 9964 §8.1). ES256 on P-521, ES512 on P-256 and each brainpool
/// curve of ISO/IEC 18013-5 Table 22 are among them.
fn rows() -> Vec<Row> {
    use Hash::{Sha256, Sha384, Sha512};
    let p256 = |hash| ecdsa_key!(p256::NistP256, 32, "P-256", 1, hash);
    let p384 = |hash| ecdsa_key!(p384::NistP384, 48, "P-384", 2, hash);
    let p521 = |hash| ecdsa_key!(p521::NistP521, 66, "P-521", 3, hash);
    let bp256 = |hash| ecdsa_key!(bp256::BrainpoolP256r1, 32, "brainpoolP256r1", 256, hash);
    let bp384 = |hash| ecdsa_key!(bp384::BrainpoolP384r1, 48, "brainpoolP384r1", 258, hash);
    let bp320 = || brainpool_key!(BrainpoolP320r1, 40, "brainpoolP320r1", 257, sha2::Sha384);
    let bp512 = || brainpool_key!(BrainpoolP512r1, 64, "brainpoolP512r1", 259, sha2::Sha512);
    let secp256k1 = ecdsa_key!(k256::Secp256k1, 32, "secp256k1", 0, Sha256);
    vec![
        jwk("JWK ES256", "ES256", p256(Sha256)),
        jwk("JWK ES384", "ES384", p384(Sha384)),
        jwk("JWK ES512", "ES512", p521(Sha512)),
        jwk("JWK ES256K", "ES256K", secp256k1),
        jwk("JWK EdDSA, Ed25519", "EdDSA", ed25519()),
        jwk("JWK Ed25519", "Ed25519", ed25519()),
        jwk("JWK EdDSA, Ed448", "EdDSA", ed448()),
        jwk("JWK Ed448", "Ed448", ed448()),
        jwk(
            "JWK ML-DSA-44",
            "ML-DSA-44",
            ml_dsa::<ml_dsa::MlDsa44>("ML-DSA-44", -48),
        ),
        jwk(
            "JWK ML-DSA-65",
            "ML-DSA-65",
            ml_dsa::<ml_dsa::MlDsa65>("ML-DSA-65", -49),
        ),
        jwk(
            "JWK ML-DSA-87",
            "ML-DSA-87",
            ml_dsa::<ml_dsa::MlDsa87>("ML-DSA-87", -50),
        ),
        cose("COSE ES256", "ES256", None, p256(Sha256)),
        cose("COSE ESP256", "ESP256", Some(-9), p256(Sha256)),
        cose("COSE ES384", "ES384", None, p384(Sha384)),
        cose("COSE ESP384", "ESP384", Some(-51), p384(Sha384)),
        cose("COSE ES512", "ES512", None, p521(Sha512)),
        cose("COSE ESP512", "ESP512", Some(-52), p521(Sha512)),
        cose("COSE ES256 on P-521", "ES256", Some(-7), p521(Sha256)),
        cose("COSE ES512 on P-256", "ES512", Some(-36), p256(Sha512)),
        cose("COSE ES256, brainpoolP256r1", "ES256", None, bp256(Sha256)),
        cose("COSE ESB256", "ESB256", Some(-265), bp256(Sha256)),
        cose("COSE ES384, brainpoolP384r1", "ES384", None, bp384(Sha384)),
        cose("COSE ESB384", "ESB384", Some(-267), bp384(Sha384)),
        cose("COSE ES384, brainpoolP320r1", "ES384", None, bp320()),
        cose("COSE ESB320", "ESB320", Some(-266), bp320()),
        cose("COSE ES512, brainpoolP512r1", "ES512", None, bp512()),
        cose("COSE ESB512", "ESB512", Some(-268), bp512()),
        cose("COSE EdDSA, Ed25519", "EdDSA", None, ed25519()),
        cose("COSE Ed25519", "Ed25519", Some(-19), ed25519()),
        cose("COSE EdDSA, Ed448", "EdDSA", None, ed448()),
        cose("COSE Ed448", "Ed448", Some(-53), ed448()),
        cose(
            "COSE ML-DSA-44",
            "ML-DSA-44",
            None,
            ml_dsa::<ml_dsa::MlDsa44>("ML-DSA-44", -48),
        ),
        cose(
            "COSE ML-DSA-65",
            "ML-DSA-65",
            None,
            ml_dsa::<ml_dsa::MlDsa65>("ML-DSA-65", -49),
        ),
        cose(
            "COSE ML-DSA-87",
            "ML-DSA-87",
            None,
            ml_dsa::<ml_dsa::MlDsa87>("ML-DSA-87", -50),
        ),
    ]
}

#[test]
fn each_holder_algorithm_verifies_an_honest_signature_and_refuses_a_forged_one() {
    let mut failed = String::new();
    for row in rows() {
        let check = match SignatureCheck::of(row.alg, &row.key) {
            Ok(check) => check,
            Err(unverifiable) => {
                writeln!(failed, "{}: no check: {unverifiable}", row.name).expect("writes");
                continue;
            }
        };
        let honest = check.verify(INPUT, &(row.signs)(INPUT));
        if honest.is_err() {
            writeln!(failed, "{}: the honest signature is refused", row.name).expect("writes");
        }
        let forged = check.verify(INPUT, &(row.signs)(OTHER));
        if forged != Err(BadSignature) {
            writeln!(failed, "{}: the forged signature verifies", row.name).expect("writes");
        }
    }
    assert!(failed.is_empty(), "failing rows:\n{failed}");
}
