//! The host's signature is checked under the holder key before phase 2 reads it, as `main` checked
//! it (siros-presentation's `Sign::verified`, a426d3fc), for every holder key the formats register:
//! an SD-JWT VC's `cnf.jwk` (RFC 7800 §3.2) and an mdoc's `deviceKey` (ISO/IEC 18013-5
//! §9.1.2.4). Each row's key and signatures come from the crypto crate of its algorithm. An honest
//! keystore's presentation leaves; a keystore that signs another input ends the flow with an
//! error, and nothing leaves.

mod common;

use std::sync::Arc;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use common::{
    context, link, ok, payload, pid_query, signed_object, start, verifier_key, wallet, Acts, Http,
    Legacy, Log, Signer, Sink, Trust, WalletHost, REQUEST_URI, RESPONSE_URI, SAN,
};
use ecdsa::signature::hazmat::PrehashSigner as _;
use engine_core::runtime::FlowHandler;
use serde_json::{json, Value};
use sha2::Digest as _;
use siros_brainpool::p320::BrainpoolP320r1;
use siros_brainpool::p512::BrainpoolP512r1;
use siros_openid4vp::cbor::Value as Cbor;
use siros_openid4vp::json::Node;
use siros_testkit::fixtures::Held;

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
    fn jwk(&self) -> Value {
        let b64 = |bytes: &[u8]| URL_SAFE_NO_PAD.encode(bytes);
        match self {
            Self::Ec { jose, x, y, .. } => {
                json!({"kty": "EC", "crv": jose, "x": b64(x), "y": b64(y)})
            }
            Self::Okp { jose, x, .. } => json!({"kty": "OKP", "crv": jose, "x": b64(x)}),
            Self::Akp { alg, public, .. } => json!({"kty": "AKP", "alg": alg, "pub": b64(public)}),
        }
    }

    /// The key as a `COSE_Key` (RFC 9053 §7.1, §7.2; RFC 9964 §8.1), signing under `alg` when
    /// given.
    fn cose(&self, alg: Option<i64>) -> Cbor {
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
        Cbor::Map(key)
    }

    /// The curve the registration's view names, when the key has one.
    fn curve(&self) -> Option<&'static str> {
        match self {
            Self::Ec { jose, .. } | Self::Okp { jose, .. } => Some(jose),
            Self::Akp { .. } => None,
        }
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

/// An ECDSA key on a brainpool curve siros-brainpool defines, its signatures R ‖ S over the digest
/// `D`, made by the ecdsa crate's RFC 6979 signing over the curve's arithmetic. No crate signs on
/// these curves but the one under test; Wycheproof's vectors are siros-brainpool's oracle, and
/// these rows check the engine's wiring of algorithm, curve and hash.
macro_rules! brainpool_key {
    ($curve:ty, $size:expr, $jose:expr, $cose:expr, $digest:ty) => {{
        let d = elliptic_curve::NonZeroScalar::<$curve>::try_from(scalar($size).as_slice())
            .expect("a scalar");
        let point = elliptic_curve::sec1::ToSec1Point::to_sec1_point(
            &elliptic_curve::PublicKey::<$curve>::from_secret_scalar(&d),
            false,
        );
        let (x, y) = point.as_bytes()[1..].split_at($size);
        Key {
            public: Public::Ec {
                jose: $jose,
                cose: $cose,
                x: x.to_vec(),
                y: y.to_vec(),
            },
            signs: Arc::new(move |input: &[u8]| {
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

/// An ECDSA key on the curve `C` from the crate itself, its signatures R ‖ S over `hash`.
macro_rules! ecdsa_key {
    ($curve:ty, $size:expr, $jose:expr, $cose:expr, $hash:expr) => {{
        let key = ecdsa::SigningKey::<$curve>::from_slice(&scalar($size)).expect("a scalar");
        let point = key.verifying_key().to_sec1_point(false);
        let (x, y) = point.as_bytes()[1..].split_at($size);
        let hash: Hash = $hash;
        Key {
            public: Public::Ec {
                jose: $jose,
                cose: $cose,
                x: x.to_vec(),
                y: y.to_vec(),
            },
            signs: Arc::new(move |input: &[u8]| {
                let signature: ecdsa::Signature<$curve> =
                    key.sign_prehash(&hash.digest(input)).expect("signs");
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
        signs: Arc::new(move |input: &[u8]| key.sign(input).to_bytes().to_vec()),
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
        signs: Arc::new(move |input: &[u8]| key.sign_raw(input).to_bytes().to_vec()),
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
        signs: Arc::new(move |input: &[u8]| {
            key.sign_deterministic(input, &[])
                .expect("signs")
                .encode()
                .to_vec()
        }),
    }
}

/// The credential a row holds, bound to its key.
enum Format {
    /// An SD-JWT VC whose `cnf.jwk` is the key, its Key Binding JWT under `alg`.
    SdJwt,
    /// An mdoc whose `deviceKey` is the key: the COSE identifier it signs under, and whether
    /// the key states it (RFC 9052 §7.1) or its curve fixes it (RFC 9053 §7.1).
    Mdoc { signs: i64, stated: bool },
}

/// The query of the mdoc rows: the mDL's given name.
fn mdl_query() -> Value {
    json!({"credentials": [{"id": "mdl", "format": "mso_mdoc",
        "meta": {"doctype_value": "org.iso.18013.5.1.mDL"},
        "claims": [{"path": ["org.iso.18013.5.1", "given_name"]}]}]})
}

/// The credential of a row, and the query that asks it.
fn held(format: &Format, alg: &str, key: &Key) -> (Held, Value) {
    match format {
        Format::SdJwt => {
            let curve = key
                .public
                .curve()
                .map(|curve| format!(r#", "key_curve": "{curve}""#))
                .unwrap_or_default();
            let view = format!(
                r#"{{"type": "urn:eudi:pid:1", "metadata": {{}}, "values": {{"given_name": "Erika"}}, "alg": "ES256", "curve": "P-256", "key_alg": "{alg}"{curve}}}"#
            );
            let node = Node::parse(&view).expect("the view");
            let issued = siros_testkit::sd_jwt_issuer::issue_bound(
                &node,
                &Node::parse(&key.public.jwk().to_string()).expect("the JWK"),
            )
            .expect("the issued SD-JWT");
            let mut held = Held::new("pid", "dc+sd-jwt", view);
            held.documents
                .push(("dc+sd-jwt".to_owned(), issued.into_bytes()));
            (held, pid_query())
        }
        Format::Mdoc { signs, stated } => {
            let named = match key.public.curve() {
                Some(curve) => format!(r#", "device_alg": {signs}, "device_curve": "{curve}""#),
                None => format!(r#", "device_alg": {signs}"#),
            };
            let view = format!(
                r#"{{"type": "org.iso.18013.5.1.mDL", "metadata": {{}}, "values": {{"org.iso.18013.5.1": {{"given_name": "Erika"}}}}, "issuer_alg": -7{named}}}"#
            );
            let node = Node::parse(&view).expect("the view");
            let issued = siros_testkit::issuer::issue_bound(
                &node,
                &key.public.cose(stated.then_some(*signs)),
            )
            .expect("the issued mdoc");
            let mut held = Held::new("mdl", "mso_mdoc", view);
            held.documents
                .push((siros_mdoc::issuer_signed::DOCUMENT.to_owned(), issued));
            (held, mdl_query())
        }
    }
}

/// The row's presentation on the core path over a host that signs with the row's key, or forges
/// when `forges` holds: the forms the Verifier received, and the completion or the flow's error.
async fn presented(
    held: &Held,
    query: &Value,
    signs: &Signer,
    forges: bool,
) -> (Vec<Vec<(String, String)>>, Result<Value, String>) {
    let log = Arc::new(Log::default());
    let object = signed_object(&payload(SAN, "direct_post", &verifier_key(), query, ""));
    let http = Arc::new(Http::new(
        Arc::clone(&log),
        vec![
            (
                REQUEST_URI.to_owned(),
                ok("application/oauth-authz-req+jwt", object),
            ),
            (RESPONSE_URI.to_owned(), ok("application/json", "{}")),
        ],
    ));
    let host = WalletHost::new(
        Arc::clone(&log),
        Some(wallet(std::slice::from_ref(held))),
        Acts::Return,
    )
    .signing(Arc::clone(signs));
    let host = Arc::new(if forges { host.forging() } else { host });
    let sink = Arc::new(Sink::default());
    let legacy = Arc::new(Legacy::default());
    let ctx = context(host, Arc::clone(&http), Arc::clone(&sink));
    let ended = common::flow(
        Arc::new(Trust::permitting(Arc::clone(&log))),
        Arc::clone(&legacy),
    )
    .start_flow(&ctx, &start(json!(link(SAN))))
    .await;
    assert_eq!(*legacy.starts.lock().expect("starts"), 0, "the core path");
    let outcome = match ended {
        Ok(_) => sink
            .completion()
            .ok_or_else(|| format!("no completion: {:?}", log.lines())),
        Err(error) => Err(format!("{error:?}")),
    };
    (http.posted(), outcome)
}

/// Each holder algorithm the formats register: siros-sdjwt's `cnf.jwk` (RFC 7518 §3.4; RFC 8812
/// §3.2; RFC 8037 §3.1; RFC 9864 §2.2; RFC 9964 §3) and siros-mdoc's `deviceKey` (RFC 9053 §2.1,
/// §2.2; RFC 9864 §2.1, §2.2; RFC 9964 §8.1), ES256 on P-521, ES512 on P-256 and each brainpool
/// curve of ISO/IEC 18013-5 among them.
#[tokio::test]
async fn each_holder_algorithm_verifies_and_a_forged_signature_ends_the_flow() {
    use Hash::{Sha256, Sha384, Sha512};
    let p256 = |hash| ecdsa_key!(p256::NistP256, 32, "P-256", 1, hash);
    let p384 = |hash| ecdsa_key!(p384::NistP384, 48, "P-384", 2, hash);
    let p521 = |hash| ecdsa_key!(p521::NistP521, 66, "P-521", 3, hash);
    let bp256 = |hash| ecdsa_key!(bp256::BrainpoolP256r1, 32, "brainpoolP256r1", 256, hash);
    let bp384 = |hash| ecdsa_key!(bp384::BrainpoolP384r1, 48, "brainpoolP384r1", 258, hash);
    let mdoc = |signs, stated| Format::Mdoc { signs, stated };
    let rows: Vec<(&str, Format, &str, Key)> = vec![
        ("SD-JWT ES256", Format::SdJwt, "ES256", p256(Sha256)),
        ("SD-JWT ES384", Format::SdJwt, "ES384", p384(Sha384)),
        ("SD-JWT ES512", Format::SdJwt, "ES512", p521(Sha512)),
        (
            "SD-JWT ES256K",
            Format::SdJwt,
            "ES256K",
            ecdsa_key!(k256::Secp256k1, 32, "secp256k1", 0, Sha256),
        ),
        ("SD-JWT EdDSA, Ed25519", Format::SdJwt, "EdDSA", ed25519()),
        ("SD-JWT Ed25519", Format::SdJwt, "Ed25519", ed25519()),
        ("SD-JWT EdDSA, Ed448", Format::SdJwt, "EdDSA", ed448()),
        ("SD-JWT Ed448", Format::SdJwt, "Ed448", ed448()),
        (
            "SD-JWT ML-DSA-44",
            Format::SdJwt,
            "ML-DSA-44",
            ml_dsa::<ml_dsa::MlDsa44>("ML-DSA-44", -48),
        ),
        (
            "SD-JWT ML-DSA-65",
            Format::SdJwt,
            "ML-DSA-65",
            ml_dsa::<ml_dsa::MlDsa65>("ML-DSA-65", -49),
        ),
        (
            "SD-JWT ML-DSA-87",
            Format::SdJwt,
            "ML-DSA-87",
            ml_dsa::<ml_dsa::MlDsa87>("ML-DSA-87", -50),
        ),
        ("mdoc ES256", mdoc(-7, false), "ES256", p256(Sha256)),
        ("mdoc ESP256", mdoc(-9, true), "ESP256", p256(Sha256)),
        ("mdoc ES384", mdoc(-35, false), "ES384", p384(Sha384)),
        ("mdoc ESP384", mdoc(-51, true), "ESP384", p384(Sha384)),
        ("mdoc ES512", mdoc(-36, false), "ES512", p521(Sha512)),
        ("mdoc ESP512", mdoc(-52, true), "ESP512", p521(Sha512)),
        ("mdoc ES256 on P-521", mdoc(-7, true), "ES256", p521(Sha256)),
        (
            "mdoc ES512 on P-256",
            mdoc(-36, true),
            "ES512",
            p256(Sha512),
        ),
        (
            "mdoc ES256, brainpoolP256r1",
            mdoc(-7, false),
            "ES256",
            bp256(Sha256),
        ),
        ("mdoc ESB256", mdoc(-265, true), "ESB256", bp256(Sha256)),
        (
            "mdoc ES384, brainpoolP384r1",
            mdoc(-35, false),
            "ES384",
            bp384(Sha384),
        ),
        ("mdoc ESB384", mdoc(-267, true), "ESB384", bp384(Sha384)),
        (
            "mdoc ES384, brainpoolP320r1",
            mdoc(-35, false),
            "ES384",
            brainpool_key!(BrainpoolP320r1, 40, "brainpoolP320r1", 257, sha2::Sha384),
        ),
        (
            "mdoc ESB320",
            mdoc(-266, true),
            "ESB320",
            brainpool_key!(BrainpoolP320r1, 40, "brainpoolP320r1", 257, sha2::Sha384),
        ),
        (
            "mdoc ES512, brainpoolP512r1",
            mdoc(-36, false),
            "ES512",
            brainpool_key!(BrainpoolP512r1, 64, "brainpoolP512r1", 259, sha2::Sha512),
        ),
        (
            "mdoc ESB512",
            mdoc(-268, true),
            "ESB512",
            brainpool_key!(BrainpoolP512r1, 64, "brainpoolP512r1", 259, sha2::Sha512),
        ),
        ("mdoc EdDSA, Ed25519", mdoc(-8, false), "EdDSA", ed25519()),
        ("mdoc Ed25519", mdoc(-19, true), "Ed25519", ed25519()),
        ("mdoc EdDSA, Ed448", mdoc(-8, false), "EdDSA", ed448()),
        ("mdoc Ed448", mdoc(-53, true), "Ed448", ed448()),
        (
            "mdoc ML-DSA-44",
            mdoc(-48, false),
            "ML-DSA-44",
            ml_dsa::<ml_dsa::MlDsa44>("ML-DSA-44", -48),
        ),
        (
            "mdoc ML-DSA-65",
            mdoc(-49, false),
            "ML-DSA-65",
            ml_dsa::<ml_dsa::MlDsa65>("ML-DSA-65", -49),
        ),
        (
            "mdoc ML-DSA-87",
            mdoc(-50, false),
            "ML-DSA-87",
            ml_dsa::<ml_dsa::MlDsa87>("ML-DSA-87", -50),
        ),
    ];
    for (row, format, alg, key) in rows {
        let (held, query) = held(&format, alg, &key);
        let (posted, outcome) = presented(&held, &query, &key.signs, false).await;
        assert_eq!(
            outcome.map(|completion| completion["presented"].clone()),
            Ok(json!(true)),
            "{row}: the honest keystore's presentation"
        );
        assert_eq!(posted.len(), 1, "{row}: the presentation leaves");

        let (posted, outcome) = presented(&held, &query, &key.signs, true).await;
        assert!(posted.is_empty(), "{row}: nothing leaves: {posted:?}");
        let error = outcome.expect_err("a forged signature ends the flow");
        assert!(
            error.contains("does not verify under the holder key"),
            "{row}: the flow's error names the check: {error}"
        );
    }
}
