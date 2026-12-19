//! `direct_post.cwt`'s sealing for the core path (`zkp_req`, Section 6.2): a tagged
//! `COSE_Encrypt` (RFC 9052, Section 5.1) to the Verifier's key by ECDH-ES + HKDF-256 direct key
//! agreement (RFC 9053, Section 6.3), each key and IV drawn from the module's randomness.

use std::sync::Arc;

use aes_gcm::aead::consts::U12;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::aes::Aes192;
use aes_gcm::{Aes128Gcm, Aes256Gcm, AesGcm};
use hkdf::Hkdf;
use p256::PublicKey;
use sha2::Sha256;
use siros_openid4vp::cbor::cose::coset::iana::{EllipticCurve, EnumI64};
use siros_openid4vp::cbor::{encode, Value};
use siros_openid4vp::detail;
use siros_openid4vp::modes::p256_shaped;
use siros_openid4vp::plugins::Fault;
use siros_openid4vp::request::{AgreeableKey, ContentEncryption, Curve};
use siros_zkp_req::cwt::{CwtEncrypt, ENCRYPTIONS};

use crate::decryption::Random;
use crate::fault::{caused, fault};

/// The CBOR tag of `COSE_Encrypt` (RFC 9052, Section 2).
const COSE_ENCRYPT: u64 = 96;

/// COSE header labels: `alg` 1, `kid` 4 and `IV` 5 (RFC 9052, Section 3.1), and the ephemeral
/// key -1 (RFC 9053, Section 6.4.1).
const ALG: i64 = 1;
const KID: i64 = 4;
const IV: i64 = 5;
const EPHEMERAL_KEY: i64 = -1;

/// ECDH-ES + HKDF-256 (RFC 9053, Section 6.3.1).
const ECDH_ES_HKDF_256: i64 = -25;

/// The octets of AES-GCM's nonce (RFC 9053, Section 4.1: "The nonce MUST be 12 bytes").
const NONCE: usize = 12;

/// A content encryption the module seals under: AES-GCM under a key of 128, 192 or 256 bits
/// (`zkp_req` Section 6.2: "A128GCM 1, A192GCM 2, A256GCM 3").
#[derive(Debug, Clone, Copy)]
enum Content {
    A128,
    A192,
    A256,
}

impl Content {
    /// The encryption `enc` names; `None` for one the module does not state.
    fn of(enc: ContentEncryption<'_>) -> Option<Self> {
        match enc.as_str() {
            "A128GCM" => Some(Self::A128),
            "A192GCM" => Some(Self::A192),
            "A256GCM" => Some(Self::A256),
            _ => None,
        }
    }

    /// The COSE algorithm (RFC 9053, Section 4.1).
    const fn algorithm(self) -> i64 {
        match self {
            Self::A128 => 1,
            Self::A192 => 2,
            Self::A256 => 3,
        }
    }

    /// The key's length in octets (RFC 9053, Section 4.1).
    const fn length(self) -> usize {
        match self {
            Self::A128 => 16,
            Self::A192 => 24,
            Self::A256 => 32,
        }
    }

    /// `payload` sealed under `cek` and `iv`.
    fn seal(self, cek: &[u8], iv: [u8; NONCE], payload: Payload<'_, '_>) -> Result<Vec<u8>, Fault> {
        match self {
            Self::A128 => Aes128Gcm::new_from_slice(cek)
                .map_err(|e| caused(detail!("an A128GCM key"), e))?
                .encrypt(&iv.into(), payload),
            Self::A192 => AesGcm::<Aes192, U12>::new_from_slice(cek)
                .map_err(|e| caused(detail!("an A192GCM key"), e))?
                .encrypt(&iv.into(), payload),
            Self::A256 => Aes256Gcm::new_from_slice(cek)
                .map_err(|e| caused(detail!("an A256GCM key"), e))?
                .encrypt(&iv.into(), payload),
        }
        .map_err(|e| caused(detail!("AES-GCM's sealing"), e))
    }
}

/// A CBOR integer.
fn int(value: i64) -> Value {
    Value::Integer(value.into())
}

/// The recipient's protected header `{1: -25}`, encoded.
fn recipient_protected() -> Result<Vec<u8>, Fault> {
    encode(&Value::Map(vec![(int(ALG), int(ECDH_ES_HKDF_256))]))
        .map_err(|e| caused(detail!("the recipient's protected header"), e))
}

/// The engine's sealing of `direct_post.cwt`, over the flow's randomness.
#[derive(Debug)]
pub(crate) struct EngineCwtEncrypt(Arc<Random>);

impl EngineCwtEncrypt {
    /// The module drawing from `random`.
    pub(crate) const fn new(random: Arc<Random>) -> Self {
        Self(random)
    }
}

impl CwtEncrypt for EngineCwtEncrypt {
    fn encryptions(&self) -> &'static [ContentEncryption<'static>] {
        &ENCRYPTIONS
    }

    fn encrypt(
        &self,
        key: &AgreeableKey<'_>,
        enc: ContentEncryption<'_>,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, Fault> {
        let content = Content::of(enc).ok_or_else(|| {
            fault(detail!(
                "direct_post.cwt was asked to seal under {enc}, which the module does not state",
                enc = enc.as_str().to_owned()
            ))
        })?;
        // RFC 9053 §§6.3, 7.1.1. The recipient and ephemeral key share one curve.
        // zkp_req §6.2 admits only P-256 for this mode.
        let (curve, y) = match (key.curve(), key.point().y()) {
            (curve, Some(y)) if curve == Curve::P_256 && p256_shaped(key) => {
                (EllipticCurve::P_256, y)
            }
            _ => return Err(fault(detail!("the Verifier's key is no P-256 point"))),
        };
        let point = [&[0x04], key.point().x(), y].concat();
        let recipient = PublicKey::from_sec1_bytes(&point)
            .map_err(|e| caused(detail!("the Verifier's P-256 key"), e))?;
        let ephemeral = self.0.secret();
        let shared =
            p256::ecdh::diffie_hellman(ephemeral.to_nonzero_scalar(), recipient.as_affine());
        let recipient_protected = recipient_protected()?;
        // RFC 9053, Section 5.2: the COSE_KDF_Context of the content encryption, nil PartyU and
        // PartyV identities, and SuppPubInfo of the key's bits and the recipient's protected
        // header. HKDF with SHA-256 and no salt (Section 5.1).
        let party = || Value::Array(vec![Value::Null, Value::Null, Value::Null]);
        let (algorithm, length) = (content.algorithm(), content.length());
        let bits = i64::try_from(length * 8)
            .map_err(|e| caused(detail!("the content key's bit length"), e))?;
        let context = encode(&Value::Array(vec![
            int(algorithm),
            party(),
            party(),
            Value::Array(vec![int(bits), Value::Bytes(recipient_protected.clone())]),
        ]))
        .map_err(|e| caused(detail!("the COSE_KDF_Context"), e))?;
        let mut cek = vec![0u8; length];
        Hkdf::<Sha256>::new(None, shared.raw_secret_bytes())
            .expand(&context, &mut cek)
            .map_err(|e| caused(detail!("HKDF-SHA256's content key"), e))?;
        let protected = encode(&Value::Map(vec![(int(ALG), int(algorithm))]))
            .map_err(|e| caused(detail!("the protected header"), e))?;
        // RFC 9052, Section 5.3: the Enc_structure with an empty external AAD.
        let aad = encode(&Value::Array(vec![
            Value::Text("Encrypt".to_owned()),
            Value::Bytes(protected.clone()),
            Value::Bytes(Vec::new()),
        ]))
        .map_err(|e| caused(detail!("the Enc_structure"), e))?;
        let mut iv = [0u8; NONCE];
        self.0.fill(&mut iv);
        let payload = Payload {
            msg: plaintext,
            aad: &aad,
        };
        let sealed = content.seal(&cek, iv, payload)?;
        // RFC 9053 §7.1.1. Carry the negotiated COSE curve under label -1.
        let public = ephemeral.public_key().to_sec1_bytes();
        let (Some(x), Some(y)) = (public.get(1..33), public.get(33..65)) else {
            return Err(fault(detail!("p256 wrote no uncompressed point")));
        };
        let ephemeral = Value::Map(vec![
            (int(1), int(2)),
            (int(-1), int(curve.to_i64())),
            (int(-2), Value::Bytes(x.to_vec())),
            (int(-3), Value::Bytes(y.to_vec())),
        ]);
        let unprotected = Value::Map(vec![
            (int(EPHEMERAL_KEY), ephemeral),
            (
                int(KID),
                Value::Bytes(key.kid().as_str().as_bytes().to_vec()),
            ),
        ]);
        // Direct key agreement: the recipient's ciphertext is empty.
        let recipient = Value::Array(vec![
            Value::Bytes(recipient_protected),
            unprotected,
            Value::Bytes(Vec::new()),
        ]);
        let message = Value::Array(vec![
            Value::Bytes(protected),
            Value::Map(vec![(int(IV), Value::Bytes(iv.to_vec()))]),
            Value::Bytes(sealed),
            Value::Array(vec![recipient]),
        ]);
        encode(&Value::Tag(COSE_ENCRYPT, Box::new(message)))
            .map_err(|e| caused(detail!("the COSE_Encrypt"), e))
    }
}
