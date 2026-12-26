//! Encrypted Request Objects (OpenID4VP 1.0 §5.10, RFC 9101 §6.1): a fresh P-256 key per POST,
//! and the decryption of a JWE encrypted to it (RFC 7516 §5.2, ECDH-ES of RFC 7518 §4.6).

use std::sync::Arc;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes128Gcm, Aes256Gcm};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use p256::{PublicKey, SecretKey};
use parking_lot::Mutex;
use rand_chacha::rand_core::{RngCore, SeedableRng};
use rand_chacha::ChaCha20Rng;
use sha2::{Digest, Sha256};
use siros_openid4vp::host::{DecryptFailed, EphemeralKey, KeyHandle, RequestDecryption};
use siros_openid4vp::jose::{CompactJwe, JweAlgorithms};
use siros_openid4vp::json::{Node, Object};
use siros_openid4vp::plugins::Fault;
use siros_openid4vp::request::{ContentEncryption, Curve, KeyAgreement};

use crate::fault::{caused, fault};
use crate::haip::p256_point;

/// The bound on a DEFLATE-compressed plaintext once inflated: the Request Object's own size
/// bound (design §4.3).
const MAX_INFLATED: usize = 2 << 20;

/// The module's randomness: ChaCha20 seeded once from the engine's `Rng` port.
#[derive(Debug)]
pub(crate) struct Random(Mutex<ChaCha20Rng>);

impl Random {
    /// The stream of the 32 bytes `seed` drew from the engine's `Rng` port.
    pub(crate) fn seeded(seed: [u8; 32]) -> Self {
        Self(Mutex::new(ChaCha20Rng::from_seed(seed)))
    }

    /// Fresh bytes.
    pub(crate) fn fill(&self, bytes: &mut [u8]) {
        self.0.lock().fill_bytes(bytes);
    }

    /// A fresh P-256 secret: a scalar drawn by rejection sampling (FIPS 186-5 A.4.2).
    pub(crate) fn secret(&self) -> SecretKey {
        loop {
            let mut candidate = [0u8; 32];
            self.fill(&mut candidate);
            if let Ok(secret) = SecretKey::from_slice(&candidate) {
                return secret;
            }
        }
    }
}

/// What the module decrypts: keys on P-256, ECDH-ES, A256GCM and A128GCM (HAIP §5).
pub(crate) const DECRYPTS: JweAlgorithms = match JweAlgorithms::new(
    &[Curve::P_256],
    &[KeyAgreement::ECDH_ES],
    &[ContentEncryption::A256GCM, ContentEncryption::A128GCM],
) {
    Some(stated) => stated,
    #[allow(
        clippy::panic,
        reason = "a panic in a constant fails the build (E0080)"
    )]
    None => panic!("each list states one or more"),
};

/// The engine's module of encrypted Request Objects: the secrets of the keys it drew, by handle,
/// until each decrypts once.
#[derive(Debug)]
pub struct EngineRequestDecryption {
    random: Arc<Random>,
    secrets: Mutex<Vec<(u64, SecretKey)>>,
    next: Mutex<u64>,
}

impl EngineRequestDecryption {
    /// The module over the stream `random` draws its keys from.
    pub(crate) fn new(random: Arc<Random>) -> Self {
        Self {
            random,
            secrets: Mutex::new(Vec::new()),
            next: Mutex::new(0),
        }
    }

    /// The module seeded with `seed`, as the engine seeds it from its `Rng` port.
    #[must_use]
    pub fn seeded(seed: [u8; 32]) -> Self {
        Self::new(Arc::new(Random::seeded(seed)))
    }
}

impl RequestDecryption for EngineRequestDecryption {
    fn decrypts(&self) -> JweAlgorithms {
        DECRYPTS
    }

    fn ephemeral_key(&self) -> Result<EphemeralKey, Fault> {
        let secret = self.random.secret();
        let point = secret.public_key().to_sec1_bytes();
        let (x, y) = match (point.get(1..33), point.get(33..65)) {
            (Some(x), Some(y)) if point.len() == 65 => (x, y),
            _ => {
                return Err(fault(siros_openid4vp::detail!(
                    "p256 wrote no uncompressed point"
                )))
            }
        };
        let written = format!(
            r#"{{"kty":"EC","crv":"P-256","use":"enc","alg":"ECDH-ES","x":"{}","y":"{}"}}"#,
            URL_SAFE_NO_PAD.encode(x),
            URL_SAFE_NO_PAD.encode(y)
        );
        let jwk = Node::parse(&written)
            .map_err(|e| caused(siros_openid4vp::detail!("the ephemeral key's JWK"), e))?;
        let public = siros_openid4vp::jose::PublicJwk::parse(jwk)
            .map_err(|e| caused(siros_openid4vp::detail!("the ephemeral key's JWK"), e))?;
        let mut next = self.next.lock();
        let handle = *next;
        *next = handle.saturating_add(1);
        self.secrets.lock().push((handle, secret));
        Ok(EphemeralKey::new(public, KeyHandle::new(handle)))
    }

    fn decrypt(&self, key: EphemeralKey, jwe: &CompactJwe<'_>) -> Result<Vec<u8>, DecryptFailed> {
        let secret = {
            let mut secrets = self.secrets.lock();
            let (found, kept): (Vec<_>, Vec<_>) = std::mem::take(&mut *secrets)
                .into_iter()
                .partition(|(handle, _)| *handle == key.handle().id());
            *secrets = kept;
            found.into_iter().next().ok_or(DecryptFailed)?.1
        };
        decrypt(&secret, jwe).ok_or(DecryptFailed)
    }
}

/// RFC 7516 §5.2 for ECDH-ES in direct key agreement (RFC 7518 §4.6): the content key agreed
/// with `epk` and derived by the Concat KDF, the AES-GCM tag checked over the protected header,
/// a DEF `zip` inflated (RFC 7516 §4.1.3, step 17).
fn decrypt(secret: &SecretKey, jwe: &CompactJwe<'_>) -> Option<Vec<u8>> {
    let mut parts = jwe.as_str().split('.');
    let (protected, encrypted_key, iv, ciphertext, tag) = (
        parts.next()?,
        parts.next()?,
        parts.next()?,
        parts.next()?,
        parts.next()?,
    );
    if parts.next().is_some() || !encrypted_key.is_empty() {
        return None;
    }
    let header = jwe.header();
    let epk = header.get("epk")?.as_object()?;
    let peer = PublicKey::from_sec1_bytes(&p256_point(epk)?).ok()?;
    let enc = text(header, "enc")?;
    let party = |name: &str| match text(header, name) {
        None => Some(Vec::new()),
        Some(value) => URL_SAFE_NO_PAD.decode(value).ok(),
    };
    let shared = p256::ecdh::diffie_hellman(secret.to_nonzero_scalar(), peer.as_affine());
    let key_bits: u32 = match enc {
        "A128GCM" => 128,
        "A256GCM" => 256,
        _ => return None,
    };
    let content_key = concat_kdf(
        shared.raw_secret_bytes().as_slice(),
        enc.as_bytes(),
        &party("apu")?,
        &party("apv")?,
        key_bits,
    )?;
    let mut sealed = URL_SAFE_NO_PAD.decode(ciphertext).ok()?;
    sealed.extend(URL_SAFE_NO_PAD.decode(tag).ok()?);
    let iv = URL_SAFE_NO_PAD.decode(iv).ok()?;
    let payload = Payload {
        msg: &sealed,
        aad: protected.as_bytes(),
    };
    let plaintext = match key_bits {
        128 => Aes128Gcm::new_from_slice(&content_key)
            .ok()?
            .decrypt(iv.as_slice().try_into().ok()?, payload)
            .ok()?,
        _ => Aes256Gcm::new_from_slice(&content_key)
            .ok()?
            .decrypt(iv.as_slice().try_into().ok()?, payload)
            .ok()?,
    };
    match text(header, "zip") {
        None => Some(plaintext),
        Some("DEF") => {
            miniz_oxide::inflate::decompress_to_vec_with_limit(&plaintext, MAX_INFLATED).ok()
        }
        Some(_) => None,
    }
}

/// A member of `object` that is a string.
fn text<'o>(object: &'o Object<'_>, name: &str) -> Option<&'o str> {
    object.get(name).and_then(Node::as_str)
}

/// The Concat KDF of NIST SP 800-56A §5.8.1 as RFC 7518 §4.6.2 instantiates it with SHA-256:
/// `AlgorithmID` the `enc` value, `PartyUInfo` and `PartyVInfo` the decoded `apu` and `apv`, each
/// prefixed with its 32-bit length, then `keydatalen` in bits.
fn concat_kdf(
    shared: &[u8],
    algorithm: &[u8],
    apu: &[u8],
    apv: &[u8],
    bits: u32,
) -> Option<Vec<u8>> {
    let mut other = Vec::new();
    for part in [algorithm, apu, apv] {
        other.extend(u32::try_from(part.len()).ok()?.to_be_bytes());
        other.extend(part);
    }
    other.extend(bits.to_be_bytes());
    let length = usize::try_from(bits / 8).ok()?;
    let mut key = Vec::with_capacity(length);
    let mut round: u32 = 1;
    while key.len() < length {
        let mut hash = Sha256::new();
        hash.update(round.to_be_bytes());
        hash.update(shared);
        hash.update(&other);
        key.extend(hash.finalize());
        round = round.saturating_add(1);
    }
    key.truncate(length);
    Some(key)
}
