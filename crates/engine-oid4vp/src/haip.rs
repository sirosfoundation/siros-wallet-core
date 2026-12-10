//! HAIP's cryptography for the core (design §4.2, `Haip`; HAIP §5, §7): ES256 verification and
//! ECDH-ES JWEs on P-256.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, VerifyingKey};
use siros_openid4vp::host::{Haip, SealedJwe, SignatureInvalid};
use siros_openid4vp::jose::{JwsAlgorithm, JwsAlgorithms, Signed, VerificationKey};
use siros_openid4vp::json::{Node, Object};
use siros_openid4vp::plugins::Fault;
use siros_openid4vp::request::{AgreeableKey, Agreements, ContentEncryption, Curve, KeyAgreement};

use crate::fault::{caused, fault};

/// What the module encrypts to: ECDH-ES on P-256, A256GCM before A128GCM (HAIP §5).
const AGREEMENTS: Agreements = Agreements::new(
    &[Curve::P_256],
    &[KeyAgreement::ECDH_ES],
    &[ContentEncryption::A256GCM, ContentEncryption::A128GCM],
);

/// The octets of a P-256 coordinate (RFC 7518 §6.2.1.2, §6.2.1.3).
const COORDINATE: usize = 32;

/// HAIP's module of the engine: ES256 (RFC 7518 §3.4) through p256's ECDSA, and ECDH-ES (RFC
/// 7518 §4.6) with AES-GCM through jose-rs.
#[derive(Debug, Clone, Copy, Default)]
pub struct EngineHaip;

impl Haip for EngineHaip {
    fn verifies(&self) -> JwsAlgorithms {
        JwsAlgorithms::new(&[JwsAlgorithm::ES256])
    }

    /// ES256 alone: the key a P-256 point (RFC 7518 §6.2.1), the signature R and S of 32 octets
    /// each (§3.4).
    fn verify(&self, key: &VerificationKey, signed: &Signed<'_>) -> Result<(), SignatureInvalid> {
        if signed.header().alg().as_str() != JwsAlgorithm::ES256.as_str() {
            return Err(SignatureInvalid);
        }
        let point = p256_point(key.jwk().object()).ok_or(SignatureInvalid)?;
        let verifying = VerifyingKey::from_sec1_bytes(&point).map_err(|_| SignatureInvalid)?;
        let signature =
            Signature::from_slice(signed.signature().as_bytes()).map_err(|_| SignatureInvalid)?;
        verifying
            .verify(signed.signing_input(), &signature)
            .map_err(|_| SignatureInvalid)
    }

    fn agreements(&self) -> Agreements {
        AGREEMENTS
    }

    /// A compact JWE (RFC 7516 §7.1): ECDH-ES to the key, `enc` A256GCM or A128GCM, the header
    /// naming the key's `kid`.
    fn encrypt_jwe(
        &self,
        key: &AgreeableKey<'_>,
        enc: ContentEncryption<'_>,
        plaintext: &[u8],
    ) -> Result<SealedJwe, Fault> {
        let encryption = match enc.as_str() {
            "A256GCM" => jose_rs::algorithm::JweEncryption::A256GCM,
            "A128GCM" => jose_rs::algorithm::JweEncryption::A128GCM,
            other => {
                return Err(fault(siros_openid4vp::detail!(
                    "encrypt_jwe was called for enc {other}, which the module does not state",
                    other = other.to_owned()
                )))
            }
        };
        let mut recipient: jose_rs::jwk::Jwk =
            serde_json::from_str(&key.jwk().json_compact().to_string()).map_err(|e| {
                caused(
                    siros_openid4vp::detail!("the Verifier's key as jose-rs reads it"),
                    e,
                )
            })?;
        recipient.alg = Some(KeyAgreement::ECDH_ES.as_str().to_owned());
        let mut header = jose_rs::header::JoseHeader::for_jwe(
            jose_rs::algorithm::JweAlgorithm::EcdhEs,
            encryption,
        );
        header.kid = Some(key.kid().to_string());
        let compact = jose_rs::jwe::compact::encrypt_with_jwk_header(
            &recipient, header, plaintext, encryption,
        )
        .map_err(|e| caused(siros_openid4vp::detail!("the JWE to the Verifier's key"), e))?;
        SealedJwe::parse(compact)
            .map_err(|e| caused(siros_openid4vp::detail!("jose-rs's compact JWE"), e))
    }
}

/// The SEC1 uncompressed form (`04 || x || y`) of a P-256 public JWK (RFC 7518 §6.2.1); `None`
/// for another key type or curve, or a coordinate of another length.
pub(crate) fn p256_point(jwk: &Object<'_>) -> Option<Vec<u8>> {
    let text = |name: &str| jwk.get(name).and_then(Node::as_str);
    if text("kty")? != "EC" || text("crv")? != "P-256" {
        return None;
    }
    let x = URL_SAFE_NO_PAD.decode(text("x")?).ok()?;
    let y = URL_SAFE_NO_PAD.decode(text("y")?).ok()?;
    if x.len() != COORDINATE || y.len() != COORDINATE {
        return None;
    }
    let mut point = Vec::with_capacity(1 + 2 * COORDINATE);
    point.push(0x04);
    point.extend(x);
    point.extend(y);
    Some(point)
}

/// The engine's check of PaSO's metadata JWTs (Proof Metadata §5.3 and §7 step 2): ES256 and
/// ES384 under an EC JWK, the algorithms `main`'s siros-transaction-data verified a metadata JWT
/// under (`sources/jws.rs`, a426d3fc). An issuer signs its metadata with its credentials' key, so
/// HAIP's ES256 alone, the Request Objects' rule, does not bound it.
#[derive(Debug, Clone, Copy, Default)]
pub struct EngineMetadataSignatures;

/// The algorithms [`EngineMetadataSignatures`] verifies.
const METADATA_ALGORITHMS: [JwsAlgorithm; 2] = [
    JwsAlgorithm::ES256,
    siros_syntax::checked!(JwsAlgorithm, "ES384"),
];

impl siros_paso::MetadataSignatures for EngineMetadataSignatures {
    fn verifies(&self) -> JwsAlgorithms {
        JwsAlgorithms::new(&METADATA_ALGORITHMS)
    }

    fn verify(&self, key: &VerificationKey, signed: &Signed<'_>) -> Result<(), SignatureInvalid> {
        let curve =
            crate::holder::Ecdsa::of(signed.header().alg().as_str()).ok_or(SignatureInvalid)?;
        let point =
            crate::holder::jwk_point(key.jwk().object(), curve).map_err(|_| SignatureInvalid)?;
        curve
            .verifies(
                &point,
                signed.signing_input(),
                signed.signature().as_bytes(),
            )
            .map_err(|_| SignatureInvalid)
    }
}
