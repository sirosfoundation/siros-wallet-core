//! The binding of a signing key to the end-entity certificate that names
//! it. RFC 9420 §5.3: the public key "encoded in the `subjectPublicKeyInfo`
//! of the end-entity certificate MUST be identical to the `signature_key`"
//! of the LeafNode. The signer proves that it holds the certificate's key:
//! it signs a probe that the certificate's key verifies. A key that never
//! leaves its token proves it the same way.

use kryptering::{
    EcCurve, HashAlgorithm, KeyAlgorithm, SignatureAlgorithm, Signer, SoftwareKey, SoftwareSigner,
    SoftwareVerifier, Verifier,
};
use x509_cert::der::{Decode, Encode};

/// The message the signer signs.
const PROBE: &[u8] = b"wmp-core: the signer holds the leaf certificate's key";

/// Why a signer is not bound to a certificate.
#[derive(Debug, Clone, PartialEq, thiserror::Error)]
pub enum BindingError {
    /// The certificate does not parse as DER X.509.
    #[error("the leaf certificate does not parse: {0}")]
    Leaf(String),
    /// The signing algorithm names no certificate key type.
    #[error("the signing algorithm {0:?} names no certificate key type")]
    Algorithm(SignatureAlgorithm),
    /// The certificate's key is not of the signer's key type.
    #[error("the leaf certificate's key is no {algorithm:?} key: {reason}")]
    LeafKey {
        /// The key type of the signer.
        algorithm: KeyAlgorithm,
        /// The import's refusal.
        reason: String,
    },
    /// The private key is neither an Ed25519 (RFC 8410) nor a P-256
    /// (RFC 5915) PKCS#8 key.
    #[error("the private key is neither Ed25519 (RFC 8410) nor P-256 (RFC 5915) PKCS#8")]
    PrivateKey,
    /// The signer failed to sign the probe.
    #[error("the signing key does not sign: {0}")]
    Sign(String),
    /// The certificate's key rejects the probe's signature.
    #[error("the signing key is not the leaf certificate's key (RFC 9420 §5.3)")]
    Mismatch,
    /// The verification failed to run on the probe's signature.
    #[error("the probe's signature does not verify: {0}")]
    Verify(String),
}

/// Checks that `signer` holds the private key of the certificate `leaf_der`.
///
/// # Errors
///
/// Each [`BindingError`] except [`BindingError::PrivateKey`].
pub fn prove_leaf_key(leaf_der: &[u8], signer: &dyn Signer) -> Result<(), BindingError> {
    let certificate = x509_cert::Certificate::from_der(leaf_der)
        .map_err(|err| BindingError::Leaf(err.to_string()))?;
    let spki = certificate
        .tbs_certificate()
        .subject_public_key_info()
        .to_der()
        .map_err(|err| BindingError::Leaf(err.to_string()))?;
    let algorithm = signer.algorithm();
    let key_algorithm = match algorithm {
        SignatureAlgorithm::RsaPkcs1v15(_) | SignatureAlgorithm::RsaPss(_) => KeyAlgorithm::Rsa,
        SignatureAlgorithm::Ecdsa(curve, _) => KeyAlgorithm::Ec(curve),
        SignatureAlgorithm::Ed25519 => KeyAlgorithm::Ed25519,
        SignatureAlgorithm::Ed448 => KeyAlgorithm::Ed448,
        other => return Err(BindingError::Algorithm(other)),
    };
    let leaf_key =
        SoftwareKey::from_spki_der(key_algorithm, &spki).map_err(|err| BindingError::LeafKey {
            algorithm: key_algorithm,
            reason: err.to_string(),
        })?;
    let verifier =
        SoftwareVerifier::new(algorithm, leaf_key).map_err(|err| BindingError::LeafKey {
            algorithm: key_algorithm,
            reason: err.to_string(),
        })?;
    let signature = signer
        .sign(PROBE)
        .map_err(|err| BindingError::Sign(err.to_string()))?;
    match verifier.verify(PROBE, &signature) {
        Ok(true) => Ok(()),
        Ok(false) => Err(BindingError::Mismatch),
        Err(err) => Err(BindingError::Verify(err.to_string())),
    }
}

/// The signer of a PKCS#8 private key (RFC 5958) of an MLS suite's
/// credential: Ed25519 (RFC 8410) or ECDSA P-256 with SHA-256 (RFC 5915).
///
/// # Errors
///
/// [`BindingError::PrivateKey`] for any other key.
pub fn pkcs8_signer(der: &[u8]) -> Result<SoftwareSigner, BindingError> {
    let algorithms = [
        (KeyAlgorithm::Ed25519, SignatureAlgorithm::Ed25519),
        (
            KeyAlgorithm::Ec(EcCurve::P256),
            SignatureAlgorithm::Ecdsa(EcCurve::P256, HashAlgorithm::Sha256),
        ),
    ];
    algorithms
        .into_iter()
        .find_map(|(key_algorithm, algorithm)| {
            let key = SoftwareKey::from_pkcs8_der(key_algorithm, der).ok()?;
            SoftwareSigner::new(algorithm, key).ok()
        })
        .ok_or(BindingError::PrivateKey)
}
