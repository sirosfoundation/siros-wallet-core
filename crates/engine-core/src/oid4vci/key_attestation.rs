//! The Key Attestation an `attestation` key proof sends (OpenID4VCI 1.0 Appendix F.3, Appendix
//! D.1). The host obtains it; the engine checks what the issuer relies on before it sends it.
//!
//! The engine checks the attestation's form and the values it asked for. The attestation's
//! signature is the issuer's to verify: the wallet provider's key is the issuer's trust anchor.

use engine_ports::ProofKey;
use serde_json::Value;

use super::key_algorithm::KeyAlgorithm;

/// The JOSE `typ` of a Key Attestation (Appendix D.1).
const KEY_ATTESTATION_TYP: &str = "key-attestation+jwt";

/// The private members of a JWK (RFC 7518 §6), which no attested key carries.
const PRIVATE_MEMBERS: [&str; 8] = ["d", "p", "q", "dp", "dq", "qi", "k", "oth"];

/// What the engine asked the host to attest.
#[derive(Debug, Clone, Copy)]
pub struct Asked<'a> {
    /// The issuer's `c_nonce`, when it gave one: the attestation MUST carry it (Appendix F.3).
    pub nonce: Option<&'a str>,
    /// How many keys the attestation attests.
    pub count: usize,
    /// The JWS algorithm of the attested keys.
    pub algorithm: KeyAlgorithm,
    /// The algorithms the configuration's `attestation` proof type lists for the attestation's
    /// signature (`proof_signing_alg_values_supported`); `None` when it lists none.
    pub signing_algorithms: Option<&'a [String]>,
    /// The `to_issuer` auxiliary data the attestation carries (Credential Auxiliary Data §6.3).
    pub auxiliary_data: &'a [Value],
}

/// A Key Attestation that carries what the engine asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyAttestation {
    compact: String,
    keys: Vec<ProofKey>,
}

/// Why the host's Key Attestation is refused. The text never carries a key.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum KeyAttestationError {
    /// The attestation is no compact JWS of a JSON header and a JSON payload.
    #[error("the key attestation is no compact JWS of JSON objects")]
    NotJws,
    /// The header's `typ` is not `key-attestation+jwt` (Appendix D.1).
    #[error("the key attestation's typ is {0:?}, not key-attestation+jwt")]
    Typ(Option<String>),
    /// The header's `alg` is not one the configuration lists for the `attestation` proof type.
    #[error("the key attestation is signed with {0:?}, which the configuration does not list")]
    SigningAlgorithm(Option<String>),
    /// The `nonce` is not the issuer's `c_nonce` (Appendix F.3).
    #[error("the key attestation does not carry the issuer's c_nonce")]
    Nonce,
    /// `attested_keys` is no array of as many keys as asked (Appendix D.1).
    #[error("the key attestation attests {attested} keys, where {asked} were asked")]
    Count {
        /// The keys attested.
        attested: usize,
        /// The keys asked.
        asked: usize,
    },
    /// An attested key is no public key of the asked algorithm.
    #[error("an attested key is no public {0} key")]
    Key(&'static str),
    /// The `auxiliary_data` claim is not the entries the engine asked it to carry (§6.3).
    #[error("the key attestation's auxiliary_data is not the to_issuer entries asked")]
    AuxiliaryData,
}

impl KeyAttestation {
    /// The host's attestation `text`, checked against what the engine asked.
    ///
    /// # Errors
    ///
    /// [`KeyAttestationError`] for the first rule the attestation breaks.
    pub fn parse(text: &str, asked: &Asked<'_>) -> Result<Self, KeyAttestationError> {
        let mut segments = text.split('.');
        let (Some(header), Some(payload), Some(signature), None) = (
            segments.next(),
            segments.next(),
            segments.next(),
            segments.next(),
        ) else {
            return Err(KeyAttestationError::NotJws);
        };
        if signature.is_empty() {
            return Err(KeyAttestationError::NotJws);
        }
        let header = json_segment(header).ok_or(KeyAttestationError::NotJws)?;
        let payload = json_segment(payload).ok_or(KeyAttestationError::NotJws)?;

        let typ = header.get("typ").and_then(Value::as_str);
        if typ != Some(KEY_ATTESTATION_TYP) {
            return Err(KeyAttestationError::Typ(typ.map(str::to_owned)));
        }
        if let Some(listed) = asked.signing_algorithms {
            let alg = header.get("alg").and_then(Value::as_str);
            if !alg.is_some_and(|alg| listed.iter().any(|name| name == alg)) {
                return Err(KeyAttestationError::SigningAlgorithm(
                    alg.map(str::to_owned),
                ));
            }
        }
        if let Some(nonce) = asked.nonce {
            if payload.get("nonce").and_then(Value::as_str) != Some(nonce) {
                return Err(KeyAttestationError::Nonce);
            }
        }
        let keys = payload
            .get("attested_keys")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or_default();
        if keys.len() != asked.count {
            return Err(KeyAttestationError::Count {
                attested: keys.len(),
                asked: asked.count,
            });
        }
        let mut references = Vec::with_capacity(keys.len());
        for key in keys {
            let public = key
                .as_object()
                .is_some_and(|key| PRIVATE_MEMBERS.iter().all(|m| !key.contains_key(*m)));
            if !public || KeyAlgorithm::of_jwk(key) != Some(asked.algorithm) {
                return Err(KeyAttestationError::Key(asked.algorithm.jose_name()));
            }
            references.push(ProofKey {
                thumbprint: super::credential::rfc7638_thumbprint(key)
                    .map_err(|_| KeyAttestationError::Key(asked.algorithm.jose_name()))?,
                key_id: key.get("kid").and_then(Value::as_str).map(str::to_owned),
            });
        }
        let carried = payload.get("auxiliary_data");
        let carries_asked = match (asked.auxiliary_data, carried) {
            ([], None) => true,
            (entries, Some(Value::Array(carried))) => !entries.is_empty() && carried == entries,
            _ => false,
        };
        if !carries_asked {
            return Err(KeyAttestationError::AuxiliaryData);
        }
        Ok(Self {
            compact: text.to_owned(),
            keys: references,
        })
    }

    pub(super) fn into_keys(self) -> Vec<ProofKey> {
        self.keys
    }

    /// The attestation as the `proofs` member carries it.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.compact
    }
}

/// A base64url segment of JSON object text.
fn json_segment(segment: &str) -> Option<serde_json::Map<String, Value>> {
    use base64::Engine;
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(segment)
        .ok()?;
    match serde_json::from_slice(&bytes).ok()? {
        Value::Object(object) => Some(object),
        _ => None,
    }
}
