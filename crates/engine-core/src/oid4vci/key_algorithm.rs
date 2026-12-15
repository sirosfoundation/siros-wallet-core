//! The JWS algorithm of the wallet's keys, negotiated from what the peer advertises (#272):
//! the OpenID4VCI proof from the configuration's `proof_signing_alg_values_supported`
//! (OpenID4VCI 1.0, Appendix F.1), the DPoP proof from the authorization server's
//! `dpop_signing_alg_values_supported` (RFC 9449, Section 5.1), the client-attestation
//! PoP from the authorization server's `client_attestation_pop_signing_alg_values_supported`
//! (draft-ietf-oauth-attestation-based-client-auth, Section 5.1).
//!
//! The wallet's preference orders the candidates: the flow start's `key_algorithms`, ES256
//! then ES384 by default (hardware-backed P-256 keys first). The first preferred algorithm
//! the peer advertises wins. A peer that advertises none of them is refused; the wallet never
//! signs with an algorithm the peer did not advertise.

use serde_json::Value;

/// The flow-start parameter naming the wallet's key algorithms, most preferred first.
pub const KEY_ALGORITHMS_PARAM: &str = "key_algorithms";

/// The flow-start parameter naming the JWS algorithm of the registered client key, beside
/// its `client_key_kid`.
pub const CLIENT_KEY_ALG_PARAM: &str = "client_key_alg";

/// A JWS algorithm of a wallet key (RFC 7518, Section 3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeyAlgorithm {
    /// ECDSA on P-256 with SHA-256.
    Es256,
    /// ECDSA on P-384 with SHA-384.
    Es384,
}

impl KeyAlgorithm {
    /// Every algorithm, in the default preference order.
    pub const ALL: [Self; 2] = [Self::Es256, Self::Es384];

    /// The JOSE `alg` name.
    #[must_use]
    pub fn jose_name(self) -> &'static str {
        match self {
            Self::Es256 => "ES256",
            Self::Es384 => "ES384",
        }
    }

    /// The algorithm named `name`; `None` for an algorithm the wallet does not support.
    #[must_use]
    pub fn from_jose_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|a| a.jose_name() == name)
    }

    /// The length of the algorithm's JWS signature, `r ‖ s` (RFC 7518, Section 3.4).
    #[must_use]
    pub fn signature_length(self) -> usize {
        match self {
            Self::Es256 => 64,
            Self::Es384 => 96,
        }
    }

    /// The algorithm of the flow start's `client_key_alg`: ES256 when absent.
    ///
    /// # Errors
    ///
    /// [`KeyAlgorithmError::ClientKey`] for a member that names no supported algorithm.
    pub fn of_client_key(params: &Value) -> Result<Self, KeyAlgorithmError> {
        match params.get(CLIENT_KEY_ALG_PARAM) {
            None => Ok(Self::Es256),
            Some(member) => member
                .as_str()
                .and_then(Self::from_jose_name)
                .ok_or_else(|| KeyAlgorithmError::ClientKey(member.to_string())),
        }
    }

    /// The JWK `crv` of the algorithm's key (RFC 7518, Section 6.2.1.1).
    #[must_use]
    pub fn jwk_crv(self) -> &'static str {
        match self {
            Self::Es256 => "P-256",
            Self::Es384 => "P-384",
        }
    }

    /// The algorithm of the public JWK `jwk`: an `EC` key on P-256 or P-384. `None` for any
    /// other key.
    #[must_use]
    pub fn of_jwk(jwk: &Value) -> Option<Self> {
        if jwk.get("kty").and_then(Value::as_str) != Some("EC") {
            return None;
        }
        let crv = jwk.get("crv").and_then(Value::as_str)?;
        Self::ALL.into_iter().find(|a| a.jwk_crv() == crv)
    }
}

/// The names the peer's advertised member carries, as published (the string
/// members of its array; an absent member or a non-array publishes nothing).
fn advertised_names(advertised: Option<&Value>) -> Vec<String> {
    advertised
        .and_then(Value::as_array)
        .map(|names| {
            names
                .iter()
                .filter_map(|n| n.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

/// Why no key algorithm was agreed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum KeyAlgorithmError {
    /// The flow start's `key_algorithms` is not a non-empty array of supported names.
    #[error("key_algorithms must be a non-empty array of ES256 and ES384, got {0}")]
    Preference(String),
    /// The flow start's `client_key_alg` names no supported algorithm.
    #[error("client_key_alg must be ES256 or ES384, got {0}")]
    ClientKey(String),
    /// The peer advertises none of the wallet's algorithms.
    #[error("the {member} advertised ({advertised:?}) names none of the wallet's algorithms ({preference:?})")]
    NoCommon {
        /// The metadata member.
        member: &'static str,
        /// What the peer advertised.
        advertised: Vec<String>,
        /// The wallet's preference.
        preference: Vec<&'static str>,
    },
}

/// The wallet's key algorithms, most preferred first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyPreference(Vec<KeyAlgorithm>);

impl Default for KeyPreference {
    /// ES256 then ES384: the hardware-backed P-256 key first.
    fn default() -> Self {
        Self(KeyAlgorithm::ALL.to_vec())
    }
}

impl KeyPreference {
    /// The preference of the flow start's parameters: their `key_algorithms`, the default
    /// when absent.
    ///
    /// # Errors
    ///
    /// [`KeyAlgorithmError::Preference`] for a member that is not a non-empty array of
    /// supported algorithm names.
    pub fn of_params(params: &Value) -> Result<Self, KeyAlgorithmError> {
        let Some(member) = params.get(KEY_ALGORITHMS_PARAM) else {
            return Ok(Self::default());
        };
        let refused = || KeyAlgorithmError::Preference(member.to_string());
        let names = member
            .as_array()
            .filter(|a| !a.is_empty())
            .ok_or_else(refused)?;
        let mut algorithms = Vec::with_capacity(names.len());
        for name in names {
            let algorithm = name
                .as_str()
                .and_then(KeyAlgorithm::from_jose_name)
                .ok_or_else(refused)?;
            if !algorithms.contains(&algorithm) {
                algorithms.push(algorithm);
            }
        }
        Ok(Self(algorithms))
    }

    /// The algorithms, most preferred first.
    #[must_use]
    pub fn algorithms(&self) -> &[KeyAlgorithm] {
        &self.0
    }

    /// The most preferred algorithm the peer's `member`, `advertised`, names. An absent
    /// member constrains nothing: the most preferred algorithm.
    ///
    /// # Errors
    ///
    /// [`KeyAlgorithmError::NoCommon`] when the member names none of the preference's
    /// algorithms.
    pub fn negotiate(
        &self,
        member: &'static str,
        advertised: Option<&Value>,
    ) -> Result<KeyAlgorithm, KeyAlgorithmError> {
        // An absent member constrains nothing (RFC 9449 §5.1: a server that
        // publishes no list takes the client's own choice).
        let Some(advertised) = advertised else {
            return self.0.first().copied().ok_or(KeyAlgorithmError::NoCommon {
                member,
                advertised: Vec::new(),
                preference: Vec::new(),
            });
        };
        self.intersection(Some(advertised))
            .first()
            .copied()
            .ok_or_else(|| KeyAlgorithmError::NoCommon {
                member,
                advertised: advertised_names(Some(advertised)),
                preference: self.0.iter().map(|a| a.jose_name()).collect(),
            })
    }

    /// The algorithms the peer's advertised member names that the
    /// preference shares, the preference's order (most preferred first)
    /// — **empty when the member is absent**: nothing is constrained,
    /// the legacy ask, and the host signs with whatever its device key
    /// is (issue #404). Possibly empty with a present member too,
    /// when the peer accepts none of the wallet's algorithms (the
    /// caller that needs one algorithm refuses first, through
    /// [`KeyPreference::negotiate`]).
    ///
    /// The client-held asks carry this list: a host whose device key
    /// matches none of it refuses, and a returned proof whose
    /// `alg`/`jwk` match none of it is not forwarded.
    #[must_use]
    pub fn intersection(&self, advertised: Option<&Value>) -> Vec<KeyAlgorithm> {
        let names = advertised_names(advertised);
        self.0
            .iter()
            .copied()
            .filter(|a| names.iter().any(|n| n == a.jose_name()))
            .collect()
    }

    /// The DPoP algorithm for the authorization server `metadata`: from its
    /// `dpop_signing_alg_values_supported` (RFC 9449, Section 5.1).
    ///
    /// # Errors
    ///
    /// [`KeyAlgorithmError::NoCommon`] when the server accepts none of the wallet's
    /// algorithms.
    pub fn dpop_algorithm(
        &self,
        metadata: &super::types::AsMetadata,
    ) -> Result<KeyAlgorithm, KeyAlgorithmError> {
        self.negotiate(
            "dpop_signing_alg_values_supported",
            metadata.dpop_signing_alg_values_supported.as_ref(),
        )
    }

    /// The DPoP algorithms the client-held asks carry for the authorization
    /// server `metadata` (issue #404): every algorithm its
    /// `dpop_signing_alg_values_supported` (RFC 9449, Section 5.1) and the
    /// preference share, most preferred first — **empty when the server
    /// publishes no list** (unconstrained: the legacy ask, the host's
    /// device key signs as before).
    #[must_use]
    pub fn dpop_algorithms(&self, metadata: &super::types::AsMetadata) -> Vec<KeyAlgorithm> {
        self.intersection(metadata.dpop_signing_alg_values_supported.as_ref())
    }

    /// The client-attestation PoP algorithms the attestation asks carry for
    /// the authorization server `metadata` (issue #404): every algorithm its
    /// `client_attestation_pop_signing_alg_values_supported`
    /// (draft-ietf-oauth-attestation-based-client-auth, Section 5.1) and
    /// the preference share, most preferred first — empty when the server
    /// publishes no list (unconstrained, as above).
    #[must_use]
    pub fn attestation_pop_algorithms(
        &self,
        metadata: &super::types::AsMetadata,
    ) -> Vec<KeyAlgorithm> {
        self.intersection(
            metadata
                .client_attestation_pop_signing_alg_values_supported
                .as_ref(),
        )
    }

    /// The OpenID4VCI proof algorithm for `configuration`: from its `jwt` proof type's
    /// `proof_signing_alg_values_supported` (OpenID4VCI 1.0, Appendix F.1).
    ///
    /// # Errors
    ///
    /// [`KeyAlgorithmError::NoCommon`] when the configuration accepts none of the wallet's
    /// algorithms.
    pub fn proof_algorithm(
        &self,
        configuration: &Value,
    ) -> Result<KeyAlgorithm, KeyAlgorithmError> {
        let advertised = configuration
            .get("proof_types_supported")
            .and_then(|types| types.get("jwt"))
            .and_then(|jwt| jwt.get("proof_signing_alg_values_supported"));
        self.negotiate("proof_signing_alg_values_supported", advertised)
    }
}
