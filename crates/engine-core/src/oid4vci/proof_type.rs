//! The key proof's type (OpenID4VCI 1.0 Appendix F): a `jwt` the wallet's key signs (F.1), or
//! the `attestation` its wallet provider issued over fresh keys (F.3).
//!
//! The wallet's preference orders the types: the flow start's `proof_types`, `jwt` alone by
//! default. The first preferred type the configuration's `proof_types_supported` lists wins. A
//! configuration that lists none of them is refused; the wallet never sends a proof type the
//! issuer does not list. A configuration without `proof_types_supported` gets a `jwt` proof, and
//! one whose member is malformed is refused.

use serde_json::Value;

/// The flow-start parameter naming the wallet's proof types, most preferred first.
pub const PROOF_TYPES_PARAM: &str = "proof_types";

/// A key proof type the wallet builds (OpenID4VCI 1.0 Appendix F).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProofType {
    /// A JWT the credential's key signs (Appendix F.1).
    Jwt,
    /// A Key Attestation of the credentials' keys (Appendix F.3).
    Attestation,
}

impl ProofType {
    /// Every type, in the default preference order.
    pub const ALL: [Self; 2] = [Self::Jwt, Self::Attestation];

    /// The type's name: the key of `proof_types_supported` and of the request's `proofs`.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Jwt => "jwt",
            Self::Attestation => "attestation",
        }
    }

    /// The type named `name`; `None` for a type the wallet does not build.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|t| t.name() == name)
    }
}

/// Why no proof type was agreed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ProofTypeError {
    /// The flow start's `proof_types` is not a non-empty array of supported names.
    #[error("proof_types must be a non-empty array of jwt and attestation, got {0}")]
    Preference(String),
    /// The configuration's `proof_types_supported` is neither an object (OpenID4VCI 1.0
    /// §12.2.4) nor an array of strings (draft 12 §10.2.3).
    #[error("the proof_types_supported advertised is malformed: {0}")]
    Malformed(String),
    /// The configuration lists none of the wallet's proof types.
    #[error("the proof_types_supported advertised ({advertised:?}) names none of the wallet's proof types ({preference:?})")]
    NoCommon {
        /// What the configuration lists.
        advertised: Vec<String>,
        /// The wallet's preference.
        preference: Vec<&'static str>,
    },
}

/// The wallet's proof types, most preferred first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProofTypePreference(Vec<ProofType>);

impl Default for ProofTypePreference {
    /// `jwt` alone: a wallet that names no preference has no attestation to send.
    fn default() -> Self {
        Self(vec![ProofType::Jwt])
    }
}

impl ProofTypePreference {
    /// The preference of the flow start's parameters: their `proof_types`, the default when
    /// absent.
    ///
    /// # Errors
    ///
    /// [`ProofTypeError::Preference`] for a member that is not a non-empty array of supported
    /// type names.
    pub fn of_params(params: &Value) -> Result<Self, ProofTypeError> {
        let Some(member) = params.get(PROOF_TYPES_PARAM) else {
            return Ok(Self::default());
        };
        let refused = || ProofTypeError::Preference(member.to_string());
        let names = member
            .as_array()
            .filter(|names| !names.is_empty())
            .ok_or_else(refused)?;
        let mut types = Vec::with_capacity(names.len());
        for name in names {
            let proof_type = name
                .as_str()
                .and_then(ProofType::from_name)
                .ok_or_else(refused)?;
            if !types.contains(&proof_type) {
                types.push(proof_type);
            }
        }
        Ok(Self(types))
    }

    /// The proof type for `configuration`: the most preferred one its `proof_types_supported`
    /// lists (OpenID4VCI 1.0 §8.2: the proofs are of a type the configuration supports). The
    /// member names the types as the keys of an object (OpenID4VCI 1.0 §12.2.4), or as an array
    /// of strings (draft 12 §10.2.3: "A JSON array of case sensitive strings, each representing
    /// proof_type that the Credential Issuer supports"). A configuration without the member, or
    /// with an empty one, gets `jwt` (draft 12 §10.2.3: "If omitted, the default value is
    /// `jwt`").
    ///
    /// # Errors
    ///
    /// [`ProofTypeError::Malformed`] for a member of another form, and
    /// [`ProofTypeError::NoCommon`] when the configuration lists none of the wallet's types.
    pub fn negotiate(&self, configuration: &Value) -> Result<ProofType, ProofTypeError> {
        let advertised: Vec<String> = match configuration.get("proof_types_supported") {
            None => Vec::new(),
            Some(Value::Object(types)) => types.keys().cloned().collect(),
            Some(Value::Array(names)) => names
                .iter()
                .map(|name| name.as_str().map(str::to_owned))
                .collect::<Option<_>>()
                .ok_or_else(|| {
                    ProofTypeError::Malformed(Value::Array(names.clone()).to_string())
                })?,
            Some(other) => return Err(ProofTypeError::Malformed(other.to_string())),
        };
        if advertised.is_empty() {
            return Ok(ProofType::Jwt);
        }
        self.0
            .iter()
            .copied()
            .find(|t| advertised.iter().any(|name| name == t.name()))
            .ok_or_else(|| ProofTypeError::NoCommon {
                advertised,
                preference: self.0.iter().map(|t| t.name()).collect(),
            })
    }
}
