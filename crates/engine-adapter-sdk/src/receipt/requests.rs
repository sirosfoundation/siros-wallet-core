// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
//! Typed wallet inputs to OpenID4VCI Appendix F.3 and Credential Auxiliary Data §6.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use engine_ports::HostError;
use serde::Deserialize;
use serde_json::Value;

/// The issuer and credential type the wallet derives a commitment or claim for.
#[derive(uniffi::Record)]
pub struct IssuanceSubject {
    /// Pending wallet operation.
    pub flow_id: String,
    /// Issuer identifier.
    pub credential_issuer: String,
    /// Selected configuration.
    pub credential_configuration_id: String,
    /// SD-JWT VC type or mdoc document type.
    pub credential_type: String,
}

/// Fresh keys to attest in a single Key Attestation (OpenID4VCI Appendix D.1).
#[derive(uniffi::Record)]
pub struct KeyAttestationRequest {
    /// Pending wallet operation.
    pub flow_id: String,
    /// Issuer identifier.
    pub credential_issuer: String,
    /// Selected configuration.
    pub credential_configuration_id: String,
    /// Issuer challenge.
    pub nonce: Option<String>,
    /// Number of fresh keys.
    pub count: u64,
    /// JWS algorithm of the attested keys.
    pub algorithm: String,
    /// Security levels the issuer accepts.
    pub requirements: Option<AttestationRequirements>,
    /// Entries the provider must include in the attestation.
    pub auxiliary_data: Vec<AuxiliaryEntry>,
}

/// Accepted security levels (OpenID4VCI Appendix D.2).
#[derive(uniffi::Record, Deserialize)]
pub struct AttestationRequirements {
    /// Key storage mechanisms.
    #[serde(default)]
    pub key_storage: Vec<String>,
    /// User authentication mechanisms.
    #[serde(default)]
    pub user_authentication: Vec<String>,
}

/// A requested value or a completed entry in an attestation.
#[derive(uniffi::Record)]
pub struct AuxiliaryEntry {
    /// Issuer-advertised type, such as `commitment` or `claim_value`.
    pub kind: String,
    /// Omitting a required answer stops issuance.
    pub required: bool,
    /// Commitment algorithm.
    pub algorithm: Option<String>,
    /// Claim path or mdoc digest targeted by the entry.
    pub location: Option<AuxiliaryLocation>,
    /// Completed commitment bytes for the attestation provider.
    pub commitment: Option<Vec<u8>>,
    /// Additional type-specific members, including an advertised encoding.
    pub parameters: Vec<AuxiliaryMember>,
}

/// Credential Auxiliary Data §4.1.
#[derive(uniffi::Enum, Deserialize)]
#[serde(untagged)]
pub enum AuxiliaryLocation {
    /// Claim pointer (OpenID4VCI Appendix C).
    Path(Vec<AuxiliaryStep>),
    /// An mdoc value digest.
    Digest {
        /// Namespace of the authenticated item.
        namespace: String,
        /// Item digest identifier in that namespace.
        digest_id: u64,
    },
}

/// Select a member, an index or integer map key, or every element of an array.
#[derive(uniffi::Enum, Deserialize)]
#[serde(untagged)]
pub enum AuxiliaryStep {
    /// Object member.
    Field(String),
    /// Non-negative index or key.
    Index(u64),
    /// Signed map key.
    Integer(i64),
    /// Wildcard.
    All,
}

/// A named extension parameter.
#[derive(uniffi::Record)]
pub struct AuxiliaryMember {
    /// Member name.
    pub name: String,
    /// Member value.
    pub value: AuxiliaryValue,
}

/// A host-supplied commitment, claim value or extension.
#[derive(uniffi::Enum)]
pub enum AuxiliaryValue {
    /// Commitment bytes. The SDK performs wire encoding.
    Commitment(Vec<u8>),
    /// A text value.
    Text(String),
    /// A boolean.
    Boolean(bool),
    /// A decimal number in JSON notation.
    Number(String),
    /// Explicit null, distinct from an omitted answer.
    Null,
    /// Ordered values.
    Array(Vec<AuxiliaryValue>),
    /// Named members of a compound value.
    Object(Vec<AuxiliaryMember>),
}

fn invalid() -> HostError {
    HostError::Cannot("invalid issuance callback input or answer".into())
}

impl TryFrom<engine_ports::KeyAttestationParams> for KeyAttestationRequest {
    type Error = HostError;

    fn try_from(ask: engine_ports::KeyAttestationParams) -> Result<Self, HostError> {
        Ok(Self {
            flow_id: ask.flow_id,
            credential_issuer: ask.credential_issuer,
            credential_configuration_id: ask.credential_configuration_id,
            nonce: ask.nonce,
            count: ask.count as u64,
            algorithm: ask.algorithm,
            requirements: ask
                .key_attestations_required
                .map(serde_json::from_value)
                .transpose()
                .map_err(|_| invalid())?,
            auxiliary_data: ask
                .auxiliary_data
                .into_iter()
                .map(AuxiliaryEntry::try_from)
                .collect::<Result<_, _>>()?,
        })
    }
}

impl TryFrom<Value> for AuxiliaryEntry {
    type Error = HostError;

    fn try_from(entry: Value) -> Result<Self, HostError> {
        let Value::Object(mut object) = entry else {
            return Err(invalid());
        };
        let Some(Value::String(kind)) = object.remove("type") else {
            return Err(invalid());
        };
        let required = object
            .remove("required")
            .and_then(|v| v.as_bool())
            .unwrap_or_default();
        let mut algorithm = None;
        let mut location = None;
        let mut commitment = None;
        if matches!(
            kind.as_str(),
            "commitment" | "hash_commitment" | "claim_value"
        ) {
            location = object
                .remove("path")
                .or_else(|| object.remove("value_digest"))
                .map(serde_json::from_value)
                .transpose()
                .map_err(|_| invalid())?;
        }
        if matches!(kind.as_str(), "commitment" | "hash_commitment") {
            let Some(Value::String(alg)) = object.remove("alg") else {
                return Err(invalid());
            };
            algorithm = Some(alg);
            if let Some(value) = object.remove("commitment") {
                commitment = Some(
                    URL_SAFE_NO_PAD
                        .decode(value.as_str().ok_or_else(invalid)?)
                        .map_err(|_| invalid())?,
                );
            }
        }
        Ok(Self {
            kind,
            required,
            algorithm,
            location,
            commitment,
            parameters: members(object),
        })
    }
}

fn members(object: serde_json::Map<String, Value>) -> Vec<AuxiliaryMember> {
    object
        .into_iter()
        .map(|(name, value)| AuxiliaryMember {
            name,
            value: value.into(),
        })
        .collect()
}

impl From<Value> for AuxiliaryValue {
    fn from(value: Value) -> Self {
        match value {
            Value::Null => Self::Null,
            Value::String(text) => Self::Text(text),
            Value::Bool(flag) => Self::Boolean(flag),
            Value::Number(number) => Self::Number(number.to_string()),
            Value::Array(values) => Self::Array(values.into_iter().map(Into::into).collect()),
            Value::Object(object) => Self::Object(members(object)),
        }
    }
}

impl TryFrom<AuxiliaryValue> for Value {
    type Error = HostError;

    fn try_from(value: AuxiliaryValue) -> Result<Self, HostError> {
        Ok(match value {
            AuxiliaryValue::Commitment(bytes) => Self::String(URL_SAFE_NO_PAD.encode(bytes)),
            AuxiliaryValue::Null => Self::Null,
            AuxiliaryValue::Text(text) => Self::String(text),
            AuxiliaryValue::Boolean(flag) => Self::Bool(flag),
            AuxiliaryValue::Number(text) => Self::Number(text.parse().map_err(|_| invalid())?),
            AuxiliaryValue::Array(values) => Self::Array(
                values
                    .into_iter()
                    .map(Self::try_from)
                    .collect::<Result<_, _>>()?,
            ),
            AuxiliaryValue::Object(fields) => {
                let mut object = serde_json::Map::new();
                for field in fields {
                    if object.insert(field.name, field.value.try_into()?).is_some() {
                        return Err(invalid());
                    }
                }
                Self::Object(object)
            }
        })
    }
}
