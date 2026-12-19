//! Evidence for one AuthZEN decision. Only the host wire carries two key slots.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// A nonempty list of certificate strings. The issuing or presenting protocol
/// parses the certificates. The port carries them in their original order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertificateList(Vec<String>);

impl CertificateList {
    /// Preserve the distinction between absent evidence and a certificate list.
    pub fn new(entries: Vec<String>) -> Option<Self> {
        (!entries.is_empty() && entries.iter().all(|s| !s.is_empty())).then_some(Self(entries))
    }

    /// The certificates in wire order.
    pub fn as_slice(&self) -> &[String] {
        &self.0
    }
}

/// One PDP resource per evaluation. The issuer's signer, published keys and
/// IACA trust anchors have different roles and require separate decisions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "Wire", into = "Wire")]
pub enum EvaluationEvidence {
    /// Resolve the subject by identifier alone.
    SubjectOnly,
    /// A key identifier to resolve (RFC 7515 §4.1.4).
    Kid(String),
    /// A JWK or JWK Set (RFC 7517 §§4–5).
    Jwk(Map<String, Value>),
    /// A signer chain in leaf-first order (RFC 7515 §4.1.6).
    X5c(CertificateList),
    /// The issuer's mdoc IACA trust anchors (ISO/IEC 18013-5).
    MdocIacas(CertificateList),
}

impl EvaluationEvidence {
    /// Recover the typed key material of a native callback.
    ///
    /// # Errors
    /// Malformed or ambiguous key material.
    pub fn from_slots(
        key_material: Vec<u8>,
        mdoc_iacas: Vec<String>,
    ) -> Result<Self, &'static str> {
        Self::try_from(Wire {
            key_material,
            mdoc_iacas,
        })
    }

    /// Convert to the SDK and browser callback's JSON key bytes and IACA strings.
    /// Exactly one slot is populated for a keyed evaluation.
    pub fn into_slots(self) -> (Vec<u8>, Vec<String>) {
        let key = match self {
            Self::SubjectOnly => return (Vec::new(), Vec::new()),
            Self::MdocIacas(certs) => return (Vec::new(), certs.0),
            Self::Kid(id) => Value::String(id),
            Self::Jwk(map) => Value::Object(map),
            Self::X5c(certs) => Value::from(certs.0),
        };
        (key.to_string().into_bytes(), Vec::new())
    }
}

#[derive(Serialize, Deserialize)]
struct Wire {
    key_material: Vec<u8>,
    #[serde(default)]
    mdoc_iacas: Vec<String>,
}

impl From<EvaluationEvidence> for Wire {
    fn from(value: EvaluationEvidence) -> Self {
        let (key_material, mdoc_iacas) = value.into_slots();
        Self {
            key_material,
            mdoc_iacas,
        }
    }
}

impl TryFrom<Wire> for EvaluationEvidence {
    type Error = &'static str;

    fn try_from(wire: Wire) -> Result<Self, Self::Error> {
        if !wire.mdoc_iacas.is_empty() {
            if !wire.key_material.is_empty() {
                return Err("multiple key sets in one PDP evaluation");
            }
            return CertificateList::new(wire.mdoc_iacas)
                .map(Self::MdocIacas)
                .ok_or("empty IACA certificate");
        }
        if wire.key_material.is_empty() {
            return Ok(Self::SubjectOnly);
        }
        match serde_json::from_slice(&wire.key_material) {
            Ok(Value::String(id)) => Ok(Self::Kid(id)),
            Ok(Value::Object(map)) => Ok(Self::Jwk(map)),
            Ok(chain @ Value::Array(_)) => serde_json::from_value(chain)
                .ok()
                .and_then(CertificateList::new)
                .map(Self::X5c)
                .ok_or("invalid x5c certificate list"),
            _ => Err("expected a key identifier, JWK, JWK Set or x5c chain"),
        }
    }
}
