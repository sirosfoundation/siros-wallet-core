//! The decision of an AuthZEN access evaluation: Authorization API 1.0
//! (<https://openid.net/specs/authorization-api-1_0.html>), §5.5 and §6.2.
//! Every AuthZEN client of the workspace reads its PDP's answer here.

/// The decision a PDP answered. §6.2: "The response of the Access
/// Evaluation API consists of the Decision entity".
#[derive(Debug, Clone, PartialEq)]
pub struct Decision {
    /// Whether the PDP permits the access. §5.5: "a REQUIRED `decision` key
    /// with a `boolean` value".
    pub allowed: bool,
    /// §5.5: "`context`: OPTIONAL. An object which can convey additional
    /// information".
    pub context: Option<serde_json::Map<String, serde_json::Value>>,
}

/// Why an answer is no AuthZEN decision.
#[derive(Debug, Clone, PartialEq, thiserror::Error)]
pub enum DecisionError {
    /// The answer is no JSON object.
    #[error("the AuthZEN answer is no object (Authorization API 1.0 §5.5)")]
    NotObject,
    /// The answer has no `decision` member.
    #[error("the AuthZEN answer carries no decision (Authorization API 1.0 §5.5)")]
    Missing,
    /// The `decision` member is no boolean. The member holds the JSON text.
    #[error("the AuthZEN decision {0} is no boolean (Authorization API 1.0 §5.5)")]
    NotBoolean(String),
    /// The `context` member is no object. The member holds the JSON text.
    #[error("the AuthZEN context {0} is no object (Authorization API 1.0 §5.5)")]
    ContextNotObject(String),
}

impl Decision {
    /// Reads a PDP's answer.
    ///
    /// # Errors
    ///
    /// The answer breaks §5.5: see [`DecisionError`].
    pub fn parse(answer: &serde_json::Value) -> Result<Self, DecisionError> {
        let members = answer.as_object().ok_or(DecisionError::NotObject)?;
        let allowed = match members.get("decision") {
            None => return Err(DecisionError::Missing),
            Some(serde_json::Value::Bool(allowed)) => *allowed,
            Some(other) => return Err(DecisionError::NotBoolean(other.to_string())),
        };
        let context = match members.get("context") {
            None => None,
            Some(serde_json::Value::Object(context)) => Some(context.clone()),
            Some(other) => return Err(DecisionError::ContextNotObject(other.to_string())),
        };
        Ok(Self { allowed, context })
    }
}
