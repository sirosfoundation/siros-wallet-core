//! A core question as the port's request, in `main`'s shape
//! (`main` `crates/engine-core/src/oid4vp/trust.rs:236-261`, `:374-388`, `:582-659`).

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use engine_ports::{EvaluationRequest, ResolveRequest};
use serde_json::{Map, Value};
use siros_openid4vp::effects::{Entity, Evaluation};
use siros_openid4vp::json::{Node, Object};

use crate::registration::Certificate;
use crate::verifier_info;
use crate::Unread;

/// The action of the Verifier's own evaluation (`main` `trust.rs:244-256`). The registration
/// policy applies to it alone.
const VERIFIER: &str = "credential-verifier";

/// Whose evaluation a `Decide` is.
pub(crate) enum Role {
    /// The Verifier's own, with the registration certificate its `verifier_info` carries or not.
    Verifier(Certificate),
    /// Another subject's, such as a Verifier Attestation's issuer.
    Other,
}

/// The port's request for one question.
pub(crate) enum Asked {
    /// `Pdp::evaluate`, for a `Decide`.
    Evaluation {
        request: EvaluationRequest,
        role: Role,
    },
    /// `Pdp::resolve`, for a `Resolve`.
    Resolution(ResolveRequest),
}

impl Asked {
    /// The request for a question.
    ///
    /// - A `Resolve` asks for the subject's id with no resource type, the shape the backend's
    ///   proxy answers with the document (`main` `trust.rs:374-388`). The port's resolve request
    ///   holds no context, so the question's context stays unsent.
    /// - A `Decide` asks for the subject's id, the resource's key as the key material, the
    ///   action's name as the resource type, and the context [`context`] writes.
    pub(crate) fn of(evaluation: &Evaluation) -> Result<Self, Unread> {
        match evaluation {
            Evaluation::Resolve { subject, .. } => {
                unpropertied(subject, "subject")?;
                Ok(Self::Resolution(ResolveRequest {
                    uri: subject.id.as_str().to_owned(),
                    resource_type: String::new(),
                }))
            }
            Evaluation::Decide {
                subject,
                action,
                resource,
                context: asked,
            } => {
                unpropertied(subject, "subject")?;
                if action.properties.is_some() {
                    return Err(Unread::Properties { entity: "action" });
                }
                let (context, certificate) = context(asked.as_ref(), subject, resource)?;
                let role = if action.name.as_str() == VERIFIER {
                    Role::Verifier(certificate)
                } else {
                    Role::Other
                };
                Ok(Self::Evaluation {
                    request: EvaluationRequest {
                        subject: subject.id.as_str().to_owned(),
                        key_material: key_material(resource)?,
                        mdoc_iacas: Vec::new(),
                        resource_type: Some(action.name.as_str().to_owned()),
                        context,
                    },
                    role,
                })
            }
        }
    }
}

/// The subject holds no properties: the port has no place for them.
fn unpropertied(entity: &Entity, name: &'static str) -> Result<(), Unread> {
    match entity.properties {
        None => Ok(()),
        Some(_) => Err(Unread::Properties { entity: name }),
    }
}

/// The member of a resource's properties that holds its key, by the resource's type: an `x5c`
/// resource's chain and a `jwk` resource's JWK, the two the core reads a key of
/// (`Decided::derived`).
fn key_member(kind: &str) -> Option<&'static str> {
    match kind {
        "x5c" => Some("x5c"),
        "jwk" => Some("jwk"),
        _ => None,
    }
}

/// The resource's key as the port's key material:
///
/// - an `x5c` resource's chain as a JSON array, as `main` sends the JAR header's chain
///   (`trust.rs:459-465`), which the server forwards as an `x5c` resource;
/// - a `jwk` resource's JWK as a JSON object, as `main` sends a matched or attested key
///   (`trust.rs:468-473`), which the server forwards as a `jwk` resource;
/// - a `kid` resource's id as a JSON string, which the server forwards as a `kid` resource when
///   it names a DID URL (`engine-adapter-server` `src/ports.rs:651-653`);
/// - nothing for another type: the PDP decides what empty key material means
///   (`trust.rs:210-211`).
///
/// The port has no place for another property of the resource.
fn key_material(resource: &Entity) -> Result<Vec<u8>, Unread> {
    let kind = resource.kind.as_str();
    let member = key_member(kind);
    if let Some(properties) = &resource.properties {
        if properties.names().any(|name| Some(name) != member) {
            return Err(Unread::Properties { entity: "resource" });
        }
    }
    let key = match (kind, member) {
        (_, Some(member)) => {
            let node = resource
                .properties
                .as_ref()
                .and_then(|properties| properties.get(member))
                .ok_or(Unread::Key { kind: member })?;
            let shaped = match node {
                Node::Array(_) => member == "x5c",
                Node::Object(_) => member == "jwk",
                Node::Null | Node::Bool(_) | Node::Number(_) | Node::String(_) => false,
            };
            if !shaped {
                return Err(Unread::Key { kind: member });
            }
            value(node)?
        }
        ("kid", None) => Value::String(resource.id.as_str().to_owned()),
        (_, None) => return Ok(Vec::new()),
    };
    serde_json::to_vec(&key).map_err(|e| Unread::Json(e.to_string()))
}

/// The context of the port's request: the question's context, read under `main`'s keys.
///
/// - Each member of the question's context, with `dcql_query` under `main`'s `query`
///   (`trust.rs:655-657`).
/// - `client_id_scheme`: a `client_id` subject's prefix (OpenID4VP 1.0 §5.9.1; `trust.rs:583-585`).
/// - `subject_type` and `resource_type`: the question's entity types, which the port's request
///   holds no other place for.
/// - `wrprc` and `intended_use_id`, read from `verifier_info` (`trust.rs:639-651`).
/// - `attestation_issuer`: the `iss` of the `attestation_jwt` member (`trust.rs:611-617`).
///
/// The registration certificate the context carries is the policy's input.
fn context(
    asked: Option<&Object<'static>>,
    subject: &Entity,
    resource: &Entity,
) -> Result<(Value, Certificate), Unread> {
    let mut map = match asked {
        Some(object) => object_map(object)?,
        None => Map::new(),
    };
    if let Some(query) = map.remove("dcql_query") {
        map.insert("query".to_owned(), query);
    }
    if subject.kind.as_str() == "client_id" {
        let id = subject.id.as_str();
        let (prefix, _) = id
            .split_once(':')
            .ok_or_else(|| Unread::Prefix { id: id.to_owned() })?;
        map.insert(
            "client_id_scheme".to_owned(),
            Value::String(prefix.to_owned()),
        );
    }
    map.insert(
        "subject_type".to_owned(),
        Value::String(subject.kind.as_str().to_owned()),
    );
    map.insert(
        "resource_type".to_owned(),
        Value::String(resource.kind.as_str().to_owned()),
    );
    let stated = verifier_info::read(map.get("verifier_info"), map.get("query"))?;
    let certificate = match stated.wrprc {
        Some(jws) => {
            map.insert("wrprc".to_owned(), Value::String(jws));
            Certificate::Carried
        }
        None => Certificate::Absent,
    };
    if let Some(intended_use) = stated.intended_use_id {
        map.insert("intended_use_id".to_owned(), intended_use);
    }
    if let Some(attestation) = map.get("attestation_jwt") {
        if let Some(issuer) = attestation_issuer(attestation)? {
            map.insert("attestation_issuer".to_owned(), Value::String(issuer));
        }
    }
    Ok((Value::Object(map), certificate))
}

/// The `iss` of a JWT's payload, when it is a string, as `main` reads it (`trust.rs:611-617`).
fn attestation_issuer(jwt: &Value) -> Result<Option<String>, Unread> {
    let payload = jwt
        .as_str()
        .and_then(|jwt| jwt.split('.').nth(1))
        .ok_or(Unread::Attestation)?;
    let bytes = URL_SAFE_NO_PAD
        .decode(payload)
        .map_err(|_| Unread::Attestation)?;
    match serde_json::from_slice::<Value>(&bytes) {
        Ok(Value::Object(claims)) => {
            Ok(claims.get("iss").and_then(Value::as_str).map(str::to_owned))
        }
        Ok(_) | Err(_) => Err(Unread::Attestation),
    }
}

/// A core JSON value as `serde_json` reads it.
pub(crate) fn value(node: &Node<'_>) -> Result<Value, Unread> {
    serde_json::from_str(&node.json_compact().to_string()).map_err(|e| Unread::Json(e.to_string()))
}

/// A core JSON object as `serde_json` reads it.
fn object_map(object: &Object<'static>) -> Result<Map<String, Value>, Unread> {
    match value(&Node::Object(object.clone()))? {
        Value::Object(map) => Ok(map),
        other => Err(Unread::Json(format!("an object read as {other}"))),
    }
}

/// A `serde_json` object as the core's JSON reader reads it.
pub(crate) fn core_object(map: Map<String, Value>) -> Result<Object<'static>, Unread> {
    let text = Value::Object(map).to_string();
    match Node::parse(&text) {
        Ok(Node::Object(object)) => Ok(object.into_owned()),
        Ok(other) => Err(Unread::Json(format!(
            "an object read as {}",
            other.json_compact()
        ))),
        Err(e) => Err(Unread::Json(e.to_string())),
    }
}
