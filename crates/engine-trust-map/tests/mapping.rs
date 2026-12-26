//! One table: each core question as the PDP port receives it, and each port answer as the core's
//! decision. The oracles are the server's recorded wire (`engine-adapter-server`
//! `tests/pdp_contract.rs` on origin/main 87c08842), `main`'s engine on the same input
//! (`crates/engine-core/src/oid4vp/trust.rs` and `registration.rs` at 87c08842), and the core's
//! `Vocabulary`. No error yields `Permit`.

use std::sync::Mutex;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use engine_ports::{
    EvaluationRequest, EvaluationResponse, Pdp, PdpError, RegistrationPolicyMode, ResolveRequest,
    ResolveResponse,
};
use engine_trust_map::{Answered, Reason, TrustMap};
use serde_json::{json, Value};
use siros_openid4vp::effects::{
    Action, ActionName, Entity, EntityId, EntityType, Evaluation, Verdict,
};
use siros_openid4vp::json::{Node, Object};

/// What the port answers, once.
enum Script {
    Evaluated(Result<EvaluationResponse, PdpError>),
    Resolved(Result<ResolveResponse, PdpError>),
}

/// A PDP port that answers its script and records each request as JSON.
struct Scripted {
    script: Mutex<Option<Script>>,
    seen: Mutex<Vec<Value>>,
}

#[async_trait::async_trait]
impl Pdp for Scripted {
    async fn evaluate(&self, request: EvaluationRequest) -> Result<EvaluationResponse, PdpError> {
        let (key_material, _) = request.evidence.into_slots();
        let key_material = if key_material.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&key_material).expect("JSON key material")
        };
        self.seen
            .lock()
            .expect("the record")
            .push(json!({"evaluate": {
                "subject": request.subject,
                "key_material": key_material,
                "resource_type": request.resource_type,
                "context": request.context,
            }}));
        match self.script.lock().expect("the script").take() {
            Some(Script::Evaluated(answer)) => answer,
            _ => panic!("an evaluation off the script"),
        }
    }

    async fn resolve(&self, request: ResolveRequest) -> Result<ResolveResponse, PdpError> {
        self.seen
            .lock()
            .expect("the record")
            .push(json!({"resolve": {
                "uri": request.uri,
                "resource_type": request.resource_type,
            }}));
        match self.script.lock().expect("the script").take() {
            Some(Script::Resolved(answer)) => answer,
            _ => panic!("a resolution off the script"),
        }
    }
}

fn object(text: &str) -> Object<'static> {
    match Node::parse(text).expect("JSON").into_owned() {
        Node::Object(object) => object,
        other => panic!("an object: {other:?}"),
    }
}

fn entity(kind: &'static str, id: &str, properties: Option<&str>) -> Entity {
    Entity {
        kind: EntityType::new(kind).expect("a type"),
        id: EntityId::parse(id.to_owned()).expect("an id"),
        properties: properties.map(object),
    }
}

/// The Verifier's evaluation as the prefixes ask it (design §4.4): the action
/// `credential-verifier`.
fn verifier(subject: Entity, resource: Entity, context: &str) -> Evaluation {
    Evaluation::Decide {
        subject,
        action: Action {
            name: ActionName::new("credential-verifier").expect("a name"),
            properties: None,
        },
        resource,
        context: Some(object(context)),
    }
}

/// An evaluation `answer` for a trusted subject with the PDP's `context`.
fn trusted(context: Value) -> Script {
    Script::Evaluated(Ok(EvaluationResponse {
        trusted: true,
        decision: None,
        context: Some(context),
    }))
}

/// Whether `actual` holds every member of `expected`, at every level of its objects.
fn holds(actual: &Value, expected: &Value) -> bool {
    match (actual, expected) {
        (Value::Object(actual), Value::Object(expected)) => expected
            .iter()
            .all(|(name, value)| actual.get(name).is_some_and(|member| holds(member, value))),
        (actual, expected) => actual == expected,
    }
}

/// The decision's context as JSON, `null` without one.
fn decided(answered: &Answered) -> Value {
    match &answered.decision().context {
        None => Value::Null,
        Some(context) => {
            serde_json::from_str(&Node::Object(context.clone()).json_compact().to_string())
                .expect("JSON")
        }
    }
}

/// The finding's code the reason holds.
fn finding(answered: &Answered) -> Option<Value> {
    match answered.reason() {
        Reason::Evaluated {
            finding: Some(finding),
            ..
        } => Some(serde_json::to_value(finding).expect("JSON")),
        _ => None,
    }
}

/// A row: the question and the deployment's mode, the port's answer; the request the port
/// receives (`null` for none), the verdict, members the decision's context holds and members it
/// lacks, and the finding.
struct Row {
    name: &'static str,
    question: Evaluation,
    mode: RegistrationPolicyMode,
    script: Script,
    asked: Value,
    verdict: Verdict,
    holds: Value,
    lacks: &'static [&'static str],
    finding: Option<Value>,
}

const LEAF: &str = "47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU";
const RESPONSE_URI: &str = "https://verifier.example/post";
const QUERY: &str = r#"{"credentials":[{"id":"pid","format":"dc+sd-jwt"}]}"#;
/// F10's registration certificate: a compact JWS of `typ` `rc-wrp+jwt`.
const WRPRC: &str = "eyJ0eXAiOiJyYy13cnArand0In0.e30.c2ln";

fn x509_hash(context: &str) -> Evaluation {
    verifier(
        entity("client_id", &format!("x509_hash:{LEAF}"), None),
        entity("x5c", LEAF, Some(r#"{"x5c":["MIIBcert","MIICroot"]}"#)),
        context,
    )
}

fn uri_context(extra: &str) -> String {
    format!(
        r#"{{"channel":"uri","response_uri":"{RESPONSE_URI}","request_uri":"https://verifier.example/request/1","dcql_query":{QUERY}{extra}}}"#
    )
}

fn rows() -> Vec<Row> {
    let attestation = format!(
        "eyJhbGciOiJFUzI1NiJ9.{}.c2ln",
        URL_SAFE_NO_PAD.encode(r#"{"iss":"https://attester.example","sub":"verifier.example"}"#)
    );
    let cnf = r#"{"kty":"EC","crv":"P-256","x":"x","y":"y"}"#;
    vec![
        // pdp_contract.rs:147-205: the verifier side's subject, its key material, the action
        // `credential-verifier` and the context riding beside them, decided `true`.
        // trust.rs:459-465: the chain as a JSON array; :583-585, :655-657: the claim's prefix and
        // the DCQL query under `query`.
        Row {
            name: "an x509_hash Verifier",
            question: x509_hash(&uri_context("")),
            mode: RegistrationPolicyMode::Off,
            script: Script::Evaluated(Ok(EvaluationResponse {
                trusted: true,
                decision: Some("trusted: the registry allows it".to_owned()),
                context: Some(json!({"reason": [{"message": "trusted: the registry allows it"}]})),
            })),
            asked: json!({"evaluate": {
                "subject": format!("x509_hash:{LEAF}"),
                "key_material": ["MIIBcert", "MIICroot"],
                "resource_type": "credential-verifier",
                "context": {
                    "client_id_scheme": "x509_hash",
                    "response_uri": RESPONSE_URI,
                    "query": serde_json::from_str::<Value>(QUERY).expect("JSON"),
                },
            }}),
            verdict: Verdict::Permit,
            holds: json!({"reason": [{"message": "trusted: the registry allows it"}]}),
            lacks: &["name", "facts", "dcql_query"],
            finding: None,
        },
        // pdp_contract.rs:252-304 and trust.rs:374-388: the DID as subject_id and no
        // resource type; the document under the answer's `trust_metadata`.
        Row {
            name: "a DID's resolution",
            question: Evaluation::Resolve {
                subject: entity("key", "did:web:verifier.example", None),
                context: None,
            },
            mode: RegistrationPolicyMode::Off,
            script: Script::Resolved(Ok(ResolveResponse {
                metadata: br#"{"verificationMethod":[{"publicKeyJwk":{"kty":"EC"}}]}"#.to_vec(),
                trust_info: None,
            })),
            asked: json!({"resolve": {"uri": "did:web:verifier.example", "resource_type": ""}}),
            verdict: Verdict::Permit,
            holds: json!({"trust_metadata": {"verificationMethod": [{"publicKeyJwk": {"kty": "EC"}}]}}),
            lacks: &[],
            finding: None,
        },
        // pdp_contract.rs:212-246: a DID subject asks as the verifier; the server forwards a JSON
        // string naming a DID URL as a `kid` resource (src/ports.rs:651-653). trust.rs:278-293:
        // the PDP's non-empty `display_name` names the Verifier.
        Row {
            name: "a DID Verifier's kid",
            question: verifier(
                entity(
                    "client_id",
                    "decentralized_identifier:did:web:verifier.example",
                    None,
                ),
                entity("kid", "did:web:verifier.example#key-1", None),
                &uri_context(""),
            ),
            mode: RegistrationPolicyMode::Off,
            script: trusted(json!({
                "trust_metadata": {"id": "did:web:verifier.example"},
                "display_name": "Example Verifier",
            })),
            asked: json!({"evaluate": {
                "subject": "decentralized_identifier:did:web:verifier.example",
                "key_material": "did:web:verifier.example#key-1",
                "resource_type": "credential-verifier",
                "context": {"client_id_scheme": "decentralized_identifier"},
            }}),
            verdict: Verdict::Permit,
            holds: json!({
                "trust_metadata": {"id": "did:web:verifier.example"},
                "name": "Example Verifier",
            }),
            lacks: &[],
            finding: None,
        },
        // trust.rs:468-473: the attestation's `cnf` JWK is the key material; :611-630: the
        // attestation's issuer, subject and JWT ride the context.
        Row {
            name: "a Verifier Attestation's cnf key",
            question: verifier(
                entity("client_id", "verifier_attestation:verifier.example", None),
                entity(
                    "jwk",
                    "verifier_attestation:verifier.example",
                    Some(&format!(r#"{{"jwk":{cnf}}}"#)),
                ),
                &uri_context(&format!(
                    r#","attestation_jwt":"{attestation}","attestation_subject":"verifier.example""#
                )),
            ),
            mode: RegistrationPolicyMode::Off,
            script: trusted(json!({})),
            asked: json!({"evaluate": {
                "subject": "verifier_attestation:verifier.example",
                "key_material": serde_json::from_str::<Value>(cnf).expect("JSON"),
                "resource_type": "credential-verifier",
                "context": {
                    "client_id_scheme": "verifier_attestation",
                    "attestation_issuer": "https://attester.example",
                    "attestation_subject": "verifier.example",
                    "attestation_jwt": attestation,
                },
            }}),
            verdict: Verdict::Permit,
            holds: Value::Null,
            lacks: &[],
            finding: None,
        },
        // trust.rs:294-304: an untrusted answer refuses.
        Row {
            name: "an untrusted Verifier",
            question: x509_hash(&uri_context("")),
            mode: RegistrationPolicyMode::Off,
            script: Script::Evaluated(Ok(EvaluationResponse {
                trusted: false,
                decision: Some("untrusted".to_owned()),
                context: Some(json!({"display_name": "Example Verifier"})),
            })),
            asked: json!({"evaluate": {"subject": format!("x509_hash:{LEAF}")}}),
            verdict: Verdict::Deny,
            holds: Value::Null,
            lacks: &[],
            finding: None,
        },
        // trust.rs:262-266 and pdp_contract.rs:341-366: the engine fails closed.
        Row {
            name: "an unreachable PDP",
            question: x509_hash(&uri_context("")),
            mode: RegistrationPolicyMode::Off,
            script: Script::Evaluated(Err(PdpError::Unreachable)),
            asked: json!({"evaluate": {"subject": format!("x509_hash:{LEAF}")}}),
            verdict: Verdict::Deny,
            holds: Value::Null,
            lacks: &[],
            finding: None,
        },
        Row {
            name: "a PDP error",
            question: x509_hash(&uri_context("")),
            mode: RegistrationPolicyMode::Off,
            script: Script::Evaluated(Err(PdpError::Error("evaluate answered 500".to_owned()))),
            asked: json!({"evaluate": {"subject": format!("x509_hash:{LEAF}")}}),
            verdict: Verdict::Deny,
            holds: Value::Null,
            lacks: &[],
            finding: None,
        },
        // Design §10.4: every error gives Deny. main's engine reads NotImplemented as an
        // unverified best effort (trust.rs:402), the defect #332 names.
        Row {
            name: "a resolution the PDP does not implement",
            question: Evaluation::Resolve {
                subject: entity("key", "did:web:verifier.example", None),
                context: None,
            },
            mode: RegistrationPolicyMode::Off,
            script: Script::Resolved(Err(PdpError::NotImplemented)),
            asked: json!({"resolve": {"uri": "did:web:verifier.example"}}),
            verdict: Verdict::Deny,
            holds: Value::Null,
            lacks: &[],
            finding: None,
        },
        // src/ports.rs:627-632: an answer without `trust_metadata` reads as empty metadata, which
        // main's engine refuses as no JSON document (trust.rs:394-397, :421).
        Row {
            name: "a resolution without a document",
            question: Evaluation::Resolve {
                subject: entity("key", "did:web:verifier.example", None),
                context: None,
            },
            mode: RegistrationPolicyMode::Off,
            script: Script::Resolved(Ok(ResolveResponse {
                metadata: Vec::new(),
                trust_info: None,
            })),
            asked: json!({"resolve": {"uri": "did:web:verifier.example"}}),
            verdict: Verdict::Deny,
            holds: Value::Null,
            lacks: &[],
            finding: None,
        },
        // request.rs:957-1001: a registration certificate that is no compact JWS refuses the
        // request before the PDP is asked.
        Row {
            name: "an unreadable registration certificate",
            question: x509_hash(&uri_context(
                r#","verifier_info":[{"format":"registration_cert","data":"not.a jws"}]"#,
            )),
            mode: RegistrationPolicyMode::Notify,
            script: trusted(json!({})),
            asked: Value::Null,
            verdict: Verdict::Deny,
            holds: Value::Null,
            lacks: &[],
            finding: None,
        },
        // registration.rs:73-77: `off` compares nothing.
        Row {
            name: "off: an unregistered Verifier",
            question: x509_hash(&uri_context("")),
            mode: RegistrationPolicyMode::Off,
            script: trusted(json!({})),
            asked: json!({"evaluate": {"subject": format!("x509_hash:{LEAF}")}}),
            verdict: Verdict::Permit,
            holds: Value::Null,
            lacks: &["facts"],
            finding: None,
        },
        // registration.rs:79-96: without a certificate the finding is `unregistered`; `notify`
        // records it and the flow proceeds.
        Row {
            name: "notify: an unregistered Verifier",
            question: x509_hash(&uri_context("")),
            mode: RegistrationPolicyMode::Notify,
            script: trusted(json!({})),
            asked: json!({"evaluate": {"subject": format!("x509_hash:{LEAF}")}}),
            verdict: Verdict::Permit,
            holds: json!({"facts": {"registration": {"code": "unregistered"}}}),
            lacks: &[],
            finding: Some(json!({"code": "unregistered"})),
        },
        // registration.rs:61-73, :93-95, :131-143: a tenant's `off` cannot loosen `enforce`; the
        // certificate rides as `wrprc` (trust.rs:639-644), and the PDP's over-request report is
        // the finding, which refuses.
        Row {
            name: "enforce: an over-requesting Verifier",
            question: x509_hash(&uri_context(&format!(
                r#","verifier_info":[{{"format":"registration_cert","data":"{WRPRC}"}}]"#
            ))),
            mode: RegistrationPolicyMode::Enforce,
            script: trusted(json!({
                "registration_policy": "off",
                "trust_metadata": {"wrprc": {"entitlements": []}},
                "reason": {"over_request_warnings": {"over_requested": ["birth_date"]}},
            })),
            asked: json!({"evaluate": {"context": {"wrprc": WRPRC}}}),
            verdict: Verdict::Deny,
            holds: Value::Null,
            lacks: &[],
            finding: Some(json!({
                "code": "over_request",
                "over_request": {"over_requested": ["birth_date"]},
            })),
        },
    ]
}

#[tokio::test]
async fn each_question_reaches_the_port_in_mains_shape_and_each_answer_decides() {
    for row in rows() {
        let pdp = Scripted {
            script: Mutex::new(Some(row.script)),
            seen: Mutex::new(Vec::new()),
        };
        let answered = TrustMap::new(&pdp, row.mode).answer(&row.question).await;
        let seen = pdp.seen.into_inner().expect("the record");
        match &row.asked {
            Value::Null => assert_eq!(seen, Vec::<Value>::new(), "{}: no request", row.name),
            asked => {
                let [request] = seen.as_slice() else {
                    panic!("{}: one request, got {seen:?}", row.name)
                };
                assert!(
                    holds(request, asked),
                    "{}: {request} holds {asked}",
                    row.name
                );
            }
        }
        assert_eq!(answered.decision().verdict, row.verdict, "{}", row.name);
        let context = decided(&answered);
        if !row.holds.is_null() {
            assert!(
                holds(&context, &row.holds),
                "{}: {context} holds {}",
                row.name,
                row.holds
            );
        }
        for member in row.lacks {
            assert!(
                context.get(member).is_none(),
                "{}: {context} lacks {member}",
                row.name
            );
        }
        let stated = finding(&answered);
        match (&stated, &row.finding) {
            (Some(stated), Some(expected)) => {
                assert!(
                    holds(stated, expected),
                    "{}: {stated} holds {expected}",
                    row.name
                );
            }
            (None, None) => {}
            _ => panic!(
                "{}: the finding {stated:?}, expected {:?}",
                row.name, row.finding
            ),
        }
        // The core reads a Permit's context as its vocabulary: `name` a label, `facts` an object.
        if row.verdict == Verdict::Permit {
            assert!(
                siros_openid4vp::authenticate::Vocabulary::read(answered.decision()).is_ok(),
                "{}: the core's vocabulary reads {context}",
                row.name
            );
        }
    }
}
