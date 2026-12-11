//! The package's TypeScript declarations (`src/engine.d.ts`) against the serde shapes that cross
//! the JS boundary. The oracle is serde_json over engine-ports' types and the adapter's fetch
//! types:
//! - an interface declares exactly the members a filled value serializes;
//! - each member's declared type admits the member's value: its primitive, its array, its
//!   literal, its interface or its union;
//! - a member typed `T | null` reads when it is `null`, and an `Integer` member refuses a
//!   fraction;
//! - a member is optional exactly when serde reads the value without it;
//! - a string-literal member holds the literal the value serializes;
//! - a string-literal union holds exactly the enum's serialized variants;
//! - the config's and the host's members are the callbacks the engine reads.

#![cfg(not(target_arch = "wasm32"))]

use engine_adapter_wasm::ports::{JsHttpRequest, JsHttpResponse};
use engine_ports::*;
use serde::de::DeserializeOwned;
use serde::Serialize;
use serde_json::{json, Value};

const DECLARATIONS: &str = include_str!("../src/engine.d.ts");
const ENGINE: &str = include_str!("../src/lib.rs");
const POLICY: &str = include_str!("../src/policy.rs");

/// Sorted names, each once.
fn names(items: impl IntoIterator<Item = String>) -> Vec<String> {
    let mut names: Vec<String> = items.into_iter().collect();
    names.sort_unstable();
    names.dedup();
    names
}

/// The declarations without their comments, in one line.
fn code() -> String {
    let mut out = String::new();
    let mut rest = DECLARATIONS;
    while let Some(start) = rest.find("/*") {
        out.push_str(&rest[..start]);
        let end = rest[start..].find("*/").expect("a closed comment");
        rest = &rest[start + end + 2..];
    }
    out.push_str(rest);
    out.lines()
        .map(|line| line.split("//").next().unwrap_or_default())
        .collect::<Vec<_>>()
        .join(" ")
}

/// The members of `export interface name`: each name, whether it is optional, and its type.
fn interface(name: &str) -> Vec<(String, bool, String)> {
    let code = code();
    let head = format!("export interface {name} {{");
    let start = code
        .find(&head)
        .unwrap_or_else(|| panic!("no interface {name}"))
        + head.len();
    let body = &code[start..start + code[start..].find('}').expect("a closed interface")];
    body.split(';')
        .map(str::trim)
        .filter(|member| !member.is_empty())
        .map(|member| {
            let end = member
                .find(|c: char| !(c.is_alphanumeric() || c == '_'))
                .expect("a member's name");
            let name = member[..end].to_owned();
            let rest = &member[end..];
            let optional = rest.starts_with('?');
            let kind = rest
                .trim_start_matches('?')
                .trim_start_matches(':')
                .trim()
                .to_owned();
            (name, optional, kind)
        })
        .collect()
}

/// The string literals of `export type name`.
fn literals(name: &str) -> Vec<String> {
    let code = code();
    let head = format!("export type {name} =");
    let start = code.find(&head).unwrap_or_else(|| panic!("no type {name}")) + head.len();
    let body = &code[start..start + code[start..].find(';').expect("a closed type")];
    names(
        body.split('|')
            .map(str::trim)
            .filter_map(|item| {
                item.strip_prefix('"')
                    .and_then(|item| item.strip_suffix('"'))
            })
            .map(str::to_owned),
    )
}

/// The alternatives of the type `kind` at its top level: `A | B[] | { a: C }` has three.
fn alternatives(kind: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let (mut depth, mut start) = (0_i32, 0);
    for (at, c) in kind.char_indices() {
        match c {
            '{' | '(' | '<' | '[' => depth += 1,
            '}' | ')' | '>' | ']' => depth -= 1,
            '|' if depth == 0 => {
                parts.push(kind[start..at].trim());
                start = at + 1;
            }
            _ => {}
        }
    }
    parts.push(kind[start..].trim());
    parts.into_iter().filter(|part| !part.is_empty()).collect()
}

/// Whether the declared type `kind` admits `value`.
fn admits(kind: &str, value: &Value) -> bool {
    let options = alternatives(kind);
    if options.len() > 1 {
        return options.iter().any(|option| admits(option, value));
    }
    let kind = kind.trim();
    if let Some(element) = kind.strip_suffix("[]") {
        return value
            .as_array()
            .is_some_and(|items| items.iter().all(|item| admits(element, item)));
    }
    if let Some(literal) = kind.strip_prefix('"').and_then(|k| k.strip_suffix('"')) {
        return *value == json!(literal);
    }
    if let Some(members) = kind.strip_prefix('{').and_then(|k| k.strip_suffix('}')) {
        let object = value.as_object();
        return object.is_some_and(|object| {
            members
                .split(';')
                .map(str::trim)
                .filter(|m| !m.is_empty())
                .all(|member| {
                    let (name, member_kind) = member.split_once(':').expect("a member");
                    let name = name.trim().trim_end_matches('?');
                    object
                        .get(name)
                        .is_none_or(|member_value| admits(member_kind, member_value))
                })
        });
    }
    match kind {
        "string" => value.is_string(),
        "number" => value.is_number(),
        "Integer" => value.is_u64() || value.is_i64(),
        "boolean" => value.is_boolean(),
        "true" => *value == json!(true),
        "null" => value.is_null(),
        "JsonValue" | "unknown" => true,
        named if code().contains(&format!("export interface {named} ")) => {
            value.as_object().is_some_and(|object| {
                interface(named).iter().all(|(member, _, member_kind)| {
                    object
                        .get(member)
                        .is_none_or(|member_value| admits(member_kind, member_value))
                })
            })
        }
        named => {
            let head = format!("export type {named} =");
            let code = code();
            let start = code
                .find(&head)
                .unwrap_or_else(|| panic!("no declaration of {named}"))
                + head.len();
            let body = &code[start..start + code[start..].find(';').expect("a closed type")];
            admits(body, value)
        }
    }
}

/// Checks the interface `name` against `filled`, a value of `T` whose every optional member is
/// present.
fn check<T: Serialize + DeserializeOwned>(name: &str, filled: &T) {
    let value = serde_json::to_value(filled).expect("serializes");
    check_json::<T>(name, &value);
}

/// Checks the interface `name` against the JSON `value` of a filled `T`.
fn check_json<T: DeserializeOwned>(name: &str, value: &Value) {
    let object = value
        .as_object()
        .unwrap_or_else(|| panic!("{name}: an object"));
    let members = interface(name);
    let declared = names(members.iter().map(|(member, ..)| member.clone()));
    let serialized = names(object.keys().cloned());
    assert_eq!(declared, serialized, "{name}: the members");
    for (member, optional, kind) in &members {
        let mut without = object.clone();
        without.remove(member);
        let reads = serde_json::from_value::<T>(Value::Object(without)).is_ok();
        assert_eq!(
            reads, *optional,
            "{name}.{member}: optional in the declarations {optional}, read without it {reads}"
        );
        if let Some(literal) = kind.strip_prefix('"').and_then(|k| k.strip_suffix('"')) {
            assert_eq!(object[member], json!(literal), "{name}.{member}");
        }
        assert!(
            admits(kind, &object[member]),
            "{name}.{member}: the declared {kind} does not admit {}",
            object[member]
        );
        let options = alternatives(kind);
        if options.contains(&"null") {
            let mut nulled = object.clone();
            nulled.insert(member.clone(), Value::Null);
            assert!(
                serde_json::from_value::<T>(Value::Object(nulled)).is_ok(),
                "{name}.{member}: declared {kind}, and serde refuses null"
            );
        }
        if options == ["Integer"] {
            let mut fraction = object.clone();
            fraction.insert(member.clone(), json!(0.5));
            assert!(
                serde_json::from_value::<T>(Value::Object(fraction)).is_err(),
                "{name}.{member}: declared Integer, and serde reads a fraction"
            );
        }
    }
}

/// The JSON of `value`.
fn json_of(value: &impl Serialize) -> Value {
    serde_json::to_value(value).expect("JSON")
}

/// Checks the union of interfaces `name` against `values`, one serialized value of each variant
/// of its enum: the union admits each, and holds as many interfaces as the enum has variants.
fn check_object_union(name: &str, values: &[Value]) {
    let head = format!("export type {name} =");
    let code = code();
    let start = code.find(&head).unwrap_or_else(|| panic!("no type {name}")) + head.len();
    let body = &code[start..start + code[start..].find(';').expect("a closed type")];
    assert_eq!(
        alternatives(body).len(),
        values.len(),
        "{name}: the variants"
    );
    for value in values {
        assert!(admits(name, value), "{name} does not admit {value}");
    }
}

/// Checks the union `name` against the serialized `variants` of its enum.
fn check_union(name: &str, variants: &[Value]) {
    let serialized = names(variants.iter().map(|v| {
        v.as_str()
            .unwrap_or_else(|| panic!("{name}: {v}"))
            .to_owned()
    }));
    assert_eq!(literals(name), serialized, "{name}: the literals");
}

/// The serialized unit variants of an enum, its match exhaustive: a new variant fails to compile.
macro_rules! variants {
    ($ty:ident: $($variant:ident),+ $(,)?) => {{
        #[allow(dead_code)]
        fn exhaustive(value: $ty) {
            match value {
                $($ty::$variant => {}),+
            }
        }
        [$(serde_json::to_value($ty::$variant).expect("serializes")),+]
    }};
}

fn verifier() -> VerifierInfo {
    VerifierInfo {
        name: "Verifier".to_owned(),
        client_id: "x509_san_dns:v.example".to_owned(),
        client_id_scheme: ClientIdScheme::X509SanDns,
        domain: "v.example".to_owned(),
        logo_uri: "https://v.example/logo.png".to_owned(),
        trusted: true,
        framework: "etsi".to_owned(),
        reason: "listed".to_owned(),
        trust_context: Some(json!({"display_name": "V"})),
        registration: Some(finding()),
    }
}

fn finding() -> RegistrationFinding {
    RegistrationFinding {
        code: RegistrationFindingCode::OverRequest,
        over_request: Some(json!(["birthdate"])),
        intended_use: Some(json!("age")),
    }
}

fn selection() -> VpSelection {
    VpSelection {
        credential_query_id: "pid".to_owned(),
        credential_id: "c1".to_owned(),
        disclosed_claims: vec!["given_name".to_owned()],
    }
}

/// Catches a declaration that names a member the wire lacks, lacks one it carries, or marks a
/// member optional that serde requires, or the reverse.
#[test]
fn each_interface_declares_the_members_serde_writes_and_reads() {
    let text = || "t".to_owned();
    check(
        "SignParams",
        &SignParams {
            flow_id: text(),
            purpose: SignPurpose::KeyProof,
            to_sign: vec![1],
            credential_configuration_id: Some(text()),
            key_id: Some(text()),
            algorithm: "ES256".to_owned(),
        },
    );
    check("SignResult", &SignResult { signature: vec![1] });
    check(
        "SigningKeyParams",
        &SigningKeyParams {
            flow_id: text(),
            credential_configuration_id: Some(text()),
            key_id: Some(text()),
            fresh: true,
            algorithm: "ES256".to_owned(),
        },
    );
    check(
        "SigningKeyResult",
        &SigningKeyResult {
            jwk: json!({"kty": "EC"}),
        },
    );
    check(
        "ResponseEncryptionKeyParams",
        &ResponseEncryptionKeyParams {
            flow_id: text(),
            credential_configuration_id: text(),
            alg: "ECDH-ES".to_owned(),
            enc: "A128GCM".to_owned(),
            required: true,
        },
    );
    check(
        "ResponseEncryptionKeyResult",
        &ResponseEncryptionKeyResult {
            public_jwk: json!({"kty": "EC"}),
        },
    );
    check(
        "DecryptCredentialResponseParams",
        &DecryptCredentialResponseParams {
            flow_id: text(),
            credential_configuration_id: text(),
            deferred: true,
            jwe: text(),
        },
    );
    check(
        "DecryptCredentialResponseResult",
        &DecryptCredentialResponseResult {
            response: json!({"credentials": []}),
        },
    );
    check("RegistrationFinding", &finding());
    check("VerifierInfo", &verifier());
    check("VpSelection", &selection());
    check(
        "MatchParams",
        &MatchParams {
            flow_id: text(),
            dcql_query: Some(json!({"credentials": []})),
            scope: text(),
            verifier: verifier(),
            transaction_data: vec![text()],
            client_metadata: Some(json!({})),
        },
    );
    check(
        "MatchResult",
        &MatchResult {
            selections: vec![selection()],
        },
    );
    check(
        "ConsentParams",
        &ConsentParams {
            flow_id: text(),
            purpose: text(),
            requested_claims: vec![text()],
            transaction_data: vec![text()],
        },
    );
    check("ConsentResult", &ConsentResult { consented: true });
    let verified = VpVerifiedRequest {
        client_id: text(),
        client_id_scheme: text(),
        response_mode: text(),
        response_uri: text(),
        signed: true,
        signature_verification: "verified".to_owned(),
        request_jwt: Some(text()),
    };
    check("VpVerifiedRequest", &verified);
    let encryption = VpResponseEncryption {
        jwk: json!({"kty": "EC"}),
        alg: "ECDH-ES".to_owned(),
        enc: "A128GCM".to_owned(),
    };
    check("VpResponseEncryption", &encryption);
    check(
        "VpParams",
        &VpParams {
            flow_id: text(),
            audience: text(),
            nonce: text(),
            selections: vec![selection()],
            response_uri: text(),
            verifier_jwk_thumbprint: text(),
            verifier_session_id: text(),
            transaction_data: vec![text()],
            dcql_query: Some(json!({})),
            origin: text(),
            verified_request: Some(verified),
            response_encryption: Some(encryption),
        },
    );
    check("SignRefusal", &SignRefusal { code: text() });
    check(
        "VpResult",
        &VpResult {
            vp_token: text(),
            refusal: Some(SignRefusal { code: text() }),
        },
    );
    check(
        "DpopProofParams",
        &DpopProofParams {
            flow_id: text(),
            key_id: Some(text()),
            htm: "POST".to_owned(),
            htu: text(),
            access_token: text(),
            nonce: text(),
        },
    );
    check("DpopProofResult", &DpopProofResult { proof: text() });
    check(
        "AttestationParams",
        &AttestationParams {
            flow_id: text(),
            audience: text(),
            client_id: text(),
            challenge: text(),
        },
    );
    check(
        "AttestationResult",
        &AttestationResult {
            wia: text(),
            pop: text(),
        },
    );
    check(
        "EvaluationRequest",
        &EvaluationRequest {
            subject: text(),
            key_material: vec![1],
            mdoc_iacas: vec![text()],
            resource_type: Some(text()),
            context: json!({"query": {}}),
        },
    );
    check(
        "EvaluationResponse",
        &EvaluationResponse {
            trusted: true,
            decision: Some(text()),
            context: Some(json!({})),
        },
    );
    check("WalletParams", &WalletParams { flow_id: text() });
    let wording = Wording {
        locales: vec!["en".to_owned()],
        sources: vec![text()],
    };
    check("Wording", &wording);
    let authority = HeldAuthority {
        kind: "aki".to_owned(),
        values: vec![text()],
    };
    check("HeldAuthority", &authority);
    let document = RegisteredDocument {
        key: "dc+sd-jwt".to_owned(),
        content: text(),
    };
    check("RegisteredDocument", &document);
    let credential = RegisteredCredential {
        id: text(),
        format: "dc+sd-jwt".to_owned(),
        view: "{}".to_owned(),
        documents: vec![document],
        bound: true,
        authorities: vec![authority],
        usable: true,
    };
    check("RegisteredCredential", &credential);
    let measurement = SignalMeasurement {
        kind: text(),
        collected_at: 1,
        reading: SignalReading::Ok(json!(1)),
    };
    check("SignalMeasurement", &measurement);
    let paso = PasoState {
        version: text(),
        signals: vec![measurement],
    };
    check("PasoState", &paso);
    check(
        "WalletResult",
        &WalletResult {
            credentials: vec![credential],
            wording,
            paso: Some(paso),
            issuer_trust_store: Some("[]".to_owned()),
        },
    );
    check("SignalOk", &SignalReading::Ok(json!(1)));
    check("SignalUnavailable", &SignalReading::Unavailable);
    check("SignalDenied", &SignalReading::Denied);
    check(
        "CoreConsentParams",
        &CoreConsentParams {
            flow_id: text(),
            consents: json!({"plans": []}),
        },
    );
    check(
        "CoreConsentResult",
        &CoreConsentResult { ids: vec![text()] },
    );
    check(
        "AuthenticationParams",
        &AuthenticationParams {
            flow_id: text(),
            need: AuthenticationStrength::Strong,
        },
    );
    let knowledge = AuthenticationFactor::Knowledge {
        method: KnowledgeMethod::Pin,
        length: std::num::NonZeroU32::new(6),
    };
    check("KnowledgeFactor", &knowledge);
    check(
        "PossessionFactor",
        &AuthenticationFactor::Possession {
            holder: KeyHolder::Software,
        },
    );
    check(
        "InherenceFactor",
        &AuthenticationFactor::Inherence {
            modality: InherenceModality::Face,
            external_sensor: false,
            isolation: InherenceIsolation::Hardware,
            false_accepts_one_in: std::num::NonZeroU32::new(50_000),
            attack_detection: AttackDetectionReport::Present,
        },
    );
    check(
        "AuthenticationResult",
        &AuthenticationResult {
            completed_at: 1,
            factors: vec![knowledge],
        },
    );
    check_object_union(
        "SignalReading",
        &[
            json_of(&SignalReading::Ok(json!(1))),
            json_of(&SignalReading::Unavailable),
            json_of(&SignalReading::Denied),
        ],
    );
    check_object_union(
        "AuthenticationFactor",
        &[
            json_of(&knowledge),
            json_of(&AuthenticationFactor::Possession {
                holder: KeyHolder::Software,
            }),
            json_of(&AuthenticationFactor::Inherence {
                modality: InherenceModality::Face,
                external_sensor: false,
                isolation: InherenceIsolation::Hardware,
                false_accepts_one_in: std::num::NonZeroU32::new(50_000),
                attack_detection: AttackDetectionReport::Present,
            }),
        ],
    );
    check_object_union(
        "Recipient",
        &[
            json_of(&Recipient::DcApi),
            json_of(&Recipient::Verifier { host: text() }),
            json_of(&Recipient::Unverified { host: text() }),
        ],
    );
    check(
        "Declined",
        &engine_adapter_wasm::ports::Declined { declined: true },
    );
    check(
        "Resolution",
        &engine_adapter_wasm::ports::Resolution {
            metadata: json!({"id": "did:web:v.example"}),
        },
    );
    check(
        "FlowAsk",
        &engine_adapter_wasm::ports::FlowAsk { flow_id: text() },
    );
    check(
        "AuthorizationAsk",
        &engine_adapter_wasm::ports::AuthorizationAsk {
            flow_id: text(),
            url: "https://as.example/authorize".to_owned(),
        },
    );
    check(
        "StoredCredential",
        &engine_adapter_wasm::register::StoredCredential {
            id: text(),
            format: "dc+sd-jwt".to_owned(),
            data: text(),
            key_id: Some(text()),
            type_metadata: Some("{}".to_owned()),
            extends: vec![text()],
            issuer_display: Some("[]".to_owned()),
            configuration: Some("{}".to_owned()),
            response: Some("{}".to_owned()),
        },
    );
    check("RecipientDcApi", &Recipient::DcApi);
    check("RecipientVerifier", &Recipient::Verifier { host: text() });
    check(
        "RecipientUnverified",
        &Recipient::Unverified { host: text() },
    );
    check(
        "ActParams",
        &ActParams {
            flow_id: text(),
            error: "access_denied".to_owned(),
            recipient: Recipient::DcApi,
        },
    );
    check("ActResult", &ActResult { act: Act::Dismiss });
    check(
        "SeedParams",
        &SeedParams {
            flow_id: text(),
            credential_id: text(),
        },
    );
    check(
        "SeedResult",
        &SeedResult {
            secret_seed: text(),
        },
    );
    check(
        "ProofParams",
        &ProofParams {
            flow_id: text(),
            credential_id: text(),
            job: text(),
        },
    );
    check("ProofResult", &ProofResult { answer: text() });
    let available = AvailableCredential {
        id: text(),
        display: Some(json!({"name": "t"})),
        format: text(),
        vct: text(),
    };
    check("AvailableCredential", &available);
    check(
        "CredentialSelectionParams",
        &CredentialSelectionParams {
            flow_id: text(),
            available: vec![available],
        },
    );
    check(
        "CredentialSelectionResult",
        &CredentialSelectionResult {
            credential_configuration_id: Some(text()),
            credential_configuration_ids: vec![text()],
        },
    );
    check(
        "KeyAttestationParams",
        &KeyAttestationParams {
            flow_id: text(),
            credential_configuration_id: text(),
            credential_issuer: text(),
            nonce: Some(text()),
            count: 1,
            algorithm: "ES256".to_owned(),
            key_attestations_required: Some(json!({"key_storage": ["t"]})),
            auxiliary_data: vec![json!({"type": "t"})],
        },
    );
    check(
        "KeyAttestationResult",
        &KeyAttestationResult {
            key_attestation: text(),
        },
    );
    check(
        "HolderCommitmentParams",
        &HolderCommitmentParams {
            flow_id: text(),
            credential_configuration_id: text(),
            holder_commitments: vec!["psc".to_owned()],
            credential_type: text(),
            credential_issuer: text(),
        },
    );
    check(
        "HolderCommitmentResult",
        &HolderCommitmentResult { psc: text() },
    );
    let value = AuxiliaryDataValue {
        entry: json!({"type": "t"}),
        value: json!("v"),
    };
    check("AuxiliaryDataValue", &value);
    check(
        "AuxiliaryDataParams",
        &AuxiliaryDataParams {
            flow_id: text(),
            credential_configuration_id: text(),
            credential_issuer: text(),
            credential_type: text(),
            entries: vec![json!({"type": "t"})],
        },
    );
    check(
        "AuxiliaryDataResult",
        &AuxiliaryDataResult {
            values: vec![value],
        },
    );
    check(
        "ResolveRequest",
        &ResolveRequest {
            uri: text(),
            resource_type: text(),
        },
    );
}

/// Catches a fetch member the page reads under another name than the engine writes, as the
/// documentation once named `maxResponseBytes` where the wire holds `max_response_bytes`.
#[test]
fn the_fetch_request_and_answer_are_declared_as_they_cross() {
    let request = JsHttpRequest {
        method: "GET".to_owned(),
        url: "https://v.example/r".to_owned(),
        headers: vec!["Accept".to_owned(), "application/json".to_owned()],
        body: vec![1],
        purpose: FetchPurpose::RequestObject,
        max_response_bytes: 1,
        redirects: "none".to_owned(),
        allow_plaintext: false,
        timeout_ms: 1,
    };
    let value = serde_json::to_value(&request).expect("serializes");
    let declared = names(interface("EngineHttpRequest").into_iter().map(
        |(member, optional, _)| {
            assert!(
                !optional,
                "EngineHttpRequest.{member}: the engine writes each"
            );
            member
        },
    ));
    let written = names(value.as_object().expect("an object").keys().cloned());
    assert_eq!(declared, written, "EngineHttpRequest");
    check_json::<JsHttpResponse>(
        "EngineHttpResponse",
        &json!({"status": 200, "headers": ["Content-Type", "text/plain"], "body": [1]}),
    );
}

/// Catches a union that lists a variant the engine never writes or omits one it writes.
#[test]
fn each_union_holds_the_enums_variants() {
    check_union(
        "FetchPurpose",
        &variants!(FetchPurpose: IssuerMetadata, AsMetadata, Offer, Nonce, Token, Credential,
            Deferred, Notification, RequestObject, ClientMetadata, DirectPost, Jwks, Logo, Pdp,
            AsJwks),
    );
    check_union(
        "SignPurpose",
        &variants!(SignPurpose: KeyProof, ClientAssertion, DpopProof, SdJwtKeyBinding,
            MdocDeviceAuthentication, ZkpStatement),
    );
    check_union(
        "RegistrationFindingCode",
        &variants!(RegistrationFindingCode: Unregistered, OverRequest, NotEvaluated,
            IntendedUseMismatch),
    );
    check_union(
        "AuthenticationStrength",
        &variants!(AuthenticationStrength: Presence, Strong),
    );
    check_union(
        "KnowledgeMethod",
        &variants!(KnowledgeMethod: Pin, Passphrase, Pattern, Unknown),
    );
    check_union(
        "KeyHolder",
        &variants!(KeyHolder: RemoteWscd, LocalExternalWscd, LocalInternalWscd,
            LocalNativeWscd, Software),
    );
    check_union(
        "InherenceModality",
        &variants!(InherenceModality: Fingerprint, Face, Iris, Unknown),
    );
    check_union(
        "InherenceIsolation",
        &variants!(InherenceIsolation: Hardware, None, Unreported),
    );
    check_union(
        "AttackDetectionReport",
        &variants!(AttackDetectionReport: Present, Absent, Unreported),
    );
    check_union("Act", &variants!(Act: Return, Dismiss));
    // ClientIdScheme's `Unknown` carries its prefix: `{ "Unknown": "..." }`.
    let schemes: Vec<Value> = [
        ClientIdScheme::X509SanDns,
        ClientIdScheme::X509SanUri,
        ClientIdScheme::X509Hash,
        ClientIdScheme::DecentralizedIdentifier,
        ClientIdScheme::VerifierAttestation,
        ClientIdScheme::RedirectUri,
    ]
    .into_iter()
    .map(|scheme| {
        match &scheme {
            ClientIdScheme::X509SanDns
            | ClientIdScheme::X509SanUri
            | ClientIdScheme::X509Hash
            | ClientIdScheme::DecentralizedIdentifier
            | ClientIdScheme::VerifierAttestation
            | ClientIdScheme::RedirectUri
            | ClientIdScheme::Unknown(_) => {}
        }
        serde_json::to_value(scheme).expect("serializes")
    })
    .collect();
    check_union("ClientIdScheme", &schemes);
    assert_eq!(
        serde_json::to_value(ClientIdScheme::Unknown("p".to_owned())).expect("serializes"),
        json!({"Unknown": "p"}),
        "ClientIdScheme: the declared `{{ Unknown: string }}`"
    );
}

/// The member names the engine reads from `object` in lib.rs: `required(&object, "x")`,
/// `optional(&object, "x")`, `text(&object, "x")`, `present(&object, "x")` and
/// `member(&object, "x")`.
fn read_from(object: &str) -> Vec<String> {
    let mut read = Vec::new();
    for call in ["required(", "optional(", "text(", "present(", "member("] {
        for found in ENGINE.split(call).skip(1) {
            let found = found.trim_start_matches('&');
            if let Some(rest) = found
                .strip_prefix(object)
                .and_then(|r| r.strip_prefix(", \""))
            {
                read.push(rest.split('"').next().expect("a name").to_owned());
            }
        }
    }
    names(read)
}

/// Catches a declared callback the engine never reads, or one it reads that the declarations
/// lack. `progress`, which the engine reads and calls on no flow, is left out of them.
#[test]
fn the_config_and_the_host_declare_the_callbacks_the_engine_reads() {
    let declared = |name: &str| names(interface(name).into_iter().map(|(member, ..)| member));
    let mut host = read_from("host");
    let read = host.len();
    host.retain(|name| name != "progress");
    assert_eq!(host.len() + 1, read, "the engine reads progress");
    assert_eq!(declared("WalletHost"), host, "WalletHost");
    assert_eq!(
        declared("WasmEngineConfig"),
        read_from("config"),
        "WasmEngineConfig"
    );
    assert_eq!(declared("TrustPdp"), read_from("pdp"), "TrustPdp");
    assert_eq!(declared("FlowStash"), read_from("kv"), "FlowStash");
    // The policy's members are the fields of policy.rs's `Configured`, in camelCase, and the
    // engine reads each declared value.
    let start = POLICY.find("struct Configured {").expect("Configured");
    let body = &POLICY[start..start + POLICY[start..].find('}').expect("a closed struct")];
    let camel = |field: &str| {
        let mut parts = field.split('_');
        let first = parts.next().unwrap_or_default().to_owned();
        parts.fold(first, |mut name, part| {
            let mut chars = part.chars();
            if let Some(head) = chars.next() {
                name.extend(head.to_uppercase());
                name.push_str(chars.as_str());
            }
            name
        })
    };
    let fields = names(
        body.lines()
            .filter_map(|line| line.trim().split_once(": Option<"))
            .map(|(field, _)| camel(field)),
    );
    let members = interface("EnginePolicy");
    assert_eq!(
        names(members.iter().map(|(member, ..)| member.clone())),
        fields,
        "EnginePolicy"
    );
    for (member, optional, kind) in members {
        assert!(
            optional,
            "EnginePolicy.{member}: an absent member keeps its default"
        );
        let values: Vec<Value> = if kind == "boolean" {
            vec![json!(true), json!(false)]
        } else {
            kind.split('|')
                .map(|literal| json!(literal.trim().trim_matches('"')))
                .collect()
        };
        for value in values {
            let policy = json!({ member.clone(): value });
            assert!(
                engine_adapter_wasm::policy::Policy::parse(&policy).is_ok(),
                "EnginePolicy.{member}: the engine refuses {value}"
            );
        }
    }
}
