//! The browser's TypeScript compiler checks fully populated Serde values.
//! Dropping a member or replacing it with null probes the Rust reader.

#![cfg(not(target_arch = "wasm32"))]

#[path = "support/policies.rs"]
mod policies;

use engine_adapter_wasm::ports::ReviewChoice;
use engine_adapter_wasm::ports::{
    AuthorizationAsk, Declined, FlowAsk, JsHttpRequest, JsHttpResponse, Resolution,
};
use engine_adapter_wasm::register::StoredCredential;
use engine_ports::*;
use serde::de::DeserializeOwned;
use serde::Serialize;
use serde_json::{json, Value};
use std::process::{Command, Stdio};

#[derive(Serialize)]
struct Record {
    name: &'static str,
    value: Value,
    optional: Vec<String>,
    nullable: Vec<String>,
}

impl Record {
    fn read<T: DeserializeOwned>(name: &'static str, value: Value) -> Self {
        let reads = |input| serde_json::from_value::<T>(input).is_ok();
        assert!(reads(value.clone()), "{name} cannot read its wire sample");
        let mut optional = Vec::new();
        let mut nullable = Vec::new();
        for (field, sample) in value.as_object().expect("a record") {
            let mut probe = value.clone();
            probe.as_object_mut().unwrap().remove(field);
            if reads(probe.clone()) {
                optional.push(field.clone());
            }
            probe[field] = Value::Null;
            if reads(probe.clone()) {
                nullable.push(field.clone());
            }
            // TypeScript uses number for wire integers. Only the Rust
            // reader can detect a fractional count or timestamp.
            if sample.is_number() {
                probe[field] = json!(0.5);
                assert!(!reads(probe), "{name}.{field} accepted a fraction");
            }
        }
        Self {
            name,
            value,
            optional,
            nullable,
        }
    }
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

fn wire_records() -> Vec<Record> {
    let mut records = Vec::new();
    fn record<T: Serialize + DeserializeOwned>(name: &'static str, value: &T) -> Record {
        Record::read::<T>(name, serde_json::to_value(value).unwrap())
    }
    macro_rules! sample {
        ($type:ident { $($fields:tt)* } $(,)?) => {
            sample!(stringify!($type), &$type { $($fields)* })
        };
        ($name:expr, $value:expr $(,)?) => {
            records.push(record($name, $value))
        };
    }
    let text = || "t".to_owned();
    sample!(SignParams {
        flow_id: text(),
        purpose: SignPurpose::KeyProof,
        to_sign: vec![1],
        credential_configuration_id: Some(text()),
        key_id: Some(text()),
        algorithm: "ES256".to_owned(),
    });
    sample!(SignResult { signature: vec![1] });
    sample!(SigningKeyParams {
        flow_id: text(),
        credential_configuration_id: Some(text()),
        key_id: Some(text()),
        fresh: true,
        algorithm: "ES256".to_owned(),
    });
    sample!(SigningKeyResult {
        jwk: json!({"kty": "EC"}),
    });
    sample!(ResponseEncryptionKeyParams {
        flow_id: text(),
        credential_configuration_id: text(),
        alg: "ECDH-ES".to_owned(),
        enc: "A128GCM".to_owned(),
        required: true,
    });
    sample!(ResponseEncryptionKeyResult {
        public_jwk: json!({"kty": "EC"}),
    });
    sample!(DecryptCredentialResponseParams {
        flow_id: text(),
        credential_configuration_id: text(),
        deferred: true,
        jwe: text(),
    });
    sample!(DecryptCredentialResponseResult {
        response: json!({"credentials": []}),
    });
    sample!("RegistrationFinding", &finding());
    sample!("VerifierInfo", &verifier());
    sample!("VpSelection", &selection());
    sample!(MatchParams {
        flow_id: text(),
        dcql_query: Some(json!({"credentials": []})),
        scope: text(),
        verifier: verifier(),
        transaction_data: vec![text()],
        client_metadata: Some(json!({})),
    });
    sample!(MatchResult {
        selections: vec![selection()],
    });
    sample!(ConsentParams {
        verifier: verifier(),
        flow_id: text(),
        purpose: text(),
        requested_claims: vec![text()],
        transaction_data: vec![text()],
    });
    sample!(ConsentResult { consented: true });
    let verified = VpVerifiedRequest {
        client_id: text(),
        client_id_scheme: text(),
        response_mode: text(),
        response_uri: text(),
        signed: true,
        signature_verification: "verified".to_owned(),
        request_jwt: Some(text()),
    };
    sample!("VpVerifiedRequest", &verified);
    let encryption = VpResponseEncryption {
        jwk: json!({"kty": "EC"}),
        alg: "ECDH-ES".to_owned(),
        enc: "A128GCM".to_owned(),
    };
    sample!("VpResponseEncryption", &encryption);
    sample!(VpParams {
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
    });
    sample!(SignRefusal { code: text() });
    sample!(VpResult {
        vp_token: text(),
        refusal: Some(SignRefusal { code: text() }),
    });
    sample!(DpopProofParams {
        algorithms: vec!["ES384".to_owned()],
        flow_id: text(),
        key_id: Some(text()),
        htm: "POST".to_owned(),
        htu: text(),
        access_token: text(),
        nonce: text(),
    });
    sample!(DpopProofResult { proof: text() });
    sample!(AttestationParams {
        algorithms: vec!["ES384".to_owned()],
        flow_id: text(),
        audience: text(),
        client_id: text(),
        challenge: text(),
    });
    sample!(AttestationResult {
        wia: text(),
        pop: text(),
    });
    sample!(EvaluationRequest {
        subject: text(),
        evidence: EvaluationEvidence::Kid(text()),
        resource_type: Some(text()),
        context: json!({"query": {}}),
    });
    sample!(EvaluationResponse {
        trusted: true,
        decision: Some(text()),
        context: Some(json!({})),
    });
    sample!(WalletParams { flow_id: text() });
    let wording = Wording {
        locales: vec!["en".to_owned()],
        sources: vec![text()],
    };
    sample!("Wording", &wording);
    let authority = HeldAuthority {
        kind: "aki".to_owned(),
        values: vec![text()],
    };
    sample!("HeldAuthority", &authority);
    let document = RegisteredDocument {
        key: "dc+sd-jwt".to_owned(),
        content: text(),
    };
    sample!("RegisteredDocument", &document);
    let credential = RegisteredCredential {
        id: text(),
        format: "dc+sd-jwt".to_owned(),
        view: "{}".to_owned(),
        documents: vec![document],
        bound: true,
        authorities: vec![authority],
        usable: true,
    };
    sample!("RegisteredCredential", &credential);
    let measurement = SignalMeasurement {
        kind: text(),
        collected_at: 1,
        reading: SignalReading::Ok(json!("ok")),
    };
    sample!("SignalMeasurement", &measurement);
    let paso = PasoState {
        version: text(),
        signals: vec![measurement],
    };
    sample!("PasoState", &paso);
    sample!(WalletResult {
        credentials: vec![credential],
        wording,
        paso: Some(paso),
        issuer_trust_store: Some("[]".to_owned()),
    });
    sample!("SignalOk", &SignalReading::Ok(json!("ok")));
    sample!("SignalUnavailable", &SignalReading::Unavailable);
    sample!("SignalDenied", &SignalReading::Denied);
    sample!(ReviewChoice {
        plan: 0,
        slots: vec![vec![0]]
    });
    sample!(AuthenticationParams {
        flow_id: text(),
        need: AuthenticationStrength::Strong,
    });
    let knowledge = AuthenticationFactor::Knowledge {
        method: KnowledgeMethod::Pin,
        length: std::num::NonZeroU32::new(6),
    };
    sample!("KnowledgeFactor", &knowledge);
    sample!(
        "PossessionFactor",
        &AuthenticationFactor::Possession {
            holder: KeyHolder::Software,
        },
    );
    sample!(
        "InherenceFactor",
        &AuthenticationFactor::Inherence {
            modality: InherenceModality::Face,
            external_sensor: false,
            isolation: InherenceIsolation::Hardware,
            false_accepts_one_in: std::num::NonZeroU32::new(50_000),
            attack_detection: AttackDetectionReport::Present,
        },
    );
    sample!(AuthenticationResult {
        completed_at: 1,
        factors: vec![knowledge],
    });
    sample!(Declined { declined: true });
    sample!(Resolution {
        metadata: json!({"id": "did:web:v.example"}),
    });
    sample!(FlowAsk { flow_id: text() });
    sample!(AuthorizationAsk {
        flow_id: text(),
        url: "https://as.example/authorize".to_owned(),
    });
    sample!(StoredCredential {
        id: text(),
        format: "dc+sd-jwt".to_owned(),
        data: text(),
        key_id: Some(text()),
        type_metadata: Some("{}".to_owned()),
        extends: vec![text()],
        issuer_display: Some("[]".to_owned()),
        configuration: Some("{}".to_owned()),
        response: Some("{}".to_owned()),
    });
    sample!("RecipientDcApi", &Recipient::DcApi);
    sample!("RecipientVerifier", &Recipient::Verifier { host: text() });
    sample!(
        "RecipientUnverified",
        &Recipient::Unverified { host: text() },
    );
    sample!(ActParams {
        flow_id: text(),
        error: "access_denied".to_owned(),
        recipient: Recipient::DcApi,
    });
    sample!(ActResult { act: Act::Dismiss });
    let available = AvailableCredential {
        id: text(),
        display: Some(json!({"name": "t"})),
        format: text(),
        vct: text(),
        doc_type: Some(text()),
    };
    sample!("AvailableCredential", &available);
    let prompt = TxCodePrompt {
        description: Some(text()),
        length: Some(6),
        input_mode: "numeric".into(),
    };
    sample!("TxCodePrompt", &prompt);
    sample!(CredentialSelectionParams {
        flow_id: text(),
        credential_issuer: text(),
        tx_code: Some(prompt),
        available: vec![available],
    });
    sample!(CredentialSelectionResult {
        credential_configuration_id: Some(text()),
        credential_configuration_ids: vec![text()],
    });
    sample!(KeyAttestationParams {
        flow_id: text(),
        credential_configuration_id: text(),
        credential_issuer: text(),
        nonce: Some(text()),
        count: 1,
        algorithm: "ES256".to_owned(),
        key_attestations_required: Some(json!({"key_storage": ["t"]})),
        auxiliary_data: vec![json!({"type": "t"})],
    });
    sample!(KeyAttestationResult {
        key_attestation: text(),
    });
    sample!(HolderCommitmentParams {
        flow_id: text(),
        credential_configuration_id: text(),
        holder_commitments: vec!["psc".to_owned()],
        credential_type: text(),
        credential_issuer: text(),
    });
    sample!(HolderCommitmentResult { psc: text() });
    let value = AuxiliaryDataValue {
        entry: json!({"type": "t"}),
        value: json!("v"),
    };
    sample!("AuxiliaryDataValue", &value);
    sample!(AuxiliaryDataParams {
        flow_id: text(),
        credential_configuration_id: text(),
        credential_issuer: text(),
        credential_type: text(),
        entries: vec![json!({"type": "t"})],
    });
    sample!(AuxiliaryDataResult {
        values: vec![value],
    });
    sample!(ResolveRequest {
        uri: text(),
        resource_type: text(),
    });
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
    records.push(Record {
        name: "EngineHttpRequest",
        value: serde_json::to_value(request).unwrap(),
        optional: vec![],
        nullable: vec![],
    });
    records.push(Record::read::<JsHttpResponse>(
        "EngineHttpResponse",
        json!({"status": 200, "headers": ["Content-Type", "text/plain"], "body": [1]}),
    ));
    records
}

fn enum_literals() -> Value {
    // Each unit variant contributes its serialized literal to the TypeScript union.
    macro_rules! literals {
        ($ty:ident: $($variant:ident),+ $(,)?) => {
            [$($ty::$variant),+]
        };
    }
    use ClientIdScheme as Scheme;
    assert_eq!(
        json!(Scheme::Unknown("did".into())),
        json!({"Unknown": "did"})
    );
    json!({
        "FetchPurpose": literals!(FetchPurpose: IssuerMetadata, AsMetadata, Offer, Nonce, Token,
            Credential, Deferred, Notification, RequestObject, ClientMetadata, DirectPost, Jwks, Logo, Pdp,
            AsJwks, StatusList),
        "SignPurpose": literals!(SignPurpose: KeyProof, ClientAssertion, DpopProof, SdJwtKeyBinding,
            MdocDeviceAuthentication, ZkpStatement),
        "RegistrationFindingCode": literals!(RegistrationFindingCode: Unregistered, OverRequest,
            NotEvaluated, IntendedUseMismatch),
        "AuthenticationStrength": literals!(AuthenticationStrength: Presence, Strong),
        "KnowledgeMethod": literals!(KnowledgeMethod: Pin, Passphrase, Pattern, Unknown),
        "KeyHolder": literals!(KeyHolder: RemoteWscd, LocalExternalWscd, LocalInternalWscd,
            LocalNativeWscd, Software),
        "InherenceModality": literals!(InherenceModality: Fingerprint, Face, Iris, Unknown),
        "InherenceIsolation": literals!(InherenceIsolation: Hardware, None, Unreported),
        "AttackDetectionReport": literals!(AttackDetectionReport: Present, Absent, Unreported),
        "Act": literals!(Act: Return, Dismiss),
        "ClientIdScheme": literals!(Scheme: X509SanDns, X509SanUri, X509Hash, DecentralizedIdentifier,
            VerifierAttestation, RedirectUri),
    })
}

#[test]
#[ignore = "CI runs with the TypeScript compiler installed by npm ci in mini-wallet"]
fn typescript_accepts_the_wire_contract() {
    let mut policies = rustc_hash::FxHashMap::default();
    for (name, value, _) in policies::settings() {
        policies.entry(name).or_insert_with(Vec::new).push(value);
    }
    let samples =
        json!({"records": wire_records(), "unions": enum_literals(), "policies": policies});
    let mut node = Command::new("node")
        .arg("tests/typings.mjs")
        .stdin(Stdio::piped())
        .spawn()
        .expect("Node.js");
    serde_json::to_writer(node.stdin.take().unwrap(), &samples).unwrap();
    assert!(node.wait().unwrap().success());
}
