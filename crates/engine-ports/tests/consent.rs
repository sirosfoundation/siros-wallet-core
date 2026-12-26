//! The presentation consent policy's wire shapes (#525), as the Go
//! stack defines them: the `presentation.dcql_consent_check` mode
//! (`config.DCQLConsentCheckMode.Effective()`, branch
//! `feat/consent-component` of `go-wallet-backend`), the credential
//! selection ask's `AvailableCredential` (the engine's
//! `messages.go` tags), and the default ask an older host inherits.

use engine_ports::{
    AvailableCredential, ConsentCheckMode, ConsentParams, ConsentResult, CredentialSelectionParams,
    Host, HostError, MatchParams, MatchResult, RegistrationFinding, RegistrationFindingCode,
    RegistrationPolicyMode, SignParams, SignResult,
};
use serde_json::json;

/// The mode names, as the Go config parses them: `off`, `warn`,
/// `enforce` — and the default: the empty configured value is warn
/// (`Effective()`), so a deployment that configured nothing gets the
/// check that records and proceeds, never the one that skips. Any other
/// name is refused, as the Go engine refuses it at startup.
#[test]
fn the_mode_names_parse_with_warn_as_the_default() {
    assert_eq!(
        ConsentCheckMode::parse("warn"),
        Some(ConsentCheckMode::Warn)
    );
    assert_eq!(
        ConsentCheckMode::parse("enforce"),
        Some(ConsentCheckMode::Enforce)
    );
    assert_eq!(ConsentCheckMode::parse("off"), Some(ConsentCheckMode::Off));
    assert_eq!(
        ConsentCheckMode::parse(""),
        Some(ConsentCheckMode::Warn),
        "the empty configured value is the default, warn"
    );
    assert_eq!(ConsentCheckMode::parse("enforced"), None, "a misspelt mode");
}

/// The registration policy's mode names (issue #194): `off`, `notify`,
/// `enforce` — and the default: the empty or unrecognised configured
/// value is notify, never off, so a typo cannot silently disable the
/// policy.
#[test]
fn the_registration_policy_mode_names_parse_with_notify_as_the_default() {
    assert_eq!(
        RegistrationPolicyMode::parse("notify"),
        RegistrationPolicyMode::Notify
    );
    assert_eq!(
        RegistrationPolicyMode::parse("enforce"),
        RegistrationPolicyMode::Enforce
    );
    assert_eq!(
        RegistrationPolicyMode::parse("off"),
        RegistrationPolicyMode::Off
    );
    assert_eq!(
        RegistrationPolicyMode::parse(""),
        RegistrationPolicyMode::Notify,
        "the empty configured value is the default, notify"
    );
    assert_eq!(
        RegistrationPolicyMode::parse("banana"),
        RegistrationPolicyMode::Notify,
        "an unrecognised value is notify, never off"
    );
    assert_eq!(
        RegistrationPolicyMode::default(),
        RegistrationPolicyMode::Notify
    );
}

/// The typed registration finding's wire shape (issue #194): the code
/// by its snake_case name, the over-request report verbatim and absent
/// when there is none — and the verifier info omits the member
/// entirely without a finding, so the wire an old host sees is
/// unchanged.
#[test]
fn the_registration_finding_carries_its_code_and_report() {
    let over = RegistrationFinding {
        code: RegistrationFindingCode::OverRequest,
        over_request: Some(json!({
            "over_requested": ["family_name"],
            "allowed": ["given_name"],
            "requested": ["given_name", "family_name"],
        })),
        intended_use: None,
    };
    assert_eq!(
        serde_json::to_value(&over).expect("the finding serializes"),
        json!({
            "code": "over_request",
            "over_request": {
                "over_requested": ["family_name"],
                "allowed": ["given_name"],
                "requested": ["given_name", "family_name"],
            }
        })
    );
    // The stable wire names of every code.
    assert_eq!(
        RegistrationFindingCode::Unregistered.as_str(),
        "unregistered"
    );
    assert_eq!(
        RegistrationFindingCode::OverRequest.as_str(),
        "over_request"
    );
    assert_eq!(
        RegistrationFindingCode::NotEvaluated.as_str(),
        "not_evaluated"
    );
    assert_eq!(
        RegistrationFindingCode::IntendedUseMismatch.as_str(),
        "intended_use_mismatch"
    );

    // The intended-use finding carries go-trust's report verbatim, and
    // serde's name for the code is the wire name.
    let mismatch = RegistrationFinding {
        code: RegistrationFindingCode::IntendedUseMismatch,
        over_request: None,
        intended_use: Some(json!({"requested": "employment", "wrprc": "age-check"})),
    };
    let wire = serde_json::to_value(&mismatch).expect("the finding serializes");
    assert_eq!(
        wire,
        json!({
            "code": "intended_use_mismatch",
            "intended_use": {"requested": "employment", "wrprc": "age-check"},
        })
    );
    assert_eq!(
        serde_json::from_value::<RegistrationFinding>(wire).expect("the finding parses"),
        mismatch
    );

    // No finding, no member on the verifier info.
    let without = engine_ports::VerifierInfo {
        name: "verifier.example".to_owned(),
        client_id: "x509_san_dns:verifier.example".to_owned(),
        client_id_scheme: engine_ports::ClientIdScheme::X509SanDns,
        domain: "verifier.example".to_owned(),
        logo_uri: String::new(),
        trusted: true,
        framework: String::new(),
        reason: String::new(),
        trust_context: None,
        registration: None,
    };
    let wire: serde_json::Value =
        serde_json::to_value(&without).expect("the verifier info serializes");
    assert!(
        wire.get("registration").is_none(),
        "no finding, no member — the wire an old host sees is unchanged"
    );
}

/// The `AvailableCredential` the `awaiting_selection` progress carries,
/// with the Go engine's field names and its omitempty shapes: `id`,
/// `display` (absent when the configuration carries none), `format`,
/// `vct` (absent when empty).
#[test]
fn an_available_credential_carries_the_go_wire_names() {
    let available = AvailableCredential {
        id: "UniversityDegree".to_owned(),
        display: Some(json!({"name": "University Degree", "locale": "en-US"})),
        format: "dc+sd-jwt".to_owned(),
        vct: "https://vc.example/degree".to_owned(),
        doc_type: None,
    };
    let wire: serde_json::Value =
        serde_json::to_value(&available).expect("an available credential serializes");
    assert_eq!(
        wire,
        json!({
            "id": "UniversityDegree",
            "display": {"name": "University Degree", "locale": "en-US"},
            "format": "dc+sd-jwt",
            "vct": "https://vc.example/degree",
        })
    );

    // The omitempty shapes: no display, no vct — the members are
    // absent, never null (the Go tags).
    let bare = AvailableCredential {
        id: "Mdl".to_owned(),
        display: None,
        format: "mso_mdoc".to_owned(),
        vct: String::new(),
        doc_type: None,
    };
    let wire: serde_json::Value =
        serde_json::to_value(&bare).expect("an available credential serializes");
    assert_eq!(
        wire,
        json!({"id": "Mdl", "format": "mso_mdoc"}),
        "no display and an empty vct are absent, not null"
    );
}

/// The default `request_credential_selection` an older host inherits:
/// a refusal (Cannot), never an answer — a host that cannot ask its
/// user fails closed rather than naming a configuration unasked.
#[tokio::test]
async fn the_default_selection_ask_refuses() {
    /// The older host: the asks that existed before the selection,
    /// and nothing else.
    struct OlderHost;

    #[async_trait::async_trait]
    impl Host for OlderHost {
        async fn request_sign(&self, _params: SignParams) -> Result<SignResult, HostError> {
            Err(HostError::Cannot("no sign".to_owned()))
        }
        async fn request_match(&self, _params: MatchParams) -> Result<MatchResult, HostError> {
            Ok(MatchResult::default())
        }
        async fn request_consent(
            &self,
            _params: ConsentParams,
        ) -> Result<ConsentResult, HostError> {
            Ok(ConsentResult { consented: true })
        }
        async fn request_tx_code(&self, _flow_id: &str) -> Result<String, HostError> {
            Err(HostError::Cannot("no tx code".to_owned()))
        }
        async fn open_authorization(&self, _flow_id: &str, _url: &str) -> Result<(), HostError> {
            Ok(())
        }
        fn progress(&self, _flow_id: &str, _step: &str, _detail: Option<String>) {}
    }

    let answer = OlderHost
        .request_credential_selection(CredentialSelectionParams {
            flow_id: "flow-1".to_owned(),
            credential_issuer: String::new(),
            tx_code: None,
            available: Vec::new(),
        })
        .await;
    assert!(
        matches!(answer, Err(HostError::Cannot(_))),
        "the inherited default refuses, it never selects"
    );
}

/// The presentation ask's wire carries the selections and nothing of
/// the selection-handle concept (WMP OpenID4x 3.2.3.1 after spec #102:
/// the wallet keys its selection record on the flow id, so no handle
/// rides any wire) — an ask serialises with the selections and no
/// handle member.
#[test]
fn the_ask_wire_carries_the_selections_and_no_handle() {
    let answer: MatchResult = serde_json::from_str(
        r#"{"selections": [{"credential_query_id": "q", "credential_id": "c"}]}"#,
    )
    .expect("the answer deserialises");

    let params = engine_ports::VpParams {
        flow_id: "flow-1".to_owned(),
        audience: "https://verifier.example".to_owned(),
        nonce: "n".to_owned(),
        selections: answer.selections,
        response_uri: "https://verifier.example/response".to_owned(),
        verifier_jwk_thumbprint: String::new(),
        verifier_session_id: String::new(),
        transaction_data: Vec::new(),
        dcql_query: None,
        origin: String::new(),
        verified_request: None,
        response_encryption: None,
    };
    let wire: serde_json::Value = serde_json::to_value(&params).expect("the ask serialises");
    assert!(
        wire.get("selection_handle").is_none(),
        "no handle, no member"
    );
    assert_eq!(
        wire.get("selections"),
        Some(&json!([{"credential_query_id": "q", "credential_id": "c", "disclosed_claims": []}])),
        "the selections ride unchanged"
    );
}

/// The PDP's context, verbatim: go-trust's `verifier_ids` (the wallet's
/// pseudonym sources read them), `display_name`, `display_name_l10n`
/// when the policy sends it — relayed, never interpreted. Absent when
/// the PDP answered with no context (found on-device: without this
/// relay every zkp_req sign ask refused at step=verifier-id).
#[test]
fn the_verifier_info_relays_the_pdp_context_verbatim() {
    let with_context = engine_ports::VerifierInfo {
        name: "verifier.example".to_owned(),
        client_id: "x509_san_dns:verifier.example".to_owned(),
        client_id_scheme: engine_ports::ClientIdScheme::X509SanDns,
        domain: "verifier.example".to_owned(),
        logo_uri: String::new(),
        trusted: true,
        framework: "etsi-tl".to_owned(),
        reason: String::new(),
        trust_context: Some(json!({
            "verifier_ids": [
                {"verifier_id_type": "x509_san_dns", "verifier_id": "verifier.example", "basis": "test"}
            ],
            "display_name": "Verifier Example"
        })),
        registration: None,
    };
    let wire: serde_json::Value =
        serde_json::to_value(&with_context).expect("the verifier info serialises");
    assert_eq!(
        wire.get("trust_context")
            .and_then(|c| c.get("verifier_ids")),
        Some(
            &json!([{"verifier_id_type": "x509_san_dns", "verifier_id": "verifier.example", "basis": "test"}])
        ),
        "the context rides verbatim — the wallet's sources read its members"
    );

    let without = engine_ports::VerifierInfo {
        trust_context: None,
        ..with_context
    };
    let wire: serde_json::Value =
        serde_json::to_value(&without).expect("the verifier info serialises");
    assert!(
        wire.get("trust_context").is_none(),
        "no context, no member — the wire an old host sees is unchanged"
    );
}

/// The verified request and the response encryption carry the exact member
/// set the wallets' `VerifiedRequest`/`ResponseEncryptionRequest` readers
/// expect (go-wallet-backend#471's shape — the Kotlin transport's
/// `@SerialName`s). The ZK policy gate reads `signed` AND
/// `signature_verification == "verified"` — an absent member reads as not
/// verified and every zkp_req sign ask refuses at step=unsigned-request
/// (found on-device 2026-11-13: the first cut of the struct omitted it).
/// This test is the drift guard: a renamed or missing member fails here,
/// not on a device.
#[test]
fn the_verified_request_carries_the_wallets_gate_members() {
    let params = engine_ports::VpParams {
        flow_id: "flow-1".to_owned(),
        audience: "x509_san_dns:verifier.example".to_owned(),
        nonce: "n".to_owned(),
        selections: Vec::new(),
        response_uri: "https://verifier.example/response".to_owned(),
        verifier_jwk_thumbprint: "thumbprint".to_owned(),
        verifier_session_id: String::new(),
        transaction_data: Vec::new(),
        dcql_query: None,
        origin: String::new(),
        verified_request: Some(engine_ports::VpVerifiedRequest {
            client_id: "x509_san_dns:verifier.example".to_owned(),
            client_id_scheme: "x509_san_dns".to_owned(),
            response_mode: "direct_post.jwt".to_owned(),
            response_uri: "https://verifier.example/response".to_owned(),
            signed: true,
            signature_verification: "verified".to_owned(),
            request_jwt: Some("header.payload.signature".to_owned()),
        }),
        response_encryption: Some(engine_ports::VpResponseEncryption {
            jwk: json!({"kty": "EC", "crv": "P-256", "x": "AA", "y": "AA"}),
            alg: "ECDH-ES".to_owned(),
            enc: "A256GCM".to_owned(),
        }),
    };
    let wire: serde_json::Value = serde_json::to_value(&params).expect("the ask serialises");

    let verified = wire
        .get("verified_request")
        .expect("the verified request rides the ask");
    let mut members: Vec<String> = verified
        .as_object()
        .expect("an object")
        .keys()
        .cloned()
        .collect();
    members.sort_unstable();
    assert_eq!(
        members,
        [
            "client_id",
            "client_id_scheme",
            "request_jwt",
            "response_mode",
            "response_uri",
            "signature_verification",
            "signed"
        ]
        .map(str::to_owned),
        "the member set matches the wallet's VerifiedRequest readers"
    );
    assert_eq!(
        verified.get("signature_verification"),
        Some(&json!("verified")),
        "the gate's required value"
    );
    assert_eq!(
        verified.get("signed"),
        Some(&json!(true)),
        "the convenience mirror the gate also reads"
    );

    let encryption = wire
        .get("response_encryption")
        .expect("the response encryption rides the ask");
    let mut members: Vec<String> = encryption
        .as_object()
        .expect("an object")
        .keys()
        .cloned()
        .collect();
    members.sort_unstable();
    assert_eq!(
        members,
        ["alg", "enc", "jwk"].map(str::to_owned),
        "the member set matches the wallet's ResponseEncryptionRequest readers"
    );
}
