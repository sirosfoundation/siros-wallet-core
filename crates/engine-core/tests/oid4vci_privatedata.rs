//! G4, the SIROS members the Go engine carries (go-wallet-backend `internal/engine/oid4vci.go`
//! 3632-3930): `org.siros.secret_seed` and `org.siros.holder_commitments` with `psc`. The oracle
//! of each table is the Go engine's own test of the rule (`credential_metadata_test.go`,
//! `holder_commitments_test.go`).

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use engine_core::oid4vci::credential::{request_credential, CredentialError, CredentialRequestAux};
use engine_core::oid4vci::encryption::{request_body, RequestEncryptionNeed};
use engine_core::oid4vci::privatedata::{
    advertisement_of, drop_malformed, psc_conflict, Advertisement, Malformed, Psc,
};
use engine_core::oid4vci::token::TokenResponse;
use engine_core::oid4vci::types::IssuerMetadata;
use engine_ports::{
    ConsentParams, ConsentResult, Host, HostError, HttpClient, HttpError, HttpRequest,
    HttpResponse, MatchParams, MatchResult, SignParams, SignResult,
};
use serde_json::{json, Value};

/// Go's `secretSeedA`: a seed's hex, which an advertisement must never carry.
const SEED_HEX: &str = "00112233445566778899aabbccddeeff";

fn configuration(credential_metadata: Value) -> Value {
    json!({"format": "mso_mdoc", "credential_metadata": credential_metadata})
}

#[test]
fn the_secret_seed_advertisement_reads_as_the_go_engine_reads_it() {
    let advertised = |member: Value| {
        advertisement_of(&configuration(json!({ "org.siros.secret_seed": member })))
    };
    for absent in [json!({"display": []}), json!(["x"]), Value::Null] {
        assert_eq!(
            advertisement_of(&configuration(absent.clone())),
            Ok(Advertisement::default()),
            "{absent}"
        );
    }
    for valid in [
        json!({"namespaces": ["org.iso.18013.5.1"]}),
        json!({"namespaces": ["a", "b", "c", "d", "e", "f", "g", "h"]}),
        json!({"namespaces": ["n".repeat(64)]}),
    ] {
        assert_eq!(
            advertised(valid.clone()).map(|a| a.secret_seed),
            Ok(true),
            "{valid}"
        );
    }
    let malformed = [
        json!({"ns": SEED_HEX}),
        json!({"namespaces": ["a"], "seed": SEED_HEX}),
        json!({"namespaces": SEED_HEX}),
        json!({"namespaces": {"a": SEED_HEX}}),
        json!({"namespaces": []}),
        json!({"namespaces": ["a", "b", "c", "d", "e", "f", "g", "h", "i"]}),
        json!({"namespaces": ["a", "a"]}),
        json!({"namespaces": ["n".repeat(65)]}),
        json!({"namespaces": ["namespaces"]}),
        json!({"namespaces": ["a"], "x": 1}),
        json!({"namespaces": [""]}),
        json!({"namespaces": [7]}),
        json!({}),
        json!(SEED_HEX),
        Value::Null,
    ];
    for member in malformed {
        let refused = advertised(member.clone());
        assert_eq!(refused, Err(Malformed::SecretSeed), "{member}");
        assert!(!Malformed::SecretSeed.to_string().contains(SEED_HEX));
    }
}

#[test]
fn the_holder_commitments_advertisement_reads_as_the_go_engine_reads_it() {
    let advertised = |member: Value| {
        advertisement_of(&configuration(
            json!({ "org.siros.holder_commitments": member }),
        ))
    };
    assert_eq!(
        advertised(json!({"commitments": ["psc"]})).map(|a| a.psc),
        Ok(true)
    );
    assert_eq!(
        advertised(json!({"commitments": ["other"]})).map(|a| a.psc),
        Ok(false),
        "a well-formed name of another commitment"
    );
    let hex = "ab".repeat(32);
    let malformed = [
        json!(hex),
        json!({"commitments": [&hex[..16]]}),
        json!({"psc": hex}),
        json!({"commitments": ["psc"], "x": hex}),
        json!({"commitments": []}),
        json!({"commitments": ["a", "b", "c", "d", "e"]}),
        json!({"commitments": ["psc", "psc"]}),
        json!({"commitments": ["a".repeat(33)]}),
        json!({"commitments": ["PSC"]}),
        json!({"commitments": [7]}),
        json!({"commitments": "psc"}),
        Value::Null,
        json!({}),
    ];
    for member in malformed {
        assert_eq!(
            advertised(member.clone()),
            Err(Malformed::HolderCommitments),
            "{member}"
        );
    }
}

/// privatedata-spec 2.5, §5A.3: a configuration whose `org.siros.secret_seed` advertisement is
/// malformed is not offered, and the others stay (Go's
/// `TestCredentialConfigurations_MalformedSeedAdvertisementNotOffered`). No specification drops a
/// malformed `org.siros.holder_commitments` advertisement: its configuration stays, and its
/// advertisement refuses where the request reads it.
#[test]
fn a_configuration_with_a_malformed_seed_advertisement_is_not_offered() {
    let mut metadata: IssuerMetadata = serde_json::from_value(json!({
        "credential_issuer": "https://issuer.example",
        "credential_configurations_supported": {
            "good": configuration(json!({"org.siros.secret_seed": {"namespaces": ["org.iso.18013.5.1"]}})),
            "none": {"format": "mso_mdoc"},
            "hex": configuration(json!({"org.siros.secret_seed": {"ns": SEED_HEX}})),
            "dup": configuration(json!({"org.siros.secret_seed": {"namespaces": ["a", "a"]}})),
            "psc": configuration(json!({"org.siros.holder_commitments": {"commitments": ["PSC"]}}))
        }
    }))
    .expect("the metadata");
    drop_malformed(&mut metadata);
    let mut offered: Vec<&String> = metadata
        .credential_configurations
        .as_object()
        .map(|configurations| configurations.keys().collect())
        .unwrap_or_default();
    offered.sort();
    assert_eq!(offered, ["good", "none", "psc"]);
    assert_eq!(
        advertisement_of(&metadata.credential_configurations["psc"]),
        Err(Malformed::HolderCommitments)
    );
}

/// Go's `verifyProofCarriesPSC`: the canonical unpadded base64url of exactly 32 bytes.
#[test]
fn a_psc_is_the_canonical_base64url_of_32_bytes() {
    let canonical = URL_SAFE_NO_PAD.encode([7u8; 32]);
    assert_eq!(
        Psc::parse(&canonical).map(|p| p.as_str().to_owned()),
        Ok(canonical.clone())
    );
    let mut trailing = canonical.clone();
    // The last character's two low bits are padding bits: a nonzero one is not canonical.
    trailing.pop();
    trailing.push('B');
    for refused in [
        URL_SAFE_NO_PAD.encode([7u8; 31]),
        URL_SAFE_NO_PAD.encode([7u8; 33]),
        format!("{canonical}="),
        trailing,
        base64::engine::general_purpose::STANDARD.encode([0xffu8; 32]),
        format!("{}\n{}", &canonical[..20], &canonical[20..]),
    ] {
        assert!(Psc::parse(&refused).is_err(), "{refused:?}");
    }
}

/// Go's `TestPSCConflict_Relayed`: the conflict is a 400 whose `error_description` starts with
/// `org.siros.psc_conflict:`; the message is the issuer's, capped at 512 bytes, without
/// control characters.
#[test]
fn the_psc_conflict_is_the_issuers_400_with_its_prefix() {
    let desc = "org.siros.psc_conflict: this subject is bound to a different wallet secret; ask the issuer operator to approve a reset";
    let body =
        |desc: &str| json!({"error": "invalid_request", "error_description": desc}).to_string();
    assert_eq!(
        psc_conflict(400, body(desc).as_bytes()),
        Some(desc.to_owned())
    );
    assert_eq!(psc_conflict(400, body("something else").as_bytes()), None);
    assert_eq!(psc_conflict(500, body(desc).as_bytes()), None);
    let long = format!("org.siros.psc_conflict: a\u{0}b\n{}", "z".repeat(2000));
    let message = psc_conflict(400, body(&long).as_bytes()).expect("a conflict");
    assert!(message.len() <= 512, "{} bytes", message.len());
    assert!(!message.contains('\n') && !message.contains('\u{0}'));
    assert!(message.starts_with("org.siros.psc_conflict: ab"));
}

/// The issuer of the request rows: it answers each request with the next scripted response.
struct Issuer {
    answers: std::sync::Mutex<Vec<HttpResponse>>,
    bodies: std::sync::Mutex<Vec<Vec<u8>>>,
}

impl Issuer {
    fn answering(answers: Vec<HttpResponse>) -> Self {
        Self {
            answers: std::sync::Mutex::new(answers),
            bodies: std::sync::Mutex::new(Vec::new()),
        }
    }
    fn sent(&self) -> usize {
        self.bodies.lock().expect("the bodies").len()
    }
}

#[async_trait::async_trait]
impl HttpClient for Issuer {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, HttpError> {
        self.bodies.lock().expect("the bodies").push(request.body);
        let mut answers = self.answers.lock().expect("the answers");
        if answers.is_empty() {
            return Err(HttpError::Transport("no more answers".to_owned()));
        }
        Ok(answers.remove(0))
    }
}

fn answer(status: u16, headers: &[(&str, &str)], body: Value) -> HttpResponse {
    HttpResponse {
        status,
        headers: headers
            .iter()
            .map(|(n, v)| ((*n).to_owned(), (*v).to_owned()))
            .collect(),
        body: body.to_string().into_bytes(),
    }
}

/// The host: it signs, and records each input it signs.
#[derive(Default)]
struct Signer {
    signed: std::sync::Mutex<Vec<Vec<u8>>>,
}

#[async_trait::async_trait]
impl Host for Signer {
    async fn request_sign(&self, params: SignParams) -> Result<SignResult, HostError> {
        self.signed.lock().expect("signed").push(params.to_sign);
        Ok(SignResult {
            signature: vec![1; 64],
        })
    }
    async fn request_match(&self, _params: MatchParams) -> Result<MatchResult, HostError> {
        Err(HostError::Cannot("no match".to_owned()))
    }
    async fn request_consent(&self, _params: ConsentParams) -> Result<ConsentResult, HostError> {
        Err(HostError::Cannot("no consent".to_owned()))
    }
    async fn request_tx_code(&self, _flow_id: &str) -> Result<String, HostError> {
        Err(HostError::Cannot("no code".to_owned()))
    }
    async fn open_authorization(&self, _flow_id: &str, _url: &str) -> Result<(), HostError> {
        Ok(())
    }
    fn progress(&self, _flow_id: &str, _step: &str, _detail: Option<String>) {}
}

fn metadata() -> IssuerMetadata {
    serde_json::from_value(json!({
        "credential_issuer": "https://issuer.example",
        "credential_endpoint": "https://issuer.example/credential",
        "credential_configurations_supported": {
            "pid": {"format": "dc+sd-jwt", "vct": "urn:eudi:pid:1",
                "proof_types_supported": {"jwt": {"proof_signing_alg_values_supported": ["ES256"]}}}
        }
    }))
    .expect("the metadata")
}

fn token(token_type: &str) -> TokenResponse {
    serde_json::from_value(json!({"access_token": "at-1", "token_type": token_type}))
        .expect("the token")
}

async fn request(
    issuer: &Issuer,
    host: &Signer,
    aux: &CredentialRequestAux<'_>,
) -> Result<engine_core::oid4vci::credential::CredentialResponse, CredentialError> {
    request_credential(
        issuer,
        host,
        &metadata(),
        &token("Bearer"),
        "pid",
        "flow-1",
        Some(aux),
        Some("n-1"),
    )
    .await
}

/// Every `jwt` proof carries the host's `psc` as `org.siros.psc` (Go's
/// `TestRequestProofs_HolderCommitmentPSC`).
#[tokio::test]
async fn each_jwt_proof_carries_the_holder_commitment() {
    let psc = Psc::parse(&URL_SAFE_NO_PAD.encode([9u8; 32])).expect("a psc");
    let issuer = Issuer::answering(vec![answer(200, &[], json!({"credential": "c"}))]);
    let host = Signer::default();
    let aux = CredentialRequestAux {
        psc: Some(&psc),
        jwt_only: true,
        ..CredentialRequestAux::default()
    };
    request(&issuer, &host, &aux).await.expect("issues");
    let signed = host.signed.lock().expect("signed").clone();
    assert_eq!(signed.len(), 1);
    let payload = String::from_utf8_lossy(&signed[0])
        .split('.')
        .nth(1)
        .map(str::to_owned);
    let payload: Value = serde_json::from_slice(
        &URL_SAFE_NO_PAD
            .decode(payload.unwrap_or_default())
            .expect("base64url"),
    )
    .expect("JSON");
    assert_eq!(payload["org.siros.psc"], json!(psc.as_str()));
}

/// The check that an error is the relayed one.
type Relayed = fn(&CredentialError) -> bool;

/// The conflicts are terminal and relayed with their own error, a DPoP nonce demand
/// notwithstanding: the SIROS `psc` conflict with the issuer's text, and Credential Auxiliary
/// Data's `auxiliary_data_conflict` (§6.5).
#[tokio::test]
async fn an_issuers_conflict_is_relayed_and_never_retried() {
    let desc = "org.siros.psc_conflict: ask the issuer operator to approve a reset";
    let conflict = json!({"error": "invalid_request", "error_description": desc});
    let rows: [(HttpResponse, Relayed); 4] = [
        (
            answer(400, &[], conflict.clone()),
            |e| matches!(e, CredentialError::PscConflict(m) if m.starts_with("org.siros.psc_conflict:")),
        ),
        (
            answer(400, &[("DPoP-Nonce", "n2")], conflict.clone()),
            |e| matches!(e, CredentialError::PscConflict(_)),
        ),
        (
            answer(400, &[], json!({"error": "auxiliary_data_conflict"})),
            |e| matches!(e, CredentialError::AuxiliaryDataConflict),
        ),
        (answer(500, &[], conflict.clone()), |e| {
            matches!(e, CredentialError::Status(500))
        }),
    ];
    for (first, relayed) in rows {
        let issuer = Issuer::answering(vec![first, answer(200, &[], json!({"credential": "c"}))]);
        let host = Signer::default();
        let refused = request_credential(
            &issuer,
            &host,
            &metadata(),
            &token("DPoP"),
            "pid",
            "flow-1",
            Some(&CredentialRequestAux::default()),
            Some("n-1"),
        )
        .await
        .expect_err("refused");
        assert!(relayed(&refused), "{refused:?}");
        assert_eq!(issuer.sent(), 1, "{refused:?}: never retried");
    }
}

/// privatedata-spec 5A.2: a plain response never delivers a secret, whether advertised or not.
/// One row per member a secret arrives in: the response-level `credential_metadata`'s
/// `auxiliary_data` (5A.1) and `org.siros.secret_seed`, the single-credential shape's own
/// `auxiliary_data`, and an object of `credentials` (Credential Auxiliary Data §7).
#[tokio::test]
async fn a_plain_response_carrying_a_secret_in_any_member_is_refused() {
    let entries = json!([{"type": "commitment", "alg": "aes-128",
        "path": ["eu.nym_auth.v1", "bsc"], "opening": "AAAAAAAAAAAAAAAAAAAAAA"}]);
    let rows = [
        json!({"credential": "c", "credential_metadata": {"auxiliary_data": entries}}),
        json!({"credential": "c", "credential_metadata": {"org.siros.secret_seed": {"eu.nym_auth.v1": SEED_HEX}}}),
        json!({"credential": "c", "auxiliary_data": entries}),
        json!({"credentials": [{"credential": "c", "auxiliary_data": entries}]}),
    ];
    for body in rows {
        let issuer = Issuer::answering(vec![answer(200, &[], body.clone())]);
        let refused = request(
            &issuer,
            &Signer::default(),
            &CredentialRequestAux::default(),
        )
        .await
        .expect_err("refused");
        assert!(
            matches!(refused, CredentialError::PlainSecret),
            "{body}: {refused:?}"
        );
    }
}

/// A request whose response delivers a secret never goes plain (OpenID4VCI 1.0 §8.2: "Credential
/// Request encryption MUST be used if the `credential_response_encryption` parameter is
/// included"). Each `credential_request_encryption` that gives the request no usable key fails
/// it: absent, malformed, without a key set or an `enc` value, or with a key set the wallet
/// cannot encrypt to. Without a secret, the same metadata softens to the plain body, as `main`
/// sends it.
#[test]
fn a_secret_delivery_fails_closed_without_a_usable_request_key() {
    let configs = [
        None,
        Some(
            json!({"jwks": {"keys": []}, "enc_values_supported": ["A256GCM"],
            "encryption_required": "yes"}),
        ),
        Some(json!({"enc_values_supported": ["A256GCM"]})),
        Some(json!({"jwks": {"keys": [{"kty": "EC", "crv": "P-256", "kid": "k"}]}})),
        Some(json!({
            "jwks": {"keys": [{"kty": "OKP", "crv": "X25519", "kid": "not-an-ec-key"}]},
            "enc_values_supported": ["A256GCM"],
            "encryption_required": false
        })),
    ];
    let body = json!({"credential_configuration_id": "pid"});
    let need = |delivers_secret| RequestEncryptionNeed {
        delivers_secret,
        ..RequestEncryptionNeed::default()
    };
    for config in configs {
        let mut metadata = metadata();
        metadata.credential_request_encryption = config.clone();
        assert!(
            request_body(&metadata, &body, need(true), None).is_err(),
            "{config:?}: a secret's request goes plain"
        );
        assert_eq!(
            request_body(&metadata, &body, need(false), None)
                .ok()
                .map(|b| b.content_type),
            Some("application/json"),
            "{config:?}"
        );
    }
}

/// Credential Auxiliary Data §7.1: a response that lacks a listed `to_wallet` entry fails the
/// issuance.
#[tokio::test]
async fn the_response_entries_come_complete() {
    let listed = json!({"type": "commitment", "alg": "aes-128",
        "value_digest": {"namespace": "eu.nym_auth.v1", "digest_id": 0}, "required": true});
    let expected = [listed];
    let aux = CredentialRequestAux {
        auxiliary_data_expected: &expected,
        ..CredentialRequestAux::default()
    };
    let issuer = Issuer::answering(vec![answer(
        200,
        &[],
        json!({"credentials": [{"credential": "c"}]}),
    )]);
    let refused = request(&issuer, &Signer::default(), &aux)
        .await
        .expect_err("a missing entry");
    assert!(
        matches!(refused, CredentialError::AuxiliaryDataMissing),
        "{refused:?}"
    );
}
