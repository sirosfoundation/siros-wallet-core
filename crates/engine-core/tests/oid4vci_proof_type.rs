//! G3: the `attestation` key proof beside the `jwt` one (OpenID4VCI 1.0 Appendix F.3, Appendix
//! D.1). The wallet's preference picks the type, the host attests the keys, and the engine checks
//! the attestation before it sends it.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use engine_core::oid4vci::credential::{request_credential, CredentialRequestAux};
use engine_core::oid4vci::key_algorithm::KeyAlgorithm;
use engine_core::oid4vci::key_attestation::{Asked, KeyAttestation, KeyAttestationError};
use engine_core::oid4vci::proof_type::{ProofType, ProofTypeError, ProofTypePreference};
use engine_core::oid4vci::token::TokenResponse;
use engine_core::oid4vci::types::IssuerMetadata;
use engine_ports::{
    ConsentParams, ConsentResult, Host, HostError, HttpClient, HttpError, HttpRequest,
    HttpResponse, KeyAttestationParams, KeyAttestationResult, MatchParams, MatchResult, SignParams,
    SignResult,
};
use serde_json::{json, Value};

/// A public P-256 key (RFC 7518 §6.2.1).
fn p256() -> Value {
    json!({"kty": "EC", "crv": "P-256",
        "x": "PrFW9c4Y65Xu5lpKLRCpWs09L-0Ncls6CzjsbLphBeE",
        "y": "pwtQj6DVTT2vH87uqzLmRBhGlVVeK7Pk9iu5liBzttw"})
}

/// A compact JWS of `header` and `payload`, with an opaque signature.
fn jws(header: &Value, payload: &Value) -> String {
    format!(
        "{}.{}.c2lnbmF0dXJl",
        URL_SAFE_NO_PAD.encode(header.to_string()),
        URL_SAFE_NO_PAD.encode(payload.to_string())
    )
}

/// A Key Attestation of `keys` carrying `nonce` (Appendix D.1).
fn attestation(keys: Vec<Value>, nonce: &str) -> String {
    jws(
        &json!({"alg": "ES256", "typ": "key-attestation+jwt"}),
        &json!({"iat": 1_700_000_000, "attested_keys": keys, "nonce": nonce}),
    )
}

/// The wallet's preference picks the first type the configuration lists (OpenID4VCI 1.0 §8.2;
/// the frontend's `OPENID4VCI_PROOF_TYPE_PRECEDENCE`, `jwt` by default).
#[test]
fn the_preference_picks_the_first_listed_proof_type() {
    let configuration = |types: &[&str]| {
        let listed: serde_json::Map<String, Value> = types
            .iter()
            .map(|name| ((*name).to_owned(), json!({})))
            .collect();
        json!({ "proof_types_supported": listed })
    };
    // (preference, the types the configuration lists, the type picked)
    let rows: [(Value, &[&str], Option<ProofType>); 6] = [
        (Value::Null, &["jwt", "attestation"], Some(ProofType::Jwt)),
        (Value::Null, &["attestation"], None),
        (
            json!(["attestation", "jwt"]),
            &["jwt", "attestation"],
            Some(ProofType::Attestation),
        ),
        (
            json!(["attestation", "jwt"]),
            &["jwt"],
            Some(ProofType::Jwt),
        ),
        (json!(["jwt"]), &["attestation", "di_vp"], None),
        (json!(["attestation"]), &[], Some(ProofType::Jwt)),
    ];
    for (named, listed, picked) in rows {
        let params = match &named {
            Value::Null => json!({}),
            named => json!({ "proof_types": named }),
        };
        let preference = ProofTypePreference::of_params(&params).expect("a preference");
        let negotiated = preference.negotiate(&configuration(listed));
        match picked {
            Some(picked) => assert_eq!(negotiated, Ok(picked), "{named} over {listed:?}"),
            None => assert!(
                matches!(negotiated, Err(ProofTypeError::NoCommon { .. })),
                "{named} over {listed:?}: {negotiated:?}"
            ),
        }
    }
    for refused in [json!([]), json!(["cwt"]), json!("jwt")] {
        assert!(matches!(
            ProofTypePreference::of_params(&json!({ "proof_types": refused })),
            Err(ProofTypeError::Preference(_))
        ));
    }
}

/// `proof_types_supported` names the types as an object's keys (OpenID4VCI 1.0 §12.2.4) or as an
/// array of strings (draft 12 §10.2.3). A member of another form is refused, never read as absent.
#[test]
fn the_proof_types_supported_member_reads_by_its_specified_forms() {
    let preference =
        ProofTypePreference::of_params(&json!({ "proof_types": ["attestation", "jwt"] }))
            .expect("a preference");
    let negotiate =
        |member: Value| preference.negotiate(&json!({ "proof_types_supported": member }));
    assert_eq!(negotiate(json!(["jwt"])), Ok(ProofType::Jwt));
    assert_eq!(
        negotiate(json!(["jwt", "attestation"])),
        Ok(ProofType::Attestation)
    );
    for malformed in [json!("jwt"), json!(7), json!(null), json!(["jwt", 7])] {
        assert!(
            matches!(
                negotiate(malformed.clone()),
                Err(ProofTypeError::Malformed(_))
            ),
            "{malformed}"
        );
    }
}

/// One fixture per rule a Key Attestation must keep before the engine sends it.
#[test]
fn a_key_attestation_that_breaks_a_rule_is_refused() {
    let listed = vec!["ES256".to_owned()];
    let asked = Asked {
        nonce: Some("c-nonce-1"),
        count: 1,
        algorithm: KeyAlgorithm::Es256,
        signing_algorithms: Some(&listed),
        auxiliary_data: &[],
    };
    let honest = attestation(vec![p256()], "c-nonce-1");
    assert_eq!(
        KeyAttestation::parse(&honest, &asked).map(|a| a.as_str().to_owned()),
        Ok(honest.clone())
    );

    let mut private = p256();
    private["d"] = json!("private-scalar");
    let p384 = json!({"kty": "EC", "crv": "P-384", "x": "AA", "y": "AA"});
    let typed = |typ: &str, alg: &str| {
        jws(
            &json!({"alg": alg, "typ": typ}),
            &json!({"attested_keys": [p256()], "nonce": "c-nonce-1"}),
        )
    };
    let aux_entry = json!({"type": "hash_commitment", "alg": "sha-256", "path": ["x"]});
    let rows: Vec<(&str, String, Asked<'_>, KeyAttestationError)> = vec![
        (
            "two segments",
            "e30.e30".to_owned(),
            asked,
            KeyAttestationError::NotJws,
        ),
        (
            "an empty signature",
            format!("{}.", &honest[..honest.rfind('.').unwrap_or(0)]),
            asked,
            KeyAttestationError::NotJws,
        ),
        (
            "Appendix D.1's typ",
            typed("JWT", "ES256"),
            asked,
            KeyAttestationError::Typ(Some("JWT".to_owned())),
        ),
        (
            "an unlisted alg",
            typed("key-attestation+jwt", "RS256"),
            asked,
            KeyAttestationError::SigningAlgorithm(Some("RS256".to_owned())),
        ),
        (
            "F.3's nonce",
            attestation(vec![p256()], "another"),
            asked,
            KeyAttestationError::Nonce,
        ),
        (
            "the count",
            attestation(vec![p256(), p256()], "c-nonce-1"),
            asked,
            KeyAttestationError::Count {
                attested: 2,
                asked: 1,
            },
        ),
        (
            "a private key",
            attestation(vec![private], "c-nonce-1"),
            asked,
            KeyAttestationError::Key("ES256"),
        ),
        (
            "another curve",
            attestation(vec![p384], "c-nonce-1"),
            asked,
            KeyAttestationError::Key("ES256"),
        ),
        (
            "§6.3's auxiliary_data",
            honest.clone(),
            Asked {
                auxiliary_data: std::slice::from_ref(&aux_entry),
                ..asked
            },
            KeyAttestationError::AuxiliaryData,
        ),
    ];
    for (rule, text, asked, refusal) in rows {
        assert_eq!(KeyAttestation::parse(&text, &asked), Err(refusal), "{rule}");
    }
}

/// The issuer: it records the Credential Request's body and issues.
#[derive(Default)]
struct Issuer {
    body: std::sync::Mutex<Option<Value>>,
}

#[async_trait::async_trait]
impl HttpClient for Issuer {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, HttpError> {
        *self.body.lock().expect("the body") = serde_json::from_slice(&request.body).ok();
        Ok(HttpResponse {
            status: 200,
            headers: Vec::new(),
            body: br#"{"credential":"attested-credential"}"#.to_vec(),
        })
    }
}

/// The host: it attests one fresh key, and records the ask; it signs nothing.
#[derive(Default)]
struct Attesting {
    asked: std::sync::Mutex<Vec<KeyAttestationParams>>,
}

#[async_trait::async_trait]
impl Host for Attesting {
    async fn request_sign(&self, _params: SignParams) -> Result<SignResult, HostError> {
        Err(HostError::Cannot(
            "an attestation proof signs nothing".to_owned(),
        ))
    }
    async fn request_key_attestation(
        &self,
        params: KeyAttestationParams,
    ) -> Result<KeyAttestationResult, HostError> {
        let nonce = params.nonce.clone().unwrap_or_default();
        self.asked.lock().expect("the asks").push(params);
        Ok(KeyAttestationResult {
            key_attestation: attestation(vec![p256()], &nonce),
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

/// A wallet that prefers `attestation` sends its host's Key Attestation as the one proof of the
/// request (Appendix F.3): `proofs` is `{"attestation": [the attestation]}`, and the ask carries
/// the issuer's `c_nonce`, the batch's key count, and the issuer's `key_attestations_required`.
#[tokio::test]
async fn an_attestation_proof_rides_the_credential_request() {
    let required = json!({"key_storage": ["iso_18045_high"]});
    let metadata: IssuerMetadata = serde_json::from_value(json!({
        "credential_issuer": "https://issuer.example",
        "credential_endpoint": "https://issuer.example/credential",
        "credential_configurations_supported": {
            "pid": {
                "format": "dc+sd-jwt",
                "proof_types_supported": {
                    "jwt": {"proof_signing_alg_values_supported": ["ES256"]},
                    "attestation": {
                        "proof_signing_alg_values_supported": ["ES256"],
                        "key_attestations_required": required
                    }
                }
            }
        }
    }))
    .expect("the metadata");
    let token: TokenResponse = serde_json::from_value(json!({
        "access_token": "at-1", "token_type": "Bearer"
    }))
    .expect("the token");
    let preference =
        ProofTypePreference::of_params(&json!({"proof_types": ["attestation", "jwt"]}))
            .expect("a preference");
    let aux = CredentialRequestAux {
        proof_types: Some(&preference),
        ..CredentialRequestAux::default()
    };
    let issuer = Issuer::default();
    let host = Attesting::default();
    let response = request_credential(
        &issuer,
        &host,
        &metadata,
        &token,
        "pid",
        "flow-1",
        Some(&aux),
        Some("c-nonce-1"),
    )
    .await
    .expect("the attested request issues");
    assert_eq!(response.credential.as_deref(), Some("attested-credential"));

    let asked = host.asked.lock().expect("the asks").clone();
    assert_eq!(asked.len(), 1, "one attestation covers the batch");
    assert_eq!(asked[0].nonce.as_deref(), Some("c-nonce-1"));
    assert_eq!(asked[0].count, 1);
    assert_eq!(asked[0].algorithm, "ES256");
    assert_eq!(asked[0].key_attestations_required, Some(required));
    let body = issuer
        .body
        .lock()
        .expect("the body")
        .clone()
        .unwrap_or_default();
    assert_eq!(
        body["proofs"],
        json!({"attestation": [attestation(vec![p256()], "c-nonce-1")]})
    );
}
