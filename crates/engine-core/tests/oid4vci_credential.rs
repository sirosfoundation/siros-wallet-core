use engine_core::oid4vci::credential::*;
use engine_core::oid4vci::token::TokenResponse;
use engine_core::oid4vci::types::IssuerMetadata;
use engine_ports::{FetchPurpose, Host, HttpClient, HttpError, HttpRequest};
use engine_ports::{HostError, SignParams, SignResult};
use serde_json::Value;

struct FakeHttp {
    status: u16,
    body: Vec<u8>,
    /// The request bodies this HTTP saw (the §11.3 pin reads the one the
    /// credential request produced).
    sent: std::sync::Mutex<Vec<Vec<u8>>>,
    /// The headers of the last request (the §11.3 pin asserts the wire
    /// content type follows the encrypted body).
    last_headers: std::sync::Mutex<Vec<(String, String)>>,
}

impl FakeHttp {
    /// The last request body this HTTP saw.
    fn last_sent(&self) -> Vec<u8> {
        self.sent
            .lock()
            .expect("lock")
            .last()
            .cloned()
            .unwrap_or_default()
    }
}

#[async_trait::async_trait]
impl HttpClient for FakeHttp {
    async fn send(&self, request: HttpRequest) -> Result<engine_ports::HttpResponse, HttpError> {
        assert_eq!(request.purpose, FetchPurpose::Credential);
        // docs/engine-spec.md §Fetch policy: every request carries a size limit.
        assert!(request.max_response_bytes < usize::MAX);
        *self.last_headers.lock().expect("lock") = request.headers.clone();
        self.sent.lock().expect("lock").push(request.body.clone());
        Ok(engine_ports::HttpResponse {
            status: self.status,
            headers: Vec::new(),
            body: self.body.clone(),
        })
    }
}

struct FakeHost;

#[async_trait::async_trait]
impl Host for FakeHost {
    async fn request_sign(&self, _p: SignParams) -> Result<SignResult, HostError> {
        Ok(SignResult {
            signature: vec![0xde, 0xad, 0xbe, 0xef],
        })
    }
    async fn request_match(
        &self,
        _params: engine_ports::MatchParams,
    ) -> Result<engine_ports::MatchResult, HostError> {
        Err(HostError::Cannot("no match in the test".to_owned()))
    }
    async fn request_consent(
        &self,
        _p: engine_ports::ConsentParams,
    ) -> Result<engine_ports::ConsentResult, HostError> {
        Err(HostError::Cannot("no consent in the test".to_owned()))
    }
    async fn request_tx_code(&self, _f: &str) -> Result<String, HostError> {
        Ok("1234".to_owned())
    }
    async fn open_authorization(&self, _f: &str, _u: &str) -> Result<(), HostError> {
        Ok(())
    }
    fn progress(&self, _f: &str, _s: &str, _d: Option<String>) {}
}

/// A host that answers the signing-key ask: the app holds the key,
/// so the proof header can identify it (the public JWK + the RFC
/// 7638 thumbprint kid — the SDK's shape).
struct KeyHost {
    jwk: Value,
    /// The asks recorded: (sign?, configuration id, key id) — the #558-twin
    /// pin reads them.
    asks: std::sync::Mutex<Vec<RecordedAsk>>,
}

/// One recorded ask: which kind (sign vs signing-key) and the configuration
/// it names — the #558-twin pin reads them. (The key id rides the asks the
/// other tests already assert.)
#[derive(Clone)]
struct RecordedAsk {
    sign: bool,
    configuration_id: Option<String>,
}

#[async_trait::async_trait]
impl Host for KeyHost {
    async fn request_sign(&self, p: SignParams) -> Result<SignResult, HostError> {
        self.asks
            .lock()
            .map(|mut asks| {
                asks.push(RecordedAsk {
                    sign: true,
                    configuration_id: p.credential_configuration_id.clone(),
                })
            })
            .ok();
        Ok(SignResult {
            signature: vec![0xde, 0xad, 0xbe, 0xef],
        })
    }
    async fn request_signing_key(
        &self,
        params: engine_ports::SigningKeyParams,
    ) -> Result<engine_ports::SigningKeyResult, HostError> {
        self.asks
            .lock()
            .map(|mut asks| {
                asks.push(RecordedAsk {
                    sign: false,
                    configuration_id: params.credential_configuration_id.clone(),
                })
            })
            .ok();
        Ok(engine_ports::SigningKeyResult {
            jwk: self.jwk.clone(),
        })
    }
    async fn request_match(
        &self,
        _params: engine_ports::MatchParams,
    ) -> Result<engine_ports::MatchResult, HostError> {
        Err(HostError::Cannot("no match in the test".to_owned()))
    }
    async fn request_consent(
        &self,
        _p: engine_ports::ConsentParams,
    ) -> Result<engine_ports::ConsentResult, HostError> {
        Err(HostError::Cannot("no consent in the test".to_owned()))
    }
    async fn request_tx_code(&self, _f: &str) -> Result<String, HostError> {
        Ok("1234".to_owned())
    }
    async fn open_authorization(&self, _f: &str, _u: &str) -> Result<(), HostError> {
        Ok(())
    }
    fn progress(&self, _f: &str, _s: &str, _d: Option<String>) {}
}

fn test_metadata() -> IssuerMetadata {
    IssuerMetadata {
        credential_response_encryption: None,
        credential_request_encryption: None,
        nonce_endpoint: None,
        deferred_credential_endpoint: None,
        credential_endpoint: String::new(),
        token_endpoint: String::new(),
        notification_endpoint: String::new(),
        credential_issuer: "https://issuer.example".to_owned(),
        authorization_servers: Vec::new(),
        credential_configurations: serde_json::json!({}),
        key_sources: Default::default(),
        signer: None,
        raw: Vec::new(),
        batch_credential_issuance: None,
    }
}

/// The issuer's request-encryption key: the EC private key of RFC 7517, Appendix A.2.
fn request_key() -> jose_rs::jwk::Jwk {
    let mut key: jose_rs::jwk::Jwk = serde_json::from_value(serde_json::json!({
        "kty": "EC", "crv": "P-256",
        "x": "MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4",
        "y": "4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM",
        "d": "870MB6gfuTJ4HtUnUvYMyJpr5eUZNP4Bk43bVdj3eAE",
        "use": "enc", "kid": "1"
    }))
    .expect("RFC 7517's key");
    key.alg = Some("ECDH-ES".to_owned());
    key
}

/// The metadata of an issuer that publishes the public half of [`request_key`] as its
/// `credential_request_encryption` (§12.2.4): a request that offers a response key is encrypted
/// to it (§8.2).
fn encrypting_metadata() -> IssuerMetadata {
    IssuerMetadata {
        credential_request_encryption: Some(serde_json::json!({
            "jwks": {"keys": [{
                "kty": "EC", "crv": "P-256",
                "x": "MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4",
                "y": "4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM",
                "use": "enc", "kid": "1", "alg": "ECDH-ES"
            }]},
            "enc_values_supported": ["A256GCM"]
        })),
        ..test_metadata()
    }
}

fn test_token() -> TokenResponse {
    TokenResponse {
        access_token: "at-test".to_owned(),
        token_type: "Bearer".to_owned(),
        expires_in: Some(3600),
        refresh_token: None,
        c_nonce: None,
        nonce: Some("nonce-1".to_owned()),
        authorization_details: None,
        dpop_nonce: None,
    }
}

#[tokio::test]
async fn a_batch_shaped_answer_is_the_credential() {
    // The GDC apigw answers a single-credential request with the BATCH
    // shape (credentials[] rather than a flat credential) - 1b78321's
    // finding, restored 2026-11-16 after the #11 tests-out-of-src merge
    // swept the decoding (found via the wallet-frontend wasm: the
    // issuance answered "the issuer returned no credential" while the
    // credential sat in credentials[0]). This test pins the fallback so
    // the next test-relocating merge cannot land silently (backlog E).
    let http = FakeHttp {
        status: 200,
        body: br#"{"credentials":[{"credential":"eyJhbGciOiJFUzI1NiJ9.batch.sig","format":"dc+sd-jwt"}]}"#.to_vec(),
        sent: std::sync::Mutex::new(Vec::new()),
        last_headers: std::sync::Mutex::new(Vec::new()),
    };
    let response = request_credential(
        &http,
        &FakeHost,
        &test_metadata(),
        &test_token(),
        "UniversityDegree",
        "flow-1",
        None,
        Some("nonce-1"),
    )
    .await
    .expect("request");
    assert_eq!(
        response.credential.as_deref(),
        Some("eyJhbGciOiJFUzI1NiJ9.batch.sig"),
        "the first credentials[] entry IS the credential"
    );
}

#[tokio::test]
async fn an_encrypted_batch_shaped_answer_is_the_credential() {
    // The realeyes repro (2026-11-18, wallet-core's #53 follow-on): the
    // issuer answers the two-member encryption offer with a JWE whose
    // plaintext is the Final §8.3 BATCH shape - the credential in
    // credentials[0], no top-level credential member. The decrypt path
    // used to return the parsed response EARLY, before the batch fill
    // (credentials[0].credential -> credential) that the plain path runs -
    // the completion carried credential.unwrap_or_default() = "" and the
    // wallet reported "the issuance delivered no credential" while the
    // credential sat in the decrypted credentials[0] (the same
    // shape-class as #53: the parse found the member where the draft
    // put it, not where the Final does). Both paths converge on the
    // fill now; this pins it for the encrypted path.
    let key =
        engine_core::oid4vci::encryption::EphemeralResponseKey::generate("P-256").expect("keygen");
    let public =
        serde_json::from_value::<jose_rs::jwk::Jwk>(key.public_jwk.clone()).expect("public jwk");
    let mut recipient = public;
    recipient.alg = Some("ECDH-ES".to_owned());
    let plaintext = serde_json::json!({
        "credentials": [{
            "credential": "ompuYW1lU3BhY2U.bWV0YWRhdGE.c2ln",
            "format": "mso_mdoc",
        }],
        // v0.1's delivery (privatedata-spec 5A.1): an array of entries, here one at no nym_auth
        // seed location, which the host checks.
        "credential_metadata": { "auxiliary_data": [{
            "type": "hash_commitment", "alg": "sha-256",
            "path": ["org.iso.18013.5.1", "family_name"],
            "opening": "AAAAAAAAAAAAAAAAAAAAAA"
        }] },
    })
    .to_string();
    let jwe = jose_rs::jwe::compact::encrypt_with_jwk_header(
        &recipient,
        jose_rs::header::JoseHeader::for_jwe(
            jose_rs::algorithm::JweAlgorithm::EcdhEs,
            jose_rs::algorithm::JweEncryption::A256GCM,
        ),
        plaintext.as_bytes(),
        jose_rs::algorithm::JweEncryption::A256GCM,
    )
    .expect("the issuer encrypts to the offered key");
    let http = FakeHttp {
        status: 200,
        body: jwe.into_bytes(),
        sent: std::sync::Mutex::new(Vec::new()),
        last_headers: std::sync::Mutex::new(Vec::new()),
    };
    let response = request_credential(
        &http,
        &FakeHost,
        &encrypting_metadata(),
        &test_token(),
        "UniversityDegree",
        "flow-1",
        Some(&engine_core::oid4vci::credential::CredentialRequestAux {
            encryption: Some(
                &engine_core::oid4vci::encryption::NegotiatedResponseEncryption {
                    negotiated: engine_core::oid4vci::encryption::NegotiatedEncryption {
                        alg: "ECDH-ES".to_owned(),
                        enc: "A256GCM".to_owned(),
                    },
                    // The ENGINE-held form (the legacy path this test
                    // pins): the pair generated below.
                    key: engine_core::oid4vci::encryption::ResponseKey::Engine(Box::new(key)),
                    required: true,
                },
            ),
            dpop: None,
            reissuance_kid: None,
            auxiliary_data_to_issuer: &[],
            auxiliary_data_to_wallet: &[],
            key_preference: None,
            now_unix: 1_000,
            request_encryption: Default::default(),
            proof_types: None,
            auxiliary_data_expected: &[],
            psc: None,
            jwt_only: false,
            delivers_secret: false,
        }),
        Some("nonce-1"),
    )
    .await
    .expect("request");
    assert_eq!(
        response.credential.as_deref(),
        Some("ompuYW1lU3BhY2U.bWV0YWRhdGE.c2ln"),
        "the decrypted batch entry IS the credential (the fill runs on the encrypted path)"
    );
}

/// The answer to a request that offered an engine-held key: `plaintext` encrypted to it.
async fn answered_encrypted(plaintext: &Value) -> Result<CredentialResponse, CredentialError> {
    let key =
        engine_core::oid4vci::encryption::EphemeralResponseKey::generate("P-256").expect("keygen");
    let mut recipient =
        serde_json::from_value::<jose_rs::jwk::Jwk>(key.public_jwk.clone()).expect("public jwk");
    recipient.alg = Some("ECDH-ES".to_owned());
    let jwe = jose_rs::jwe::compact::encrypt_with_jwk_header(
        &recipient,
        jose_rs::header::JoseHeader::for_jwe(
            jose_rs::algorithm::JweAlgorithm::EcdhEs,
            jose_rs::algorithm::JweEncryption::A256GCM,
        ),
        plaintext.to_string().as_bytes(),
        jose_rs::algorithm::JweEncryption::A256GCM,
    )
    .expect("the issuer encrypts to the offered key");
    let http = FakeHttp {
        status: 200,
        body: jwe.into_bytes(),
        sent: std::sync::Mutex::new(Vec::new()),
        last_headers: std::sync::Mutex::new(Vec::new()),
    };
    let encryption = engine_core::oid4vci::encryption::NegotiatedResponseEncryption {
        negotiated: engine_core::oid4vci::encryption::NegotiatedEncryption {
            alg: "ECDH-ES".to_owned(),
            enc: "A256GCM".to_owned(),
        },
        key: engine_core::oid4vci::encryption::ResponseKey::Engine(Box::new(key)),
        required: true,
    };
    request_credential(
        &http,
        &FakeHost,
        &encrypting_metadata(),
        &test_token(),
        "UniversityDegree",
        "flow-1",
        Some(&CredentialRequestAux {
            encryption: Some(&encryption),
            ..CredentialRequestAux::default()
        }),
        Some("nonce-1"),
    )
    .await
}

/// A seed delivery the engine cannot judge fails the issuance, one row per refusal rule:
/// `auxiliary_data` that is no array (Credential Auxiliary Data §3; privatedata-spec 5A.2: "A
/// malformed `auxiliary_data` member … is a failed issuance"), an `org.siros.secret_seed` that is
/// empty or holds a seed in another encoding (privatedata-spec 2.5, §5A.1), and an opening at a
/// nym_auth seed location beside a credential that is no mdoc.
#[tokio::test]
async fn a_seed_delivery_the_engine_cannot_judge_fails_the_issuance() {
    use engine_core::oid4vci::seeds::SeedError;
    let bsc = serde_json::json!([{"type": "commitment", "alg": "aes-128",
        "path": ["eu.nym_auth.v1", "bsc"], "opening": "AAAAAAAAAAAAAAAAAAAAAA"}]);
    type Refused = fn(&SeedError) -> bool;
    let rows: [(Value, Refused); 4] = [
        (
            serde_json::json!({"credential": "c", "credential_metadata": {"auxiliary_data": {}}}),
            |e| matches!(e, SeedError::Malformed("auxiliary_data")),
        ),
        (
            serde_json::json!({"credential": "c", "credential_metadata": {"org.siros.secret_seed": {}}}),
            |e| matches!(e, SeedError::Malformed("org.siros.secret_seed")),
        ),
        (
            serde_json::json!({"credential": "c",
                "credential_metadata": {"org.siros.secret_seed": {"eu.nym_auth.v1": "00112233445566778899AABBCCDDEEFF"}}}),
            |e| matches!(e, SeedError::Encoding(_)),
        ),
        (
            serde_json::json!({"credentials": [{"credential": "c", "auxiliary_data": bsc}]}),
            |e| matches!(e, SeedError::Credential(_)),
        ),
    ];
    for (plaintext, refused) in rows {
        match answered_encrypted(&plaintext).await {
            Err(CredentialError::Seed(why)) => assert!(refused(&why), "{plaintext}: {why:?}"),
            other => panic!("{plaintext}: {other:?}"),
        }
    }
}

#[tokio::test]
async fn requests_a_credential_with_the_host_signed_proof() {
    let http = FakeHttp {
        status: 200,
        body: br#"{"credential":"eyJhbGciOiJFUzI1NiJ9.payload.sig"}"#.to_vec(),
        sent: std::sync::Mutex::new(Vec::new()),
        last_headers: std::sync::Mutex::new(Vec::new()),
    };
    let response = request_credential(
        &http,
        &FakeHost,
        &test_metadata(),
        &test_token(),
        "UniversityDegree",
        "flow-1",
        None,
        Some("nonce-1"),
    )
    .await
    .expect("request");
    assert!(response.credential.is_some());
}

/// A host that refuses the signing-key ask with its error.
struct RefusingKeystoreHost(fn() -> HostError);

#[async_trait::async_trait]
impl Host for RefusingKeystoreHost {
    async fn request_sign(&self, _p: SignParams) -> Result<SignResult, HostError> {
        Ok(SignResult {
            signature: vec![0xde, 0xad, 0xbe, 0xef],
        })
    }
    async fn request_signing_key(
        &self,
        _params: engine_ports::SigningKeyParams,
    ) -> Result<engine_ports::SigningKeyResult, HostError> {
        Err((self.0)())
    }
    async fn request_match(
        &self,
        _params: engine_ports::MatchParams,
    ) -> Result<engine_ports::MatchResult, HostError> {
        Err(HostError::Cannot("no match in the test".to_owned()))
    }
    async fn request_consent(
        &self,
        _p: engine_ports::ConsentParams,
    ) -> Result<engine_ports::ConsentResult, HostError> {
        Err(HostError::Cannot("no consent in the test".to_owned()))
    }
    async fn request_tx_code(&self, _f: &str) -> Result<String, HostError> {
        Ok("1234".to_owned())
    }
    async fn open_authorization(&self, _f: &str, _u: &str) -> Result<(), HostError> {
        Ok(())
    }
    fn progress(&self, _f: &str, _s: &str, _d: Option<String>) {}
}

/// A host that exposes no signing key answers `Unsupported`, and the proof goes out without a
/// `jwk` (`FakeHost`, above). A holder that offers none answers `Declined`, with the same effect.
/// Any other failure of the ask fails the issuance: a proof without the key the host meant to
/// name would bind the credential to no key the issuer can read.
#[tokio::test]
async fn a_failed_signing_key_ask_fails_the_issuance() {
    let http = FakeHttp {
        status: 200,
        body: br#"{"credential":"eyJhbGciOiJFUzI1NiJ9.payload.sig"}"#.to_vec(),
        sent: std::sync::Mutex::new(Vec::new()),
        last_headers: std::sync::Mutex::new(Vec::new()),
    };
    let refused = request_credential(
        &http,
        &RefusingKeystoreHost(|| HostError::Cannot("the keystore is locked".to_owned())),
        &test_metadata(),
        &test_token(),
        "UniversityDegree",
        "flow-1",
        None,
        Some("nonce-1"),
    )
    .await;
    assert!(
        matches!(&refused, Err(CredentialError::SigningKey(reason)) if reason.contains("locked")),
        "{refused:?}"
    );
    assert!(
        http.sent.lock().expect("lock").is_empty(),
        "no request left"
    );
}

/// A declined signing-key ask sends the proof without a `jwk`, as `main` did for every refusal.
/// engine-adapter-server reads a WMP client's rejection as `Declined`.
#[tokio::test]
async fn a_declined_signing_key_ask_issues_without_the_key() {
    let http = FakeHttp {
        status: 200,
        body: br#"{"credential":"eyJhbGciOiJFUzI1NiJ9.payload.sig"}"#.to_vec(),
        sent: std::sync::Mutex::new(Vec::new()),
        last_headers: std::sync::Mutex::new(Vec::new()),
    };
    let issued = request_credential(
        &http,
        &RefusingKeystoreHost(|| HostError::Declined),
        &test_metadata(),
        &test_token(),
        "UniversityDegree",
        "flow-1",
        None,
        Some("nonce-1"),
    )
    .await
    .expect("the issuance");
    assert!(issued.credential.is_some());
    let request: Value = serde_json::from_slice(&http.last_sent()).expect("the request");
    let jwt = request["proofs"]["jwt"][0].as_str().expect("the proof jwt");
    let header = jwt.split('.').next().expect("the header");
    let header: Value =
        serde_json::from_slice(&jose_rs::base64url::decode(header).expect("base64url"))
            .expect("the JOSE header");
    assert!(header.get("jwk").is_none(), "{header}");
}

#[tokio::test]
async fn a_deferred_credential_answer_names_the_transaction() {
    let http = FakeHttp {
        status: 200,
        body: br#"{"transaction_id":"tx-1","interval":5}"#.to_vec(),
        sent: std::sync::Mutex::new(Vec::new()),
        last_headers: std::sync::Mutex::new(Vec::new()),
    };
    let response = request_credential(
        &http,
        &FakeHost,
        &test_metadata(),
        &test_token(),
        "UniversityDegree",
        "flow-1",
        None,
        Some("nonce-1"),
    )
    .await
    .expect("request");
    assert_eq!(response.transaction_id, Some("tx-1".to_owned()));
    assert_eq!(response.interval, Some(5));
}

#[tokio::test]
async fn a_non_200_refuses() {
    let http = FakeHttp {
        status: 400,
        body: Vec::new(),
        sent: std::sync::Mutex::new(Vec::new()),
        last_headers: std::sync::Mutex::new(Vec::new()),
    };
    assert!(matches!(
        request_credential(
            &http,
            &FakeHost,
            &test_metadata(),
            &test_token(),
            "X",
            "flow-1",
            None,
            None
        )
        .await,
        Err(CredentialError::Status(400))
    ));
}

/// An issuer that honours §7.3: reads the request's encryption offer
/// and answers a JWE to the offered key.
struct EncryptingHttp {
    /// The status it answers: 200, or 202 for a deferred issuance (OpenID4VCI 1.0 §8.3).
    status: u16,
    /// The Credential Response it encrypts.
    plaintext: &'static [u8],
}

/// The issuer that answers the credential `encrypted-credential-1`.
const ISSUING: EncryptingHttp = EncryptingHttp {
    status: 200,
    plaintext: br#"{"credential":"encrypted-credential-1"}"#,
};

#[async_trait::async_trait]
impl HttpClient for EncryptingHttp {
    async fn send(&self, request: HttpRequest) -> Result<engine_ports::HttpResponse, HttpError> {
        // The request that offers a key is encrypted to the issuer's key (§8.2).
        let body = jose_rs::jwe::compact::decrypt_with_jwk(
            &request_key(),
            std::str::from_utf8(&request.body).expect("UTF-8"),
        )
        .expect("the request opens with the issuer's key");
        let body: serde_json::Value = serde_json::from_slice(&body).expect("request body json");
        let offer = body["credential_response_encryption"]
            .as_object()
            .expect("the offer is in the request");
        // The 1.0 wire form (§7.3): `alg` + `jwk` + `enc` — the negotiated
        // key-management algorithm rides the OFFER itself (Spherity's issuer
        // reads it and refuses `<missing>`; found in the 20:42 scan's
        // refusal body, #72 round 4 — the earlier pin had it absent).
        assert_eq!(
            offer["alg"], "ECDH-ES",
            "the offer carries the negotiated alg"
        );
        assert_eq!(offer["enc"], "A256GCM");
        assert_eq!(offer["jwk"]["kty"], "EC");

        // The issuer's encrypt: to the wallet's offered public key
        // (ECDH-ES, the 1.0 response-encryption algorithm).
        let jwk: jose_rs::jwk::Jwk =
            serde_json::from_value(offer["jwk"].clone()).expect("offered jwk");
        let mut recipient = jwk.clone();
        recipient.alg = Some("ECDH-ES".to_owned());
        let jwe = jose_rs::jwe::compact::encrypt_with_jwk_header(
            &recipient,
            jose_rs::header::JoseHeader::for_jwe(
                jose_rs::algorithm::JweAlgorithm::EcdhEs,
                jose_rs::algorithm::JweEncryption::A256GCM,
            ),
            self.plaintext,
            jose_rs::algorithm::JweEncryption::A256GCM,
        )
        .expect("issuer encrypt");

        Ok(engine_ports::HttpResponse {
            status: self.status,
            headers: vec![("content-type".to_owned(), "application/jwt".to_owned())],
            body: jwe.into_bytes(),
        })
    }
}

fn negotiated_encryption() -> engine_core::oid4vci::encryption::NegotiatedResponseEncryption {
    engine_core::oid4vci::encryption::negotiate_with_key(
        &engine_core::oid4vci::encryption::ResponseEncryptionConfig {
            alg_values: vec!["ECDH-ES".to_owned()],
            enc_values: vec!["A256GCM".to_owned()],
            required: true,
        },
        // The ES256-first wallet's curve: P-256, the flow's default.
        "P-256",
    )
    .expect("negotiate")
}

#[tokio::test]
async fn an_encrypted_answer_to_the_offer_decrypts() {
    let encryption = negotiated_encryption();
    let response = request_credential(
        &ISSUING,
        &FakeHost,
        &encrypting_metadata(),
        &test_token(),
        "UniversityDegree",
        "flow-1",
        Some(&CredentialRequestAux {
            auxiliary_data_to_issuer: &[],
            auxiliary_data_to_wallet: &[],
            encryption: Some(&encryption),
            dpop: None,
            reissuance_kid: None,
            key_preference: None,
            now_unix: 1_000,
            request_encryption: Default::default(),
            proof_types: None,
            auxiliary_data_expected: &[],
            psc: None,
            jwt_only: false,
            delivers_secret: false,
        }),
        Some("nonce-1"),
    )
    .await
    .expect("request");
    assert_eq!(
        response.credential.as_deref(),
        Some("encrypted-credential-1")
    );
}

#[tokio::test]
async fn a_plain_answer_after_the_offer_refuses() {
    let encryption = negotiated_encryption();
    let http = FakeHttp {
        status: 200,
        body: br#"{"credential":"plain"}"#.to_vec(),
        sent: std::sync::Mutex::new(Vec::new()),
        last_headers: std::sync::Mutex::new(Vec::new()),
    };
    // §7.3: the issuer MUST encrypt when a key was offered. The Go
    // engine accepts the plain answer (P0.6); the Rust core refuses.
    assert!(matches!(
        request_credential(
            &http,
            &FakeHost,
            &encrypting_metadata(),
            &test_token(),
            "UniversityDegree",
            "flow-1",
            Some(&CredentialRequestAux {
                auxiliary_data_to_issuer: &[],
                auxiliary_data_to_wallet: &[],
                encryption: Some(&encryption),
                dpop: None,
                reissuance_kid: None,
                key_preference: None,
                now_unix: 1_000,
                request_encryption: Default::default(),
                proof_types: None,
                auxiliary_data_expected: &[],
                psc: None,
                jwt_only: false,
                delivers_secret: false,
            }),
            Some("nonce-1"),
        )
        .await,
        Err(CredentialError::PlainAfterKeyOffered)
    ));

    // §8.2: a request the wallet cannot encrypt leaves out a key the issuer does not require.
    // It offers none, so the plain answer stands.
    let optional = engine_core::oid4vci::encryption::negotiate_with_key(
        &engine_core::oid4vci::encryption::ResponseEncryptionConfig {
            alg_values: vec!["ECDH-ES".to_owned()],
            enc_values: vec!["A256GCM".to_owned()],
            required: false,
        },
        "P-256",
    )
    .expect("negotiate");
    let response = request_credential(
        &http,
        &FakeHost,
        &test_metadata(),
        &test_token(),
        "UniversityDegree",
        "flow-1",
        Some(&CredentialRequestAux {
            encryption: Some(&optional),
            ..CredentialRequestAux::default()
        }),
        Some("nonce-1"),
    )
    .await
    .expect("the plain answer to a request that offers no key");
    assert_eq!(response.credential.as_deref(), Some("plain"));
    let sent: Value = serde_json::from_slice(&http.last_sent()).expect("the plain request");
    assert!(
        sent.get("credential_response_encryption").is_none(),
        "{sent}"
    );
}

/// A deferred acceptance (202) reads as a 200 does (OpenID4VCI 1.0 §8.3), one row per rule: a JWE
/// opens under the offered key, a plain body after the offer is refused, and a JWE without an
/// offer is refused.
#[tokio::test]
async fn a_deferred_acceptance_follows_the_offered_key() {
    let encryption = negotiated_encryption();
    let offered = CredentialRequestAux {
        encryption: Some(&encryption),
        ..CredentialRequestAux::default()
    };
    let deferring = EncryptingHttp {
        status: 202,
        plaintext: br#"{"transaction_id":"tx-1","interval":5}"#,
    };
    let opened = request_credential(
        &deferring,
        &FakeHost,
        &encrypting_metadata(),
        &test_token(),
        "UniversityDegree",
        "flow-1",
        Some(&offered),
        Some("nonce-1"),
    )
    .await
    .expect("the JWE 202 opens under the offered key");
    assert_eq!(opened.transaction_id.as_deref(), Some("tx-1"));
    assert!(opened.encrypted);

    let answered = |body: &[u8]| FakeHttp {
        status: 202,
        body: body.to_vec(),
        sent: std::sync::Mutex::new(Vec::new()),
        last_headers: std::sync::Mutex::new(Vec::new()),
    };
    let plain = request_credential(
        &answered(br#"{"transaction_id":"tx-1","interval":5}"#),
        &FakeHost,
        &encrypting_metadata(),
        &test_token(),
        "UniversityDegree",
        "flow-1",
        Some(&offered),
        Some("nonce-1"),
    )
    .await;
    assert!(
        matches!(plain, Err(CredentialError::PlainAfterKeyOffered)),
        "{plain:?}"
    );

    let unoffered = request_credential(
        &answered(b"header.key.iv.ciphertext.tag"),
        &FakeHost,
        &test_metadata(),
        &test_token(),
        "UniversityDegree",
        "flow-1",
        None,
        Some("nonce-1"),
    )
    .await;
    assert!(
        matches!(unoffered, Err(CredentialError::EncryptedWithoutKey)),
        "{unoffered:?}"
    );
}

#[tokio::test]
async fn an_encrypted_answer_without_an_offer_refuses() {
    let http = FakeHttp {
        status: 200,
        body: b"header.key.iv.ciphertext.tag".to_vec(),
        sent: std::sync::Mutex::new(Vec::new()),
        last_headers: std::sync::Mutex::new(Vec::new()),
    };
    assert!(matches!(
        request_credential(
            &http,
            &FakeHost,
            &test_metadata(),
            &test_token(),
            "UniversityDegree",
            "flow-1",
            None,
            Some("nonce-1"),
        )
        .await,
        Err(CredentialError::EncryptedWithoutKey)
    ));
}

/// A fake that records the URL it was asked for.
struct RecordingHttp {
    status: u16,
    body: Vec<u8>,
    urls: std::sync::Mutex<Vec<String>>,
}

#[async_trait::async_trait]
impl HttpClient for RecordingHttp {
    async fn send(&self, request: HttpRequest) -> Result<engine_ports::HttpResponse, HttpError> {
        self.urls
            .lock()
            .map(|mut u| u.push(request.url.clone()))
            .ok();
        Ok(engine_ports::HttpResponse {
            status: self.status,
            headers: Vec::new(),
            body: self.body.clone(),
        })
    }
}

#[tokio::test]
async fn the_credential_endpoint_comes_from_the_metadata_not_the_path() {
    // The metadata names its endpoint: the request goes there, never
    // to the constructed `{issuer}/credential` path.
    let metadata = IssuerMetadata {
        credential_endpoint: "https://issuer.example/issue-credential".to_owned(),
        ..test_metadata()
    };
    let http = RecordingHttp {
        status: 200,
        body: br#"{"credential":"jwt-1"}"#.to_vec(),
        urls: std::sync::Mutex::new(Vec::new()),
    };
    request_credential(
        &http,
        &FakeHost,
        &metadata,
        &test_token(),
        "UniversityDegree",
        "flow-1",
        None,
        Some("nonce-1"),
    )
    .await
    .expect("request");
    assert_eq!(
        http.urls.lock().expect("lock").as_slice(),
        ["https://issuer.example/issue-credential"]
    );

    // Without the member: the constructed fallback.
    let http = RecordingHttp {
        status: 200,
        body: br#"{"credential":"jwt-1"}"#.to_vec(),
        urls: std::sync::Mutex::new(Vec::new()),
    };
    request_credential(
        &http,
        &FakeHost,
        &test_metadata(),
        &test_token(),
        "UniversityDegree",
        "flow-1",
        None,
        Some("nonce-1"),
    )
    .await
    .expect("request");
    assert_eq!(
        http.urls.lock().expect("lock").as_slice(),
        ["https://issuer.example/credential"]
    );
}

/// A stateful fake: the nonce endpoint answers the fresh nonce; the
/// credential endpoint fails the first N calls with `invalid_nonce`,
/// then answers the credential.
struct RetryHttp {
    nonce_body: Vec<u8>,
    error_body: Vec<u8>,
    error_status: u16,
    failures: std::sync::atomic::AtomicUsize,
    credential_calls: std::sync::atomic::AtomicUsize,
    nonce_calls: std::sync::atomic::AtomicUsize,
}

impl RetryHttp {
    fn always_invalid_nonce() -> Self {
        Self {
            nonce_body: br#"{"nonce":"fresh-2"}"#.to_vec(),
            error_body: br#"{"error":"invalid_nonce","c_nonce":"fresh-1"}"#.to_vec(),
            error_status: 400,
            failures: std::sync::atomic::AtomicUsize::new(usize::MAX),
            credential_calls: std::sync::atomic::AtomicUsize::new(0),
            nonce_calls: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    fn fail_once() -> Self {
        Self {
            failures: std::sync::atomic::AtomicUsize::new(1),
            ..Self::always_invalid_nonce()
        }
    }

    fn calls(&self, which: &str) -> usize {
        match which {
            "credential" => self
                .credential_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            "nonce" => self.nonce_calls.load(std::sync::atomic::Ordering::SeqCst),
            _ => 0,
        }
    }
}

#[async_trait::async_trait]
impl HttpClient for RetryHttp {
    async fn send(&self, request: HttpRequest) -> Result<engine_ports::HttpResponse, HttpError> {
        match request.purpose {
            FetchPurpose::Nonce => {
                self.nonce_calls
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Ok(engine_ports::HttpResponse {
                    status: 200,
                    headers: Vec::new(),
                    body: self.nonce_body.clone(),
                })
            }
            FetchPurpose::Credential => {
                self.credential_calls
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let failed = self.failures.load(std::sync::atomic::Ordering::SeqCst) > 0;
                self.failures
                    .fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
                if failed {
                    Ok(engine_ports::HttpResponse {
                        status: self.error_status,
                        headers: Vec::new(),
                        body: self.error_body.clone(),
                    })
                } else {
                    Ok(engine_ports::HttpResponse {
                        status: 200,
                        headers: Vec::new(),
                        body: br#"{"credential":"jwt-1"}"#.to_vec(),
                    })
                }
            }
            _ => panic!("unexpected fetch purpose: {:?}", request.purpose),
        }
    }
}

fn metadata_with_nonce_endpoint() -> IssuerMetadata {
    IssuerMetadata {
        credential_response_encryption: None,
        nonce_endpoint: Some("https://issuer.example/nonce".to_owned()),
        ..test_metadata()
    }
}

#[tokio::test]
async fn an_invalid_nonce_retries_once_with_the_endpoint_nonce_and_succeeds() {
    let http = RetryHttp::fail_once();
    let response = request_credential_with_retry(
        &http,
        &FakeHost,
        &metadata_with_nonce_endpoint(),
        &test_token(),
        "UniversityDegree",
        "flow-1",
        None,
        Some("nonce-1"),
    )
    .await
    .expect("retry succeeds");
    assert_eq!(response.credential.as_deref(), Some("jwt-1"));
    // The initial nonce came from the endpoint; the retry refreshed it
    // from the endpoint again (preferred over the error body's
    // c_nonce, per §7).
    assert_eq!(http.calls("nonce"), 2);
    assert_eq!(http.calls("credential"), 2);
}

#[tokio::test]
async fn an_invalid_nonce_after_the_retry_is_terminal() {
    let http = RetryHttp::always_invalid_nonce();
    assert!(matches!(
        request_credential_with_retry(
            &http,
            &FakeHost,
            &metadata_with_nonce_endpoint(),
            &test_token(),
            "UniversityDegree",
            "flow-1",
            None,
            Some("nonce-1"),
        )
        .await,
        Err(CredentialError::InvalidNonce { .. })
    ));
    assert_eq!(http.calls("credential"), 2);
}

#[tokio::test]
async fn a_c_nonce_carrying_error_body_triggers_the_retry_without_a_nonce_endpoint() {
    // P0.6: any error body carrying a refreshed c_nonce is retryable,
    // and without an advertised endpoint the body's c_nonce is the
    // fallback source.
    let http = RetryHttp::fail_once();
    // With no endpoint, the fresh nonce comes from the body.
    let mut http = http;
    http.nonce_body = Vec::new(); // unused; the endpoint is never called
    let response = request_credential_with_retry(
        &http,
        &FakeHost,
        &test_metadata(),
        &test_token(),
        "UniversityDegree",
        "flow-1",
        None,
        Some("nonce-1"),
    )
    .await
    .expect("retry succeeds");
    assert_eq!(response.credential.as_deref(), Some("jwt-1"));
    assert_eq!(http.calls("nonce"), 0);
    assert_eq!(http.calls("credential"), 2);
}

/// A 202 whose body refreshes `c_nonce` retries with that nonce, as `main` read it, before the
/// `transaction_id` defers the credential.
#[tokio::test]
async fn a_deferred_acceptance_that_refreshes_the_nonce_retries() {
    let http = RetryHttp {
        error_body: br#"{"transaction_id":"tx-1","c_nonce":"fresh-1"}"#.to_vec(),
        error_status: 202,
        ..RetryHttp::fail_once()
    };
    let response = request_credential_with_retry(
        &http,
        &FakeHost,
        &test_metadata(),
        &test_token(),
        "UniversityDegree",
        "flow-1",
        None,
        Some("nonce-1"),
    )
    .await
    .expect("the retry issues");
    assert_eq!(response.credential.as_deref(), Some("jwt-1"));
    assert_eq!(http.calls("credential"), 2);
}

struct TestRng;
impl engine_ports::Rng for TestRng {
    fn fill(&self, buf: &mut [u8]) -> bool {
        for (i, b) in buf.iter_mut().enumerate() {
            *b = i as u8;
        }
        true
    }
}

#[tokio::test]
async fn a_dpop_bound_token_authorizes_the_credential_request_with_a_proof() {
    // A DPoP-bound token: the credential request carries the DPoP
    // scheme and a fresh `ath`-bound proof, signed with the same
    // key that proved the token request.
    let key = engine_core::oid4vci::dpop::DpopKey::generate(
        engine_core::oid4vci::key_algorithm::KeyAlgorithm::Es256,
    )
    .expect("keygen");
    let token = TokenResponse {
        access_token: "at-dpop".to_owned(),
        token_type: "DPoP".to_owned(),
        ..test_token()
    };
    // A recording fake that also captures headers.
    struct HeaderHttp {
        status: u16,
        body: Vec<u8>,
        headers: std::sync::Mutex<Vec<Vec<(String, String)>>>,
    }
    #[async_trait::async_trait]
    impl HttpClient for HeaderHttp {
        async fn send(
            &self,
            request: HttpRequest,
        ) -> Result<engine_ports::HttpResponse, HttpError> {
            self.headers
                .lock()
                .map(|mut h| h.push(request.headers.clone()))
                .ok();
            Ok(engine_ports::HttpResponse {
                status: self.status,
                headers: Vec::new(),
                body: self.body.clone(),
            })
        }
    }
    let http = HeaderHttp {
        status: 200,
        body: br#"{"credential":"jwt-1"}"#.to_vec(),
        headers: std::sync::Mutex::new(Vec::new()),
    };

    let aux = CredentialRequestAux {
        auxiliary_data_to_issuer: &[],
        auxiliary_data_to_wallet: &[],
        encryption: None,
        reissuance_kid: None,
        key_preference: None,
        now_unix: 1_000,
        dpop: Some(ResourceDpop {
            flow_id: "flow-1",
            key_id: None,
            key: &key,
            // Unconstrained (RFC 9449 §5.1: these tests run no published
            // list): the client-held proof passes as signed.
            algorithms: &[],
            rng: &TestRng,
            now_unix: 1_000,
            dpop_nonce: None,
        }),
        request_encryption: Default::default(),
        proof_types: None,
        auxiliary_data_expected: &[],
        psc: None,
        jwt_only: false,
        delivers_secret: false,
    };
    request_credential(
        &http,
        &FakeHost,
        &test_metadata(),
        &token,
        "X",
        "flow-1",
        Some(&aux),
        None,
    )
    .await
    .expect("request");

    let headers = http.headers.lock().expect("lock");
    assert_eq!(headers.len(), 1);
    let authorization = headers[0]
        .iter()
        .find(|(n, _)| n == "authorization")
        .map(|(_, v)| v.clone());
    assert_eq!(authorization.as_deref(), Some("DPoP at-dpop"));
    let proof = headers[0]
        .iter()
        .find(|(n, _)| n == "DPoP")
        .map(|(_, v)| v.clone())
        .expect("a DPoP header");
    let payload = proof.split('.').nth(1).unwrap_or_default();
    let decoded = jose_rs::base64url::decode(payload).expect("base64url");
    let claims: serde_json::Value = serde_json::from_slice(&decoded).expect("claims");
    assert_eq!(claims["ath"], engine_core::oid4vci::dpop::ath_of("at-dpop"));
    assert_eq!(claims["htm"], "POST");
    assert_eq!(claims["htu"], "https://issuer.example/credential");
}

/// A host whose device key answers the DPoP ask with a proof the test
/// built — the client-held mode (go-wallet-backend#317's shape).
struct ProvingHost {
    /// The proof to answer with.
    answer: String,
    /// The asks it received.
    asks: std::sync::Mutex<Vec<engine_ports::DpopProofParams>>,
}

#[async_trait::async_trait]
impl Host for ProvingHost {
    async fn request_sign(&self, _p: SignParams) -> Result<SignResult, HostError> {
        Ok(SignResult {
            signature: vec![0xde, 0xad, 0xbe, 0xef],
        })
    }
    async fn request_match(
        &self,
        _params: engine_ports::MatchParams,
    ) -> Result<engine_ports::MatchResult, HostError> {
        Err(HostError::Cannot("no match in the test".to_owned()))
    }
    async fn request_consent(
        &self,
        _p: engine_ports::ConsentParams,
    ) -> Result<engine_ports::ConsentResult, HostError> {
        Err(HostError::Cannot("no consent in the test".to_owned()))
    }
    async fn request_tx_code(&self, _f: &str) -> Result<String, HostError> {
        Ok("1234".to_owned())
    }
    async fn open_authorization(&self, _f: &str, _u: &str) -> Result<(), HostError> {
        Ok(())
    }
    fn progress(&self, _f: &str, _s: &str, _d: Option<String>) {}
    async fn request_dpop_proof(
        &self,
        params: engine_ports::DpopProofParams,
    ) -> Result<engine_ports::DpopProofResult, HostError> {
        self.asks.lock().expect("lock").push(params);
        Ok(engine_ports::DpopProofResult {
            proof: self.answer.clone(),
        })
    }
}

/// A resource request — every proof AFTER the token — refuses a host
/// proof that matches none of the algorithms negotiated with the AS
/// (RFC 9449 §5.1): the DPoP-bound token is bound to the key that
/// proofed the token request (§4.3), so a key change here breaks the
/// binding — a flow error, never a silent switch to the engine-held
/// key, and never a request sent for the issuer to reject (issue #404).
#[tokio::test]
async fn a_mismatching_client_held_proof_after_the_token_fails_the_credential_request() {
    // The host holds a P-256 device key: its proof is ES256.
    let answer = engine_core::oid4vci::dpop::DpopKey::generate(
        engine_core::oid4vci::key_algorithm::KeyAlgorithm::Es256,
    )
    .expect("keygen")
    .proof(
        &TestRng,
        "POST",
        "https://issuer.example/credential",
        Some("at-dpop"),
        None,
        1_000,
    )
    .expect("proof");
    let host = ProvingHost {
        answer,
        asks: std::sync::Mutex::new(Vec::new()),
    };
    // The flow's engine-held key exists — the refusal must NOT take it
    // (that would re-key the DPoP binding mid-flow).
    let key = engine_core::oid4vci::dpop::DpopKey::generate(
        engine_core::oid4vci::key_algorithm::KeyAlgorithm::Es256,
    )
    .expect("keygen");
    let token = TokenResponse {
        access_token: "at-dpop".to_owned(),
        token_type: "DPoP".to_owned(),
        ..test_token()
    };
    let http = FakeHttp {
        status: 200,
        body: br#"{"credential":"jwt-1"}"#.to_vec(),
        sent: std::sync::Mutex::new(Vec::new()),
        last_headers: std::sync::Mutex::new(Vec::new()),
    };
    let aux = CredentialRequestAux {
        now_unix: 1_000,
        // The AS advertised ES384 only (RFC 9449 §5.1): the host's
        // P-256 proof matches none of the negotiated algorithms.
        dpop: Some(ResourceDpop {
            flow_id: "flow-1",
            key_id: None,
            key: &key,
            algorithms: &[engine_core::oid4vci::key_algorithm::KeyAlgorithm::Es384],
            rng: &TestRng,
            now_unix: 1_000,
            dpop_nonce: None,
        }),
        ..CredentialRequestAux::default()
    };
    let refusal = request_credential(
        &http,
        &host,
        &test_metadata(),
        &token,
        "X",
        "flow-1",
        Some(&aux),
        None,
    )
    .await;
    // The credential request refuses — never a request sent for the
    // issuer to reject over a proof the AS would refuse.
    assert!(matches!(refusal, Err(CredentialError::ProofAlgorithm(_))));
    assert!(
        http.sent.lock().expect("lock").is_empty(),
        "nothing was sent: the proof never reached the issuer"
    );
    // The ask carried the negotiated list (RFC 9449 §5.1).
    let asks = host.asks.lock().expect("lock");
    assert_eq!(asks.len(), 1);
    assert_eq!(asks[0].algorithms, ["ES384"]);
}

#[tokio::test]
async fn a_dpop_nonce_demand_on_the_credential_endpoint_is_retried_with_the_fresh_nonce() {
    // The resource server may demand its own DPoP nonce (RFC 9449
    // §8.1): the first credential request answers 401
    // `use_dpop_nonce` with a fresh `DPoP-Nonce` header, and the
    // retried proof carries that nonce.
    struct NonceHttp {
        responses: Vec<engine_ports::HttpResponse>,
        headers: std::sync::Mutex<Vec<Vec<(String, String)>>>,
    }
    #[async_trait::async_trait]
    impl HttpClient for NonceHttp {
        async fn send(
            &self,
            request: HttpRequest,
        ) -> Result<engine_ports::HttpResponse, HttpError> {
            let index = {
                let mut calls = self.headers.lock().expect("lock");
                let index = calls.len();
                calls.push(request.headers.clone());
                index
            };
            Ok(self
                .responses
                .get(index)
                .cloned()
                .unwrap_or_else(|| engine_ports::HttpResponse {
                    status: 200,
                    headers: Vec::new(),
                    body: br#"{"credential":"jwt-1"}"#.to_vec(),
                }))
        }
    }
    let key = engine_core::oid4vci::dpop::DpopKey::generate(
        engine_core::oid4vci::key_algorithm::KeyAlgorithm::Es256,
    )
    .expect("keygen");
    let token = TokenResponse {
        access_token: "at-dpop".to_owned(),
        token_type: "DPoP".to_owned(),
        ..test_token()
    };
    let http = NonceHttp {
        responses: vec![engine_ports::HttpResponse {
            status: 401,
            headers: vec![("DPoP-Nonce".to_owned(), "fresh-nonce".to_owned())],
            body: br#"{"error":"invalid_token"}"#.to_vec(),
        }],
        headers: std::sync::Mutex::new(Vec::new()),
    };

    let aux = CredentialRequestAux {
        auxiliary_data_to_issuer: &[],
        auxiliary_data_to_wallet: &[],
        encryption: None,
        reissuance_kid: None,
        key_preference: None,
        now_unix: 1_000,
        dpop: Some(ResourceDpop {
            flow_id: "flow-1",
            key_id: None,
            key: &key,
            // Unconstrained (RFC 9449 §5.1: these tests run no published
            // list): the client-held proof passes as signed.
            algorithms: &[],
            rng: &TestRng,
            now_unix: 1_000,
            dpop_nonce: None,
        }),
        request_encryption: Default::default(),
        proof_types: None,
        auxiliary_data_expected: &[],
        psc: None,
        jwt_only: false,
        delivers_secret: false,
    };
    let response = request_credential(
        &http,
        &FakeHost,
        &test_metadata(),
        &token,
        "X",
        "flow-1",
        Some(&aux),
        None,
    )
    .await
    .expect("the nonce retry succeeds");
    assert_eq!(response.credential.as_deref(), Some("jwt-1"));

    let headers = http.headers.lock().expect("lock");
    assert_eq!(headers.len(), 2, "the request is sent twice");
    let first_proof = headers[0]
        .iter()
        .find(|(n, _)| n == "DPoP")
        .map(|(_, v)| v.clone())
        .expect("the first request carries a proof");
    let second_proof = headers[1]
        .iter()
        .find(|(n, _)| n == "DPoP")
        .map(|(_, v)| v.clone())
        .expect("the retried request carries a proof");
    let decode = |proof: &str| {
        let payload = proof.split('.').nth(1).unwrap_or_default();
        let decoded = jose_rs::base64url::decode(payload).expect("base64url");
        let claims: serde_json::Value = serde_json::from_slice(&decoded).expect("claims");
        claims
    };
    assert!(decode(&first_proof)["nonce"].is_null());
    assert_eq!(decode(&second_proof)["nonce"], "fresh-nonce");
}

#[tokio::test]
async fn the_proof_header_identifies_the_key_with_the_jwk_and_the_thumbprint_kid() {
    // The app holds the signing key, so the engine asks for its
    // public JWK and identifies it in the proof header: the public
    // JWK and the RFC 7638 thumbprint as the `kid` (the SDK's
    // `jose.calculateJwkThumbprint` convention — never a random or
    // conventional name). The proof's `iat` is the Clock's now.
    struct BodyHttp {
        body: std::sync::Mutex<Vec<u8>>,
    }
    #[async_trait::async_trait]
    impl HttpClient for BodyHttp {
        async fn send(
            &self,
            request: HttpRequest,
        ) -> Result<engine_ports::HttpResponse, HttpError> {
            self.body.lock().map(|mut b| *b = request.body.clone()).ok();
            Ok(engine_ports::HttpResponse {
                status: 200,
                headers: Vec::new(),
                body: br#"{"credential":"jwt-1"}"#.to_vec(),
            })
        }
    }
    let host = KeyHost {
        jwk: serde_json::json!({
            "kid": "device-handle",
            "kty": "EC",
            "crv": "P-256",
            "x": "yD-oreWV0aEuPH94c_DGCtOvqIvFujzIoloNCcfjZyY",
            "y": "HO-K1-uhDZXpdSn3U6sxr0792PwurIcGraTFIV4x51k",
        }),
        asks: std::sync::Mutex::new(Vec::new()),
    };
    let http = BodyHttp {
        body: std::sync::Mutex::new(Vec::new()),
    };

    let aux = CredentialRequestAux {
        auxiliary_data_to_issuer: &[],
        auxiliary_data_to_wallet: &[],
        encryption: None,
        reissuance_kid: None,
        key_preference: None,
        now_unix: 1_000,
        dpop: None,
        request_encryption: Default::default(),
        proof_types: None,
        auxiliary_data_expected: &[],
        psc: None,
        jwt_only: false,
        delivers_secret: false,
    };
    let response = request_credential(
        &http,
        &host,
        &test_metadata(),
        &test_token(),
        "X",
        "flow-1",
        Some(&aux),
        Some("nonce-1"),
    )
    .await
    .expect("request");

    let body = http.body.lock().expect("lock").clone();
    let request: serde_json::Value = serde_json::from_slice(&body).expect("body");
    let jwt = request["proofs"]["jwt"][0].as_str().expect("the proof jwt");
    let decode = |part: usize| {
        let payload = jwt.split('.').nth(part).unwrap_or_default();
        jose_rs::base64url::decode(payload).expect("base64url")
    };
    let header: Value = serde_json::from_slice(&decode(0)).expect("the JOSE header");
    let claims: Value = serde_json::from_slice(&decode(1)).expect("the claims");

    // The public JWK rides the header, public members only, with
    // the thumbprint kid and verify-only key ops — and it is the
    // ONLY key identification (exactly one of jwk/kid/x5c).
    // RFC 7638's thumbprint, computed by jose-rs.
    let expected_thumbprint = jose_rs::jwk::thumbprint::thumbprint_sha256(
        &jose_rs::jwk::Jwk::from_json(&host.jwk.to_string()).expect("the JWK"),
    )
    .expect("the thumbprint");
    assert!(!expected_thumbprint.is_empty());
    assert_eq!(header["jwk"]["kty"], "EC");
    assert!(header["jwk"].get("d").is_none());
    assert_eq!(header["jwk"]["kid"], expected_thumbprint);
    let [key] = response.proof_keys.as_slice() else {
        panic!("one proof key")
    };
    assert_eq!(key.thumbprint, expected_thumbprint);
    assert_eq!(key.key_id.as_deref(), Some("device-handle"));
    assert!(header.get("kid").is_none());
    assert!(header.get("x5c").is_none());
    // No `key_ops` in a PROOF header's JWK: a key that is SIGNING with
    // `key_ops: ["verify"]` is semantically contradictory, and a strict
    // issuer rejects the proof (the GDC drive's finding, 1b78321). Pinned
    // here because the #11 merge sweep restored the insert with its
    // conflict resolution and the moved test asserted the wrong shape.
    assert!(
        header["jwk"]
            .get("key_ops")
            .map(serde_json::Value::is_null)
            .unwrap_or(true)
            || header["jwk"].get("key_ops").is_none(),
        "a proof header's JWK carries no key_ops"
    );
    // The iat is the Clock's now, not a placeholder.
    assert_eq!(claims["iat"], 1_000);
}

/// A host that answers a signing key of a key type RFC 7638 §3.2 gives
/// no thumbprint members for: the request REFUSES — never a proof whose
/// key is named by an empty `kid` (#350, the #270 family rule: the
/// algorithm and the identity are data, never defaulted). The
/// `kty`-less shape is the one that reaches the derivation today: a
/// named-but-unknown `kty` (an `AKP` key say) is already refused by the
/// #272 algorithm gate first.
#[tokio::test]
async fn a_proof_key_of_an_unknown_key_type_refuses_the_request() {
    let host = KeyHost {
        jwk: serde_json::json!({
            "crv": "P-256",
            "x": "yD-oreWV0aEuPH94c_DGCtOvqIvFujzIoloNCcfjZyY",
            "y": "HO-K1-uhDZXpdSn3U6sxr0792PwurIcGraTFIV4x51k",
        }),
        asks: std::sync::Mutex::new(Vec::new()),
    };
    let http = FakeHttp {
        status: 200,
        body: br#"{"credential":"jwt-1"}"#.to_vec(),
        sent: std::sync::Mutex::new(Vec::new()),
        last_headers: std::sync::Mutex::new(Vec::new()),
    };
    assert!(
        matches!(
            request_credential(
                &http,
                &host,
                &test_metadata(),
                &test_token(),
                "X",
                "flow-1",
                None,
                Some("nonce-1"),
            )
            .await,
            Err(CredentialError::Thumbprint(_))
        ),
        "a JWK with no key type has no RFC 7638 thumbprint, so no kid"
    );
    // And nothing reached the issuer: the refusal precedes the POST.
    assert!(
        http.sent.lock().expect("lock").is_empty(),
        "no request body was sent to the issuer"
    );
}

/// A host that answers an EC key MISSING a §3.2 member (no `y`): the
/// #272 algorithm gate passes it (it reads `kty` and `crv`), and the
/// kid derivation refuses — never a thumbprint over the members that
/// remain, which would name the key with a kid no other
/// implementation computes (#350).
#[tokio::test]
async fn a_proof_key_missing_a_thumbprint_member_refuses_the_request() {
    let host = KeyHost {
        jwk: serde_json::json!({
            "kty": "EC",
            "crv": "P-256",
            "x": "yD-oreWV0aEuPH94c_DGCtOvqIvFujzIoloNCcfjZyY",
        }),
        asks: std::sync::Mutex::new(Vec::new()),
    };
    let http = FakeHttp {
        status: 200,
        body: br#"{"credential":"jwt-1"}"#.to_vec(),
        sent: std::sync::Mutex::new(Vec::new()),
        last_headers: std::sync::Mutex::new(Vec::new()),
    };
    assert!(
        matches!(
            request_credential(
                &http,
                &host,
                &test_metadata(),
                &test_token(),
                "X",
                "flow-1",
                None,
                Some("nonce-1"),
            )
            .await,
            Err(CredentialError::Thumbprint(_))
        ),
        "an EC JWK without its y coordinate has no RFC 7638 thumbprint"
    );
    assert!(
        http.sent.lock().expect("lock").is_empty(),
        "no request body was sent to the issuer"
    );
}

#[tokio::test]
async fn a_bearer_token_does_not_carry_a_dpop_proof() {
    struct HeaderHttp {
        status: u16,
        body: Vec<u8>,
        headers: std::sync::Mutex<Vec<Vec<(String, String)>>>,
    }
    #[async_trait::async_trait]
    impl HttpClient for HeaderHttp {
        async fn send(
            &self,
            request: HttpRequest,
        ) -> Result<engine_ports::HttpResponse, HttpError> {
            self.headers
                .lock()
                .map(|mut h| h.push(request.headers.clone()))
                .ok();
            Ok(engine_ports::HttpResponse {
                status: self.status,
                headers: Vec::new(),
                body: self.body.clone(),
            })
        }
    }

    let key = engine_core::oid4vci::dpop::DpopKey::generate(
        engine_core::oid4vci::key_algorithm::KeyAlgorithm::Es256,
    )
    .expect("keygen");
    let http = HeaderHttp {
        status: 200,
        body: br#"{"credential":"jwt-1"}"#.to_vec(),
        headers: std::sync::Mutex::new(Vec::new()),
    };
    let aux = CredentialRequestAux {
        auxiliary_data_to_issuer: &[],
        auxiliary_data_to_wallet: &[],
        encryption: None,
        reissuance_kid: None,
        key_preference: None,
        now_unix: 1_000,
        dpop: Some(ResourceDpop {
            flow_id: "flow-1",
            key_id: None,
            key: &key,
            // Unconstrained (RFC 9449 §5.1: these tests run no published
            // list): the client-held proof passes as signed.
            algorithms: &[],
            rng: &TestRng,
            now_unix: 1_000,
            dpop_nonce: None,
        }),
        request_encryption: Default::default(),
        proof_types: None,
        auxiliary_data_expected: &[],
        psc: None,
        jwt_only: false,
        delivers_secret: false,
    };
    // A Bearer token: the Bearer scheme, and no DPoP header even
    // with the key available.
    request_credential(
        &http,
        &FakeHost,
        &test_metadata(),
        &test_token(),
        "X",
        "flow-1",
        Some(&aux),
        None,
    )
    .await
    .expect("request");
    let headers = http.headers.lock().expect("lock");
    let authorization = headers[0]
        .iter()
        .find(|(n, _)| n == "authorization")
        .map(|(_, v)| v.clone());
    assert_eq!(authorization.as_deref(), Some("Bearer at-test"));
    assert!(!headers[0].iter().any(|(n, _)| n == "DPoP"));
}

/// go-wallet-backend#558's twin: every sign ask of one configuration's
/// credential — the signing-key ask and the proof ask — names the
/// configuration, so the client pairs each key (and the credential it
/// binds) with the completion entry carrying the same id. The asks that
/// are not one configuration's (the DPoP proof, the client-auth proof)
/// carry none.
#[tokio::test]
async fn every_configuration_ask_names_its_credential_configuration_id() {
    struct PlainHttp;
    #[async_trait::async_trait]
    impl HttpClient for PlainHttp {
        async fn send(
            &self,
            _request: HttpRequest,
        ) -> Result<engine_ports::HttpResponse, HttpError> {
            Ok(engine_ports::HttpResponse {
                status: 200,
                headers: Vec::new(),
                body: br#"{"credential":"jwt-1"}"#.to_vec(),
            })
        }
    }
    let host = KeyHost {
        jwk: serde_json::json!({
            "kty": "EC",
            "crv": "P-256",
            "x": "yD-oreWV0aEuPH94c_DGCtOvqIvFujzIoloNCcfjZyY",
            "y": "HO-K1-uhDZXpdSn3U6sxr0792PwurIcGraTFIV4x51k",
        }),
        asks: std::sync::Mutex::new(Vec::new()),
    };
    let response = request_credential(
        &PlainHttp,
        &host,
        &test_metadata(),
        &test_token(),
        "UniversityDegree",
        "flow-1",
        None,
        Some("nonce-1"),
    )
    .await
    .expect("request");
    assert_eq!(response.credential.as_deref(), Some("jwt-1"));

    // Every ask names the configuration this credential issues under.
    let asks = host.asks.lock().expect("lock");
    assert!(!asks.is_empty(), "the proof path asked the host");
    for ask in asks.iter() {
        let kind = if ask.sign { "sign" } else { "signing-key" };
        assert_eq!(
            ask.configuration_id.as_deref(),
            Some("UniversityDegree"),
            "the {kind} ask names its credential_configuration_id"
        );
    }
}

// ─── Issue #59: the client-held response key ──────────────────────────────

/// The host that HOLDS the response-encryption pair (issue #59): it
/// answers the key ask with the public half (generated on the host,
/// never the engine), and the decrypt ask with the plaintext it
/// opened with the private half — recording what the engine asked, so
/// the pin can prove the engine relays and never decrypts.
struct ClientKeyHost {
    /// The pair the host generated for the key ask.
    private: std::sync::Mutex<Option<jose_rs::jwk::Jwk>>,
    /// The decrypt asks, recorded: (flow, configuration, deferred, jwe).
    decrypt_asks: std::sync::Mutex<Vec<(String, String, bool, String)>>,
}

#[async_trait::async_trait]
impl Host for ClientKeyHost {
    async fn request_sign(&self, _p: SignParams) -> Result<SignResult, HostError> {
        Ok(SignResult {
            signature: vec![0xde, 0xad, 0xbe, 0xef],
        })
    }
    async fn request_response_encryption_key(
        &self,
        params: engine_ports::ResponseEncryptionKeyParams,
    ) -> Result<engine_ports::ResponseEncryptionKeyResult, HostError> {
        // The pair is generated ON THE HOST: the engine offered nothing,
        // it named the configuration (the #558 pairing) AND the
        // negotiated pair (the §7.3 alg/enc the engine resolved).
        assert_eq!(
            params.credential_configuration_id, "UniversityDegree",
            "the key ask names its configuration (the #558 pairing)"
        );
        assert_eq!(
            params.alg, "ECDH-ES",
            "the key ask carries the negotiated alg"
        );
        assert_eq!(
            params.enc, "A256GCM",
            "the key ask carries the negotiated enc"
        );
        let private = jose_rs::jwk::generate::generate_ec("P-256")
            .map_err(|_| HostError::Cannot("the host cannot generate a pair".to_owned()))?;
        let public: serde_json::Value =
            serde_json::from_str(&private.to_public_jwk().to_json().map_err(|_| {
                HostError::Cannot("the host cannot serialize its public JWK".to_owned())
            })?)
            .map_err(|_| HostError::Cannot("the public JWK is not JSON".to_owned()))?;
        *self.private.lock().expect("lock") = Some(private);
        Ok(engine_ports::ResponseEncryptionKeyResult { public_jwk: public })
    }
    async fn request_decrypt_credential_response(
        &self,
        params: engine_ports::DecryptCredentialResponseParams,
    ) -> Result<engine_ports::DecryptCredentialResponseResult, HostError> {
        self.decrypt_asks.lock().expect("lock").push((
            params.flow_id.clone(),
            params.credential_configuration_id.clone(),
            params.deferred,
            params.jwe.clone(),
        ));
        let private = self
            .private
            .lock()
            .expect("lock")
            .clone()
            .ok_or_else(|| HostError::Cannot("no pair was generated".to_owned()))?;
        let mut private = private;
        private.alg = Some("ECDH-ES".to_owned());
        let plaintext = jose_rs::jwe::compact::decrypt_with_jwk(&private, &params.jwe)
            .map_err(|err| HostError::Cannot(format!("the host decrypt failed: {err}")))?;
        let response: Value = serde_json::from_slice(&plaintext)
            .map_err(|_| HostError::Cannot("the plaintext is not JSON".to_owned()))?;
        Ok(engine_ports::DecryptCredentialResponseResult { response })
    }
    async fn request_match(
        &self,
        _params: engine_ports::MatchParams,
    ) -> Result<engine_ports::MatchResult, HostError> {
        Err(HostError::Cannot("no match in the test".to_owned()))
    }
    async fn request_consent(
        &self,
        _p: engine_ports::ConsentParams,
    ) -> Result<engine_ports::ConsentResult, HostError> {
        Err(HostError::Cannot("no consent in the test".to_owned()))
    }
    async fn request_tx_code(&self, _f: &str) -> Result<String, HostError> {
        Ok("1234".to_owned())
    }
    async fn open_authorization(&self, _f: &str, _u: &str) -> Result<(), HostError> {
        Ok(())
    }
    fn progress(&self, _f: &str, _s: &str, _d: Option<String>) {}
}

/// Issue #59: a host that answers the key ask holds the pair, so the
/// JWE the issuer answers opens ON THE HOST — the engine relays the
/// JWE (one decrypt ask, `deferred: false`, the #558 configuration
/// pairing) and parses the JSON the host returns. The engine never
/// holds the private half; a `to_wallet` secret (the ssc seed) reaches
/// the wallet and only the wallet.
#[tokio::test]
async fn a_client_held_key_opens_the_response_through_the_decrypt_ask() {
    let host = ClientKeyHost {
        private: std::sync::Mutex::new(None),
        decrypt_asks: std::sync::Mutex::new(Vec::new()),
    };
    // The negotiation runs THROUGH the host's key ask (#59):
    // negotiate_with_host falls back to the engine-held pair only when
    // the host refuses — this one answers.
    let encryption = engine_core::oid4vci::encryption::negotiate_with_host(
        &host,
        "flow-1",
        "UniversityDegree",
        &engine_core::oid4vci::encryption::ResponseEncryptionConfig {
            alg_values: vec!["ECDH-ES".to_owned()],
            enc_values: vec!["A256GCM".to_owned()],
            required: true,
        },
        // The issuer's flag alone: no delivery advertisement in this
        // fixture, so required is the flag (WMP OpenID4x 3.1.5.1).
        true,
        // The ES256-first wallet's curve: the flow's P-256 default.
        "P-256",
    )
    .await
    .expect("negotiate");
    assert!(
        encryption.key.is_client(),
        "the host answered the key ask: the pair is client-held"
    );

    // EncryptingHttp encrypts to whatever public JWK the offer carries
    // — the HOST's, here.
    let response = request_credential(
        &ISSUING,
        &host,
        &encrypting_metadata(),
        &test_token(),
        "UniversityDegree",
        "flow-1",
        Some(&CredentialRequestAux {
            auxiliary_data_to_issuer: &[],
            auxiliary_data_to_wallet: &[],
            encryption: Some(&encryption),
            dpop: None,
            reissuance_kid: None,
            key_preference: None,
            now_unix: 1_000,
            request_encryption: Default::default(),
            proof_types: None,
            auxiliary_data_expected: &[],
            psc: None,
            jwt_only: false,
            delivers_secret: false,
        }),
        Some("nonce-1"),
    )
    .await
    .expect("request");
    assert_eq!(
        response.credential.as_deref(),
        Some("encrypted-credential-1")
    );
    assert!(
        response.encrypted,
        "the response's encrypted-arrival flag is set (the completion's #59 relay)"
    );

    // One decrypt ask, relayed to the host, `deferred: false`, the
    // configuration named (#558's pairing) — and the engine never
    // decrypted in-process (the ask carries the issuer's JWE).
    let asks = host.decrypt_asks.lock().expect("lock");
    assert_eq!(asks.len(), 1, "exactly one decrypt ask");
    let (flow, configuration, deferred, jwe) = &asks[0];
    assert_eq!(flow, "flow-1");
    assert_eq!(configuration, "UniversityDegree");
    assert!(!deferred, "the direct response is not deferred");
    assert_eq!(
        jwe.split('.').count(),
        5,
        "the ask relays the issuer's compact JWE"
    );
}

/// Issue #59's legacy fallback: a host that REFUSES the key ask (the
/// pre-#59 hosts, the trait's default) keeps the flow working — the
/// engine-held ephemeral pair decrypts in-process, exactly as before.
#[tokio::test]
async fn a_refusing_host_keeps_the_engine_held_pair() {
    let host = FakeHost;
    let encryption = engine_core::oid4vci::encryption::negotiate_with_host(
        &host,
        "flow-1",
        "UniversityDegree",
        &engine_core::oid4vci::encryption::ResponseEncryptionConfig {
            alg_values: vec!["ECDH-ES".to_owned()],
            enc_values: vec!["A256GCM".to_owned()],
            required: true,
        },
        // The issuer's flag alone: no delivery advertisement in this
        // fixture, so required is the flag (WMP OpenID4x 3.1.5.1).
        true,
        // The ES256-first wallet's curve: the flow's P-256 default.
        "P-256",
    )
    .await
    .expect("negotiate");
    assert!(
        !encryption.key.is_client(),
        "the refusing host falls back to the engine-held pair"
    );
    // And the engine-held pair still decrypts (the pre-#59 path).
    let response = request_credential(
        &ISSUING,
        &FakeHost,
        &encrypting_metadata(),
        &test_token(),
        "UniversityDegree",
        "flow-1",
        Some(&CredentialRequestAux {
            auxiliary_data_to_issuer: &[],
            auxiliary_data_to_wallet: &[],
            encryption: Some(&encryption),
            dpop: None,
            reissuance_kid: None,
            key_preference: None,
            now_unix: 1_000,
            request_encryption: Default::default(),
            proof_types: None,
            auxiliary_data_expected: &[],
            psc: None,
            jwt_only: false,
            delivers_secret: false,
        }),
        Some("nonce-1"),
    )
    .await
    .expect("request");
    assert_eq!(
        response.credential.as_deref(),
        Some("encrypted-credential-1")
    );
}

// ─── §11.3: the Credential Request itself encrypted to the issuer's key ───

/// §11.3: an issuer publishing `credential_request_encryption` gets its
/// Credential Request as a JWE encrypted to the advertised key — Spherity's
/// requirement ("to prevent the response-encryption key from being
/// substituted by an attacker"; their `invalid_encryption_parameters`
/// refusal of the plain request, the 20:13 scan's body log). The request
/// body IS the JWE; the header names the issuer key by its `kid`; the
/// configuration id and the proofs ride the encrypted plaintext.
#[tokio::test]
async fn an_issuer_publishing_request_encryption_gets_an_encrypted_request() {
    let mut metadata = test_metadata();
    metadata.credential_request_encryption = Some(serde_json::json!({
        "jwks": {
            "keys": [{
                "kty": "EC", "crv": "P-256",
                // The issuer's public half; the engine encrypts to it.
                "x": "PrFW9c4Y65Xu5lpKLRCpWs09L-0Ncls6CzjsbLphBeE",
                "y": "pwtQj6DVTT2vH87uqzLmRBhGlVVeK7Pk9iu5liBzttw",
                "kid": "test-issuer-key", "use": "enc", "alg": "ECDH-ES"
            }]
        },
        "enc_values_supported": ["A256GCM", "A128GCM"],
        "encryption_required": false
    }));
    let http = FakeHttp {
        status: 200,
        body: br#"{"credential":"plain-credential-1"}"#.to_vec(),
        sent: std::sync::Mutex::new(Vec::new()),
        last_headers: std::sync::Mutex::new(Vec::new()),
    };
    let response = request_credential(
        &http,
        &FakeHost,
        &metadata,
        &test_token(),
        "UniversityDegree",
        "flow-1",
        None,
        Some("nonce-1"),
    )
    .await
    .expect("request");

    // The sent body: a compact JWE (five dot-separated parts), never
    // plain JSON.
    let sent = String::from_utf8_lossy(&http.last_sent()).into_owned();
    assert_eq!(
        sent.split('.').count(),
        5,
        "the credential request is a compact JWE: {sent}"
    );
    assert!(
        !sent.starts_with('{'),
        "the request body is not plain JSON: {sent}"
    );

    // The wire content type follows the body (§11.3): the JWE rides
    // `application/jwt`, never the plain body's `application/json`.
    let sent_headers = http.last_headers.lock().expect("lock").clone();
    let sent_content_type = sent_headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("content-type"))
        .map(|(_, value)| value.clone())
        .unwrap_or_default();
    assert_eq!(
        sent_content_type, "application/jwt",
        "the encrypted request rides the JWE content type"
    );

    // The JWE header names the issuer's key by its kid (§11.3): the
    // header is the first base64url part; the kid rides it.
    let header = jose_rs::jwe::compact::decode_header(&sent).expect("JWE header");
    assert_eq!(header.kid.as_deref(), Some("test-issuer-key"));
    assert_eq!(header.alg, "ECDH-ES");

    // And the response parses as ever (the plain answer of this fixture).
    assert_eq!(response.credential.as_deref(), Some("plain-credential-1"));
}

// ─── §11.3's failure modes (the regression guards) ────────────────────────

/// §11.3 `encryption_required: true` with an UNSATISFIABLE config (a key set
/// with no EC encryption key): the request FAILS — never the plain body the
/// issuer's required flag would refuse. A demanded encryption is not
/// negotiable down to plain.
#[tokio::test]
async fn a_required_but_unsatisfiable_request_encryption_fails_the_request() {
    let mut metadata = test_metadata();
    metadata.credential_request_encryption = Some(serde_json::json!({
        "jwks": { "keys": [
            { "kty": "OKP", "crv": "X25519", "kid": "not-an-ec-key" }
        ]},
        "enc_values_supported": ["A256GCM"],
        "encryption_required": true
    }));
    let http = FakeHttp {
        status: 200,
        body: br#"{"credential":"plain-credential-1"}"#.to_vec(),
        sent: std::sync::Mutex::new(Vec::new()),
        last_headers: std::sync::Mutex::new(Vec::new()),
    };
    assert!(
        request_credential(
            &http,
            &FakeHost,
            &metadata,
            &test_token(),
            "UniversityDegree",
            "flow-1",
            None,
            Some("nonce-1"),
        )
        .await
        .is_err(),
        "a required but unsatisfiable §11.3 config fails the request"
    );
    // And NOTHING was sent: no plain body ever reached the issuer.
    assert!(
        http.sent.lock().expect("lock").is_empty(),
        "no request body was sent to the issuer"
    );
}

/// §11.3 `encryption_required: false` with an unsatisfiable config: the
/// plain body rides (the issuer takes it or leaves it) — the optional
/// encryption never blocks the flow. The 200 answer parses as ever.
#[tokio::test]
async fn an_optional_unsatisfiable_request_encryption_rides_plain() {
    let mut metadata = test_metadata();
    metadata.credential_request_encryption = Some(serde_json::json!({
        "jwks": { "keys": [
            { "kty": "OKP", "crv": "X25519", "kid": "not-an-ec-key" }
        ]},
        "enc_values_supported": ["A256GCM"],
        "encryption_required": false
    }));
    let http = FakeHttp {
        status: 200,
        body: br#"{"credential":"plain-credential-1"}"#.to_vec(),
        sent: std::sync::Mutex::new(Vec::new()),
        last_headers: std::sync::Mutex::new(Vec::new()),
    };
    let response = request_credential(
        &http,
        &FakeHost,
        &metadata,
        &test_token(),
        "UniversityDegree",
        "flow-1",
        None,
        Some("nonce-1"),
    )
    .await
    .expect("the optional encryption softens to plain");
    // The body rides PLAIN: JSON, the application/json content type.
    let sent = String::from_utf8_lossy(&http.last_sent()).into_owned();
    assert!(sent.starts_with('{'), "the plain body is JSON: {sent}");
    let headers = http.last_headers.lock().expect("lock").clone();
    let content_type = headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("content-type"))
        .map(|(_, value)| value.clone())
        .unwrap_or_default();
    assert_eq!(content_type, "application/json");
    assert_eq!(response.credential.as_deref(), Some("plain-credential-1"));
}

/// §11.3's `alg_values_supported` GATE: an issuer that advertises ONLY
/// algorithms this stack does not implement (RSA-OAEP say) cannot be
/// negotiated down to an unadvertised ECDH-ES — the request fails under
/// the required flag, plain under the optional one. Never a silent
/// algorithm substitution.
#[tokio::test]
async fn an_unimplemented_alg_list_is_not_negotiated_around() {
    let mut metadata = test_metadata();
    metadata.credential_request_encryption = Some(serde_json::json!({
        "jwks": { "keys": [
            { "kty": "EC", "crv": "P-256",
              "x": "PrFW9c4Y65Xu5lpKLRCpWs09L-0Ncls6CzjsbLphBeE",
              "y": "pwtQj6DVTT2vH87uqzLmRBhGlVVeK7Pk9iu5liBzttw",
              "kid": "alg-gated-key", "use": "enc", "alg": "ECDH-ES" }
        ]},
        "alg_values_supported": ["RSA-OAEP"],
        "enc_values_supported": ["A256GCM"],
        "encryption_required": true
    }));
    let http = FakeHttp {
        status: 200,
        body: br#"{"credential":"plain-credential-1"}"#.to_vec(),
        sent: std::sync::Mutex::new(Vec::new()),
        last_headers: std::sync::Mutex::new(Vec::new()),
    };
    assert!(
        request_credential(
            &http,
            &FakeHost,
            &metadata,
            &test_token(),
            "UniversityDegree",
            "flow-1",
            None,
            Some("nonce-1"),
        )
        .await
        .is_err(),
        "an explicit unimplemented alg list is not negotiated around"
    );
    assert!(
        http.sent.lock().expect("lock").is_empty(),
        "nothing was sent to the issuer"
    );
}

// ─── The request-encryption policy (G8) ───────────────────────────────────

/// The issuer's request-encryption metadata, with a usable P-256 key.
fn request_encryption(required: bool) -> serde_json::Value {
    serde_json::json!({
        "jwks": { "keys": [{
            "kty": "EC", "crv": "P-256",
            "x": "PrFW9c4Y65Xu5lpKLRCpWs09L-0Ncls6CzjsbLphBeE",
            "y": "pwtQj6DVTT2vH87uqzLmRBhGlVVeK7Pk9iu5liBzttw",
            "kid": "test-issuer-key", "use": "enc", "alg": "ECDH-ES"
        }]},
        "enc_values_supported": ["A256GCM"],
        "encryption_required": required
    })
}

/// The Go engine encrypts a Credential Request when the issuer requires it, when the request
/// asks for an encrypted response, or when opportunistic encryption is on
/// (go-wallet-backend `internal/engine/oid4vci.go:3254`,
/// `features.disable_opportunistic_request_encryption`).
#[test]
fn the_request_encryption_policy_encrypts_as_the_go_engine_does() {
    use engine_core::oid4vci::encryption::{
        request_body, RequestEncryptionNeed, RequestEncryptionPolicy,
    };
    use RequestEncryptionPolicy::{Opportunistic, WhenNeeded};
    // (policy, required, response encrypted, the content type sent)
    let rows = [
        (Opportunistic, false, false, "application/jwt"),
        (Opportunistic, true, false, "application/jwt"),
        (Opportunistic, false, true, "application/jwt"),
        (WhenNeeded, false, false, "application/json"),
        (WhenNeeded, true, false, "application/jwt"),
        (WhenNeeded, false, true, "application/jwt"),
    ];
    let body = serde_json::json!({ "credential_configuration_id": "UniversityDegree" });
    let offer = negotiated_encryption();
    for (policy, required, response_encrypted, sent) in rows {
        let mut metadata = test_metadata();
        metadata.credential_request_encryption = Some(request_encryption(required));
        let request = request_body(
            &metadata,
            &body,
            RequestEncryptionNeed {
                policy,
                delivers_secret: false,
            },
            response_encrypted.then_some(&offer),
        )
        .expect("a usable key encrypts");
        assert_eq!(
            request.content_type, sent,
            "{policy:?}, required {required}, response encrypted {response_encrypted}"
        );
        let jwe = request.bytes.split(|byte| *byte == b'.').count() == 5;
        assert_eq!(
            jwe,
            sent == "application/jwt",
            "{policy:?}: the body follows its type"
        );
    }
}

/// OpenID4VCI 1.0 §8.2: "Credential Request encryption MUST be used if the
/// credential_response_encryption parameter is included, to prevent it being substituted by an
/// attacker." A request that offers a response key and cannot be encrypted leaves out a key the
/// issuer does not require, and fails for one it requires (§12.2.4's `encryption_required`).
#[test]
fn a_request_that_cannot_be_encrypted_offers_no_response_key() {
    use engine_core::oid4vci::encryption::{
        negotiate_with_key, request_body, RequestBodyError, RequestEncryptionNeed,
        ResponseEncryptionConfig,
    };
    let unencryptable = serde_json::json!({
        "jwks": {"keys": [{"kty": "OKP", "crv": "X25519", "kid": "not-an-ec-key"}]},
        "enc_values_supported": ["A256GCM"],
        "encryption_required": false
    });
    let body = serde_json::json!({ "credential_configuration_id": "UniversityDegree" });
    for config in [None, Some(unencryptable)] {
        let mut metadata = test_metadata();
        metadata.credential_request_encryption = config.clone();
        for required in [false, true] {
            let offer = negotiate_with_key(
                &ResponseEncryptionConfig {
                    alg_values: vec!["ECDH-ES".to_owned()],
                    enc_values: vec!["A256GCM".to_owned()],
                    required,
                },
                "P-256",
            )
            .expect("negotiate");
            let sent = request_body(
                &metadata,
                &body,
                RequestEncryptionNeed::default(),
                Some(&offer),
            );
            let row = format!("{config:?}, response encryption required {required}");
            match (required, sent) {
                (true, Err(RequestBodyError::ResponseKeyUnprotected(_))) => {}
                (false, Ok(request)) => {
                    assert_eq!(request.content_type, "application/json", "{row}");
                    assert!(!request.offers_response_key, "{row}");
                    let sent: serde_json::Value =
                        serde_json::from_slice(&request.bytes).expect("JSON");
                    assert_eq!(sent, body, "{row}: no credential_response_encryption");
                }
                (_, other) => panic!("{row}: {other:?}"),
            }
        }
    }
}

/// The deployment's policy reaches the Credential Request: under `WhenNeeded`, an issuer that
/// publishes request encryption without requiring it gets the plain body.
#[tokio::test]
async fn the_credential_request_follows_the_deployments_policy() {
    let mut metadata = test_metadata();
    metadata.credential_request_encryption = Some(request_encryption(false));
    let http = FakeHttp {
        status: 200,
        body: br#"{"credential":"plain-credential-1"}"#.to_vec(),
        sent: std::sync::Mutex::new(Vec::new()),
        last_headers: std::sync::Mutex::new(Vec::new()),
    };
    let aux = CredentialRequestAux {
        request_encryption: engine_core::oid4vci::encryption::RequestEncryptionPolicy::WhenNeeded,
        ..CredentialRequestAux::default()
    };
    request_credential(
        &http,
        &FakeHost,
        &metadata,
        &test_token(),
        "UniversityDegree",
        "flow-1",
        Some(&aux),
        Some("nonce-1"),
    )
    .await
    .expect("the plain request");
    let sent = String::from_utf8_lossy(&http.last_sent()).into_owned();
    assert!(sent.starts_with('{'), "the plain body is JSON: {sent}");
}

/// privatedata-spec 5A.2: a Secret Value is never logged. A response's `Debug` text holds none of
/// the seeds it delivers, in each member a seed arrives in.
#[test]
fn a_credential_responses_debug_text_holds_no_delivered_seed() {
    const SEED: &str = "c2VjcmV0LXNlZWQtb3BlbmluZw";
    let opening = serde_json::json!([{
        "type": "commitment",
        "path": ["eu.nym_auth.v1", "bsc"],
        "opening": SEED,
    }]);
    let response: CredentialResponse = serde_json::from_value(serde_json::json!({
        "credential": "private-flat",
        "auxiliary_data": opening,
        "credentials": [{"credential": "private-item", "auxiliary_data": opening}],
        "credential_metadata": {"org.siros.secret_seed": SEED, "auxiliary_data": opening},
    }))
    .expect("a credential response");
    let text = format!("{response:?}");
    assert!(!text.contains(SEED), "{text}");
    assert!(!text.contains("private-"), "{text}");
    assert!(text.contains("<redacted>"), "{text}");
}

/// The engine-held response key's `Debug` text writes no private member. Its only key material is
/// the public point: each run of 43 base64url characters, a P-256 coordinate's or scalar's length
/// (RFC 7518 §6.2.1.2, §6.2.2.1), is the public `x` or `y`.
#[test]
fn the_engine_held_response_keys_debug_text_holds_no_private_member() {
    let key =
        engine_core::oid4vci::encryption::EphemeralResponseKey::generate("P-256").expect("keygen");
    let point = [&key.public_jwk["x"], &key.public_jwk["y"]]
        .map(|coordinate| coordinate.as_str().expect("a P-256 coordinate").to_owned());
    let text = format!("{key:?}");
    let runs: Vec<&str> = text
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '_'))
        .filter(|run| run.len() >= 43)
        .collect();
    assert!(!runs.is_empty(), "the public point shows: {text}");
    for run in runs {
        assert!(point.iter().any(|coordinate| coordinate == run), "{text}");
    }
}
