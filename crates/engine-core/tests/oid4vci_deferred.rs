use engine_core::oid4vci::deferred::*;
use engine_core::oid4vci::encryption::RequestEncryptionNeed;
use engine_core::oid4vci::token::TokenResponse;
use engine_core::oid4vci::types::IssuerMetadata;
use engine_ports::{Clock, FetchPurpose, Host, HttpClient, HttpError, HttpRequest};

struct FakeHttp {
    status: u16,
    body: Vec<u8>,
    calls: std::sync::Mutex<usize>,
    sent: std::sync::Mutex<Vec<Vec<u8>>>,
}

impl FakeHttp {
    fn credential_ready() -> Self {
        Self {
            status: 200,
            body: br#"{"credential":"jwt-credential"}"#.to_vec(),
            calls: std::sync::Mutex::new(0),
            sent: std::sync::Mutex::new(Vec::new()),
        }
    }

    fn pending() -> Self {
        Self {
            status: 202,
            body: Vec::new(),
            calls: std::sync::Mutex::new(0),
            sent: std::sync::Mutex::new(Vec::new()),
        }
    }
}

#[async_trait::async_trait]
impl HttpClient for FakeHttp {
    async fn send(&self, _r: HttpRequest) -> Result<engine_ports::HttpResponse, HttpError> {
        let _ = self.calls.lock().map(|mut c| *c += 1);
        assert_eq!(_r.purpose, FetchPurpose::Deferred);
        self.sent.lock().expect("lock").push(_r.body.clone());
        Ok(engine_ports::HttpResponse {
            status: self.status,
            headers: Vec::new(),
            body: self.body.clone(),
        })
    }
}

struct InstantClock;

#[async_trait::async_trait]
impl Clock for InstantClock {
    fn now_unix(&self) -> i64 {
        0
    }
    async fn sleep(&self, _duration_ms: u64) {}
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
/// to it (§9.1).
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
        access_token: "at-deferred".to_owned(),
        token_type: "Bearer".to_owned(),
        expires_in: Some(3600),
        refresh_token: None,
        c_nonce: None,
        nonce: None,
        authorization_details: None,
        dpop_nonce: None,
    }
}

/// A refusing host: the deferred tests poll with Bearer tokens, so
/// no sub-flow ask is ever answered.
struct TestHost;

#[async_trait::async_trait]
impl Host for TestHost {
    async fn request_sign(
        &self,
        _p: engine_ports::SignParams,
    ) -> Result<engine_ports::SignResult, engine_ports::HostError> {
        Err(engine_ports::HostError::Cannot(
            "no keys in the test".to_owned(),
        ))
    }
    async fn request_match(
        &self,
        _p: engine_ports::MatchParams,
    ) -> Result<engine_ports::MatchResult, engine_ports::HostError> {
        Err(engine_ports::HostError::Cannot(
            "no match in the test".to_owned(),
        ))
    }
    async fn request_consent(
        &self,
        _p: engine_ports::ConsentParams,
    ) -> Result<engine_ports::ConsentResult, engine_ports::HostError> {
        Err(engine_ports::HostError::Cannot(
            "no consent in the test".to_owned(),
        ))
    }
    async fn request_tx_code(&self, _f: &str) -> Result<String, engine_ports::HostError> {
        Err(engine_ports::HostError::Cannot(
            "no tx code in the test".to_owned(),
        ))
    }
    async fn open_authorization(&self, _f: &str, _u: &str) -> Result<(), engine_ports::HostError> {
        Ok(())
    }
    fn progress(&self, _f: &str, _s: &str, _d: Option<String>) {}
}

#[tokio::test]
async fn polls_until_the_credential_is_ready() {
    let http = FakeHttp::credential_ready();
    let result = poll_deferred_credential(
        &http,
        &TestHost,
        &InstantClock,
        &test_metadata(),
        &test_token(),
        None,
        "tx-1",
        Some(1),
        &|_| {},
        // Issue #59: the engine-held pair (this test pins the legacy
        // decrypt), no flow-scoped configuration.
        "flow-1",
        None,
        "UniversityDegree",
        RequestEncryptionNeed::default(),
        &[],
    )
    .await
    .expect("credential");
    assert!(result.credential.is_some());
    assert_eq!(*http.calls.lock().expect("lock"), 1);
}

#[tokio::test]
async fn times_out_after_the_max_attempts() {
    let http = FakeHttp::pending();
    let err = poll_deferred_credential(
        &http,
        &TestHost,
        &InstantClock,
        &test_metadata(),
        &test_token(),
        None,
        "tx-2",
        Some(1),
        &|_| {},
        "flow-1",
        None,
        "UniversityDegree",
        RequestEncryptionNeed::default(),
        &[],
    )
    .await
    .expect_err("timeout");
    assert!(matches!(err, DeferredError::Timeout(60)));
    assert_eq!(*http.calls.lock().expect("lock"), 60);
}

#[tokio::test]
async fn a_non_200_non_202_is_terminal() {
    let http = FakeHttp {
        status: 404,
        body: Vec::new(),
        calls: std::sync::Mutex::new(0),
        sent: std::sync::Mutex::new(Vec::new()),
    };
    assert!(matches!(
        poll_deferred_credential(
            &http,
            &TestHost,
            &InstantClock,
            &test_metadata(),
            &test_token(),
            None,
            "tx-3",
            Some(1),
            &|_| {},
            "flow-1",
            None,
            "UniversityDegree",
            RequestEncryptionNeed::default(),
            &[],
        )
        .await,
        Err(DeferredError::Status(404))
    ));
}

/// OpenID4VCI 1.0 §9.1: the Deferred Credential Request names the key its response is encrypted
/// to. §9.2: a request that names one gets an encrypted response, so a plain one is refused.
#[tokio::test]
async fn a_deferred_request_offers_its_key_and_refuses_a_plain_answer() {
    let encryption = engine_core::oid4vci::encryption::negotiate_with_key(
        &engine_core::oid4vci::encryption::ResponseEncryptionConfig {
            alg_values: vec!["ECDH-ES".to_owned()],
            enc_values: vec!["A256GCM".to_owned()],
            required: false,
        },
        "P-256",
    )
    .expect("a pair and a key");
    let http = FakeHttp::credential_ready();
    let refused = poll_deferred_credential(
        &http,
        &TestHost,
        &InstantClock,
        &encrypting_metadata(),
        &test_token(),
        None,
        "tx-4",
        Some(1),
        &|_| {},
        "flow-1",
        Some(&encryption),
        "UniversityDegree",
        RequestEncryptionNeed::default(),
        &[],
    )
    .await
    .expect_err("a plain answer to an offered key");
    assert!(
        matches!(refused, DeferredError::PlainAfterKeyOffered),
        "{refused:?}"
    );
    let sent = String::from_utf8(http.sent.lock().expect("lock")[0].clone()).expect("UTF-8");
    let sent = jose_rs::jwe::compact::decrypt_with_jwk(&request_key(), &sent)
        .expect("§9.1: the request that offers a key is encrypted to the issuer's key");
    let sent: serde_json::Value = serde_json::from_slice(&sent).expect("a JSON request");
    assert_eq!(sent["transaction_id"], "tx-4");
    let mut expected = encryption.key.public_jwk().clone();
    expected["alg"] = serde_json::json!("ECDH-ES");
    assert_eq!(sent["credential_response_encryption"]["jwk"], expected);
    assert_eq!(sent["credential_response_encryption"]["enc"], "A256GCM");
}

/// privatedata-spec 2.5, §5A.2: "A Deferred Credential Response that carries
/// `org.siros.secret_seed`, whether plain or encrypted, MUST be refused".
#[tokio::test]
async fn a_deferred_response_refuses_the_legacy_seed_even_encrypted() {
    let encryption = engine_core::oid4vci::encryption::negotiate_with_key(
        &engine_core::oid4vci::encryption::ResponseEncryptionConfig {
            alg_values: vec!["ECDH-ES".to_owned()],
            enc_values: vec!["A256GCM".to_owned()],
            required: false,
        },
        "P-256",
    )
    .expect("a pair and a key");
    let mut recipient =
        serde_json::from_value::<jose_rs::jwk::Jwk>(encryption.key.public_jwk().clone())
            .expect("the offered key");
    recipient.alg = Some("ECDH-ES".to_owned());
    let plaintext = serde_json::json!({
        "credentials": [{"credential": "c"}],
        "credential_metadata": {"org.siros.secret_seed": {"eu.nym_auth.v1": "00112233445566778899aabbccddeeff"}},
    });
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
        calls: std::sync::Mutex::new(0),
        sent: std::sync::Mutex::new(Vec::new()),
    };
    let refused = poll_deferred_credential(
        &http,
        &TestHost,
        &InstantClock,
        &encrypting_metadata(),
        &test_token(),
        None,
        "tx-5",
        Some(1),
        &|_| {},
        "flow-1",
        Some(&encryption),
        "UniversityDegree",
        RequestEncryptionNeed::default(),
        &[],
    )
    .await
    .expect_err("the legacy seed over a deferred response");
    assert!(matches!(refused, DeferredError::LegacySeed), "{refused:?}");
}
