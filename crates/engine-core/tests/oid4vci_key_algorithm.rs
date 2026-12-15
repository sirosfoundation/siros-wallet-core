//! The wallet key's algorithm, negotiated from what the peer advertises (#272): the OpenID4VCI
//! proof from the configuration's `proof_signing_alg_values_supported`, the DPoP proof from
//! the authorization server's `dpop_signing_alg_values_supported`, and the client assertion
//! following the registered client key.

use std::sync::Mutex;

use engine_core::oid4vci::credential::{request_credential, CredentialError, CredentialRequestAux};
use engine_core::oid4vci::dpop::DpopKey;
use engine_core::oid4vci::key_algorithm::{KeyAlgorithm, KeyAlgorithmError, KeyPreference};
use engine_core::oid4vci::token::TokenResponse;
use engine_core::oid4vci::types::{AsMetadata, IssuerMetadata};
use engine_ports::{
    FetchPurpose, Host, HostError, HttpClient, HttpError, HttpRequest, SignParams, SignResult,
    SigningKeyParams, SigningKeyResult,
};
use serde_json::{json, Value};

/// An issuer that answers every credential request with a credential, recording the bodies.
struct Issuer {
    sent: Mutex<Vec<Vec<u8>>>,
}

#[async_trait::async_trait]
impl HttpClient for Issuer {
    async fn send(&self, request: HttpRequest) -> Result<engine_ports::HttpResponse, HttpError> {
        assert_eq!(request.purpose, FetchPurpose::Credential);
        self.sent.lock().unwrap().push(request.body.clone());
        Ok(engine_ports::HttpResponse {
            status: 200,
            headers: Vec::new(),
            body: br#"{"credential":"eyJhbGciOiJFUzM4NCJ9.e30.sig"}"#.to_vec(),
        })
    }
}

/// A host holding one key, `jwk`, recording the algorithm of every ask.
struct KeyHost {
    jwk: Value,
    key_asks: Mutex<Vec<String>>,
    sign_asks: Mutex<Vec<String>>,
}

impl KeyHost {
    fn new(jwk: Value) -> Self {
        Self {
            jwk,
            key_asks: Mutex::new(Vec::new()),
            sign_asks: Mutex::new(Vec::new()),
        }
    }
}

#[async_trait::async_trait]
impl Host for KeyHost {
    async fn request_sign(&self, params: SignParams) -> Result<SignResult, HostError> {
        self.sign_asks.lock().unwrap().push(params.algorithm);
        Ok(SignResult {
            signature: vec![0x11; 96],
        })
    }
    async fn request_signing_key(
        &self,
        params: SigningKeyParams,
    ) -> Result<SigningKeyResult, HostError> {
        self.key_asks.lock().unwrap().push(params.algorithm);
        Ok(SigningKeyResult {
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

fn p256_jwk() -> Value {
    json!({"kty": "EC", "crv": "P-256", "x": "AQ", "y": "Ag"})
}

fn p384_jwk() -> Value {
    json!({"kty": "EC", "crv": "P-384", "x": "AQ", "y": "Ag"})
}

/// Issuer metadata with one configuration, `pid`, whose `jwt` proof type accepts `algs`.
fn metadata(algs: Value) -> IssuerMetadata {
    IssuerMetadata {
        credential_response_encryption: None,
        credential_request_encryption: None,
        nonce_endpoint: None,
        deferred_credential_endpoint: None,
        credential_endpoint: "https://issuer.example/credential".to_owned(),
        token_endpoint: String::new(),
        notification_endpoint: String::new(),
        credential_issuer: "https://issuer.example".to_owned(),
        authorization_servers: Vec::new(),
        credential_configurations: json!({
            "pid": {
                "format": "dc+sd-jwt",
                "proof_types_supported": {"jwt": {"proof_signing_alg_values_supported": algs}}
            }
        }),
        signed_metadata: None,
        is_signed: false,
        raw: Vec::new(),
        batch_credential_issuance: None,
        envelope_key_material: None,
    }
}

fn token() -> TokenResponse {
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

/// The header of the first proof the request `body` carries.
fn proof_header(body: &[u8]) -> Value {
    let body: Value = serde_json::from_slice(body).unwrap();
    let proof = body["proofs"]["jwt"][0].as_str().unwrap();
    let header = proof.split('.').next().unwrap();
    let header = base64_url_decode(header);
    serde_json::from_slice(&header).unwrap()
}

fn base64_url_decode(text: &str) -> Vec<u8> {
    let value = |c: u8| match c {
        b'A'..=b'Z' => c - b'A',
        b'a'..=b'z' => c - b'a' + 26,
        b'0'..=b'9' => c - b'0' + 52,
        b'-' => 62,
        _ => 63,
    };
    let mut bits = 0u32;
    let mut count = 0;
    let mut out = Vec::new();
    for c in text.bytes() {
        bits = (bits << 6) | u32::from(value(c));
        count += 6;
        if count >= 8 {
            count -= 8;
            out.push((bits >> count) as u8);
        }
    }
    out
}

async fn request(
    issuer: &Issuer,
    host: &KeyHost,
    algs: Value,
    preference: Option<&KeyPreference>,
) -> Result<(), CredentialError> {
    let aux = CredentialRequestAux {
        key_preference: preference,
        ..CredentialRequestAux::default()
    };
    request_credential(
        issuer,
        host,
        &metadata(algs),
        &token(),
        "pid",
        "flow-1",
        Some(&aux),
        Some("nonce-1"),
    )
    .await
    .map(|_| ())
}

/// The OpenID4VCI 1.0 issuer metadata example (Section 12.2.4, Appendix I): a configuration
/// whose `jwt` proofs accept `["ES256"]` gets an ES256 proof.
#[tokio::test]
async fn the_spec_example_configuration_gets_an_es256_proof() {
    let issuer = Issuer {
        sent: Mutex::new(Vec::new()),
    };
    let host = KeyHost::new(p256_jwk());
    request(&issuer, &host, json!(["ES256"]), None)
        .await
        .unwrap();
    let header = proof_header(&issuer.sent.lock().unwrap()[0]);
    assert_eq!(header["alg"], "ES256");
    assert_eq!(*host.key_asks.lock().unwrap(), ["ES256"]);
    assert_eq!(*host.sign_asks.lock().unwrap(), ["ES256"]);
}

/// An issuer that accepts ES384 only gets an ES384 proof over a P-384 key: the key ask, the
/// sign ask and the proof header all name ES384.
#[tokio::test]
async fn an_es384_issuer_gets_an_es384_proof() {
    let issuer = Issuer {
        sent: Mutex::new(Vec::new()),
    };
    let host = KeyHost::new(p384_jwk());
    request(&issuer, &host, json!(["ES384"]), None)
        .await
        .unwrap();
    let header = proof_header(&issuer.sent.lock().unwrap()[0]);
    assert_eq!(header["alg"], "ES384");
    assert_eq!(header["jwk"]["crv"], "P-384");
    assert_eq!(*host.key_asks.lock().unwrap(), ["ES384"]);
    assert_eq!(*host.sign_asks.lock().unwrap(), ["ES384"]);
}

/// An issuer that accepts both gets the wallet's preference: ES256 by default, ES384 for a
/// wallet that prefers it.
#[tokio::test]
async fn the_wallet_preference_orders_what_the_issuer_accepts() {
    let issuer = Issuer {
        sent: Mutex::new(Vec::new()),
    };
    let host = KeyHost::new(p256_jwk());
    request(&issuer, &host, json!(["ES384", "ES256"]), None)
        .await
        .unwrap();
    assert_eq!(*host.key_asks.lock().unwrap(), ["ES256"]);

    let preference =
        KeyPreference::of_params(&json!({"key_algorithms": ["ES384", "ES256"]})).unwrap();
    let host = KeyHost::new(p384_jwk());
    request(&issuer, &host, json!(["ES256", "ES384"]), Some(&preference))
        .await
        .unwrap();
    assert_eq!(*host.key_asks.lock().unwrap(), ["ES384"]);
}

/// An issuer that accepts none of the wallet's algorithms is refused before any request: the
/// wallet never signs with an algorithm the issuer did not advertise.
#[tokio::test]
async fn an_issuer_without_a_common_algorithm_is_refused() {
    let issuer = Issuer {
        sent: Mutex::new(Vec::new()),
    };
    let host = KeyHost::new(p256_jwk());
    let refusal = request(&issuer, &host, json!(["RS256", "EdDSA"]), None).await;
    assert!(matches!(refusal, Err(CredentialError::ProofAlgorithm(_))));
    assert!(issuer.sent.lock().unwrap().is_empty());
    assert!(host.sign_asks.lock().unwrap().is_empty());
}

/// A host that answers an ES384 ask with a P-256 key is refused: the proof header would
/// misname the key.
#[tokio::test]
async fn a_key_of_another_algorithm_than_asked_is_refused() {
    let issuer = Issuer {
        sent: Mutex::new(Vec::new()),
    };
    let host = KeyHost::new(p256_jwk());
    let refusal = request(&issuer, &host, json!(["ES384"]), None).await;
    assert!(matches!(refusal, Err(CredentialError::ProofAlgorithm(_))));
    assert!(issuer.sent.lock().unwrap().is_empty());
}

/// The flow start's `key_algorithms`: absent is ES256 then ES384; an unsupported or empty list
/// is refused.
#[test]
fn the_preference_of_the_flow_start() {
    assert_eq!(
        KeyPreference::of_params(&json!({})).unwrap().algorithms(),
        [KeyAlgorithm::Es256, KeyAlgorithm::Es384]
    );
    assert_eq!(
        KeyPreference::of_params(&json!({"key_algorithms": ["ES384"]}))
            .unwrap()
            .algorithms(),
        [KeyAlgorithm::Es384]
    );
    for refused in [json!(["RS256"]), json!([]), json!("ES256"), json!([256])] {
        assert!(matches!(
            KeyPreference::of_params(&json!({ "key_algorithms": refused })),
            Err(KeyAlgorithmError::Preference(_))
        ));
    }
    assert_eq!(
        KeyAlgorithm::of_client_key(&json!({})).unwrap(),
        KeyAlgorithm::Es256
    );
    assert_eq!(
        KeyAlgorithm::of_client_key(&json!({"client_key_alg": "ES384"})).unwrap(),
        KeyAlgorithm::Es384
    );
    assert!(KeyAlgorithm::of_client_key(&json!({"client_key_alg": "PS256"})).is_err());
}

fn as_metadata(dpop_algs: Option<Value>) -> AsMetadata {
    as_metadata_with(dpop_algs, None)
}

/// The AS metadata with `dpop_signing_alg_values_supported` and
/// `client_attestation_pop_signing_alg_values_supported` as given.
fn as_metadata_with(dpop_algs: Option<Value>, attestation_algs: Option<Value>) -> AsMetadata {
    let mut document =
        json!({"issuer": "https://as.example", "token_endpoint": "https://as.example/token"});
    if let Some(algs) = dpop_algs {
        document["dpop_signing_alg_values_supported"] = algs;
    }
    if let Some(algs) = attestation_algs {
        document["client_attestation_pop_signing_alg_values_supported"] = algs;
    }
    serde_json::from_value(document).unwrap()
}

/// RFC 9449, Section 5.1's example metadata advertises `["PS256", "ES256"]`: the wallet, which
/// has no PS256, signs DPoP proofs with ES256. An ES384-only server gets an ES384 key and
/// proof; a server with none of the wallet's algorithms is refused; one that advertises
/// nothing gets the preferred ES256.
#[test]
fn the_dpop_algorithm_follows_the_server() {
    let preference = KeyPreference::default();
    assert_eq!(
        preference
            .dpop_algorithm(&as_metadata(Some(json!(["PS256", "ES256"]))))
            .unwrap(),
        KeyAlgorithm::Es256
    );
    assert_eq!(
        preference.dpop_algorithm(&as_metadata(None)).unwrap(),
        KeyAlgorithm::Es256
    );
    assert!(matches!(
        preference.dpop_algorithm(&as_metadata(Some(json!(["PS256"])))),
        Err(KeyAlgorithmError::NoCommon { .. })
    ));
    let es384 = preference
        .dpop_algorithm(&as_metadata(Some(json!(["ES384"]))))
        .unwrap();
    assert_eq!(es384, KeyAlgorithm::Es384);

    let key = DpopKey::generate(es384).unwrap();
    assert_eq!(key.public_jwk()["crv"], "P-384");
    let rng = FixedRng;
    let proof = key
        .proof(&rng, "POST", "https://as.example/token", None, None, 1_000)
        .unwrap();
    let header: Value =
        serde_json::from_slice(&base64_url_decode(proof.split('.').next().unwrap())).unwrap();
    assert_eq!(header["alg"], "ES384");
    assert_eq!(header["typ"], "dpop+jwt");
    assert_eq!(header["jwk"]["crv"], "P-384");
    let signature = base64_url_decode(proof.rsplit('.').next().unwrap());
    assert_eq!(signature.len(), 96);

    // The renewal relay keeps the key's algorithm.
    let relayed = DpopKey::from_private_jwk_json(&key.private_jwk_json().unwrap()).unwrap();
    assert_eq!(relayed.algorithm(), KeyAlgorithm::Es384);
}

/// The lists the client-held asks carry (issue #404): the algorithms the
/// AS's `dpop_signing_alg_values_supported` (RFC 9449, Section 5.1) and the
/// wallet's preference share, most preferred first — the RFC 9449,
/// Section 5.1 example metadata advertises `["PS256", "ES256"]`, so the
/// ES256-first default wallet carries [ES256]; an ES384-only server gets
/// [ES384]; a server advertising nothing carries **nothing** — nothing is
/// constrained, the legacy ask. The preference's order wins over the
/// server's: `["ES384", "ES256"]` still carries ES256 first.
#[test]
fn the_dpop_algorithm_list_follows_the_server() {
    let preference = KeyPreference::default();
    assert_eq!(
        preference.dpop_algorithms(&as_metadata(Some(json!(["PS256", "ES256"])))),
        [KeyAlgorithm::Es256]
    );
    assert_eq!(
        preference.dpop_algorithms(&as_metadata(Some(json!(["ES384", "ES256"])))),
        [KeyAlgorithm::Es256, KeyAlgorithm::Es384]
    );
    // A wallet that prefers ES384 keeps its order.
    let es384_first = KeyPreference::of_params(&json!({"key_algorithms": ["ES384"]})).unwrap();
    assert_eq!(
        es384_first.dpop_algorithms(&as_metadata(Some(json!(["ES384", "ES256"])))),
        [KeyAlgorithm::Es384]
    );
    assert_eq!(
        preference.dpop_algorithms(&as_metadata(Some(json!(["ES384"])))),
        [KeyAlgorithm::Es384]
    );
    // A server naming none of the wallet's algorithms: no list to ask
    // with (the caller that needs one algorithm refused already).
    assert!(preference
        .dpop_algorithms(&as_metadata(Some(json!(["PS256"]))))
        .is_empty());
    // A server publishing no list constrains nothing: the legacy ask.
    assert!(preference.dpop_algorithms(&as_metadata(None)).is_empty());
}

/// The client-attestation PoP list (issue #404): the same negotiation over
/// the AS's `client_attestation_pop_signing_alg_values_supported`
/// (draft-ietf-oauth-attestation-based-client-auth, Section 5.1).
#[test]
fn the_attestation_pop_algorithm_list_follows_the_server() {
    let preference = KeyPreference::default();
    assert_eq!(
        preference.attestation_pop_algorithms(&as_metadata_with(None, Some(json!(["ES384"])))),
        [KeyAlgorithm::Es384]
    );
    // The PoP member rides beside the DPoP member: each negotiates alone.
    assert_eq!(
        preference.attestation_pop_algorithms(&as_metadata_with(
            Some(json!(["ES384"])),
            Some(json!(["PS256", "ES256"]))
        )),
        [KeyAlgorithm::Es256]
    );
    assert!(
        preference
            .attestation_pop_algorithms(&as_metadata_with(None, None))
            .is_empty(),
        "a server publishing no list constrains nothing"
    );
}

/// Randomness for the proof's `jti`.
struct FixedRng;

impl engine_ports::Rng for FixedRng {
    fn fill(&self, buf: &mut [u8]) -> bool {
        buf.fill(0x5a);
        true
    }
}
