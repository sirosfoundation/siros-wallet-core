//! The issuer trust evaluation through the PDP port: the key material,
//! the decision, and the fail-closed rule.

use engine_core::oid4vci::issuer_keys::IssuerKeys;
use engine_core::oid4vci::trust::*;
use engine_core::oid4vci::types::IssuerMetadata;
use engine_ports::{EvaluationRequest, Pdp, PdpError};

/// The HTTP port of metadata that names no key by URL: nothing is fetched.
struct NoFetch;

#[async_trait::async_trait]
impl engine_ports::HttpClient for NoFetch {
    async fn send(
        &self,
        request: engine_ports::HttpRequest,
    ) -> Result<engine_ports::HttpResponse, engine_ports::HttpError> {
        panic!("unexpected fetch of {}", request.url)
    }
}

/// The keys of [`test_metadata`].
async fn test_keys() -> IssuerKeys {
    let metadata = test_metadata();
    let offered = engine_core::oid4vci::types::OfferedConfigurations::resolve(&metadata, &[])
        .expect("an empty offer resolves");
    IssuerKeys::gather(&NoFetch, &metadata, &offered, false)
        .await
        .expect("the configuration's jwks is a JWK Set")
}

struct FakePdp {
    trusted: bool,
    reason: Option<String>,
    unreachable: bool,
}

#[async_trait::async_trait]
impl Pdp for FakePdp {
    async fn evaluate(
        &self,
        _request: EvaluationRequest,
    ) -> Result<engine_ports::EvaluationResponse, PdpError> {
        if self.unreachable {
            return Err(PdpError::Unreachable);
        }
        Ok(engine_ports::EvaluationResponse {
            trusted: self.trusted,
            decision: self.reason.clone(),
            context: None,
        })
    }

    async fn resolve(
        &self,
        _request: engine_ports::ResolveRequest,
    ) -> Result<engine_ports::ResolveResponse, PdpError> {
        Err(PdpError::NotImplemented)
    }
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
        credential_configurations: serde_json::json!({
            "UniversityDegree": {
                "jwks": { "keys": [{"kty":"EC","crv":"P-256"}] }
            }
        }),
        key_sources: Default::default(),
        signer: None,
        raw: Vec::new(),
        batch_credential_issuance: None,
    }
}

#[tokio::test]
async fn a_trusted_issuer_passes() {
    let pdp = FakePdp {
        trusted: true,
        reason: Some("trusted by framework X".to_owned()),
        unreachable: false,
    };
    let info = evaluate_issuer_trust(&pdp, "https://issuer.example", &test_keys().await)
        .await
        .expect("trusted");
    assert!(info.trusted);
}

#[tokio::test]
async fn an_untrusted_issuer_refuses_with_the_reason() {
    let pdp = FakePdp {
        trusted: false,
        reason: Some("not in registry".to_owned()),
        unreachable: false,
    };
    let err = evaluate_issuer_trust(&pdp, "https://issuer.example", &test_keys().await)
        .await
        .expect_err("untrusted");
    assert!(matches!(
        err,
        TrustError::Untrusted { issuer, reason }
            if issuer == "https://issuer.example" && reason == "not in registry"
    ));
}

#[tokio::test]
async fn an_unreachable_pdp_fails_closed() {
    let pdp = FakePdp {
        trusted: true,
        reason: None,
        unreachable: true,
    };
    assert!(matches!(
        evaluate_issuer_trust(&pdp, "https://issuer.example", &test_keys().await).await,
        Err(TrustError::PdpUnreachable)
    ));
}
