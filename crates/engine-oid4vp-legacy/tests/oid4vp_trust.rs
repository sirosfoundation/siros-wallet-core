//! The verifier trust (OpenID4VP 1.0 §5): the domain, the PDP evaluation,
//! the client metadata, the §5 validations, and the typed refusal data.

use engine_oid4vp_legacy::trust::{
    build_verifier_info, evaluate_verifier_trust, extract_domain, fetch_client_metadata,
    resolve_client_metadata, untrusted_verifier_data, validate_client_id_match,
    validate_response_uri_origin, TrustError,
};
use engine_oid4vp_legacy::types::{AuthorizationRequest, ClientIdScheme, ResponseMode};
use engine_ports::{EvaluationRequest, FetchPurpose, HttpClient, HttpRequest, Pdp, PdpError};
use serde_json::json;

/// The metadata fetch limit of docs/engine-spec.md §Ports.
const METADATA_LIMIT: usize = 1024 * 1024;

struct FakePdp {
    trusted: bool,
    reason: Option<String>,
    unreachable: bool,
    subjects: std::sync::Mutex<Vec<String>>,
}

#[async_trait::async_trait]
impl Pdp for FakePdp {
    async fn evaluate(
        &self,
        request: EvaluationRequest,
    ) -> Result<engine_ports::EvaluationResponse, PdpError> {
        if self.unreachable {
            return Err(PdpError::Unreachable);
        }
        self.subjects
            .lock()
            .map(|mut s| s.push(request.subject.clone()))
            .ok();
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

struct FakeHttp {
    status: u16,
    body: Vec<u8>,
}

#[async_trait::async_trait]
impl HttpClient for FakeHttp {
    async fn send(
        &self,
        request: HttpRequest,
    ) -> Result<engine_ports::HttpResponse, engine_ports::HttpError> {
        assert_eq!(request.purpose, FetchPurpose::ClientMetadata);
        assert_eq!(request.max_response_bytes, METADATA_LIMIT);
        Ok(engine_ports::HttpResponse {
            status: self.status,
            headers: Vec::new(),
            body: self.body.clone(),
        })
    }
}

fn test_request(client_id: &str) -> AuthorizationRequest {
    let scheme = ClientIdScheme::infer(client_id);
    AuthorizationRequest {
        client_id: client_id.to_owned(),
        client_id_scheme: scheme,
        request_uri: String::new(),
        response_uri: "https://verifier.example/response".to_owned(),
        redirect_uri: String::new(),
        response_mode: ResponseMode::DirectPost,
        nonce: "nonce-1".to_owned(),
        state: String::new(),
        dcql_query: None,
        transaction_data_raw: Vec::new(),
        client_metadata: None,
        client_metadata_uri: String::new(),
        verifier_jwk: None,
        scope: String::new(),
        // The trust evaluation's inputs: the tests carry no
        // signed request object.
        request_jwt: None,
        x5c: None,
        attestation_jwt: None,
        expected_origins: Vec::new(),
        dc_api_origin: String::new(),
        verifier_info: None,
    }
}

#[test]
fn the_domain_is_extracted_per_scheme() {
    assert_eq!(
        extract_domain("x509_san_dns:verifier.example"),
        "verifier.example"
    );
    assert_eq!(
        extract_domain("https://verifier.example/cb"),
        "verifier.example"
    );
    assert_eq!(
        extract_domain("did:web:verifier.example"),
        "did:web:verifier.example"
    );
}

#[tokio::test]
async fn a_trusted_verifier_passes_the_pdp() {
    let pdp = FakePdp {
        trusted: true,
        reason: Some("in the registry".to_owned()),
        unreachable: false,
        subjects: std::sync::Mutex::new(Vec::new()),
    };
    let auth_req = test_request("x509_san_dns:verifier.example");
    let mut verifier = build_verifier_info(&auth_req, None);
    evaluate_verifier_trust(&pdp, &auth_req, None, &mut verifier)
        .await
        .expect("trusted");
    assert!(verifier.trusted);
    assert_eq!(verifier.name, "x509_san_dns:verifier.example");
    assert_eq!(verifier.domain, "verifier.example");
    // The PDP saw the full client_id, prefix and all.
    let subjects = pdp.subjects.lock().expect("lock");
    assert_eq!(subjects[0], "x509_san_dns:verifier.example");
}

#[tokio::test]
async fn an_untrusted_verifier_refuses_with_the_reason() {
    let pdp = FakePdp {
        trusted: false,
        reason: Some("not in registry".to_owned()),
        unreachable: false,
        subjects: std::sync::Mutex::new(Vec::new()),
    };
    let auth_req = test_request("x509_san_dns:verifier.example");
    let mut verifier = build_verifier_info(&auth_req, None);
    let err = evaluate_verifier_trust(&pdp, &auth_req, None, &mut verifier)
        .await
        .expect_err("untrusted");
    assert!(matches!(err, TrustError::Untrusted { .. }));
}

#[tokio::test]
async fn a_pdp_error_fails_closed() {
    let pdp = FakePdp {
        trusted: true,
        reason: None,
        unreachable: true,
        subjects: std::sync::Mutex::new(Vec::new()),
    };
    let auth_req = test_request("x509_san_dns:verifier.example");
    let mut verifier = build_verifier_info(&auth_req, None);
    assert!(matches!(
        evaluate_verifier_trust(&pdp, &auth_req, None, &mut verifier).await,
        Err(TrustError::PdpUnreachable)
    ));
}

#[tokio::test]
async fn the_client_metadata_is_fetched_bounded_and_raw_preserved() {
    let http = FakeHttp {
        status: 200,
        body: json!({
            "client_name": "Verifier AB",
            "logo_uri": "https://verifier.example/logo.png",
            "jwks": { "keys": [] },
            "extra": "preserved"
        })
        .to_string()
        .into_bytes(),
    };
    let metadata = fetch_client_metadata(&http, "https://verifier.example/metadata")
        .await
        .expect("fetch");
    assert_eq!(metadata.client_name, "Verifier AB");
    assert_eq!(metadata.logo_uri, "https://verifier.example/logo.png");
    // The raw document is preserved, unknown members and all.
    assert_eq!(metadata.raw["extra"], "preserved");
}

#[tokio::test]
async fn a_failed_metadata_fetch_continues_without_metadata() {
    let http = FakeHttp {
        status: 500,
        body: Vec::new(),
    };
    let mut auth_req = test_request("x509_san_dns:verifier.example");
    auth_req.client_metadata_uri = "https://verifier.example/metadata".to_owned();
    assert!(resolve_client_metadata(&http, &auth_req).await.is_none());
    // The verifier info falls back to the client_id as the name.
    let verifier = build_verifier_info(&auth_req, None);
    assert_eq!(verifier.name, "x509_san_dns:verifier.example");
}

#[test]
fn the_client_id_match_is_checked_against_the_request_uri() {
    let auth_req = test_request("x509_san_dns:verifier.example");
    let matching = "https://verifier.example/request?client_id=x509_san_dns%3Averifier.example";
    assert!(validate_client_id_match(&auth_req, matching).is_ok());
    let mismatching = "https://verifier.example/request?client_id=x509_san_dns%3Asomeone-else";
    assert!(validate_client_id_match(&auth_req, mismatching).is_err());
    // No client_id in the URL: nothing to check.
    assert!(validate_client_id_match(&auth_req, "https://verifier.example/request").is_ok());
}

#[test]
fn the_response_uri_origin_is_checked_for_x509_san_dns_only() {
    let auth_req = test_request("x509_san_dns:verifier.example");
    let same = "https://verifier.example/request.jwt";
    assert!(validate_response_uri_origin(&auth_req, same).is_ok());
    let other = "https://requests.example/request.jwt";
    assert!(validate_response_uri_origin(&auth_req, other).is_err());

    // The other schemes are out of the check's scope (§5).
    let did_req = test_request("did:web:verifier.example");
    assert!(validate_response_uri_origin(&did_req, "https://other.example/r.jwt").is_ok());
}

#[test]
fn the_custom_schemes_resolve_to_their_request_uri() {
    let auth_req = test_request("x509_san_dns:verifier.example");
    let via_scheme = "openid4vp://?request_uri=https%3A%2F%2Fverifier.example%2Frequest.jwt";
    assert!(validate_response_uri_origin(&auth_req, via_scheme).is_ok());
    let via_scheme_other = "haip://?request_uri=https%3A%2F%2Fother.example%2Frequest.jwt";
    assert!(validate_response_uri_origin(&auth_req, via_scheme_other).is_err());
}

#[test]
fn a_non_url_request_uri_skips_the_origin_check() {
    let auth_req = test_request("x509_san_dns:verifier.example");
    // A raw query string: not a proper URL, no origin to compare.
    assert!(validate_response_uri_origin(&auth_req, "client_id=x&nonce=y").is_ok());
}

#[test]
fn the_untrusted_verifier_data_carries_the_class_reason_and_detail() {
    let data = untrusted_verifier_data("x509_san_dns:verifier.example", "not in registry");
    assert_eq!(
        data.get("reason").and_then(serde_json::Value::as_str),
        Some("untrusted_verifier")
    );
    assert_eq!(
        data.get("verifier").and_then(serde_json::Value::as_str),
        Some("x509_san_dns:verifier.example")
    );
    assert_eq!(
        data.get("detail").and_then(serde_json::Value::as_str),
        Some("not in registry")
    );
    assert_eq!(
        data.get("retryable").and_then(serde_json::Value::as_bool),
        Some(false),
        "an untrusted verdict is never retryable: the wallet never re-asks"
    );
}

/// The did:mls group form: the client_id names the MLS group (the
/// audience), but the PDP evaluation's subject is the VERIFIER's
/// x509_hash (the JAR signer's leaf certificate hash) — the same form
/// the x509_hash scheme carries. Both spellings of the scheme read the
/// same: the bare `did:mls:` form and OpenID4VP 1.0 §5.9.3's
/// `decentralized_identifier:did:mls:` prefix (the subject reads the
/// DID `did_of` extracts — the same read the key material takes, so
/// one request names one verifier both ways). The group id never
/// reaches the PDP as the subject.
#[tokio::test]
async fn the_did_mls_group_subject_is_the_verifiers_x509_hash() {
    // The conformance verifier's certificate (the same test fixture the
    // request tests use): its x5c chain is the JAR's signing chain.
    let verifier_x5c = "MIIBvjCCAWOgAwIBAgIUfw4in2xbbaO4BRVzCMJ9jcx+MYUwCgYIKoZIzj0EAwIwIjEgMB4GA1UEAwwXY29uZm9ybWFuY2UuZXhhbXBsZS5jb20wHhcNMjYwNTE1MDc1MzQ1WhcNMjcwNTE1MDc1MzQ1WjAiMSAwHgYDVQQDDBdjb25mb3JtYW5jZS5leGFtcGxlLmNvbTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABBz7RGBBEDRnDhhrUF55vFW268lmDhe3ZZkynA8CMZOtKnv02968XSiEmNSoGPaHX3LXl+boQztsK0DB46VhE6+jdzB1MB0GA1UdDgQWBBR/zA7h3+ikKBoa3jyMiSX7sFdkyzAfBgNVHSMEGDAWgBR/zA7h3+ikKBoa3jyMiSX7sFdkyzAPBgNVHRMBAf8EBTADAQH/MCIGA1UkEQQbMBmCF2NvbmZvcm1hbmNlLmV4YW1wbGUuY29tMAoGCCqGSM49BAMCA0kAMEYCIQC4lhxwiQy3+GPtzdQW9IlDSrQoEnncom6YsKZ3izHuIgIhAKZIjNYWTG0xIpFrS4DVkvo1qiV9kNf1Qvp8StOW6pEr";
    // The x509_hash value: the base64url SHA-256 over the leaf DER —
    // one expected subject for both spellings (the same signer).
    let url_safe: String = verifier_x5c
        .trim_end_matches('=')
        .chars()
        .map(|c| match c {
            '+' => '-',
            '/' => '_',
            c => c,
        })
        .collect();
    let der = jose_rs::base64url::decode(&url_safe).expect("the certificate decodes");
    let digest =
        kryptering::digest::digest(kryptering::HashAlgorithm::Sha256, &der).expect("sha256");
    let expected = format!("x509_hash:{}", wmp_core::token::base64url_unpadded(&digest));

    // The MLS group id, in both spellings the scheme's client_id takes.
    for client_id in [
        "did:mls:xPzzJwTm4g28zLkmC9ek-A",
        "decentralized_identifier:did:mls:xPzzJwTm4g28zLkmC9ek-A",
    ] {
        let mut request = test_request(client_id);
        request.x5c = Some(vec![verifier_x5c.to_owned()]);
        // The did-scheme check requires a JWT-secured request; the mls
        // branch skips the DID resolution and returns the x5c-derived key
        // material, so any well-formed JWS shape suffices here.
        request.request_jwt = Some("e30.e30.AQ".to_owned());

        let pdp = FakePdp {
            trusted: true,
            reason: Some("in the registry".to_owned()),
            unreachable: false,
            subjects: std::sync::Mutex::new(Vec::new()),
        };
        let mut verifier = build_verifier_info(&request, None);
        evaluate_verifier_trust(&pdp, &request, None, &mut verifier)
            .await
            .expect("the did:mls verifier passes with the derived subject");

        let subjects = pdp.subjects.lock().expect("lock");
        assert_eq!(subjects.len(), 1, "one evaluation for {client_id}");
        let subject = &subjects[0];
        assert!(
            subject.starts_with("x509_hash:"),
            "the PDP received the verifier's x509_hash, not the group id ({client_id}): {subject}"
        );
        assert!(
            !subject.contains("did:mls"),
            "the MLS group id never reaches the PDP as the subject ({client_id}): {subject}"
        );
        assert_eq!(
            subject, &expected,
            "the x509_hash over the leaf DER ({client_id})"
        );
    }
}

/// A did:mls request WITHOUT an x5c chain: the leaf is unreadable, so
/// the verifier's identity cannot be derived — the subject falls back
/// to the raw client_id, and the PDP's whitelist denies it (the
/// fail-closed rule: an unreadable leaf means the verifier cannot be
/// identified).
#[tokio::test]
async fn a_did_mls_request_without_x5c_sends_the_raw_client_id() {
    let mut request = test_request("did:mls:xPzzJwTm4g28zLkmC9ek-A");
    // No x5c: the verifier's identity cannot be derived — the raw
    // client_id is the subject (the PDP denies it). The JWT-secured
    // check still requires a request object.
    request.request_jwt = Some("e30.e30.AQ".to_owned());
    let pdp = FakePdp {
        trusted: true,
        reason: Some("in the registry".to_owned()),
        unreachable: false,
        subjects: std::sync::Mutex::new(Vec::new()),
    };
    let mut verifier = build_verifier_info(&request, None);
    evaluate_verifier_trust(&pdp, &request, None, &mut verifier)
        .await
        .expect("the evaluation runs");
    let subjects = pdp.subjects.lock().unwrap();
    assert_eq!(
        subjects[0], "did:mls:xPzzJwTm4g28zLkmC9ek-A",
        "no x5c: the raw client_id is the subject (the PDP denies)"
    );
}
