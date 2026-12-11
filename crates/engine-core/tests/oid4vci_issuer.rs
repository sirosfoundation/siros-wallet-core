//! The issuer metadata resolution (OpenID4VCI 1.0 §12.2.2).

use engine_core::oid4vci::issuer::resolve_issuer_metadata;
use engine_core::oid4vci::types::{IssuerMetadataError, MetadataType};
use engine_ports::{FetchPurpose, HttpClient, HttpError, HttpRequest};
use siros_testkit::jose::{compact_jws, key_jwk, P256Scalar};

/// The PDP of metadata whose signature names its key in the header: never asked.
struct NoPdp;

#[async_trait::async_trait]
impl engine_ports::Pdp for NoPdp {
    async fn evaluate(
        &self,
        request: engine_ports::EvaluationRequest,
    ) -> Result<engine_ports::EvaluationResponse, engine_ports::PdpError> {
        panic!("unexpected trust question on {}", request.subject)
    }
    async fn resolve(
        &self,
        _request: engine_ports::ResolveRequest,
    ) -> Result<engine_ports::ResolveResponse, engine_ports::PdpError> {
        Err(engine_ports::PdpError::NotImplemented)
    }
}

/// The issuer-metadata response limit of docs/engine-spec.md §OpenID4VCI
/// issuance.
const ISSUER_METADATA_LIMIT: usize = 10 * 1024 * 1024;

/// The Clock port's time.
const NOW: i64 = 1_800_000_000;

struct FakeHttp {
    body: Vec<u8>,
    status: u16,
    content_type: String,
}

#[async_trait::async_trait]
impl HttpClient for FakeHttp {
    async fn send(&self, request: HttpRequest) -> Result<engine_ports::HttpResponse, HttpError> {
        // Verify the declared purpose and size limit.
        assert_eq!(request.purpose, FetchPurpose::IssuerMetadata);
        assert_eq!(request.max_response_bytes, ISSUER_METADATA_LIMIT);
        Ok(engine_ports::HttpResponse {
            status: self.status,
            headers: vec![("content-type".to_owned(), self.content_type.clone())],
            body: self.body.clone(),
        })
    }
}

fn metadata_json() -> Vec<u8> {
    serde_json::json!({
        "credential_issuer": "https://issuer.example",
        "credential_configurations": {
            "UniversityDegree": { "format": "vc+sd-jwt" }
        }
    })
    .to_string()
    .into_bytes()
}

#[tokio::test]
async fn resolves_the_literal_form_with_a_trailing_slash() {
    // The issuer URL has a trailing slash; the path is kept as given.
    let http = FakeHttp {
        body: serde_json::json!({
            "credential_issuer": "https://issuer.example/path/",
            "credential_configurations": {}
        })
        .to_string()
        .into_bytes(),
        status: 200,
        content_type: "application/json".to_owned(),
    };
    let metadata = resolve_issuer_metadata(
        &http,
        &NoPdp,
        "https://issuer.example/path/",
        MetadataType::PreferSigned,
        false,
        NOW,
    )
    .await
    .expect("resolve");
    assert_eq!(metadata.credential_issuer, "https://issuer.example/path/");
    assert!(metadata.signer.is_none());
}

#[tokio::test]
async fn refuses_a_credential_issuer_mismatch() {
    let http = FakeHttp {
        body: serde_json::json!({
            "credential_issuer": "https://other.example",
            "credential_configurations": {}
        })
        .to_string()
        .into_bytes(),
        status: 200,
        content_type: "application/json".to_owned(),
    };
    let err = resolve_issuer_metadata(
        &http,
        &NoPdp,
        "https://issuer.example",
        MetadataType::PreferSigned,
        false,
        NOW,
    )
    .await
    .expect_err("mismatch refuses");
    assert!(matches!(
        err,
        IssuerMetadataError::IdentityMismatch { expected, actual }
            if expected == "https://issuer.example" && actual == "https://other.example"
    ));
}

/// Answers 404 to every fetch and records the URLs asked for.
struct NotFoundHttp {
    urls: std::sync::Mutex<Vec<String>>,
}

#[async_trait::async_trait]
impl HttpClient for NotFoundHttp {
    async fn send(&self, request: HttpRequest) -> Result<engine_ports::HttpResponse, HttpError> {
        self.urls
            .lock()
            .map(|mut urls| urls.push(request.url.clone()))
            .ok();
        Ok(engine_ports::HttpResponse {
            status: 404,
            headers: Vec::new(),
            body: Vec::new(),
        })
    }
}

/// The URLs the resolution of `credential_issuer` fetches, in order.
async fn urls_fetched_for(credential_issuer: &str) -> Vec<String> {
    let http = NotFoundHttp {
        urls: std::sync::Mutex::new(Vec::new()),
    };
    assert!(matches!(
        resolve_issuer_metadata(
            &http,
            &NoPdp,
            credential_issuer,
            MetadataType::Any,
            false,
            NOW
        )
        .await,
        Err(IssuerMetadataError::Status(404))
    ));
    let urls = http.urls.lock().expect("urls").clone();
    urls
}

#[tokio::test]
async fn builds_the_literal_url_correctly() {
    assert_eq!(
        urls_fetched_for("https://issuer.example").await[0],
        "https://issuer.example/.well-known/openid-credential-issuer"
    );
    assert_eq!(
        urls_fetched_for("https://issuer.example/path/").await[0],
        "https://issuer.example/.well-known/openid-credential-issuer/path/"
    );
}

#[tokio::test]
async fn builds_the_fallback_url_with_one_slash_removed() {
    // The fallback removes one terminating slash from the LITERAL form,
    // not from the original credential_issuer URL. The spec says
    // "exactly one terminating slash removed" — from the literal URL.
    assert_eq!(
        urls_fetched_for("https://issuer.example/path/").await[1],
        "https://issuer.example/.well-known/openid-credential-issuer/path"
    );
    // No trailing slash: both forms are the same, fetched once.
    assert_eq!(
        urls_fetched_for("https://issuer.example").await,
        vec!["https://issuer.example/.well-known/openid-credential-issuer".to_owned()]
    );
}

#[tokio::test]
async fn resolves_the_unsigned_form() {
    let http = FakeHttp {
        body: metadata_json(),
        status: 200,
        content_type: "application/json".to_owned(),
    };
    let metadata = resolve_issuer_metadata(
        &http,
        &NoPdp,
        "https://issuer.example",
        MetadataType::Any,
        false,
        NOW,
    )
    .await
    .expect("resolve");
    assert_eq!(metadata.credential_issuer, "https://issuer.example");
    assert!(metadata.signer.is_none());
}

#[tokio::test]
async fn refuses_a_non_200_answer() {
    let http = FakeHttp {
        body: Vec::new(),
        status: 500,
        content_type: "application/json".to_owned(),
    };
    assert!(matches!(
        resolve_issuer_metadata(
            &http,
            &NoPdp,
            "https://issuer.example",
            MetadataType::PreferSigned,
            false,
            NOW,
        )
        .await,
        Err(IssuerMetadataError::Status(500))
    ));
}

/// An issuer that serves one form, and records the `Accept` header of each request.
struct OneFormIssuer {
    signed: bool,
    accepts: std::sync::Mutex<Vec<String>>,
}

#[async_trait::async_trait]
impl HttpClient for OneFormIssuer {
    async fn send(&self, request: HttpRequest) -> Result<engine_ports::HttpResponse, HttpError> {
        let accept = request
            .headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("accept"))
            .map(|(_, value)| value.clone())
            .unwrap_or_default();
        self.accepts.lock().expect("lock").push(accept);
        let document = serde_json::json!({
            "credential_issuer": "https://issuer.example",
            "credential_configurations_supported": {}
        });
        let (content_type, body) = if self.signed {
            // The document as OpenID4VCI 1.0 §12.2.3 signs it: ES256 under the `jwk` the header
            // names, `sub` the Credential Issuer Identifier, and `iat`. p256 signs it.
            let key = P256Scalar::new([0x11; 32]).expect("a P-256 scalar");
            let jwk: serde_json::Value =
                serde_json::from_str(&key_jwk(&key).expect("the public JWK").written_compact())
                    .expect("the JWK is JSON");
            let header = serde_json::json!({
                "alg": "ES256", "typ": "openidvci-issuer-metadata+jwt", "jwk": jwk,
            });
            let mut claims = document.clone();
            claims["sub"] = serde_json::json!("https://issuer.example");
            claims["iat"] = serde_json::json!(NOW - 3600);
            (
                "application/openidvci-issuer-metadata+jwt",
                compact_jws(&key, &header.to_string(), &claims.to_string())
                    .expect("p256 signs")
                    .into_bytes(),
            )
        } else {
            ("application/json", document.to_string().into_bytes())
        };
        Ok(engine_ports::HttpResponse {
            status: 200,
            headers: vec![("content-type".to_owned(), content_type.to_owned())],
            body,
        })
    }
}

/// The `metadata_type` policy of the Go engine's `http_client.metadata_type`
/// (go-wallet-backend `pkg/config/config.go:522-545`): `require-signed` asks for the signed form
/// alone and refuses unsigned metadata, `require-unsigned` asks for `application/json` alone and
/// refuses signed metadata, and the other policies admit both forms.
#[tokio::test]
async fn the_metadata_type_policy_asks_for_and_admits_its_forms() {
    // The signed form's media types: OpenID4VCI 1.0 Appendix G.6.3's, §12.2.2's, and the one
    // `main` asks for.
    const G63: &str = "application/openidvci-issuer-metadata+jwt";
    const JWT: &str = "application/jwt";
    const MAIN: &str = "application/openid-credential-issuer+jwt";
    const JSON: &str = "application/json";
    // (policy name, the form served, admitted, the Accept header's media types)
    let rows: [(&str, bool, bool, &[&str]); 10] = [
        ("prefer-signed", true, true, &[G63, JWT, MAIN, JSON]),
        ("prefer-signed", false, true, &[G63, JWT, MAIN, JSON]),
        ("require-signed", true, true, &[G63, JWT, MAIN]),
        ("require-signed", false, false, &[G63, JWT, MAIN]),
        ("prefer-unsigned", true, true, &[JSON, G63, JWT, MAIN]),
        ("prefer-unsigned", false, true, &[JSON, G63, JWT, MAIN]),
        ("require-unsigned", true, false, &[JSON]),
        ("require-unsigned", false, true, &[JSON]),
        ("any", true, true, &[JSON, G63, JWT, MAIN]),
        ("any", false, true, &[JSON, G63, JWT, MAIN]),
    ];
    for (name, signed, admitted, types) in rows {
        let policy = MetadataType::parse(name).expect("a policy the Go engine names");
        let http = OneFormIssuer {
            signed,
            accepts: std::sync::Mutex::new(Vec::new()),
        };
        let resolved =
            resolve_issuer_metadata(&http, &NoPdp, "https://issuer.example", policy, false, NOW)
                .await;
        match (admitted, resolved) {
            (true, Ok(metadata)) => assert_eq!(metadata.signer.is_some(), signed, "{name}"),
            (false, Err(IssuerMetadataError::FormRefused { signed: served, .. })) => {
                assert_eq!(served, signed, "{name}");
            }
            (admitted, other) => {
                panic!("{name} over signed={signed}: admitted {admitted}, resolved {other:?}")
            }
        }
        let accepts = http.accepts.lock().expect("lock").clone();
        let first: Vec<&str> = accepts
            .first()
            .map(|accept| {
                accept
                    .split(',')
                    .map(str::trim)
                    .filter(|t| !t.starts_with("*/"))
                    .collect()
            })
            .unwrap_or_default();
        assert_eq!(first, types, "{name}: the Accept header {accepts:?}");
    }
    // An unknown policy name refuses, and names the Go engine's values.
    assert_eq!(
        MetadataType::parse("signed"),
        Err(engine_core::setting::UnknownSetting {
            setting: "metadata_type",
            value: "signed".to_owned(),
            accepted: vec![
                "prefer-signed",
                "require-signed",
                "prefer-unsigned",
                "require-unsigned",
                "any"
            ],
        })
    );
}
