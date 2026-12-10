//! The `verifier_info` attestations on the verifier trust path (issue
//! #193): the registration certificate's parse (ETSI TS 119 472-2
//! RO-13..16 — the `data` member is the base64url encoding of the
//! serialized certificate, RO-16, decoded once and refused when
//! unreadable), the multisigned Digital Credentials API form's
//! protected header (OpenID4VP 1.0 A.3.2.2), and the trust
//! evaluation's context — the go-trust keys `wrprc` and `query`
//! (`extractWRPRC` reads `context["wrprc"]`, `extractRequestedAttributes`
//! reads `context["query"]`; a present-but-empty `wrprc` is denied, so
//! the absent member means no certificate).

use engine_oid4vp_legacy::request::parse_request;
use engine_oid4vp_legacy::trust::build_eval_context;
use engine_oid4vp_legacy::types::{
    AuthorizationRequest, ClientIdScheme, RequestError, ResponseMode, VerifierInfoAttestation,
};
use engine_ports::{HttpClient, HttpRequest};
use serde_json::json;

// ─── The fixtures ─────────────────────────────────────────────────────────

/// The registration certificate (ETSI TS 119 475): the registrar's
/// compact JWS of `typ` `rc-wrp+jwt` over the RP's registered
/// entitlements. The engine relays it to the PDP, which verifies it —
/// the fixture needs the compact form only (RFC 7515 §7.1: three
/// unpadded base64url segments).
fn wrprc_jws() -> String {
    let header = json!({"alg": "ES256", "typ": "rc-wrp+jwt"});
    let payload = json!({
        "iss": "https://registrar.example",
        "sub": "VATTR-1234567890",
        "credentials": [
            {"format": "dc+sd-jwt", "claims": [["given_name"]]}
        ],
    });
    format!(
        "{}.{}.{}",
        jose_rs::base64url::encode(header.to_string().as_bytes()),
        jose_rs::base64url::encode(payload.to_string().as_bytes()),
        jose_rs::base64url::encode(b"signature"),
    )
}

/// The `registration_cert` element as the verifier sends it (RO-16):
/// the base64url encoding of the serialized certificate.
fn registration_cert_element(jws: &str) -> serde_json::Value {
    json!({
        "format": "registration_cert",
        "data": jose_rs::base64url::encode(jws.as_bytes()),
    })
}

/// The base64url encoding of bytes, for the malformed fixtures.
fn b64url(bytes: &[u8]) -> String {
    jose_rs::base64url::encode(bytes)
}

/// The verifier's private JWK and certificate, from the conformance
/// suite's own wallet test configuration (siros-conformance,
/// configs/conformance/vp-wallet-config.json) — the key the
/// multisigned fixture's signature is made with, and the certificate
/// its x5c chain carries.
fn verifier_jwk() -> serde_json::Value {
    json!({
        "kty": "EC",
        "crv": "P-256",
        "x": "HPtEYEEQNGcOGGtQXnm8VbbryWYOF7dlmTKcDwIxk60",
        "y": "Knv02968XSiEmNSoGPaHX3LXl-boQztsK0DB46VhE68",
        "d": "Z8iB5ltQ0Yf8Wyyafbmypw49VKegZLn2BBjzFzhMHGU",
        "kid": "vp-verifier-key-1",
        "use": "sig",
        "alg": "ES256",
        "x5c": [
            "MIIBvjCCAWOgAwIBAgIUfw4in2xbbaO4BRVzCMJ9jcx+MYUwCgYIKoZIzj0EAwIwIjEgMB4GA1UEAwwXY29uZm9ybWFuY2UuZXhhbXBsZS5jb20wHhcNMjYwNTE1MDc1MzQ1WhcNMjcwNTE1MDc1MzQ1WjAiMSAwHgYDVQQDDBdjb25mb3JtYW5jZS5leGFtcGxlLmNvbTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABBz7RGBBEDRnDhhrUF55vFW268lmDhe3ZZkynA8CMZOtKnv02968XSiEmNSoGPaHX3LXl+boQztsK0DB46VhE6+jdzB1MB0GA1UdDgQWBBR/zA7h3+ikKBoa3jyMiSX7sFdkyzAfBgNVHSMEGDAWgBR/zA7h3+ikKBoa3jyMiSX7sFdkyzAPBgNVHRMBAf8EBTADAQH/MCIGA1UdEQQbMBmCF2NvbmZvcm1hbmNlLmV4YW1wbGUuY29tMAoGCCqGSM49BAMCA0kAMEYCIQC4lhxwiQy3+GPtzdQW9IlDSrQoEnncom6YsKZ3izHuIgIhAKZIjNYWTG0xIpFrS4DVkvo1qiV9kNf1Qvp8StOW6pEr"
        ]
    })
}

/// The base64url SHA-256 over the verifier's certificate — the
/// `x509_hash` client_id value the multisigned fixture's header names.
fn verifier_hash() -> String {
    let jwk = verifier_jwk();
    let cert = jwk["x5c"][0].as_str().unwrap_or_default();
    // The x5c entry is padded base64 (RFC 7515 §4.1.6): the URL-safe
    // alphabet decodes it once mapped.
    let url_safe: String = cert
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
    wmp_core::token::base64url_unpadded(&digest)
}

/// The HTTP that serves one body for every request — the by-reference
/// form's fetch.
struct FakeHttp {
    body: Vec<u8>,
}

#[async_trait::async_trait]
impl HttpClient for FakeHttp {
    async fn send(
        &self,
        _request: HttpRequest,
    ) -> Result<engine_ports::HttpResponse, engine_ports::HttpError> {
        Ok(engine_ports::HttpResponse {
            status: 200,
            headers: Vec::new(),
            body: self.body.clone(),
        })
    }
}

/// The DCQL query every fixture request carries.
fn dcql_query() -> serde_json::Value {
    json!({
        "credentials": [
            {
                "id": "pid-query",
                "format": "dc+sd-jwt",
                "meta": {"vct_values": ["urn:pid"]},
                "claims": [{"id": "given_name", "path": ["given_name"]}]
            }
        ]
    })
}

/// A by-value request params object carrying the given `verifier_info`.
fn request_params(verifier_info: serde_json::Value) -> serde_json::Value {
    json!({
        "client_id": "https://verifier.example",
        "nonce": "nonce-1",
        "response_uri": "https://verifier.example/response",
        "response_mode": "direct_post",
        "state": "state-1",
        "dcql_query": dcql_query(),
        "verifier_info": verifier_info,
    })
}

// ─── The parse ───────────────────────────────────────────────────────────

/// The `registration_cert` element decodes to the serialized
/// certificate (RO-16): the request carries the compact JWS, not the
/// base64url encoding the verifier sent — and every other attestation
/// is carried verbatim beside it.
#[tokio::test]
async fn the_registration_cert_decodes_to_its_compact_jws() {
    let http = FakeHttp { body: Vec::new() };
    let jws = wrprc_jws();
    let params = request_params(json!([
        registration_cert_element(&jws),
        {"format": "registrar_dataset", "data": {"identifier": "VATTR-1234567890"}},
    ]));
    let request = parse_request(&http, &params)
        .await
        .expect("the request parses");
    assert_eq!(request.registration_cert_jws(), Some(jws.as_str()));
    // The other attestation rides verbatim.
    let attestations = request.verifier_info.clone().unwrap_or_default();
    assert_eq!(
        attestations.as_slice(),
        &[
            VerifierInfoAttestation::RegistrationCert { jws },
            VerifierInfoAttestation::Other {
                format: "registrar_dataset".to_owned(),
                data: json!({"identifier": "VATTR-1234567890"}),
            },
        ],
    );
}

/// RO-16's other serialization: erds-wb carries the serialized
/// certificate verbatim in `data` (the compact JWS itself — `.` is not
/// in the base64url alphabet), not its base64url encoding. Both forms
/// are the same certificate; the parser reads either (the live finding
/// 2026-12-05: the QTSP's onboarding present refused to start on the
/// v0.1.6 parse, `registration_cert data does not base64url-decode`).
#[tokio::test]
async fn the_registration_cert_parses_verbatim() {
    let http = FakeHttp { body: Vec::new() };
    let jws = wrprc_jws();
    // The erds-wb form: `data` IS the compact JWS.
    let params = request_params(json!([
        {"format": "registration_cert", "data": jws},
    ]));
    let request = parse_request(&http, &params)
        .await
        .expect("the request parses the verbatim certificate");
    assert_eq!(request.registration_cert_jws(), Some(jws.as_str()));
    // Both serializations of the same certificate parse to it.
    assert_eq!(
        parse_request(
            &http,
            &request_params(json!([registration_cert_element(&jws),]))
        )
        .await
        .expect("the wrapped form parses")
        .registration_cert_jws(),
        Some(jws.as_str())
    );
}

/// A malformed `registration_cert` element refuses the request: the
/// certificate is what the trust evaluation checks the verifier
/// against, so an unreadable one is never reinterpreted as an absence
/// (go-trust denies a present-but-invalid `wrprc` the same way).
#[tokio::test]
async fn a_malformed_registration_cert_refuses_the_request() {
    let http = FakeHttp { body: Vec::new() };
    let jws = wrprc_jws();
    let fixtures: Vec<(serde_json::Value, &str)> = vec![
        // RO-16: the data of a registration_cert is the base64url
        // encoding of the serialized certificate — a string.
        (
            json!({"format": "registration_cert", "data": {"iss": "https://registrar.example"}}),
            "data is an object, not the base64url encoding (RO-16)",
        ),
        (
            json!({"format": "registration_cert", "data": "!!!not-base64url!!!"}),
            "data does not base64url-decode",
        ),
        (
            json!({"format": "registration_cert", "data": b64url(b"\xff\xfe\xfd")}),
            "data decodes to bytes, not a compact JWS",
        ),
        (
            json!({"format": "registration_cert", "data": b64url(b"two.segments")}),
            "data decodes to a two-segment string",
        ),
        (
            json!({"format": "registration_cert", "data": b64url(b".middle.")}),
            "data decodes with empty segments",
        ),
        (
            json!({"format": "registration_cert", "data": b64url(b"a.eyJhbGciOjE.c2ln")}),
            "data decodes to segments that are no unpadded base64url (RFC 7515 §7.1)",
        ),
        // A valid encoding of a valid certificate around a broken one.
        (
            json!({"format": "registration_cert", "data": b64url(jws.replace(".c", "..").as_bytes())}),
            "the certificate's segments do not all decode",
        ),
    ];
    for (fixture, why) in fixtures {
        let params = request_params(json!([fixture]));
        assert!(
            matches!(
                parse_request(&http, &params).await,
                Err(RequestError::VerifierInfo(_))
            ),
            "refuses a registration_cert whose {why}"
        );
    }
}

/// The array rules of `verifier_info` (OpenID4VP 1.0 §5.1, the same
/// rules `siros-oid4vp`'s intake applies): a non-empty array of
/// objects, each with a string `format`, a `data` object or string,
/// and `credential_ids` that, when present, name the request's
/// Credential Queries.
#[tokio::test]
async fn a_misshapen_verifier_info_refuses_the_request() {
    let http = FakeHttp { body: Vec::new() };
    let fixtures: Vec<serde_json::Value> = vec![
        json!({"format": "registration_cert"}),
        json!([{"format": "registration_cert", "data": "x", "credential_ids": []}]),
        json!([{"format": "registration_cert", "data": "x", "credential_ids": ["not-a-query"]}]),
        json!({"not": "an array"}),
        json!([]),
        json!(["not an object"]),
        json!([{"data": "no format"}]),
        json!([{"format": 3, "data": "x"}]),
        json!([{"format": "registration_cert"}]),
    ];
    for fixture in fixtures {
        let params = request_params(fixture.clone());
        assert!(
            matches!(
                parse_request(&http, &params).await,
                Err(RequestError::VerifierInfo(_))
            ),
            "refuses the misshapen verifier_info {fixture}"
        );
    }
}

/// `credential_ids` that name the request's own Credential Queries
/// parse (§5.1: the ids the attestations apply to).
#[tokio::test]
async fn credential_ids_naming_the_querys_credentials_parse() {
    let http = FakeHttp { body: Vec::new() };
    let params = request_params(json!([
        {"format": "other", "data": "x", "credential_ids": ["pid-query"]},
    ]));
    let request = parse_request(&http, &params)
        .await
        .expect("the request parses");
    assert_eq!(request.registration_cert_jws(), None);
}

/// The multisigned Digital Credentials API form (OpenID4VP 1.0
/// A.3.2.2): `client_id` and `verifier_info` travel in each
/// signature's protected header — the request's `verifier_info` is the
/// qualifying signature's, and a payload that carries none does not
/// shadow it.
#[tokio::test]
async fn the_multisigned_form_reads_the_qualifying_signatures_verifier_info() {
    let jws = wrprc_jws();
    let payload = json!({
        "nonce": "nonce-1",
        "response_uri": "https://verifier.example/response",
        "response_mode": "direct_post",
        "state": "state-1",
        "dcql_query": dcql_query(),
    });
    let payload_text = jose_rs::base64url::encode(payload.to_string().as_bytes());
    let header = json!({
        "typ": "oauth-authz-req+jwt",
        "alg": "ES256",
        "kid": "vp-verifier-key-1",
        "x5c": [verifier_jwk()["x5c"][0].as_str().unwrap_or_default()],
        "client_id": format!("x509_hash:{}", verifier_hash()),
        "verifier_info": [registration_cert_element(&jws)],
    });
    let protected = jose_rs::base64url::encode(header.to_string().as_bytes());
    // RFC 9052 §4.4: the signature is over ASCII(protected) || '.' ||
    // the payload — the compact-equivalent input.
    let tbs = format!("{protected}.{payload_text}");
    let jwk: jose_rs::jwk::Jwk =
        serde_json::from_value(verifier_jwk()).expect("the verifier JWK parses");
    let signer = {
        let software = jose_rs::jwk::jwk_to_software_key(&jwk).expect("the key converts");
        kryptering::SoftwareSigner::new(
            kryptering::SignatureAlgorithm::Ecdsa(
                kryptering::EcCurve::P256,
                kryptering::HashAlgorithm::Sha256,
            ),
            software,
        )
        .expect("the signer builds")
    };
    let signature = kryptering::Signer::sign(&signer, tbs.as_bytes()).expect("the request signs");
    let object = json!({
        "payload": payload_text,
        "signatures": [{
            "protected": protected,
            "signature": jose_rs::base64url::encode(&signature),
        }],
    });
    // The by-reference form: the request object fetched from the
    // request_uri.
    let http = FakeHttp {
        body: object.to_string().into_bytes(),
    };
    let params = json!({"request_uri": "https://verifier.example/request.jwt"});
    let request = parse_request(&http, &params)
        .await
        .expect("the multisigned form parses");
    // The qualifying signature's client_id and verifier_info.
    assert_eq!(request.client_id, format!("x509_hash:{}", verifier_hash()),);
    assert_eq!(request.registration_cert_jws(), Some(jws.as_str()));
}

// ─── The trust evaluation's context ───────────────────────────────────────

/// A request for the context tests.
fn context_request(
    verifier_info: Option<Vec<VerifierInfoAttestation>>,
    dcql_query: Option<serde_json::Value>,
) -> AuthorizationRequest {
    AuthorizationRequest {
        client_id: "x509_san_dns:verifier.example".to_owned(),
        client_id_scheme: ClientIdScheme::X509SanDns,
        request_uri: String::new(),
        response_uri: "https://verifier.example/response".to_owned(),
        redirect_uri: String::new(),
        response_mode: ResponseMode::DirectPost,
        nonce: "nonce-1".to_owned(),
        state: String::new(),
        dcql_query,
        transaction_data_raw: Vec::new(),
        client_metadata: None,
        client_metadata_uri: String::new(),
        verifier_jwk: None,
        scope: String::new(),
        request_jwt: None,
        x5c: None,
        attestation_jwt: None,
        expected_origins: Vec::new(),
        dc_api_origin: String::new(),
        verifier_info,
    }
}

/// The context the PDP receives carries the registration certificate
/// and the DCQL query under the go-trust keys: `wrprc` is the
/// serialized certificate (the compact JWS, not the RO-16 encoding the
/// verifier sent), `query` the request's DCQL query, verbatim.
#[test]
fn the_eval_context_carries_the_wrprc_and_the_query() {
    let jws = wrprc_jws();
    let query = dcql_query();
    let request = context_request(
        Some(vec![VerifierInfoAttestation::RegistrationCert {
            jws: jws.clone(),
        }]),
        Some(query.clone()),
    );
    let context = build_eval_context(&request);
    assert_eq!(context.get("wrprc"), Some(&json!(jws)));
    assert_eq!(context.get("query"), Some(&query));
}

/// A request without a registration certificate sends NO `wrprc`
/// member: go-trust distinguishes an absent one (the pre-EAAP shape)
/// from a present-but-invalid one (denied), so an empty member would
/// refuse every request that carries no certificate. The `query` rides
/// along whenever the request carried one.
#[test]
fn the_eval_context_carries_no_wrprc_without_a_registration_cert() {
    let request = context_request(None, Some(dcql_query()));
    let context = build_eval_context(&request);
    assert!(
        context.get("wrprc").is_none(),
        "no certificate, no wrprc member"
    );
    assert!(context.get("query").is_some(), "the query rides along");

    let scope_only = context_request(None, None);
    let context = build_eval_context(&scope_only);
    assert!(context.get("query").is_none(), "no query, no query member");
}

/// The registrar dataset's `intendedUseIdentifier` (ETSI TS 119 472-2
/// RO-06..12) reaches the PDP as `intended_use_id`, verbatim — a
/// malformed value too, which go-trust denies rather than the engine
/// guessing at it. No dataset, or a dataset without the member, sends
/// no member: go-trust then has no intended use to check.
#[test]
fn the_eval_context_carries_the_intended_use_id() {
    let dataset = |data: serde_json::Value| VerifierInfoAttestation::Other {
        format: "registrar_dataset".to_owned(),
        data,
    };
    let with = |attestations: Vec<VerifierInfoAttestation>| {
        build_eval_context(&context_request(Some(attestations), None))
    };
    let cert = || VerifierInfoAttestation::RegistrationCert { jws: wrprc_jws() };

    let context = with(vec![
        cert(),
        dataset(json!({"intendedUseIdentifier": "age-check", "registryURI": "https://r.example"})),
    ]);
    assert_eq!(context.get("intended_use_id"), Some(&json!("age-check")));

    let context = with(vec![cert(), dataset(json!({"intendedUseIdentifier": 7}))]);
    assert_eq!(
        context.get("intended_use_id"),
        Some(&json!(7)),
        "a malformed value is the PDP's to deny"
    );

    let context = with(vec![
        cert(),
        dataset(json!({"registryURI": "https://r.example"})),
    ]);
    assert!(context.get("intended_use_id").is_none());

    // Another format's member of the same name is not the dataset's.
    let context = with(vec![
        cert(),
        VerifierInfoAttestation::Other {
            format: "something_else".to_owned(),
            data: json!({"intendedUseIdentifier": "age-check"}),
        },
    ]);
    assert!(context.get("intended_use_id").is_none());

    let context = build_eval_context(&context_request(None, None));
    assert!(context.get("intended_use_id").is_none());
}

// ─── The flow end to end ─────────────────────────────────────────────────

mod flow_tests {
    use super::*;
    use engine_core::runtime::{FlowContext, FlowHandler};
    use engine_core::Ports;
    use engine_oid4vp_legacy::Oid4vpFlow;
    use engine_ports::{
        AttestationParams, AttestationResult, ConsentParams, ConsentResult, DpopProofParams,
        DpopProofResult, EvaluationRequest, EvaluationResponse, Host, HostError, HttpError,
        HttpResponse, KeyValue, KeyValueEntry, MatchParams, MatchResult, Pdp, PdpError, Rng,
        SignParams, SignResult, VpParams, VpResult, VpSelection,
    };
    use std::sync::{Arc, Mutex};
    use wmp_core::methods::*;

    /// The PDP that records every evaluation it was asked for.
    struct RecordingPdp {
        evaluations: Mutex<Vec<EvaluationRequest>>,
    }

    #[async_trait::async_trait]
    impl Pdp for RecordingPdp {
        async fn evaluate(
            &self,
            request: EvaluationRequest,
        ) -> Result<EvaluationResponse, PdpError> {
            self.evaluations
                .lock()
                .map(|mut evaluations| evaluations.push(request))
                .ok();
            Ok(EvaluationResponse {
                trusted: true,
                decision: Some("in the registry".to_owned()),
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

    /// The host that answers the whole ask chain.
    struct PresentingHost;

    #[async_trait::async_trait]
    impl Host for PresentingHost {
        async fn request_sign(&self, _params: SignParams) -> Result<SignResult, HostError> {
            Err(HostError::Cannot(
                "no plain sign in the verifier_info test".to_owned(),
            ))
        }
        async fn request_match(&self, _params: MatchParams) -> Result<MatchResult, HostError> {
            Ok(MatchResult {
                selections: vec![VpSelection {
                    credential_query_id: "pid-query".to_owned(),
                    credential_id: "cred-pid".to_owned(),
                    disclosed_claims: vec!["given_name".to_owned()],
                }],
                handle: None,
            })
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
        async fn request_vp(&self, _params: VpParams) -> Result<VpResult, HostError> {
            Ok(VpResult {
                vp_token: "token-pid".to_owned(),
                refusal: None,
            })
        }
        async fn request_dpop_proof(
            &self,
            _params: DpopProofParams,
        ) -> Result<DpopProofResult, HostError> {
            Err(HostError::Cannot("no client-held dpop".to_owned()))
        }
        async fn request_attestation(
            &self,
            _params: AttestationParams,
        ) -> Result<AttestationResult, HostError> {
            Err(HostError::Cannot("no attestation".to_owned()))
        }
        fn progress(&self, _flow_id: &str, _step: &str, _detail: Option<String>) {}
    }

    /// The HTTP that answers the response submission.
    struct ScriptedHttp;

    #[async_trait::async_trait]
    impl HttpClient for ScriptedHttp {
        async fn send(&self, _request: HttpRequest) -> Result<HttpResponse, HttpError> {
            Ok(HttpResponse {
                status: 200,
                headers: Vec::new(),
                body: br#"{"redirect_uri":"https://verifier.example/done"}"#.to_vec(),
            })
        }
    }

    struct FixedClock;
    #[async_trait::async_trait]
    impl engine_ports::Clock for FixedClock {
        fn now_unix(&self) -> i64 {
            1_000
        }
        async fn sleep(&self, _duration_ms: u64) {}
    }

    struct FakeRng;
    impl Rng for FakeRng {
        fn fill(&self, _buf: &mut [u8]) -> bool {
            true
        }
    }

    struct MemKv(Mutex<rustc_hash::FxHashMap<String, Vec<u8>>>);
    #[async_trait::async_trait]
    impl KeyValue for MemKv {
        async fn get(
            &self,
            key: &str,
        ) -> Result<Option<KeyValueEntry>, engine_ports::KeyValueError> {
            Ok({
                self.0
                    .lock()
                    .map_err(|e| engine_ports::KeyValueError(e.to_string()))?
                    .get(key)
                    .map(|value| KeyValueEntry {
                        value: value.clone(),
                        ttl_secs: None,
                    })
            })
        }
        async fn put(
            &self,
            key: &str,
            entry: KeyValueEntry,
        ) -> Result<(), engine_ports::KeyValueError> {
            self.0
                .lock()
                .map(|mut store| store.insert(key.to_owned(), entry.value))
                .ok();
            Ok(())
        }
        async fn delete(&self, key: &str) -> Result<(), engine_ports::KeyValueError> {
            self.0.lock().map(|mut store| store.remove(key)).ok();
            Ok(())
        }
    }

    struct NoTelemetry;
    impl engine_ports::Telemetry for NoTelemetry {
        fn event(&self, _event: engine_ports::TelemetryEvent) {}
    }

    fn flow_context(pdp: Arc<RecordingPdp>) -> FlowContext {
        let store = Arc::new(wmp_core::session::MemorySessionStore::new());
        let handler = Arc::new(wmp_core::sessionservice::SessionHandler::new(
            Arc::new(
                wmp_core::sessionservice::SessionService::new(
                    wmp_core::sessionservice::SessionServiceConfig {
                        store: Some(store.clone()),
                        entropy: Some(Arc::new(|bytes: &mut [u8]| {
                            for (i, b) in bytes.iter_mut().enumerate() {
                                *b = i as u8;
                            }
                            true
                        })),
                        ..wmp_core::sessionservice::SessionServiceConfig::default()
                    },
                )
                .unwrap_or_else(|_| panic!("session service")),
            ),
            Arc::new(|| 0),
        ));
        let peer = wmp_core::peer::PeerBuilder::new(handler)
            .session_store(store)
            .build();
        FlowContext {
            flow_id: "flow-vp-1".to_owned(),
            flow_type: "oid4vp".to_owned(),
            session: None,
            ports: Arc::new(Ports {
                http: Arc::new(ScriptedHttp),
                clock: Arc::new(FixedClock),
                rng: Arc::new(FakeRng),
                host: Arc::new(PresentingHost),
                pdp,
                kv: Arc::new(MemKv(Mutex::new(rustc_hash::FxHashMap::default()))),
                telemetry: Arc::new(NoTelemetry),
                consent_check: engine_ports::ConsentCheckMode::Warn,
                registration_policy: engine_ports::RegistrationPolicyMode::Notify,
                require_authorization_response_issuer: false,
                metadata_type: engine_core::oid4vci::types::MetadataType::default(),
                request_encryption:
                    engine_core::oid4vci::encryption::RequestEncryptionPolicy::default(),
                issuance_selection: engine_core::oid4vci::selection::SelectionPolicy::default(),
                notifications: Arc::new(
                    engine_core::oid4vci::notification::NotificationContexts::default(),
                ),
            }),
            peer,
            request_context: wmp_core::context::RequestContext::default(),
        }
    }

    fn start_params(verifier_info: serde_json::Value) -> FlowStartParams {
        FlowStartParams {
            wmp: wmp_core::types::Metadata::default(),
            flow_id: "flow-vp-1".to_owned(),
            flow_type: "oid4vp".to_owned(),
            params: serde_json::value::RawValue::from_string(
                request_params(verifier_info).to_string(),
            )
            .ok(),
            timeout: None,
        }
    }

    /// The verifier trust evaluation the flow makes carries the
    /// registration certificate and the DCQL query (issue #193): the
    /// PDP sees `context.wrprc` — the serialized certificate, the RO-16
    /// encoding decoded — and `context.query`, so go-trust can check
    /// the registration and detect over-request.
    #[tokio::test]
    async fn the_flow_sends_the_wrprc_and_query_to_the_pdp() {
        let pdp = Arc::new(RecordingPdp {
            evaluations: Mutex::new(Vec::new()),
        });
        let ctx = flow_context(pdp.clone());
        Oid4vpFlow
            .start_flow(
                &ctx,
                &start_params(json!([registration_cert_element(&wrprc_jws())])),
            )
            .await
            .expect("the presentation flow completes");

        let evaluations = pdp.evaluations.lock().expect("lock");
        assert_eq!(evaluations.len(), 1, "one verifier trust evaluation");
        let context = &evaluations[0].context;
        assert_eq!(
            context.get("wrprc").and_then(serde_json::Value::as_str),
            Some(wrprc_jws().as_str()),
            "the registration certificate reaches the PDP decoded (RO-16)"
        );
        assert_eq!(
            context.get("query"),
            Some(&dcql_query()),
            "the DCQL query reaches the PDP verbatim"
        );
    }
}
