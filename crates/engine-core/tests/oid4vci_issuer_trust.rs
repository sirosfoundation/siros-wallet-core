//! Signed Credential Issuer Metadata and the issuer's trust decision (#364). The engine verifies
//! a signed metadata before it reads a value of it, and the PDP receives the key the signature
//! verified under. The oracles are independent of the engine's JOSE stack: siros-testkit signs
//! with p256, and OpenID4VCI 1.0 Appendix I.1 publishes a signed document.

use std::sync::Mutex;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use engine_core::oid4vci::issuer::resolve_issuer_metadata;
use engine_core::oid4vci::issuer_keys::IssuerKeys;
use engine_core::oid4vci::signed_metadata::SignedMetadataRefusal;
use engine_core::oid4vci::trust::{evaluate_issuer_trust, TrustError};
use engine_core::oid4vci::types::{IssuerMetadata, IssuerMetadataError, MetadataType};
use engine_ports::{
    EvaluationEvidence, EvaluationRequest, EvaluationResponse, Pdp, PdpError, ResolveRequest,
    ResolveResponse,
};
use serde_json::{json, Value};
use siros_testkit::jose::{compact_jws, key_jwk, P256Scalar};
use siros_testkit::x509::{certificate, point, x5c, Leaf};

const ISSUER: &str = "https://issuer.example";

/// The Clock port's time: 2027-01-15.
const NOW: i64 = 1_800_000_000;

/// The trusted issuer's signing key and another key.
const TRUSTED: [u8; 32] = [0x11; 32];
const OTHER: [u8; 32] = [0x22; 32];

/// The 1.0 `typ` of a served document (§12.2.3).
const TYP: &str = "openidvci-issuer-metadata+jwt";

// ── The fakes ───────────────────────────────────────────────────────────────

/// Serves one metadata document.
struct FixedHttp {
    content_type: &'static str,
    body: Vec<u8>,
}

#[async_trait::async_trait]
impl engine_ports::HttpClient for FixedHttp {
    async fn send(
        &self,
        request: engine_ports::HttpRequest,
    ) -> Result<engine_ports::HttpResponse, engine_ports::HttpError> {
        assert_eq!(request.purpose, engine_ports::FetchPurpose::IssuerMetadata);
        Ok(engine_ports::HttpResponse {
            status: 200,
            headers: vec![("content-type".to_owned(), self.content_type.to_owned())],
            body: self.body.clone(),
        })
    }
}

/// The PDP of a signed metadata whose header names its key by `x5c` or `jwk`: never asked
/// before the trust decision.
struct NoFederation;

#[async_trait::async_trait]
impl Pdp for NoFederation {
    async fn evaluate(&self, request: EvaluationRequest) -> Result<EvaluationResponse, PdpError> {
        panic!("unexpected federation question on {}", request.subject)
    }

    async fn resolve(&self, _request: ResolveRequest) -> Result<ResolveResponse, PdpError> {
        Err(PdpError::NotImplemented)
    }
}

/// Captures the evaluation request and answers trusted.
struct CapturingPdp {
    request: Mutex<Option<EvaluationRequest>>,
}

#[async_trait::async_trait]
impl Pdp for CapturingPdp {
    async fn evaluate(&self, request: EvaluationRequest) -> Result<EvaluationResponse, PdpError> {
        *self
            .request
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(request);
        Ok(EvaluationResponse {
            trusted: true,
            decision: Some("test".to_owned()),
            context: None,
        })
    }

    async fn resolve(&self, _request: ResolveRequest) -> Result<ResolveResponse, PdpError> {
        Err(PdpError::NotImplemented)
    }
}

// ── The fixtures ────────────────────────────────────────────────────────────

fn scalar(octets: [u8; 32]) -> P256Scalar {
    P256Scalar::new(octets).expect("a P-256 scalar")
}

/// The trusted issuer's `x5c`: its leaf, issued by the test root, then the root.
fn trusted_chain() -> Vec<String> {
    let leaf = certificate(&Leaf {
        subject: "issuer.example",
        point: point(&TRUSTED).expect("a P-256 scalar"),
        dns: &["issuer.example"],
        uris: &[],
    })
    .expect("the test root signs");
    x5c(&leaf).expect("the test root")
}

/// A protected header of `alg` and `typ` that names the trusted chain.
fn chain_header(alg: &str, typ: Option<&str>) -> Value {
    let mut header = json!({"alg": alg, "x5c": trusted_chain()});
    if let Some(typ) = typ {
        header["typ"] = json!(typ);
    }
    header
}

/// The claims of a served document that holds every rule.
fn document_claims() -> Value {
    json!({
        "sub": ISSUER,
        "iat": NOW - 3600,
        "credential_issuer": ISSUER,
        "credential_endpoint": "https://issuer.example/credential",
        "display": [{"name": "Trusted University"}],
    })
}

/// The claims of a `signed_metadata` member that holds every rule.
fn member_claims() -> Value {
    json!({
        "iss": "https://registry.example",
        "sub": ISSUER,
        "iat": NOW - 3600,
        "credential_endpoint": "https://issuer.example/credential",
    })
}

/// A compact JWS of `header` and `claims`, signed with ES256 under `key` by p256.
fn signed(key: [u8; 32], header: &Value, claims: &Value) -> String {
    compact_jws(&scalar(key), &header.to_string(), &claims.to_string()).expect("p256 signs")
}

/// A compact JWS of `header` and `claims` whose signature is `signature`.
fn with_signature(header: &Value, claims: &Value, signature: &[u8]) -> String {
    format!(
        "{}.{}.{}",
        URL_SAFE_NO_PAD.encode(header.to_string()),
        URL_SAFE_NO_PAD.encode(claims.to_string()),
        URL_SAFE_NO_PAD.encode(signature)
    )
}

/// `claims` without `name`.
fn without(mut claims: Value, name: &str) -> Value {
    claims
        .as_object_mut()
        .map(|claims| claims.remove(name))
        .expect("the claims are an object");
    claims
}

/// `claims` with `name` set to `value`.
fn with(mut claims: Value, name: &str, value: Value) -> Value {
    claims[name] = value;
    claims
}

/// A served document of the compact JWS `jws`.
fn served(jws: String) -> FixedHttp {
    FixedHttp {
        content_type: "application/jwt",
        body: jws.into_bytes(),
    }
}

/// A JSON document whose `signed_metadata` member is `member`, beside plain values the member
/// overrides.
fn carrying(member: Value) -> FixedHttp {
    FixedHttp {
        content_type: "application/json",
        body: json!({
            "credential_issuer": ISSUER,
            "credential_endpoint": "https://plain.example/credential",
            "signed_metadata": member,
        })
        .to_string()
        .into_bytes(),
    }
}

/// A served document signed with ES384 by a P-384 key its `jwk` names: a valid signature under
/// an algorithm outside the engine's set. jose-rs signs it; p256 knows no P-384.
fn es384_document() -> FixedHttp {
    let mut key = jose_rs::jwk::generate_ec("P-384").expect("a P-384 key");
    key.alg = Some("ES384".to_owned());
    let mut header = jose_rs::JoseHeader::new("ES384");
    header.typ = Some(TYP.to_owned());
    header.jwk = Some(serde_json::to_value(key.to_public_jwk()).expect("the JWK serializes"));
    let jws = jose_rs::jws::compact::sign_with_jwk_options(
        &key,
        document_claims().to_string().as_bytes(),
        &header,
        &jose_rs::jws::SignOptions::new().with_key_reference_headers(true),
    )
    .expect("jose-rs signs");
    served(jws)
}

/// What resolving `http`'s document answers under `policy`.
async fn resolve(
    http: &FixedHttp,
    issuer: &str,
    policy: MetadataType,
) -> Result<IssuerMetadata, IssuerMetadataError> {
    resolve_issuer_metadata(http, &NoFederation, issuer, policy, true, NOW).await
}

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

/// The issuer's keys of `metadata`, gathered as the flow gathers them.
async fn keys_of(metadata: &IssuerMetadata) -> IssuerKeys {
    let offered = engine_core::oid4vci::types::OfferedConfigurations::resolve(metadata, &[])
        .expect("an empty offer resolves");
    IssuerKeys::gather(&NoFetch, metadata, &offered, false)
        .await
        .expect("the keys gather")
}

/// The key material the trust decision on `metadata` sends the PDP.
async fn key_material(metadata: &IssuerMetadata) -> Value {
    let pdp = CapturingPdp {
        request: Mutex::new(None),
    };
    evaluate_issuer_trust(&pdp, &metadata.credential_issuer, &keys_of(metadata).await)
        .await
        .expect("the PDP trusts");
    let request = pdp
        .request
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .take()
        .expect("the PDP was called");
    serde_json::from_slice(&request.evidence.into_slots().0).expect("the key material is JSON")
}

// ── The refusal rules ───────────────────────────────────────────────────────

/// Each signed metadata breaks one rule, and each policy refuses it with that rule. None falls
/// back to the plain values. The rows cover the served document (OpenID4VCI 1.0 §12.2.3) and
/// the `signed_metadata` member (draft 13 §11.2.3).
#[tokio::test]
async fn a_signed_metadata_that_breaks_a_rule_is_refused_under_every_policy() {
    let typed = || chain_header("ES256", Some(TYP));
    let untyped = || chain_header("ES256", None);
    let rows: Vec<(&str, FixedHttp, SignedMetadataRefusal)> = vec![
        (
            "#364: a trusted chain over a garbage signature",
            served(with_signature(&typed(), &document_claims(), b"garbage")),
            SignedMetadataRefusal::Signature,
        ),
        (
            "a trusted chain over another key's signature",
            carrying(json!(signed(OTHER, &untyped(), &member_claims()))),
            SignedMetadataRefusal::Signature,
        ),
        (
            "RFC 7517 §4.4: a valid signature whose JWK names another algorithm",
            served(signed(
                TRUSTED,
                &json!({"alg": "ES256", "typ": TYP,
                    "jwk": stated_jwk(TRUSTED, KID, json!({"alg": "ES384"}))}),
                &document_claims(),
            )),
            SignedMetadataRefusal::Key,
        ),
        (
            "sub names another issuer",
            served(signed(
                TRUSTED,
                &typed(),
                &with(
                    document_claims(),
                    "sub",
                    json!("https://issuer.attacker.example"),
                ),
            )),
            SignedMetadataRefusal::Subject {
                sub: Some("https://issuer.attacker.example".to_owned()),
            },
        ),
        (
            "no iat",
            carrying(json!(signed(
                TRUSTED,
                &untyped(),
                &without(member_claims(), "iat")
            ))),
            SignedMetadataRefusal::IssuedAt,
        ),
        (
            "iat is no NumericDate",
            served(signed(
                TRUSTED,
                &typed(),
                &with(document_claims(), "iat", json!("1799996400")),
            )),
            SignedMetadataRefusal::NotNumericDate { claim: "iat" },
        ),
        (
            "ES384, outside the engine's set",
            es384_document(),
            SignedMetadataRefusal::Algorithm {
                alg: "ES384".to_owned(),
            },
        ),
        (
            "alg none",
            carrying(json!(with_signature(
                &chain_header("none", None),
                &member_claims(),
                b""
            ))),
            SignedMetadataRefusal::Algorithm {
                alg: "none".to_owned(),
            },
        ),
        (
            "a served document typed JWT",
            served(signed(
                TRUSTED,
                &chain_header("ES256", Some("JWT")),
                &document_claims(),
            )),
            SignedMetadataRefusal::Typ {
                typ: Some("JWT".to_owned()),
            },
        ),
        (
            "a member without iss",
            carrying(json!(signed(
                TRUSTED,
                &untyped(),
                &without(member_claims(), "iss")
            ))),
            SignedMetadataRefusal::Issuer,
        ),
        (
            "a member whose JWT carries signed_metadata",
            carrying(json!(signed(
                TRUSTED,
                &untyped(),
                &with(member_claims(), "signed_metadata", json!("eyJ.eyJ.sig")),
            ))),
            SignedMetadataRefusal::Nested,
        ),
        (
            "exp has passed",
            served(signed(
                TRUSTED,
                &typed(),
                &with(document_claims(), "exp", json!(NOW - 3600)),
            )),
            SignedMetadataRefusal::Expired,
        ),
        (
            "nbf is ahead",
            served(signed(
                TRUSTED,
                &typed(),
                &with(document_claims(), "nbf", json!(NOW + 3600)),
            )),
            SignedMetadataRefusal::NotYetValid,
        ),
        (
            "a header that names no key",
            served(signed(
                TRUSTED,
                &json!({"alg": "ES256", "typ": TYP}),
                &document_claims(),
            )),
            SignedMetadataRefusal::NoKey,
        ),
        (
            "a header that names its key by x5u alone (RFC 7515 §4.1.5)",
            served(signed(
                TRUSTED,
                &json!({"alg": "ES256", "typ": TYP, "x5u": "https://issuer.example/x5c.pem"}),
                &document_claims(),
            )),
            SignedMetadataRefusal::NoKey,
        ),
        (
            "a header that names its key by jku alone (RFC 7515 §4.1.2)",
            carrying(json!(signed(
                TRUSTED,
                &json!({"alg": "ES256", "jku": "https://issuer.example/jwks"}),
                &member_claims(),
            ))),
            SignedMetadataRefusal::NoKey,
        ),
        (
            "a signed_metadata member that is no string",
            carrying(json!({"alg": "ES256"})),
            SignedMetadataRefusal::Member,
        ),
    ];
    let policies = [
        MetadataType::PreferSigned,
        MetadataType::RequireSigned,
        MetadataType::PreferUnsigned,
        MetadataType::RequireUnsigned,
        MetadataType::Any,
    ];
    let mut failures = Vec::new();
    for (name, http, refusal) in &rows {
        for policy in &policies {
            match resolve(http, ISSUER, *policy).await {
                Err(IssuerMetadataError::SignedVerificationFailed(found)) if &found == refusal => {}
                Err(other) => failures.push(format!("{name}, {policy:?}: refused as {other}")),
                Ok(_) => failures.push(format!("{name}, {policy:?}: accepted")),
            }
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

// ── The honest paths ────────────────────────────────────────────────────────

/// A served document under the trusted chain resolves. The PDP receives that chain, and a
/// `jwks` the payload names does not replace it.
#[tokio::test]
async fn a_served_document_sends_the_chain_it_verified_under() {
    let claims = with(
        document_claims(),
        "credential_configurations_supported",
        json!({"pid": {"jwks": {"keys": [{"kty": "EC", "crv": "P-256"}]}}}),
    );
    let http = served(signed(TRUSTED, &chain_header("ES256", Some(TYP)), &claims));
    let metadata = resolve(&http, ISSUER, MetadataType::PreferSigned)
        .await
        .expect("the document verifies");
    assert!(metadata.signer.is_some());
    assert_eq!(key_material(&metadata).await, json!(trusted_chain()));
}

/// A member under the trusted chain resolves. Its values replace the plain ones (draft 13
/// §11.2.3), and the PDP receives the chain.
#[tokio::test]
async fn a_signed_member_wins_over_the_plain_values() {
    let http = carrying(json!(signed(
        TRUSTED,
        &chain_header("ES256", None),
        &member_claims()
    )));
    let metadata = resolve(&http, ISSUER, MetadataType::PreferSigned)
        .await
        .expect("the member verifies");
    assert_eq!(
        metadata.credential_endpoint,
        "https://issuer.example/credential"
    );
    let raw: Value = serde_json::from_slice(&metadata.raw).expect("the raw document is JSON");
    assert_eq!(
        raw["credential_endpoint"],
        json!("https://issuer.example/credential")
    );
    assert_eq!(key_material(&metadata).await, json!(trusted_chain()));
}

/// A served document whose header names its key as a `jwk` resolves. The PDP receives that
/// public key.
#[tokio::test]
async fn a_served_document_sends_the_jwk_it_verified_under() {
    let jwk: Value = serde_json::from_str(
        &key_jwk(&scalar(TRUSTED))
            .expect("the public JWK")
            .written_compact(),
    )
    .expect("the JWK is JSON");
    let header = json!({"alg": "ES256", "typ": TYP, "jwk": jwk});
    let claims = document_claims();
    let http = served(signed(TRUSTED, &header, &claims));
    let metadata = resolve(&http, ISSUER, MetadataType::RequireSigned)
        .await
        .expect("the document verifies");
    assert_eq!(metadata.raw, claims.to_string().as_bytes());
    let material = key_material(&metadata).await;
    for member in ["kty", "crv", "x", "y"] {
        assert_eq!(material[member], jwk[member], "{member}");
    }
}

/// Serves one document under a content type, and keeps each `Accept` header it receives.
struct TypedHttp {
    content_type: &'static str,
    body: Vec<u8>,
    accepted: Mutex<Vec<String>>,
}

#[async_trait::async_trait]
impl engine_ports::HttpClient for TypedHttp {
    async fn send(
        &self,
        request: engine_ports::HttpRequest,
    ) -> Result<engine_ports::HttpResponse, engine_ports::HttpError> {
        let accept = request
            .headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("accept"))
            .map(|(_, value)| value.clone())
            .expect("an Accept header");
        self.accepted
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push(accept);
        Ok(engine_ports::HttpResponse {
            status: 200,
            headers: vec![("content-type".to_owned(), self.content_type.to_owned())],
            body: self.body.clone(),
        })
    }
}

/// Each media type of the signed form, one row each. A policy that asks for the signed form
/// names it in `Accept`, and a document served under it verifies, its chain sent to the PDP.
#[tokio::test]
async fn each_media_type_of_the_signed_form_is_asked_for_and_read() {
    let rows = [
        // OpenID4VCI 1.0 Appendix G.6.3 registers it for §12.2.3's signed metadata.
        "application/openidvci-issuer-metadata+jwt",
        // §12.2.2: "a signed JSON Web Token (JWT) ... using the media type application/jwt".
        "application/jwt",
        // `main` asks for it and reads it (main:crates/engine-core/src/oid4vci/types.rs:83).
        "application/openid-credential-issuer+jwt",
    ];
    for content_type in rows {
        for policy in [MetadataType::PreferSigned, MetadataType::RequireSigned] {
            let http = TypedHttp {
                content_type,
                body: signed(
                    TRUSTED,
                    &chain_header("ES256", Some(TYP)),
                    &document_claims(),
                )
                .into_bytes(),
                accepted: Mutex::new(Vec::new()),
            };
            let metadata = resolve_issuer_metadata(&http, &NoFederation, ISSUER, policy, true, NOW)
                .await
                .unwrap_or_else(|e| panic!("{content_type}, {policy:?}: {e}"));
            assert!(metadata.signer.is_some(), "{content_type}, {policy:?}");
            assert_eq!(key_material(&metadata).await, json!(trusted_chain()));
            let accepted = http
                .accepted
                .into_inner()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let [accept] = accepted.as_slice() else {
                panic!("{content_type}, {policy:?}: one request, got {accepted:?}");
            };
            assert!(
                accept
                    .split(',')
                    .any(|listed| listed.trim() == content_type),
                "{content_type}, {policy:?}: Accept {accept}"
            );
        }
    }
}

/// OpenID4VCI 1.0 Appendix I.1's signed document, as published: ES256 under its `x5c` leaf.
const PUBLISHED: &str = concat!(
    "eyJhbGciOiJFUzI1NiIsInR5cCI6Im9wZW5pZHZjaS1pc3N1ZXItbWV0YWRhdGErand0IiwieDVjIjpbIk1JSUI5",
    "RENDQVpxZ0F3SUJBZ0lVRkFIcFd2VjdOR1J4T05JSFQvQ0N3RUU5QmE0d0NnWUlLb1pJemowRUF3SXdLREVtTUNR",
    "R0ExVUVBd3dkWTNKbFpHVnVkR2xoYkMxcGMzTjFaWEl1WlhoaGJYQnNaUzVqYjIwd0lCY05NalV3TnpJeU1EZ3lP",
    "REEyV2hnUE1qQTFOVEEzTVRVd09ESTRNRFphTUNneEpqQWtCZ05WQkFNTUhXTnlaV1JsYm5ScFlXd3RhWE56ZFdW",
    "eUxtVjRZVzF3YkdVdVkyOXRNRmt3RXdZSEtvWkl6ajBDQVFZSUtvWkl6ajBEQVFjRFFnQUVsSG50aWhHdTV2Q3Rr",
    "WituMllhQ28rdW5ubndrd2xVUHBUc25PMk9TdnpvVHNYdGQxazE4WWhBUGhPTjYvbERXei9mN0FNcmRWN0xNZ0JZ",
    "U3BwMndKS09CbnpDQm5EQWRCZ05WSFE0RUZnUVVhTWo0bmEvUWpjdHA3V2dyR2xxam0zUFQxU2t3SHdZRFZSMGpC",
    "Qmd3Rm9BVWFNajRuYS9RamN0cDdXZ3JHbHFqbTNQVDFTa3dEd1lEVlIwVEFRSC9CQVV3QXdFQi96QkpCZ05WSFJF",
    "RVFqQkFnaDFqY21Wa1pXNTBhV0ZzTFdsemMzVmxjaTVsZUdGdGNHeGxMbU52YllJZktpNWpjbVZrWlc1MGFXRnNM",
    "V2x6YzNWbGNpNWxlR0Z0Y0d4bExtTnZiVEFLQmdncWhrak9QUVFEQWdOSUFEQkZBaUJMWjNuTGhMT1diR2hBTGNS",
    "UHhQTGlIdFV1bGRqRFQ0MUZrOTBUand5MEpRSWhBT3NtWXpTcHNGenBqTjBPV1R2UEV5dURrL05nUnVmSjNkRGFn",
    "OHNaSjZkTSJdfQ.eyJzdWIiOiJodHRwczovL2NyZWRlbnRpYWwtaXNzdWVyLmV4YW1wbGUuY29tIiwiaWF0IjoxN",
    "TE2MjM5MDIyLCJjcmVkZW50aWFsX2lzc3VlciI6Imh0dHBzOi8vY3JlZGVudGlhbC1pc3N1ZXIuZXhhbXBsZS5jb",
    "20iLCJhdXRob3JpemF0aW9uX3NlcnZlcnMiOlsiaHR0cHM6Ly9zZXJ2ZXIuZXhhbXBsZS5jb20iXSwiY3JlZGVud",
    "GlhbF9lbmRwb2ludCI6Imh0dHBzOi8vY3JlZGVudGlhbC1pc3N1ZXIuZXhhbXBsZS5jb20vY3JlZGVudGlhbCIsI",
    "mRlZmVycmVkX2NyZWRlbnRpYWxfZW5kcG9pbnQiOiJodHRwczovL2NyZWRlbnRpYWwtaXNzdWVyLmV4YW1wbGUuY",
    "29tL2RlZmVycmVkX2NyZWRlbnRpYWwiLCJjcmVkZW50aWFsX3Jlc3BvbnNlX2VuY3J5cHRpb24iOnsiYWxnX3Zhb",
    "HVlc19zdXBwb3J0ZWQiOlsiRUNESC1FUyJdLCJlbmNfdmFsdWVzX3N1cHBvcnRlZCI6WyJBMTI4R0NNIl0sImVuY",
    "3J5cHRpb25fcmVxdWlyZWQiOmZhbHNlfSwiZGlzcGxheSI6W3sibmFtZSI6IkV4YW1wbGUgVW5pdmVyc2l0eSIsI",
    "mxvY2FsZSI6ImVuLVVTIn0seyJuYW1lIjoiRXhhbXBsZSBVbml2ZXJzaXTDqSIsImxvY2FsZSI6ImZyLUZSIn1dL",
    "CJjcmVkZW50aWFsX2NvbmZpZ3VyYXRpb25zX3N1cHBvcnRlZCI6eyJTRF9KV1RfVkNfZXhhbXBsZV9pbl9PcGVuS",
    "UQ0VkNJIjp7ImZvcm1hdCI6ImRjK3NkLWp3dCIsInNjb3BlIjoiU0RfSldUX1ZDX2V4YW1wbGVfaW5fT3BlbklEN",
    "FZDSSIsImNyeXB0b2dyYXBoaWNfYmluZGluZ19tZXRob2RzX3N1cHBvcnRlZCI6WyJqd2siXSwiY3JlZGVudGlhb",
    "F9zaWduaW5nX2FsZ192YWx1ZXNfc3VwcG9ydGVkIjpbIkVTMjU2Il0sInByb29mX3R5cGVzX3N1cHBvcnRlZCI6e",
    "yJqd3QiOnsicHJvb2Zfc2lnbmluZ19hbGdfdmFsdWVzX3N1cHBvcnRlZCI6WyJFUzI1NiJdLCJrZXlfYXR0ZXN0Y",
    "XRpb25zX3JlcXVpcmVkIjp7ImtleV9zdG9yYWdlIjpbImlzb18xODA0NV9tb2RlcmF0ZSJdLCJ1c2VyX2F1dGhlb",
    "nRpY2F0aW9uIjpbImlzb18xODA0NV9tb2RlcmF0ZSJdfX19LCJ2Y3QiOiJTRF9KV1RfVkNfZXhhbXBsZV9pbl9Pc",
    "GVuSUQ0VkNJIiwiY3JlZGVudGlhbF9tZXRhZGF0YSI6eyJkaXNwbGF5IjpbeyJuYW1lIjoiSWRlbnRpdHlDcmVkZ",
    "W50aWFsIiwibG9nbyI6eyJ1cmkiOiJodHRwczovL3VuaXZlcnNpdHkuZXhhbXBsZS5lZHUvcHVibGljL2xvZ28uc",
    "G5nIiwiYWx0X3RleHQiOiJhIHNxdWFyZSBsb2dvIG9mIGEgdW5pdmVyc2l0eSJ9LCJsb2NhbGUiOiJlbi1VUyIsI",
    "mJhY2tncm91bmRfY29sb3IiOiIjMTIxMDdjIiwidGV4dF9jb2xvciI6IiNGRkZGRkYifV0sImNsYWltcyI6W3sic",
    "GF0aCI6WyJnaXZlbl9uYW1lIl0sImRpc3BsYXkiOlt7Im5hbWUiOiJHaXZlbiBOYW1lIiwibG9jYWxlIjoiZW4tV",
    "VMifSx7Im5hbWUiOiJWb3JuYW1lIiwibG9jYWxlIjoiZGUtREUifV19LHsicGF0aCI6WyJmYW1pbHlfbmFtZSJdL",
    "CJkaXNwbGF5IjpbeyJuYW1lIjoiU3VybmFtZSIsImxvY2FsZSI6ImVuLVVTIn0seyJuYW1lIjoiTmFjaG5hbWUiL",
    "CJsb2NhbGUiOiJkZS1ERSJ9XX0seyJwYXRoIjpbImVtYWlsIl19LHsicGF0aCI6WyJwaG9uZV9udW1iZXIiXX0se",
    "yJwYXRoIjpbImFkZHJlc3MiXSwiZGlzcGxheSI6W3sibmFtZSI6IlBsYWNlIG9mIHJlc2lkZW5jZSIsImxvY2FsZ",
    "SI6ImVuLVVTIn0seyJuYW1lIjoiV29obnNpdHoiLCJsb2NhbGUiOiJkZS1ERSJ9XX0seyJwYXRoIjpbImFkZHJlc",
    "3MiLCJzdHJlZXRfYWRkcmVzcyJdfSx7InBhdGgiOlsiYWRkcmVzcyIsImxvY2FsaXR5Il19LHsicGF0aCI6WyJhZ",
    "GRyZXNzIiwicmVnaW9uIl19LHsicGF0aCI6WyJhZGRyZXNzIiwiY291bnRyeSJdfSx7InBhdGgiOlsiYmlydGhkY",
    "XRlIl19LHsicGF0aCI6WyJpc19vdmVyXzE4Il19LHsicGF0aCI6WyJpc19vdmVyXzIxIl19LHsicGF0aCI6WyJpc",
    "19vdmVyXzY1Il19XX19fX0.KkM97TGKU9yTAPnbTfSPVFT3RywX9_5QPEtNwMhiu8V_UPBGMYA2mkVc-VxGTm9vd",
    "eV482-TWnVfbub_kzS9Eg",
);

/// The published document resolves for its Credential Issuer, and the PDP receives its chain.
#[tokio::test]
async fn the_published_signed_document_verifies() {
    let issuer = "https://credential-issuer.example.com";
    let http = served(PUBLISHED.to_owned());
    let metadata = resolve(&http, issuer, MetadataType::PreferSigned)
        .await
        .expect("the published document verifies");
    let header = PUBLISHED.split('.').next().expect("a header part");
    let header: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(header).expect("base64url"))
        .expect("the header is JSON");
    assert_eq!(key_material(&metadata).await, header["x5c"]);
}

/// A plain document without key members sends the PDP empty key material: the PDP decides on
/// the identifier alone.
#[tokio::test]
async fn an_unsigned_document_without_key_members_sends_empty_material() {
    let http = FixedHttp {
        content_type: "application/json",
        body: json!({"credential_issuer": ISSUER})
            .to_string()
            .into_bytes(),
    };
    let metadata = resolve(&http, ISSUER, MetadataType::PreferSigned)
        .await
        .expect("the plain document resolves");
    assert!(metadata.signer.is_none());
    let pdp = CapturingPdp {
        request: Mutex::new(None),
    };
    evaluate_issuer_trust(&pdp, ISSUER, &keys_of(&metadata).await)
        .await
        .expect("trusted");
    let request = pdp
        .request
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .take()
        .expect("the PDP was called");
    assert_eq!(request.evidence, EvaluationEvidence::SubjectOnly);
}

// ── The key a federation states (kid, trust_chain) ─────────────────────────

/// The `kid` of the issuer's signing key in its federation metadata.
const KID: &str = "issuer-signing";

/// A Trust Chain as a header carries it: Entity Statements, which the PDP verifies.
fn trust_chain() -> Value {
    json!(["eyJ.leaf.sig", "eyJ.anchor.sig"])
}

/// The public JWK of `key` with the `kid` `kid` and the members `extra`.
fn stated_jwk(key: [u8; 32], kid: &str, extra: Value) -> Value {
    let mut jwk: Value = serde_json::from_str(
        &key_jwk(&scalar(key))
            .expect("the public JWK")
            .written_compact(),
    )
    .expect("the JWK is JSON");
    jwk["kid"] = json!(kid);
    if let (Some(jwk), Value::Object(extra)) = (jwk.as_object_mut(), extra) {
        jwk.extend(extra);
    }
    jwk
}

/// A trust decision's context that states `metadata` as the issuer's federation metadata
/// (OpenID Federation for Wallet Architectures draft 06 §6.3: `openid_credential_issuer`).
fn stating(metadata: Value) -> Value {
    json!({"trust_metadata": {"metadata": {"openid_credential_issuer": metadata}}})
}

/// The issuer's federation metadata whose `jwks` holds the trusted key under [`KID`].
fn issuer_federation() -> Value {
    stating(json!({"jwks": {"keys": [stated_jwk(TRUSTED, KID, json!({}))]}}))
}

/// What the federation PDP answers.
enum Answer {
    /// Trusted, with this context.
    Trusted(Value),
    /// Untrusted, with this reason. The context still states the issuer's federation metadata:
    /// only the verdict refuses.
    Untrusted(&'static str),
    /// The PDP is unreachable.
    Unreachable,
}

/// The PDP that answers the trust questions as scripted and records them.
struct FederationPdp {
    answer: Answer,
    requests: Mutex<Vec<EvaluationRequest>>,
}

impl FederationPdp {
    fn new(answer: Answer) -> Self {
        Self {
            answer,
            requests: Mutex::new(Vec::new()),
        }
    }

    fn requests(&self) -> Vec<EvaluationRequest> {
        self.requests
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }
}

#[async_trait::async_trait]
impl Pdp for FederationPdp {
    async fn evaluate(&self, request: EvaluationRequest) -> Result<EvaluationResponse, PdpError> {
        self.requests
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push(request);
        match &self.answer {
            Answer::Trusted(context) => Ok(EvaluationResponse {
                trusted: true,
                decision: None,
                context: Some(context.clone()),
            }),
            Answer::Untrusted(reason) => Ok(EvaluationResponse {
                trusted: false,
                decision: Some((*reason).to_owned()),
                context: Some(issuer_federation()),
            }),
            Answer::Unreachable => Err(PdpError::Unreachable),
        }
    }

    async fn resolve(&self, _request: ResolveRequest) -> Result<ResolveResponse, PdpError> {
        Err(PdpError::NotImplemented)
    }
}

/// A served document signed by `key` whose header names its key by `kid` and `trust_chain`.
fn federated(key: [u8; 32], kid: Option<&str>, chain: Option<Value>) -> FixedHttp {
    let mut header = json!({"alg": "ES256", "typ": TYP});
    if let Some(kid) = kid {
        header["kid"] = json!(kid);
    }
    if let Some(chain) = chain {
        header["trust_chain"] = chain;
    }
    served(signed(key, &header, &document_claims()))
}

/// The honest paths: the `kid` names the key of the issuer's federation metadata that the trust
/// decision states (OpenID4VCI 1.0 §12.2.3 names `kid` and `trust_chain`).
/// - The PDP's question names the issuer, the `kid` and the header's `trust_chain`.
/// - The signature verifies under the stated key, and the payload's values are the metadata.
/// - The trust decision then receives that key, under the same chain.
#[tokio::test]
async fn a_kid_resolves_against_the_federation_metadata_the_pdp_states() {
    let rows: [(&str, FixedHttp, Option<Value>); 2] = [
        (
            "a served document under kid and trust_chain",
            federated(TRUSTED, Some(KID), Some(trust_chain())),
            Some(trust_chain()),
        ),
        (
            "a member under kid alone: the trust service resolves the issuer's chain",
            carrying(json!(signed(
                TRUSTED,
                &json!({"alg": "ES256", "kid": KID}),
                &member_claims()
            ))),
            None,
        ),
    ];
    for (name, http, chain) in rows {
        let pdp = FederationPdp::new(Answer::Trusted(issuer_federation()));
        let metadata =
            resolve_issuer_metadata(&http, &pdp, ISSUER, MetadataType::PreferSigned, true, NOW)
                .await
                .unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(
            metadata.credential_endpoint, "https://issuer.example/credential",
            "{name}: the verified values"
        );
        let context = chain
            .map(|chain| json!({"trust_chain": chain}))
            .unwrap_or_else(|| json!({}));
        let [question] = pdp
            .requests()
            .try_into()
            .unwrap_or_else(|requests: Vec<_>| {
                panic!("{name}: one question, got {}", requests.len())
            });
        assert_eq!(question.subject, ISSUER, "{name}");
        assert_eq!(
            question.resource_type.as_deref(),
            Some("credential-issuer"),
            "{name}"
        );
        assert_eq!(
            question.evidence,
            EvaluationEvidence::Kid(KID.to_owned()),
            "{name}: the kid is the question's key"
        );
        assert_eq!(question.context, context, "{name}: the question's context");

        let decision = CapturingPdp {
            request: Mutex::new(None),
        };
        evaluate_issuer_trust(&decision, ISSUER, &keys_of(&metadata).await)
            .await
            .expect("the PDP trusts");
        let request = decision
            .request
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()
            .expect("the PDP was called");
        let material: Value =
            serde_json::from_slice(&request.evidence.into_slots().0).expect("JSON");
        assert_eq!(
            material,
            stated_jwk(TRUSTED, KID, json!({})),
            "{name}: the stated key"
        );
        assert_eq!(request.context, context, "{name}: the decision's context");
    }
}

/// One fixture per rule of the federation key. Each refuses with its rule under the
/// `prefer-signed` policy, before any value of the payload counts.
#[tokio::test]
async fn a_federation_key_that_breaks_a_rule_is_refused() {
    use siros_federation::FederationRefusal;
    let trusted = || Answer::Trusted(issuer_federation());
    let with_keys = |keys: Value| Answer::Trusted(stating(json!({"jwks": {"keys": keys}})));
    let rows: Vec<(&str, FixedHttp, Answer, SignedMetadataRefusal)> = vec![
        (
            "a trust_chain that is no array",
            federated(TRUSTED, Some(KID), Some(json!("eyJ.leaf.sig"))),
            trusted(),
            SignedMetadataRefusal::Federation(FederationRefusal::TrustChain),
        ),
        (
            "an empty trust_chain",
            federated(TRUSTED, Some(KID), Some(json!([]))),
            trusted(),
            SignedMetadataRefusal::Federation(FederationRefusal::TrustChain),
        ),
        (
            "a trust_chain with a number",
            federated(TRUSTED, Some(KID), Some(json!(["eyJ.leaf.sig", 7]))),
            trusted(),
            SignedMetadataRefusal::Federation(FederationRefusal::TrustChain),
        ),
        (
            "a trust_chain without kid (OpenID4VCI 1.0 Appendix F.1)",
            federated(TRUSTED, None, Some(trust_chain())),
            trusted(),
            SignedMetadataRefusal::TrustChainWithoutKid,
        ),
        (
            "an empty kid (RFC 7515 §4.1.4)",
            federated(TRUSTED, Some(""), Some(trust_chain())),
            trusted(),
            SignedMetadataRefusal::Federation(FederationRefusal::Kid),
        ),
        (
            "the PDP distrusts the issuer's federation",
            federated(TRUSTED, Some(KID), Some(trust_chain())),
            Answer::Untrusted("the chain reaches no anchor"),
            SignedMetadataRefusal::SignerUntrusted {
                reason: "the chain reaches no anchor".to_owned(),
            },
        ),
        (
            "the PDP is unreachable",
            federated(TRUSTED, Some(KID), Some(trust_chain())),
            Answer::Unreachable,
            SignedMetadataRefusal::TrustService {
                detail: PdpError::Unreachable.to_string(),
            },
        ),
        (
            "a decision that states no metadata",
            federated(TRUSTED, Some(KID), Some(trust_chain())),
            Answer::Trusted(
                json!({"trust_metadata": {"entity_types": ["openid_credential_issuer"]}}),
            ),
            SignedMetadataRefusal::Federation(FederationRefusal::MetadataAbsent {
                entity: ISSUER.to_owned(),
                entity_type: "openid_credential_issuer".to_owned(),
            }),
        ),
        (
            "a decision that states a verifier's metadata alone",
            federated(TRUSTED, Some(KID), Some(trust_chain())),
            Answer::Trusted(json!({"trust_metadata": {"metadata": {
                "openid_credential_verifier": {"jwks": {"keys": [stated_jwk(TRUSTED, KID, json!({}))]}}
            }}})),
            SignedMetadataRefusal::Federation(FederationRefusal::MetadataAbsent {
                entity: ISSUER.to_owned(),
                entity_type: "openid_credential_issuer".to_owned(),
            }),
        ),
        (
            "metadata without jwks",
            federated(TRUSTED, Some(KID), Some(trust_chain())),
            Answer::Trusted(stating(json!({"display": [{"name": "Issuer"}]}))),
            SignedMetadataRefusal::Federation(FederationRefusal::JwksAbsent {
                entity: ISSUER.to_owned(),
            }),
        ),
        (
            "metadata that names its keys by jwks_uri alone (OpenID Federation §5.2.1)",
            federated(TRUSTED, Some(KID), Some(trust_chain())),
            Answer::Trusted(stating(json!({"jwks_uri": "https://issuer.example/jwks"}))),
            SignedMetadataRefusal::Federation(FederationRefusal::JwksUri),
        ),
        (
            "metadata that names its keys by signed_jwks_uri alone",
            federated(TRUSTED, Some(KID), Some(trust_chain())),
            Answer::Trusted(stating(
                json!({"signed_jwks_uri": "https://issuer.example/jwks.jwt"}),
            )),
            SignedMetadataRefusal::Federation(FederationRefusal::SignedJwksUri),
        ),
        (
            "a kid that names no key",
            federated(TRUSTED, Some("another"), Some(trust_chain())),
            trusted(),
            SignedMetadataRefusal::Federation(FederationRefusal::Key {
                kid: Some("another".to_owned()),
            }),
        ),
        (
            "a kid that names two keys",
            federated(TRUSTED, Some(KID), Some(trust_chain())),
            with_keys(json!([
                stated_jwk(TRUSTED, KID, json!({})),
                stated_jwk(OTHER, KID, json!({}))
            ])),
            SignedMetadataRefusal::Federation(FederationRefusal::Key {
                kid: Some(KID.to_owned()),
            }),
        ),
        (
            "a kid that names an encryption key (RFC 7517 §4.2)",
            federated(TRUSTED, Some(KID), Some(trust_chain())),
            with_keys(json!([stated_jwk(TRUSTED, KID, json!({"use": "enc"}))])),
            SignedMetadataRefusal::Federation(FederationRefusal::KeyUse {
                kid: KID.to_owned(),
            }),
        ),
        (
            "a stated private key",
            federated(TRUSTED, Some(KID), Some(trust_chain())),
            with_keys(json!([stated_jwk(TRUSTED, KID, json!({"d": "AQ"}))])),
            SignedMetadataRefusal::NotPublicKey(siros_openid4vp::jose::NotPublicJwk::Private {
                member: "d".to_owned(),
            }),
        ),
        (
            "a document another key signed: the stated key must verify it",
            federated(OTHER, Some(KID), Some(trust_chain())),
            trusted(),
            SignedMetadataRefusal::Signature,
        ),
    ];
    let mut failures = Vec::new();
    for (name, http, answer, refusal) in rows {
        let pdp = FederationPdp::new(answer);
        match resolve_issuer_metadata(&http, &pdp, ISSUER, MetadataType::PreferSigned, true, NOW)
            .await
        {
            Err(IssuerMetadataError::SignedVerificationFailed(found)) if found == refusal => {}
            Err(other) => failures.push(format!("{name}: refused as {other}")),
            Ok(_) => failures.push(format!("{name}: accepted")),
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

// ── The key a member's document names (kid, jwks) ─────────────────────────

/// The `kid` of the issuer's key in its document's JWK Set.
const DOCUMENT_KID: &str = "document-signing";

/// A JSON document whose `signed_metadata` member is `member`, beside the plain members
/// `members`.
fn carrying_keys(member: Value, members: Value) -> FixedHttp {
    let mut document = json!({
        "credential_issuer": ISSUER,
        "credential_endpoint": "https://plain.example/credential",
        "signed_metadata": member,
    });
    if let (Some(document), Value::Object(members)) = (document.as_object_mut(), members) {
        document.extend(members);
    }
    FixedHttp {
        content_type: "application/json",
        body: document.to_string().into_bytes(),
    }
}

/// A member signed by `key` whose header names its key by `header`'s members.
fn member_under(key: [u8; 32], header: Value) -> Value {
    let mut full = json!({"alg": "ES256"});
    if let (Some(full), Value::Object(header)) = (full.as_object_mut(), header) {
        full.extend(header);
    }
    json!(signed(key, &full, &member_claims()))
}

/// A document JWK Set that holds `keys`.
fn document_jwks(keys: Value) -> Value {
    json!({"jwks": {"keys": keys}})
}

/// The honest paths of a member's `kid` without `trust_chain`, as go-wallet-backend resolves it
/// (`pkg/issuermetadata/resolver.go:672-740`): the key of the document's JWK Set that the `kid`
/// names verifies the signature, and the trust decision judges exactly that key. A PDP that
/// distrusts it refuses the issuer. A `kid` beside a `trust_chain` takes the federation path.
#[tokio::test]
async fn a_member_kid_resolves_in_its_document_jwks() {
    let key = stated_jwk(TRUSTED, DOCUMENT_KID, json!({}));
    let http = carrying_keys(
        member_under(TRUSTED, json!({"kid": DOCUMENT_KID})),
        document_jwks(json!([key.clone()])),
    );
    let metadata = resolve_issuer_metadata(
        &http,
        &NoFederation,
        ISSUER,
        MetadataType::PreferSigned,
        true,
        NOW,
    )
    .await
    .expect("the member verifies under the document's key");
    assert_eq!(
        metadata.credential_endpoint, "https://issuer.example/credential",
        "the member's values"
    );
    assert_eq!(key_material(&metadata).await, key, "the signer is that key");

    let distrusting = FederationPdp::new(Answer::Untrusted("unknown key"));
    let refusal = evaluate_issuer_trust(&distrusting, ISSUER, &keys_of(&metadata).await)
        .await
        .expect_err("a PDP that distrusts the key refuses");
    assert!(
        matches!(&refusal, TrustError::Untrusted { reason, .. } if reason == "unknown key"),
        "{refusal}"
    );
    let [judged] = distrusting
        .requests()
        .try_into()
        .unwrap_or_else(|requests: Vec<_>| panic!("one evaluation, got {}", requests.len()));
    assert_eq!(
        serde_json::from_slice::<Value>(&judged.evidence.into_slots().0).expect("JSON"),
        key,
        "the PDP judged exactly that key"
    );

    // A `trust_chain` beside the `kid` takes the federation path: the document's set does not
    // hold the `kid`, the federation metadata does.
    let http = carrying_keys(
        member_under(TRUSTED, json!({"kid": KID, "trust_chain": trust_chain()})),
        document_jwks(json!([stated_jwk(OTHER, DOCUMENT_KID, json!({}))])),
    );
    let pdp = FederationPdp::new(Answer::Trusted(issuer_federation()));
    let metadata =
        resolve_issuer_metadata(&http, &pdp, ISSUER, MetadataType::PreferSigned, true, NOW)
            .await
            .expect("the federation states the key");
    assert_eq!(pdp.requests().len(), 1, "one federation question");
    assert_eq!(
        key_material(&metadata).await,
        stated_jwk(TRUSTED, KID, json!({}))
    );
}

/// One fixture per rule of a key a member's document names. Each refuses with its rule, and
/// the PDP is never asked.
#[tokio::test]
async fn a_document_key_that_breaks_a_rule_is_refused() {
    use engine_core::oid4vci::issuer_keys::{KeySource, KeySourceRefusal, Malformation};
    let member = |key| member_under(key, json!({"kid": DOCUMENT_KID}));
    let rows: Vec<(&str, FixedHttp, SignedMetadataRefusal)> = vec![
        (
            "a kid that the document's JWK Set does not hold",
            carrying_keys(
                member(TRUSTED),
                document_jwks(json!([stated_jwk(TRUSTED, "another", json!({}))])),
            ),
            SignedMetadataRefusal::DocumentKey {
                kid: DOCUMENT_KID.to_owned(),
            },
        ),
        (
            "a signature that does not verify under the key the kid names",
            carrying_keys(
                member(OTHER),
                document_jwks(json!([stated_jwk(TRUSTED, DOCUMENT_KID, json!({}))])),
            ),
            SignedMetadataRefusal::Signature,
        ),
        (
            "a kid that names an encryption key (RFC 7517 §4.2)",
            carrying_keys(
                member(TRUSTED),
                document_jwks(json!([stated_jwk(
                    TRUSTED,
                    DOCUMENT_KID,
                    json!({"use": "enc"})
                )])),
            ),
            SignedMetadataRefusal::DocumentKey {
                kid: DOCUMENT_KID.to_owned(),
            },
        ),
        (
            "a kid that names a private key",
            carrying_keys(
                member(TRUSTED),
                document_jwks(json!([stated_jwk(
                    TRUSTED,
                    DOCUMENT_KID,
                    json!({"d": "AQ"})
                )])),
            ),
            SignedMetadataRefusal::NotPublicKey(siros_openid4vp::jose::NotPublicJwk::Private {
                member: "d".to_owned(),
            }),
        ),
        (
            "a document jwks that is no JWK Set",
            carrying_keys(
                member(TRUSTED),
                json!({"jwks": stated_jwk(TRUSTED, DOCUMENT_KID, json!({}))}),
            ),
            SignedMetadataRefusal::DocumentKeys(KeySourceRefusal::Malformed {
                member: KeySource::Jwks,
                malformation: Malformation::NotAJwkSet,
            }),
        ),
    ];
    let mut failures = Vec::new();
    for (name, http, refusal) in rows {
        match resolve_issuer_metadata(
            &http,
            &NoFederation,
            ISSUER,
            MetadataType::PreferSigned,
            true,
            NOW,
        )
        .await
        {
            Err(IssuerMetadataError::SignedVerificationFailed(found)) if found == refusal => {}
            Err(other) => failures.push(format!("{name}: refused as {other}")),
            Ok(_) => failures.push(format!("{name}: accepted")),
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}
