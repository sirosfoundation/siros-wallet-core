//! T2: the legacy flow's fixes, one row per refusal rule. Each row quotes
//! the specification sentence that is its oracle. A row asserts the
//! refusal and the variant that names its rule.

use std::future::Future;
use std::pin::Pin;
use std::sync::Mutex;

use base64::Engine as _;
use engine_oid4vp_legacy::request::parse_request;
use engine_oid4vp_legacy::trust::{build_verifier_info, evaluate_verifier_trust, TrustError};
use engine_oid4vp_legacy::types::RequestError;
use engine_ports::{
    EvaluationRequest, EvaluationResponse, HttpClient, HttpError, HttpRequest, HttpResponse, Pdp,
    PdpError, ResolveRequest, ResolveResponse,
};
use serde_json::{json, Value};

/// A row's check: `Ok` when the flow answers as the oracle demands, else
/// what it answered.
type Check = fn() -> Pin<Box<dyn Future<Output = Result<(), String>>>>;

/// One rule of one fix.
struct Row {
    /// The fix and its rule.
    rule: &'static str,
    /// The specification sentence the row enforces.
    oracle: &'static str,
    check: Check,
}

fn rows() -> Vec<Row> {
    vec![
        Row {
            rule: "L2 (#332): a DID request the PDP resolves no document for",
            oracle: "OpenID4VP 1.0 §5.9.3, decentralized_identifier: \"The request MUST be \
                     signed with a private key associated with the DID.\"",
            check: || Box::pin(did_resolution_not_implemented()),
        },
        Row {
            rule: "L2 (#332): a signed request whose prefix yields no key (did:mls without x5c)",
            oracle: "RFC 9101 §6.2: \"The authorization server MUST validate the signature of \
                     the JWS-signed Request Object.\"",
            check: || Box::pin(signed_request_without_key()),
        },
        Row {
            rule: "L3 (#333): a signed request whose bare https client_id the flow reads as \
                   redirect_uri",
            oracle: "OpenID4VP 1.0 §5.9.3, redirect_uri: \"Requests using the redirect_uri \
                     Client Identifier Prefix cannot be signed\"",
            check: || Box::pin(signed_redirect_uri()),
        },
        Row {
            rule: "L3 (#333): a declared redirect_uri request answered at another endpoint",
            oracle: "OpenID4VP 1.0 §5.9.3, redirect_uri: the Client Identifier \"is the \
                     Verifier's Redirect URI (or Response URI when Response Mode direct_post is \
                     used)\"",
            check: || Box::pin(redirect_uri_elsewhere()),
        },
    ]
}

#[tokio::test]
async fn each_fix_answers_as_its_specification_demands() {
    let mut failures = Vec::new();
    for row in rows() {
        if let Err(answer) = (row.check)().await {
            failures.push(format!(
                "{}\n    answered: {answer}\n    oracle: {}",
                row.rule, row.oracle
            ));
        }
    }
    assert!(
        failures.is_empty(),
        "{} rows failed:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

// ─── L2 ──────────────────────────────────────────────────────────────────

async fn did_resolution_not_implemented() -> Result<(), String> {
    let key = Key::generate();
    let request = key.sign(
        &json!({
            "typ": "oauth-authz-req+jwt",
            "alg": "ES256",
            "kid": "did:web:verifier.example#key-1",
        }),
        &json!({
            "client_id": "decentralized_identifier:did:web:verifier.example",
            "nonce": "nonce-1",
            "response_uri": "https://verifier.example/response",
            "response_mode": "direct_post",
        }),
    );
    let pdp = ScriptedPdp::new(Resolution::NotImplemented);
    let outcome = authenticate(&pdp, json!({ "request": request })).await;
    refused_unevaluated(outcome, &pdp, |refusal| {
        matches!(
            refusal,
            Refusal::Trust(TrustError::DidResolutionUnavailable { .. })
        )
    })
}

async fn signed_request_without_key() -> Result<(), String> {
    let key = Key::generate();
    let request = key.sign(
        &json!({ "typ": "oauth-authz-req+jwt", "alg": "ES256" }),
        &json!({
            "client_id": "decentralized_identifier:did:mls:xPzzJwTm4g28zLkmC9ek-A",
            "nonce": "nonce-1",
            "response_uri": "https://verifier.example/response",
            "response_mode": "direct_post",
        }),
    );
    let pdp = ScriptedPdp::new(Resolution::NotImplemented);
    let outcome = authenticate(&pdp, json!({ "request": request })).await;
    refused_unevaluated(outcome, &pdp, |refusal| {
        matches!(
            refusal,
            Refusal::Trust(TrustError::SignedRequestWithoutKey { .. })
        )
    })
}

// ─── L3 ──────────────────────────────────────────────────────────────────

async fn signed_redirect_uri() -> Result<(), String> {
    // The certificate's key signs, so the signature verifies under the
    // x5c leaf: only the prefix's rule refuses.
    let (key, certificate) = Key::certified();
    let request = key.sign(
        &json!({ "typ": "oauth-authz-req+jwt", "alg": "ES256", "x5c": [certificate] }),
        &json!({
            "client_id": "https://verifier.example/response",
            "nonce": "nonce-1",
            "response_uri": "https://verifier.example/response",
            "response_mode": "direct_post",
        }),
    );
    let pdp = ScriptedPdp::new(Resolution::NotImplemented);
    let outcome = authenticate(&pdp, json!({ "request": request })).await;
    refused_unevaluated(outcome, &pdp, |refusal| {
        matches!(refusal, Refusal::Request(RequestError::SignedRedirectUri))
    })
}

async fn redirect_uri_elsewhere() -> Result<(), String> {
    let params = json!({
        "client_id": "https://verifier.example/response",
        "client_id_scheme": "redirect_uri",
        "nonce": "nonce-1",
        "response_uri": "https://attacker.example/response",
        "response_mode": "direct_post",
    });
    let pdp = ScriptedPdp::new(Resolution::NotImplemented);
    let outcome = authenticate(&pdp, params).await;
    refused_unevaluated(outcome, &pdp, |refusal| {
        matches!(
            refusal,
            Refusal::Request(RequestError::RedirectUriEndpoint { .. })
        )
    })
}

// ─── The doubles ─────────────────────────────────────────────────────────

/// Why the flow refused before the End-User was asked.
enum Refusal {
    Request(RequestError),
    Trust(TrustError),
}

/// `Ok` when the authentication refused under `rule` and the PDP evaluated
/// nothing; else what it answered.
fn refused_unevaluated(
    outcome: Result<(), Refusal>,
    pdp: &ScriptedPdp,
    rule: fn(&Refusal) -> bool,
) -> Result<(), String> {
    match &outcome {
        Err(refusal) if rule(refusal) && pdp.evaluated() == 0 => Ok(()),
        _ => Err(format!(
            "{}; {} evaluations",
            answered(&outcome),
            pdp.evaluated()
        )),
    }
}

/// What an authentication answered, for a failing row's report.
fn answered(outcome: &Result<(), Refusal>) -> String {
    match outcome {
        Ok(()) => "accepted".to_owned(),
        Err(Refusal::Request(error)) => format!("RequestError::{error:?}"),
        Err(Refusal::Trust(error)) => format!("TrustError::{error:?}"),
    }
}

/// The flow's authentication of a request: its parse, then the verifier's
/// trust evaluation.
async fn authenticate(pdp: &ScriptedPdp, params: Value) -> Result<(), Refusal> {
    let request = parse_request(&NoHttp, &params)
        .await
        .map_err(Refusal::Request)?;
    let mut verifier = build_verifier_info(&request, None);
    evaluate_verifier_trust(pdp, &request, None, &mut verifier)
        .await
        .map_err(Refusal::Trust)
}

/// The transport of requests by value: nothing is fetched.
struct NoHttp;

#[async_trait::async_trait]
impl HttpClient for NoHttp {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, HttpError> {
        Err(HttpError::Transport(format!(
            "no fetch expected: {}",
            request.url
        )))
    }
}

/// What the PDP answers to a DID resolution.
enum Resolution {
    NotImplemented,
}

/// The PDP that answers every evaluation trusted, resolves as scripted,
/// and records each evaluation.
struct ScriptedPdp {
    resolution: Resolution,
    evaluations: Mutex<Vec<EvaluationRequest>>,
}

impl ScriptedPdp {
    fn new(resolution: Resolution) -> Self {
        Self {
            resolution,
            evaluations: Mutex::new(Vec::new()),
        }
    }

    fn evaluated(&self) -> usize {
        self.evaluations.lock().expect("lock").len()
    }
}

#[async_trait::async_trait]
impl Pdp for ScriptedPdp {
    async fn evaluate(&self, request: EvaluationRequest) -> Result<EvaluationResponse, PdpError> {
        self.evaluations.lock().expect("lock").push(request);
        Ok(EvaluationResponse {
            trusted: true,
            decision: Some("in the registry".to_owned()),
            context: None,
        })
    }

    async fn resolve(&self, _request: ResolveRequest) -> Result<ResolveResponse, PdpError> {
        match &self.resolution {
            Resolution::NotImplemented => Err(PdpError::NotImplemented),
        }
    }
}

/// A P-256 signing key that signs any protected header.
struct Key {
    private: jose_rs::jwk::Jwk,
}

impl Key {
    fn generate() -> Self {
        Self {
            private: jose_rs::jwk::generate::generate_ec("P-256").expect("a P-256 key"),
        }
    }

    /// A key and the standard base64 of its self-signed certificate's DER,
    /// the form of an `x5c` entry (RFC 7515 §4.1.6).
    fn certified() -> (Self, String) {
        let pair = rcgen::KeyPair::generate().expect("a P-256 key");
        let certificate = rcgen::CertificateParams::new(Vec::<String>::new())
            .expect("the parameters")
            .self_signed(&pair)
            .expect("the certificate");
        let private =
            jose_rs::jwk::pem::jwk_from_pem(&pair.serialize_pem()).expect("the key imports");
        let der = base64::engine::general_purpose::STANDARD.encode(certificate.der());
        (Self { private }, der)
    }

    /// The compact JWS of `payload` under `header` (RFC 7515 §7.1), ES256.
    fn sign(&self, header: &Value, payload: &Value) -> String {
        let software = jose_rs::jwk::jwk_to_software_key(&self.private).expect("the key converts");
        let signer = kryptering::SoftwareSigner::new(
            kryptering::SignatureAlgorithm::Ecdsa(
                kryptering::EcCurve::P256,
                kryptering::HashAlgorithm::Sha256,
            ),
            software,
        )
        .expect("the signer builds");
        let input = format!(
            "{}.{}",
            wmp_core::token::base64url_unpadded(header.to_string().as_bytes()).as_str(),
            wmp_core::token::base64url_unpadded(payload.to_string().as_bytes()).as_str(),
        );
        let signature = kryptering::Signer::sign(&signer, input.as_bytes()).expect("it signs");
        format!(
            "{input}.{}",
            wmp_core::token::base64url_unpadded(&signature).as_str()
        )
    }
}
