use engine_core::oid4vci::dpop::*;
use engine_ports::{Host, SignParams};
use engine_ports::{HostError, SignResult};
use std::sync::Mutex;

struct FakeHost;

#[async_trait::async_trait]
impl Host for FakeHost {
    async fn request_sign(&self, _p: SignParams) -> Result<SignResult, HostError> {
        Ok(SignResult {
            signature: vec![1, 2, 3, 4],
        })
    }
    async fn request_match(
        &self,
        _params: engine_ports::MatchParams,
    ) -> Result<engine_ports::MatchResult, HostError> {
        Err(HostError::Cannot("no match".to_owned()))
    }
    async fn request_consent(
        &self,
        _p: engine_ports::ConsentParams,
    ) -> Result<engine_ports::ConsentResult, HostError> {
        Err(HostError::Cannot("no consent".to_owned()))
    }
    async fn request_tx_code(&self, _f: &str) -> Result<String, HostError> {
        Ok("1234".to_owned())
    }
    async fn open_authorization(&self, _f: &str, _u: &str) -> Result<(), HostError> {
        Ok(())
    }
    fn progress(&self, _f: &str, _s: &str, _d: Option<String>) {}
}

fn test_jwk() -> serde_json::Value {
    serde_json::json!({
        "kty": "EC", "crv": "P-256",
        "x": "abc", "y": "def"
    })
}

#[tokio::test]
async fn creates_a_dpop_proof_with_the_htm_htu_and_jwk() {
    let proof = create_dpop_proof(
        &FakeHost,
        "POST",
        "https://as.example/token",
        None,
        None,
        &test_jwk(),
        1_000,
    )
    .await
    .expect("proof");

    // The proof is a JWT: three dot-separated segments.
    let parts: Vec<&str> = proof.split('.').collect();
    assert_eq!(parts.len(), 3);

    // Decode the header and check the typ and jwk.
    let header = decode_b64(parts[0]);
    let header_json: serde_json::Value = serde_json::from_slice(&header).expect("parse header");
    assert_eq!(
        header_json.get("typ").and_then(|v| v.as_str()),
        Some("dpop+jwt")
    );
    assert!(header_json.get("jwk").is_some());

    // Decode the payload and check the htm and htu.
    let payload = decode_b64(parts[1]);
    let claims: DpopClaims = serde_json::from_slice(&payload).expect("parse claims");
    assert_eq!(claims.htm, "POST");
    assert_eq!(claims.htu, "https://as.example/token");
    assert!(claims.ath.is_none());
    assert!(claims.nonce.is_none());
}

#[tokio::test]
async fn the_access_token_hash_and_nonce_are_in_the_claims() {
    let proof = create_dpop_proof(
        &FakeHost,
        "POST",
        "https://issuer.example/credential",
        Some("at-123"),
        Some("server-nonce"),
        &test_jwk(),
        1_000,
    )
    .await
    .expect("proof");

    let parts: Vec<&str> = proof.split('.').collect();
    let payload = decode_b64(parts[1]);
    let claims: DpopClaims = serde_json::from_slice(&payload).expect("parse claims");
    assert!(claims.ath.is_some());
    // RFC 9449 §4.2: ath = base64url(SHA-256(access_token)) — the
    // digest, not the token.
    assert_eq!(
        claims.ath.as_deref(),
        Some("pZOyhFN0Z9eQivPyniH1Gg1OzUpcjUffjr7n0FzCLck")
    );
    assert_eq!(claims.nonce.as_deref(), Some("server-nonce"));
}

#[test]
fn detects_a_dpop_nonce_error_response() {
    let response = engine_ports::HttpResponse {
        status: 400,
        headers: vec![("DPoP-Nonce".to_owned(), "fresh-nonce".to_owned())],
        body: Vec::new(),
    };
    assert!(is_dpop_nonce_error(&response));
    assert_eq!(
        dpop_nonce_from_response(&response),
        Some("fresh-nonce".to_owned())
    );
}

#[test]
fn a_200_is_not_a_nonce_error() {
    let response = engine_ports::HttpResponse {
        status: 200,
        headers: vec![("DPoP-Nonce".to_owned(), "fresh-nonce".to_owned())],
        body: Vec::new(),
    };
    assert!(!is_dpop_nonce_error(&response));
}

fn decode_b64(s: &str) -> Vec<u8> {
    fn value(b: u8) -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'-' => Some(62),
            b'_' => Some(63),
            _ => None,
        }
    }
    let bytes = s.as_bytes();
    let mut out = Vec::new();
    let mut buffer = 0u32;
    let mut bits = 0u32;
    for &b in bytes {
        if let Some(v) = value(b) {
            buffer = (buffer << 6) | v as u32;
            bits += 6;
            if bits >= 8 {
                bits -= 8;
                out.push(((buffer >> bits) & 0xff) as u8);
            }
        }
    }
    out
}

struct FakeRng;
impl engine_ports::Rng for FakeRng {
    fn fill(&self, buf: &mut [u8]) -> bool {
        for (i, b) in buf.iter_mut().enumerate() {
            *b = i as u8;
        }
        true
    }
}

/// A host whose device key answers the DPoP ask with a proof the test
/// built — the client-held mode (go-wallet-backend#317's shape).
struct ProvingHost {
    /// The proof to answer with.
    answer: Mutex<Option<String>>,
    /// The asks it received.
    asks: Mutex<Vec<engine_ports::DpopProofParams>>,
}

impl ProvingHost {
    /// Answers every ask with `proof`.
    fn proving(proof: &str) -> Self {
        Self {
            answer: Mutex::new(Some(proof.to_owned())),
            asks: Mutex::new(Vec::new()),
        }
    }

    /// Refuses every ask.
    fn refusing() -> Self {
        Self {
            answer: Mutex::new(None),
            asks: Mutex::new(Vec::new()),
        }
    }
}

#[async_trait::async_trait]
impl Host for ProvingHost {
    async fn request_sign(&self, _p: SignParams) -> Result<SignResult, HostError> {
        Ok(SignResult {
            signature: vec![1, 2, 3, 4],
        })
    }
    async fn request_match(
        &self,
        _params: engine_ports::MatchParams,
    ) -> Result<engine_ports::MatchResult, HostError> {
        Err(HostError::Cannot("no match".to_owned()))
    }
    async fn request_consent(
        &self,
        _p: engine_ports::ConsentParams,
    ) -> Result<engine_ports::ConsentResult, HostError> {
        Err(HostError::Cannot("no consent".to_owned()))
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
        match self.answer.lock().expect("lock").clone() {
            Some(proof) => Ok(engine_ports::DpopProofResult { proof }),
            None => Err(HostError::Cannot("no proof".to_owned())),
        }
    }
}

/// A real proof the "device" signed: the engine-held key builder stands
/// in for the device's key (a real `dpop+jwt` with the `jwk` header —
/// the shape RFC 9449 §4.2 mandates).
fn device_proof(algorithm: engine_core::oid4vci::key_algorithm::KeyAlgorithm) -> String {
    DpopKey::generate(algorithm)
        .expect("keygen")
        .proof(
            &FakeRng,
            "POST",
            "https://as.example/token",
            None,
            None,
            1_000,
        )
        .expect("proof")
}

/// The ask every resolver test makes.
fn proof_request<'a>(
    algorithms: &'a [engine_core::oid4vci::key_algorithm::KeyAlgorithm],
) -> ProofRequest<'a> {
    ProofRequest {
        flow_id: "flow-1",
        key_id: None,
        htm: "POST",
        htu: "https://as.example/token",
        access_token: None,
        nonce: None,
        algorithms,
        rng: &FakeRng,
        now_unix: 1_000,
    }
}

/// The negotiated algorithms ride the ask (RFC 9449 §5.1, issue #404):
/// an AS advertising ES384 only sends the host exactly [ES384], and one
/// advertising nothing sends the wallet's whole preference.
#[tokio::test]
async fn the_negotiated_algorithms_ride_the_ask() {
    let host = ProvingHost::refusing();
    let _ = token_proof_for(&host, None, proof_request(&[])).await;
    let ask = host.asks.lock().expect("lock").pop().expect("ask");
    assert!(
        ask.algorithms.is_empty(),
        "an AS that publishes no list constrains nothing"
    );

    let host = ProvingHost::refusing();
    let es384_only = [engine_core::oid4vci::key_algorithm::KeyAlgorithm::Es384];
    let _ = token_proof_for(&host, None, proof_request(&es384_only)).await;
    let ask = host.asks.lock().expect("lock").pop().expect("ask");
    assert_eq!(ask.algorithms, ["ES384"]);
}

/// A client-held proof that matches the negotiated algorithms is
/// forwarded verbatim (issue #404): the engine forwards what the device
/// signed, byte for byte — never a re-signature.
#[tokio::test]
async fn a_matching_client_held_proof_is_forwarded_verbatim() {
    let proof = device_proof(engine_core::oid4vci::key_algorithm::KeyAlgorithm::Es256);
    let host = ProvingHost::proving(&proof);
    let es256 = [engine_core::oid4vci::key_algorithm::KeyAlgorithm::Es256];
    let forwarded = token_proof_for(&host, None, proof_request(&es256))
        .await
        .expect("forwarded");
    assert_eq!(forwarded, proof);

    // The resource resolver forwards it too (RFC 9449 §4.3): the same
    // proof passes after the token.
    let host = ProvingHost::proving(&proof);
    let forwarded = resource_proof_for(&host, None, proof_request(&es256))
        .await
        .expect("resolved")
        .expect("forwarded");
    assert_eq!(forwarded, proof);
}

/// The token request — the flow's FIRST proof — falls back to the
/// engine-held key when the host's proof matches none of the negotiated
/// algorithms (RFC 9449 §5.1): an AS that accepts ES384 only never
/// receives the host's P-256 proof; the engine's own key on the
/// negotiated curve proofs it instead (issue #404).
#[tokio::test]
async fn the_first_proof_falls_back_when_the_host_mismatches() {
    // The host holds a P-256 device key: its proof is ES256.
    let proof = device_proof(engine_core::oid4vci::key_algorithm::KeyAlgorithm::Es256);
    let host = ProvingHost::proving(&proof);
    // The AS advertises ES384 only (RFC 9449 §5.1).
    let es384_only = [engine_core::oid4vci::key_algorithm::KeyAlgorithm::Es384];
    // The engine-held fallback key, on the negotiated curve (P-384).
    let fallback = DpopKey::generate(engine_core::oid4vci::key_algorithm::KeyAlgorithm::Es384)
        .expect("keygen");
    let resolved = token_proof_for(&host, Some(&fallback), proof_request(&es384_only))
        .await
        .expect("resolved");
    // Not the host's proof: the engine's, on the advertised curve.
    assert_ne!(resolved, proof);
    let header: serde_json::Value = serde_json::from_slice(&decode_b64(
        resolved.split('.').next().expect("header segment"),
    ))
    .expect("header");
    assert_eq!(header["alg"], "ES384");
    assert_eq!(header["jwk"]["crv"], "P-384");
    // The host WAS asked — the fallback engaged only after its proof
    // failed the list check.
    assert_eq!(host.asks.lock().expect("lock").len(), 1);
}

/// A resource request — every proof AFTER the token — refuses a host
/// proof that matches none of the negotiated algorithms (RFC 9449 §5.1):
/// the token is DPoP-bound to the key that proofed the token request
/// (§4.3), so a key change here breaks the binding — a flow error,
/// never a silent fallback to the engine-held key (issue #404).
#[tokio::test]
async fn a_mismatching_proof_after_the_token_is_a_flow_error() {
    // The host holds a P-256 device key: its proof is ES256.
    let proof = device_proof(engine_core::oid4vci::key_algorithm::KeyAlgorithm::Es256);
    let host = ProvingHost::proving(&proof);
    let es384_only = [engine_core::oid4vci::key_algorithm::KeyAlgorithm::Es384];
    // The engine-held fallback exists — the refusal must NOT take it.
    let fallback = DpopKey::generate(engine_core::oid4vci::key_algorithm::KeyAlgorithm::Es384)
        .expect("keygen");
    let refusal = resource_proof_for(&host, Some(&fallback), proof_request(&es384_only))
        .await
        .expect_err("a flow error");
    // The refusal names the proof's own alg and the negotiated list
    // (RFC 9449 §5.1): the alg the host signed, not an invented one.
    let (alg, crv, algorithms) = match refusal {
        ProofError::Mismatch {
            alg,
            crv,
            algorithms,
        } => (alg, crv, algorithms),
    };
    assert_eq!(alg, "ES256");
    assert_eq!(crv, "P-256");
    assert_eq!(algorithms, ["ES384"]);
}

/// A DPoP proof without the `jwk` header member (RFC 9449 §4.2
/// mandates it) names no key the AS could bind: it mismatches.
#[tokio::test]
async fn a_proof_without_the_jwk_header_mismatches() {
    // A compact JWS whose header carries alg alone.
    let header = base64_url(b"{\"alg\":\"ES256\",\"typ\":\"dpop+jwt\"}");
    let proof = format!("{header}.e30.e30");
    let host = ProvingHost::proving(&proof);
    let es256 = [engine_core::oid4vci::key_algorithm::KeyAlgorithm::Es256];
    let refusal = resource_proof_for(&host, None, proof_request(&es256))
        .await
        .expect_err("a flow error");
    let (alg, crv) = match refusal {
        ProofError::Mismatch { alg, crv, .. } => (alg, crv),
    };
    assert_eq!(alg, "ES256");
    assert_eq!(crv, "");
}

fn base64_url(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(ALPHABET[(n >> 18 & 0x3f) as usize] as char);
        out.push(ALPHABET[(n >> 12 & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(ALPHABET[(n >> 6 & 0x3f) as usize] as char);
        }
        if chunk.len() > 2 {
            out.push(ALPHABET[(n & 0x3f) as usize] as char);
        }
    }
    out
}

#[test]
fn the_engine_held_key_signs_a_verifiable_proof() {
    let key = DpopKey::generate(engine_core::oid4vci::key_algorithm::KeyAlgorithm::Es256)
        .expect("keygen");
    let proof = key
        .proof(
            &FakeRng,
            "POST",
            "https://as.example/token",
            Some("at-123"),
            Some("server-nonce"),
            1_000,
        )
        .expect("proof");

    // The header: typ dpop+jwt, the public JWK, ES256.
    let parts: Vec<&str> = proof.split('.').collect();
    assert_eq!(parts.len(), 3);
    let header = decode_b64(parts[0]);
    let header: serde_json::Value = serde_json::from_slice(&header).expect("header");
    assert_eq!(header["typ"], "dpop+jwt");
    assert_eq!(header["alg"], "ES256");
    assert_eq!(header["jwk"]["kty"], "EC");

    // The claims: htm/htu binding, the ath digest, the nonce.
    let payload = decode_b64(parts[1]);
    let claims: serde_json::Value = serde_json::from_slice(&payload).expect("claims");
    assert_eq!(claims["htm"], "POST");
    assert_eq!(claims["htu"], "https://as.example/token");
    assert_eq!(claims["iat"], 1_000);
    assert_eq!(claims["nonce"], "server-nonce");
    assert_eq!(claims["ath"], "pZOyhFN0Z9eQivPyniH1Gg1OzUpcjUffjr7n0FzCLck");

    // The proof verifies under the public JWK: a token request's
    // DPoP header an AS can actually check.
    let public: jose_rs::jwk::Jwk =
        serde_json::from_value(key.public_jwk().clone()).expect("public jwk");
    let verified = jose_rs::jws::compact::verify_with_jwk(&public, &proof).expect("verify");
    assert_eq!(verified, payload);
}
