//! DPoP proof creation (RFC 9449): the JWT the engine signs with its
//! ephemeral DPoP key, bound to the HTTP method and URI, with the `ath`
//! (the access-token hash) and the server-provided nonce retry.

use engine_ports::{Host, SignParams, SignPurpose};

use super::key_algorithm::KeyAlgorithm;

/// The DPoP proof's claims, per RFC 9449 §4.2.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct DpopClaims {
    /// A unique identifier for this proof.
    pub jti: String,
    /// The HTTP method this proof is bound to.
    pub htm: String,
    /// The HTTP URI this proof is bound to.
    pub htu: String,
    /// The issued-at, unix seconds.
    pub iat: i64,
    /// The base64url(SHA-256(access_token)), per RFC 9449 §4.2, when there
    /// is an access token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ath: Option<String>,
    /// The server-provided nonce (RFC 9449 §8), when there is one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,
}

/// The DPoP proof's header.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct DpopHeader {
    /// The signing algorithm.
    pub alg: String,
    /// The type: always `dpop+jwt`.
    #[serde(rename = "typ")]
    pub typ: String,
    /// The public key the proof is signed with, as a JWK.
    pub jwk: serde_json::Value,
}

/// Creates a DPoP proof JWT and signs it through the host's sign port.
///
/// The engine builds the to-be-signed input (the header + payload, both as
/// base64url-encoded JSON), and asks the host to sign it with the DPoP key.
/// The host answers with the signature; the engine assembles the JWT.
///
/// The P0.6-verified behaviour:
/// - `jti`: a unique identifier per proof.
/// - `htm` / `htu`: the HTTP method and URI the proof is bound to.
/// - `iat`: the current time.
/// - `ath`: `base64url(SHA-256(access_token))` when there is an access
///   token (the credential request, not the token request).
/// - `nonce`: the server-provided DPoP nonce, when there is one.
/// - The header carries `typ: dpop+jwt` and the public key as `jwk`.
pub async fn create_dpop_proof(
    host: &dyn Host,
    htm: &str,
    htu: &str,
    access_token: Option<&str>,
    nonce: Option<&str>,
    jwk: &serde_json::Value,
    now_unix: i64,
) -> Result<String, DpopError> {
    // The JTI: a counter-based identifier (the Rng port supplies the
    // entropy in production; the host's sign flow carries the proof) —
    // 12 hex chars wide: RFC 9449 §4.2 requires a unique jti per proof and
    // issuers enforce a minimum length (SUNET's GDC apigw: "invalid JTI:
    // must be at least 12 characters" — `dpop-1` is 6; found driving the
    // GDC issuance, 2026-11-07).
    let jti = format!("dpop-{:012x}", next_counter());

    // The claims.
    let claims = DpopClaims {
        jti,
        htm: htm.to_owned(),
        htu: htu.to_owned(),
        iat: now_unix,
        ath: access_token.map(ath_of),
        nonce: nonce.map(str::to_owned),
    };

    // The header: the algorithm of the key `jwk` (RFC 9449, Section 4.2).
    let algorithm = KeyAlgorithm::of_jwk(jwk).ok_or(DpopError::KeyAlgorithm)?;
    let header = DpopHeader {
        alg: algorithm.jose_name().to_owned(),
        typ: "dpop+jwt".to_owned(),
        jwk: jwk.clone(),
    };

    // The to-be-signed input: base64url(header) + "." + base64url(payload).
    let header_b64 = base64url(&serde_json::to_vec(&header).map_err(|_| DpopError::Build)?);
    let payload_b64 = base64url(&serde_json::to_vec(&claims).map_err(|_| DpopError::Build)?);
    let tbs = format!("{header_b64}.{payload_b64}");

    // Ask the host to sign.
    let sign_result = host
        .request_sign(SignParams {
            // Not one configuration's ask (the DPoP / client-auth proof):
            // no credential_configuration_id (go-wallet-backend#558's
            // Option member).
            credential_configuration_id: None,
            flow_id: "dpop-proof".to_owned(),
            purpose: SignPurpose::DpopProof,
            to_sign: tbs.as_bytes().to_vec(),
            key_id: None,
            algorithm: algorithm.jose_name().to_owned(),
        })
        .await
        .map_err(|err| DpopError::Sign(err.to_string()))?;

    // Assemble the JWT.
    Ok(format!("{tbs}.{}", base64url(&sign_result.signature)))
}

/// Extracts the DPoP-Nonce header from a response, for the next proof.
pub fn dpop_nonce_from_response(response: &engine_ports::HttpResponse) -> Option<String> {
    dpop_nonce_from_headers(&response.headers)
}

/// Extracts the DPoP-Nonce header from raw headers, for the next proof.
pub fn dpop_nonce_from_headers(headers: &[(String, String)]) -> Option<String> {
    headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("dpop-nonce"))
        .map(|(_, value)| value.clone())
        .filter(|value| !value.is_empty())
}

/// Whether the response is a DPoP nonce error (RFC 9449 §8): a 400 or 401
/// carrying a `DPoP-Nonce` header, telling the client to retry with the
/// fresh nonce.
pub fn is_dpop_nonce_error(response: &engine_ports::HttpResponse) -> bool {
    (response.status == 400 || response.status == 401)
        && dpop_nonce_from_response(response).is_some()
}

/// Why the DPoP proof failed.
#[derive(Debug, thiserror::Error)]
pub enum DpopError {
    /// The proof's header or claims could not be built.
    #[error("oid4vci: DPoP proof build failed")]
    Build,
    /// The host refused to sign.
    #[error("oid4vci: DPoP sign failed: {0}")]
    Sign(String),
    /// The ephemeral key could not be generated.
    #[error("oid4vci: DPoP key generation failed")]
    KeyGeneration,
    /// The Rng port could not supply the proof's identifier.
    #[error("oid4vci: DPoP jti entropy failed")]
    Entropy,
    /// The key is no EC key on P-256 or P-384.
    #[error("oid4vci: the DPoP key is neither ES256 nor ES384")]
    KeyAlgorithm,
    /// The jose-rs signing failed.
    #[error("oid4vci: DPoP sign failed: {0}")]
    Jose(String),
}

/// The engine-held ephemeral DPoP key — the Go engine's legacy mode
/// (`clientAuthLegacy`): a pair generated for the flow, on the curve of the
/// algorithm negotiated from the AS's `dpop_signing_alg_values_supported`, the public
/// JWK carried in every proof's header, the proofs signed in-process
/// through jose-rs. The client-held mode (the target design,
/// go-wallet-backend#317: the device's key signs whole proofs on
/// demand) arrives as a Host port extension the same staged way
/// `request_attestation` did.
///
/// One key spans the flow: the token request's proofs and the resource
/// requests' `ath`-bound proofs are signed by the same key, which is
/// what makes the DPoP binding hold. The notification context retains
/// the key past the flow's completion (the credential_notification flow
/// signs its proofs with it), so it is `Clone`.
#[derive(Clone)]
pub struct DpopKey {
    /// The private JWK (flow-scoped, never serialized out of the core).
    private: jose_rs::jwk::Jwk,
    /// The public JWK as the proof headers carry it.
    public: serde_json::Value,
    /// The algorithm the key signs with.
    algorithm: KeyAlgorithm,
}

impl DpopKey {
    /// Generates a fresh flow-scoped key pair for `algorithm`.
    pub fn generate(algorithm: KeyAlgorithm) -> Result<Self, DpopError> {
        let private = jose_rs::jwk::generate::generate_ec(algorithm.jwk_crv())
            .map_err(|_| DpopError::KeyGeneration)?;
        Self::of_private(private)
    }

    /// The key of the private JWK `private`, its algorithm that of its curve.
    fn of_private(private: jose_rs::jwk::Jwk) -> Result<Self, DpopError> {
        let public = private.to_public_jwk();
        let public_json = public.to_json().map_err(|_| DpopError::KeyGeneration)?;
        let public: serde_json::Value =
            serde_json::from_str(&public_json).map_err(|_| DpopError::KeyGeneration)?;
        let algorithm = KeyAlgorithm::of_jwk(&public).ok_or(DpopError::KeyAlgorithm)?;
        Ok(Self {
            private,
            public,
            algorithm,
        })
    }

    /// The algorithm the key signs with.
    pub fn algorithm(&self) -> KeyAlgorithm {
        self.algorithm
    }

    /// The public JWK, as the proof headers carry it.
    pub fn public_jwk(&self) -> &serde_json::Value {
        &self.public
    }

    /// The private JWK, serialized — the renewal relay. A renewal must
    /// reuse the key its refresh_token was bound to at issuance, and
    /// the remote-engine case cannot assume the next flow lands on the
    /// same instance, so the flow's completion carries the engine-held
    /// key back to the client (the Go engine's
    /// `dpopJWKForRefreshToken`).
    pub fn private_jwk_json(&self) -> Option<String> {
        self.private.to_json().ok()
    }

    /// Rebuilds the flow's engine-held key from the relayed private
    /// JWK (the renewal's `dpop_jwk` parameter).
    pub fn from_private_jwk_json(jwk_json: &str) -> Result<Self, DpopError> {
        let private: jose_rs::jwk::Jwk =
            serde_json::from_str(jwk_json).map_err(|_| DpopError::KeyGeneration)?;
        Self::of_private(private)
    }

    /// Signs a fresh DPoP proof (RFC 9449 §4.2): `jti` from the Rng
    /// port, `htm`/`htu` bound to the request, `iat` from the Clock
    /// port, `ath` when an access token is being bound, and the
    /// server's `nonce` when one was demanded.
    pub fn proof(
        &self,
        rng: &dyn engine_ports::Rng,
        htm: &str,
        htu: &str,
        access_token: Option<&str>,
        nonce: Option<&str>,
        now_unix: i64,
    ) -> Result<String, DpopError> {
        // The jti: 16 bytes from the Rng port. RFC 9449 §4.2 requires it
        // unique per proof, and issuers enforce a minimum length - SUNET's
        // GDC apigw: "invalid JTI: must be at least 12 characters" (8
        // bytes base64url is 11, one short; found driving the GDC
        // issuance, 2026-11-07). 16 bytes -> 22 base64url chars.
        let mut entropy = [0u8; 16];
        if !rng.fill(&mut entropy) {
            return Err(DpopError::Entropy);
        }

        let claims = DpopClaims {
            jti: base64url(&entropy),
            htm: htm.to_owned(),
            htu: htu.to_owned(),
            iat: now_unix,
            ath: access_token.map(ath_of),
            nonce: nonce.map(str::to_owned),
        };

        // The header: typ dpop+jwt, the public JWK (deliberate — RFC 9449
        // §4.2 mandates it, so the key-reference opt-in is exactly for
        // this).
        let mut header = jose_rs::header::JoseHeader::new(self.algorithm.jose_name());
        header.typ = Some("dpop+jwt".to_owned());
        header.jwk = Some(self.public.clone());

        let payload = serde_json::to_vec(&claims).map_err(|_| DpopError::Build)?;

        let mut private = self.private.clone();
        private.alg = Some(self.algorithm.jose_name().to_owned());
        let mut options = jose_rs::jws::compact::SignOptions::default();
        // RFC 9449 §4.2 mandates the jwk header member; the opt-in is
        // exactly for deliberate key references like this one.
        options.allow_key_reference_headers = true;
        jose_rs::jws::compact::sign_with_jwk_options(&private, &payload, &header, &options)
            .map_err(|err| DpopError::Jose(err.to_string()))
    }
}

/// The `ath` claim: base64url(SHA-256(access_token)), per RFC 9449 §4.2.
pub fn ath_of(access_token: &str) -> String {
    let digest =
        kryptering::digest::digest(kryptering::HashAlgorithm::Sha256, access_token.as_bytes())
            .unwrap_or_default();
    base64url(&digest)
}

/// One DPoP proof request: everything `proof_for` needs.
pub struct ProofRequest<'a> {
    /// The flow the proof belongs to.
    pub flow_id: &'a str,
    /// The device key to sign with, when the flow names one — a
    /// renewal reuses the key its refresh_token was bound to.
    pub key_id: Option<&'a str>,
    /// The HTTP method the proof is bound to.
    pub htm: &'a str,
    /// The HTTP URI the proof is bound to.
    pub htu: &'a str,
    /// The access token, when a resource request is being proofed.
    pub access_token: Option<&'a str>,
    /// The server-provided DPoP nonce, when one was demanded.
    pub nonce: Option<&'a str>,
    /// The Rng port (the engine-held proof's `jti`).
    pub rng: &'a dyn engine_ports::Rng,
    /// The Clock port's now (the engine-held proof's `iat`).
    pub now_unix: i64,
}

/// Resolves one DPoP proof for an outbound request: the client-held
/// proof the host signed (the target design, go-wallet-backend#317 —
/// the device's key signs whole proofs on demand), else the
/// engine-held key's proof (the legacy fallback). `None` when neither
/// side can produce one — the request goes without the `DPoP` header,
/// and an AS that requires DPoP rejects on its own.
///
/// The host ask is best-effort by the same rule as the attestation: a
/// refusal is a fallback, not a failure.
pub async fn proof_for(
    host: &dyn Host,
    fallback: Option<&DpopKey>,
    request: ProofRequest<'_>,
) -> Option<String> {
    // The client-held proof first.
    if let Ok(result) = host
        .request_dpop_proof(engine_ports::DpopProofParams {
            flow_id: request.flow_id.to_owned(),
            key_id: request.key_id.map(str::to_owned),
            htm: request.htm.to_owned(),
            htu: request.htu.to_owned(),
            access_token: request.access_token.unwrap_or_default().to_owned(),
            nonce: request.nonce.unwrap_or_default().to_owned(),
        })
        .await
    {
        if !result.proof.is_empty() {
            return Some(result.proof);
        }
    }

    // The engine-held fallback.
    let key = fallback?;
    key.proof(
        request.rng,
        request.htm,
        request.htu,
        request.access_token,
        request.nonce,
        request.now_unix,
    )
    .ok()
}

/// A monotonically increasing counter for the JTI.
fn next_counter() -> u64 {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    COUNTER.fetch_add(1, Ordering::Relaxed)
}

/// Minimal base64url encoding (unpadded).
fn base64url(bytes: &[u8]) -> String {
    fn six_to_char(v: u8) -> char {
        if v < 26 {
            (b'A' + v) as char
        } else if v < 52 {
            (b'a' + (v - 26)) as char
        } else if v < 62 {
            (b'0' + (v - 52)) as char
        } else if v == 62 {
            '-'
        } else {
            '_'
        }
    }
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk.first().copied().unwrap_or_default();
        let b1 = chunk.get(1).copied().unwrap_or_default();
        let b2 = chunk.get(2).copied().unwrap_or_default();
        let n = ((b0 as u32) << 16) | ((b1 as u32) << 8) | b2 as u32;
        out.push(six_to_char(((n >> 18) & 0x3f) as u8));
        out.push(six_to_char(((n >> 12) & 0x3f) as u8));
        if chunk.len() > 1 {
            out.push(six_to_char(((n >> 6) & 0x3f) as u8));
        }
        if chunk.len() > 2 {
            out.push(six_to_char((n & 0x3f) as u8));
        }
    }
    out
}
