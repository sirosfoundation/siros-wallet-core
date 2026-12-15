//! DPoP proof creation (RFC 9449): the JWT the engine signs with its
//! ephemeral DPoP key, bound to the HTTP method and URI, with the `ath`
//! (the access-token hash) and the server-provided nonce retry.

use engine_ports::{Host, SignParams};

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

/// One DPoP proof request: everything the resolvers need.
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
    /// The negotiated algorithms (RFC 9449 §5.1): the intersection of
    /// the AS's `dpop_signing_alg_values_supported` and the wallet's
    /// preference, most preferred first. **Empty: unconstrained** — the
    /// legacy ask, an AS that publishes no list: the host's proof passes
    /// as signed. [`KeyPreference::dpop_algorithms`] builds it (#404).
    pub algorithms: &'a [KeyAlgorithm],
    /// The Rng port (the engine-held proof's `jti`).
    pub rng: &'a dyn engine_ports::Rng,
    /// The Clock port's now (the engine-held proof's `iat`).
    pub now_unix: i64,
}

/// Why a DPoP proof could not be resolved.
#[derive(Debug, thiserror::Error)]
pub enum ProofError {
    /// The host's proof matches none of the negotiated algorithms
    /// (RFC 9449 §5.1), and the flow's DPoP binding is already
    /// established — the access token is bound to the key that proofed
    /// the token request (RFC 9449 §4.3), so no other key can proof
    /// the resource requests: a flow error, never a silent switch to
    /// the engine-held key.
    #[error(
        "oid4vci: the host's DPoP proof (alg {}, crv {}) matches none of the negotiated algorithms {:?}",
        alg,
        crv,
        algorithms
    )]
    Mismatch {
        /// The proof's own `alg`, as its header carried it.
        alg: String,
        /// The proof's `jwk.crv`, when the header carried one.
        crv: String,
        /// The negotiated algorithms, as the ask carried them.
        algorithms: Vec<String>,
    },
}

/// The host's answer, resolved against the negotiated algorithms.
enum HostProof {
    /// The client-held proof the host signed — checked.
    Proof(String),
    /// No client-held proof: the host refused or answered empty — the
    /// engine-held fallback's turn.
    None,
    /// The proof matches none of the negotiated algorithms (RFC 9449
    /// §5.1): its `alg`/`jwk` for the refusal.
    Mismatch { alg: String, crv: String },
}

/// Asks the host for the client-held proof and resolves it against the
/// request's negotiated `algorithms` (RFC 9449 §5.1): an empty list
/// constrains nothing (the legacy ask), a proof whose `alg`/`jwk` match
/// one of them passes, anything else is [`HostProof::Mismatch`] — the
/// caller decides between the fallback (the flow's first proof) and the
/// flow error (every later one, RFC 9449 §4.3).
async fn host_proof(host: &dyn Host, request: &ProofRequest<'_>) -> HostProof {
    let Ok(result) = host
        .request_dpop_proof(engine_ports::DpopProofParams {
            flow_id: request.flow_id.to_owned(),
            key_id: request.key_id.map(str::to_owned),
            htm: request.htm.to_owned(),
            htu: request.htu.to_owned(),
            access_token: request.access_token.unwrap_or_default().to_owned(),
            nonce: request.nonce.unwrap_or_default().to_owned(),
            algorithms: request
                .algorithms
                .iter()
                .map(|a| a.jose_name().to_owned())
                .collect(),
        })
        .await
    else {
        return HostProof::None;
    };
    if result.proof.is_empty() {
        return HostProof::None;
    }
    // The DPoP proof carries its key in the `jwk` header member (RFC
    // 9449 §4.2 mandates it), so the check requires it.
    match check_proof(&result.proof, request.algorithms, true) {
        // Empty: unconstrained — the host signs with its device key, as
        // before (#404's legacy shape).
        Ok(()) => HostProof::Proof(result.proof),
        Err((alg, crv)) => HostProof::Mismatch { alg, crv },
    }
}

/// The engine-held fallback's proof: the ephemeral key the flow carries,
/// signed in-process. `None` when there is no fallback or its signing
/// refused.
fn engine_proof(fallback: Option<&DpopKey>, request: &ProofRequest<'_>) -> Option<String> {
    fallback?
        .proof(
            request.rng,
            request.htm,
            request.htu,
            request.access_token,
            request.nonce,
            request.now_unix,
        )
        .ok()
}

/// Resolves the DPoP proof for the flow's TOKEN request — its FIRST
/// proof (RFC 9449 §4.2): the PAR push carries none, so the token
/// request's is the proof that establishes the DPoP binding. The
/// client-held proof the host signed, when its `alg`/`jwk` match the
/// negotiated algorithms (RFC 9449 §5.1), else the engine-held key's —
/// nothing is bound yet, so a host key that can sign none of the
/// advertised algorithms simply gives way to one that can (the natural
/// refusal of a host that checks the list included). `None` when
/// neither side can produce one — the request goes without the `DPoP`
/// header, and an AS that requires DPoP rejects on its own.
pub async fn token_proof_for(
    host: &dyn Host,
    fallback: Option<&DpopKey>,
    request: ProofRequest<'_>,
) -> Option<String> {
    match host_proof(host, &request).await {
        HostProof::Proof(proof) => Some(proof),
        // The refusal and the mismatch both fall back: the host key
        // cannot be the flow's key (the binding is not established).
        HostProof::None | HostProof::Mismatch { .. } => engine_proof(fallback, &request),
    }
}

/// Resolves the DPoP proof for a RESOURCE request — every proof after the
/// token (RFC 9449 §4.3): the access token is DPoP-bound to the key that
/// proofed the token request, so the client-held proof the host signed
/// must match the same negotiated algorithms as that first proof — a
/// mismatch is [`ProofError::Mismatch`], a flow error, never a silent
/// switch to the engine-held key, which would break the binding
/// (RFC 9449 §4.3: the token validates under exactly the key bound at
/// issuance). The host's refusal still falls back: the token may be
/// bound to the engine-held key (the host refused the token request
/// too), and then only that key can proof the resource request.
/// `Ok(None)`: neither side produced a proof — the request goes
/// without the `DPoP` header, as before.
///
/// # Errors
///
/// [`ProofError`] — the host's proof matches none of the negotiated
/// algorithms, and the binding is already established.
pub async fn resource_proof_for(
    host: &dyn Host,
    fallback: Option<&DpopKey>,
    request: ProofRequest<'_>,
) -> Result<Option<String>, ProofError> {
    match host_proof(host, &request).await {
        HostProof::Proof(proof) => Ok(Some(proof)),
        HostProof::None => Ok(engine_proof(fallback, &request)),
        HostProof::Mismatch { alg, crv } => Err(ProofError::Mismatch {
            alg,
            crv,
            algorithms: request
                .algorithms
                .iter()
                .map(|a| a.jose_name().to_owned())
                .collect(),
        }),
    }
}

/// Checks a host-signed proof against `algorithms` (RFC 9449 §5.1 — the
/// algorithms the AS advertised it accepts): the protected header's `alg`
/// must name one of them, and its `jwk` must be a key that algorithm
/// signs with — an EC key on the algorithm's curve (RFC 7518 §6.2.1.1:
/// P-256 for ES256, P-384 for ES384). `Err` carries the proof's own
/// `alg` and `jwk.crv` for the refusal. An empty `algorithms` constrains
/// nothing (the legacy ask — `Ok`).
///
/// `jwk_required` — RFC 9449 §4.2 mandates the `jwk` header member for a
/// DPoP proof, so the client-held DPoP proof without one is a mismatch;
/// the client-attestation PoP names its key through the WIA's `cnf`
/// (draft-ietf-oauth-attestation-based-client-auth §3.1), so its absent
/// `jwk` leaves the `alg` alone to match.
pub(super) fn check_proof(
    proof: &str,
    algorithms: &[KeyAlgorithm],
    jwk_required: bool,
) -> Result<(), (String, String)> {
    if algorithms.is_empty() {
        return Ok(());
    }
    // The compact JWS's first segment (RFC 7515 §4): base64url JSON.
    let mismatch = |alg: String, crv: String| Err((alg, crv));
    let Some(segment) = proof.split('.').next() else {
        return mismatch(String::new(), String::new());
    };
    let Some(bytes) = decode_base64url(segment) else {
        return mismatch(String::new(), String::new());
    };
    let Ok(header) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
        return mismatch(String::new(), String::new());
    };
    // RFC 9449 §4.2: the `alg` header names the signing algorithm.
    let alg = header
        .get("alg")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let jwk = header.get("jwk").cloned();
    let crv = jwk
        .as_ref()
        .and_then(|jwk| jwk.get("crv"))
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let Some(algorithm) = algorithms.iter().copied().find(|a| a.jose_name() == alg) else {
        return mismatch(alg, crv);
    };
    // The jwk must be a key of that algorithm: an EC key on its curve —
    // a P-256 jwk under an ES384 alg signs nothing the alg claims, and a
    // DPoP proof without a jwk at all (RFC 9449 §4.2 mandates it) names
    // no key the AS could bind.
    match jwk.as_ref().map(KeyAlgorithm::of_jwk) {
        Some(found) if found == Some(algorithm) => Ok(()),
        None if !jwk_required => Ok(()),
        _ => mismatch(alg, crv),
    }
}

/// Minimal base64url decoding, padding tolerated (RFC 7515 §2:
/// base64url, without padding).
pub(super) fn decode_base64url(encoded: &str) -> Option<Vec<u8>> {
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
    let bytes: Vec<u8> = encoded.bytes().filter(|byte| *byte != b'=').collect();
    let mut out = Vec::with_capacity(bytes.len() * 3 / 4);
    for chunk in bytes.chunks(4) {
        let b0 = value(*chunk.first()?)?;
        let b1 = value(*chunk.get(1)?)?;
        out.push((b0 << 2) | (b1 >> 4));
        if let Some(byte) = chunk.get(2) {
            let b2 = value(*byte)?;
            out.push((b1 << 4) | (b2 >> 2));
            if let Some(byte) = chunk.get(3) {
                let b3 = value(*byte)?;
                out.push((b2 << 6) | b3);
            }
        }
    }
    Some(out)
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
