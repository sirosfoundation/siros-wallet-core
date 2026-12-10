//! The JARM response (`direct_post.jwt`): the authorization response as a
//! JWT, JWE-encrypted to the verifier's key and POSTed as
//! `response=<jwe>` — built on jose-rs, per OpenID4VP §6.2 / JARM §4.1.
//!
//! The P0.6-verified behaviours:
//! - The claims: `iss` self-issued, `aud` the client_id, five-minute
//!   `exp`, `iat`, the `vp_token`, and `state` when the request had one.
//!   A vp_token that is itself valid JSON embeds as parsed JSON, not a
//!   string.
//! - `authorization_encrypted_response_alg` comes from the client
//!   metadata; when absent, the JWK's own `alg` is honored when it is a
//!   supported JARM algorithm, else one is inferred from the key type
//!   (EC → ECDH-ES per RFC 7518 §4.6, RSA → RSA-OAEP per §4.3 — RSA-OAEP
//!   with SHA-1 is gone from this stack, so the RSA inference is
//!   RSA-OAEP-256 and the vectors record that decision).
//! - `enc` defaults to A128GCM: CBC-HS256 is RFC 7518's first
//!   mandatory-to-implement "enc", but live verifiers reject it (the Go
//!   engine's finding against verifier.multipaz.org) and GCM has the
//!   broader real-world interop.
//! - The key comes from `client_metadata.jwks` — prefer `use: "enc"`,
//!   else the first parseable key.
//! - A response the engine cannot seal goes as §8.2's plain error form.
//!   OpenID4VP 1.0 §8.3.1: "If a Wallet is unable to generate an
//!   encrypted response, it MAY send an error response without
//!   encryption as per Section 8.2." A presentation becomes the plain
//!   `invalid_request`, and the host gets the flow error. An error
//!   response keeps its code.

use jose_rs::algorithm::{JweAlgorithm, JweEncryption};
use jose_rs::header::JoseHeader;
use jose_rs::jwe::compact;
use jose_rs::jwk::Jwk;
use serde_json::Value;

use super::types::{AuthorizationRequest, ResponseError};

/// The self-issued issuer for the JARM response (JARM §4.1).
pub const SELF_ISSUED_ISS: &str = "https://self-issued.me/v2";

/// The error response's lifetime: five minutes (the JARM `exp` claim's
/// window — the same bound the Go engine's success path uses).
const RESPONSE_LIFETIME_SECS: i64 = 300;

/// The default `enc` when the client metadata declares none.
pub const DEFAULT_CONTENT_ENCRYPTION: &str = "A128GCM";

/// Why the JARM response could not be built.
#[derive(Debug, thiserror::Error)]
pub enum JarmError {
    /// No usable encryption key in the client metadata's `jwks`.
    #[error("oid4vp: no verifier encryption key: {0}")]
    NoEncryptionKey(String),
    /// The declared or inferred key-management algorithm is unsupported.
    #[error("oid4vp: unsupported JARM key algorithm: {0}")]
    UnsupportedAlg(String),
    /// The declared content-encryption algorithm is unsupported.
    #[error("oid4vp: unsupported JARM content encryption: {0}")]
    UnsupportedEnc(String),
    /// No algorithm was declared and none could be inferred from the key.
    #[error(
        "oid4vp: direct_post.jwt requires authorization_encrypted_response_alg in \
         client_metadata and the key type names none"
    )]
    NoEncryptionAlg,
    /// The encryption itself failed (jose-rs).
    #[error("oid4vp: JARM encryption failed: {0}")]
    Encrypt(String),
}

/// The wire names of the supported JARM key-management algorithms
/// (the Go engine's exact set, minus SHA-1 RSA-OAEP).
pub fn map_key_algorithm(name: &str) -> Option<JweAlgorithm> {
    match name {
        "ECDH-ES" => Some(JweAlgorithm::EcdhEs),
        "ECDH-ES+A128KW" => Some(JweAlgorithm::EcdhEsA128kw),
        "ECDH-ES+A192KW" => Some(JweAlgorithm::EcdhEsA192kw),
        "ECDH-ES+A256KW" => Some(JweAlgorithm::EcdhEsA256kw),
        "RSA-OAEP-256" => Some(JweAlgorithm::RsaOaep256),
        _ => None,
    }
}

/// The wire names of the supported JARM content-encryption algorithms
/// (the Go engine's exact set).
pub fn map_content_encryption(name: &str) -> Option<JweEncryption> {
    match name {
        "A128CBC-HS256" => Some(JweEncryption::A128CbcHs256),
        "A192CBC-HS384" => Some(JweEncryption::A192CbcHs384),
        "A256CBC-HS512" => Some(JweEncryption::A256CbcHs512),
        "A128GCM" => Some(JweEncryption::A128GCM),
        "A192GCM" => Some(JweEncryption::A192GCM),
        "A256GCM" => Some(JweEncryption::A256GCM),
        _ => None,
    }
}

/// Builds the JARM claims (OpenID4VP §6.2 / JARM §4.1).
///
/// `now_unix` comes from the Clock port — the core never reads a clock
/// itself.
pub fn build_jarm_claims(vp_token: &str, _client_id: &str, state: &str, _now_unix: i64) -> Value {
    // A vp_token that is itself valid JSON embeds as parsed JSON (the
    // DCQL object, most notably); anything else stays a string.
    //
    // OID4VP 1.0 §8.3: the direct_post.jwt response is the encrypted
    // authorization-response object — its response parameters only.
    // The JWT-style claims (iss, aud, exp, iat) do not belong in it;
    // the suite's ValidateJWEBodyDoesNotIncludeIssExpAud refuses them.
    let vp_token_value: Value =
        serde_json::from_str(vp_token).unwrap_or_else(|_| Value::String(vp_token.to_owned()));

    let mut claims = serde_json::Map::new();
    claims.insert("vp_token".to_owned(), vp_token_value);
    if !state.is_empty() {
        claims.insert("state".to_owned(), Value::String(state.to_owned()));
    }
    Value::Object(claims)
}

/// Builds the JARM **error** claims (RFC 9447 §2.1, the #441 contract):
/// the JWT's own claims — `iss` (the self-issued wallet), `aud` (the
/// verifier's client_id), `exp` — beside the error response parameters
/// (`error`, `error_description`, `state`).
///
/// Unlike the success path's claims (§8.3: the response parameters only,
/// the suite's `ValidateJWEBodyDoesNotIncludeIssExpAud` refuses the JWT
/// claims there), the error response is the JARM standard shape: a
/// direct_post.jwt verifier rejects the plain form an error would
/// otherwise ride, so its session never ends — the error must arrive as
/// the JWT the mode demands.
pub fn build_jarm_error_claims(
    error: &str,
    error_description: &str,
    client_id: &str,
    state: &str,
    now_unix: i64,
) -> Value {
    let mut claims = serde_json::Map::new();
    claims.insert("iss".to_owned(), Value::String(SELF_ISSUED_ISS.to_owned()));
    if !client_id.is_empty() {
        claims.insert("aud".to_owned(), Value::String(client_id.to_owned()));
    }
    claims.insert(
        "exp".to_owned(),
        Value::Number(serde_json::Number::from(now_unix + RESPONSE_LIFETIME_SECS)),
    );
    claims.insert("error".to_owned(), Value::String(error.to_owned()));
    if !error_description.is_empty() {
        claims.insert(
            "error_description".to_owned(),
            Value::String(error_description.to_owned()),
        );
    }
    if !state.is_empty() {
        claims.insert("state".to_owned(), Value::String(state.to_owned()));
    }
    Value::Object(claims)
}

/// Submits the JARM **error** response (#441): the error claims, encrypted
/// with the same key selection the success path uses, POSTed as
/// `response=<jwe>`. When no key or algorithm of the request seals it, the
/// error goes as §8.2's plain form (§8.3.1: "it MAY send an error response
/// without encryption as per Section 8.2").
pub async fn submit_jarm_error_response(
    http: &dyn engine_ports::HttpClient,
    auth_req: &AuthorizationRequest,
    error_code: &str,
    error_description: &str,
    now_unix: i64,
) -> Result<String, ResponseError> {
    let endpoint = if !auth_req.response_uri.is_empty() {
        auth_req.response_uri.clone()
    } else if !auth_req.redirect_uri.is_empty() {
        auth_req.redirect_uri.clone()
    } else {
        return Err(ResponseError::NoEndpoint);
    };

    let claims = build_jarm_error_claims(
        error_code,
        error_description,
        &auth_req.client_id,
        &auth_req.state,
        now_unix,
    );
    let jwe = match seal(auth_req.client_metadata.as_ref(), &claims) {
        Ok(jwe) => jwe,
        Err(_unsealable) => {
            return super::response::submit_plain_error(
                http,
                &endpoint,
                auth_req,
                error_code,
                error_description,
            )
            .await;
        }
    };

    // POST response=<jwe>, the same §6.2 shape as the success path.
    let form = format!("response={}", super::response::url_encode(&jwe));
    let response = http
        .send(engine_ports::HttpRequest {
            method: "POST".to_owned(),
            url: endpoint,
            headers: vec![(
                "content-type".to_owned(),
                "application/x-www-form-urlencoded".to_owned(),
            )],
            body: form.into_bytes(),
            purpose: engine_ports::FetchPurpose::DirectPost,
            max_response_bytes: super::response::MAX_REPLY_BYTES,
            redirects: engine_ports::RedirectPolicy::None,
            allow_plaintext: false,
            timeout_ms: 10_000,
        })
        .await
        .map_err(|err| ResponseError::Fetch(err.to_string()))?;

    if (200..300).contains(&response.status) {
        let body: Value = serde_json::from_slice(&response.body).unwrap_or(Value::Null);
        if let Some(redirect) = body.get("redirect_uri").and_then(Value::as_str) {
            if !redirect.is_empty() {
                return Ok(redirect.to_owned());
            }
        }
        return Ok(String::new());
    }
    if (300..400).contains(&response.status) {
        let location = response
            .headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("location"))
            .map(|(_, value)| value.clone());
        return Ok(location.unwrap_or_default());
    }
    Ok(String::new())
}

/// The base64url SHA-256 thumbprint (RFC 7638) of the verifier's
/// encryption JWK, for `direct_post.jwt`'s OpenID4VPHandover session
/// transcript — empty for the other response modes and for any key
/// that cannot be extracted (the Go engine's
/// `computeVerifierJWKThumbprint`, which logs and continues).
///
/// The digest is siros-mdoc's [`siros_mdoc::Thumbprint`], over the JWK's
/// JSON text: whatever key type RFC 7638 §3.2, RFC 8037 §2 or
/// RFC 9964 §6 names members for, the key is named the same way
/// everywhere (#351).
pub fn verifier_jwk_thumbprint(auth_req: &super::types::AuthorizationRequest) -> String {
    if auth_req.response_mode != super::types::ResponseMode::DirectPostJwt {
        return String::new();
    }
    let Some(metadata) = auth_req.client_metadata.as_ref() else {
        return String::new();
    };
    let Ok(jwk) = select_verifier_jwk(metadata) else {
        return String::new();
    };
    let Ok(value) = serde_json::to_value(&jwk) else {
        return String::new();
    };
    match siros_mdoc::Thumbprint::of_text(&value.to_string()) {
        Ok(thumbprint) => jose_rs::base64url::encode(thumbprint.as_bytes()),
        Err(_) => String::new(),
    }
}

/// Selects the verifier's encryption JWK from the client metadata's
/// `jwks`: prefer a key with `use: "enc"`, else the first parseable key —
/// the P0.6-verified selection.
pub fn select_verifier_jwk(client_metadata: &Value) -> Result<Jwk, JarmError> {
    // RFC 7517 §5: the jwks may carry unusable entries (unsupported
    // key types, exotic parameter sets) beside the usable key — the
    // wallet encrypts to the first key that resolves to algorithms it
    // can use, ignoring the others. The `use: "enc"` keys are
    // preferred, then any usable one.
    let keys = client_metadata
        .get("jwks")
        .and_then(|jwks| jwks.get("keys"))
        .and_then(Value::as_array)
        .ok_or_else(|| JarmError::NoEncryptionKey("no jwks.keys in client_metadata".to_owned()))?;

    let mut enc_keys = Vec::new();
    let mut other_keys = Vec::new();
    for raw in keys {
        // An unparseable key is skipped, not fatal (the Go behaviour).
        let Ok(jwk) = serde_json::from_value::<Jwk>(raw.clone()) else {
            continue;
        };
        if jwk.use_.as_deref() == Some("enc") {
            enc_keys.push(jwk);
        } else {
            other_keys.push(jwk);
        }
    }
    for jwk in enc_keys.into_iter().chain(other_keys) {
        if resolve_algorithms(Some(client_metadata), &jwk).is_ok() {
            return Ok(jwk);
        }
    }

    Err(JarmError::NoEncryptionKey(
        "no usable key in jwks".to_owned(),
    ))
}

/// Resolves the JARM algorithms: the client metadata's declarations,
/// else the first of the OID4VP 1.0 `*_values_supported` lists, else
/// the JWK's own `alg` when supported, else inference from the key
/// type. `enc` defaults to A128GCM (the live-interop finding: verifiers
/// reject CBC-HS256 in practice).
pub fn resolve_algorithms(
    client_metadata: Option<&Value>,
    jwk: &Jwk,
) -> Result<(JweAlgorithm, JweEncryption), JarmError> {
    let declared_alg = client_metadata
        .and_then(|m| m.get("authorization_encrypted_response_alg"))
        .and_then(Value::as_str)
        .unwrap_or_default();
    let declared_enc = client_metadata
        .and_then(|m| m.get("authorization_encrypted_response_enc"))
        .and_then(Value::as_str)
        .unwrap_or_default();
    // The OID4VP 1.0 §8.3 client metadata: the verifier's supported
    // algorithm lists — the JWE's headers must match one of them.
    let first_supported = |metadata: &Value, name: &str| {
        metadata
            .get(name)
            .and_then(Value::as_array)
            .and_then(|values| values.first())
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned()
    };

    // The content encryption: declared, else the supported list, else
    // the GCM default.
    let enc_name = if declared_enc.is_empty() {
        client_metadata
            .map(|m| first_supported(m, "encrypted_response_enc_values_supported"))
            .unwrap_or_default()
    } else {
        declared_enc.to_owned()
    };
    let enc = if enc_name.is_empty() {
        JweEncryption::A128GCM
    } else {
        map_content_encryption(&enc_name)
            .ok_or_else(|| JarmError::UnsupportedEnc(enc_name.clone()))?
    };

    // The key-management algorithm: the declared name, else the
    // supported list's first entry.
    let alg_name = if declared_alg.is_empty() {
        client_metadata
            .map(|m| first_supported(m, "encrypted_response_alg_values_supported"))
            .unwrap_or_default()
    } else {
        declared_alg.to_owned()
    };

    // The key-management algorithm: the resolved name, else the JWK's
    // own alg when it is one we support, else inferred from the key
    // type.
    if !alg_name.is_empty() {
        let alg = map_key_algorithm(&alg_name)
            .ok_or_else(|| JarmError::UnsupportedAlg(alg_name.clone()))?;
        return Ok((alg, enc));
    }

    if let Some(jwk_alg) = jwk.alg.as_deref() {
        if let Some(alg) = map_key_algorithm(jwk_alg) {
            return Ok((alg, enc));
        }
    }

    let alg = match jwk.kty.as_str() {
        "EC" => JweAlgorithm::EcdhEs,
        "OKP" if jwk.crv.as_deref() == Some("X25519") => JweAlgorithm::EcdhEs,
        "RSA" => JweAlgorithm::RsaOaep256,
        _ => return Err(JarmError::NoEncryptionAlg),
    };

    Ok((alg, enc))
}

/// Encrypts the JARM claims to the compact JWE serialization, with
/// `cty: JWT` and the JWK's `kid` when it has one.
pub fn encrypt_jarm_response(
    claims: &Value,
    jwk: &Jwk,
    alg: JweAlgorithm,
    enc: JweEncryption,
) -> Result<String, JarmError> {
    let claims_json =
        serde_json::to_vec(claims).map_err(|err| JarmError::Encrypt(err.to_string()))?;

    // The one-shot JWK API reads the alg from the JWK; the resolution
    // above owns that choice, so the clone carries it.
    let mut recipient = jwk.clone();
    recipient.alg = Some(alg.as_str().to_owned());

    let mut header = JoseHeader::for_jwe(alg, enc);
    // The payload is the plain JSON authorization response (OID4VP 1.0
    // §8.3), not a nested JWT — cty names the content's type.
    header.cty = Some("json".to_owned());
    if let Some(kid) = jwk.kid.as_deref() {
        header.kid = Some(kid.to_owned());
    }

    compact::encrypt_with_jwk_header(&recipient, header, &claims_json, enc)
        .map_err(|err| JarmError::Encrypt(err.to_string()))
}

/// Seals `claims` to the verifier's key in `client_metadata` (§8.3): the
/// key [`select_verifier_jwk`] selects, under the algorithms
/// [`resolve_algorithms`] resolves.
fn seal(client_metadata: Option<&Value>, claims: &Value) -> Result<String, JarmError> {
    let metadata = client_metadata.ok_or_else(|| {
        JarmError::NoEncryptionKey("no client_metadata for direct_post.jwt".to_owned())
    })?;
    let jwk = select_verifier_jwk(metadata)?;
    let (alg, enc) = resolve_algorithms(Some(metadata), &jwk)?;
    encrypt_jarm_response(claims, &jwk, alg, enc)
}

/// Builds the JWE-encrypted response for the Digital Credentials API
/// channel (`dc_api.jwt`, OpenID4VP 1.0 §8.4): the same claims and key
/// selection as the direct_post submission, but no POST — the host
/// hands the JWE to the browser, and the verifier's page receives it
/// through the API's promise.
pub fn build_dc_api_jwe_response(
    auth_req: &AuthorizationRequest,
    vp_token: &str,
    now_unix: i64,
) -> Result<String, JarmError> {
    let metadata = auth_req.client_metadata.clone();
    let Some(metadata) = metadata else {
        return Err(JarmError::NoEncryptionKey(
            "no client_metadata for dc_api.jwt".to_owned(),
        ));
    };
    let jwk = select_verifier_jwk(&metadata)?;
    let (alg, enc) = resolve_algorithms(Some(&metadata), &jwk)?;
    let claims = build_jarm_claims(vp_token, &auth_req.client_id, &auth_req.state, now_unix);
    encrypt_jarm_response(&claims, &jwk, alg, enc)
}

/// Builds and submits the JARM response for a `direct_post.jwt`
/// request: the claims, the encryption to the verifier's key, and the
/// `response=<jwe>` form POST.
///
/// `now_unix` comes from the Clock port. The client metadata may be the
/// inline `client_metadata` or the fetched document — the JARM
/// parameters are read from either.
///
/// A response no key or algorithm of the request seals is refused: the
/// Verifier gets §8.2's plain `error=invalid_request`, and the caller the
/// reason (§8.3.1: "it MAY send an error response without encryption as
/// per Section 8.2").
pub async fn submit_jarm_response(
    http: &dyn engine_ports::HttpClient,
    auth_req: &AuthorizationRequest,
    vp_token: &str,
    client_metadata: Option<&Value>,
    now_unix: i64,
) -> Result<String, ResponseError> {
    let endpoint = if !auth_req.response_uri.is_empty() {
        auth_req.response_uri.clone()
    } else if !auth_req.redirect_uri.is_empty() {
        auth_req.redirect_uri.clone()
    } else {
        return Err(ResponseError::NoEndpoint);
    };

    // The client metadata: the caller's resolved copy, else the inline
    // one from the request.
    let metadata = client_metadata.or(auth_req.client_metadata.as_ref());
    let claims = build_jarm_claims(vp_token, &auth_req.client_id, &auth_req.state, now_unix);
    let jwe = match seal(metadata, &claims) {
        Ok(jwe) => jwe,
        Err(unsealable) => {
            super::response::submit_plain_error(http, &endpoint, auth_req, "invalid_request", "")
                .await?;
            return Err(unsealable.into());
        }
    };

    // POST response=<jwe> per §6.2.
    let form = format!("response={}", super::response::url_encode(&jwe));
    let response = http
        .send(engine_ports::HttpRequest {
            method: "POST".to_owned(),
            url: endpoint,
            headers: vec![(
                "content-type".to_owned(),
                "application/x-www-form-urlencoded".to_owned(),
            )],
            body: form.into_bytes(),
            purpose: engine_ports::FetchPurpose::DirectPost,
            max_response_bytes: super::response::MAX_REPLY_BYTES,
            redirects: engine_ports::RedirectPolicy::None,
            allow_plaintext: false,
            timeout_ms: 10_000,
        })
        .await
        .map_err(|err| ResponseError::Fetch(err.to_string()))?;

    if (200..300).contains(&response.status) {
        // The verifier's answer: the redirect to hand the host, when the
        // body carries one.
        let body: Value = serde_json::from_slice(&response.body).unwrap_or(Value::Null);
        if let Some(redirect) = body.get("redirect_uri").and_then(Value::as_str) {
            if !redirect.is_empty() {
                return Ok(redirect.to_owned());
            }
        }
        return Ok(String::new());
    }

    if (300..400).contains(&response.status) {
        // The redirect answer: the Location header.
        let location = response
            .headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("location"))
            .map(|(_, value)| value.clone());
        return Ok(location.unwrap_or_default());
    }

    // The error carries the verifier's answer: a 400 without the body
    // names no cause (the 2026-11-15 on-device regression triage spent
    // an hour blind because the reason was discarded here).
    let body_excerpt: String = String::from_utf8_lossy(&response.body)
        .chars()
        .take(400)
        .collect();
    Err(ResponseError::Fetch(format!(
        "JARM response submission failed with status {} body: {}",
        response.status, body_excerpt
    )))
}
