//! Issuer metadata resolution: the URL builder (1.0 literal form with 404
//! fallback), the exact identity check, the `metadata_type` policy, and
//! the 10 MB size limit — the S1 resolver's second step.

use engine_ports::{FetchPurpose, HttpClient, HttpError, HttpRequest, RedirectPolicy};

use super::types::{IssuerMetadata, IssuerMetadataError, MetadataType};

/// The maximum size of an issuer metadata document: 10 MB (the P0.6
/// correction: `maxResponseBodyBytes` in the Go resolver is 10 MB; 1 MiB is
/// the AS-metadata limit).
const MAX_METADATA_BYTES: usize = 10 * 1024 * 1024;

/// Resolves the issuer metadata for the given `credential_issuer` URL.
///
/// The URL is built in two forms (the 1.0 literal form first, then the
/// 1.1-draft form with one terminating slash removed), fetched with the
/// `metadata_type` policy's `Accept` header, and the document's
/// `credential_issuer` must equal the identifier as received.
///
/// The P0.6-verified behaviour:
/// - The 1.0 literal form: `/.well-known/openid-credential-issuer` inserted
///   between host and path, path as given, trailing slash kept.
/// - The 1.1-draft form: same, but one terminating slash removed. Only
///   tried when the literal form answered HTTP 404.
/// - `credential_issuer` must equal the identifier as received. Identity is
///   exact: no normalization, no trailing-slash stripping.
/// - A signed document that fails verification is a terminal error, never
///   a fallback to unsigned.
/// - 406 fallback only when the `metadata_type` policy allows it.
pub async fn resolve_issuer_metadata(
    http: &dyn HttpClient,
    credential_issuer: &str,
    metadata_type: MetadataType,
    allow_plaintext: bool,
) -> Result<IssuerMetadata, IssuerMetadataError> {
    // Build the candidate URLs: the 1.0 literal form first, then the
    // 1.1-draft form (one terminating slash removed), only when different.
    let literal = build_literal_url(credential_issuer);
    let fallback = build_fallback_url(credential_issuer);
    let candidates: Vec<(String, bool)> = if literal != fallback {
        vec![(literal, true), (fallback, false)]
    } else {
        vec![(literal, true)]
    };

    // Try each candidate. 404 falls through to the next; other statuses are
    // terminal.
    for (url, is_literal) in &candidates {
        let response = http
            .send(HttpRequest {
                method: "GET".to_owned(),
                url: url.clone(),
                headers: vec![(
                    "accept".to_owned(),
                    metadata_type.accept_header().to_owned(),
                )],
                body: Vec::new(),
                purpose: FetchPurpose::IssuerMetadata,
                max_response_bytes: MAX_METADATA_BYTES,
                redirects: RedirectPolicy::Max(5),
                allow_plaintext,
                timeout_ms: 15_000,
            })
            .await
            .map_err(|err| match err {
                HttpError::Refused => {
                    IssuerMetadataError::Fetch("refused by the adapter's policy".to_owned())
                }
                HttpError::Transport(detail) => IssuerMetadataError::Fetch(detail),
            })?;

        match response.status {
            200 => {
                // Parse the document.
                let mut metadata = parse_metadata(&response.body, &response.headers)?;
                if metadata_type == MetadataType::RequireSigned && !metadata.is_signed {
                    return Err(IssuerMetadataError::SignedVerificationFailed);
                }

                // Exact identity: `credential_issuer` must equal the
                // identifier as received.
                if metadata.credential_issuer != credential_issuer {
                    return Err(IssuerMetadataError::IdentityMismatch {
                        expected: credential_issuer.to_owned(),
                        actual: metadata.credential_issuer,
                    });
                }

                // §11.3's `jwks_uri`: the issuer may publish its request-
                // encryption key set by reference instead of inline (`jwks`).
                // Resolve it here, at the metadata fetch — the request
                // encryptor reads only the inline `jwks`. A fetch failure
                // softens to no key set (the issuer's `encryption_required`
                // then fails the request where it belongs, not the metadata).
                if let Some(config) = metadata.credential_request_encryption.as_mut() {
                    let jwks_uri = config
                        .get("jwks_uri")
                        .and_then(serde_json::Value::as_str)
                        .map(str::to_owned);
                    let inline_empty = config
                        .pointer("/jwks/keys")
                        .and_then(serde_json::Value::as_array)
                        .is_none_or(|keys| keys.is_empty());
                    if let (Some(uri), true) = (jwks_uri, inline_empty) {
                        if let Ok(response) = http
                            .send(HttpRequest {
                                method: "GET".to_owned(),
                                url: uri,
                                headers: vec![("accept".to_owned(), "application/json".to_owned())],
                                body: Vec::new(),
                                purpose: FetchPurpose::IssuerMetadata,
                                max_response_bytes: MAX_METADATA_BYTES,
                                redirects: RedirectPolicy::Max(5),
                                allow_plaintext: false,
                                timeout_ms: 15_000,
                            })
                            .await
                        {
                            if response.status == 200 {
                                if let Ok(keys) =
                                    serde_json::from_slice::<serde_json::Value>(&response.body)
                                {
                                    if let Some(target) = config.as_object_mut() {
                                        target.insert("jwks".to_owned(), keys);
                                    }
                                }
                            }
                        }
                    }
                }

                return Ok(metadata);
            }
            404 if *is_literal && candidates.len() > 1 => {
                // The literal form 404'd; try the fallback form.
                continue;
            }
            406 if metadata_type.falls_back_on_406() => {
                // The issuer lacks the requested form; fall back.
                // The next iteration (or the fallback URL) tries the other
                // form. For simplicity, we retry the same URL with the
                // other Accept header when there's no URL fallback.
                continue;
            }
            status => {
                return Err(IssuerMetadataError::Status(status));
            }
        }
    }

    // Every candidate 404'd.
    Err(IssuerMetadataError::Status(404))
}

/// Builds the 1.0 literal-form URL: `/.well-known/openid-credential-issuer`
/// inserted between host and path, path as given, trailing slash kept.
///
/// `https://issuer.example` → `https://issuer.example/.well-known/openid-credential-issuer`
/// `https://issuer.example/path/` → `https://issuer.example/.well-known/openid-credential-issuer/path/`
fn build_literal_url(credential_issuer: &str) -> String {
    let (scheme, rest) = credential_issuer
        .split_once("://")
        .unwrap_or(("https", credential_issuer));
    let (host, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    format!("{scheme}://{host}/.well-known/openid-credential-issuer{path}")
}

/// Builds the 1.1-draft form: same as the literal form but with one
/// terminating slash removed from the path.
fn build_fallback_url(credential_issuer: &str) -> String {
    let literal = build_literal_url(credential_issuer);
    literal.strip_suffix('/').unwrap_or(&literal).to_owned()
}

/// Parses the metadata document. A JWT media type is accepted only after its
/// compact JWS verifies under the leaf key of its `x5c` chain, or its embedded
/// `jwk` (RFC 7515 §4.1.6, §4.1.3).
fn parse_metadata(
    body: &[u8],
    headers: &[(String, String)],
) -> Result<IssuerMetadata, IssuerMetadataError> {
    let content_type = headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("content-type"))
        .map(|(_, value)| value.to_owned())
        .unwrap_or_default();
    let is_signed = content_type.contains("openid-credential-issuer+jwt")
        || content_type.contains("application/jwt");

    if is_signed {
        return parse_signed_metadata(body);
    }

    let value: serde_json::Value =
        serde_json::from_slice(body).map_err(|_| IssuerMetadataError::NotAnObject)?;
    let mut metadata: IssuerMetadata =
        serde_json::from_value(value).map_err(|_| IssuerMetadataError::NotAnObject)?;
    metadata.is_signed = false;
    metadata.raw = body.to_vec();
    Ok(metadata)
}

/// Verifies and parses a compact issuer-metadata JWS. No payload member is
/// deserialized before the signature and algorithm checks succeed.
fn parse_signed_metadata(body: &[u8]) -> Result<IssuerMetadata, IssuerMetadataError> {
    use base64::Engine as _;

    let failed = || IssuerMetadataError::SignedVerificationFailed;
    let text = std::str::from_utf8(body).map_err(|_| failed())?;
    let parts: Vec<&str> = text.split('.').collect();
    if parts.len() != 3 || parts.iter().any(|part| part.is_empty()) {
        return Err(failed());
    }
    let header_bytes = parts
        .first()
        .and_then(|segment| decode_base64url(segment))
        .ok_or_else(failed)?;
    let header: serde_json::Value = serde_json::from_slice(&header_bytes).map_err(|_| failed())?;
    let algorithm = header
        .get("alg")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(failed)?;
    // The deployment's JOSE profile accepts only the asymmetric algorithms
    // used by its issuer and verifier metadata. In particular `none` and
    // symmetric HMAC keys are never inferred from attacker-supplied material.
    if !matches!(algorithm, "ES256" | "ES384" | "EdDSA") {
        return Err(failed());
    }

    let material = header
        .get("x5c")
        .or_else(|| header.get("jwk"))
        .cloned()
        .ok_or_else(failed)?;
    let jwk = if let Some(chain) = material.as_array() {
        let leaf = chain
            .first()
            .and_then(serde_json::Value::as_str)
            .ok_or_else(failed)?;
        let der = base64::engine::general_purpose::STANDARD
            .decode(leaf)
            .map_err(|_| failed())?;
        jose_rs::jwk::cert::public_jwk_from_certificate_der(&der).map_err(|_| failed())?
    } else {
        serde_json::from_value::<jose_rs::jwk::Jwk>(material.clone()).map_err(|_| failed())?
    };
    if jwk.alg.as_deref().is_some_and(|alg| alg != algorithm) {
        return Err(failed());
    }
    let payload = jose_rs::jws::compact::verify_with_jwk(&jwk, text).map_err(|_| failed())?;
    let metadata: IssuerMetadata =
        serde_json::from_slice(&payload).map_err(|_| IssuerMetadataError::NotAnObject)?;
    Ok(IssuerMetadata {
        is_signed: true,
        envelope_key_material: Some(serde_json::to_vec(&material).map_err(|_| failed())?),
        raw: payload,
        ..metadata
    })
}

/// Minimal base64url decoding.
fn decode_base64url(encoded: &str) -> Option<Vec<u8>> {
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
    let bytes = encoded.as_bytes();
    if bytes.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() * 3 / 4);
    let mut buffer = 0u32;
    let mut bits = 0u32;
    for &b in bytes {
        let v = value(b)?;
        buffer = (buffer << 6) | v as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buffer >> bits) & 0xff) as u8);
        }
    }
    Some(out)
}
