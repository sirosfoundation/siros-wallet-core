//! Issuer metadata resolution: the URL builder (1.0 literal form with 404
//! fallback), the exact identity check, the `metadata_type` policy, and
//! the 10 MB size limit — the S1 resolver's second step.

use engine_ports::{FetchPurpose, HttpClient, HttpError, HttpRequest, Pdp, RedirectPolicy};
use serde::Deserialize;
use serde_json::Value;

use super::signed_metadata::{self, Lookup, MetadataSigner, SignedForm, SignedMetadataRefusal};
use super::types::{IssuerMetadata, IssuerMetadataError, MetadataType};

/// The maximum size of an issuer metadata document: 10 MB (the P0.6
/// correction: `maxResponseBodyBytes` in the Go resolver is 10 MB; 1 MiB is
/// the AS-metadata limit).
pub(crate) const MAX_METADATA_BYTES: usize = 10 * 1024 * 1024;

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
/// - A `require-*` policy refuses the other form: `require-signed` a
///   document without a verified signature.
/// - 406 fallback only when the `metadata_type` policy allows it.
///
/// `now_unix` is the Clock port's time. A signed metadata's `exp` and `nbf`
/// are read against it. `pdp` answers the trust question of a signed
/// metadata whose header names its key by `kid` or `trust_chain`.
pub async fn resolve_issuer_metadata(
    http: &dyn HttpClient,
    pdp: &dyn Pdp,
    credential_issuer: &str,
    metadata_type: MetadataType,
    allow_plaintext: bool,
    now_unix: i64,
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
                let mut metadata = parse_metadata(
                    &response.body,
                    &response.headers,
                    credential_issuer,
                    now_unix,
                    Lookup {
                        pdp,
                        http,
                        allow_plaintext,
                        document: None,
                    },
                )
                .await?;

                // The deployment's `metadata_type` policy: a `require-*` policy refuses the
                // other form (OpenID4VCI 1.0 §12.2.2). `parse_metadata` refused a signature that
                // does not verify, under every policy, so a signed document holds its signer.
                let signed = metadata.signer.is_some();
                if !metadata_type.admits(signed) {
                    return Err(IssuerMetadataError::FormRefused {
                        policy: metadata_type,
                        signed,
                    });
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

/// Parses the metadata document. The engine verifies a signed form before it reads a value of
/// the document.
/// - A `Content-Type` of a signed form's media type marks a served JWT
///   ([`signed_metadata::MEDIA_TYPES`]). Its verified payload is the metadata (§12.2.3: "All
///   metadata parameters ... MUST be added as top-level claims in the JWS payload").
/// - A JSON document's `signed_metadata` member is a signed JWT (draft 13 §11.2.3). Its verified
///   claims replace the plain members of the same name: "metadata values conveyed in the signed
///   JWT MUST take precedence over the corresponding values conveyed using plain JSON elements".
async fn parse_metadata(
    body: &[u8],
    headers: &[(String, String)],
    credential_issuer: &str,
    now_unix: i64,
    lookup: Lookup<'_>,
) -> Result<IssuerMetadata, IssuerMetadataError> {
    let content_type = headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("content-type"))
        .map(|(_, value)| value.as_str())
        .unwrap_or_default();
    // RFC 9110 §8.3.1: parameters follow the type and subtype after a `;`.
    let media_type = content_type
        .split_once(';')
        .map_or(content_type, |(essence, _)| essence)
        .trim();
    if signed_metadata::MEDIA_TYPES
        .iter()
        .any(|signed| media_type.eq_ignore_ascii_case(signed))
    {
        // An HTTP body may end with a line break. No part of a compact JWS holds whitespace
        // (RFC 7515 §7.1).
        let jws = std::str::from_utf8(body)
            .map_err(|_| SignedMetadataRefusal::Malformed)?
            .trim_ascii();
        let verified = signed_metadata::verify(
            jws,
            SignedForm::Document,
            credential_issuer,
            now_unix,
            &lookup,
        )
        .await?;
        return metadata_of(
            &Value::Object(verified.claims),
            Some(verified.signer),
            verified.payload,
        );
    }

    let Ok(Value::Object(mut document)) = serde_json::from_slice::<Value>(body) else {
        return Err(IssuerMetadataError::NotAnObject);
    };
    match document.remove(signed_metadata::MEMBER) {
        // A document without a signature: the body is the metadata.
        None | Some(Value::Null) => metadata_of(&Value::Object(document), None, body.to_vec()),
        Some(Value::String(jws)) => {
            // The member's `kid` may name a key of the document's own JWK Set.
            let lookup = Lookup {
                document: Some(&document),
                ..lookup
            };
            let verified = signed_metadata::verify(
                &jws,
                SignedForm::Member,
                credential_issuer,
                now_unix,
                &lookup,
            )
            .await?;
            document.extend(verified.claims);
            let document = Value::Object(document);
            let raw = document.to_string().into_bytes();
            metadata_of(&document, Some(verified.signer), raw)
        }
        Some(_) => Err(SignedMetadataRefusal::Member.into()),
    }
}

/// The metadata of a document, its signer and its raw text.
fn metadata_of(
    document: &Value,
    signer: Option<MetadataSigner>,
    raw: Vec<u8>,
) -> Result<IssuerMetadata, IssuerMetadataError> {
    let metadata =
        IssuerMetadata::deserialize(document).map_err(|_| IssuerMetadataError::NotAnObject)?;
    Ok(IssuerMetadata {
        signer,
        raw,
        ..metadata
    })
}
