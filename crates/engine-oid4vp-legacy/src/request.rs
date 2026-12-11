//! Request parsing: by value, by `request_uri` (the request object), and
//! the URL forms — with the client_id scheme inference and the validation
//! rules the P0.6 verification confirmed.

use engine_ports::{FetchPurpose, HttpClient, HttpRequest, RedirectPolicy};

use super::attestation::Attestation;
use super::types::{
    AuthorizationRequest, ClientIdScheme, RequestError, ResponseMode, VerifierInfoAttestation,
};

/// The maximum size of a request object fetched by reference: 256 KiB (per
/// the P0.6-verified `fetchRequestFromURI` limit in the Go engine).
const MAX_REQUEST_OBJECT_BYTES: usize = 256 << 10;

/// Parses an OpenID4VP authorization request from the flow start's params.
///
/// The P0.6-verified forms:
/// - **By value**: the params are the request object (or carry it in
///   `request`).
/// - **By `request_uri`**: fetch the request object (a JWT or plain JSON)
///   through the HttpClient port.
/// - **URL forms**: `openid4vp://`, `haip://`, `haip-vp://`,
///   `mdoc-openid4vp://`, a raw query string, a direct https URL, or a bare
///   reference.
///
/// Validation after parsing:
/// - The client_id scheme is inferred from the prefix and must match.
/// - The outer and inner client_id must be equal (when there's a request
///   object).
/// - The nonce must be present.
/// - The response mode must belong to the channel.
pub async fn parse_request(
    http: &dyn HttpClient,
    params: &serde_json::Value,
) -> Result<AuthorizationRequest, RequestError> {
    // The URL forms resolve to their params object first: the string
    // the QR code / link named — `openid4vp://`, `haip://`,
    // `haip-vp://`, `mdoc-openid4vp://` with its query, a raw query
    // string, or a bare request_uri reference.
    let params = match params.as_str() {
        Some(text) => url_to_params(text)?,
        None => params.clone(),
    };

    // The Digital Credentials API channel's actual origin (the
    // browser's caller — the transport supplies it, W3C Digital
    // Credentials API §5.1): the flow start's params carry it beside
    // the request, and the dc_api binding checks it against the
    // request's expected_origins below.
    let dc_api_origin = params
        .get("origin")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_owned();

    // By reference, by value, or the params are the request itself.
    // The signed form validates its own scheme requirements inside
    // (with the leaf's DER and the attestation); the params form is
    // checked here (§5: x509_san_dns; §5.2.3: x509_hash; §5.9.3.4: the
    // attestation — refused, not only in the signed form).
    let mut request = if let Some(uri) = params
        .get("request_uri")
        .and_then(|v| v.as_str())
        .filter(|uri| !uri.is_empty())
    {
        fetch_request_object(http, uri).await?
    } else if let Some(request_jwt) = params.get("request").and_then(|v| v.as_str()) {
        parse_request_object(request_jwt)?
    } else {
        let request = parse_request_value(&params, false)?;
        validate_scheme_requirements(&request, None, None, "")?;
        request
    };

    // The dc_api origin binding (OpenID4VP 1.0 §8.4): the actual
    // origin must be one the request's expected_origins named — but
    // only for an AUTHENTICATED verifier (a recognized Client
    // Identifier Prefix: the certificate and DID schemes). The
    // pre-registered fallback (§5.9.2's unknown prefix) is
    // unauthenticated: its expected_origins is advisory, the
    // presentation binding rides the transport's origin alone (the
    // alternate happy flow's invalid_scheme:example with wrong
    // origins).
    if request.response_mode.is_dc_api()
        && !request.expected_origins.is_empty()
        // Enforced for an AUTHENTICATED verifier: a recognized Client
        // Identifier Prefix, or a signed request object (the
        // multisigned form carries no client_id but its valid
        // signature authenticates the verifier). The pre-registered
        // fallback (§5.9.2's unknown prefix, unsigned) is
        // unauthenticated: its expected_origins is advisory, the
        // presentation binding rides the transport's origin alone (the
        // alternate happy flow's invalid_scheme:example with wrong
        // origins).
        && (!matches!(request.client_id_scheme, ClientIdScheme::Unknown(_))
            || request.request_jwt.is_some())
        && !request
            .expected_origins
            .iter()
            .any(|expected| expected == &dc_api_origin)
    {
        return Err(RequestError::OriginMismatch);
    }
    // The web-origin client identity (the DC API's unsigned channel):
    // a request with no client_id names no verifier — the caller's
    // origin IS the client (the browser authenticates it; the request
    // binds through the transport, not a signed object).
    if request.response_mode.is_dc_api()
        && request.client_id.is_empty()
        && !dc_api_origin.is_empty()
    {
        request.client_id = dc_api_origin.clone();
        request.client_id_scheme = ClientIdScheme::infer(&request.client_id);
    }
    // The actual origin rides the request for the KB-JWT's `aud` and
    // the mdoc DCAPIHandover.
    request.dc_api_origin = dc_api_origin;

    Ok(request)
}

/// Turns the URL form into the params object: the authorization
/// request URL's query members, a raw query string, or a bare
/// reference taken as the request_uri.
fn url_to_params(text: &str) -> Result<serde_json::Value, RequestError> {
    // The scheme forms: everything after `://` (the `?` optional).
    let query = match text.split_once("://") {
        Some((scheme, rest)) => {
            if !matches!(scheme, "openid4vp" | "haip" | "haip-vp" | "mdoc-openid4vp") {
                return Err(RequestError::NotRecognized);
            }
            // The host may precede the query (`openid4vp://cb?request_uri=…`):
            // the query is everything after the first `?`. The old leading-`?`
            // strip kept the host inside the first param's NAME
            // (`cb?request_uri`), so a host'd link parsed as no request_uri
            // at all - only the host-less `?`-leading form ever worked.
            rest.split_once('?').map(|(_, query)| query).unwrap_or(rest)
        }
        None => text.strip_prefix('?').unwrap_or(text),
    };
    // A query string: the `name=value` members.
    if query.contains('=') {
        let mut object = serde_json::Map::new();
        for pair in query.split('&') {
            let Some((name, value)) = pair.split_once('=') else {
                continue;
            };
            object.insert(
                percent_decode(name),
                serde_json::Value::String(percent_decode(value)),
            );
        }
        return Ok(serde_json::Value::Object(object));
    }
    // A scheme form with no query carries neither a request object nor a
    // request_uri - NOT a bare reference. Falling through to the reference
    // case sent the engine off to FETCH its own deep-link URI
    // (`openid4vp://cb`, found on-device: the HTTP port has no typed error
    // channel, so the scheme refusal surfaced as an internal crash).
    if text.split_once("://").is_some_and(|(scheme, _)| {
        matches!(scheme, "openid4vp" | "haip" | "haip-vp" | "mdoc-openid4vp")
    }) {
        return Err(RequestError::NotRecognized);
    }
    // A bare reference: the request_uri itself.
    Ok(serde_json::json!({ "request_uri": text }))
}

/// Percent-decodes a query member (RFC 3986 §2.1; the `+` form is not
/// used in these URLs).
pub(crate) fn percent_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    // A hex digit, or 0xff when the byte is not one.
    let hex = |v: u8| match v {
        b'0'..=b'9' => v - b'0',
        b'a'..=b'f' => v - b'a' + 10,
        b'A'..=b'F' => v - b'A' + 10,
        _ => 0xff,
    };
    let mut index = 0;
    // The bounds are held by `get`, never by indexing: an index is a
    // panic when the slice disagrees.
    while let Some(&byte) = bytes.get(index) {
        if byte == b'%' {
            let high = bytes.get(index + 1).copied().map(hex);
            let low = bytes.get(index + 2).copied().map(hex);
            if let (Some(high), Some(low)) = (high, low) {
                if high != 0xff && low != 0xff {
                    out.push(high * 16 + low);
                    index += 3;
                    continue;
                }
            }
        }
        out.push(byte);
        index += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Fetches the request object from a `request_uri`, through the HttpClient
/// port with the declared purpose and the 256 KiB limit.
async fn fetch_request_object(
    http: &dyn HttpClient,
    uri: &str,
) -> Result<AuthorizationRequest, RequestError> {
    // The adapter's HTTP port has no typed error channel: any failure on
    // its side surfaces as an internal error, which is a crash-shaped way
    // to learn the link was malformed (found on-device: an
    // `openid4vp://cb` link - no query - reached the bare-reference
    // fallback below and the engine tried to FETCH the openid4vp:// URI
    // itself). Refuse here, with the reason, before the port ever sees it.
    if !uri.starts_with("https://") && !uri.starts_with("http://") {
        return Err(RequestError::NotRecognized);
    }
    let response = http
        .send(HttpRequest {
            method: "GET".to_owned(),
            url: uri.to_owned(),
            headers: vec![(
                "accept".to_owned(),
                "application/oauth-authz-req+jwt, application/json".to_owned(),
            )],
            body: Vec::new(),
            purpose: FetchPurpose::RequestObject,
            max_response_bytes: MAX_REQUEST_OBJECT_BYTES,
            redirects: RedirectPolicy::None,
            allow_plaintext: false,
            timeout_ms: 10_000,
        })
        .await
        .map_err(|err| RequestError::Fetch(err.to_string()))?;

    if response.status != 200 {
        return Err(RequestError::Fetch(format!(
            "request_uri answered {}",
            response.status
        )));
    }

    let text = String::from_utf8_lossy(&response.body).into_owned();
    parse_request_object(&text)
}

/// Parses a request object (a JWT or plain JSON) into the authorization
/// request.
///
/// The request object may be a JWT (three dot-separated parts) or plain
/// JSON. For a JWT, the payload is the request; the signature verification
/// is the trust evaluation's job (S3's `evaluateVerifierTrust`), not the
/// parser's.
/// Whether the client_id embeds a recognized Client Identifier
/// Prefix anywhere (§5.9.2's pre-registration constraint: such a value
/// cannot name a pre-registered client, so the unknown-prefix fallback
/// is forbidden for it).
fn contains_recognized_prefix(client_id: &str) -> bool {
    const PREFIXES: [&str; 7] = [
        "x509_san_dns:",
        "x509_san_uri:",
        "x509_hash:",
        "did:",
        "verifier_attestation:",
        "redirect_uri:",
        "origin:",
    ];
    PREFIXES.iter().any(|prefix| client_id.contains(prefix))
}

/// Parses the JWS JSON Serialization's request object (RFC 7515 §7.2):
/// `{"payload": <b64url>, "signatures": [{protected, signature}, …]}`.
/// The request object is accepted when AT LEAST ONE signature verifies
/// against the x5c in its own protected header (RFC 9052 §4.4's
/// Sig_structure over the shared payload) — a multi-signed object
/// with one invalid signature still names its verifier through the
/// valid one (the multisigned-one-invalid-signature module leaves the
/// second valid on purpose). A VALID signature's leaf DER is the
/// scheme binding's certificate; none verifying refuses.
fn parse_general_jws(general: &serde_json::Value) -> Result<AuthorizationRequest, RequestError> {
    let payload_text = general
        .get("payload")
        .and_then(|v| v.as_str())
        .ok_or(RequestError::NotRecognized)?;
    let signatures = general
        .get("signatures")
        .and_then(|v| v.as_array())
        .filter(|list| !list.is_empty())
        .ok_or(RequestError::NotRecognized)?;

    let mut first_leaf: Option<Vec<u8>> = None;
    let mut first_x5c: Option<Vec<String>> = None;
    let mut attestation_jwt: Option<String> = None;
    // The first VERIFIED signature's client_id (each protected header
    // carries its cert's binding): the wallet's scheme rules run
    // against it — the invalidated signature's claim never
    // authenticates anything.
    let mut verified_client_id: Option<String> = None;
    // The first VERIFIED signature's `verifier_info` (A.3.2.2: the
    // multisigned form carries it in each signature's protected
    // header): the qualifying signature's is the request's (issue
    // #193).
    let mut verified_verifier_info: Option<serde_json::Value> = None;
    let mut verified_any = false;
    for signature in signatures {
        let protected = signature
            .get("protected")
            .and_then(|v| v.as_str())
            .ok_or(RequestError::NotRecognized)?;
        let protected_bytes = decode_base64url(protected).ok_or(RequestError::NotRecognized)?;
        let header: serde_json::Value =
            serde_json::from_slice(&protected_bytes).map_err(|_| RequestError::NotRecognized)?;
        if header.get("typ").and_then(|v| v.as_str()) != Some("oauth-authz-req+jwt") {
            return Err(RequestError::RequestObjectTyp);
        }
        // RFC 9052 §4.4's Sig_structure signs the same input the
        // compact form's does — ASCII(protected) || '.' || payload —
        // so each signature verifies through its compact-equivalent
        // string.
        let signature_text = signature
            .get("signature")
            .and_then(|v| v.as_str())
            .ok_or(RequestError::NotRecognized)?;
        let compact_form = format!("{protected}.{payload_text}.{signature_text}");
        let verified = header
            .get("x5c")
            .and_then(|v| v.as_array())
            .and_then(|chain| chain.first())
            .and_then(|v| v.as_str())
            .and_then(decode_base64)
            .map(|der| {
                let jwk = jose_rs::jwk::cert::public_jwk_from_certificate_der(&der)
                    .map_err(|_| RequestError::RequestObjectSignature)?;
                verify_with_jwk(&jwk, &compact_form)
                    .map_err(|_| RequestError::RequestObjectSignature)?;
                Ok::<Vec<u8>, RequestError>(der)
            });
        match verified {
            Some(Ok(der)) => {
                verified_any = true;
                if verified_client_id.is_none() {
                    verified_client_id = header
                        .get("client_id")
                        .and_then(|v| v.as_str())
                        .map(str::to_owned);
                }
                if first_leaf.is_none() {
                    first_leaf = Some(der);
                    first_x5c = header.get("x5c").and_then(|v| v.as_array()).map(|chain| {
                        chain
                            .iter()
                            .filter_map(|cert| cert.as_str().map(str::to_owned))
                            .collect::<Vec<_>>()
                    });
                    attestation_jwt = header
                        .get("jwt")
                        .and_then(|v| v.as_str())
                        .filter(|jwt| !jwt.is_empty())
                        .map(str::to_owned);
                    verified_verifier_info = header.get("verifier_info").cloned();
                }
            }
            // A failing signature is skipped, not fatal: the others
            // may still authenticate the verifier (the one-invalid
            // module leaves the second valid on purpose).
            Some(Err(_)) => {}
            // No x5c: an unauthenticated signature the trust evaluation
            // would have to resolve by other means — skipped like a
            // failing one; none verifying refuses below.
            None => {}
        }
    }
    if !verified_any {
        return Err(RequestError::RequestObjectSignature);
    }

    let payload = decode_base64url(payload_text).ok_or(RequestError::NotRecognized)?;
    let mut value: serde_json::Value =
        serde_json::from_slice(&payload).map_err(|_| RequestError::NotRecognized)?;
    // The multisigned form carries the client_id in the signatures'
    // PROTECTED HEADERS (each cert's binding), not the payload —
    // inject the first VERIFIED one's so the client_id rules (the
    // scheme inference, the x509_hash binding, the §5.9.2 fallback
    // bounds) apply unchanged, against the certificate that actually
    // authenticated the request.
    if value.get("client_id").is_none() {
        if let Some(header_client_id) = verified_client_id {
            if let Some(object) = value.as_object_mut() {
                object.insert(
                    "client_id".to_owned(),
                    serde_json::Value::String(header_client_id),
                );
            }
        }
    }
    // The multisigned form carries `verifier_info` in each signature's
    // protected header (A.3.2.2): the qualifying signature's is the
    // request's — injected into the payload value the same way, so the
    // shared parse below reads it (issue #193).
    if value.get("verifier_info").is_none() {
        if let Some(verifier_info) = verified_verifier_info {
            if let Some(object) = value.as_object_mut() {
                object.insert("verifier_info".to_owned(), verifier_info);
            }
        }
    }
    parse_request_value(&value, true).and_then(|mut request| {
        validate_scheme_requirements(&request, first_leaf.clone(), attestation_jwt.clone(), "")?;
        request.request_jwt = Some(serde_json::to_string(general).unwrap_or_default());
        request.x5c = first_x5c.clone();
        request.attestation_jwt = attestation_jwt.clone();
        Ok(request)
    })
}

/// The JWS algorithms `main`'s path verifies a Request Object under, each through jose-rs under
/// the public key its Client Identifier Prefix binds: ECDSA (RFC 7518 §3.4), RSA (§3.3, §3.5)
/// and EdDSA (RFC 8037 §3.1; RFC 9864 §2.2). jose-rs 0.13 verifies no ES256K (RFC 8812 §3.2), so
/// the list leaves it out. An HMAC (RFC 7518 §3.2) needs a key the Verifier shares, which no
/// prefix gives: a public key read as one lets anyone sign (RFC 8725 §2.1, §3.1).
pub const REQUEST_OBJECT_ALGORITHMS: [&str; 12] = [
    "ES256", "ES384", "ES512", "RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "EdDSA",
    "Ed25519", "Ed448",
];

/// Whether `main`'s path verifies a Request Object signed under `alg`
/// ([`REQUEST_OBJECT_ALGORITHMS`]).
#[must_use]
pub fn verifies(alg: &str) -> bool {
    REQUEST_OBJECT_ALGORITHMS.contains(&alg)
}

/// A Request Object's compact JWS verified under `jwk`, its `alg` one that `main`'s path verifies
/// ([`verifies`]; RFC 8725 §3.1).
///
/// # Errors
///
/// The header does not read, its `alg` is none [`verifies`] names, or the signature does not
/// verify.
pub(crate) fn verify_with_jwk(
    jwk: &jose_rs::jwk::Jwk,
    token: &str,
) -> Result<Vec<u8>, jose_rs::JoseError> {
    let header = jose_rs::jws::compact::decode_header(token)?;
    if !verifies(&header.alg) {
        return Err(jose_rs::JoseError::UnsupportedAlgorithm(header.alg));
    }
    jose_rs::jws::compact::verify_with_jwk(jwk, token)
}

fn parse_request_object(text: &str) -> Result<AuthorizationRequest, RequestError> {
    // The JWS JSON Serialization (RFC 7515 §7.2): the general form with
    // a `signatures` array — the multi-signed request object (OpenID4VP
    // 1.0, B.2.5's request_uri_multisigned). EVERY signature must
    // verify (one invalid refuses — the multisigned negative); the
    // first signature's certificate carries the scheme binding.
    if text.starts_with('{') {
        if let Ok(general) = serde_json::from_str::<serde_json::Value>(text) {
            if general
                .get("signatures")
                .and_then(|v| v.as_array())
                .is_some()
            {
                return parse_general_jws(&general);
            }
            // A plain-JSON request object (not the general JWS): the
            // caller's business, handled below.
        }
    }

    let parts: Vec<&str> = text.split('.').collect();
    if parts.len() >= 3 && !text.starts_with('{') {
        // A signed request object (RFC 9101 §5.2): the JOSE header
        // must name the type, and the signature must verify under the
        // key the header's `x5c` chain carries — the parser's own
        // checks; the trust evaluation's PDP step is the policy, not
        // the cryptography.
        let header_bytes = parts
            .first()
            .and_then(|segment| decode_base64url(segment))
            .ok_or(RequestError::NotRecognized)?;
        let header: serde_json::Value =
            serde_json::from_slice(&header_bytes).map_err(|_| RequestError::NotRecognized)?;
        if header.get("typ").and_then(|v| v.as_str()) != Some("oauth-authz-req+jwt") {
            return Err(RequestError::RequestObjectTyp);
        }
        // The signature, when the header carries the certificate chain:
        // the first certificate holds the signer's public key. The x5c
        // entries are base64-encoded DER (RFC 7515 §4.1.6 — the
        // standard alphabet, unlike the JOSE segments' base64url).
        //
        // The leaf DER is kept: the x509_hash scheme's client_id is the
        // base64url SHA-256 over it (OpenID4VP 1.0 §5.2.3), and the
        // x509_san_dns scheme requires the signed form (§5) — both
        // checked against the payload's client_id below. The `jwt`
        // header parameter is kept too: the verifier_attestation
        // scheme's attestation rides it (§5.9.3.4).
        let mut leaf_der: Option<Vec<u8>> = None;
        if let Some(cert) = header
            .get("x5c")
            .and_then(|v| v.as_array())
            .and_then(|chain| chain.first())
            .and_then(|v| v.as_str())
        {
            let der = decode_base64(cert).ok_or(RequestError::NotRecognized)?;
            let jwk = jose_rs::jwk::cert::public_jwk_from_certificate_der(&der)
                .map_err(|_| RequestError::RequestObjectSignature)?;
            verify_with_jwk(&jwk, text).map_err(|_| RequestError::RequestObjectSignature)?;
            leaf_der = Some(der);
        }
        let attestation_jwt = header
            .get("jwt")
            .and_then(|v| v.as_str())
            .filter(|jwt| !jwt.is_empty())
            .map(str::to_owned);
        // The chain, as the header carried it (the trust evaluation's
        // key material for the x.509 schemes).
        let x5c = header.get("x5c").and_then(|v| v.as_array()).map(|chain| {
            chain
                .iter()
                .filter_map(|cert| cert.as_str().map(str::to_owned))
                .collect::<Vec<_>>()
        });
        // The payload is the second segment.
        let payload = parts
            .get(1)
            .and_then(|segment| decode_base64url(segment))
            .ok_or(RequestError::NotRecognized)?;
        let value: serde_json::Value =
            serde_json::from_slice(&payload).map_err(|_| RequestError::NotRecognized)?;
        // The scheme requirements (docs/engine-parity.md §1): the
        // x509_hash binding (§5.2.3), the x509_san_dns signed form (§5),
        // and the verifier_attestation extraction (§5.9.3.4) — all
        // against the payload's client_id.
        parse_request_value(&value, true).and_then(|mut request| {
            validate_scheme_requirements(&request, leaf_der, attestation_jwt.clone(), text)?;
            // The trust evaluation's inputs ride the request: the raw
            // JWT (the DID verification, the trust_chain extraction),
            // the x5c chain, and the attestation.
            request.request_jwt = Some(text.to_owned());
            request.x5c = x5c.clone();
            request.attestation_jwt = attestation_jwt.clone();
            Ok(request)
        })
    } else {
        // Plain JSON.
        let value: serde_json::Value =
            serde_json::from_str(text).map_err(|_| RequestError::NotRecognized)?;
        parse_request_value(&value, false).and_then(|request| {
            validate_scheme_requirements(&request, None, None, text)?;
            Ok(request)
        })
    }
}

/// The client_id scheme requirements the parser enforces (the trust
/// evaluation's PDP step is the policy, not the cryptography):
///
/// - `x509_hash` (OpenID4VP 1.0 §5.2.3): the request object MUST carry
///   the `x5c` chain, and the client_id's hash MUST match the leaf, in
///   constant time.
/// - `x509_san_dns` (§5): the request MUST be JWT-secured with its key
///   in the `x5c` chain — the Go engine's pre-cache re-verification.
/// - `verifier_attestation` (§5.9.3.4): the request JWT's `jwt` header
///   parameter carries the attestation; its `iss`/`sub`/`cnf.jwk` are
///   required, the request JWT's signature MUST verify under the
///   `cnf.jwk`, and the attestation's `sub` MUST be the client_id
///   without the scheme prefix.
///
/// The other schemes need nothing of the parser.
fn validate_scheme_requirements(
    request: &AuthorizationRequest,
    leaf_der: Option<Vec<u8>>,
    attestation_jwt: Option<String>,
    request_text: &str,
) -> Result<(), RequestError> {
    match request.client_id_scheme {
        ClientIdScheme::X509Hash => {
            let der = leaf_der.ok_or(RequestError::SchemeRequiresRequestObject {
                scheme: "x509_hash".to_owned(),
            })?;
            let digest = kryptering::digest::digest(kryptering::HashAlgorithm::Sha256, &der)
                .map_err(|_| RequestError::NotRecognized)?;
            let computed = wmp_core::token::base64url_unpadded(&digest);
            let claimed = request
                .client_id
                .strip_prefix("x509_hash:")
                .unwrap_or_default();
            if !wmp_core::token::tokens_equal(&computed, claimed) {
                return Err(RequestError::ClientIdHashMismatch);
            }
            Ok(())
        }
        ClientIdScheme::X509SanDns => {
            // OpenID4VP 1.0 §5: the client_id IS a DNS name in the
            // certificate's SAN — the binding the scheme exists for. The
            // signature under the leaf was verified at the header; the
            // client_id's VALUE is now verified against the
            // certificate's own SAN entries (issue #129: the value was
            // never compared, so any signed request could claim any SAN).
            let der = leaf_der.ok_or(RequestError::SchemeRequiresRequestObject {
                scheme: "x509_san_dns".to_owned(),
            })?;
            let claimed = request
                .client_id
                .strip_prefix("x509_san_dns:")
                .unwrap_or_default();
            if !certificate_san_dns(&der)?
                .iter()
                .any(|name| wmp_core::token::tokens_equal(name.as_str(), claimed))
            {
                return Err(RequestError::ClientIdSanDnsMismatch);
            }
            Ok(())
        }
        ClientIdScheme::X509SanUri => {
            // OpenID4VP 1.0 §5.1: the client_id IS a URI in the
            // certificate's SAN — the URI binding, verified against the
            // certificate's own SAN entries (issue #129's second arm).
            let der = leaf_der.ok_or(RequestError::SchemeRequiresRequestObject {
                scheme: "x509_san_uri".to_owned(),
            })?;
            let claimed = request
                .client_id
                .strip_prefix("x509_san_uri:")
                .unwrap_or_default();
            if !certificate_san_uris(&der)?
                .iter()
                .any(|uri| wmp_core::token::tokens_equal(uri.as_str(), claimed))
            {
                return Err(RequestError::ClientIdSanUriMismatch);
            }
            Ok(())
        }
        ClientIdScheme::VerifierAttestation => {
            let attestation = attestation_jwt.ok_or(RequestError::VerifierAttestationRequired)?;
            validate_verifier_attestation(request, &attestation, request_text)
        }
        _ => Ok(()),
    }
}

/// The verifier attestation (OpenID4VP 1.0 §5.9.3.4): `iss`, `sub` and
/// `cnf.jwk` required (RFC 7800), the request JWT's signature verified
/// under the `cnf.jwk`, and the `sub` bound to the client_id. Its `typ`,
/// `exp`, `iat` and `nbf` follow §12, and its `redirect_uris` list the
/// request's endpoint (§5.9.3). The trust evaluation verifies its
/// signature, its issuer's trust and its validity.
fn validate_verifier_attestation(
    request: &AuthorizationRequest,
    attestation_jwt: &str,
    request_text: &str,
) -> Result<(), RequestError> {
    let malformed = |reason: &str| RequestError::AttestationMalformed(reason.to_owned());
    let parts: Vec<&str> = attestation_jwt.split('.').collect();
    if parts.len() != 3 {
        return Err(malformed("the attestation JWT must have three parts"));
    }
    let payload = parts
        .get(1)
        .and_then(|segment| decode_base64url(segment))
        .ok_or_else(|| malformed("the attestation payload does not decode"))?;
    let payload: serde_json::Value = serde_json::from_slice(&payload)
        .map_err(|_| malformed("the attestation payload is not JSON"))?;
    let subject = payload
        .get("sub")
        .and_then(|v| v.as_str())
        .filter(|sub| !sub.is_empty())
        .ok_or_else(|| malformed("the attestation JWT has no sub claim"))?;
    if payload
        .get("iss")
        .and_then(|v| v.as_str())
        .filter(|iss| !iss.is_empty())
        .is_none()
    {
        return Err(malformed("the attestation JWT has no iss claim"));
    }
    let cnf = payload
        .pointer("/cnf/jwk")
        .ok_or_else(|| malformed("the attestation JWT has no cnf.jwk claim"))?;
    let cnf: jose_rs::jwk::Jwk = serde_json::from_value(cnf.clone())
        .map_err(|_| malformed("the attestation cnf.jwk does not parse"))?;

    // The request JWT's signature under the attestation's cnf key —
    // the binding that makes the attestation speak for this request.
    verify_with_jwk(&cnf, request_text).map_err(|_| RequestError::AttestationSignature)?;

    // The attestation's subject is the client_id without the scheme
    // prefix (§5.9.3.4: the attestation is about the verifier named in
    // the client_id).
    let expected = request
        .client_id
        .strip_prefix("verifier_attestation:")
        .unwrap_or_default();
    if !wmp_core::token::tokens_equal(subject, expected) {
        return Err(RequestError::AttestationSubjectMismatch {
            subject: subject.to_owned(),
            client_id: request.client_id.clone(),
        });
    }

    // §12's type and time claims, and §5.9.3's redirect_uris against the
    // endpoint the request names. A request that names none (the DC API)
    // has no redirect_uri to match.
    let attestation = Attestation::read(attestation_jwt)?;
    let endpoint = if request.response_uri.is_empty() {
        &request.redirect_uri
    } else {
        &request.response_uri
    };
    if !endpoint.is_empty() {
        attestation.admits(endpoint)?;
    }
    Ok(())
}

/// Parses the authorization request from its JSON value — the shared
/// validation for all forms.
fn parse_request_value(
    value: &serde_json::Value,
    from_signed_object: bool,
) -> Result<AuthorizationRequest, RequestError> {
    let obj = value.as_object().ok_or(RequestError::NotRecognized)?;

    // The client_id: required.
    let client_id = obj
        .get("client_id")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_owned();

    // The client_id scheme: inferred from the prefix, or from the
    // `client_id_scheme` when the request names one (and must match).
    let claimed_scheme = obj
        .get("client_id_scheme")
        .and_then(|v| v.as_str())
        .unwrap_or_default();
    let inferred_scheme = ClientIdScheme::infer(&client_id);

    if !claimed_scheme.is_empty() {
        // P0.6: the client_id_scheme is a name like "x509_san_dns", and
        // the client_id has the matching prefix.
        let scheme_matches = match claimed_scheme {
            "x509_san_dns" => matches!(inferred_scheme, ClientIdScheme::X509SanDns),
            "x509_san_uri" => matches!(inferred_scheme, ClientIdScheme::X509SanUri),
            "x509_hash" => matches!(inferred_scheme, ClientIdScheme::X509Hash),
            "decentralized_identifier" => {
                matches!(inferred_scheme, ClientIdScheme::DecentralizedIdentifier)
            }
            "verifier_attestation" => {
                matches!(inferred_scheme, ClientIdScheme::VerifierAttestation)
            }
            "redirect_uri" => matches!(inferred_scheme, ClientIdScheme::RedirectUri),
            _ => false,
        };
        if !scheme_matches {
            return Err(RequestError::SchemeMismatch {
                scheme: claimed_scheme.to_owned(),
            });
        }
    }

    // The flow reads a bare http(s) client_id as the redirect_uri prefix.
    // OpenID4VP 1.0 §5.9.3: "Requests using the redirect_uri Client
    // Identifier Prefix cannot be signed".
    if from_signed_object && matches!(inferred_scheme, ClientIdScheme::RedirectUri) {
        return Err(RequestError::SignedRedirectUri);
    }

    // The nonce: required (the P0.6-verified behaviour).
    let nonce = obj
        .get("nonce")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_owned();
    if nonce.is_empty() {
        return Err(RequestError::NonceRequired);
    }

    // The response_mode: default is direct_post.
    let response_mode_str = obj
        .get("response_mode")
        .and_then(|v| v.as_str())
        .unwrap_or_default();
    let response_mode = ResponseMode::parse(response_mode_str);

    // The response_uri and redirect_uri.
    let response_uri = obj
        .get("response_uri")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_owned();
    let redirect_uri = obj
        .get("redirect_uri")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_owned();

    // The response endpoint: response_uri, or redirect_uri as the
    // fallback — the Digital Credentials API channel names neither;
    // the response returns through the browser instead.
    if response_uri.is_empty() && redirect_uri.is_empty() && !response_mode.is_dc_api() {
        return Err(RequestError::NotRecognized);
    }

    // A request that declares the redirect_uri prefix is answered at its
    // client_id. OpenID4VP 1.0 §5.9.3: the Client Identifier "is the
    // Verifier's Redirect URI (or Response URI when Response Mode
    // direct_post is used)".
    let endpoint = if response_uri.is_empty() {
        &redirect_uri
    } else {
        &response_uri
    };
    if claimed_scheme == "redirect_uri" && !endpoint.is_empty() && *endpoint != client_id {
        return Err(RequestError::RedirectUriEndpoint {
            client_id,
            endpoint: endpoint.clone(),
        });
    }

    // The dc_api channel forbids both URIs (OpenID4VP 1.0 §8.4: the
    // response never POSTs back from the wallet).
    if response_mode.is_dc_api() && (!response_uri.is_empty() || !redirect_uri.is_empty()) {
        return Err(RequestError::UnexpectedResponseUri {
            mode: response_mode_str.to_owned(),
        });
    }

    // The direct_post channel requires a response_uri and forbids a
    // redirect_uri (OpenID4VP §5: the redirect_uri belongs to the
    // query/fragment channel).
    if matches!(
        response_mode,
        ResponseMode::DirectPost | ResponseMode::DirectPostJwt
    ) && (response_uri.is_empty() || !redirect_uri.is_empty())
    {
        return Err(RequestError::DirectPostWithoutResponseUri {
            mode: response_mode_str.to_owned(),
        });
    }

    // The client_id scheme must be a recognized one — on the redirect
    // channel an unknown prefix (or an empty client_id) is not the
    // redirect_uri scheme's fallback but a refusal. The Digital
    // Credentials API channel takes §5.9.2's pre-registered fallback
    // for an UNSIGNED request's unknown-prefixed client_id (the
    // alternate happy flow's invalid_scheme:example): the value names a
    // pre-registered client, the presentation binds to the origin,
    // never the client_id. The fallback's bounds: a SIGNED request
    // authenticates the verifier through its certificate — an unknown
    // prefix there is the invalid-prefix negative's attack (the
    // certificate binds x509_hash, the client_id claims something
    // else) and refuses; and §5.9.2's own constraint forbids
    // pre-registering a value that contains a recognized Client
    // Identifier Prefix (the mangling of x509_hash:…), so that refuses
    // too.
    if matches!(inferred_scheme, ClientIdScheme::Unknown(_))
        && (!response_mode.is_dc_api()
            || (from_signed_object && !client_id.is_empty())
            || contains_recognized_prefix(&client_id))
    {
        return Err(RequestError::UnknownClientIdScheme);
    }

    // The state.
    let state = obj
        .get("state")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_owned();

    // The DCQL query (raw JSON).
    let dcql_query = obj.get("dcql_query").cloned();

    // The verifier_info attestations (§5.1, issue #193): the payload's
    // own member, or — for the multisigned Digital Credentials API
    // form — the qualifying signature's protected header, injected
    // into the payload value before this parse.
    let verifier_info = parse_verifier_info(obj.get("verifier_info"), dcql_query.as_ref())?;

    // The transaction_data (array of base64url strings). JSON `null` is a
    // TYPE error, not an absent member (the P0.6-verified fail-closed rule —
    // `TransactionDataError::Null`): the parse calls the rule, so a request
    // carrying `"transaction_data": null` is refused here, never read as
    // an empty array and presented without binding anything.
    if let Some(member) = obj.get("transaction_data") {
        super::transaction_data::reject_null(member)?;
    }
    let transaction_data_raw: Vec<String> = obj
        .get("transaction_data")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();

    // The client_metadata and client_metadata_uri.
    let client_metadata = obj.get("client_metadata").cloned();
    let client_metadata_uri = obj
        .get("client_metadata_uri")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_owned();

    // The verifier JWK (for direct_post.jwt encryption).
    let verifier_jwk = obj.get("jwk").cloned();

    // The scope (alternative to dcql_query).
    let scope = obj
        .get("scope")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_owned();

    // The expected_origins (OpenID4VP 1.0 §5.1): the Digital
    // Credentials API channel's origin binding.
    let expected_origins: Vec<String> = obj
        .get("expected_origins")
        .and_then(|v| v.as_array())
        .map(|values| {
            values
                .iter()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();

    Ok(AuthorizationRequest {
        client_id,
        client_id_scheme: inferred_scheme,
        request_uri: String::new(),
        response_uri,
        redirect_uri,
        response_mode,
        nonce,
        state,
        dcql_query,
        transaction_data_raw,
        client_metadata,
        client_metadata_uri,
        verifier_jwk,
        expected_origins,
        dc_api_origin: String::new(),
        scope,
        // The trust evaluation's inputs: the parser's caller fills them
        // when the request is JWT-secured (parse_request_object).
        request_jwt: None,
        x5c: None,
        attestation_jwt: None,
        verifier_info,
    })
}

// ─── The verifier_info attestations (§5.1, issue #193) ──────────────────────

/// Parses the `verifier_info` attestations (OpenID4VP 1.0 §5.1), by
/// the rules `siros-oid4vp`'s intake applies to the same member: a
/// non-empty array of objects, each with a string `format`, a `data`
/// object or string, and `credential_ids` that, when present, are a
/// non-empty array naming Credential Queries of the request's DCQL
/// query.
///
/// The `registration_cert` element (ETSI TS 119 472-2 RO-13..16) is
/// decoded here: its `data` is the base64url encoding of the
/// serialized RP registration certificate (RO-16), and a `data` that
/// is not the encoding of a readable compact JWS is malformed and
/// refuses the request.
///
/// `None` when the request carries no `verifier_info` member.
fn parse_verifier_info(
    value: Option<&serde_json::Value>,
    dcql_query: Option<&serde_json::Value>,
) -> Result<Option<Vec<VerifierInfoAttestation>>, RequestError> {
    let Some(value) = value else {
        return Ok(None);
    };
    let refused = |reason: &str| RequestError::VerifierInfo(reason.to_owned());
    let attestations = value
        .as_array()
        .ok_or_else(|| refused("must be an array"))?;
    if attestations.is_empty() {
        return Err(refused("must not be empty"));
    }
    let known_ids: Vec<&str> = dcql_query.map(credential_query_ids).unwrap_or_default();
    let mut parsed = Vec::with_capacity(attestations.len());
    for attestation in attestations {
        let object = attestation
            .as_object()
            .ok_or_else(|| refused("each element must be an object"))?;
        let format = object
            .get("format")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| refused("each element must carry a string format"))?;
        let data = object
            .get("data")
            .filter(|data| data.is_object() || data.is_string())
            .ok_or_else(|| refused("each element must carry a data object or string"))?;
        if let Some(ids) = object.get("credential_ids") {
            let ids = ids
                .as_array()
                .filter(|ids| !ids.is_empty())
                .ok_or_else(|| refused("credential_ids must be a non-empty array"))?;
            for id in ids {
                let id = id
                    .as_str()
                    .ok_or_else(|| refused("credential_ids must hold strings"))?;
                if !known_ids.contains(&id) {
                    return Err(refused(
                        "credential_ids must name the request's Credential Queries",
                    ));
                }
            }
        }
        parsed.push(match format {
            "registration_cert" => VerifierInfoAttestation::RegistrationCert {
                jws: registration_cert_jws(data)?,
            },
            _ => VerifierInfoAttestation::Other {
                format: format.to_owned(),
                data: data.clone(),
            },
        });
    }
    Ok(Some(parsed))
}

/// The registration certificate of a `registration_cert` element (ETSI
/// TS 119 472-2 RO-16): `data` carries the serialized certificate — a
/// compact JWS (RFC 7515 §7.1: three non-empty, unpadded base64url
/// segments) — in **either serialization**: the compact JWS itself,
/// verbatim (erds-wb's form: `.` is not in the base64url alphabet, so a
/// `data` that splits into three decodable segments is the JWS), or its
/// base64url encoding (the wrapped form). A `data` that is neither is
/// malformed and refuses the request (issue #193); the certificate's
/// own verification — the `typ` `rc-wrp+jwt`, the registrar's chain,
/// the validity period, the binding to the access certificate — is the
/// PDP's (go-trust's rpcert), never the parser's.
fn registration_cert_jws(data: &serde_json::Value) -> Result<String, RequestError> {
    let refused = |reason: &str| RequestError::VerifierInfo(reason.to_owned());
    let encoded = data.as_str().ok_or_else(|| {
        refused("registration_cert data must carry the serialized certificate (RO-16)")
    })?;
    // RO-16's two serializations of the same certificate: a `data`
    // carrying the JWS's `.` separators is the compact form itself
    // (base64url excludes `.`); a `data` without them is the base64url
    // encoding. Read either; verify neither.
    let jws = if encoded.contains('.') {
        encoded.to_owned()
    } else {
        let decoded = decode_base64url(encoded)
            .ok_or_else(|| refused("registration_cert data does not base64url-decode (RO-16)"))?;
        String::from_utf8(decoded)
            .map_err(|_| refused("registration_cert data is not the encoding of a compact JWS"))?
    };
    let segments: Vec<&str> = jws.split('.').collect();
    if segments.len() != 3 || segments.iter().any(|segment| segment.is_empty()) {
        return Err(refused(
            "registration_cert data is not a compact JWS (RFC 7515 §7.1)",
        ));
    }
    // Each segment is unpadded base64url (RFC 7515 §7.1): one that
    // does not decode is not a readable JWS segment.
    for segment in segments {
        if decode_base64url(segment).is_none() {
            return Err(refused(
                "registration_cert data is not a compact JWS (RFC 7515 §7.1)",
            ));
        }
    }
    Ok(jws)
}

/// The ids of the Credential Queries of a DCQL query (OpenID4VP 1.0
/// §6.1): `credentials[].id`, in the query's order.
fn credential_query_ids(query: &serde_json::Value) -> Vec<&str> {
    query
        .get("credentials")
        .and_then(serde_json::Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|credential| credential.get("id").and_then(serde_json::Value::as_str))
        .collect()
}

/// Minimal base64url decoding.
/// Decodes a base64-encoded value (the standard alphabet, RFC 4648
/// §4) — the x5c entries' DER (RFC 7515 §4.1.6), padding tolerated.
pub(crate) fn decode_base64(encoded: &str) -> Option<Vec<u8>> {
    fn value(b: u8) -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let trimmed = encoded.trim_end_matches('=');
    let bytes = trimmed.as_bytes();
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
            out.push((buffer >> bits) as u8);
        }
    }
    Some(out)
}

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

// ── The x509 SAN extraction (issue #129) ────────────────────────────────────

/// The leaf certificate's SAN DNS names (RFC 5280 §4.2.1.6): the strings the
/// `x509_san_dns:` scheme's client_id must carry. An absent SAN extension
/// answers an empty list — a certificate with no DNS names binds none.
fn certificate_san_dns(leaf_der: &[u8]) -> Result<Vec<String>, RequestError> {
    let certificate = <x509_cert::Certificate as x509_cert::der::Decode>::from_der(leaf_der)
        .map_err(|_| RequestError::NotRecognized)?;
    // TbsCertificate::get::<T>() decodes the SubjectAltName extension
    // by its associated OID; None answers the empty list.
    let san: Option<x509_cert::ext::pkix::SubjectAltName> = certificate
        .tbs_certificate
        .get::<x509_cert::ext::pkix::SubjectAltName>()
        .map_err(|_| RequestError::NotRecognized)?
        .map(|(_, san)| san);
    Ok(san
        .map(|san| {
            san.0
                .iter()
                .filter_map(|name| match name {
                    x509_cert::ext::pkix::name::GeneralName::DnsName(dns) => Some(dns.to_string()),
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default())
}

/// The leaf certificate's SAN URIs (RFC 5280 §4.2.1.6): the strings the
/// `x509_san_uri:` scheme's client_id must carry.
fn certificate_san_uris(leaf_der: &[u8]) -> Result<Vec<String>, RequestError> {
    let certificate = <x509_cert::Certificate as x509_cert::der::Decode>::from_der(leaf_der)
        .map_err(|_| RequestError::NotRecognized)?;
    let san: Option<x509_cert::ext::pkix::SubjectAltName> = certificate
        .tbs_certificate
        .get::<x509_cert::ext::pkix::SubjectAltName>()
        .map_err(|_| RequestError::NotRecognized)?
        .map(|(_, san)| san);
    Ok(san
        .map(|san| {
            san.0
                .iter()
                .filter_map(|name| match name {
                    x509_cert::ext::pkix::name::GeneralName::UniformResourceIdentifier(uri) => {
                        Some(uri.to_string())
                    }
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default())
}

#[cfg(test)]
mod url_form_tests {
    use super::url_to_params;

    /// A scheme form with no query carries neither a request object nor a
    /// request_uri: NOT a bare reference (found on-device - the fallback
    /// sent the engine to fetch its own `openid4vp://cb` deep link, and the
    /// HTTP port's untyped scheme refusal crashed the flow).
    #[test]
    fn a_query_less_scheme_link_refuses_instead_of_fetching_itself() {
        assert!(url_to_params("openid4vp://cb").is_err());
        assert!(url_to_params("haip://").is_err());
        assert!(url_to_params("mdoc-openid4vp://cb").is_err());
    }

    #[test]
    fn a_schemed_link_with_a_query_is_its_params() {
        let params = url_to_params("openid4vp://cb?request_uri=https%3A%2F%2Fverifier.example%2Fr")
            .expect("the query form parses");
        assert_eq!(
            params.get("request_uri").and_then(|v| v.as_str()),
            Some("https://verifier.example/r"),
        );
    }

    #[test]
    fn a_bare_urn_reference_stays_the_request_uri() {
        // The bare-reference arm is the URN form (a direct https URL is
        // refused by the scheme check above - the pre-existing contract).
        let params = url_to_params("urn:ietf:params:oauth:request_uri:6fld8j2f")
            .expect("the bare reference form parses");
        assert_eq!(
            params.get("request_uri").and_then(|v| v.as_str()),
            Some("urn:ietf:params:oauth:request_uri:6fld8j2f"),
        );
    }

    #[test]
    fn a_direct_https_url_refuses_here_not_the_bare_reference() {
        // The doc comment's "direct https URL" never reached this arm: the
        // scheme check refuses it. Pinning the pre-existing behavior the
        // new guard must not disturb.
        assert!(url_to_params("https://verifier.example/request-object").is_err());
    }

    #[test]
    fn a_raw_query_string_is_its_params() {
        let params = url_to_params("request_uri=https%3A%2F%2Fv%2Fr&client_id=verifier")
            .expect("the raw query form parses");
        assert_eq!(
            params.get("client_id").and_then(|v| v.as_str()),
            Some("verifier"),
        );
    }
}
