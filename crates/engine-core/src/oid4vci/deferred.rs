//! Deferred credential polling: the `transaction_id` + `interval` loop, and
//! the notification afterwards — the S2 pieces after the initial request.

use engine_ports::{Clock, FetchPurpose, Host, HttpClient, HttpError, HttpRequest, RedirectPolicy};

use super::credential::CredentialResponse;
use super::token::TokenResponse;
use super::types::IssuerMetadata;

/// The maximum size of a deferred credential response: 4 MiB.
const MAX_DEFERRED_BYTES: usize = 4 << 20;

/// The maximum number of polling attempts: 60 (5 minutes at 5s intervals,
/// per the Go engine's `pollDeferredCredential`).
const MAX_ATTEMPTS: usize = 60;

/// Why the deferred polling refused.
#[derive(Debug, thiserror::Error)]
pub enum DeferredError {
    /// The deferred endpoint answered a non-200/non-202.
    #[error("oid4vci: deferred endpoint answered {0}")]
    Status(u16),
    /// The transport failed.
    #[error("oid4vci: deferred polling failed: {0}")]
    Fetch(String),
    /// The response is not a credential response.
    #[error("oid4vci: deferred response is not JSON")]
    NotJson,
    /// The request body could not be built: it must be encrypted to the issuer's key, and cannot
    /// be (OpenID4VCI 1.0 §11.3).
    #[error("{0}")]
    RequestBody(String),
    /// The response carries a secret in plain, or lacks a `to_wallet` entry it lists.
    #[error("{0}")]
    Refused(String),
    /// The Deferred Credential Response carries the legacy `org.siros.secret_seed`, which no
    /// deferred response may deliver (privatedata-spec 2.5, §5A.2).
    #[error(
        "oid4vci: a deferred response carries org.siros.secret_seed, which it may not deliver"
    )]
    LegacySeed,
    /// The request offered a response key and the issuer answered plain (OpenID4VCI 1.0 §9.2:
    /// the issuer MUST encrypt the Deferred Credential Response when the request offers a key).
    #[error("oid4vci: plain deferred response after the encryption key was offered")]
    PlainAfterKeyOffered,
    /// The polling timed out (the credential never arrived).
    #[error("oid4vci: deferred credential timed out after {0} attempts")]
    Timeout(usize),
    /// The client-held DPoP proof matches none of the algorithms
    /// negotiated with the authorization server (RFC 9449 §5.1): the
    /// token is DPoP-bound to the key that proved the token request
    /// (§4.3), so a re-keyed proof is a flow error, never a fallback
    /// (issue #404).
    #[error("oid4vci: the deferred credential's DPoP proof: {0}")]
    Proof(String),
}

/// Polls the deferred credential endpoint until the credential is ready
/// or the polling times out.
///
/// The P0.6-verified behaviour:
/// - The endpoint: `{credential_issuer}/deferred_credential`.
/// - The interval: from the credential response's `interval` (the issuer's
///   own, in seconds; default 5).
/// - The maximum: 60 attempts (≈5 minutes at the default interval).
/// - The request carries the same access token; a 200 answers the
///   credential; a 202 answers "not yet, keep polling".
//
// The argument count is the shape: the poller mirrors the credential
// request it follows (the token, the DPoP binding, the transaction it
// polls, the issuer's interval, the progress hook), so the parameters
// ride loose instead of a nested context.
#[allow(clippy::too_many_arguments)]
pub async fn poll_deferred_credential(
    http: &dyn HttpClient,
    host: &dyn Host,
    clock: &dyn Clock,
    metadata: &IssuerMetadata,
    token: &TokenResponse,
    dpop: Option<&super::credential::ResourceDpop<'_>>,
    transaction_id: &str,
    interval_secs: Option<i64>,
    on_progress: &(dyn Fn(usize) + Sync),
    // The running flow's id (the decrypt ask's routing parent).
    flow_id: &str,
    // The negotiated response encryption (issue #59): a deferred 200
    // can arrive as a JWE to the offered key — and the key's custody
    // decides WHO opens it: the host (the client-held pair, the
    // `decrypt_credential_response` ask with `deferred: true`, the Go
    // engine's #558 shape) or the engine (the legacy in-process pair).
    encryption: Option<&super::encryption::NegotiatedResponseEncryption>,
    // The configuration the deferred credential is for (the decrypt
    // ask's pairing member, #558's shape).
    configuration_id: &str,
    // What the request needs of its body's encryption (OpenID4VCI 1.0 §9.1: the Deferred
    // Credential Request is encrypted as the Credential Request is).
    request_encryption: super::encryption::RequestEncryptionNeed,
    // The `to_wallet` commitment entries each credential comes with (Credential Auxiliary
    // Data §7: the Deferred Credential Response's objects carry them too).
    expected: &[serde_json::Value],
) -> Result<CredentialResponse, DeferredError> {
    // The deferred credential endpoint: the metadata's
    // `deferred_credential_endpoint` (OID4VCI 1.0 §9), else the
    // constructed fallback.
    let deferred_endpoint = metadata
        .deferred_credential_endpoint
        .as_deref()
        .filter(|e| !e.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| {
            format!(
                "{}/deferred_credential",
                metadata.credential_issuer.trim_end_matches('/')
            )
        });
    let interval_ms = interval_secs.unwrap_or(5).max(1).saturating_mul(1000) as u64;

    let request_body = serde_json::json!({ "transaction_id": transaction_id });
    // The §11.3 request-body encryption (OID4VCI 1.0 Final §11.3): the
    // DEFERRED Credential Request rides the same encryption as the
    // Credential Request when the issuer publishes
    // `credential_request_encryption` (Spherity's error text names both:
    // "the Credential/Deferred Credential Request itself to be
    // encrypted"). The wire content type follows the body
    // (`application/jwt` for the JWE); the `encryption_required` flag
    // fails an unsatisfiable demand, a not-required unbuildable config
    // softens to the plain body.
    // §9.1: the Deferred Credential Request offers the response key again. The issuer encrypts
    // to the key this request names, and to none without it.
    let request =
        super::encryption::request_body(metadata, &request_body, request_encryption, encryption)
            .map_err(|err| DeferredError::RequestBody(err.to_string()))?;
    // The response key the sent body offers: a request that cannot be encrypted drops an optional
    // one (§9.1), and its response then arrives plain.
    let offered = encryption.filter(|_| request.offers_response_key);
    // The sender-constrained binding (RFC 9449 §4.3): a DPoP-bound
    // token authorizes with the DPoP scheme and a fresh `ath`-bound
    // proof per poll, the resource nonce threading along.
    let dpop_bound = token.token_type.eq_ignore_ascii_case("DPoP");
    let mut dpop_nonce = dpop.and_then(|dpop| dpop.dpop_nonce).map(str::to_owned);

    for attempt in 0..MAX_ATTEMPTS {
        // Sleep the interval before each poll (the first poll waits too —
        // the issuer said "not ready" by answering the transaction_id).
        clock.sleep(interval_ms).await;
        on_progress(attempt + 1);

        // The nonce retry (RFC 9449 §8.1): a use_dpop_nonce demand
        // re-proofs and re-sends this poll once before giving up on it.
        let mut response: Option<engine_ports::HttpResponse> = None;
        for retry in 0..2 {
            let authorization = if dpop_bound {
                format!("DPoP {}", token.access_token)
            } else {
                format!("Bearer {}", token.access_token)
            };
            let mut headers = vec![
                ("content-type".to_owned(), request.content_type.to_owned()),
                ("authorization".to_owned(), authorization),
            ];
            if dpop_bound {
                if let Some(dpop) = dpop {
                    // A resource request's proof (RFC 9449 §4.3): a
                    // client-held proof that matches none of the
                    // negotiated algorithms (RFC 9449 §5.1) is a flow
                    // error — the token is bound to one key, never
                    // re-keyed mid-flow (issue #404).
                    let proof = super::dpop::resource_proof_for(
                        host,
                        Some(dpop.key),
                        super::dpop::ProofRequest {
                            flow_id: dpop.flow_id,
                            key_id: dpop.key_id,
                            htm: "POST",
                            htu: &deferred_endpoint,
                            access_token: Some(&token.access_token),
                            nonce: dpop_nonce.as_deref(),
                            algorithms: dpop.algorithms,
                            rng: dpop.rng,
                            now_unix: dpop.now_unix,
                        },
                    )
                    .await
                    .map_err(|err| DeferredError::Proof(err.to_string()))?;
                    if let Some(proof) = proof {
                        headers.push(("DPoP".to_owned(), proof));
                    }
                }
            }
            let sent = http
                .send(HttpRequest {
                    method: "POST".to_owned(),
                    url: deferred_endpoint.clone(),
                    headers,
                    body: request.bytes.clone(),
                    purpose: FetchPurpose::Deferred,
                    max_response_bytes: MAX_DEFERRED_BYTES,
                    redirects: RedirectPolicy::None,
                    allow_plaintext: false,
                    timeout_ms: 30_000,
                })
                .await
                .map_err(|err| match err {
                    HttpError::Refused => DeferredError::Fetch("refused by the adapter".to_owned()),
                    HttpError::Transport(detail) => DeferredError::Fetch(detail),
                })?;
            if retry == 1 || !super::dpop::is_dpop_nonce_error(&sent) {
                response = Some(sent);
                break;
            }
            dpop_nonce = super::dpop::dpop_nonce_from_response(&sent);
        }
        let response = match response {
            Some(response) => response,
            // Unreachable: the last attempt always stores its response
            // before it breaks.
            None => {
                return Err(DeferredError::Fetch(
                    "the deferred endpoint never answered".to_owned(),
                ))
            }
        };

        match response.status {
            200 => {
                // The credential is ready.
                let was_encrypted = super::encryption::is_encrypted_response("", &response.body);
                let mut credential: CredentialResponse = if was_encrypted {
                    // A deferred JWE (OID4VCI 1.0 §9): opened by whoever
                    // holds the key's private half (issue #59) — the host
                    // (the `decrypt_credential_response` ask, `deferred:
                    // true`, #558's shape) or the engine (the legacy
                    // pair). No key offered: a JWE nothing can open.
                    let Some(encryption) = offered else {
                        return Err(DeferredError::NotJson);
                    };
                    let jwe = String::from_utf8_lossy(&response.body).into_owned();
                    if encryption.key.is_client() {
                        let answer = host
                            .request_decrypt_credential_response(
                                engine_ports::DecryptCredentialResponseParams {
                                    flow_id: flow_id.to_owned(),
                                    credential_configuration_id: configuration_id.to_owned(),
                                    deferred: true,
                                    jwe,
                                },
                            )
                            .await
                            .map_err(|_| DeferredError::NotJson)?;
                        serde_json::from_value(answer.response)
                            .map_err(|_| DeferredError::NotJson)?
                    } else {
                        let key = match &encryption.key {
                            super::encryption::ResponseKey::Engine(key) => key.as_ref(),
                            // The caller matched the custody first.
                            super::encryption::ResponseKey::Client { .. } => {
                                return Err(DeferredError::NotJson)
                            }
                        };
                        super::encryption::decrypt_encrypted_response(&jwe, key)
                            .map_err(|_| DeferredError::NotJson)?
                    }
                } else {
                    // §9.2: a request that offered a key gets an encrypted response.
                    if offered.is_some() {
                        return Err(DeferredError::PlainAfterKeyOffered);
                    }
                    let value: serde_json::Value = serde_json::from_slice(&response.body)
                        .map_err(|_| DeferredError::NotJson)?;
                    serde_json::from_value(value).map_err(|_| DeferredError::NotJson)?
                };
                // The encrypted-arrival flag (issue #59): the completion's
                // per-result `credential_response_encrypted` reads it.
                credential.encrypted = was_encrypted;
                // privatedata-spec 2.5, §5A.2, which defines the legacy member: "A Deferred
                // Credential Response that carries `org.siros.secret_seed`, whether plain or
                // encrypted, MUST be refused by the wallet or its OpenID4VCI client".
                if credential
                    .credential_metadata
                    .as_ref()
                    .is_some_and(super::privatedata::delivers_secret_seed)
                {
                    return Err(DeferredError::LegacySeed);
                }
                return super::credential::settled(credential, was_encrypted, expected)
                    .map_err(|err| DeferredError::Refused(err.to_string()));
            }
            202 => {
                // Not yet: keep polling.
                continue;
            }
            status => return Err(DeferredError::Status(status)),
        }
    }

    Err(DeferredError::Timeout(MAX_ATTEMPTS))
}

/// Why the notification refused.
#[derive(Debug, thiserror::Error)]
pub enum NotificationError {
    /// The transport failed (best effort; the notification does not fail
    /// the flow).
    #[error("oid4vci: notification failed: {0}")]
    Fetch(String),
}

/// Sends the credential notification to the issuer's notification endpoint
/// (OID4VCI §10): the lifecycle event (accepted or failure).
///
/// # Unused since issue #60's fix — the WALLET's `credential_notification`
/// flow is the single sender (the engine's per-response registration hands
/// it every id the issuer names), and the issuance path's own best-effort
/// send here DOUBLE-delivered: the wallet's flow then answered 409
/// `illegal_transition` (the issuer already Accepted) and reported
/// `forward_failed` after every phone-scan issuance. Kept for the deferred
/// polling's standalone use if a caller returns; the register-before-send
/// rule stays.
#[allow(dead_code)]
pub async fn send_notification(
    http: &dyn HttpClient,
    host: &dyn Host,
    metadata: &IssuerMetadata,
    token: Option<&super::token::TokenResponse>,
    dpop: Option<&super::credential::ResourceDpop<'_>>,
    notification_id: &str,
    event: &str,
) -> Result<(), NotificationError> {
    // The notification endpoint: the metadata's `notification_endpoint`
    // when it carries one (the P0.6-verified Go behaviour), else the
    // constructed fallback.
    let endpoint = if metadata.notification_endpoint.is_empty() {
        format!(
            "{}/notification",
            metadata.credential_issuer.trim_end_matches('/')
        )
    } else {
        metadata.notification_endpoint.clone()
    };

    let body = serde_json::json!({
        "notification_id": notification_id,
        "event": event,
    });

    // The sender-constrained binding (RFC 9449 §4.3): a DPoP-bound
    // token authorizes the notification like any other resource
    // request — the DPoP scheme with a fresh `ath`-bound proof, the
    // nonce retry included (§8.1).
    let dpop_token = token.filter(|token| token.token_type.eq_ignore_ascii_case("DPoP"));
    let mut dpop_nonce = dpop.and_then(|dpop| dpop.dpop_nonce).map(str::to_owned);
    for attempt in 0..2 {
        let mut headers = vec![("content-type".to_owned(), "application/json".to_owned())];
        if let Some(token) = dpop_token {
            headers.push((
                "authorization".to_owned(),
                format!("DPoP {}", token.access_token),
            ));
            if let Some(dpop) = dpop {
                // A resource request's proof (RFC 9449 §4.3): a
                // client-held proof that matches none of the negotiated
                // algorithms (RFC 9449 §5.1) must not reach the issuer —
                // the token is bound to one key, never re-keyed
                // mid-flow (issue #404). The notification is best
                // effort: the send ends, the flow does not fail.
                match super::dpop::resource_proof_for(
                    host,
                    Some(dpop.key),
                    super::dpop::ProofRequest {
                        flow_id: dpop.flow_id,
                        key_id: dpop.key_id,
                        htm: "POST",
                        htu: &endpoint,
                        access_token: Some(&token.access_token),
                        nonce: dpop_nonce.as_deref(),
                        algorithms: dpop.algorithms,
                        rng: dpop.rng,
                        now_unix: dpop.now_unix,
                    },
                )
                .await
                {
                    Ok(Some(proof)) => headers.push(("DPoP".to_owned(), proof)),
                    // Neither side produced a proof: the send goes
                    // without the DPoP header, and an issuer that
                    // requires it rejects on its own.
                    Ok(None) => {}
                    Err(_) => return Ok(()),
                }
            }
        }

        let response = http
            .send(HttpRequest {
                method: "POST".to_owned(),
                url: endpoint.clone(),
                headers,
                body: serde_json::to_vec(&body).unwrap_or_default(),
                purpose: FetchPurpose::Notification,
                max_response_bytes: 1024,
                redirects: RedirectPolicy::None,
                allow_plaintext: false,
                timeout_ms: 10_000,
            })
            .await;

        // The nonce demand (RFC 9449 §8.1): one retry with the fresh
        // nonce; the notification is best effort either way.
        match response {
            Ok(response) => {
                if attempt == 0 && super::dpop::is_dpop_nonce_error(&response) {
                    dpop_nonce = super::dpop::dpop_nonce_from_response(&response);
                    continue;
                }
            }
            Err(_) => break,
        }
        break;
    }

    // Best effort: the notification does not fail the flow.
    Ok(())
}
