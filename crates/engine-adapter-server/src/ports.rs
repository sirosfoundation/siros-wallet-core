//! The server adapter's implementations of the engine-ports traits: what
//! the engine core runs on when deployed as a container.

use std::sync::Arc;

use engine_ports::{
    Clock, ConsentParams, ConsentResult, EvaluationRequest, EvaluationResponse, Host, HostError,
    HttpClient, HttpError, HttpRequest, HttpResponse, KeyValue, KeyValueEntry, MatchResult, Pdp,
    PdpError, ResolveRequest, ResolveResponse, Rng, SignParams, SignResult, Telemetry,
    TelemetryEvent,
};

use crate::config::Config;

// ─── HttpClient: the server's HTTP client ─────────────────────────────────

/// The server's HTTP client: `reqwest` with `rustls`, enforcing the
/// address policy and the limits the core declares. The TEE adapter replaces
/// this with its own client (TLS inside the trusted binary).
pub struct ServerHttpClient {
    /// The built client, or `None` when the builder refused (issue
    /// #237's `unwrap_or_default()` family: reqwest's own `Default` is
    /// `Client::new()` — an `expect`. A failed build must not panic the
    /// server; the fetches refuse through the empty client by name).
    client: Option<reqwest::Client>,
    allow_plaintext: bool,
    /// Loopback fixtures only, and only in an explicit test-utils build with
    /// the already-explicit development bearer mode. Production never sets it.
    allow_private_for_tests: bool,
}

impl ServerHttpClient {
    /// Builds the client from the config.
    pub fn new(config: &Config) -> Self {
        let client = reqwest::Client::builder()
            .use_rustls_tls()
            // A UA-less request reads as a bot to verifier-side WAFs
            // (found on-device 2026-11-16: accredify's UAT answered
            // 403 to the request-object fetch while a UA-carrying
            // curl passed to the app's own 404; Spherity's API has no
            // such rule, which is why their presentations worked).
            // reqwest sends no UA unless one is configured.
            .user_agent(concat!(
                "SIROS-Wallet-Engine/",
                env!("CARGO_PKG_VERSION"),
                " (+https://github.com/sirosfoundation/siros-wallet-core)"
            ))
            // Redirects are executed manually so every hop is resolved and
            // pinned through the same address policy as the initial URL.
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .timeout(std::time::Duration::from_secs(30))
            .build();
        if let Err(err) = &client {
            // #237's `unwrap_or_default()` family: the default client is
            // reqwest's `Client::new()` — an `expect` — so the failure is
            // named here and every fetch refuses through the empty
            // client, never a panic and never a silent default.
            eprintln!(
                "engine-server: the HTTP client cannot be built ({err}); every fetch \
                 refuses until the process restarts"
            );
        }
        Self {
            client: client.ok(),
            allow_plaintext: config.allow_plaintext,
            allow_private_for_tests: cfg!(feature = "test-utils")
                && config.dev_no_as_trust_raw_bearer,
        }
    }

    /// Executes the request with one DNS resolution and one pinned connection
    /// candidate set per hop. DNS is never consulted again without rechecking
    /// every resulting address, which closes the check/dial rebinding gap.
    async fn send_inner(&self, request: HttpRequest) -> Result<HttpResponse, HttpError> {
        if self.client.is_none() {
            return Err(HttpError::Transport(
                "the HTTP client is not built (the startup log names the failure)".to_owned(),
            ));
        }
        let mut method = reqwest::Method::from_bytes(request.method.as_bytes())
            .map_err(|_| HttpError::Transport("invalid method".to_owned()))?;
        let mut url = checked_url(
            &request.url,
            request.allow_plaintext || self.allow_plaintext,
        )?;
        let mut headers = request.headers.clone();
        let mut body = request.body.clone();
        let mut followed = 0usize;

        loop {
            let addresses = resolved_public_addresses(&url, self.allow_private_for_tests).await?;
            let host = url.host_str().ok_or(HttpError::Refused)?;
            let client = reqwest::Client::builder()
                .use_rustls_tls()
                .user_agent(concat!(
                    "SIROS-Wallet-Engine/",
                    env!("CARGO_PKG_VERSION"),
                    " (+https://github.com/sirosfoundation/siros-wallet-core)"
                ))
                .redirect(reqwest::redirect::Policy::none())
                .no_proxy()
                .resolve_to_addrs(host, &addresses)
                .timeout(std::time::Duration::from_millis(request.timeout_ms))
                .build()
                .map_err(|err| HttpError::Transport(err.to_string()))?;
            let mut builder = client.request(method.clone(), url.clone());
            for (name, value) in &headers {
                builder = builder.header(name, value);
            }
            if !body.is_empty() {
                builder = builder.body(body.clone());
            }
            let response = builder
                .send()
                .await
                .map_err(|err| HttpError::Transport(err.to_string()))?;

            let Some(location) = redirect_location(&response) else {
                let status = response.status().as_u16();
                let headers = response
                    .headers()
                    .iter()
                    .filter_map(|(name, value)| {
                        value
                            .to_str()
                            .ok()
                            .map(|value| (name.to_string(), value.to_owned()))
                    })
                    .collect();
                let body = read_body_bounded(response, request.max_response_bytes).await?;
                return Ok(HttpResponse {
                    status,
                    headers,
                    body,
                });
            };
            if request.redirects == engine_ports::RedirectPolicy::None {
                let status = response.status().as_u16();
                let headers = response
                    .headers()
                    .iter()
                    .filter_map(|(name, value)| {
                        value
                            .to_str()
                            .ok()
                            .map(|value| (name.to_string(), value.to_owned()))
                    })
                    .collect();
                let body = read_body_bounded(response, request.max_response_bytes).await?;
                return Ok(HttpResponse {
                    status,
                    headers,
                    body,
                });
            }
            let engine_ports::RedirectPolicy::Max(max) = &request.redirects else {
                return Err(HttpError::Refused);
            };
            if followed >= *max {
                return Err(HttpError::Refused);
            }
            followed = followed.checked_add(1).ok_or(HttpError::Refused)?;

            let next = url.join(location).map_err(|_| HttpError::Refused)?;
            let next = checked_url(
                next.as_str(),
                request.allow_plaintext || self.allow_plaintext,
            )?;
            if cross_origin(&url, &next) {
                headers.retain(|(name, _)| {
                    !matches!(
                        name.to_ascii_lowercase().as_str(),
                        "authorization" | "proxy-authorization" | "cookie"
                    )
                });
            }
            let status = response.status();
            let get_redirect = (status == reqwest::StatusCode::SEE_OTHER
                && method != reqwest::Method::HEAD)
                || (matches!(
                    status,
                    reqwest::StatusCode::MOVED_PERMANENTLY | reqwest::StatusCode::FOUND
                ) && method == reqwest::Method::POST);
            if get_redirect {
                method = reqwest::Method::GET;
                body.clear();
                headers.retain(|(name, _)| {
                    !matches!(
                        name.to_ascii_lowercase().as_str(),
                        "content-length" | "content-type"
                    )
                });
            }
            url = next;
        }
    }
}

#[async_trait::async_trait]
impl HttpClient for ServerHttpClient {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, HttpError> {
        let timeout = std::time::Duration::from_millis(request.timeout_ms);
        match tokio::time::timeout(timeout, self.send_inner(request)).await {
            Ok(outcome) => outcome,
            Err(_) => Err(HttpError::Transport("request timed out".to_owned())),
        }
    }
}

/// Parses one outbound HTTP(S) URL and rejects userinfo and unsupported
/// schemes before DNS or connection work (RFC 3986 §3.2.1; the engine-ports
/// `HttpRequest` network contract).
fn checked_url(text: &str, allow_plaintext: bool) -> Result<reqwest::Url, HttpError> {
    let url = reqwest::Url::parse(text).map_err(|_| HttpError::Refused)?;
    let scheme = url.scheme();
    if (scheme != "https" && !(allow_plaintext && scheme == "http"))
        || !url.username().is_empty()
        || url.password().is_some()
        || url.host_str().is_none()
    {
        return Err(HttpError::Refused);
    }
    Ok(url)
}

/// Resolves and validates every candidate. The returned addresses are pinned
/// into reqwest, so a second DNS answer cannot swap in a private destination.
async fn resolved_public_addresses(
    url: &reqwest::Url,
    allow_private_for_tests: bool,
) -> Result<Vec<std::net::SocketAddr>, HttpError> {
    let host = url.host_str().ok_or(HttpError::Refused)?;
    let port = url.port_or_known_default().ok_or(HttpError::Refused)?;
    let host_ip = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host)
        .parse::<std::net::IpAddr>()
        .ok();
    let addresses = if let Some(ip) = host_ip {
        vec![std::net::SocketAddr::new(ip, port)]
    } else {
        tokio::net::lookup_host((host, port))
            .await
            .map_err(|err| HttpError::Transport(err.to_string()))?
            .collect::<Vec<_>>()
    };
    if addresses.is_empty()
        || addresses
            .iter()
            .any(|address| !allow_private_for_tests && !publicly_routable(address.ip()))
    {
        return Err(HttpError::Refused);
    }
    Ok(addresses)
}

/// A conservative global-unicast policy. IPv4 special-purpose, private,
/// loopback, link-local, shared/CGNAT, benchmarking, documentation, multicast
/// and reserved ranges are denied. IPv6 is limited to the global-unicast
/// 2000::/3 allocation; IPv4-mapped addresses inherit the IPv4 policy.
fn publicly_routable(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(ip) => publicly_routable_v4(ip),
        std::net::IpAddr::V6(ip) => {
            if let Some(mapped) = ip.to_ipv4_mapped() {
                return publicly_routable_v4(mapped);
            }
            let [first, ..] = ip.segments();
            first & 0xe000 == 0x2000
        }
    }
}

fn publicly_routable_v4(ip: std::net::Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !(a == 0
        || a == 10
        || a == 127
        || a >= 224
        || (a == 100 && (64..=127).contains(&b))
        || (a == 169 && b == 254)
        || (a == 172 && (16..=31).contains(&b))
        || (a == 192 && b == 168)
        || (a == 192 && b == 0 && c == 0)
        || (a == 192 && b == 0 && c == 2)
        || (a == 192 && b == 88 && c == 99)
        || (a == 198 && (b == 18 || b == 19))
        || (a == 198 && b == 51 && c == 100)
        || (a == 203 && b == 0 && c == 113))
}

fn cross_origin(left: &reqwest::Url, right: &reqwest::Url) -> bool {
    left.scheme() != right.scheme()
        || left.host_str() != right.host_str()
        || left.port_or_known_default() != right.port_or_known_default()
}

fn redirect_location(response: &reqwest::Response) -> Option<&str> {
    if !matches!(
        response.status(),
        reqwest::StatusCode::MOVED_PERMANENTLY
            | reqwest::StatusCode::FOUND
            | reqwest::StatusCode::SEE_OTHER
            | reqwest::StatusCode::TEMPORARY_REDIRECT
            | reqwest::StatusCode::PERMANENT_REDIRECT
    ) {
        return None;
    }
    response
        .headers()
        .get(reqwest::header::LOCATION)
        .and_then(|value| value.to_str().ok())
        .filter(|location| !location.is_empty())
}

/// Streams at most the declared response budget plus the chunk that crosses
/// it. Dropping the response on refusal aborts the remainder; no full-body
/// `bytes()`/`json()` buffering happens before the cap.
async fn read_body_bounded(
    response: reqwest::Response,
    max_response_bytes: usize,
) -> Result<Vec<u8>, HttpError> {
    use futures_util::StreamExt as _;
    if response
        .content_length()
        .is_some_and(|length| length > max_response_bytes as u64)
    {
        return Err(HttpError::Refused);
    }
    let mut body = Vec::new();
    let mut stream = response.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|err| HttpError::Transport(err.to_string()))?;
        let next_len = body
            .len()
            .checked_add(chunk.len())
            .ok_or(HttpError::Refused)?;
        if next_len > max_response_bytes {
            return Err(HttpError::Refused);
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

// ─── Clock: the system clock ──────────────────────────────────────────────

/// The system clock.
pub struct SystemClock;

#[async_trait::async_trait]
impl Clock for SystemClock {
    fn now_unix(&self) -> i64 {
        // The [`Clock`] port is infallible, so a failed read cannot
        // refuse through it: the failure is named in the log (issue
        // #237's rule — never a silent unix time 0) and the engine
        // core's flows see 0.
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or_else(|err| {
                eprintln!(
                    "engine-server: the system clock reads before the epoch ({err}); \
                     the engine core sees unix time 0"
                );
                0
            })
    }

    async fn sleep(&self, duration_ms: u64) {
        tokio::time::sleep(std::time::Duration::from_millis(duration_ms)).await;
    }
}

// ─── Rng: the OS secure RNG ───────────────────────────────────────────────

/// The OS secure RNG.
pub struct OsRng;

impl Rng for OsRng {
    fn fill(&self, buf: &mut [u8]) -> bool {
        use std::io::Read;
        match std::fs::File::open("/dev/urandom") {
            Ok(mut f) => f.read_exact(buf).is_ok(),
            Err(_) => false,
        }
    }
}

// ─── Host: the remote WMP peer ────────────────────────────────────────────

/// The remote wallet host: the WMP client on the other side of the
/// transport. The engine's sub-flow asks (sign, match, consent, tx_code,
/// presentation, DPoP, attestation, the authorization navigation) go to
/// the client as **child flows** through the
/// [`WmpHostBridge`](crate::host_bridge::WmpHostBridge) — a
/// `wmp.flow.start` for the ask, the client's `wmp.flow.complete` the
/// answer — exactly the pattern the #163 bridge's `wmpTransport` drives.
///
/// The bridge is set after construction (`set_bridge`): the peer the
/// bridge sends through is built after the ports (the handler needs the
/// runtime, the runtime the ports), so the host starts empty and is
/// wired once the peer exists. Before the wiring, every ask refuses —
/// the engine's flows see a host that cannot answer, never a panic.
pub struct RemoteHost {
    bridge: std::sync::OnceLock<Arc<crate::host_bridge::WmpHostBridge>>,
    /// The flow→session notes the handler keeps (the flow start's
    /// `wmp.session_id`): the asks start under their flow's session.
    sessions: Arc<crate::host_bridge::FlowSessions>,
}

impl RemoteHost {
    /// An unwired host: every ask refuses until the bridge is set.
    pub fn new(sessions: Arc<crate::host_bridge::FlowSessions>) -> Self {
        Self {
            bridge: std::sync::OnceLock::new(),
            sessions,
        }
    }

    /// Wires the bridge. Idempotent; the first wiring wins.
    pub fn set_bridge(&self, bridge: Arc<crate::host_bridge::WmpHostBridge>) {
        let _ = self.bridge.set(bridge);
    }

    /// The bridge, or the refusal when it is not wired.
    fn bridge(&self) -> Result<&Arc<crate::host_bridge::WmpHostBridge>, HostError> {
        self.bridge.get().ok_or_else(|| {
            HostError::Cannot("the remote host is not wired to the transport".to_owned())
        })
    }

    /// The session a flow's asks start under: the flow's own, else the
    /// empty key (the asks still route — the child ids are unique, and
    /// the session names the envelope). A poisoned note map refuses the
    /// ask (issue #295): an ask that cannot name its session would
    /// leave under the empty key and the client could not group it —
    /// never silently.
    fn session(&self, flow_id: &str) -> Result<String, HostError> {
        match self.sessions.session_of(flow_id) {
            Ok(session) => Ok(session.unwrap_or_default()),
            Err(crate::PoisonedLock) => Err(HostError::Cannot(
                "the flow's session notes are unreadable".to_owned(),
            )),
        }
    }
}

#[async_trait::async_trait]
impl Host for RemoteHost {
    async fn request_sign(&self, params: SignParams) -> Result<SignResult, HostError> {
        let bridge = self.bridge()?;
        let ctx = wmp_core::context::RequestContext::default();
        let session = self.session(&params.flow_id)?;
        let answer = bridge
            .request(
                &ctx,
                &params.flow_id,
                &session,
                "sign",
                &params,
                crate::host_bridge::ask::SIGN,
            )
            .await
            .map_err(|err| err.into_host_error())?;
        serde_json::from_str(answer.get())
            .map_err(|_| HostError::Cannot("the sign answer does not parse".to_owned()))
    }

    async fn request_signing_key(
        &self,
        params: engine_ports::SigningKeyParams,
    ) -> Result<engine_ports::SigningKeyResult, HostError> {
        let bridge = self.bridge()?;
        let ctx = wmp_core::context::RequestContext::default();
        let session = self.session(&params.flow_id)?;
        let answer = bridge
            .request(
                &ctx,
                &params.flow_id,
                &session,
                "signing_key",
                &params,
                crate::host_bridge::ask::MATCH,
            )
            .await
            .map_err(|err| err.into_host_error())?;
        serde_json::from_str(answer.get())
            .map_err(|_| HostError::Cannot("the signing-key answer does not parse".to_owned()))
    }

    async fn request_response_encryption_key(
        &self,
        params: engine_ports::ResponseEncryptionKeyParams,
    ) -> Result<engine_ports::ResponseEncryptionKeyResult, HostError> {
        let bridge = self.bridge()?;
        let ctx = wmp_core::context::RequestContext::default();
        let session = self.session(&params.flow_id)?;
        // Issue #59: the host's key generation is fast (a local pair);
        // the MATCH bound (30 s) is the Go ask-family's short one.
        // Issue #72's diagnostics: the ask's round-trip (start + outcome)
        // — the phone's stall was silent in this window.
        let answer = bridge
            .request(
                &ctx,
                &params.flow_id,
                &session,
                "response_encryption_key",
                &params,
                // Issue #72: the DELIVERY bound (the transport blackout
                // plus the fresh-connection recovery window).
                crate::host_bridge::ask::DELIVERY,
            )
            .await
            .map_err(|err| {
                eprintln!(
                    "engine: response_encryption_key ask for {} failed: {err}",
                    params.credential_configuration_id
                );
                err.into_host_error()
            })?;
        eprintln!(
            "engine: response_encryption_key ask for {} answered",
            params.credential_configuration_id
        );
        serde_json::from_str(answer.get()).map_err(|_| {
            HostError::Cannot("the response-encryption-key answer does not parse".to_owned())
        })
    }

    async fn request_decrypt_credential_response(
        &self,
        params: engine_ports::DecryptCredentialResponseParams,
    ) -> Result<engine_ports::DecryptCredentialResponseResult, HostError> {
        let bridge = self.bridge()?;
        let ctx = wmp_core::context::RequestContext::default();
        let session = self.session(&params.flow_id)?;
        // Issue #59: the decrypt is local to the host (its own key, one
        // JWE); the MATCH bound (30 s) covers it.
        // Issue #72's diagnostics: the ask's round-trip (start + outcome).
        let answer = bridge
            .request(
                &ctx,
                &params.flow_id,
                &session,
                "decrypt_credential_response",
                &params,
                // Issue #72: the DELIVERY bound (the transport blackout
                // plus the fresh-connection recovery window).
                crate::host_bridge::ask::DELIVERY,
            )
            .await
            .map_err(|err| {
                eprintln!(
                    "engine: decrypt_credential_response ask for {} failed: {err}",
                    params.credential_configuration_id
                );
                err.into_host_error()
            })?;
        eprintln!(
            "engine: decrypt_credential_response ask for {} answered",
            params.credential_configuration_id
        );
        serde_json::from_str(answer.get()).map_err(|_| {
            HostError::Cannot("the decrypt-credential-response answer does not parse".to_owned())
        })
    }

    async fn request_match(
        &self,
        params: engine_ports::MatchParams,
    ) -> Result<MatchResult, HostError> {
        let bridge = self.bridge()?;
        let ctx = wmp_core::context::RequestContext::default();
        let session = self.session(&params.flow_id)?;
        let answer = bridge
            .request(
                &ctx,
                &params.flow_id,
                &session,
                "match",
                &params,
                crate::host_bridge::ask::MATCH,
            )
            .await
            .map_err(|err| err.into_host_error())?;
        serde_json::from_str(answer.get())
            .map_err(|_| HostError::Cannot("the match answer does not parse".to_owned()))
    }

    async fn request_consent(&self, params: ConsentParams) -> Result<ConsentResult, HostError> {
        let bridge = self.bridge()?;
        let ctx = wmp_core::context::RequestContext::default();
        let session = self.session(&params.flow_id)?;
        let answer = bridge
            .request(
                &ctx,
                &params.flow_id,
                &session,
                "consent",
                &params,
                crate::host_bridge::ask::CONSENT,
            )
            .await
            .map_err(|err| err.into_host_error())?;
        serde_json::from_str(answer.get())
            .map_err(|_| HostError::Cannot("the consent answer does not parse".to_owned()))
    }

    async fn request_tx_code(&self, flow_id: &str) -> Result<String, HostError> {
        let bridge = self.bridge()?;
        let ctx = wmp_core::context::RequestContext::default();
        let session = self.session(flow_id)?;
        let answer = bridge
            .request(
                &ctx,
                flow_id,
                &session,
                "tx_code",
                &serde_json::json!({ "flow_id": flow_id }),
                crate::host_bridge::ask::TX_CODE,
            )
            .await
            .map_err(|err| err.into_host_error())?;
        // The answer is the code itself (a JSON string), or an object
        // carrying it — the client's choice; both are read.
        let value: serde_json::Value = serde_json::from_str(answer.get())
            .map_err(|_| HostError::Cannot("the tx_code answer does not parse".to_owned()))?;
        value
            .as_str()
            .map(str::to_owned)
            .or_else(|| {
                value
                    .get("tx_code")
                    .and_then(|v| v.as_str())
                    .map(str::to_owned)
            })
            .ok_or_else(|| HostError::Cannot("the tx_code answer carries no code".to_owned()))
    }

    async fn open_authorization(&self, flow_id: &str, url: &str) -> Result<(), HostError> {
        let bridge = self.bridge()?;
        let ctx = wmp_core::context::RequestContext::default();
        let session = self.session(flow_id)?;
        // The authorization ask: the client navigates, and the redirect's
        // answer comes back through its own flow action — the ask itself
        // completes when the client took the URL (the redirect is the
        // flow's, resumed by `wmp.flow.action`, not the ask's).
        bridge
            .request(
                &ctx,
                flow_id,
                &session,
                "authorization",
                &serde_json::json!({ "flow_id": flow_id, "url": url }),
                crate::host_bridge::ask::AUTHORIZATION,
            )
            .await
            .map_err(|err| err.into_host_error())?;
        Ok(())
    }

    async fn request_vp(
        &self,
        params: engine_ports::VpParams,
    ) -> Result<engine_ports::VpResult, HostError> {
        let bridge = self.bridge()?;
        let ctx = wmp_core::context::RequestContext::default();
        let session = self.session(&params.flow_id)?;
        let answer = bridge
            .request(
                &ctx,
                &params.flow_id,
                &session,
                "presentation",
                &params,
                crate::host_bridge::ask::PRESENTATION,
            )
            .await
            .map_err(|err| err.into_host_error())?;
        serde_json::from_str(answer.get())
            .map_err(|_| HostError::Cannot("the presentation answer does not parse".to_owned()))
    }

    async fn request_dpop_proof(
        &self,
        params: engine_ports::DpopProofParams,
    ) -> Result<engine_ports::DpopProofResult, HostError> {
        let bridge = self.bridge()?;
        let ctx = wmp_core::context::RequestContext::default();
        let session = self.session(&params.flow_id)?;
        let answer = bridge
            .request(
                &ctx,
                &params.flow_id,
                &session,
                "dpop_proof",
                &params,
                crate::host_bridge::ask::DPOP_PROOF,
            )
            .await
            .map_err(|err| err.into_host_error())?;
        serde_json::from_str(answer.get())
            .map_err(|_| HostError::Cannot("the DPoP answer does not parse".to_owned()))
    }

    async fn request_attestation(
        &self,
        params: engine_ports::AttestationParams,
    ) -> Result<engine_ports::AttestationResult, HostError> {
        let bridge = self.bridge()?;
        let ctx = wmp_core::context::RequestContext::default();
        let session = self.session(&params.flow_id)?;
        let answer = bridge
            .request(
                &ctx,
                &params.flow_id,
                &session,
                "attestation",
                &params,
                crate::host_bridge::ask::ATTESTATION,
            )
            .await
            .map_err(|err| err.into_host_error())?;
        serde_json::from_str(answer.get())
            .map_err(|_| HostError::Cannot("the attestation answer does not parse".to_owned()))
    }

    fn progress(&self, flow_id: &str, step: &str, detail: Option<String>) {
        // Fire and forget: the progress notification rides the peer's
        // transport (the outbox), the client's UI hears the step. The
        // bridge is not needed for it — but the peer is only reachable
        // through it, so an unwired host drops the step. A step that
        // cannot name its session, or a send that fails, is named in
        // the log (issue #237's let _ =): the UI misses the step, never
        // silently.
        let Some(bridge) = self.bridge.get() else {
            return;
        };
        let ctx = wmp_core::context::RequestContext::default();
        let session = match self.session(flow_id) {
            Ok(session) => session,
            Err(err) => {
                eprintln!(
                    "engine-server: the progress step {step} for flow {flow_id} cannot name \
                     its session ({err}); the step was dropped"
                );
                return;
            }
        };
        if let Err(err) = bridge.progress(&ctx, flow_id, &session, step, detail) {
            eprintln!(
                "engine-server: the progress step {step} for flow {flow_id} was not sent \
                 ({err}); the step was dropped"
            );
        }
    }
}

// ─── Pdp: the backend proxy ───────────────────────────────────────────────

/// AuthZEN responses are small policy documents, not arbitrary downloads.
/// Stream them under a hard cap and the client's 30-second total timeout.
const PDP_MAX_RESPONSE_BYTES: usize = 1 << 20;

/// The PDP through the backend's proxy: `/v1/evaluate` and `/v1/resolve`.
/// What the SDK's `BackendProxy` Pdp port talks to when the engine is
/// remote; what the server adapter talks to when the engine is the
/// backend's own engine.
pub struct BackendProxyPdp {
    /// The built client, or `None` when the builder refused (issue
    /// #237's `unwrap_or_default()` family: reqwest's own `Default` is
    /// `Client::new()` — an `expect`. A failed build must not panic the
    /// server; the evaluations and resolves refuse through the empty
    /// client by name, and the engine fails closed).
    client: Option<reqwest::Client>,
    proxy_url: String,
    token: Option<String>,
}

impl BackendProxyPdp {
    /// Builds the PDP client from the config. The `pdp_url` is the
    /// backend's proxy endpoint (the `/v1/evaluate` and `/v1/resolve`
    /// routes); an empty URL means the PDP is not configured and the
    /// engine fails closed. `pdp_token` is the bearer the proxy's
    /// routes validate (an AS-issued token with `tac` covering `r`).
    pub fn new(config: &Config) -> Self {
        let client = reqwest::Client::builder()
            .use_rustls_tls()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(std::time::Duration::from_secs(30))
            .build();
        if let Err(err) = &client {
            // #237's `unwrap_or_default()` family: the default client is
            // reqwest's `Client::new()` — an `expect` — so the failure is
            // named here and the PDP answers through the empty client,
            // never a panic (the engine fails closed on a PDP error).
            eprintln!(
                "engine-server: the PDP client cannot be built ({err}); every evaluation \
                 and resolve refuses — the engine fails closed"
            );
        }
        Self {
            client: client.ok(),
            proxy_url: config.pdp_url.clone(),
            token: if config.pdp_token.is_empty() {
                None
            } else {
                Some(config.pdp_token.clone())
            },
        }
    }

    /// Sets the bearer token the proxy validates.
    pub fn with_token(mut self, token: String) -> Self {
        self.token = Some(token);
        self
    }
}

#[async_trait::async_trait]
impl Pdp for BackendProxyPdp {
    async fn evaluate(&self, request: EvaluationRequest) -> Result<EvaluationResponse, PdpError> {
        // The AuthZEN Trust Registry Profile's request shape (what the
        // backend's proxy route binds and forwards to the PDP): the
        // subject as {type,id}, the resource as {type,id,key} (the
        // key material the engine extracted), the action as {name}
        // (credential-issuer / credential-verifier — one of the
        // proxy's default SPOCP rules' allowed set). The evaluation's
        // context rides as the optional top-level member the profile
        // leaves to the deployment.
        //
        // The subject type mirrors the SDK's own evaluation
        // (siros-sdk-kotlin's evaluateTrust: subject {type "key", id
        // subjectId}): the trust decision is about the KEY HOLDER the
        // subject names, so the routed policy (go-wallet-backend's
        // DefaultWalletRules Rule 1: subject type must be "key")
        // matches whatever scheme the id carries — url or did: — under
        // the one type the rule allows.
        let body = serde_json::json!({
            "subject": {
                "type": "key",
                "id": request.subject,
            },
            "resource": {
                // The key material's form: the JWK the DID resolution
                // matched or the metadata's inline jwks, the x5c chain
                // the JAR header carried, the x509_san_dns client_id's
                // own chain — the proxy's allowed resource types.
                "type": key_material_type(&request.key_material),
                "id": request.subject,
                "key": key_material_value(&request.key_material),
            },
            "action": {
                "name": request.resource_type.as_deref().unwrap_or("credential-issuer"),
            },
            "context": request.context,
        });
        let url = format!("{}/v1/evaluate", self.proxy_url);
        // The client that never built refuses by name (issue #237): the
        // engine fails closed on the error.
        let Some(client) = self.client.as_ref() else {
            return Err(PdpError::Error(
                "the PDP client is not built (the startup log names the failure)".to_owned(),
            ));
        };
        let mut builder = client.post(&url).json(&body);
        if let Some(token) = &self.token {
            builder = builder.bearer_auth(token);
        }
        let response = builder.send().await.map_err(|_| PdpError::Unreachable)?;
        if !response.status().is_success() {
            return Err(PdpError::Error(format!(
                "evaluate answered {}",
                response.status()
            )));
        }
        // The AuthZEN response: {decision, context} — the engine's
        // EvaluationResponse {trusted, decision, context}.
        let body = read_body_bounded(response, PDP_MAX_RESPONSE_BYTES)
            .await
            .map_err(|err| PdpError::Error(err.to_string()))?;
        let answer: serde_json::Value =
            serde_json::from_slice(&body).map_err(|err| PdpError::Error(err.to_string()))?;
        Ok(EvaluationResponse {
            trusted: answer
                .get("decision")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or_default(),
            decision: answer
                .pointer("/context/reason/0/message")
                .or_else(|| answer.pointer("/context/reason/message"))
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned),
            // The PDP's context, verbatim — display_name (the registry's own
            // name for the subject) rides it to the verifier info.
            context: answer.get("context").cloned(),
        })
    }

    async fn resolve(&self, request: ResolveRequest) -> Result<ResolveResponse, PdpError> {
        // The backend's resolve route binds subject_id/subject_type/
        // resource_type (+ credential_types) and returns the resolved
        // metadata under context.trust_metadata.
        let url = format!("{}/v1/resolve", self.proxy_url);
        // The client that never built refuses by name (issue #237): the
        // engine fails closed on the error.
        let Some(client) = self.client.as_ref() else {
            return Err(PdpError::Error(
                "the PDP client is not built (the startup log names the failure)".to_owned(),
            ));
        };
        // The wire shape the wallet FRONTEND's AuthZENClient sends
        // (wallet-common): subject_id + subject_type, and the
        // resource_type ONLY when the caller named one - the proxy
        // defaults an absent one to "resolution" for key subjects.
        let mut body = serde_json::Map::new();
        body.insert("subject_id".to_owned(), serde_json::json!(request.uri));
        body.insert(
            "subject_type".to_owned(),
            serde_json::json!(if request.uri.starts_with("did:") {
                "key"
            } else {
                "url"
            }),
        );
        if !request.resource_type.is_empty() {
            body.insert(
                "resource_type".to_owned(),
                serde_json::json!(request.resource_type),
            );
        }
        let mut builder = client.post(&url).json(&serde_json::Value::Object(body));
        if let Some(token) = &self.token {
            builder = builder.bearer_auth(token);
        }
        let response = builder.send().await.map_err(|_| PdpError::Unreachable)?;
        if !response.status().is_success() {
            return Err(PdpError::Error(format!(
                "resolve answered {}",
                response.status()
            )));
        }
        let body = read_body_bounded(response, PDP_MAX_RESPONSE_BYTES)
            .await
            .map_err(|err| PdpError::Error(err.to_string()))?;
        let answer: serde_json::Value =
            serde_json::from_slice(&body).map_err(|err| PdpError::Error(err.to_string()))?;
        Ok(ResolveResponse {
            // The resolved document rides context.trust_metadata (the
            // backend's composite resolve response); a plain PDP's own
            // metadata member is read too.
            metadata: answer
                .pointer("/context/trust_metadata")
                .or_else(|| answer.get("metadata"))
                .cloned()
                .map(|metadata| {
                    // A `Value` serialises infallibly, so this branch is
                    // unreachable — but the impossible failure is named
                    // (issue #237's `.ok()` family), never a silent
                    // empty member the caller reads as "no metadata".
                    serde_json::to_vec(&metadata).unwrap_or_else(|err| {
                        eprintln!(
                            "engine-server: the resolved trust metadata does not \
                             serialise ({err}); the resolve answers without it"
                        );
                        Vec::new()
                    })
                })
                .unwrap_or_default(),
            trust_info: None,
        })
    }
}

/// The resource type the backend's proxy accepts for the key material:
/// `jwk` for a JWK (the DID-resolved or metadata-inline key), `x5c` for a
/// JWS/JWT's embedded chain, `kid` when the engine carried no material
/// (the resolver's question, not an answer) — the proxy's allowed set.
fn key_material_type(key_material: &[u8]) -> &'static str {
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(key_material) else {
        return "x5c";
    };
    if value.is_object() {
        // A JWK (the DID document's publicKeyJwk, the metadata's inline
        // key): the object itself.
        return "jwk";
    }
    if value.is_string() && value.as_str().unwrap_or_default().starts_with("did:") {
        return "kid";
    }
    "x5c"
}

/// The resource key the proxy forwards — the AuthZEN Trust Registry Profile's
/// shape: an ARRAY (go-trust's golden testdata: `key: [ {...the JWK...} ]`,
/// `key: ["<x5c cert>", ...]`; the backend proxy binds `[]interface{}` and a
/// bare object fails it with a 400, found driving a JWK-keyed issuer through
/// the same route the app-side adapter hit on-device). Empty/unparseable
/// material stays null — go-trust treats a null key as a resolution-only
/// request (the registry question), which is the adapter's own answer for
/// material it could not extract.
fn key_material_value(key_material: &[u8]) -> serde_json::Value {
    match serde_json::from_slice::<serde_json::Value>(key_material) {
        Ok(serde_json::Value::Array(items)) => serde_json::Value::Array(items),
        Ok(value @ (serde_json::Value::Object(_) | serde_json::Value::String(_))) => {
            serde_json::Value::Array(vec![value])
        }
        Ok(_) => serde_json::Value::Null,
        Err(_) => serde_json::Value::Null,
    }
}

// ─── KeyValue: in-memory ──────────────────────────────────────────────────

/// The in-memory KV store: the default; the shared store arrives with the
/// backend adapter.
#[derive(Default)]
pub struct InMemoryKv {
    entries: parking_lot::RwLock<
        rustc_hash::FxHashMap<String, (KeyValueEntry, Option<std::time::Instant>)>,
    >,
}

#[async_trait::async_trait]
impl KeyValue for InMemoryKv {
    async fn get(&self, key: &str) -> Option<KeyValueEntry> {
        let entries = self.entries.read();
        let (entry, expires) = entries.get(key)?;
        if let Some(expires) = expires {
            if std::time::Instant::now() > *expires {
                return None;
            }
        }
        Some(entry.clone())
    }

    async fn put(&self, key: &str, entry: KeyValueEntry) {
        let expires = entry
            .ttl_secs
            .map(|ttl| std::time::Instant::now() + std::time::Duration::from_secs(ttl));
        self.entries
            .write()
            .insert(key.to_owned(), (entry, expires));
    }

    async fn delete(&self, key: &str) {
        self.entries.write().remove(key);
    }
}

// ─── Telemetry: no-op ─────────────────────────────────────────────────────

/// The no-op telemetry: the server adapter's logging arrives with the
/// observability wiring.
pub struct NoopTelemetry;

impl Telemetry for NoopTelemetry {
    fn event(&self, _event: TelemetryEvent) {}
}

// ─── Tests: the AuthZEN key shapes ────────────────────────────────────────

#[cfg(test)]
mod key_shape_tests {
    use super::key_material_type;
    use super::key_material_value;
    use serde_json::json;

    /// The profile's array contract (go-trust's golden testdata), found
    /// driving a JWK-keyed issuer through the backend proxy: the bare
    /// object failed the `[]interface{}` bind with a 400 and every
    /// evaluate fail-closed untrusted.
    #[test]
    fn a_jwk_rides_one_element_wrapped() {
        let jwk = json!({"kty": "EC", "crv": "P-256", "x": "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU"});
        assert_eq!(
            key_material_value(jwk.to_string().as_bytes()),
            json!([{"kty": "EC", "crv": "P-256", "x": "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU"}]),
        );
        assert_eq!(key_material_type(jwk.to_string().as_bytes()), "jwk");
    }

    #[test]
    fn an_x5c_chain_rides_as_the_array_it_is() {
        let chain = json!(["MIIBxxx", "MIIByyy"]);
        assert_eq!(
            key_material_value(chain.to_string().as_bytes()),
            json!(["MIIBxxx", "MIIByyy"]),
        );
        assert_eq!(key_material_type(chain.to_string().as_bytes()), "x5c");
    }

    #[test]
    fn a_did_kid_rides_one_element_wrapped() {
        // The engine hands a kid's material as a JSON string (quoted); an
        // unquoted raw string is unparseable and rides null.
        assert_eq!(
            key_material_value(br#""did:example:123""#),
            json!(["did:example:123"]),
        );
        assert_eq!(key_material_value(b"did:example:123"), json!(null));
    }

    /// Empty/unparseable material is null — go-trust's resolution-only
    /// request (the registry question), the shape an mdoc issuer with no
    /// inline JWKs needs.
    #[test]
    fn empty_or_unparseable_material_is_null() {
        assert_eq!(key_material_value(b""), json!(null));
        assert_eq!(key_material_value(b"not json at all"), json!(null));
        assert_eq!(key_material_value(br#"34"#), json!(null));
    }
}
