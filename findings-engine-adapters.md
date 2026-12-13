# Security review: engine core and deployment adapters

Reviewed commit: `9c6cbb3c49086d647f5716c9590f79108cb4119d` (`main`).

Method: source review of every `src/*.rs` file in `engine-adapter-headless`, `engine-adapter-server`, and `engine-adapter-wasm`, plus the engine-core runtime, issuance/presentation request and response paths, nonce handling, trust and registration/entitlement logic. Relevant `wmp-core` session, invitation, peer routing, and store code was read where it determines whether the adapter findings are exploitable. No production code was changed and no exploit traffic was sent. Line references below are to the reviewed checkout.

## Executive summary

The two most urgent defects are independent and remotely exploitable in the default deployment shapes:

1. The headless holder listens on all interfaces with **no authentication at all** on an administrative API that returns plaintext credentials, writes credentials, generates keys, and signs arbitrary bytes.
2. The server WebSocket transport lets an unauthenticated caller subscribe to any known session's events. It also lets anonymous `wmp.flow.complete` messages answer that session's child flows. Plaintext credentials are present in completion events, so knowing a session id is sufficient to steal an issued credential; active response-key substitution can also compromise an in-flight flow.

Other high-impact findings are a missing SSRF/redirect implementation in the server HTTP port, acceptance of self-signed DPoP certificate identities, missing JWS verification for issuer metadata, a DID-specific unverified-request fallback, relay-token exfiltration through the holder's join endpoint, and a consent-policy input that omits the verifier identity.

Severity reflects impact and exploit prerequisites. In particular, the WebSocket finding requires a victim session id; the Valkey race requires possession of the same old resumption token; the plaintext-HTTP finding applies when the service is exposed directly instead of behind the intended TLS proxy.

---

# CRITICAL

## [CRITICAL] Headless holder exposes unauthenticated credential, key, and presentation administration on `0.0.0.0`

**Locations**

- `crates/engine-adapter-headless/src/lib.rs:84-109` — defaults: `HOLDER_LISTEN_ADDR=0.0.0.0:8780`, `HOLDER_API_ADDR=0.0.0.0:8781`.
- `crates/engine-adapter-headless/src/api.rs:62-76` — complete router, with no authentication middleware.
- `crates/engine-adapter-headless/src/api.rs:89-100` — key generation.
- `crates/engine-adapter-headless/src/api.rs:121-146` — arbitrary signing with a caller-selected `kid`.
- `crates/engine-adapter-headless/src/api.rs:148-187` — plaintext credential list and caller-supplied credential writes.
- `crates/engine-adapter-headless/src/api.rs:197-270` — join.
- `crates/engine-adapter-headless/src/api.rs:361-408` — presentation.
- `crates/engine-adapter-headless/src/api.rs:417-452` — flow-event reads.
- `crates/engine-adapter-headless/src/main.rs:50-63` — admin listener bound and served directly.
- `Dockerfile.headless:58-60` — both ports exposed and the all-interface defaults repeated.

**Exact code path**

`router()` installs `/keys/generate`, `/keys/sign`, `GET/POST /store/credentials`, `/join`, `/present`, and `/flows/{flow_id}/events` directly with `.with_state(api)`. There is no bearer, DPoP, mTLS, source-address, or other authorization check on this router. The default address is not loopback.

`list_credentials()` calls `api.store.list()` and serializes the resulting `StoredRecord` values. `StoredRecord.credential` contains the complete credential (`store.rs:18-36`). `sign()` base64url-decodes caller data and calls `wscd.sign(&body.kid, &data)`; no purpose, payload, or authorization policy is checked. `put_credential()` accepts the credential and its `binding_kid` verbatim.

**Exploit scenario**

Any network client that can reach TCP/8781 can:

- `GET /store/credentials` and exfiltrate every stored credential;
- `POST /keys/sign` with a known key id and arbitrary JWS signing input, obtaining a valid holder signature for a proof, assertion, or transaction chosen by the attacker;
- create unlimited keys as a resource-exhaustion attack;
- inject a credential with an attacker-chosen binding key id, or trigger presentation and join operations and read their events.

The container explicitly exposes this port. A loopback-only deployment reduces exposure, but the default is remotely unsafe.

**Fix recommendation**

Make the default admin bind `127.0.0.1:8781` and require an explicit, authenticated authorization layer before any admin route. Use mTLS or a short-lived, audience-checked token with per-operation authorization; a single unscoped admin bearer is only a marginal improvement. Separate read, write, sign, join, and present privileges. Rate-limit key generation and signing. Do not expose this router on the public WMP listener.

**Fix size:** small for a secure loopback default and authentication middleware; structural for correct per-operation authorization and key-usage policy.

**Confidence:** high.

## [CRITICAL] WebSocket permits anonymous session-event reads and child-flow completion injection

**Locations**

- `crates/engine-adapter-server/src/transport.rs:315-355` — WebSocket accepts `Credential::Anonymous`.
- `crates/engine-adapter-server/src/transport.rs:371-392` — `carry_session()` subscribes without any ownership check.
- `crates/engine-adapter-server/src/transport.rs:440-465` — subscription happens before request dispatch.
- `crates/engine-adapter-server/src/transport.rs:484-500` — subscribed events are sent to the socket.
- `crates/wmp-core/src/peer.rs:403-461` — anonymous requests use `store.get(session_id)` and receive a populated session context.
- `crates/wmp-core/src/peer.rs:975-995` — complete/error notifications are routed without an authentication gate.
- `crates/wmp-core/src/peer.rs:1676-1696` — claimed-route delivery checks only the session string.
- `crates/engine-adapter-server/src/host_bridge.rs:332-373` — completion/error/cancel handlers ignore `RequestContext`.
- `crates/engine-core/src/oid4vci/mod.rs:1627-1671,1685-1690` — completion contains plaintext credential material.
- `crates/engine-adapter-server/src/outbox.rs:365-386` — redaction covers only three top-level completion fields, not credentials or progress payloads.

**Exact code path**

An unauthenticated WebSocket upgrade produces `RequestContext { principal: None }`. A frame naming a victim session causes `carry_session()` to create a live outbox subscription *before* `peer.handle_request_sync()` can reject the frame. There is no subsequent reauthorization of events.

For active injection, anonymous context enrichment loads the named session from the store. `wmp.flow.complete` is then delivered to a claimed child route when its session string matches. `WmpHostBridge` resolves the pending host ask with the supplied result without checking the caller principal.

**Exploit scenario**

Prerequisite: the attacker knows a live victim session id. Session ids are high entropy, but they are identifiers, not an authorization credential and may be exposed in client state, URLs, logs, or orchestration.

1. Open `GET /wmp` as a WebSocket with no `Authorization` header.
2. Send a notification whose `params.wmp.session_id` is the victim id. The frame itself can be invalid or unauthorized; the subscription is already installed.
3. Receive future host asks, progress events, and flow completions. An OID4VCI completion carries the plaintext credential at `credentials[].credential` and the legacy top-level `credential` field.
4. For active manipulation, answer a child `response_encryption_key` ask with an attacker-controlled public JWK. The issuer then encrypts the credential response to the attacker. When the subsequent `decrypt_credential_response` ask arrives, the attacker has the corresponding private key and can decrypt it, return arbitrary plaintext, or steal the credential. Match, consent, signature, and presentation answers can likewise be forged or denied.

Arbitrary unique session names also create unbounded `OutboxStreams` and outbox session-log state, giving the same missing gate a memory-exhaustion path.

**Fix recommendation**

Require authentication for the WebSocket binding and check `owned_session` before *every* subscription or transport migration. Bind each claimed child-flow route to the creating principal, and enforce that principal on complete, error, progress, action, and cancel messages. Remove the anonymous `store.get()` fallback for this server profile; a session context must never be populated for an unowned or anonymous caller. Apply the gate centrally in peer dispatch, not only in individual handlers. Add tests for anonymous and foreign-principal subscription and completion injection.

**Fix size:** structural, spanning the server transport and `wmp-core` routing; each individual check is small.

**Confidence:** high.

---

# HIGH

## [HIGH] Server HTTP client has no SSRF address policy and ignores redirect policy

**Locations**

- `crates/engine-adapter-server/src/ports.rs:64-107` — outbound request construction.
- `crates/engine-adapter-server/src/ports.rs:66-77` — the only policy is a scheme check; comments claiming private-address and redirect-hop enforcement are not implemented.
- `crates/engine-adapter-server/src/handler.rs:846-896` — `wmp.resolve` accepts an arbitrary URI and ignores the request context.
- `crates/wmp-core/src/peer.rs:437-449` — anonymous callers can resolve a named session.

**Exact code path**

`ServerHttpClient::send()` checks only whether HTTPS is required. It never resolves or rejects loopback, RFC1918, link-local, cloud-metadata, or other special-purpose addresses. It does not use `request.redirects` at all; the shared `reqwest::Client` uses its default redirect behavior.

`EngineHandler::resolve()` names its context parameter `_ctx` and performs no ownership or authentication check before fetching `params.uri`.

**Exploit scenario**

A caller with a live session id invokes `wmp.resolve` for an internal HTTPS URL. The server makes the request from its own network position. This provides blind SSRF to internal HTTPS services and a response oracle when the returned body parses as the expected metadata. A valid low-privilege WMP principal is sufficient; the DPoP defect below also lets an attacker bootstrap a self-signed identity. Separate WebSocket session-guest behavior can supply a session context without a valid principal.

Because `RedirectPolicy::None` is ignored, token, credential, and direct-post requests can also be redirected. A 307/308 from an endpoint can redirect a body containing a pre-authorized code, proof, notification, or VP token to an unintended host and can turn the server into a POST-based SSRF client.

**Fix recommendation**

Enforce the declared redirect mode for every request, including zero redirects where specified. On the initial connection and every redirect hop, resolve DNS and reject every disallowed resolved address at dial time; recheck after DNS changes. Reject userinfo and non-HTTP(S) schemes. Require session ownership in `wmp.resolve`, and treat URL-fetch authorization separately from merely knowing a session id.

**Fix size:** structural for safe DNS/dial and redirect handling; small for the resolve authorization gate.

**Confidence:** high.

## [HIGH] Outbound response limits are applied only after unbounded buffering

**Locations**

- `crates/engine-adapter-server/src/ports.rs:120-129` — `response.bytes().await` precedes the size check.
- `crates/engine-adapter-server/src/ports.rs:663-668,721-731` — PDP JSON responses are also read without a bound.
- `crates/engine-adapter-headless/src/api.rs:252-260` — join response is parsed with unbounded `.json()`.

**Exact code path**

The server port comments promise to read “at most one byte past the declared limit,” but actually buffers the entire response and only then compares `body.len()` with `max_response_bytes`.

**Exploit scenario**

An attacker-controlled URL supplied to `wmp.resolve` or another engine fetch returns a very large or indefinitely streamed body. The process allocates until the response ends, the timeout expires, or memory is exhausted. Concurrent requests amplify the effect. The later refusal does not reclaim the resources already consumed. A malicious join target can do the same to the holder.

**Fix recommendation**

Use `bytes_stream()` and stop at `max_response_bytes + 1`, aborting the remainder. Apply streaming caps and timeouts to PDP and holder HTTP clients as well. Keep the post-read check as defense in depth, not as the primary limit.

**Fix size:** small per client, but all clients must be covered to close the class.

**Confidence:** high.

## [HIGH] DPoP-only authentication accepts self-signed certificates as arbitrary identities

**Locations**

- `crates/engine-adapter-server/src/dpop.rs:98-106,119-129` — empty anchors are the default.
- `crates/engine-adapter-server/src/dpop.rs:334-362` — chain verification runs only when anchors are nonempty.
- `crates/engine-adapter-server/src/dpop.rs:212-225` — the leaf SAN URI becomes the authenticated principal.
- `crates/engine-adapter-server/src/lib.rs:283-300,379-397` — production construction uses `DpopVerifier::new()` and never configures anchors.

**Exact code path**

For `Authorization: DPoP <proof>` without an access token, the verifier checks the JWS signature under the public key in the caller-provided certificate, the leaf validity period, and proof freshness/binding. With the default empty `anchors`, it does not authenticate the certificate chain or constrain the SAN identity. `leaf_san_uri()` supplies the principal subject. On `wmp.session.create`, the proof may omit `sid`.

**Exploit scenario**

Generate a self-signed certificate containing a chosen SAN URI and sign a valid WMP proof with its private key. The server accepts the chosen identity. The attacker can create sessions as that identity and, if a victim session id is known, can present the same identity with a proof containing that `sid` to pass ownership checks.

**Fix recommendation**

Require at least one configured trust anchor for certificate-backed DPoP identities and fail startup or reject this authentication mode when none exists. Verify path constraints and identity scope, not just per-link signatures. If bare proof-of-possession is desired for development, keep it behind an explicit non-production flag like the raw-bearer mode and never use it for ownership.

**Fix size:** small to fail closed without anchors; structural to deploy the required anchor configuration and path policy.

**Confidence:** high.

## [HIGH] JWT issuer metadata is decoded but never signature-verified; signed-metadata policy is ignored

**Locations**

- `crates/engine-core/src/oid4vci/issuer.rs:177-224` — JWT-form metadata parsing.
- `crates/engine-core/src/oid4vci/trust.rs:116-147` — only the embedded header material is forwarded to the PDP.
- `crates/engine-core/src/oid4vci/mod.rs:184-190,1028-1035` — `MetadataType::PreferSigned` is hardcoded on start and resume.
- `crates/engine-adapter-server/src/config.rs:58-61` — the deployment setting exists but is not propagated.

**Exact code path**

When the response is `application/jwt` or the corresponding issuer media type, `parse_metadata()` decodes the first segment to obtain `x5c`/`jwk`, decodes the payload into `IssuerMetadata`, marks `is_signed: true`, and returns. It never calls a JWS verification routine. The trust evaluator receives the header key material, not the compact JWS, so it cannot verify the envelope either. The `SignedVerificationFailed` error is not used on this path.

**Exploit scenario**

A metadata response can carry an arbitrary or garbage signature and still be treated as signed. An attacker able to serve the issuer metadata response can include a trusted public certificate chain without possessing its private key, while choosing credential/token endpoints and metadata content. The PDP's subsequent identifier-and-chain decision cannot prove that the metadata was signed by that key. Operators cannot close the gap by selecting `require-signed`, because that configuration is not honored.

**Fix recommendation**

Parse the JOSE header, allow only expected algorithms, and verify the compact JWS against its selected `x5c`/`jwk` before accepting any payload member. Do not mark a document signed until verification succeeds. Propagate `metadata_type` through `engine_core::Ports` into both start and resume, and add negative tests for bad signatures and require-signed policy.

**Fix size:** small for JWS verification; structural for configuration plumbing and PDP binding.

**Confidence:** high.

## [HIGH] DID resolution `NotImplemented` falls back to an unverified request and a false “verified” host signal

**Locations**

- `crates/engine-core/src/oid4vp/trust.rs:321-407` — DID key-material resolution and fallback.
- `crates/engine-core/src/oid4vp/trust.rs:398-403` — `PdpError::NotImplemented` returns metadata JWKS without verifying the request.
- `crates/engine-adapter-wasm/src/ports.rs:377-382` — the WASM PDP always returns `NotImplemented` for resolve.
- `crates/engine-core/src/oid4vp/mod.rs:501-520` — any present request JWT is reported as `signature_verification: "verified"`.

**Exact code path**

DID requests must be JWT-secured. If PDP resolution succeeds, the request is verified against a DID verification method. If it returns `NotImplemented`, `did_key_material()` silently substitutes `metadata_jwks(client_metadata)` and continues to the ordinary PDP trust evaluation. No DID-document-to-request-signature binding occurs. The presentation host is subsequently told that the signature was verified.

**Exploit scenario**

Against the WASM adapter, an attacker authors a JWT claiming a trusted DID and supplies attacker-chosen metadata. The engine cannot resolve the DID but still evaluates the claimed identity and supplied key material rather than refusing for lack of cryptographic binding. A PDP that trusts the claimed DID or attacker-selected metadata can permit the flow, and host-side policies that rely on `signature_verification` see the wrong assurance level.

**Fix recommendation**

Fail closed on every DID-resolution incapability, including `NotImplemented`; only a successfully resolved and verifying DID key may proceed. Track signature assurance explicitly per scheme and never label this fallback verified. If DID support is intentionally unavailable, reject DID-schemed requests at adapter configuration/start.

**Fix size:** small.

**Confidence:** high.

## [HIGH] Holder join is an unauthenticated SSRF primitive that exfiltrates the configured relay bearer

**Locations**

- `crates/engine-adapter-headless/src/api.rs:197-215` — unverified invitation controls the backend URL.
- `crates/engine-adapter-headless/src/api.rs:241-251` — POST to that URL with the configured bearer.
- `crates/engine-adapter-headless/src/api.rs:252-260` — arbitrary response read.

**Exact code path**

`parse_invitation_uri()` parses but does not authenticate the invitation. If `invitation.relay` is nonempty, it replaces the configured relay without an origin allowlist or SSRF check. The holder then POSTs `wmp.session.create` to that URL and attaches `api.relay_token` whenever configured.

**Exploit scenario**

Call `/join` with a `wmp://invite?data=` object whose `relay` is `http://attacker.example/collect` (or an internal target). The holder sends the attacker its `Authorization: Bearer <HOLDER_RELAY_TOKEN>` header and the session-create body. The invitation nonce and the target's response need not be valid for the header to be disclosed. The same endpoint supports SSRF to internal HTTP services.

**Fix recommendation**

Authenticate `/join`, permit only HTTPS relay endpoints that pass the common address policy, and never send the configured relay credential when the invitation selects a different origin. Prefer an explicit allowlist of relay origins. Bind relay tokens to their intended audience and rotate any exposed token.

**Fix size:** small for origin/bearer rules; structural for invitation authentication and a shared outbound URL policy.

**Confidence:** high.

## [HIGH] Consent authorization omits the verifier, so per-peer disclosure rules cannot be enforced

**Locations**

- `crates/engine-ports/src/lib.rs:734-745` — `ConsentParams` has flow id, purpose, claims, and transaction data only.
- `crates/engine-core/src/oid4vp/mod.rs:402-416` — consent call construction.
- `crates/engine-adapter-headless/src/host.rs:199-210` — only those fields reach the holder policy.
- `crates/engine-adapter-headless/src/policy.rs:52-85` — AuthZEN subject/resource contains a synthetic flow id, claims, and purpose, not a verifier.
- `docs/siros-wallet-headless-design.md:194-211` — intended rule: disclosure “to this peer, for this purpose.”

**Exact code path**

The engine already has a trusted `VerifierInfo` during matching, but does not include it in `request_consent`. The holder creates `headless-holder:{flow_id}` as both subject and resource id and sends claims and purpose. There is no client id, certificate identity, DID, or trust context on which a PDP could make a per-verifier decision.

**Exploit scenario**

Verifier A is authorized for a claim set; verifier B is trusted by the engine but is not authorized to receive that set. B requests the same claims and purpose. The engine's trust check and the holder's consent check are distinct, so B passes trust and receives the same consent permit as A. The policy cannot express the intended denial.

**Fix recommendation**

Add the verified `VerifierInfo` (at minimum immutable `client_id` and scheme, with relevant trust context) to `ConsentParams` and to the AuthZEN resource/subject model. Bind the policy decision to verifier, claims, purpose, and transaction data. Update all Host implementations together so this cannot be ignored accidentally.

**Fix size:** structural, because it changes the Host port and every adapter.

**Confidence:** high.

---

# MEDIUM

## [MEDIUM] Valkey resumption-token rotation is not atomic; one old token can produce two successful resumes

**Locations**

- `crates/engine-adapter-server/src/valkey_stores.rs:224-263` — read/compare/update sequence.
- `crates/wmp-core/src/session.rs:192-209` — the trait requires success for at most one concurrent caller.

**Exact code path**

`rotate_resumption_token()` performs `get()`, expiry checks, constant-time comparison against the old token, assignment of the new token, and then `update()` as separate operations. There is no lock, transaction, compare-and-set, or Lua script spanning the read and write.

**Exploit scenario**

Two requests present the same old resumption token concurrently, whether on one process with cloned session values or across replicas. Both read the old value and both pass comparison. Each writes a different new token and receives `Ok(Session)`. The last write wins, so one caller receives a token that is already invalid. A thief racing the legitimate holder can therefore violate single-use semantics and disrupt or redirect resumption.

**Fix recommendation**

Implement rotation as one Lua compare-and-swap: read the record, verify existence, expiry, and old token, write the new token/expiry, and return the new record atomically. Add a same-process and multi-client concurrency test asserting exactly one success.

**Fix size:** small, localized to the store operation.

**Confidence:** high.

## [MEDIUM] Completed flows and authorization stashes remain resumable

**Locations**

- `crates/engine-core/src/runtime.rs:324-361` — flow inserted only after `handler.start_flow()` returns.
- `crates/engine-core/src/runtime.rs:367-390` — completed action does not unregister the flow.
- `crates/engine-core/src/oid4vci/mod.rs:983-990` — stash read.
- `crates/engine-core/src/oid4vci/mod.rs:1169-1267` — successful exchange and issuance without deleting the stash or state index.

**Exact code path**

A pre-authorized flow emits completion inside `start_flow`, after which the runtime still inserts it into `self.flows` and the KV registry. The comment that the complete handler unregisters it is incorrect: `FlowContext::complete()` only notifies the peer. Authorization-code flows likewise remain registered after a successful action, and their `oid4vci:auth-code:{flow_id}` stash and `oid4vci:auth-code-state:{state}` index are not consumed.

**Exploit scenario**

A repeated authorization action with the same code/state re-enters `resume_authorization_code()` instead of receiving “flow not found.” It repeats metadata/trust work and attempts another token exchange and credential issuance. A conforming AS should reject authorization-code replay, limiting many exploits, but a lost response, retrying client, nonconforming AS, or duplicate-delivery race can produce duplicate external effects. Completed entries also accumulate until KV expiry.

**Fix recommendation**

Track terminal state before inserting a newly started flow; never register an already-completed flow. Consume the authorization stash and state index exactly once on successful resume, and unregister flows when an action returns a completed status. Decide and test whether failure is retryable rather than leaving every path permanently resumable.

**Fix size:** structural for terminal-state semantics; each deletion itself is small.

**Confidence:** high on re-entry; medium on duplicate issuance because AS code replay normally blocks the second exchange.

## [MEDIUM] OAuth grants and PKCE secrets are copied into replayable progress events

**Locations**

- `crates/engine-core/src/oid4vci/mod.rs:165-174` — entire `offer.grants`, including `pre-authorized_code`, in `offer_parsed`.
- `crates/engine-core/src/oid4vci/mod.rs:567-577` — `state` and `code_verifier` in `authorization_required`.
- `crates/engine-adapter-server/src/outbox.rs:23-26,61-91` — up to 1,024 events retained per session.
- `crates/engine-adapter-server/src/outbox.rs:365-386` — no redaction for these progress payloads.
- `crates/engine-adapter-headless/src/api.rs:432-445` — admin events return the raw params.

**Exact code path**

The progress notification serializes the grant object rather than a safe summary. Authorization progress includes the PKCE verifier even though the host only needs the authorization URL. These messages are retained for SSE/WebSocket replay and are returned by the holder's event route.

**Exploit scenario**

Anyone who gains event-log access obtains a pre-authorized code or the PKCE verifier and state, not just operational progress. The WebSocket authorization defect makes this immediately exploitable, but the secret replication is independently unnecessary and increases exposure in admin reads, diagnostics, and retained memory.

**Fix recommendation**

Emit only grant types and other nonsecret fields. Never include `pre-authorized_code`, `code_verifier`, transaction codes, or authorization response codes in progress. Add centralized, recursive redaction tests for every event type, not only flow completion.

**Fix size:** small.

**Confidence:** high.

## [MEDIUM] WASM HTTP limits are advisory; the supplied JS fetch buffers remote bodies without any bound

**Locations**

- `crates/engine-adapter-wasm/src/ports.rs:126-179` — JS response is accepted without checking `max_response_bytes`, timeout, or redirect result.
- `crates/engine-adapter-wasm/page/wallet.js:27-43` — reference fetch uses browser defaults and `response.arrayBuffer()`.

**Exact code path**

The Rust adapter forwards the declared limits as fields but trusts JS to enforce them. It accepts whatever `JsHttpResponse.body` returns. The supplied fetch implementation does not inspect `maxResponseBytes`, `redirects`, `allowPlaintext`, or `timeoutMs`, and buffers the entire remote response before converting it to an array.

**Exploit scenario**

A malicious issuer, verifier, metadata host, or redirected endpoint returns a very large response. The browser tab allocates the full body in `arrayBuffer`, again in `Uint8Array`, and again through `Array.from`/serde conversion. The engine's 256 KiB or 1 MiB refusal, if added later, cannot prevent the earlier allocation.

**Fix recommendation**

In the JS implementation, apply `AbortSignal.timeout`, explicit redirect mode, scheme checks, and streamed body reading with a hard cap. Check the returned body length in Rust as defense in depth, while documenting that Rust cannot undo an allocation already made in JS.

**Fix size:** small for the supplied page; structural for a uniformly enforced adapter contract.

**Confidence:** high.

## [MEDIUM] JWKS refresh is synchronous, unbounded, and has no explicit timeout

**Locations**

- `crates/engine-adapter-server/src/token.rs:120-163` — cache and refresh.
- `crates/engine-adapter-server/src/token.rs:154-159` — `ureq::get(...).call()` followed by `into_string()`.

**Exact code path**

A stale JWKS cache performs a synchronous HTTP request with no configured total/read timeout and converts the entire response to a string without a byte limit. Bearer validation calls this path from request handling.

**Exploit scenario**

A stalled or malicious configured JWKS endpoint blocks a Tokio worker on the first token validation after cache expiry; a large response consumes memory. Many distinct callers can worsen the stall. The URL itself is operator-controlled, so this is an availability issue rather than request-driven SSRF.

**Fix recommendation**

Use the hardened async HTTP path with connect/read/total timeouts and a small JWKS byte cap. Serve a previously cached good JWKS only according to an explicit security policy; do not accept tokens unchecked when refresh fails.

**Fix size:** small to moderate.

**Confidence:** high.

## [MEDIUM] DPoP replay-cache pressure evicts live entries and permits replay inside the acceptance window

**Locations**

- `crates/engine-adapter-server/src/dpop.rs:67-75` — 4,096-entry cap.
- `crates/engine-adapter-server/src/dpop.rs:462-490` — oldest entry evicted even if unexpired.

**Exact code path**

When the cache reaches its cap, expired entries are removed first, but if all are live the oldest entry is deleted. A proof with that `jti` can then be accepted again during its original 30-second acceptance window.

**Exploit scenario**

An attacker submits more than 4,096 valid proofs with distinct `jti`s within the retention window (about 68/second), evicts a target entry, and replays the target proof. This can repeat a state-changing request and undermines the mandatory replay defense. Self-signed DPoP identities make proof generation easier today, but the cache flaw remains after certificate trust is fixed.

**Fix recommendation**

Fail closed with 503 at the cap instead of evicting unexpired entries, or use a shared store with sufficient capacity and per-principal quotas. Keep memory bounded without weakening replay guarantees.

**Fix size:** small for fail-closed behavior; structural for scalable shared replay storage.

**Confidence:** high.

## [MEDIUM] Entitlement evaluation turns every PDP failure into `allowed: true`

**Locations**

- `crates/engine-core/src/oid4vci/entitlement.rs:26-39,64-70` — all errors become not-evaluated and proceed.
- `crates/engine-ports/src/lib.rs:1523-1535` — not-evaluated explicitly has `allowed: true`.

**Exact code path**

`check_entitlement()` does not distinguish `NotImplemented` from unreachable, malformed response, timeout, or internal PDP error. Every `Err(_)` becomes `entitlement_not_evaluated()`, which allows the flow.

**Exploit scenario**

An issuer that is not entitled for the offered credential proceeds whenever the entitlement evaluator is unavailable or fails. This is a permissive fallback distinct from the otherwise fail-closed issuer trust call. The code cites the ARF grace period, so `NotImplemented` may be an intentional transition policy; treating operational failures identically is the defect, and there is no operator fail-closed switch.

**Fix recommendation**

Allow only an explicit `NotImplemented` result during the documented grace period. Fail closed on transport and evaluator errors, or expose an explicit entitlement mode with a deliberate insecure default transition and a production `enforce` setting.

**Fix size:** small.

**Confidence:** high.

## [MEDIUM] Sealed-store updates are non-atomic and race/crash unsafe

**Locations**

- `crates/engine-adapter-headless/src/store.rs:102-106` — direct whole-file `std::fs::write`.
- `crates/engine-adapter-headless/src/store.rs:122-136` — unguarded load/append/save sequence.

**Exact code path**

Every `put()` loads the file, appends a JWE, and rewrites the entire JSON document. There is no mutex around the read-modify-write cycle and no temporary-file/fsync/rename sequence.

**Exploit scenario**

Concurrent PUTs can both read the same old file and the later writer drops the earlier credential; interleaved truncating writes can leave malformed JSON. A crash during write can destroy the store. Remote callers can currently trigger this through the unauthenticated API, but legitimate concurrent orchestration can also lose credentials after authentication is added.

The seal also has no AAD or sequence/root commitment, so valid records can be deleted, reordered, duplicated, or replayed by anyone with store-file write access without breaking GCM authentication.

**Fix recommendation**

Serialize store mutations, write a same-directory temporary file with restrictive permissions, flush/sync it, and atomically rename it. Add record id in JWE AAD and an authenticated version/root if rollback/reordering resistance is required by the threat model.

**Fix size:** small for locking and atomic replacement; structural for rollback protection.

**Confidence:** high.

## [MEDIUM] Network listeners use plaintext HTTP by default, despite the HTTPS transport claims

**Locations**

- `crates/engine-adapter-server/src/config.rs:173-177` — default `0.0.0.0:8780`.
- `crates/engine-adapter-server/src/lib.rs:720-753` — plain `axum::serve`, with no TLS.
- `crates/engine-adapter-headless/src/main.rs:33-63` — both holder surfaces are plain HTTP.

**Exact code path**

Both binaries bind directly to TCP and call `axum::serve` without a TLS acceptor. The holder repeats this for the admin API. This can be safe only when network policy guarantees a correctly configured TLS reverse proxy and no direct route to these listeners.

**Exploit scenario**

A default or accidentally direct deployment exposes bearer tokens, DPoP proofs, invitations, WMP traffic, and admin requests/responses to passive observation and active modification on the network path. The holder's lack of admin authentication is worse, but even after adding bearer auth, plaintext transport would disclose that credential.

**Fix recommendation**

Default to loopback and require an explicit public-listen opt-in. Clearly fail or warn loudly when a non-loopback listener has no documented TLS proxy boundary; alternatively support native TLS. Ensure container and orchestration templates do not publish these ports directly.

**Fix size:** small for defaults/warnings; structural for native TLS and deployment changes.

**Confidence:** high.

---

# LOW

## [LOW] Conformance WASM page logs a PKCE verifier and session resumption token

**Locations**

- `crates/engine-adapter-wasm/page/wallet.js:83-86` — `kv.put` logs the first 80 characters of each value.
- `crates/engine-core/src/oid4vci/mod.rs:662-706` — `code_verifier` is the first substantive field of the authorization stash.
- `crates/engine-adapter-wasm/page/wallet.js:192-200,262-266` — full session-create result, including `resumption_token`, is logged.

**Exact code path**

The serialized `AuthorizationStash` starts with `code_verifier`; its complete 43-character value fits in the logged prefix. Session-create JSON is also logged verbatim. This page is explicitly a conformance harness, not a production wallet UI, which limits severity but not the secret exposure in shared browser logs.

**Exploit scenario**

Browser console capture or remote log collection reveals the PKCE verifier and current resumption token. Combined with the corresponding session id/code, these enable the same replay surfaces available to their legitimate holder.

**Fix recommendation**

Log only keys and fixed event names, never values or session-create results. Treat the mini harness as non-production and state that explicitly at startup.

**Fix size:** small.

**Confidence:** high.

## [LOW] Malformed join invitation leaves its nonce permanently reserved instead of consuming it

**Locations**

- `crates/engine-adapter-server/src/handler.rs:379-387` — early return for an empty join session id.
- `crates/wmp-core/src/invitation.rs:556-591` — reservation settles only through explicit consume/release; there is no `Drop` settlement.

**Exact code path**

After successful reservation, a join invitation with an empty `session_id` returns `invitation_refusal(...)` directly. The comment says the nonce is spent, but `reservation.consume()` is not called and the dropped reservation does not settle itself.

**Exploit scenario**

A malformed stored invitation cannot be used again until its reservation expires or the process/store resets: subsequent creates receive `Reserved`. The normal mint route rejects this shape, so exploitation requires malformed/injected store data or an alternative invitation producer. This is a small lifecycle/availability defect rather than a general nonce-reuse flaw.

**Fix recommendation**

Consume before this return, as for other request-caused refusals. Audit every post-reservation early return and consider a `Drop` implementation that fails safely instead of leaving a reservation ambiguous.

**Fix size:** small.

**Confidence:** high on the stuck reservation; medium on practical reachability.

## [LOW] Holder entropy and existing seal-permission failures are not fail-closed

**Locations**

- `crates/engine-adapter-headless/src/lib.rs:131-140` — existing seal file loaded without checking its permissions.
- `crates/engine-adapter-headless/src/lib.rs:160-184` — newly created seal is correctly set to `0600`.
- `crates/engine-adapter-headless/src/store.rs:145-159` — UUID bytes default to zeros when `/dev/urandom` open/read fails.

**Exact code path**

The 0600 protection applies only when this process creates a new seal. A pre-existing or provisioned private-key file can be group/world-readable and is accepted unchanged. Separately, UUID generation ignores entropy failures and formats the zero-filled buffer, producing the constant `00000000-0000-4000-8000-000000000000`.

**Exploit scenario**

A provisioning mistake exposes the seal private key and therefore every sealed credential. An entropy-source failure causes record and flow id collisions; repeated record ids make `get()` select the first matching record, potentially confusing credential selection and event correlation.

**Fix recommendation**

Require owner-only permissions (and suitable ownership) on every existing seal file at startup. Refuse UUID/flow creation when entropy fails instead of minting deterministic ids.

**Fix size:** small.

**Confidence:** high.

---

# Verified safe / checked behavior

The following checks were explicitly traced and are correct in the reviewed code, subject to the findings above:

- **Primary PDP trust calls fail closed.** `evaluate_issuer_trust()` (`engine-core/src/oid4vci/trust.rs:56-104`) and `evaluate_verifier_trust()` (`oid4vp/trust.rs:218-307`) call the PDP and reject unreachable/error/untrusted outcomes. There is no generic local “allow on PDP error.” The DID and entitlement exceptions are called out separately.
- **Headless consent transport fails closed.** Empty PDP URL, connection failure, non-success status, malformed answer, and an absent/non-boolean permit all deny disclosure (`engine-adapter-headless/src/policy.rs:41-131`). Its defect is missing peer context, not a silent yes.
- **New JweSeal keys are generated and persisted correctly.** A fresh P-256 pair is created once and written with mode `0600`; subsequent boots reuse it (`engine-adapter-headless/src/lib.rs:127-196`). Sealing uses ECDH-ES with A256GCM (`lib.rs:209-227`), and `public_jwk()` removes `d`. No empty/default seal-key fallback was found.
- **Credential plaintext is not written to the sealed-store file.** The file holds JWE strings (`store.rs:102-136`). `StoredRecord` has a credential-containing `Debug` derive, and `HolderConfig` has a secret-containing `Debug` derive, but no current log call formatting either was found. The new seal private key is not logged or returned by an endpoint.
- **Server bearer-token cryptography is real.** Algorithms are restricted to ES256/ES384/EdDSA (`engine-adapter-server/src/token.rs:245-279`), and `decode_with_jwkset` performs signature and registered-claim validation. Issuer, expiry/not-before, configured audience, and revocation are checked. DPoP-bound tokens are rejected when presented as plain bearer (`transport.rs:1668-1678`).
- **JWKS URL is not request-controlled and there is no accept-any TLS switch.** The URL comes from operator config (`token.rs:185-215`). The `ureq` call does not disable certificate verification. Its availability and body-limit defects are reported separately.
- **DPoP proof cryptographic binding is otherwise substantial.** `typ`, allowed algorithms, actual JWS signature, `htm`/`htu`, `iat`, `jti`, `sid`, `ath`, and `cnf.jkt` are checked (`dpop.rs` and `transport.rs`). The unanchored identity and cache-eviction defects are the exceptions.
- **SSE and ticket authentication/ownership are enforced.** `GET /wmp/events` requires a valid principal or a ticket and checks session ownership (`transport.rs:714-864`). Tickets contain 128 random bits, expire within 60 seconds, are single-use, and bind session, principal, and cursor (`events_ticket.rs:62-114`). Ticket text is not logged.
- **Normal session ownership checks are present.** Session create/resume/close, message poll/deliver/ack, flow start/action/cancel, and SSE all contain ownership checks in their intended paths. The WebSocket subscription and child-notification routes are the bypass.
- **Memory invitation reservations are atomic and tombstoned.** `MemoryInvitationStore` serializes reserve/consume/release, prevents concurrent double consumption, and keeps consumed tombstones until expiry (`wmp-core/src/invitation.rs:408-533`). Invitation nonces have 128 bits of entropy. The malformed-join early return is reported separately.
- **OID4VCI nonce retry is bounded.** Initial nonce resolution prefers the endpoint, `invalid_nonce` retries once with a fresh endpoint/body nonce, and a second invalid nonce is terminal (`engine-core/src/oid4vci/credential.rs:745-801`). No nonce value is logged in the normal path.
- **Credential response encryption fails closed on downgrade.** If a response key was offered and the issuer answers plain, `PlainAfterKeyOffered` refuses it (`credential.rs:638-695`). JWE header algorithms are parsed before decrypt (`encryption.rs:402-459`).
- **WSCD key use is constrained by key existence and algorithm.** Unknown key ids refuse, and headless signing-key requests compare requested and held algorithms (`engine-adapter-headless/src/wscd.rs:93-120`, `host.rs:105-133`). Only signatures and public JWKs are returned by the WSCD wrapper.
- **WASM Rust source avoids direct panic sites.** No `unwrap()`, `expect()`, `panic!`, or unchecked network-input indexing was found in the adapter source. The workspace profile says `panic = "unwind"`; it does not deliberately set `panic = "abort"`. JS/serde failures are returned as errors. The mini host returns only public JWKs through `mini_public_jwk()`.
- **Sensitive completion fields have a limited redaction.** `refresh_token`, `dpop_jwk`, and `dpop_key_id` are removed from top-level `wmp.flow.complete` results before outbox retention (`engine-adapter-server/src/outbox.rs:365-386`). This does not cover progress events or plaintext credentials, as detailed above.

## Priority order

1. Immediately take the holder admin API off all-interface listeners or deploy an authenticated, authorized gateway before it.
2. Close WebSocket subscription and child-flow authorization centrally; do not rely on high-entropy session ids.
3. Implement the server HTTP address/redirect/streaming policies before enabling untrusted metadata flows.
4. Require anchored DPoP identities and verify issuer-metadata JWS signatures.
5. Remove DID and entitlement fail-open exceptions and add verifier identity to consent.
6. Fix Valkey rotation and terminal-flow consumption, then address the medium/low hardening items.
