# WMP / MLS security review findings

Reviewed `siros-wallet-core` main at `9c6cbb3c49086d647f5716c9590f79108cb4119d`, read-only. I read all of `crates/wmp-core/src` and `crates/wmp-mls/src`, plus the server transport/handler/DPoP/invitation integration where it determines whether the core paths are reachable. OpenMLS internals were not re-audited.

The two most serious paths are (1) production DPoP accepting a self-signed certificate as any WMP principal and (2) session ownership not being enforced before flow outcomes reach the pending host operation.

## CRITICAL

### [CRITICAL] A self-signed `x5c` certificate authenticates as any WMP principal; the optional chain check also accepts non-CA issuers

**Locations:**

- `crates/engine-adapter-server/src/dpop.rs:334-362` — parses the leaf and SAN; chain validation runs only `if !self.anchors.is_empty()`.
- `crates/engine-adapter-server/src/dpop.rs:222-225` — turns the leaf SAN URI directly into the authenticated `Principal`.
- `crates/engine-adapter-server/src/lib.rs:283-290` and `379-386` — both production constructors use `DpopVerifier::new()`, whose anchor list is empty (`dpop.rs:123-129`). There is no `with_anchors` call in server source.
- `crates/engine-adapter-server/src/dpop.rs:527-547` — the optional chain check verifies only link signatures, validity windows, pinned terminal DER, and leaf identifier scope. It does not enforce issuer/subject chaining, `basicConstraints=CA`, key usage, path length, or critical extensions.

**Exploit:** An attacker generates a self-signed certificate whose SAN URI is the victim's WMP identifier and signs a valid DPoP proof with the corresponding key. The proof signature, SAN validity window, `htm`/`htu`, and JTI checks all pass, and the attacker becomes the victim principal. Owner-gated message polling, flow actions, close, and MLS operations then accept the attacker as that identity. No CA or pre-existing key is needed.

Even after anchors are configured, a legitimate end-entity certificate holder can sign a second malicious leaf with its end-entity key and submit `[malicious leaf, legitimate end entity, pinned root]`. The link signatures verify; the missing CA/basic-constraints checks allow the end entity to act as an intermediate CA.

**Fix:** Require a nonempty, explicitly configured trust policy in every non-development constructor and fail startup otherwise. Replace the handwritten chain walk with proper RFC 5280 path validation (including CA constraints, key usage, names, critical extensions, and path length), then apply the anchor's identifier scope. Merely parsing `x5c` or checking proof possession is not identity authentication.

**Fix size:** Structural (production configuration plus real path validation). **Confidence:** high.

### [CRITICAL] A different principal can forge `wmp.flow.complete` / `error` and supply the result of a victim's pending host operation

**Locations:**

- `crates/wmp-core/src/peer.rs:421-461` — enrichment hides a foreign session from `ctx.session`, but does not reject the request.
- `crates/wmp-core/src/peer.rs:975-995` — complete/error notifications go directly to `deliver_flow`.
- `crates/wmp-core/src/peer.rs:1445-1463` and `1678-1696` — routing compares the route's session only with the attacker-controlled `params.wmp.session_id`; it never requires an authenticated, owned `ctx.session`.
- `crates/wmp-core/src/peer.rs:1467-1504` — profile-routed actions have the same raw-session-string check, bypassing the application handler's ownership gate.
- `crates/engine-adapter-server/src/host_bridge.rs:183-199` — child IDs are predictable from parent/type/sequence and are claimed for a session.
- `crates/engine-adapter-server/src/host_bridge.rs:351-360` — a routed completion/error is delivered directly as the pending ask's outcome.

**Exploit:** Mallory authenticates as any unrelated principal and sends a completion naming the victim's session ID and child flow ID. Session IDs and flow IDs are routing identifiers, not authenticators. Because the raw session string matches the claimed route, the forged result reaches `WmpHostBridge::deliver`; Mallory's principal is never checked against the session owner. Depending on the child type, this can inject a sign, consent, selection, or match answer into the victim's flow without the wallet user performing that action. The same route logic permits unauthorized profile actions and cancels.

**Fix:** Make ownership a dispatch invariant, before any registry operation: every session-scoped request/notification must resolve an owned session, and foreign/anonymous/unknown sessions must take the same not-found path (notifications drop). Route using the resolved session ID, not the envelope string. Trusted in-process sessionless operation should require an explicit, separate context type rather than an anonymous fallback.

**Fix size:** Structural, although the central gate itself is small; call paths that currently rely on anonymous enrichment must be migrated explicitly. **Confidence:** high.

## HIGH

### [HIGH] The server invitation path treats the nonce as the invitee credential and never runs the core invitation credential gate

**Locations:**

- `crates/engine-adapter-server/src/handler.rs:321-348` — an anonymous create carrying any `invitation_nonce` gets synthetic principal `inv:<nonce>`.
- `crates/engine-adapter-server/src/handler.rs:362-410` — the handler reserves/verifies the invitation and then calls normal session creation; it performs no invitee bearer/DPoP/mTLS/challenge authentication.
- `crates/wmp-core/src/sessionservice.rs:240-252` — the synthetic principal passes the normal authenticated-principal check and owns the new session.
- `crates/wmp-core/src/sessionservice.rs:284-312` — attacker-supplied `wmp.sender` is independently recorded in session metadata and is not bound to the invitation or an invitee credential.
- `crates/wmp-core/src/invitation_gate.rs:335-417` — the actual core gate implements the required rule that the nonce is never the credential, but no `InvitationGate` middleware is registered in server source.

**Exploit:** Anyone who obtains a valid invitation URI can mint a session without proving control of the intended invitee's key or credential. The request may also declare an unrelated sender identity, which becomes the session's recorded sender. This is precisely the authentication step the core `InvitationGate` exists to enforce. Subsequent use of the synthetic owner depends on the transport's ability to authenticate that principal; the unauthorized session creation and sender binding happen at create time regardless.

**Fix:** Remove the synthetic-principal bypass and wire `InvitationGate` (including a real `ChallengeVerifier` and principal/sender matcher) into the serving peer. Do not activate an invited session until the invitee credential has verified, and derive its owner/sender from that verified identity.

**Fix size:** Structural integration fix. **Confidence:** high.

### [HIGH] Flooding the bounded JTI cache evicts live entries and makes a captured DPoP proof replayable

**Locations:**

- `crates/engine-adapter-server/src/dpop.rs:421-428` — a valid proof is accepted only when `cache.seen` returns false.
- `crates/engine-adapter-server/src/dpop.rs:474-489` — at the 4096-entry cap, after expired-entry eviction, the cache explicitly removes the oldest **unexpired** entry and inserts the new JTI.

**Exploit:** An attacker captures a valid proof, then submits at least 4096 distinct, otherwise valid proofs inside the retention window (the documented threshold is only about 68 requests/second). Live entries, including the captured proof's JTI, are evicted. Replaying the captured proof within its `iat` window then returns `Ok(false)` and executes the request again. Self-signed `x5c` acceptance makes generating flood proofs particularly easy, but trusted clients can also generate them.

The server constructors also always instantiate the process-local cache, so there is no production shared-cache wiring for replicas.

**Fix:** Never evict an unexpired JTI. When the bounded cache is full, fail closed (`CacheUnavailable`/503 or a rate-limit refusal) until entries expire. Wire one atomic shared cache for all replicas serving the same proofs.

**Fix size:** Small for the eviction policy; shared production wiring is separate. **Confidence:** high.

### [HIGH] Encryption requirements are discarded at session creation and never enforced on plaintext delivery

**Locations:**

- `crates/wmp-core/src/sessionservice.rs:303-306` — the negotiated `SecurityMode` keeps only `mode`; requested `encrypted_capabilities`, cipher configuration, and MLS fields are discarded.
- `crates/wmp-core/src/session.rs:108-114` — `Session::requires_encryption` exists, but has no caller in the workspace.
- `crates/wmp-core/src/peer.rs:785-819` — `check_deliver` checks messaging capability, sender, and recipients only.
- `crates/wmp-core/src/peer.rs:919-926` — the delivery reaches the handler with either plaintext `body` or `ciphertext`, without an encryption-required refusal.

**Exploit:** A caller negotiates or provisions a session that marks a capability encryption-required, then sends the corresponding plaintext delivery (`body`, empty `ciphertext`, and/or `wmp.encrypted=false`). The peer accepts and forwards it. With the default `SessionService`, even the requested requirement never reaches the stored session, creating a silent downgrade at negotiation.

**Fix:** Preserve and negotiate security parameters explicitly; reject unsupported/downgraded parameters rather than erasing them. At dispatch, map each operation to its negotiated capability and refuse plaintext with `ERR_ENCRYPTION_REQUIRED` before any handler/state change. Verify the MLS envelope/epoch on the encrypted path.

**Fix size:** Structural across negotiation and dispatch. **Confidence:** high.

### [HIGH] MLS accepted credential types and identity schemes are ignored, so disallowed members can be added

**Locations:**

- `crates/wmp-mls/src/engine.rs:186-258` — `group_create` never reads `accepted_credential_types` or `accepted_identity_schemes`.
- `crates/wmp-mls/src/lib.rs:503-512` — every group instead advertises both Basic and X.509 credentials.
- `crates/wmp-mls/src/lib.rs:595-622` — `add_member` cryptographically validates the package but applies no group policy or expected WMP identity.
- `crates/wmp-mls/src/engine.rs:312-322` — incoming `GroupAddParams.participant` is ignored; only the supplied commit is processed.

**Exploit:** A group creator requests an X.509-only group or a restricted identity scheme. A member stages an add for a self-asserted Basic credential outside that policy. The group and engine accept the commit because both credential types were hard-coded as acceptable, and no layer compares the added credential/WMP participant with the requested restrictions. A commit adding A can also be announced as adding B without detection.

**Fix:** Persist the accepted credential/scheme policy with group state and enforce it both for locally generated adds and for validated incoming commits. Inspect the commit's actual added credential and bind it to the authorized participant; reject mismatches before merging.

**Fix size:** Structural (policy storage and commit-content validation). **Confidence:** high.

### [HIGH] MLS session and sender gates fail open, allowing anonymous/cross-principal group-state mutations

**Locations:**

- `crates/wmp-core/src/peer.rs:440-449` — an anonymous request uses unrestricted `store.get(session_id)`; a foreign authenticated request merely gets no session and continues.
- `crates/wmp-core/src/mls.rs:500-508` — no resolved session means `check_mls` returns `Ok(())`.
- `crates/wmp-core/src/mls.rs:521-523` — no `GroupDirectory` also disables group checks.
- `crates/wmp-core/src/mls.rs:533-538` — group membership is checked against the untrusted `params.wmp.sender`, not a principal-bound sender.
- `crates/wmp-mls/src/engine.rs:186-258`, `268-302`, and `312-360` — the real handler ignores `_ctx` and trusts the parameter session ID for create/join/add/remove/update.

**Exploit:** An anonymous caller names a victim MLS session and a current member in `wmp.sender`. The anonymous session lookup supplies the mode record, the claimed sender passes the directory check, and the handler mutates records/provider state. Even without the anonymous lookup, a foreign principal continues through the no-session fail-open arm. Concretely, an attacker can create or link groups under another session and process any valid MLS commit it possesses, causing persistent cross-session corruption and denial of service. OpenMLS still validates commit signatures; this finding does not claim that a forged unsigned commit verifies.

**Fix:** Require an authenticated owned session for every MLS method and bind `wmp.sender` to the authenticated principal once at the peer boundary. Missing sessions and missing directories must fail closed for externally reachable handlers.

**Fix size:** Structural authorization fix shared with the flow-routing finding. **Confidence:** high.

## MEDIUM

### [MEDIUM] Unchecked DPoP timestamp arithmetic panics on crafted `iat` in checked builds

**Locations:**

- `crates/engine-adapter-server/src/dpop.rs:395-413` — attacker-controlled signed `iat` is evaluated as `(request.now - payload.iat).abs()`.
- `crates/engine-adapter-server/src/dpop.rs:421-424` — `payload.iat + JTI_RETENTION_SECS` is another unchecked addition.
- `Cargo.toml:121-126` — release profile does not enable overflow checks.

**Exploit:** For `iat = i64::MIN`, `request.now - iat` overflows. With overflow checks enabled (including ordinary debug builds and any production build that enables them), a correctly signed proof panics the request path instead of receiving a refusal. The JTI expiry addition can overflow independently. In the current release profile the subtraction wraps; with a normal positive current time, the resulting absolute delta remains huge and the proof is refused, so this is a checked-build denial of service, not a demonstrated release-build freshness bypass.

**Fix:** Compute the delta in `i128` or use `checked_sub`/`checked_abs`, and use `checked_add` for cache expiry. Reject every arithmetic overflow as `TimestampInvalid`.

**Fix size:** Small (one verification function). **Confidence:** high.

### [MEDIUM] `process_commit` accepts application/proposal messages as successful commits and mutates state on the wrong method

**Location:** `crates/wmp-mls/src/lib.rs:653-672`.

`process_message` is called, but only `StagedCommitMessage` is special-cased. Every other processed content type falls through to `Ok(Self::epoch(group))`.

**Exploit:** A caller supplies a valid application ciphertext as `group.add`, `group.remove`, or `group.update`. The MLS layer consumes the application message, its plaintext is discarded, no requested membership change occurs, and the method reports success at the unchanged epoch. A valid proposal can likewise be accepted by the commit-named method and alter proposal state instead of being refused. This violates both closed-set message validation and the rule that a refused/wrong-shaped operation must not mutate group state.

**Fix:** Match exhaustively: merge only `StagedCommitMessage`; return `ERR_MLS_ERROR` for application, proposal, and all other content before treating the operation as successful.

**Fix size:** Small (one function). **Confidence:** high.

### [MEDIUM] A session rejected by a create hook (including the dev-mode gate) remains stored

**Locations:**

- `crates/wmp-core/src/sessionservice.rs:315-327` — `SessionService` inserts the session before returning its result.
- `crates/wmp-core/src/peer.rs:1043-1049` — peer then runs create hooks.
- `crates/wmp-core/src/peer.rs:1095-1096` — a hook error returns immediately via `?`, before the write-error cleanup at `1101-1113`.
- `crates/engine-adapter-server/src/dev_mode.rs:76-105` — MLS and authentication-resting capabilities are rejected by exactly this hook path.

**Exploit:** Repeatedly request sessions that the dev-mode gate forbids. Each request returns an authorization error but leaves a live owned session record (with its token) in memory/persistent storage until ordinary expiry. The generated ID is not returned in the error, so the directly demonstrated impact is memory/disk exhaustion and rejected-state persistence rather than reliable use of the forbidden session.

**Fix:** Roll back the newly created record on every hook error, and run any already-executed profile compensation hooks. Add an atomic create-and-hooks transaction where the store supports it.

**Fix size:** Small in `run_create_hooks` for the record rollback; full multi-profile compensation may be structural. **Confidence:** high.

### [MEDIUM] `FileSessionStore` reports write failures after mutating live state; failed closes can resurrect sessions and tokens

**Locations:**

- `crates/wmp-core/src/session.rs:413-427` — `mutate` changes the live map first and flushes second, with no rollback.
- `crates/wmp-core/src/session.rs:448-451` — delete uses that non-atomic mutation.
- `crates/wmp-core/src/session.rs:499-533` — token rotation also updates live state before a separate flush.
- `crates/wmp-core/src/sessionservice.rs:425-431` — close ignores delete failure.

**Exploit:** On disk-full, permission, or rename failure, a create/update/delete can return an error while the in-memory operation has already happened; disk and memory then disagree. On close, the record disappears in memory but remains in the JSON file. A restart reloads the supposedly closed session and its old resumption token. A failed rotation similarly spends the in-memory old token without returning the new one, while durable state retains the old token.

**Fix:** Clone/prepare the next map, flush it successfully, then swap it into live state (or restore the prior state on every failure). Do not report close success or release related state until deletion is durable. Use per-process temporary files and fsync/rename semantics appropriate for crash recovery.

**Fix size:** Localized to `FileSessionStore`, but all mutation methods including custom rotation must be covered. **Confidence:** high.

### [MEDIUM] A rejected cross-principal close still runs close hooks and clears the victim session's used-flow history

**Locations:**

- `crates/wmp-core/src/peer.rs:903-911` — close hooks, handler, version cleanup, and `forget_flows` run unconditionally.
- `crates/wmp-core/src/peer.rs:1587-1597` — hooks load the session directly with `store.get`, bypassing `owned_session` and the already owner-filtered `ctx.session`.
- `crates/wmp-core/src/sessionservice.rs:413-431` — the actual session service correctly refuses a non-owner close silently.

**Exploit:** Mallory sends `wmp.session.close` for Alice's session. Alice's record survives, but registered close hooks still receive Alice's full `Session` (including its resumption token), and her `used_flows` history is erased. Hook side effects can therefore be triggered without authorization, and the protocol's per-session flow-ID reuse protection is lost.

**Fix:** Do nothing before ownership is established. Run hooks and flow/version cleanup only after confirmed deletion by the authorized close path; ideally make the close handler return an internal success status rather than having the peer guess.

**Fix size:** Small for the ownership check; reliable post-deletion ordering requires a close-result interface change. **Confidence:** high.

### [MEDIUM] Flow IDs are globally unique instead of session-scoped, enabling cross-session denial of service

**Locations:**

- `crates/wmp-core/src/registry.rs:278-288` — `starting` and `flows` are checked by bare `flow_id` before the per-session `used_flows` check.
- `crates/wmp-core/src/registry.rs:216-223` and `228-235` — route lookup/acquire are also keyed only by `flow_id`.
- `crates/wmp-core/src/flowcontext.rs:336-338` — async profile flows are likewise keyed by bare flow ID.

**Exploit:** Mallory starts a flow with an ID in his own session. Alice's independent flow with the same ID is refused `flow_id_in_use`, although protocol flow IDs are scoped to a session. Chosen IDs can therefore block other users' starts and produce cross-session existence/oracle behavior. Session-string checks on delivery limit message injection but do not remove the collision DoS.

**Fix:** Key starting/routed/used flow state by `(session_id, flow_id)` throughout, including generation and async-worker maps; explicitly isolate peer instances as well.

**Fix size:** Structural keying change. **Confidence:** high.

### [MEDIUM] Unbounded flow workers, action queues, and pending calls permit memory/thread exhaustion

**Locations:**

- `crates/wmp-core/src/flowcontext.rs:89-99` — every action is pushed without a queue bound.
- `crates/wmp-core/src/flowcontext.rs:509-542` — every distinct flow start spawns a new OS thread, with no per-session/global concurrency limit.
- `crates/wmp-core/src/peer.rs:501-524` — calls wait indefinitely on `receiver.recv()`; pending entries have no timeout, and the write-error path at `508-509` returns without removing the newly inserted pending entry.

**Exploit:** An authenticated caller starts many unique flow IDs and floods actions, consuming one thread per flow and unbounded queued payloads. A peer that does not answer outbound calls leaves threads and pending entries blocked indefinitely; repeated transport write failures also leak pending entries.

**Fix:** Enforce per-session and global flow/action limits before reserving a route; use bounded queues and a managed executor rather than one unbounded OS thread per flow. Add call deadlines and remove pending entries on every error/timeout path.

**Fix size:** Structural resource governance. **Confidence:** high.

### [MEDIUM] Session expiry is not checked by the common session-resolution gate or most methods

**Locations:**

- `crates/wmp-core/src/session.rs:133-149` — `owned_session` checks only the owner, not `Session::is_expired`.
- `crates/wmp-core/src/peer.rs:95-98` and `421-461` — context enrichment performs no expiry check; the peer clock is optional.
- `crates/wmp-core/src/peer.rs:1325-1337` — only profile flow-start has an expiry check, and only when a clock was configured.
- `crates/engine-adapter-server/src/handler.rs:243-259` — the application's common `callers_session` also delegates to the expiry-blind `owned_session`.

**Exploit:** After `expires_at`, the owner can continue polling/delivering messages, acting on flows, and invoking MLS/custom methods until an external sweeper removes the record. Core users without a sweeper accept them indefinitely. The standalone server's periodic sweep narrows the window but does not enforce expiry at request time.

**Fix:** Give the dispatch boundary a required clock for externally served sessions and reject expired records uniformly during owned-session resolution, with the same semantics across every method. Sweeping should be cleanup, not the authorization check.

**Fix size:** Small centrally, but requires making clock configuration mandatory on affected deployments. **Confidence:** high.

## LOW

### [LOW] Authentication and resumption secrets are `Debug`-printable, and file persistence uses default file permissions

**Locations:**

- `crates/wmp-core/src/methods.rs:676-698` — `AuthObject` derives `Debug` and includes bearer tokens/proofs.
- `crates/wmp-core/src/methods.rs:199-209` — resume params derive `Debug` with `resumption_token`.
- `crates/wmp-core/src/session.rs:61-87` — `Session` derives `Debug` with the current token; create/resume result types are also `Debug`.
- `crates/wmp-core/src/session.rs:413-418` — the complete session map, including tokens, is written with `std::fs::write`, which creates files subject only to the process umask.

No direct secret-bearing log statement was found in `wmp-core`/`wmp-mls`, so this is a hardening issue rather than a demonstrated remote log leak. Downstream `{:?}` logging of these ordinary request/state types will expose credentials; under a common `022` umask the persistence file is created mode `0644`.

**Fix:** Implement redacted `Debug` for secret-bearing types (or remove `Debug`), mark token fields explicitly sensitive, and create persistence files as `0600` with restrictive directory permissions.

**Fix size:** Small. **Confidence:** high (exposure depends on downstream logging/local access).

### [LOW] Early invitation errors can leave a nonce `Reserved` for its remaining lifetime

**Locations:**

- `crates/wmp-core/src/invitation.rs:556-591` — `NonceReservation` has no `Drop` settlement.
- `crates/engine-adapter-server/src/handler.rs:379-386` — a join invitation with an empty session ID returns `invitation_refusal` directly after reservation, without `consume` or `release`.
- `crates/wmp-core/src/invitation_gate.rs:481-484` — pending-map lock failure similarly returns after the pending session was created, with the reservation unsettled.

**Exploit:** Issuing/using a malformed join invitation with no session ID makes the create fail but leaves its in-memory/file-store reservation flag set. Retries report `Reserved` until the invitation expires or the process restarts; the peer error does not correctly settle the single-use lifecycle. The pending-lock arm also leaves an orphan pending session.

**Fix:** Explicitly settle every early return and remove provisional state. Consider a drop guard that chooses a safe default while preserving the specification's consume-vs-release distinction; do not silently turn responder failures into invitee failures.

**Fix size:** Small for the identified paths, followed by an audit of all reservation exits. **Confidence:** high.

## Verified safe / checked paths

The following were checked and are correct in the reviewed code paths (with the separate findings above still applying):

- **JSON-RPC resource framing:** `jsonrpc.rs:220-239` enforces the byte limit before parsing, requires EOF, checks version, and applies a default nesting limit of 32; batch decoding has the same checks. Network JSON does not directly supply an unchecked allocation length.
- **Core session create/resume ownership:** `sessionservice.rs:240-252` refuses anonymous/ownerless creation; `337-383` checks the owner before rotating a resumption token. Owner keys percent-escape tenant/subject (`principal.rs:126-145`), preventing concatenation collisions.
- **Resumption-token mechanics:** tokens require 192 bits of caller-supplied entropy (`token.rs:4-16`), comparisons are constant-time for equal lengths (`20-30`), and `MemorySessionStore` performs rotation under one write lock with empty/same-token refusal (`session.rs:315-345`). Fallback stores without atomic rotation are explicitly unsuitable for multi-replica single-use unless externally serialized.
- **Core invitation store and gate:** in-memory reserve is atomic and consumed tombstones survive until expiry (`invitation.rs:454-505`); unknown/store-failure paths do not treat a nonce as valid. `InvitationGate` refuses missing challenge verifiers and checks join-session mismatches while reserved. This safe core gate is not the server handler path described above.
- **DPoP cryptographic/request checks (apart from trust, freshness arithmetic, and eviction findings):** actual compact-JWS signatures are verified with an allow-listed ES256/ES384 algorithm (`dpop.rs:315-328`, `385-396`); `typ`, `htm`/`htu`, session binding, `ath`, and token `cnf.jkt` are checked; private JWK fields are refused; chain count is bounded; cache consultation errors return failure rather than accepting the proof.
- **MLS KeyPackage and Welcome cryptography:** incoming packages go through OpenMLS `KeyPackageIn::validate` (`wmp-mls/src/lib.rs:604-612`) before add. Welcomes are staged with OpenMLS, and `process_welcome_for_group` compares the decrypted/staged group ID before `commit_staged` (`265-330`, `572-590`). A Welcome for another key holder cannot be joined.
- **MLS signing/key use:** application messages use OpenMLS `create_message`/`process_message`, and commits are processed by OpenMLS rather than accepted as unauthenticated byte strings. There is no hand-written HPKE `info`/`aad` construction in these crates; HPKE and group-secret handling remain inside OpenMLS.
- **MLS duplicate create protection:** provider group creation refuses canonical group-ID overwrite (`wmp-mls/src/lib.rs:452-463`, `525-535`), and unknown group operations return `ERR_GROUP_NOT_FOUND` rather than selecting an arbitrary map entry.
- **Poisoned-state handling:** the MLS group/record mutexes fail with an internal error rather than deliberately proceeding on potentially half-written state (`wmp-mls/src/lib.rs:804-847`, `engine.rs:104-110`).
- **Secret logging:** no explicit private-key, group-secret, HPKE-key, bearer-token, or resumption-token logging statement was found in `wmp-core` or `wmp-mls`. The `Debug`/persistence hardening issue is recorded separately above.
