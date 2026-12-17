# Changelog

All notable changes to this workspace. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Presentation migration

- Register a wallet with `registerCredentials` in Wasm or `register_credentials` in the
  native adapter. Both share one trust and time snapshot and preserve result order.
- Return a fresh wallet on each request. The engine rechecks the approved records after
  authentication and stops signing at the first decline or invalid signature.
- Credential display merges by path and language. TS12 takes the first declared transaction
  set from the response, configuration or effective type. Its four types also accept CS-12's
  single hash name and hash the original entry.
- Native and configured ZKP catalogues share circuit pins, mdoc statements and proof checks.
- In-memory storage expires entries on the host clock. Dropping the SDK releases its callbacks.
- TS12 uses the bundled PaSO configuration for each supported URN and ignores `visualisation`.
  PaSO renders labelled claims, keeps claims without `display` internal and rejects an empty
  `display` array. The `MetadataError::Level` variant was removed.
- **Breaking for browser and native presentations.** Use the wallet, core consent,
  authentication and user action callbacks. An issuance-only host can keep using its existing
  constructor. Missing capabilities and unsupported requests end on the shared engine. This
  supersedes the earlier restart entries below. The server and headless holder keep their
  separately registered WMP implementation.
- `siros-credman/android` connects the typed Android matcher ABI to the same consent plans.
  Preserve the returned record IDs and metadata per slot. Background selection checks host
  omissions, clipping, transaction data and current credential eligibility.

### Deployment

- engine-adapter-server refuses to start when `ENGINE_METADATA_TYPE`, or `metadata_type` in the
  `ENGINE_CONFIG` file, names no issuer metadata policy. The error names the accepted values:
  `prefer-signed`, `require-signed`, `prefer-unsigned`, `require-unsigned` and `any`. `main` ran
  `prefer-signed` for every name: its flow fixed the policy, and the server's setting reached no
  flow. `Config::from_env` answers a `Result`, and
  `Config::metadata_type` is a `MetadataType`. engine-adapter-wasm's refusal of a `policy` value
  names the accepted values too.
- engine-adapter-server refuses to start when `ENGINE_REQUIRE_AUTHORIZATION_RESPONSE_ISSUER` or
  `ENGINE_ALLOW_PLAINTEXT` names no yes-or-no value. Each accepts `true`, `yes`, `on`, `1`,
  `false`, `no`, `off` and `0`, in any case, and the error names them. `main` read every other
  value as `false`.
- `ENGINE_METADATA_TYPE` reads its value without the surrounding whitespace, as `main` reads the
  two flags.
- engine-adapter-wasm refuses a `kv` that gives some of `get`, `put` and `del`, and the refusal
  names each one it lacks. `main` kept the records of a missing callback in the engine's memory.
  With G12's session records, a `kv` without `del` would delete a closed session's record in
  memory alone, and a reload would restore the session.
- A Credential Request or Deferred Credential Request whose response delivers a secret is always
  encrypted (OpenID4VCI 1.0 §8.2, §9.1). An issuer that delivers a seed must publish a usable
  `credential_request_encryption`. Without one, the request fails before it is sent. `main` sent
  such a request plain.
- A request that offers a response key is encrypted, or offers none (OpenID4VCI 1.0 §8.2: "Credential
  Request encryption MUST be used if the credential_response_encryption parameter is included").
  When the request cannot be encrypted:
  - an issuer that requires response encryption (§12.2.4's `encryption_required`) is refused
    before the request is sent;
  - otherwise the request leaves the key out and goes plain, and its response arrives plain.
  `main` sent the key in a plain request.
- A Deferred Credential Request that follows an encrypted offer names the response key again in
  its own `credential_response_encryption` (OpenID4VCI 1.0 §9.1), and a plain Deferred Credential
  Response to it is refused (§9.2), as the Credential Response is. `main` sent the
  `transaction_id` alone and accepted a plain answer.
- A failed signing-key ask fails the issuance, where `main` sent the proof without key
  identification. Two answers still send the proof without a key, as on `main`:
  - `HostError::Unsupported`, engine-ports' default: the host exposes no key. A page without the
    `signingKey` callback answers it.
  - `HostError::Declined`: the holder offers no key. engine-adapter-sdk answers it when an app
    throws `SdkException.Cannot` or `SdkException.Declined`, as `main`'s SDK documents. A page
    rejects with `{declined: true}`. engine-adapter-server reads each error a WMP client answers
    to `signing_key` so, as `main` did: a rejection, any other `wmp.flow.error`, and a
    `wmp.flow.cancel`. A timeout or a lost connection fails the issuance.

  An SDK app's empty `jwk` sends the proof without a key too, as on `main`. Any other exception
  of an SDK app fails the issuance.
- A Credential Response of status 202 is read as one of status 200 (OpenID4VCI 1.0 §8.3). A JWE
  202 opens under the offered key. A plain 202 after an offered key is refused as
  `PlainAfterKeyOffered`. `main` read every 202 as plain JSON, so a JWE 202 failed and a plain one
  passed. An opened 202 that carries `c_nonce` or `invalid_nonce` retries with a fresh nonce, as
  on `main`.
- engine-adapter-server's `BackendProxyPdp` sends every key id as a `kid` resource:
  `{"type": "kid", "id": <subject>, "key": [<kid>]}`. It sent a key id that is no DID URL as an
  `x5c` resource. The issuer's federation question for a signed metadata's `kid` rides it.
- The PDP port's `EvaluationRequest` holds a second key-material slot, `mdoc_iacas`: the IACA
  certificates of an mdoc issuer, each the standard base64 of one DER certificate. The issuance
  asks one evaluation per key set, and its IACA evaluation fills this slot with no
  `key_material`. engine-adapter-server's `BackendProxyPdp` maps each request to one
  `/v1/evaluate`. It sends the IACAs as `resource`
  `{"type": "x5c", "id": <issuer>, "key": [<the IACAs>]}`, and refuses a request that fills both
  slots. The SDK's `EvaluationRequest` record and the page's `EvaluationRequest` gain the member.
  Design section 10.4 states the mapping.
- The legacy OpenID4VP flow asks the PDP whether it trusts a Verifier Attestation's issuer, as a
  question of its own (#334). Through the backend's proxy (`/v1/evaluate`) the request holds:
  - `subject`: `{"type": "key", "id": <iss>}`;
  - `resource`: `{"type": "x5c", "id": <iss>, "key": [<the attestation's x5c>]}`, its `key`
    `null` without `x5c`;
  - `action`: `{"name": "verifier-attestation"}`;
  - `context`: `attestation_jwt`, and `kid` when the attestation names one.

  The proxy must allow the action `verifier-attestation`. go-wallet-backend's default SPOCP rules
  refuse it with 403, so every `verifier_attestation` presentation fails until the deployment
  allows it. Design section 10.4 states the request.
- The legacy OpenID4VP flow sends the PDP no `key_material` for an unsigned request (#332). It sent
  the request's `client_metadata.jwks`, which no signature binds to the Verifier. A PDP that
  judged such a Verifier by that key judges its `client_id` alone.

### WMP changes for Leif Johansson

Leif Johansson owns WMP. These changes touch WMP code or a WMP adapter, and each needs his
agreement:
- engine-adapter-wasm keeps each WMP session's record in the page's `kv`. After a page reload,
  `wmp.session.resume` restores the session and its flows (G12). `main`'s dispatcher ended the
  session with the page: "a page reload is a new wallet session; the resumption path is the
  client's to persist".
- Should a failed write of a session's record to the page's `kv` roll back the session method's
  change? The method changes the memory store first. It then answers `-32603` and keeps the change
  (`engine-adapter-wasm/src/dispatch.rs:192-193`, `:197-199`, `:275`).
- Is one read of the page's clock per request the right grain? The wasm engine reads it at the
  start of each request (`engine-adapter-wasm/src/lib.rs:214`; `dispatch.rs:172`). With the
  page's `now`, the flows read that time too, for the whole request (`ports.rs`, `PageNow`).
- #336 stays open on engine-adapter-server, which runs `main`'s OpenID4VP path until the WMP
  replay decision O1.
- An empty `sessions.json` stops the server's start, as a file that does not parse does. `main`
  read it as the empty store (`main`'s `wmp-core/src/session.rs:397`).
- wmp-mls refuses a certificate chain given as `Some(vec![])`. `main` built a basic credential
  for it.
- wmp-member drops `key_public`, `leaf_public_key` and `PublicKey`. The binding comes from the
  provider.
- The Valkey session store's token rotation keeps the session's TTL, and it checks the new token
  before the compare-and-set.
- The server's PDP client (`BackendProxyPdp`) changes three readings, all G1's:
  - the IACA certificates of an mdoc issuer go in their own slot, `mdoc_iacas`, as an `x5c`
    resource;
  - a key id written as a JSON string is a `kid` resource, a DID URL or not. `main` sent only a
    `did:` string as `kid`, and any other as `x5c`;
  - a JWK Set gives its `keys`, each a JWK of the resource's `key` array.
- `FileInvitationStore::consume` keeps a consumed nonce's tombstone in memory when the rename put
  it in the file and the directory sync then failed (#231's durable write).
- `main`'s `FileInvitationStore::put` and `cleanup` keep a changed record in memory when the write
  leaves the old file (`wmp-core/src/invitation.rs:819`, `:925`; `main`'s `:814`, `:916`). Memory
  and file then differ until a restart. This change leaves them as `main` has them.
- `main`'s `FileInvitationStore::open` logs a file that does not read or parse, and starts empty
  (`wmp-core/src/invitation.rs:766-782`). The server then starts, and the next write replaces the
  file. A corrupt `invitations.json` thus loses every tombstone. This change leaves it as `main`
  has it.
- Which child flows, in which shapes, carry the issuance asks `request_key_attestation`,
  `request_holder_commitment` and `request_auxiliary_data` on engine-adapter-server? `RemoteHost`
  answers each with engine-ports' default `Unsupported` (`engine-adapter-server/src/ports.rs:244`;
  `engine-ports/src/lib.rs:1039`, `:1049`, `:1059`).
- Which `wmp.flow.start` parameter carries the wallet's proof types? The engine reads
  `proof_types` (`engine-core/src/oid4vci/proof_type.rs:13`; `engine-adapter-wasm/src/lib.rs:78`).
- May the progress step `credential_excluded` go on the wire? The core path sends one for each
  credential it leaves out, with the credential's id and the reason
  (`engine-oid4vp/src/flow.rs:947`).
- May the WMP `sign` ask carry the sign ask's `purpose`? engine-adapter-server sends `main`'s
  members alone: `flow_id`, `to_sign`, `credential_configuration_id`, `key_id` and `algorithm`
  (`engine-adapter-server/src/ports.rs:248`, `WmpSignAsk`). With the purpose, the client's key
  store could refuse bytes of any other kind.
- Which form ends a decline: `wmp.flow.error` `-31006` with `data.reason` `rejected`, or
  `wmp.flow.complete` with `declined: true`? The host bridge reads the first from a child flow
  (`engine-adapter-server/src/host_bridge.rs:363`, `:388`). A declined presentation ends with the
  second (`engine-oid4vp/src/flow.rs:1195`, `:1199`).
- Should a failed flow send `wmp.flow.error`? `FlowContext::error` has no caller outside the tests
  (`engine-core/src/runtime.rs:164`). A failed flow answers its `wmp.flow.start` or
  `wmp.flow.action` call with the error, and engine-adapter-wasm's page receives that rejection.
- Should an error answer on `signing_key` other than a rejection fail the issuance?
  engine-adapter-server reads every `wmp.flow.error` and `wmp.flow.cancel` of the ask as no key,
  as `main` did (`engine-adapter-server/src/ports.rs:283-290`). The proof then names no key.
- May the `-31006` data carry a `code` member? A refused Credential Request puts `PSC_CONFLICT` or
  `AUXILIARY_DATA_CONFLICT` there (`engine-core/src/oid4vci/mod.rs:1850`).
- Should the flow runtime answer `-32603` when its `kv` store fails
  (`engine-core/src/runtime.rs:323`)? Should the session service's `Clock` stay infallible, as on
  `main` (`wmp-core/src/sessionservice.rs:712`)? The SDK's clock then reads 0 before the epoch
  (`engine-adapter-sdk/src/ports.rs:596`).
- May a flow move to another session of the same owner that presents its `state`? The engine
  moves a waiting authorization-code flow on its authorization answer
  (`engine-core/src/runtime.rs`, `claim_authorization`). On engine-adapter-server, `main`'s
  `FlowSessions` keeps the flow's first session for its asks
  (`engine-adapter-server/src/host_bridge.rs:96`). The moved flow's id becomes used in the
  answering session (wmp-core §6.2; `Peer::reserve_flow_move`). A later start there with that id
  answers `flow_id_in_use`. An answer moves no flow into a session that already used its id, live
  or ended. That answer gets the unknown-`state` answer.

#### Changes kept on top of `main`'s WMP code

Each change has one correct form, and each needs Leif Johansson's agreement:
- #362's DPoP anchor rule reads the leaf's SubjectAltName by its OID (RFC 5280 §4.2.1.6)
  (`engine-adapter-server/src/dpop.rs`, `identifiers_of`). It took the first extension that
  decoded as `GeneralNames`. An IssuerAltName placed first then scoped the leaf against the
  anchor, while the principal came from the SAN outside the anchor's entries.
- Should a DPoP chain link accept the cross pairings, P-256 with ecdsa-with-SHA384 and P-384 with
  ecdsa-with-SHA256? RFC 5280 admits both. wmp-core §5.4a names neither as a fully-specified
  algorithm, and `main` verified neither. Each link now verifies under the algorithm its
  certificate states (RFC 5280 §4.1.1.2; `dpop.rs`, `verify_link_signature`). It keeps `main`'s
  pairings, P-256 with SHA-256 and P-384 with SHA-384, and refuses a cross pairing as
  `ProofError::CrossPairedLink`. `main` tried both pairings and never read the
  `signatureAlgorithm`.
- A DPoP chain whose signature or key bit string does not read is refused. `main` read it as
  empty bytes. A now before the epoch refuses a window, where `main` read it as the epoch
  (`window_encloses`).
- The event-stream ticket box raises its poisoned lock as `TicketError::Poisoned`
  (`engine-adapter-server/src/events_ticket.rs`). Its mint answers `503` and hands out no ticket it
  did not store. Its redeem answers `503`, as the stream answers every store failure. `main`
  handed out the unstored ticket, and its redeem answered `401`.
- engine-adapter-server's `tests/valkey_stores.rs` builds under the `valkey` feature alone
  (`required-features`). It names that feature's stores, so a plain
  `cargo check --workspace --all-targets` failed.
- engine-adapter-wasm's dispatcher and engine-adapter-sdk's in-process handler apply the session
  half of the peer's flow-start gate (core §10.3, #48; `engine-core/src/runtime.rs`,
  `FlowRuntime::admit_start`):
  - a start on an expired session answers `-31001`;
  - a start that names a missing session answers `-31000`.

  On `main`, both hand the start to the runtime directly (`main`'s
  `engine-adapter-wasm/src/dispatch.rs:148-155` and `engine-adapter-sdk/src/engine.rs:380-390`).
  There, a start runs on an expired session, and a missing session answers `-31005`.

  engine-adapter-wasm's dispatcher also applies the registry's `flow_id_in_use` rule (wmp-core
  §6.2), as does engine-adapter-headless's `POST /present`. Each start reserves its `flow_id` on
  the adapter's own peer, as `Peer::dispatch_flow_start` does (`FlowRuntime::start_flow_gated`;
  `Peer::reserve_flow_start`, `Peer::finish_flow_start`):
  - a start with a `flow_id` already used in the session, live or ended, answers `-31006` with
    `{"reason": "flow_id_in_use", "retryable": false}`;
  - the flow that holds the id stays untouched;
  - a start that fails returns its `flow_id` to the session.

  The dispatcher's `wmp.session.close` runs `Peer::close_session`, which forgets the session's flow
  ids. On `main`, the dispatcher and the headless start hand the start to the runtime directly
  (`main`'s `engine-adapter-wasm/src/dispatch.rs:148-155`, `engine-adapter-headless/src/api.rs:397`).
  There, a second start with a live flow's `flow_id` replaces the flow's runtime entry, its KV
  registry record and its authorization-code stash.
- wmp-core's flow registry raises its poisoned lock as `-32603` on each flow-start reservation
  (`wmp-core/src/registry.rs`, `Registry::write_lock`). A start's reservation, its end and a
  move's reservation each answer `-32603` then. `main` answered such a start `-31006`
  `flow_id_in_use` (`main`'s `wmp-core/src/registry.rs:275`). `main`'s end of a reservation
  skipped the poisoned lock (`main`'s `registry.rs:428`, `:450`).
- The flow runtime refuses a start that would replace a live flow (wmp-core §6.2;
  `engine-core/src/runtime.rs`, `FlowRuntime::start_flow`). A live flow is in the runtime's memory,
  or in its KV registry under a registered family. The refusal is `-31006` with
  `{"reason": "flow_id_in_use", "retryable": false}`, and the runtime writes nothing. The check
  covers a flow from before a page reload, which the new peer's registry does not know. The
  peer's registry stays the one rule for ended flows. On `main`, a start after a reload with a
  waiting flow's `flow_id` replaces the flow's registry record and its stash.
- A flow id is scoped to its session (wmp-core §6.2; 6a3a153e). The engine runtime keys its
  flows, its KV registry, the authorization-code stash and the notification contexts by the
  session and the flow id. An action from another session answers `-31006` with the reason
  `flow not found`. An authorization answer is the one exception: it moves its flow into the
  answering session (`engine-core/src/runtime.rs`, `claim_authorization`).
  - The answering session must have the owner of the session that started the flow. The state
    index lies under that owner key, so the `state` binds to its owner (RFC 9700 §2.1, §4.7.1).
  - The answer's `state` must name the flow, and the flow's stash must wait for exactly that
    `state`.
  - An answer from a session of another owner gets the answer of an unknown `state`.
  - The move carries the flow's registry record and its stash. The old session then holds no
    flow, and the `state` moves nothing again.
  - The move reserves the flow's id in the answering session first (`Peer::reserve_flow_move`).
    The answering session then holds the id for good. A session that already used the id, live
    or ended, gets the answer of an unknown `state`. A move that leaves the flow in place returns
    the id.
  - The mini-wallet page returns from the authorization redirect in a new session. Its answer
    completes the flow there. The wasm, SDK and headless engines give every session one owner.

  `main` keys a flow by its id alone, so an action from any session reaches it.
  `engine_ports::Host::for_session` answers the host that asks the client of one session.
  `NotificationContexts::endpoint_for` takes the session. engine-adapter-server's `RemoteHost`
  keeps `main`'s `host_bridge::FlowSessions`, and answers no `for_session`.

#### The release candidate's WMP fixes that `main`'s code replaced

The merge of `main` kept `main`'s WMP code. These fixes of the release candidate do not ship.
Each one waits for Leif Johansson:
- The DPoP proof's RFC 5280 path to an anchor of `ENGINE_DPOP_TRUST_ANCHORS_PEM` (fix/dpop-verify
  d23d8821, 0a531686). #362's `DpopVerifier::with_anchors` checks a pinned root and each link.
  `EngineServer` sets no anchor (`engine-adapter-server/src/lib.rs:297`, `:400`).
- The refusal of every DPoP proof on a deployment without anchors or without `ENGINE_PUBLIC_URL`,
  and the challenge's `error_description` that named the failed check (d23d8821).
- The DPoP leaf's keyUsage `digitalSignature` and extKeyUsage `clientAuth` checks (RFC 5280
  §4.2.1.3, §4.2.1.12; 03a1a4b2).
- The `-32602` refusal of a `params` or `wmp` member given as an array (wmp-core §3.1, §3.2;
  03a1a4b2).
- The anonymous create under an invitation nonce whose bearer token fails (wmp-invitation §4.2
  step 6; f9e88966). `main` answers `401`.
- `InvitationStore::probe`, which `GET /readyz` read beside the session store (3621b956).
- `wmp_core::session::Rotation`, the one owner of the token rotation rule (1e3af8bd).
- The refusal to sign an invitation for an `x509:san` sender, and the `SignatureRefusal` of
  `InvitationKey::verify` (119464c7).
- `InvitationKey::jwk`, the JWKS entry built once (744d80f5).
- The MCP tools' `-32602` for a `wmp.session_id` that is no string (744d80f5). `main` reads it as
  no session (`engine-adapter-server/src/mcp_tools.rs:195`).
- `POST /wmp/invitation`'s `-32700` for a body that is no JSON, and its `-32602` for a member of the
  wrong type or a `ttl_secs` that is not positive (7d81465a). `main` refuses a body that is no
  JSON object with `-32602`. It mints with the default TTL for a `ttl_secs` that is no positive
  integer.
- `InvitationStore::consume`'s `Result<Option<Invitation>, _>` and `validate_invitation_nonce`
  (cf7638df).
- The typed `InvitationError` variants, and every store's refusal of an invitation without a
  readable `expires_at` (wmp-invitation §2.1; 2ac9fdfb). `main` reads an invitation without
  `expires_at` as unexpired, and one with an unreadable `expires_at` as expired
  (`wmp-core/src/invitation.rs:117`). Its Valkey store keeps either for an hour
  (`engine-adapter-server/src/valkey_stores.rs:411`; `main`'s `:357`).
- `ENGINE_SWEEP_INTERVAL_SECS` and `EngineServer::spawn_sweeper` (8f8086d1, 86e72b72). `main`
  sweeps every 60 s through `spawn_lifecycle_sweeps`.
- `ValkeySessionStore`'s sorted-set index `engine:session-expiry`, with one `ZREMRANGEBYSCORE` per
  sweep (8f8086d1, bff3a9de).
- `ValkeySessionStore::create_if_absent` with `SET NX`, `update_if_present` with `SET XX`, and
  each Valkey key's expiry one second after its record's (eae56626).
- `Valkey::run`, which ran each Valkey command inside a Tokio runtime of either flavour (60e0484e,
  79cab928, ea391a06). `main`'s outbox calls `Handle::block_on`, which panics inside a runtime
  (`engine-adapter-server/src/valkey_outbox.rs:268`).
- `wmp_core::jcs::canonical_bytes`, the RFC 8785 form through serde_jcs (42e95eea).
  `main`'s `ProofPayload::canonical_bytes` writes `ath` last, where RFC 8785 §3.2.3 sorts it first
  (`wmp-core/src/proof.rs:67`).
- engine-adapter-server's `Host::for_session` (6a3a153e). `main`'s `host_bridge::FlowSessions` keys
  a flow's session by the flow id alone (`engine-adapter-server/src/host_bridge.rs:96`; `main`'s
  `:93`).
- A session clock that cannot read the time answers an error (874a1692). `main`'s `system_clock`
  logs the failure and answers unix time 0 (`engine-adapter-server/src/handler.rs:1112`). An
  expired session then passes the expiry checks of the peer, the MCP tools and the session
  service.
- `FileInvitationStore::open` refuses a file that does not read or parse (dc15060b). `main` logs
  it and starts empty (`wmp-core/src/invitation.rs:766`).
- The server stops its start on an invitation key that does not generate (dc15060b). `main` logs
  it and runs without the invitation endpoint (`engine-adapter-server/src/lib.rs:234`, `:357`).
- The invitation store's path passes as a path (dc15060b). `main` turns a non-UTF-8 persistence
  directory into the empty path (`engine-adapter-server/src/lib.rs:476`).
- An invited session admits its invitee's later requests through one named owner key,
  `invitation:<nonce>` (9b8cf36e). `main` keys the session to the user `inv:<nonce>`, or to the
  empty key in tenant mode (`engine-adapter-server/src/handler.rs:337-341`). Its handler refuses
  the invitee's later requests, which carry no credential (`handler.rs:243-282`).
- The peer checks the owner of every request that names a session (ffa6c716). `main` checks the
  owner in the engine handler's methods (`engine-adapter-server/src/handler.rs:243-282`).
- The group registry keeps each group's members in join order (b53fd380). `main` keeps them in id
  order, while its fan-out's comment promises join order
  (`engine-adapter-server/src/groups.rs:25`).
- A message id that the entropy source cannot mint fails the delivery (416203d2). `main` logs the
  failure and mints from zero bytes (`engine-adapter-server/src/handler.rs:1160`). Its mailbox
  then drops each later delivery as a repeat (`mailbox.rs:94`).
- A failed `wmp.message.deliver` request answers an error (416203d2). `main`'s handler returns
  nothing, and the peer answers `{}` (`wmp-core/src/peer.rs:931`; `main`'s `:925`).
- A close whose delete fails answers `-32603` (db328d08). `main` discards the delete's error
  without a log (`wmp-core/src/sessionservice.rs:431`).
- An MLS group create that names no session is refused (37181108). `main` records the group under
  the empty session id (`wmp-mls/src/engine.rs:230`, `:253`).
- A `wmp.mls.group.update` request whose commit does not process answers the error (eee0e384).
  `main` reads the update as a notification, drops the failure and answers `{}`
  (`wmp-mls/src/engine.rs:360`).
- One script appends each event to the Valkey outbox (265c3ef6). `main` sends `INCR`, `RPUSH`,
  `LTRIM` and `PUBLISH` as four commands, so concurrent writers can log ids out of order
  (`engine-adapter-server/src/valkey_outbox.rs:266`).
- Each Valkey client reconnects, sends each command once and times out, and the outbox's
  listener resubscribes (74e2e70c). `main` builds each client without a reconnect policy or a
  timeout (`engine-adapter-server/src/valkey_outbox.rs:66`, `:121`; `valkey_stores.rs:51`).
- Each Valkey connection runs one worker thread (964ad102). `main` builds a runtime of one worker
  per core for each outbox and store, and never drops it
  (`engine-adapter-server/src/valkey_outbox.rs:59`; `valkey_stores.rs:44`).
- The Valkey outbox drops an idle broadcaster and logs each listener failure (60e0484e). `main`
  keeps every broadcaster, and its listener stops without a log
  (`engine-adapter-server/src/valkey_outbox.rs:118-129`, `:148`, `:168`).

#### Defects and open points in `main`'s WMP code

These points wait for Leif Johansson, and this release changes no code for them:
- V14: a store read that fails in `wmp.session.close` runs no close hook and reports nothing
  (`wmp-core/src/peer.rs:1678-1686`; `main`'s `:1594`). The review's scenario: "the first read
  fails transiently; `session_close` removes the session; the second read answers `Ok(None)`;
  flows are forgotten and no close hook runs".
- The closed-set refusal's shape. The 17 `flow-select-credentials-refused-*` vectors end the
  parent flow with `wmp.flow.error` `-32602` and report `access_denied`. `main` answers the
  action `-32602` with `data.reason`, and the flow keeps running
  (`engine-adapter-server/src/handler.rs:1029`, `:1319`).
- The `query_id` membership check, which the vectors give the orchestrator. `main` checks the
  form and the repetition alone (`engine-adapter-server/src/handler.rs:1362-1369`). On the server,
  the OpenID4VP family answers every action `-32601` (`engine-oid4vp-legacy/src/lib.rs:898`).
- #362's anchors, `jti` cache, chain bound and principal gate take no configuration. `EngineServer`
  builds `DpopVerifier::new()` (`engine-adapter-server/src/lib.rs:297`, `:400`). Only tests call
  `PrincipalGate::admit` (`wmp-core/src/principal_gate.rs:73`).
- #362's 5517f659 rewrites `crates/wmp-mls/tests/vectors/wmp-mls-interop.json`. `main`'s earlier
  28e688b9 had reverted another rewrite of the file, which a local suite run had made.
- engine-adapter-wasm's dispatch and the SDK's in-process `flow_action` skip the closed-set check
  of `select_credentials`, as `main` does (`engine-adapter-wasm/src/dispatch.rs:231`;
  `engine-adapter-sdk/src/engine.rs:437`).
- `Mailbox::poll` finds `since`'s position in the whole box, then skips that many entries of the
  list without the acknowledged ones (`engine-adapter-server/src/mailbox.rs:125-143`). A client
  that acknowledges entries, then polls with `since`, loses as many unacknowledged entries.
- Does a child flow's `wmp.flow.cancel` with `user_cancelled` mean a decline
  (`wmp-core/src/methods.rs:641`)? The host bridge reads every child cancel as a failure
  (`engine-adapter-server/src/host_bridge.rs:375`, `:448`). `signing_key` alone reads it as no
  key, as `main` did.
- What should a `wmp.flow.start` answer's `wmp.version` carry? Each flow family answers
  `Metadata::default()`, so the version is "" (`engine-core/src/oid4vci/mod.rs:615`, `:646`;
  `engine-oid4vp/src/flow.rs:128`). The runtime passes it on (`engine-core/src/runtime.rs:494`).
- Does one constant principal fit WMP's model? The page drives the WMP methods as `wasm-wallet`,
  without TAC (`engine-adapter-wasm/src/dispatch.rs:26`, `:354`).
- `SessionService::new` reports a missing entropy source as `ConfigError::MissingStore`
  (`wmp-core/src/sessionservice.rs:207`; `main`'s `:207`). `ConfigError` is not
  `#[non_exhaustive]`, so a `MissingEntropy` variant breaks each exhaustive match outside wmp-core.
- The peer's flow registry keeps the used `flow_id`s in memory (`wmp-core/src/registry.rs`,
  `used_flows`, as on `main`). A session can outlive its peer. A page reload resumes the session
  from the page's `kv`, and Valkey sessions outlive a server restart. The new peer starts without
  the ids of the session's ended flows. A start may then reuse an ended flow's `flow_id`, which
  wmp-core §6.2 refuses.
- No WMP document defines the host bridge's `sign` ask. WMP Core §6.4 gives the `sign` flow's
  params as `action`, `nonce`, `audience` and `payload`, with `action` REQUIRED. `main`'s ask
  carries none of them (`main`'s `engine-adapter-server/src/ports.rs:244-261`).
- Should a wallet accept a string `transaction_data_hashes_alg`? The sources disagree:
  - The WMP vector `hash_alg_string` says "some verifiers send a bare string; tolerated on input"
    (wmp cd8b596, `vectors/openid4x/transaction-data-hashes.json:78`).
  - OpenID4VP 1.0 §B.3.3.1 defines the member as an array of strings.
  - The core refuses the string (`siros-openid4vp/src/hash.rs:432`).
  - The legacy path reads the string as a list of one (`engine-adapter-headless/src/legacy.rs:215`).
    A TS12 request restarts there (`engine-oid4vp/src/ts12.rs:10-12`). A test drives that route
    end to end (`engine-adapter-headless/tests/transaction_binding.rs`).

### Security

- A secret stays out of every `Debug` text (privatedata-spec 5A.2: a Secret Value is never logged).
  These records write `<redacted>` for it:
  - engine-core's `CredentialResponse` and `CredentialEntry`, for a delivered seed;
  - engine-core's `EphemeralResponseKey`, for the private JWK of the engine-held response key;
  - engine-ports' `DecryptCredentialResponseResult`, `SeedResult` and `ProofParams`;
  - the SDK's `DecryptCredentialResponseResult` and `ProofJob`.
- A delivered nym_auth seed that the receipt check cannot judge is an error (privatedata-spec
  5A.2: "The wallet MUST verify the commitment … before storing the seed"):
  - siros-zkp-catalogues' `seed_opens` and `pattern::receipt::seed_commits` answer a `Result`.
    The error names the missing attestation or the reader's refusal.
  - `SeedLocation` names nym_auth's seed locations: `bsc` and `psc` in either layout, and the v1
    items' `ssc`. `SeedLocation::opens` checks an opening there, `psc` included.
  - siros-zkp-req-wasm's `seedCommits` throws its refusal shape where it answered `null`.
  - The mini-wallet stores a delivered seed only when the check answers `true`.
  - engine-core checks each delivered nym_auth seed against its credential before the
    completion hands it to the host: an `opening` at a seed location, in the response's
    `auxiliary_data`, an object of `credentials` or `credential_metadata`, and each value of the
    legacy `org.siros.secret_seed`. A seed that opens no commitment, or that the check cannot
    judge, fails the issuance as `CredentialError::Seed`. Every other entry passes to the host,
    which recognises its type.
  - A Deferred Credential Response that carries the legacy `org.siros.secret_seed` is refused,
    encrypted or not, as privatedata-spec 2.5 §5A.2 requires of the member it defines.
- **A signed Credential Issuer Metadata may name its key by `kid` or `trust_chain`** (OpenID4VCI
  1.0 §12.2.3: "JOSE header parameters like x5c, kid or trust_chain"):
  - The engine asks the PDP about the issuer, with the `kid` as the key and the header's
    `trust_chain` in the context. The PDP verifies the Trust Chain.
  - The key is the one the `kid` names in the issuer's federation metadata that a trusted answer
    states (`openid_credential_issuer`, OpenID Federation for Wallet Architectures draft 06
    §6.3). siros-federation's reader picks it, with the `openid_federation` prefix's refusals.
  - The signature must verify under that key before the metadata counts. The trust decision
    then receives the key, under the same chain.
  - A `trust_chain` without `kid` is refused (Appendix F.1), and so is a stated private key.
  - A `signed_metadata` member's `kid` without a `trust_chain` resolves in its document's own
    `jwks`, else its fetched `jwks_uri`, as go-wallet-backend resolves it
    (`pkg/issuermetadata/resolver.go:672-740`). The `kid` must name one signing key of that set.
    The signature must verify under it, and the trust decision judges exactly that key as the
    signer. A PDP that distrusts it refuses the issuer.
  - A header that names its key by `x5u` or `jku` alone is refused, as before. HAIP 1.0 §4.1
    requires `x5c`.
- **The issuer's trust decision judges each key set for what it vouches for**, one PDP
  evaluation per set:
  - the signer of a signed metadata, always;
  - the IACA certificates, when the offer holds an `mso_mdoc` configuration, or when neither the
    signer nor the JWK Set applies;
  - the JWK Set, when the offer holds a configuration of another format, or when neither the
    signer nor IACAs apply.

  The issuer is trusted when each evaluation trusts it. go-wallet-backend's engine judges one set,
  the first of the IACAs, the signer and the JWK Set.
- **An mdoc issuance sends the issuer's IACA certificates to the PDP**:
  - An offer that holds an `mso_mdoc` configuration fetches the issuer's `mdoc_iacas_uri`, under
    the issuer metadata's 10 MB limit. No published specification defines the member. The
    engine reads go-wallet-backend's document, `{"iacas": [{"certificate": <base64 DER>}]}`.
  - Each certificate must decode as base64 and parse as DER X.509. The PDP receives each in
    standard base64 in `mdoc_iacas`.
  - The IACAs replace neither the signer of a signed metadata nor the JWK Set of a mixed offer.
    go-wallet-backend's engine sends them in place of both, so its PDP judges no key that
    verified the metadata.
  - A failed fetch, a status other than 200, a body over the limit, a malformed document and an
    empty list each refuse the flow before the PDP is asked.
- **The issuer's trust decision reads each key the unsigned metadata publishes**, as
  go-wallet-backend's engine reads them (`internal/engine/oid4vci.go:1936-1998`):
  - The JWK Set is the issuer's `jwks`, else its `jwks_uri`, else a configuration's `jwks` or
    `jwks_uri`.
  - The engine fetches a `jwks_uri` under the issuer metadata's 10 MB limit. The PDP receives the
    fetched JWK Set in place of the URI text.
  - A source that is no JWK Set refuses the flow before the PDP is asked. So does a fetch that
    fails, answers a status other than 200, exceeds the limit or holds no JWK Set. Go logs such a
    failure and takes the next source.
  - The entitlement evaluation receives the signer, else the JWK Set.
  - engine-adapter-server sends a JWK Set's keys as the AuthZEN resource's key array, as
    go-wallet-backend's `NormalizeJWKS` flattens one.
- **siros-mdoc never discloses nym_auth's `bsc` and `psc` (nym_auth rulebook, "Non-disclosure")**:
  - An `mso_mdoc` query that asks for `bsc` or `psc` of `eu.nym_auth.v1` is invalid
    (`invalid_request`, `Undisclosable`). A PID in the item layout carries both beside its other
    data elements, which it still presents.
  - No `mso_mdoc` query matches a credential of `docType` `eu.europa.ec.eudi.nym_auth.1`, with or
    without `claims`. In the decoy-digest layout its MSO's digests are `bsc` and `psc`.
  - The engine's legacy OpenID4VP flow applies both rules through siros-mdoc's `NonDisclosure`.
    It answers a query for `bsc` or `psc` with `invalid_request` once the End-User acts. It drops
    the host's match for a query of the nym_auth `docType`.
- **The OpenID4VCI flow verifies signed Credential Issuer Metadata before it reads it (#364)**:
  - A document served as a JWT and a `signed_metadata` member must verify with ES256 (HAIP 1.0 §7).
    The key is the header's `x5c` leaf, else its `jwk`.
  - `sub` must equal the Credential Issuer Identifier, and `iat` must be present (OpenID4VCI 1.0
    §12.2.3).
  - A served document's `typ` must be `openidvci-issuer-metadata+jwt` (§12.2.3).
  - A document served as `application/openidvci-issuer-metadata+jwt` (Appendix G.6.3) or
    `application/jwt` (§12.2.2) is the signed form, and so is the older
    `application/openid-credential-issuer+jwt`. The `Accept` of a policy that asks for the signed
    form names all three, and a `Content-Type` matches one by its type and subtype (RFC 9110
    §8.3.1).
  - `require-signed` refuses a document whose signature is absent with `FormRefused`. A signature
    that does not verify is refused first, under every policy.
  - A member must carry `iss` and must not nest `signed_metadata` (OpenID4VCI draft 13 §11.2.3).
  - A passed `exp` or a future `nbf` refuses it (RFC 7519 §4.1.4, §4.1.5).
  - A failure answers `SignedVerificationFailed` with the broken rule under every `metadata_type`
    policy. The engine never falls back to the plain values.
  - The member's verified values replace the plain values of the same name.
  - The PDP receives the key that the signature verified under. A key that the payload names
    never replaces it.
- **The DPoP per-request proof is verified (wmp-core §4.4.8)**:
  - The ES256 or ES384 signature must verify under the key of the `x5c` leaf. The leaf's
    validity window must enclose the server's now.
  - The `x5c` chain holds at most `DpopVerifier::max_chain_len` certificates,
    `DEFAULT_MAX_CHAIN_LEN` (4) by default. The server offers no setting for it.
  - `DpopVerifier::with_anchors` sets the `wmp_core::anchor::Anchor`s (§8.2.2). The chain must
    then end in an anchor's pinned root, and each link's signature must verify. The leaf's SAN
    identifiers must sit inside that anchor's entries.
  - `EngineServer` builds `DpopVerifier::new()`, which holds no anchor. The proof then shows the
    possession of the leaf's key alone.
  - The principal is the first SAN URI of the leaf.
  - The server checks `htm`, `htu`, `iat` within 30 s, and `jti` replay through the verifier's
    `JtiCache`. `EngineServer` uses the in-process `MemoryJtiCache`.
  - `htu` names the route under the request's `Host` or under `ENGINE_PUBLIC_URL`.
  - `sid` must name the session the request names. A `wmp.session.create` proof may leave it out.
  - A failed check answers `401` with the challenge `DPoP error="invalid_dpop_proof"` and the
    `algs` the server verifies (RFC 9449 §7.1). A replay cache that cannot answer gives `503`.
- **The engine's OpenID4VP flow holds each reply for the End-User (OpenID4VP 1.0 §15.4.1, #336)**:
  - On the core path, only the consent or the End-User's act on a held error releases a reply.
  - The legacy flow holds its registration refusal, its unmatched query and its consent policy's
    refusal until the End-User acts, when the host answers `request_act`.
  - #336 stays open on engine-adapter-server. The server runs `main`'s path (decision O1), and
    its host bridge answers no `request_act`, so the three refusals leave at once. The server
    moves when Leif Johansson decides the WMP replay (O1).
- **The engine checks the holder's signature (siros-presentation's `Sign::verified`, a426d3fc)**:
  the core's `SignAsk` carries the credential's holder key (`HolderKey`): an SD-JWT VC's
  `cnf.jwk`, or an mdoc's encoded `deviceKey`. engine-oid4vp checks the host's signature under it
  before the core reads it, through engine-host-match's `signature`, for every algorithm the
  formats register: ES256, ES384, ES512, ESP256, ESP384, ESP512, ESB256, ESB320, ESB384, ESB512,
  ES256K, EdDSA, Ed25519, Ed448 and the three ML-DSA sets. A signature that does not verify ends
  the flow with an error, and no presentation leaves. The registration refuses a bound credential
  whose holder key the check cannot read, such as a device key off its curve
  (`ProjectionError::HolderKey`). An item-layout credential's `zkp_req` form asks ES256 under its
  device key. Another device key leaves that form out (`RefusedForm::ZkpReq`), and the credential
  registers under `mso_mdoc`. The nym_auth rulebook requires a P-256 device key ("Item layout").
  siros-testkit's stand-in issuers bind a P-256 or P-384
  credential to its test holder keys (`siros_testkit::holder`), and `issue_bound` binds one to a
  key the test made.
- **The legacy OpenID4VP flow authenticates what it trusts**:
  - The PDP receives only a key that the request's signature verified under. An unsigned request
    gives no key, and the PDP judges its identifier alone. A signed request whose prefix yields no
    key is refused, and so is a DID request whose resolution fails (#332).
  - A signed request under a bare `http(s)` client id is refused. A request that declares
    `client_id_scheme=redirect_uri` must use its client id as its endpoint (#333).
  - A Verifier Attestation must carry §12's `typ`, be inside `exp`, `iat` and `nbf`, list the
    request's endpoint in `redirect_uris`, and verify under the `x5c` leaf or under the key its
    issuer's Permit gives (#334).
  - A DID request's `kid` names one verification method of the client id. The request verifies
    under that key alone, and `authentication` or `assertionMethod` must reference it (#335).
  - A Request Object verifies under an asymmetric JOSE algorithm alone: ECDSA, RSA or EdDSA
    (RFC 8725 §3.1). An HMAC Request Object verified under a key that a DID document publishes,
    so anyone could sign one.
- **One session per request (wmp-transport §4.5)**: the `Wmp-Session-Id` header and the body must name the same session, else `-32602`.
- **A bearer token that fails validation answers `401` (wmp-transport §4.3.1)**, with the RFC 6750 `invalid_token` challenge. So does an `Authorization` header with neither scheme. A create that carries an invitation nonce answers `401` as well.

### Added

- siros-zkp-req-wasm's `reviewZkpReqRequest` reviews a `zkp_req` credential query before the
  host holds a credential (#225). It answers the options, or the first rule the query breaks and
  where. siros-zkp-req's `review_request` and the `zkp_req` plug-in read each request with one
  function, `read_request`.
- siros-zkp-req-wasm's `jobSystem` names the system of a job of the engine's `prove` ask. A page
  loads that system's prover before it calls `ZkpProvers.answer`. A refusal of
  `ZkpProvers.prove` names the job's system in a `system` member.
- The sign ask's `purpose` names what `to_sign` is, so a key store can refuse any other bytes.
  engine-ports' `SignPurpose` has one variant per kind of signed artifact:
  - `key_proof`: the OpenID4VCI key proof (OpenID4VCI 1.0 Appendix F.1);
  - `client_assertion`: the RFC 7523 client assertion;
  - `dpop_proof`: the RFC 9449 DPoP proof;
  - `sd_jwt_key_binding`: the SD-JWT Key Binding JWT (RFC 9901 §4.3);
  - `mdoc_device_authentication`: the mdoc device signature (ISO/IEC 18013-5 §9.1.3.6);
  - `zkp_statement`: the `zkp_req` statement (nym_auth rulebook, "Binding").

  Each variant documents its bytes: a JWS Signing Input with its header's `typ`, or the COSE
  `Sig_structure` of DeviceAuthenticationBytes. The engine sets the purpose at each call site, and
  the bytes stay as they were.
  - siros-openid4vp's `SignAsk` names the format that asks it, and the core checks that name
    against the query's format. engine-oid4vp names a presentation's purpose by that format.
  - engine-adapter-wasm's `SignParams` and the SDK's UniFFI `SignParams` carry the purpose. A host
    that ignores it signs as before.
  - engine-adapter-headless signs `key_proof` and `client_assertion` alone, and checks their JWS
    header's `typ` and `alg`. The wasm mini host signs each purpose with its own key alone.
  - engine-adapter-server's WMP `sign` ask keeps `main`'s members, without the purpose.
- siros-brainpool verifies ECDSA on brainpoolP320r1 and brainpoolP512r1 (RFC 5639 §3.5, §3.7).
  ISO/IEC 18013-5 lists both curves for an mdoc's device key, and no RustCrypto crate implements
  either.
  - It builds each curve as RustCrypto's bp256 and bp384 0.14 do: primefield's field elements,
    primeorder's point arithmetic and ecdsa's verification, at the versions the lock holds.
  - Wycheproof's vectors gate it, vendored under `crates/siros-brainpool/tests/data/wycheproof/`.
    Each of the 431 valid cases verifies, and each of the 617 invalid cases is refused.
  - engine-host-match's holder check verifies a device key on either curve. The key signs under
    ES256, ES384 or ES512 (RFC 9053 §2.1), or under its curve's ESB320 or ESB512 (RFC 9864 §2.1).
  - A credential bound to either curve registers and presents, as on `main`.
- OpenID4VP 1.0's `redirect_uri` Client Identifier Prefix (§5.9.3) on the core path. `main`
  refuses it on both of its paths.
  - siros-openid4vp's `RedirectUri` is a core component the registry takes
    (`RegistryBuilder::redirect_uri`), and engine-oid4vp registers it.
  - The core reads an unsigned request by URI under the prefix: its parameters by value, or an
    Unsecured JWS Request Object by reference (RFC 7519 §6). `UriArrival::of` reads either form.
  - The answer goes to the Client Identifier's original part. A `response_uri` or `redirect_uri`
    the request names must equal it (`Unauthenticated::RedirectEndpoint`, A12).
  - A signed request under the prefix is refused, finally (A15): "Requests using the redirect_uri
    Client Identifier Prefix cannot be signed". `UriArrival::Refused` refuses one by value in
    `request`, from the link and from the parameter form.
  - `OriginPolicy` covers the Client Identifier as it covers an unsigned DC API request's Origin.
    The engine evaluates it, so the deployment's registration policy reads the flow.
  - The Verifier is `VerifierId::RedirectUri`. Width rule A2 keeps restarting a bare `https`
    Client Identifier and the drafts' `client_id_scheme=redirect_uri` on `main`'s path.
- The Response Mode `direct_post.cwt` (zkp_req §6.2), which `main`'s zkp_req answered with:
  - siros-zkp-req's `DirectPostCwt` (feature `direct-post-cwt`) POSTs an `application/cwt`
    `COSE_Encrypt` of §6.1's CBOR Authorization Response. A `ZkpPresentation` is the map itself.
    An error is the CBOR error map, sealed the same way, or the plain form on a route with no key.
  - siros-openid4vp's `sealing_mode` registers a mode that seals itself under its own statement
    (`ModeHost::sealer`, `Encrypting::Own`). The core binds the key to the session, so
    `jwkThumbprint` names the key the wallet encrypted to.
  - `Presentation::cbor` makes a presentation of a CBOR item; JSON carries its base64url.
    `Presentation::json` replaces `as_str`.
  - engine-oid4vp registers the mode on the core path, sealed by its `CwtEncrypt` module:
    ECDH-ES + HKDF-256 to the Verifier's P-256 key, A128GCM, A192GCM or A256GCM.
- The registration of an app's stored credential, as `request_wallet` answers it: engine-host-match's
  `register`, with the display metadata the app resolved (`Resolved`). engine-adapter-sdk exports
  it as `register_credential` over UniFFI, and engine-adapter-wasm as `registerCredential`. Each
  answers the credential under every format it registers in: engine-adapter-sdk's
  `Registered { credentials, refused }`, engine-adapter-wasm's `{registered, refused}`. Each
  answers none for a format the core path holds no plug-in for. A credential that does not
  register is unusable: the answer gives the reason, and the app's other credentials register
  (design decision 22). `registerCredential` refuses a member that `StoredCredential` does not
  declare, with serde's "unknown field" reason (a3226260). A credential registers under
  each format it presents in, all of one id (nym_auth rulebook, "Non-disclosure"):
  - a credential of the nym_auth `docType` under `zkp_req` alone;
  - an item-layout mdoc of another `docType`, such as a PID with `bsc` and `psc`, under
    `mso_mdoc` and `zkp_req`. A plain `mso_mdoc` query presents its other data elements, as
    `main` did.
  The core's wallet holds each id once under each format, and the seed ask names only a
  credential that a `zkp_req` query chose.
- The npm package declares its JS surface in TypeScript: `WasmEngineConfig`, the host's
  callbacks with each ask and answer in engine-ports' serde shapes, the PDP, the flow stash,
  the fetch request and answer, and `registerCredential`'s `StoredCredential` and
  `Registration`. The constructor takes `WasmEngineConfig`, and `request` answers
  `Promise<unknown>`.
- engine-adapter-sdk exports the wire of an app's `zkp_req` prover over UniFFI.
  `decode_proof_job` reads the job of `ProofHost::request_proof` into a `ProofJob` record, each
  value checked as siros-zkp-catalogues' `ProofJob::decode` checks it. `encode_proof_answer`
  writes a `ProofAnswer`, a proof or a `ProverRefusal`, as `ProofAnswer::encode` writes it.
- engine-adapter-sdk answers the issuance asks the browser engine answers. The optional callback
  interface `IssuanceHost` answers `request_key_attestation`, `request_holder_commitment` and
  `request_auxiliary_data`, each JSON text in engine-ports' shape. Each constructor takes it as
  `issuance`, which defaults to none; an engine without it answers each ask `Unsupported`.
- engine-ports' `KeyValue` answers `KeyValueError` when the store fails. The page's `kv` callbacks
  that throw or reject, and an in-memory store whose lock is poisoned, answer it:
  - the issuance's authorization-code stash and its state index fail the flow;
  - the runtime's flow registry answers `-32603` to `wmp.flow.start`, `wmp.flow.action` and
    `wmp.flow.cancel`, and records the flow before its family runs. A notification reports the
    failure on the telemetry port as `kv_failure`;
  - the browser engine's session records answer `-32603` to the session method.
- engine-adapter-sdk raises each failure where it detects it:
  - `create_engine`, `create_engine_with_presentation` and `create_engine_with_proofs` throw
    `SdkException.Cannot` when the engine cannot be built. The fallback engine, which answered
    every flow `-31005`, is gone. A Swift caller adds `try`.
  - An unknown `consent_check` fails the construction, as the Go engine refuses it at startup.
    The empty value is warn. engine-ports' `ConsentCheckMode::parse` answers `None` for an
    unknown value. The SDK and the page's `policy.consentCheck` both read through it.
  - A JSON member of an app's answer that is no JSON fails the ask: a signing key's `jwk`, a
    response-encryption key's `public_jwk`, a decrypted credential response, and the PDP's
    `context`.
  - An empty `jwk` is no key, as on `main`. The released Kotlin SDK 0.31.0 and Swift SDK 0.23.0
    answer it when the wallet holds no key. Each other member's empty text fails the ask: no
    released SDK sends it.
  - `SigningKeyResult`, `AvailableCredential`, `CredentialSelectionParams` and
    `EvaluationResponse` convert to their engine-ports records through `TryFrom`, where `main` had
    `From`. A JSON member that does not parse fails the conversion with its `serde_json::Error`.
    `main`'s `From` read it as `null` or as absent. `SigningKeyResult`'s empty `jwk` converts to
    `null`.
  - An exception outside `SdkException` in an app's callback answers `SdkError::Internal`.
- The browser engine runs the web wallet's flows that the Go engine runs (the web plan's gaps):
  - engine-adapter-wasm's `policy` member sets the deployment policies, each a setting of the Go
    engine: `metadataType`, `requireAuthorizationResponseIssuer`,
    `opportunisticRequestEncryption`, `consentCheck`, `registrationPolicy` and
    `issuanceSelection`. engine-core's `Ports` carries the three it lacked, and a `require-*`
    metadata policy refuses the other form (G8).
  - Its optional `credentialSelection` callback answers the End-User's choice among the offered
    configurations (G7), and `pdp.resolve` resolves a DID-identified Verifier (G2).
  - It keeps each WMP session's record in the page's `kv`. After a page reload,
    `wmp.session.resume` restores the session, and its authorization-code flow resumes. The
    code exchange deletes the flow's stash (G12).
  - An `attestation` key proof sends the host's Key Attestation, when the flow start's
    `proof_types` prefers it (OpenID4VCI 1.0 Appendix F.3). engine-ports adds
    `Host::request_key_attestation`, and engine-adapter-wasm the `keyAttestation` callback (G3).
  - Credential Auxiliary Data follows the nym_auth rulebook's current text: `commitment` with
    `sha-256` and `aes-128`, `value_digest`, `claim_value`, and the entries in each object of
    `credentials`. engine-ports adds `Host::request_auxiliary_data` for the `to_issuer` values.
    nym_auth's seed reaches the host's `seed` store (G4).
  - The engine recognises an `aes-128` commitment at nym_auth's seed locations alone: `bsc` and
    `psc` of `eu.nym_auth.v1` by `path` in a credential of any `docType`, and digests 0 and 1 by
    `value_digest` in nym_auth's `docType` (Credential Auxiliary Data §4.1.2; nym_auth 0.7,
    "Issuance of the seeds"). An item-layout PID issues with its seed.
  - The engine creates no `to_issuer` value. The host's `auxiliaryData` ask names every
    announced `to_issuer` entry, whatever its type, and the issuer receives only the entries the
    host answers. An optional entry the host leaves unanswered is omitted, and a `required` one
    fails the request (Credential Auxiliary Data §3: "A Wallet MUST ignore entries of an
    unrecognized `type`").
  - The Go engine's `org.siros.secret_seed` and `org.siros.holder_commitments` with `psc` carry
    over, with the `PSC_CONFLICT` relay. engine-ports adds `Host::request_holder_commitment`
    (G4).
  - A configuration whose `org.siros.secret_seed` advertisement is malformed is not offered
    (privatedata-spec 2.5, §5A.3). A malformed `org.siros.holder_commitments` advertisement keeps
    its configuration, whose request fails with the advertisement's error.
  - A `proof_types_supported` that is neither an object (OpenID4VCI 1.0 §12.2.4) nor an array of
    strings (draft 12 §10.2.3) refuses its configuration's request. The array form names the
    types. The engine read any other form as absent and sent a `jwt` proof. An `attestation`
    proof type whose `proof_signing_alg_values_supported` holds a non-string refuses too.
- engine-host-match registers a host's stored credentials as the core path's wallet, the
  credentials of its `request_wallet` answer. `store_wallet` reads a credential store and
  `state_wallet` the wallet state, of whose batches it registers the least-used instance (C5).
  Each credential carries siros-trust's Trusted Authorities values from its issuer chain, and
  whether the host holds its key and it is valid now. A nym_auth mdoc registers under `zkp_req`,
  and an item-layout mdoc of another `docType` under `mso_mdoc` too. Each answer is a `Projection`: a credential that does not register is unusable, listed with its
  reason, and the others register.
- The engine presents `zkp_req` on the core path for a host that proves (design §10.4, decision
  D2):
  - engine-ports adds `Host::proves` and the asks `request_seed` and `request_proof`, each
    `Unsupported` by default.
  - engine-oid4vp registers siros-zkp-catalogues' `zkp_req` format for a host that proves. It
    asks the chosen credentials' seeds after the End-User's authentication, and each proof after
    the device key signs. A host that does not prove keeps a request with a `zkp_req` query on
    the engine's own flow, once phase 1's request rules accept it and before any End-User ask.
  - engine-adapter-sdk adds the callback interface `ProofHost` and `create_engine_with_proofs`.
    engine-adapter-wasm reads the optional callbacks `seed` and `prove`.
  - siros-zkp-catalogues' `wire` gives a prover's job and its answer as deterministic CBOR.
    `ProofJob::decode` rebuilds and checks every value of a job. siros-zkp-req-wasm's
    `ZkpProvers.answer` answers a job on the wire in the browser's Web Worker.
- engine-oid4vp runs the engine's OpenID4VP flow over siros-openid4vp (design §10.4):
  - `Oid4vpFlow` dispatches each flow to the core path or to the engine's own flow, which
    engine-oid4vp-legacy holds. A request outside the core's width restarts on the own flow
    before any reply. Such a request is one signed under ES384, ES512, EdDSA or another `alg`
    outside HAIP's ES256 that the own flow verifies (width rule A7).
  - The engine implements the core's `Haip` and `RequestDecryption` over p256, jose-rs and
    aes-gcm.
  - `TrustService` is the seam for the deployment's PDP mapping. `PdpTrust` implements it over
    engine-trust-map and the `Pdp` port, under the deployment's registration policy. Under
    `enforce` the core path answers `access_denied`, as `main` does.
  - engine-adapter-sdk, engine-adapter-wasm and engine-conformance register the flow with
    `PdpTrust`, so the core path runs for a host that answers `request_wallet`.
- engine-ports adds the core path's asks `request_wallet`, `request_core_consent`,
  `request_authentication` and `request_act`, each `Unsupported` by default.
- engine-adapter-sdk adds `PresentationHost` and `create_engine_with_presentation`.
  engine-adapter-wasm reads the optional callbacks `wallet`, `coreConsent`, `authentication` and
  `act`; its mini host answers them when the page gives `wording`. engine-conformance gives
  `setup.wallet`.
- siros-openid4vp: `Prepared::need` states the authentication strength phase 2 needs;
  `RedirectTarget::response_code` reads §13.3's code; `Rejected::refusal` answers a rejection
  with `access_denied`.
- nym_auth 0.7 beside the v1 systems (milestone 9, Z2 to Z6):
  - a host obtains circuit artifacts through `CircuitSource`, and only a `Pinned` file reaches a
    loader;
  - the Longfellow backend reads the LFA2 archive and checks it against
    `systems/longfellow-nym_auth-0.7.md` §8;
  - the decoy-digest system `urn:circuits:sha256:218a72…` proves and verifies, with the `aes-128`
    pseudonym and the opening of `bsc`;
  - the attestation's layout selects the system;
  - the item layout's wallet side records its private positions, behind its unpublished pin.
- nym_auth 0.7's item-layout system `urn:circuits:sha256:8f4da417…` proves and verifies
  (`systems/longfellow-nym_auth-0.7-item.md`, nym_auth rulebook #12 at `f65ebd8`):
  - siros-zkp-catalogues pins `nym_auth_mdoc_v07_item.lfa2.zst`, its archive and each entry of
    §8, and `proving/scripts/fetch-artifacts.sh` fetches it;
  - siros-zkp-backend-longfellow builds §7.1's input vectors (`witness::item`), and
    `v07::V07ItemProver` and `v07::V07ItemVerifier` compose both circuits;
  - the item layout selects the system, a credential of any `docType` included;
  - the wasm's `loadLongfellowV07Item` and `obtainProver`, and the SDK's `circuit_artifact`,
    obtain it like the other systems.
- `siros-openid4vp::host::AnsweredContext::verifier` gives a format's phase 2 the Verifier the core
  authenticated: its id and the trust decision's facts.
- siros-zkp-catalogues' feature `plugin` is the `zkp_req` format plug-in of the core's flows:
  - phase 1 reads the query by zkp_req's, the catalogue's and nym_auth's rules, selects the system
    by the credential's layout, and draws the card;
  - phase 2 derives nym_auth's `verifier_id` from the authenticated Verifier, revalidates at the
    platform's clock, and asks for the device key's signature (D2). The signature resumes the
    step that asks the host's prover through a `FormatAsk`, and the answer gives a
    `ZkpPresentation`;
  - `NymSecrets` gives the seeds; `plugin::Registered` holds a nym_auth credential under `zkp_req`.
- siros-zkp-catalogues carries `main`'s zkp_req work on the core's crates:
  - the rulebook registry, the standard pattern and the nym_auth rulebook as config (#198);
  - the rulebook-declared features (G1), the generic `Prover<R>` and `ProofVerifier<S>` (G4),
    and the seed-path binding of the receipt check (G8);
  - each system's issuer and device curves from the circuit catalog, and signatures and keys
    that carry their algorithm;
  - `age_check`'s bound form (`ge`, `le`) and `proof_system_values` beside `proof_backend_values`.
- siros-zkp-req-wasm exposes the presenter chain to JS (`ZkpPresenter`, #45), with the prover's
  pin-retry contract.
- Each host that proves obtains its circuit artifacts through `CircuitSource`, and only a
  `Pinned` file reaches a loader (`systems/longfellow-nym_auth-0.7.md` §8):
  - siros-zkp-req-wasm's `obtainProver` reads a Cache Storage cache, then the page's mirrors.
    `ZkpProvers.add` holds its answer, and `ZkpPresenter.system()` names the selected system;
  - engine-adapter-sdk's `circuit_artifact` reads the app's `CircuitFiles` callbacks, then its
    `CircuitDownload`;
  - engine-adapter-server's `circuits::CircuitFiles` keeps the files in a directory.
- The mini-wallet's presenter takes `mirrors`, `cacheName` and `systems`. It obtains the prover
  of the system that `prepare` selects, and `circuitsUrl` locates the v1 Longfellow file.
- The wasm `seedCommits` judges a decoy-digest credential: the seed must open `bsc` (nym_auth
  0.7, "Issuance of the seeds").
- siros-mdoc's `SigStructure::digest_for` gives SHA-384 for ES384.
- `engine-trust-map` puts the core's trust questions to the engine's `Pdp` port in `main`'s
  request shape, and reads each answer as the core's `Decision`. Only a trusted answer gives
  `Permit`, and every error gives `Deny`. It applies `main`'s registration policy (issue #194) to
  the Verifier's evaluation: `off`, `notify` and `enforce`.
- `siros-direct-post` answers in plain `direct_post` (OpenID4VP 1.0 §8.2), as `main`'s engine
  does. A build registers its `DirectPost` with `mode` and `error_mode`, in place of the core's
  type, which carries errors alone. The mode POSTs the form of `vp_token`, `state` and each
  registered response parameter to the authenticated `response_uri`.
- engine-oid4vp's core path registers siros-direct-post's `DirectPost` for answers and errors. A
  `direct_post` request answers there in §8.2's form and stays on the core path.
- `siros-openid4vp::cbor::Written` reads a data item by `decode`'s rules and keeps each part's
  encoding as written (`Written::encoding`, `Content`). `distinct_map` takes its pairs too.
- `siros-openid4vp::cbor::Composed` writes a data item around held `Item`s, each in its
  encoding, its maps in their pairs' order. `Item::from(&Written)` holds a part as written.
- `siros-x509` implements `x509_san_uri` (OpenID4VP draft 22 §5.10.4), which `main`'s engine
  serves and wmp-openid4x §7.5 lists. A uniformResourceIdentifier of the leaf names the
  identifier, compared as RFC 5280 §7.4 requires, an IDN host in its ACE form (RFC 5891). Without
  `endpoints` in the decision, the `response_uri` is that URI (draft 22 §7.2). `X509Refusal::SanUriSyntax` and `X509Refusal::SanUri` name its
  rules (A5).
- `siros-testkit`'s `x509::Leaf` holds uniformResourceIdentifier entries (`uris`).
- `siros-did` implements the `decentralized_identifier` Client Identifier Prefix (OpenID4VP 1.0
  §5.9.3). The trust service resolves the DID through the Trust Registry Profile's resolution
  request, and its trust decision states the DID document. The request verifies under the
  `publicKeyJwk` of the verification method its `kid` names, which `authentication` or
  `assertionMethod` references (DID Core §5.3). `DidRefusal`
  names each refused rule (A5, A6).
- `siros-did`'s feature `mls` adds `DecentralizedIdentifierMls`, which reads `did:mls` (wmp-mls §9).
  The request verifies under its `x5c` leaf, and the trust service evaluates the leaf's
  `x509_hash`. `DidMls` reads WMP's Client Identifier `did:mls:<group>`, whose prefix is the
  drafts' `did`.
- `siros-attestation` implements the `verifier_attestation` Client Identifier Prefix (OpenID4VP 1.0
  §5.9.3, §12). The attestation verifies under its issuer's `x5c` leaf or the key the issuer's
  decision states, and the request under its `cnf` key. A decision on the Verifier, with the
  `cnf` key as its resource, gives its name and facts. `AttestationRefusal` names each refused
  rule (A5, A6).
- `siros-federation` implements the `openid_federation` Client Identifier Prefix (OpenID4VP 1.0
  §5.9.3). The trust service resolves the Entity. Its trust decision states the final metadata at
  `trust_metadata.metadata.openid_credential_verifier`, and that metadata replaces
  `client_metadata`. The request verifies under the metadata's key. Its `request_uris`,
  `response_uris` and `redirect_uris` constrain the endpoints. The Request Object holds OpenID
  Federation 1.0 §12.1.1.1's `sub`, `jti` and `exp` rules. `FederationRefusal` names each
  refused rule (A5, A6). Without its default feature `signed`, the crate declares the
  prefix alone, for a matcher's `RegistryBuilder::declared_prefix`.
- `siros-paso::scheme`, behind the feature `scheme`, renders another scheme's transaction data
  with PaSO's engine. A `Scheme` holds the scheme's settings:
  - the types it serves, a prefix or one identifier (`Types`);
  - its metadata's source, a registration's key or the deployment (`Source`);
  - its `LabelLimits`;
  - the Key Binding JWT claims or mdoc elements its presentation carries;
  - the request rules it adds to PaSO's (`Rule::{Hashes, OneEntry, OneCredential,
    OnePresentation, Reserves}`, refused as `SchemeRule`);
  - the payload requirements its metadata cannot state (`Requirement`).

  A type whose metadata holds a `payment` parameter is a payment type. `SchemeProfile` is the
  scheme's profile: PaSO's entry rules, the scheme's rules, each type the document lists rendered
  with PaSO's coverage under the Payment rulebook for a payment type and View's rulebook
  otherwise, and, under `resolve`, phase 2's https images. A matcher registers
  `SchemeProfile::new(Scheme { .. })` from literal settings.
- `siros-paso::scheme`'s metadata may give a claim a `value_template`, which interpolates the
  claim's own payload value as data: a placeholder naming a claim without a value type inserts a
  string as written and a JSON number as its exact decimal literal, and an
  `iso_currency_amount` writes each number at its currency's minor digits, refusing one with more
  (`NotCompatible::NumberDigits`, `NotCompatible::ValueTemplate`).
- `Number::decimal` reads a JSON number's exact decimal value (`Decimal`, with `literal` and
  `at_scale`); the claims kit writes a claim's number through it.
- `siros-paso`'s Payment rulebook carries its claims (`PaymentClaims`: the counterparty and amount
  its header shows, the claims its payload holds); PaSO's are `PAYMENT_CLAIMS`. A scheme's type
  presents as a payment when its metadata holds a `payment` parameter naming those claims.
- siros-paso's `Scheme` states its types (`Types::Prefix` or `Types::Exact`), its metadata's
  source (`Source::Registration` or `Source::Deployment`) and its `Requirement`s: a claim
  required while another is present or absent, which PaSO's metadata cannot state
  (`NotCompatible::Required`). `SchemeProfile::rendered` gives an entry's outcome.
- `siros-ts12` does the wallet's part of TS12 §4.3's four types: `urn:eudi:sca:payment:1`,
  `urn:eudi:sca:login_risk_transaction:1`, `urn:eudi:sca:account_access:1` and
  `urn:eudi:sca:emandate:1`. Each type is a PaSO metadata document under `types/`. `compose`
  writes the registration document `ts12` of an SCA attestation (TS12 §3) the wallet serves
  (`Served`): each served type's display definitions as PaSO metadata over its document, its
  `_uri` members replaced by the documents fetched. An e-mandate's `start_date` and `end_date`
  show as written. `MetadataError` and `ComposeError` name the rule a definition breaks.
  `REQUIREMENTS` holds TS12 §4.3.3's and §4.3.4's conditional members. `SCHEME` holds TS12's
  settings, a payment's header showing `payee.name` and `amount`; `Ts12Profile` is
  `SchemeProfile::new(SCHEME)` with phase 2's `jti`, `response_mode`, `amr` (`AmrMethod`) and
  hashes. The matcher links no siros-ts12. TS12's amounts, JSON numbers, show with the payment's
  `currency` at its minor digits through value templates, and `recurrence.number`,
  `initial_amount_number` and `apr` as their exact decimal values.
- engine-host-match's `register` writes an SCA attestation's `ts12` document from its Type
  Metadata (TS12 §3, §4.1), so an app's credential presents TS12's four types on the core path.
- siros-paso verifies a signed credential metadata JWT (PaSO Proof Metadata §7, §8;
  `signed::verify`), ported from `main`'s `siros-transaction-data` sources: `typ`, the signature,
  the key's trust, `iss`, `exp`, the credential binding and `credential_metadata_uri`. A JWT that
  verifies gives the credential's `paso` document. The ad-hoc metadata JWT shares the steps
  (`signed::steps`). An app holds the JWT under the registration document `paso.jwt`, and the
  core path verifies it at each read (§6). A JWT that fails a step leaves its credential out of
  the flow, which reports `credential_excluded` with the step.
- The core path serves `owf_payment_initiation` (decision O8): siros-paso's scheme of that one
  type, its metadata engine-oid4vp's document `types/owf_payment_initiation.json`. It displays no
  claim and binds OpenID4VP's hashes alone, as `main`'s hosts bind them. `SchemeProfile`'s own
  phase 2 writes those hashes (B.3.3.1).
  - A request that PaSO's rules narrow for the type restarts on `main`'s path under the width
    rule O8: an unsigned request, a fifth entry member, coupled alternatives, an uncovered payload
    member, and an SCA attestation TS12 reserves.
  - Every entry of a scheme that names a credential's query binds (OpenID4VP §8.4), each hash in
    the Key Binding JWT. PaSO's own entries keep Core §7.4.2's first match.
- siros-paso's `MetadataSignatures` module verifies the held and the ad-hoc metadata JWTs. The
  engine states ES256 and ES384, as `main`'s siros-transaction-data verified them;
  `TestMetadataSignatures` is the double. `signed::Modules::signatures` replaces `haip`.
- engine-host-match writes siros-ts12's reserving `ts12` document (`siros_ts12::reserving`), which
  lists no type, for an SCA attestation whose types siros-ts12 refuses to compose. The credential
  registers, stays reserved for TS12's entries and answers none (rb-sca-iban §9).
  `Forms::refused` and `Projection::refused` carry the refusal as `RefusedForm::Ts12`. The SDK's
  `Registration::Registered` gains `refused`, a list of `RefusedForm` records, each a form and its
  reason. The wasm `registerCredential` answer gains `refused` in the same shape.
- `checked!` takes a type with a destructor; `DocumentKey::new` and `TypePrefix::new` are `const`.
- `siros-integration` holds the WE BUILD build beside HAIP's: `x509_hash` alone,
  `DcApiProtocols::SIGNED`, siros-paso and siros-ts12, CS-02's rules, a host without `CoseEncrypt`
  or `DeviceMac`, over F11 and F12.
- `siros-paso`'s `Typed` holds a type's metadata with its rulebook and `LabelLimits`.
- `Profile::reserves`: a credential a profile reserves answers only a query its own entries name.
- `cargo xtask layout` reads the sources' syntax trees and refuses test code under `src/`, a
  message source outside a crate's `tests/` and siros-testkit, and, in the shipped crates, an error
  without `Explain`, a statement that implements `Display` and a statement field given a string
  literal, a `format!` included.
- `cargo xtask layout` refuses, under `feature = "test-util"`, an inherent `impl`
  of a type outside the gate, any item that makes a value of a type with private
  fields, and a free `pub fn`, a `pub const` or a `pub static`, and refuses the
  gate on anything but a whole item. The types the gate declares are the
  doubles'.
- `siros-testkit`'s `x509` holds the test certificates and chains; `siros-x509`
  has no `test-util` feature.
- A refusal's message and a claim's display name a received number as written.
- The JSON writer writes RFC 8259 text: a number goes out as received, so `1e400`
  stays `1e400` in a response, a wallet metadata text and a metadata digest's input.
- A PaSO rule's `path`, `claim`, `field` and `member` arguments name a claim path as
  its JSON array: `null` for a wildcard, an index beyond `usize` by its digits.
- `siros-openid4vp`'s `text::DisplayText` refuses the characters of Unicode's
  General Categories Cc, Cf, Zl, Zp, Co and Cn and text over `LABEL_MAX`,
  `VALUE_MAX`, `TEMPLATE_MAX` or `CARD_TEXT_MAX`. The claims kit reads every
  metadata text through it, in every language; a text it refuses excludes the
  credential for the query (`FormatQuery::displayable`, `ExcludedBy::Display`).
  A label or a card text with no visible character, one that is neither
  White_Space nor Default_Ignorable_Code_Point (`DisplayText::visible`), is
  `TextError::Empty`, and the kit takes its fallback.
- `siros-openid4vp`'s `claims::kit::merge_metadata` writes a credential's view
  `metadata` from the format's display document and `IssuedMetadata`: the
  format's entries first, OpenID4VCI's `credential_metadata` per language after
  them, `auxiliary_data` left out at every depth of every input. Both claims
  formats' registration calls it over their `Resolved`'s `issued`, and
  `RegistrationError::Metadata` holds the `MergeError`.
- A card's subtitle is the name of the Credential Issuer's display entry
  (`IssuedMetadata::issuer_display`, the view's `issuer_display`), else the
  view's `issuer`. A text there is read through `DisplayText`.
- A byte string shows by its length: `ClaimText::Bytes`, over the mdoc view's
  `byte_strings`.
- General categories come from `icu_properties`, in place of
  `unicode-general-category`: Unicode 18 in place of 16, so a text may show the 17,810 code points
  assigned since.
- An mdoc's `full-date` (tag 1004) and `tdate` (tag 0) elements show as
  `ClaimText::Date` and `ClaimText::DateTime`, over the view's `dates`.
  `RegistrationError::FullDate` and `Tdate` refuse a value outside RFC 8943's
  `full-date` and ISO/IEC 18013-5's `YYYY-MM-DDThh:mm:ssZ`, each on a day of the
  proleptic Gregorian calendar. An MSO's `validityInfo` refuses a `+` in a number
  of its times. A card's date reads by the context's `date` and `date_time`
  schemas as the card resolves (`DrawError::Unread`).
- `siros-wallet-state` chooses a batch's instance (`WalletState::least_used`,
  C5). `Built::used` and `Built::audience` give the app what it fills a
  `PresentationRecord` with, beside the `vp_token`.
- `siros-trust` writes the core's `Facts` from an issuer chain and the trust
  store (`IssuerFacts`): `aki` with the chain's keyIdentifiers in base64url, and
  each admitting store type with its values. The admission rule is the core's
  `Facts::admits`, which the matcher, phase 2 and `AdmittedIssuer::resolve` run.
- The presentation core: `siros-openid4vp`, `siros-x509`, `siros-mdoc`,
  `siros-sdjwt`, `siros-paso`, `siros-qes`, `siros-testkit`, `siros-explain`,
  `siros-explain-derive`, `siros-i18n`, `siros-cldr` and `siros-integration`,
  from the design's reference implementation, and `siros-syntax`,
  `siros-i18n-derive` and `siros-derive-internals`. Each is edition 2024 and
  unpublished. `siros-mdoc` and `siros-sdjwt` replace the earlier crates of
  those names.
- `siros-explain` is the error contract: `Explain` gives an error's stable id,
  `err.<scope>.<id>`, and each named argument by its key: the field, which a
  reader takes by its type or by its `Display`.
  `#[derive(Explain)]` sits beside thiserror's derive: each struct or variant
  carries `#[explain(id = "…")]` or `#[error(transparent)]`, a named field is an
  argument, a cause is `#[source]` or `#[explain(skip)]`, a tuple argument and a
  field spelled `r#source` are refused, and an id given twice in a crate fails
  the build. `scope!` names a crate's scope once, at its root. A plug-in's error
  crosses the core as `Box<dyn Explain>`, and a contract breach is a
  `Fault(Box<dyn Explain>)` over the crate's own fault error.
- `siros-syntax` holds the checked texts and the value kinds: `checked!`,
  `Keyed` with `Entry` and `Repeated`, the non-empty `AllOf`, and `Schemas`.
  A `[schemas.<name>]` section of a source reads a text into fields by read
  patterns, computes fields (`let`) and checks them (`check`) in one
  expression language over the fields and the `[tables]`; a text outside the
  form is `Malformed` at the byte where it leaves it, and a source that breaks
  a rule fails to load (`SchemaError`). `ISO` is the source of `count`,
  `digits`, `decimal`, `currency`, `currency_code`, `amount`, `date`,
  `seconds_clock`, `clock`, `time`, `offset`, `rfc3339_offset`,
  `offset_time`, `date_time` and `time_zone`, with ISO 4217 List One (SIX's
  `list-one.xml`, published 2026-09-17, vendored and written into the table
  `iso4217` by the build script). Seconds take a fraction of any number of
  digits (RFC 3339 `time-secfrac`). `offset` reads `Z` and `+00:00` as offset
  0 and refuses `-00:00` (ISO 8601). RFC 3339's `date-time` and `full-time`
  hold seconds and an offset (§5.6): they take `t` for `T` and `z` for `Z`,
  and read `-00:00` as an instant in UTC without a local offset (§4.3).
  `currency_code` reads a
  currency code in either case as List One writes it, through the
  expression `key(table, text)`. `time_zone` reads MF2's `timeZone` values
  `input`, `UTC` and `±hh:mm`. `Schemas::rules` loads a caller's `let` lines,
  a line naming a field the schema reads replacing it in one block, after
  which the schema's lets and checks apply again, and `RuleSet::checked` its
  `check` lines; a check that fails is `Refused`, with the given fields it
  reads through the rules. `Rules::constant` refuses a check that reads no
  given field and refuses every value.
  `source` reads the message resource syntax
  every configuration text uses.
- `siros-i18n` resolves the wallet's texts. A `Context` holds the
  MessageFormat 2 sources of one locale, each loaded whole and checked
  (`LoadError`); `Context::resolve` makes a `Text` from an error or a statement
  (`ResolveError`), styled spans under `styled` and its characters otherwise,
  and `TextWriter` composes one of resolved texts and given text. A statement
  derives `Message` (`siros-i18n-derive`). The core defines `:string`, which
  writes its operand's `Display` as given; every other function comes from a
  `Formatter`, which `Context::builder()` takes with the app's bidi strategy. A
  formatter reads the module sections it claims (`LoadError::Format`), defines
  functions, checks each call's options, literal operand and variant keys when
  the module loads (`LoadError::Call`), and formats and selects values. A
  context's modules give it `[tables]`, `[schemas.<name>]` and
  `[formats.<name>]` sections: a format defines `:<name>` as an MF2 message
  over the fields of its schema's values, the call's options and the fields
  its `let` computes, and a call without an operand applies an earlier format
  to the same value. `default` names the schemas whose values take the format
  where the wording names no function; `inherits` names the options a call
  takes from its operand's value; an option value `{:schema}` reads the
  option's text into fields, and feeds only a format's option of the same
  schema; a `field.` option gives the operand a field it lacks, and a call's
  option equal to the field the operand holds or its value carries; `check`
  lines refuse a value, with Bad Option when options alone reach the fields
  a check reads and Bad Operand when the operand does. Lines that replace a
  schema's fields pass the schema's checks again (`ResolveError::Operand`),
  and a load refuses a check that refuses every value. A section that names a table, schema, field, option or
  variable nothing defines fails to load (`LoadError::Format`,
  `LoadError::Variable`). A placeholder and a declaration that name no
  function take the default format of the argument's schema when the argument
  is a schema's value, else `:string`; a selector reads a variable a
  declaration annotates with a function (MF2's Missing Selector Annotation); a
  call whose operand the format's schema refuses fails
  (`ResolveError::Operand`), as does an argument value of a schema the format
  does not read. A call's resolved value is its operand's value and the
  options the call applies, and a later call applies those the format
  inherits under its own. An option's value is a literal or a variable's value: an argument's
  text, a literal, or the operand text of a declared call. `u:dir` sets a
  placeholder's direction and isolates it, a call drops `u:id`, markup takes
  `u:id` alone, and the load refuses any other `u:` option. Names, identifiers,
  variant keys and selector literals compare code point by code point. A load takes memory in proportion to its source,
  and time in proportion to its source and, for each use of a call, to the
  calls its operand's value applies. `derive`, the default, gives
  `#[derive(Message)]`; `load` holds `Context::module`, the resource reader,
  the MF2 parser and the compiler; `styled` holds `Style`, `Styles`, `Span` and
  `Text::spans`; `check` holds `Context::check`.
- siros-i18n's `check` feature is the wallet's one completeness test: each
  derive registers its id and argument names, and `Context::check` refuses an
  id two crates share, an id no source words, a message that names an
  argument its row lacks, and a wording that writes a variable name, an
  identifier of a function, an option, a markup or an attribute, a variant key
  or a literal outside Unicode NFC (icu_normalizer, under `check` alone).
- siros-i18n's catalogs: `Context::compile` (feature `write`) writes a context its modules loaded
  as bytes that `Context::open` reads in place through `ReadAt`. A catalog holds the text of every
  message that names no argument and of each given message. Opening reads the head, each table's
  records and the keys of the tables searched by key; a resolution reads the text, or the
  compiled message and the formats it calls, each with the schemas it reads and the index and
  texts of each table their rules and schemas read: sorted tables searched by bisection (gettext
  `.mo`), formats, schemas and tables by number (`resources.arsc`), read in place (ICU4X zerovec).
  Each part is read into one buffer and walked where its bytes lie: a message's declared calls,
  variables read and variants, a held text's spans, a format's options and rules, a schema's
  patterns, lets and checks, and each expression's nodes. The writer resolves every name a format
  or a schema reads to a number and writes each schema and table once. It stores what a reader
  would derive from the catalog alone: a format's body begins with its bind (its schema's number,
  the numbers of the other schemas it reads, its rules), schema and table numbers are
  little-endian `u16`s, a table's number is its record's place, and a part's names and a
  message's argument keys are one text, each name followed by a space. `Context::schemas` gives a
  `Schemas` handle that reads the schema asked for, `Schemas::from` (feature `schemas`) one over
  a `siros_syntax::Schemas` its sources loaded, and `Schemas::named` a `Named` schema, whose
  `value` and `field` read it where they read a value. A context resolves alike from its modules and from its
  catalog, and equal contexts compile to equal bytes. `CatalogError` names the rule a catalog
  breaks. The writer checks each part's shape, and the reader trusts it: `Context::verify`
  (feature `write`) checks every rule of the catalog format, among them a message's id of UTF-8,
  its argument keys, among them each argument it reads, its declarations, each operand naming a
  declaration before its own, its options, variables read, selectors and markup, a held text's
  spans, and formats that apply formats at most 16 deep and 256 in all (`Undecoded::Depth`,
  `Undecoded::Size`), and
  `Context::compile` refuses a catalog it refuses (`CompileError::Catalog`); the reader refuses
  what would take a read past the catalog, a tag past its kinds, a number past its parts and a
  slot past its fields, and stops a format that applies formats past 16 deep. siros-syntax's `Schema::new`, `Rules::new` and `Conditions::new` read
  their bytes in place; `Schema::check`, `RuleSet::check`, `Conditions::check` and
  `Index::check` (feature `write`) check what they trust, and refuse every shape the parser never
  gives (`Undecoded`, `Undecoded::Depth` past 64 levels). An expression evaluates each node once,
  in order, from the values of the nodes before it. A schema, rules and conditions name their
  tables by number; `Tables` walks the records of those a part reads where their bytes lie and
  bisects each `Index` there, and `HeldTables` (feature `write`) holds a set of schemas' tables. `Words` gives the
  space-ended words of a part's names and a message's argument keys. A formatter restores its
  state from the catalog (`Formatter::restore`); its loading half is `Load`, under `write`.
  `Formatter::select` fails with `Refused`, the function's `Refusal` or the `CatalogError` of
  its state.
- `siros-openid4vp`'s `register`: `plugins::Statements`, the statements of a format's card before
  any request, which siros-sdjwt and siros-mdoc give through the claims kit's `statements` under
  their own `register`, and `matching::statements` over a wallet's credentials.
- `siros-i18n-derive`: `#[derive(Message)]` on a statement, its id under the crate's scope and
  its named fields as arguments. A repeated id fails the build; under `check` each id registers a
  row for `Context::check`.
- `siros-i18n-formats`: `Numbers`, the formatter of `:number`, `:integer`,
  `:offset` and `:percent`, configured by a module's `[number]` section:
  digits, signs, separators, grouping and CLDR plural rules as `category:
  expression` lines over the operands `i`, `v`, `w`, `f`, `t` and `e`. Each
  function takes the options MF2 gives it and `siros:part = sign | integer |
  fraction`, rounds a number once and selects by its plural category.
  `:number` writes its fraction digits but trailing zeros (`{-4.20 :number}`
  writes `-4.2`), `:integer` resolves to its integer, `:percent` writes its
  number times 100 by the `[number]` section's `percent` text (`{0}%`), and
  `select` takes a literal alone. Every other value is written by a `[formats.<name>]`
  section of siros-i18n: an MF2 message over the fields of a schema's value.
  ICU4X 2.4 over CLDR 49.0.0 is the oracle for English, German, Spanish,
  French and Hebrew. The Unicode MessageFormat 2 test suite (message-format-wg
  16372a6a, vendored under its license) is a test gate: every case passes but
  those its list names, each failing as its class says.
- `siros-cldr` writes a language's formats from CLDR's JSON release 49.0.0:
  its `[tables]`, its `[number]` section and the formats `currency`, `date`,
  `time`, `siros:offset` and `datetime` as MF2 messages. `:currency` takes an
  amount, or a number with the `currency` option in either case, and MF2's
  options, and inherits each of them; a `currency` other than the value's
  gives Bad Option. Currency
  spacing is
  resolved into the `currency.symbol.tight` and `currency.narrow.tight`
  tables. `:date`, `:time` and `:datetime` take MF2's options, each set by a
  literal: `fields` and `length`, `precision` and `timeZoneStyle`, and
  `dateFields`, `dateLength`, `timePrecision` and `timeZoneStyle`. Each
  combination writes ICU4X 2.4's pattern for its field set. `:date` and
  `:time` read a date and time, and `:time` and `:datetime` read a date as
  00:00:00. `{$v :time}` and `{$v :datetime}` write minutes. The override
  options take a literal or a variable, each format's resolved value carries
  them all, and a later call inherits them alone: `hour12` (`:time`,
  `:datetime`) writes ICU4X's `h12` or `h23` cycle, with CLDR's flexible day
  periods (`dayPeriods.json`) where a pattern writes `B`; `timeZone` (all
  three) moves a value with an offset and its date to `UTC` or `±hh:mm`,
  gives a value without one the zone, and keeps the value's offset for
  `input`, which a value without an offset refuses (Bad Operand). A named
  IANA zone gives Bad Option.
- `siros-derive-internals`: the field rules `#[derive(Explain)]` and `#[derive(Message)]` share,
  which siros-explain-derive and siros-i18n-derive call through its `Derive` trait.
- `siros-mdoc::stored` reads a stored mdoc: its items against the MSO's
  digests, the MSO, `issuerAuth`, and the data the device key signs.
  ISO/IEC 18013-5 Annex D's DeviceResponse is its known answer, and each
  construction rule refuses its fixture.
- `siros-sdjwt`'s `Registered` reads an issued SD-JWT (RFC 9901 §7.1) into
  the `dc+sd-jwt` document and its view: the processed payload at its issued
  array positions, the issuer's and holder key's algorithms and curves, and
  `validity`, each number as the issuer wrote it. It holds SD-JWT VC's rules:
  `typ` is `dc+sd-jwt` or the legacy `vc+sd-jwt`, no disclosure reveals a
  registered claim, `cnf` is a `jwk` of its curve. `Registered::holder` gives `Facts::holder`. Phase 2
  presents from the document: the option's disclosures with their parents and
  descendants, and a compact Key Binding JWT whose `sd_hash` covers the SD-JWT
  as sent; `PresentFault` is a presentation fault's source. RFC 9901 A.1 to A.4
  and §5 are its known answers.
- A credential's display metadata, SD-JWT VC Type Metadata's `display` and
  `claims[].display` and OpenID4VCI's claims display, shows as written: the
  claims kit picks the entry by `Env.priority` (`format_entry`) and shows its
  text through `ClaimText::Label`.
- `ClaimsFormat::withheld` names an array element that holds no value, which a
  claims path walks past at its issued position.
- `siros-mdoc::registration` builds the view from a stored mdoc, with
  `validityInfo`. ISO/IEC 18013-5 Annex D is its known answer.
- `siros-credman` lays out the core's consent entries as Android Credential
  Manager's Standard and Payment entries, and decides each set's delegation:
  `Full` when the set needs no wallet display (A9, K4). `siros-openid4vp`
  composes the consent entry as platform-neutral data (`consent`), its
  transaction header filled by the profile.
- `siros-credman` holds the registration, versioned and read in place: a header, a directory of
  entries each checked against the blob's size, then the entries: the End-User's ranked locale
  tags and the wording. The writer precomputes everything but the request. Under `register`,
  `Base::load` loads the wallet's sources into one context built by the wallet's `Builder`, and
  `register::write` compiles it into the wording, a siros-i18n catalog holding the texts of the
  statements the wallet's cards show before any request
  (`siros_openid4vp::matching::statements`). `Registration::open(&dyn ReadAt, Functions)` reads
  the header, the directory and the priority list and opens the wording over the matcher's
  formatters, reading its head and its tables' records and keys; `Registration::context` gives
  that context for every request. The matcher links siros-i18n without `load`, `write`,
  `schemas` and `styled`, and siros-paso without `styled`: `cargo xtask builds` forbids those
  features in every matcher row, and siros-ts12 in WE BUILD's. The matcher compiles no source and parses no schema source. The
  wallet registers again when its language changes.
- `siros-credman::emit` is the matcher's entry emission: every choice of a display as Credential
  Manager draws it, each text resolved through the registration's context. It fails as a whole on
  the first choice that does not emit (`NotEmitted`, naming the entry and holding the cause). A
  field name needs a visible character (`NoName`). A field's text is cut at the longest
  extended-grapheme-cluster boundary that keeps the text, a closer for each bidi isolate or
  embedding the cut leaves open, and the ellipsis within 80 characters (`FIELD_MAX`).
- `siros-webuild` holds WE BUILD's CS-02 rules: `Cs02Claims` requires a
  Request Object's `exp` and `aud` (CS-02 §8.2), `Cs02ErrorAnswer` reads the
  Verifier's error answer from the Response URI (CS-02 §8.3).
- `siros-openid4vp`'s extension points, each implemented by the core's own
  cases as peers: response types and response modes (`ResponseType`, `Mode`,
  `ModeHost`; `vp_token` and the modes `dc_api`, `dc_api.jwt`,
  `direct_post.jwt`, `direct_post`), transaction data hash algorithms
  (`HashAlgorithm`; `Sha2`, `Sha3`, `Blake2`, `K12`), scope
  queries (`ScopeQuery`, §5.5), rules on a Request Object's claims
  (`ObjectRule`, A14), the `request_uri` POST and encrypted Request Objects
  (`RequestPost`, `EncryptedRequests`). The registry refuses each conflict:
  a name twice, an error mode over the DC API, a DC API mode declaring
  `wallet_metadata` members, a transaction data profile without `sha-256`, a
  scope query the DCQL reader refuses or whose ids another shares.
- `siros-openid4vp`'s features put each mechanism behind the feature its users
  turn on: `match`, `resolve`, `dc-api`, `uri`, `signed`,
  `request-decryption`, `cbor`, `transaction-data`, `sha3`, `blake2`, `k12`,
  `sri` and `claims`. A build compiles what it registers: an
  SD-JWT DC API build links no CBOR, COSE, form encoding, curve arithmetic or
  hash beyond SHA-2. `siros-paso`'s `sealed-signals` holds its `COSE_Encrypt`
  sealing, `siros-qes`'s `sha3` its SHA-3 approval hashes. A feature changes
  no signature: a crate compiles the same when another turns it on. The
  registry's host fixes what it takes of each plug-in (`Build`): `NoHost` takes
  phase 1's `Format`, `Profile` and `Mode` in every build, and under `resolve`
  a host holding a `Platform` takes plug-ins with their phase 2 over it.
- A crate's `test-util` feature holds doubles of the extension points the crate
  defines, written with its public API alone. `siros-testkit`'s `probe` hands a
  test what the core's flow gives a plug-in: a `QueryContext`, an
  `AnsweredContext`, a `Session` and a `FetchedRecord`.
- `cargo xtask builds` checks that each build of the design's section 4.11
  compiles none of the crates its row excludes and siros-i18n with the features
  its row names alone, its matcher (the core and the plug-ins without
  `resolve`, siros-credman) included, and that the SD-JWT and the mdoc DC API
  builds each compile fewer than 96 crates, two different sets; `cargo xtask
  alone` checks each crate alone, with and without its default features, and
  the workspace crates it names. CI runs both.
- `siros-testkit`'s doubles of the extension points: `TestMode`,
  `TestResponseType`, `TestHash`, `TestScope`, `TestObjectRule`,
  `TestPostContribution` and `TestAnswerReader`.
- Statements derive `Message`: the core's `WalletText`, `ClaimText` and
  `BooleanText`; siros-paso's Mandate labels, rulebook titles, actions and
  sections, ISO 20022 frequencies, the places a refusal names (`ArrayAt`,
  `RenderedAt`) and its values shown alone (`ValueText`); siros-qes's QES
  approval (`QesTitle`, `QesText`). Each statement's documentation names the
  situation it reports and its arguments. The crates ship no message source:
  the wallet's sources word every id. `siros-testkit`'s test app words every
  statement the workspace's tests link, in English and German (`locales/`), over
  siros-cldr's en and de modules.
- `siros-paso` classifies the inherence facts the platform reports as Risk
  Signal Registry §2.8's `bio_strong` and `bio_weak` (`BiometricClass`).
- `HttpsUrl` holds one form in ASCII, which every build shows and a caller fetches: a host beyond
  ASCII has each label in UTS #46's case and each label beyond ASCII written `xn--` and its Punycode,
  with no Unicode tables. `NotHttpsUrl` refuses a label whose Punycode overflows (`LabelOverflow`)
  and an ASCII form that is no registered name (`NotRegName`). `RemoteImage` holds an
  `HttpsUrl`. Two texts with one ASCII form are one URL: one `Resource`, one answer, one key of
  `PasoProfile::with_resource`, `SchemeProfile::with_resource` and `Ts12Profile::with_resource`; `FailedImage::url` and a parsed URL's
  `NotCompatible::Image` hold that form, and its `Display`, which an argument
  carries, writes it.
- A host UTS #46 refuses parses. A PaSO `url` value, a TS12 `payee.website` and a QES document link
  without a checksum at such a host show its Punycode and take no fetch. A PaSO image, a TS12 logo
  and a checksummed QES document reach the caller's GET and fail there: phase 2's outcome stands.
- `claims::kit::format_entry` is RFC 4647 Lookup over the priority list, then
  filtering, then the entry without a locale; an array answering none gives no
  entry, and the row or the card takes its next choice.
- `siros-mdoc`: a device key's label 3 stating a signature algorithm its curve does not make is refused (`DeviceKeyFault::Algorithm`; RFC 9052 §7.1): X25519 and X448 make none, Ed25519 and Ed448 EdDSA and their own fully-specified identifier, the EC2 curves ES256, ES384, ES512 and their own fully-specified identifier (RFC 9053 §2.1, §2.2, §7.1; RFC 9864 §2). The view read holds the same rule.
- `siros-mdoc`: a device key signs with a `SignatureAlgorithm` alone. X25519 and X448 are for ECDH only (RFC 9053 §7.1), and a label 3 of no signature algorithm restricts any key to something other than signing (RFC 9052 §7.1): `DeviceKey::algorithm` is `None`, the view omits `device_alg`, and the key authenticates by device MAC alone, or is refused (`DeviceAuthRefused::KeyAgreementOnly`). `deviceauth_alg_values` matches a device MAC by header `alg` 5 and over the whole of OpenID4VP B.2.2's table, the four brainpool rows included; a refusal's clause names the identifiers of the credential's keys (`Constraint::also` holds the 5).
- `siros-mdoc`'s and `siros-sdjwt`'s registration take typed input (`Resolved`) and refuse only what can happen: `RegistrationError::Metadata` holds the merge's rules. `merge_metadata`'s format document and `IssuedMetadata::{configuration, response}` are `json::Object`.
- `siros-mdoc` and `siros-sdjwt` type what their public signatures name: `Registered::{view, document}` return `ViewBytes` and `DocumentBytes`; `CertificateChain` and `SdJwt::x5c` give `DerCertificate`; `IssuerAuth::signature` an `IssuerSignature`; `Resolved::issuer` is an `IssuerName`; `Handover::Redirect::response_uri` a `HandoverUri`; `SdJwt::{issuer_jwt, typ}` return `IssuerJwt` and `JwtType`; `KeyBinding` takes a `KbSignature` from a `KbSigningInput` and assembles an `SdJwtKb`; `RegistrationError::IssuerCurve` names a `ResolvedCurve`.
- `siros-paso`'s label limits are a parameter: `LabelText::parse` takes the limit, and
  `render::Request` holds `LabelLimits`.
- `siros-paso` refuses a label with no visible character (`LabelViolation::Invisible`), which
  Credential Manager's field name needs. A fixed label without one, a `mini_markdown` label judged by
  its text (`LabelText::markdown`), leaves the metadata unsupported; a template label whose
  rendered text shows none leaves the entry not compatible
  (`NotCompatible::RenderedLabel`). `siros-ts12` renders through the same rules.
- `siros-mdoc::stored`'s `Mso::device_key` returns a `DeviceKey` on any curve
  of ISO/IEC 18013-5 Table 22, and `KeyAuthorizations` keeps the issuer's
  order.
- `siros-testkit`'s issuers write what registration reads: `sd_jwt_issuer`
  issues the SD-JWT, `issuer` the view's validity, `keyAuthorizations` and
  device key algorithm. `sd_jwt_reading` reads a presentation back.
- `siros-openid4vp`'s `Presentation` is made by `Presentation::text` or
  `Presentation::object` alone (§8.1). A format states a credential's types
  (`ViewAdditions`), which a profile reads in its `Binding`; `siros-sdjwt`'s
  `vct_values` matches a type the credential's `extends` chain names (B.3.5).
- `siros-openid4vp` composes `wallet_metadata` from what each registered part
  contributes: the formats, the prefixes (`client_id_prefixes_supported`), the
  prefix's verifying module, the URI modes, encrypted Request Objects and each
  `PostContribution`, whose parameters the POST carries beside it. The
  Response URI's answer reads through registered `AnswerReader`s. The registry
  refuses a name two parts declare and one the core writes. A deployment that
  requires a Request Object's claims registers an `ObjectRule`.
- `ErrorCode` is open: a code in RFC 6749 Appendix A.7's syntax, checked by
  `ErrorCode::new` or `checked!`; a plug-in's rule returns its
  specification's code.
- The host's modules state the algorithms they implement (`Haip::verifies`,
  `Haip::agreements`, `RequestDecryption::decrypts`), and the core accepts
  exactly those: A7 refuses an `alg` the module does not state before the
  caller is asked. `VerificationKey` and `EphemeralKey` are public JWKs, the
  secret behind a `KeyHandle`; the core links no curve arithmetic.
- `CoreHost` is `Platform` alone; each registration that makes the core call
  another module bounds it (`client_prefix` and `jwe_mode`: `Haip`;
  `request_encryption`: `RequestDecryption`). `RandomIds` and `CoseEncrypt`
  are `siros-paso`'s modules.
- The session holds the facts a presentation binds; `siros-mdoc` builds
  B.2.6's handover, the RFC 7638 thumbprint and ISO/IEC 18013-5's
  `SessionTranscript` from them, and decodes a transcript a Verifier holds.
- A format states how its proof carries a profile's members
  (`Format::placement`), and a profile places its members by it
  (`Profile::members(placement)`), naming no format.
- `Profile`'s phase-2 methods (`wanted`, `informed`, `authentication`) are
  `ProfileHost`'s; each plug-in gates its phase 2 on its own `resolve`.
- The core refuses a mode's JWE choice whose key the request does not name
  (`RouteBreach::Foreign`), whose key or `enc` the sealing module does not
  state, or whose `enc` the Verifier does not list (§5.1). `siros-testkit`'s
  `TestChoice::Foreign` chooses a key of other metadata.
- Phase 2 answers with `Built`: the Authorization Response
  (`AuthorizationResponse`, §8.1's object, its parameters beside `vp_token`
  and `state` each a `ResponseMember`) and its `Delivery`, the
  DigitalCredential's `data` (`DcApiData`, a JSON object the core reads back)
  or a `PostBody` POSTed to the `response_uri`. `FormBody::of` writes any flat
  members, each name once (`NotForm`); `PostBody::of` refuses the form media
  type (`FormMedia`), which `MediaType::form` names and `MediaType::is_form`
  finds. An error response (`ErrorResponse`) carries its code,
  its description and `state` as received; `ErrorDescription::sanitized`
  writes a refusal's text with `?` for each character outside RFC 6749
  Appendix A.8.
- A response mode writes the body around an answer (`ModeHost::answer`): the
  core seals the Authorization Response to the route's key through
  `Haip::encrypt_jwe` and hands the mode the `SealedJwe` alone
  (`AnswerContent`, `ModeRoute`), and refuses a body of another channel than
  the request's (`RouteBreach::BodyChannel`). `dc_api` writes the response,
  `dc_api.jwt` `{"response": JWE}`, `direct_post.jwt` `response=<JWE>`
  (`ResponseForm::of`). `siros-testkit`'s `TestMode` writes a body of either
  channel (`TestBody`), and `JweHaip` seals with ECDH-ES.
- A URI response mode writes the form around an error (`ErrorModeHost::error`,
  `ErrorContent`), which `error_mode` registers through `HostedErrorMode`; a
  mode answering under the name is of the same type (`ModeTwice` otherwise).
  `direct_post` and `direct_post.jwt` write §8.2's plain form (`ErrorForm::of`),
  `direct_post.jwt` `response=<JWE>` for an error the core sealed. A
  rejection's error goes in the clear on its route (`Rejected::reply`): A.4's
  `{"error": code}` over the DC API, or a cancelled flow (`DcApiErrors`,
  `Reply`), and §8.2's plain form by URI.
- Phase 2 answers an authenticated request through its route.
  `Prepared::prepare` takes the `Authenticated` and the ids the End-User
  chose, none when every credential set is optional (§6.4.2), and reads the
  request from the authenticated envelope. `Route::new` binds the authenticated endpoint, the
  registered modes the request names and the key the answering mode chose,
  checked; `Route::answering` gives the `AnswerRoute`, whose `answer` seals,
  has the mode wrap the content and delivers to the bound endpoint, and whose
  `session` holds the binding facts and the `RouteKey`. By URI a request whose
  mode names no registered error mode is `Unroutable`
  (`Outcome::Unroutable`). `Route::refusal`, `Route::unmet` and
  `Route::unavailable` send a refusal, an unmet request under its `UnmetCode`
  and `wallet_unavailable` on the route: A.4's error over the DC API, the
  error mode's body by URI, sealed by the core when the route bound a key.
  `Match::unmet` derives the code from the exclusions' plug-in
  (`ExcludedBy`). A candidate holds its query's transaction and the
  profile's binding as one value (`Candidate::bound`,
  `TransactionBinding`), from which phase 2 reads a record's transaction.
  The envelope holds `client_metadata` as read
  (`Envelope::client_metadata`), and `Authenticated` the Verifier's keys.
- An extension adds Authorization Response parameters (`ResponseParameters`,
  `ResponseParametersHost`, `HostedResponseParameters`,
  `RegistryBuilder::response_parameters`) under names the registry checks
  (`NamePlace::ResponseParameter`, `CORE_RESPONSE`); phase 2 writes them
  after `vp_token` and `state`, and a member of another name or a name written
  twice is a `Fault` caused by `ParameterBreach`. `siros-testkit`'s
  `TestResponseParameters` is the double; its `fixtures::authenticate` and
  `fixtures::trust_config` give a test an authenticated request.
- The consent entry's icon is of any image media type; `siros-credman` draws
  PNG and JPEG and the card's icon otherwise.
- `siros-openid4vp` encodes CBOR deterministically (RFC 8949 §4.2.1), reads
  CBOR with definite lengths alone under a nesting bound, and reads a
  `dcql_query`'s Credential Queries alone (`Query::read_all`).
- `siros-openid4vp::text::lookup` is RFC 4647 §3.3.1 basic filtering: a range
  matches the tag equal to it, else the first tag extending it (`en` matches
  `en-GB`, `en-US` matches no `en`) over received tags, through
  `LocaleTag::filters`; a text outside RFC 4647's grammar matches no range. A
  credential's display entry matches by it. `Env::new` takes the End-User's
  priority list as given; its documentation states the app's practice of
  putting each tag's generic form after it. The wallet's wording shows an amount
  through `:currency` or as written. `ids::LocaleTag` is `siros-i18n`'s.
- The texts of a consent entry, a header, a row and Credential Manager's
  entries are siros-i18n's `Text`, resolved through the wallet's `Context`:
  `CardVisual`'s title, subtitle and description, `UiLabels`' title, actions
  and security hint, `PaymentHeader`'s counterparty and amount, a row's label,
  value and section, `StaticEntry`, and `siros-credman`'s Standard and Payment
  entries.
  Every extension point that writes a text takes the `Context`
  (`FormatQuery::draw`, `Profile::bind`, the claims kit, `PrefixClaim::bind`),
  and so do `Match::run`, `Views::of` and `Prepared::prepare`; the wallet picks
  the locale by the context it passes. The wallet's, PaSO's and QES's own
  texts are statements; a value shown alone is a `ClaimText` in its literal
  form (a date, a time, an amount, a claim's JSON number as written, QES's
  `numSignatures`); a boolean, a claim's `null` and a frequency are
  statements; an issuer's, a Verifier's or a credential's text shows as
  written, the Verifier's name for the consent included (`ClientBinding::name`,
  `Verifier::name`). A row's value is an image or a `Text`. Credential
  Manager's fields show a `Text`'s plain text.
- `siros-paso` selects a transaction's locale as PaSO View §4 writes it, over
  `Env`'s priority list as given: for each tag in order, every display array
  takes the entry RFC 4647 §3.4's Lookup finds over its tagged entries, else its
  first entry without a locale, the entries a template with an absent claim
  discards left out; the first tag whose every array matches is
  `display_locale`, and none excludes the credential. Two entries of an array
  whose tags are equal without ASCII case leave the metadata unsupported
  (`Unsupported::LocaleRepeated`), and so does a locale outside RFC 4647 §2.1's grammar or of
  another kind (`Unsupported::InvalidLocale`). It renders a type's
  display rules, stored or ad-hoc, through the wallet's context: each label as
  the metadata writes it, a `mini_markdown` label with its emphasis, strong and
  underline spans under the default feature `styled` and as its text without
  the markers otherwise (View §3 lets mini_markdown render as plain text), a
  template label's `{n}` the referenced value as it shows alone, a referenced string as text.
  The payload's conformance reads each displayed value by its value type once
  (`conform`), and rendering looks up labels and shows the values it read: a
  date, a time, a date and time and an amount through the context's `:date`,
  `:time`, `:datetime` and `:currency`, a currency as its code, a frequency and
  a boolean as their statements' resolved texts. A formatted value holding a
  directional embedding, an override or an unterminated isolate leaves the
  entry not compatible (`NotCompatible::FormattedDirectional`, View §2).
  PaSO's value
  types are schemas (`value::SCHEMAS`:
  `paso_date`, `paso_time`, `paso_date_time`, `paso_currency`,
  `paso_currency_amount`) over siros-syntax's `ISO`, which the wallet's context
  loads; `value::Kinds::of` names them among the context's, each decoded where
  a value of its kind is read, and a context without them, or a schema that
  fails to read, is a fault. A `mini_markdown` value and a `template:mini_markdown` value render as labels
  do. A time of day holds seconds 00 to
  59; a date-time's second 60 is RFC 3339's leap second. A value's refusal names the rule it breaks
  (`value::Breach`).
- `siros-paso` reads a credential's PaSO document once per binding and parses each listed type's
  metadata as it reads it (`document::Listed`): a type whose stored metadata breaks a rule keeps
  that outcome for every entry of the type. `adhoc::Verified::of` reads each credential's document
  once. `Rulebook::Generic` and `Rulebook::Mandate` hold `GenericSubtype` and `MandateSubtype`.
- `siros-paso` parses a template against the claims it names (`template::Template`): a template
  label with the metadata, a template value with the payload's conformance, which reads it by its
  inner value type before View §4 picks a locale. A placeholder naming an `image`, a `label_only`
  or a template claim, or one with more `null`s than the referencing claim, is refused whatever
  the payload holds (`NotCompatible::ForbiddenReference`, `NotCompatible::MoreNulls`).
  `template:boolean` is unsupported (`NotCompatible::ValueType`). A template label's own text
  meets Proof Metadata §3.3's character rules in every locale (`Unsupported::ClaimLabel`,
  `Unsupported::UiLabel`), and the text it shows meets the limit and the visible character
  (`NotCompatible::RenderedLabel`).
- PaSO View's vocabulary is `siros-paso`'s: its value types (`value`:
  `ValueKind`, `FormattedKind`, `Parsed`, `Written`, `BadValue`,
  `formatted`), the ISO 20022 frequencies (`frequency`) and the
  `mini_markdown` parser (`markdown`), which pairs a line's emphasis in time linear in its
  length (CommonMark's openers bottom) and without recursion. The core keeps RFC 4647 matching and
  Python's whitespace in `text`. A PaSO rendering's row states its value's
  kind (`ViewRow::kind`).
- A library's diagnostic stays out of its error's message arguments
  (`#[explain(skip)]`), kept in the log line: JSON's syntax, a URI's and a
  form's cause, a certificate's DER reason, an mdoc's CBOR shape, an image
  fetch's and an ad-hoc JWT's encoding failure.
- The matcher offers an entry with ad-hoc PaSO metadata (Proof Metadata §5):
  `siros-paso::adhoc::Read::parse` reads an entry's `metadata` JWT as a signed
  request is read, unverified, and the renderer reads its display rules as it
  reads stored metadata, through the registration's context. The wallet verifies the JWT as §5.3 states before it
  relies on it: the `typ`, the key (the `x5c` chain anchored in the trust
  store through the required `IssuerTrust` module, or the `kid` in the
  issuer's key set), the ES256 signature through `Haip::verify`, `iss`, `exp`,
  the credential binding of §7 step 6 and the type. In the URI flow
  `adhoc::Verified::of` verifies each JWT for each credential, and first match
  relies on a JWT for a credential
  once `PasoProfile::with_verified` holds it verified for it
  (`AdhocFailure::Unverified` otherwise); `PasoProfile::render` takes the
  request's channel. In phase 2 `ProfileHost::wanted` and `Prepared::prepare`
  take the host, and PaSO verifies the JWT before it lists the images to fetch;
  the revalidation finds a refused JWT alone (`PasoFinding::refused`). A JWT
  that fails is incompatible for the credential, the stored metadata never
  standing in, and the informed profile (`PasoProfile::with_refusals`) moves
  past its entry. The PaSO document records the issuer's key set as public
  JWKs, or the credential's chain root and leaf subject as DER.
- A record commits to the texts its entry showed: its id's last item is
  `shown`, the hexadecimal SHA-256 of every `Text` of the entry's card, header
  and overlay under an injective encoding of their characters, the styles left
  out, so a matcher drawing plain text and a wallet drawing styled text derive
  one record. Phase 2 derives its records with its
  own context, answers only byte-equal records, and refuses a pick whose
  `shown` differs (`Finding::Rendered`).

### Changed

- engine-conformance opens a request the engine encrypted to the issuer: an `http_out` step's
  `jwe_key`, the issuer's private JWK, opens the compact JWE body, and `json` and the
  encrypt-to-offer reply read the plaintext (OpenID4VCI 1.0 §8.2). engine-vectors D6 gives each
  vector that offers a response key such an issuer. Its two vectors of an issuer without a request
  key pin the §8.2 rule: a required response key refuses the request, and an optional one stays
  out of the plain request. An `http_out` step's `json_absent` lists JSON Pointers (RFC 6901)
  that must resolve to nothing in the request body; the optional-key vector names
  `/credential_response_encryption`. CI runs engine-vectors at 2506353d.
- engine-oid4vp keeps each answer to the core with the ask it answers, and finds it by the ask:
  the trust decisions, phase 2's fetches, and each round's signatures and format outputs. It
  matched them by position. A round that answered and left a listed ask unasked ends the flow.
  siros-openid4vp's `Evaluation`, `Entity` and `Action` derive `PartialEq`.
- siros-zkp-catalogues reads a nym_auth query's core options from the nym_auth query in one
  constructor (`NymQuery::new`), and siros-i18n's format call keeps each option's text beside
  its choice.
- siros-sdjwt registers an SD-JWT whose Issuer-signed `typ` is the legacy `vc+sd-jwt`, as `main`
  does (SD-JWT VC -18 §2.2.1's transition note; design decision 22).
  - `Registered::typ` gives the `SdJwtVcTyp` the credential carries.
  - `dc+sd-jwt` stays the normal form. Any other media type stays refused. Such a credential is
    unusable: engine-host-match reports it with `Typ`, and the wallet's other credentials
    register.
  - The registration compares `typ` as RFC 7515 §4.1.9 says, so `application/dc+sd-jwt` and
    `DC+SD-JWT` name `dc+sd-jwt`. siros-openid4vp's new `jose::typ_names` holds the comparison,
    and `ProtectedHeader::typ_is` calls it too.
  - engine-host-match's `store_wallet` and `state_wallet` register such a credential, and the
    core path presents it with its Key Binding JWT.
  - An Issuer-signed JWT without `typ` stays refused (F39). The owner refuses every `typ` but
    `dc+sd-jwt` and the legacy `vc+sd-jwt`. Explicit typing is a security role: it keeps a JWT of
    another kind from passing as a credential (RFC 8725 §3.11; SD-JWT VC §3.2.1). `main` registered
    a credential without `typ`.
- engine-adapter-headless presents through siros-openid4vp, siros-sdjwt and siros-ts12, and links
  no legacy crate. It keeps `main`'s presentations and refusals. `host::Amr` holds siros-ts12's
  `AmrMethod`s. `/keys/sign` reads and writes base64url through the base64 crate.
- siros-openid4vp's phase 2 waits on a format's own ask beside the signature (decision D2):
  `Presented::Awaiting` holds a `FormatAsk`, and `Unsigned::then` lets a signature lead to one.
  `Signing::answer` takes one round of answers; `Signing::complete` runs every round, and
  `Signing::sign` answers signatures alone.
- siros-zkp-catalogues' `zkp_req` plug-in asks the host's prover through a `FormatAsk`, the job
  on the wire. The plug-in's host modules are `Platform` and `NymSecrets` (`NymHost`).
- siros-zkp-backend-longfellow builds the input vectors of nym_auth 0.7's decoy-digest system
  with its own witness program, the public module `witness` (`systems/longfellow-nym_auth-0.7.md`
  §7). Its SHA-256, AES-128, plucker, ECDSA and MAC parts serve every 0.7 layout. The proving
  workspace drops the public reference's `nym-auth-zk-v07`.
- The 0.7 witness programs pack four bits with the four Cantor basis elements that
  `systems/longfellow-nym_auth-0.7-item.md` §7.1 lists. The ECDSA advice follows §7.1's formulas
  for every signature in range, so the signature circuit judges one that does not verify.
- A `zkp_req` query for `mso_mdoc` is a nym_auth query for any `doctype_value` (nym_auth 0.7,
  "Credential Query"). The item-layout reader refuses S above 8,183 bytes and an item above 183
  with `credential_form` (`systems/longfellow-nym_auth-0.7-item.md` §2).
- siros-openid4vp signs as an effect of phase 2 (decision D2): `Prepared::respond` gives
  `Signing`, whose `asks` the host answers, asynchronously if it must, before `Signing::sign`
  builds the delivery. A profile's `present` gives `Presented::Unsigned` with its `SignAsk`.
- The engine registers engine-oid4vp's dispatcher in the SDK, the wasm adapter and the
  conformance runner. The server keeps the engine's own flow (decision O1).
- The legacy OpenID4VP flow seals a decline under `direct_post.jwt` to the Verifier's key when a
  key works. A response it cannot seal refuses the flow, and the Verifier gets a plain
  `invalid_request` (OpenID4VP 1.0 §8.3.1). It reads the completion's `response_code` through
  `RedirectTarget` (#239).

- `siros-openid4vp::cbor::cose::read_sign1` reads a COSE_Sign1 with own code by the rules of RFC
  9052 §3, §3.1 and §4.2. It returns a `Sign1`, and `Sign1Fault` names the rule a value breaks,
  as a `LayoutRule` or a `ParameterRule`.
  - It reads an empty `kid`, `IV` or `Partial IV`, and a label outside `i64`, which coset 0.4.2
    refuses.
  - It refuses `crit` in the unprotected bucket, and a `crit` label that the protected bucket
    lacks (`Sign1Fault::Critical`). A `crit` label may lie from -1 to -65536 (RFC 8152 §16.2).
  - A counter signature's protected bucket decodes within the COSE_Sign1's one depth bound.
  - `Sign1::sig_structure` writes RFC 9052 §4.4's Sig_structure through coset.
- `siros-mdoc::stored::IssuerAuth` reads through `read_sign1`.
  - `IssuerAuthFault::Cose(CoseFault)` names the rule of `Sign1Fault`, a label with it.
  - `IssuerAuthFault::Detached` (id `stored.issuer_auth_fault.detached`) is a nil payload.
  - `AlgorithmFault::NotI64` (id `stored.algorithm_fault.not_i64`) is an `alg` that is a `tstr`
    or an integer outside `i64`. `AlgorithmFault::Absent` is an absent `alg`.
  - `IssuerAuthFault::{NotSign1, Protected, Payload, Signature}` and `AlgorithmFault::Header`
    leave.
- Phase 2's `IssuerSigned::read` reads IssuerAuth and its MSO as the stored mdoc does.
  `IssuedError::Stored(MdocError)` (id `issued.stored`) takes the place of
  `IssuedError::IssuerAuth`.
- Phase 2's `IssuerSigned` holds the `StoredMdoc` of its document, and `IssuedError::{Shape,
  Twice}` leave. `IssuerSignedItem` holds its bytes as an `Item`.
  - `StoredMdoc::parse` reads past a member of IssuerSigned or of an IssuerSignedItem under
    another text key, as the second edition's DIS admits (§8.3, §10.3.3). It refuses a member
    keyed by no text: `EnvelopeFault::Key` and `ItemFault::Key`.
  - `EnvelopeFault::NotMap` and `ItemFault::NotMap` are an IssuerSigned and an item that are no
    map.
  - `MdocError::RepeatedElement` names the namespace and the element.
- `stored::device_signing_input` signs the DeviceAuthenticationBytes the presentation writes,
  through coset's `sig_structure_data`. `stored::DeviceNameSpaces` is the presentation's
  DeviceNameSpacesBytes. A `SessionTranscript` holds an `Item`.
- `siros-mdoc`'s presentation carries the issuer's IssuerSignedItemBytes and IssuerAuth as
  written. The DeviceResponse keeps the CDDL's member order, as ISO/IEC 18013-5:2021 §8.1 admits
  and Annex D's example writes. `IssuerSigned::disclose` returns a `Composed`, and
  `IssuedError::Encode` leaves.
- `siros-mdoc::stored` reads an mdoc whose heads are longer than RFC 8949 §4.1's shortest. Each
  item's digest, `IssuerSignedItem::bytes`, `IssuerAuth::as_cbor` and `StoredMdoc::issuer_signed`
  take the issuer's bytes as written (ISO/IEC 18013-5:2021 §8.1, §9.1.2.5).
- `siros-mdoc::stored` reads a `validityInfo` time before 1970: `Validity` holds `UnixTime`, the
  seconds from 1970-01-01T00:00:00Z, negative before it (RFC 8949 §3.4.2). The view's
  `not_before` and `not_after` and `siros-zkp-catalogues`' `NymAuthMdoc` take the signed second.
- `sri::Integrity::parse` follows W3C SRI, the Recommendation of 2016-06-23 (§3.3.3, §3.3.4).
  It splits the metadata at ASCII white space and passes over each token that is no valid
  metadata. The strongest algorithm decides alone, so a weaker algorithm's malformed digest
  refuses nothing. `parse` keeps the strongest algorithm's digests that decode as RFC 4648 §4's
  base64 of its length, and refuses the metadata when none does. `matches` compares bytes.
- `siros-openid4vp`'s `Evaluation` is an enum of the AuthZEN Trust Registry Profile's two
  requests: `Resolve`, whose `Permit` grants nothing, and `Decide`, an access evaluation (AuthZEN
  1.0 §6.1). The core refuses a `Deny` on any of a claim's evaluations as A6, and a claim
  without a `Decide` ends with `PrefixFault::Undecided`. `Unbound::Rule` carries a prefix's own
  A6 cause (`Unauthenticated::Binding`).
- `ClientBinding::key` is a `BoundKey`, which only the core makes from a claim's access
  decisions. `Decided::stated` reads a member of an access decision's context: a resolution's
  `Permit` grants nothing. `Decided::derived` reads a permitted resource's key by its type: the
  first certificate of an `x5c` (RFC 7515 §4.1.6), the `jwk` of a `jwk`. `Verifier::key`
  records its `KeySource`.
- `Decided::replies::<N>` gives a claim's `N` decisions, and another count ends with
  `PrefixFault::Miscounted`.
- `Vocabulary::read` refuses a decision's `name` that breaks the rule of display text
  (`Unbound::Name`, A6), for every prefix that reads the vocabulary.
- `PrefixClaim::bind` receives `Verifying`, the `Haip`'s `verifies` and `verify` alone.
  `Verifying::verify` checks a JWS under a `BoundKey`, and `Verified::key` binds a key its claims
  state (`KeySource::Attested`).
- `ClientPrefix` declares its metadata source (`MetadataSource`) and compiles in every build;
  `PrefixName` moves to `ids`. A `Framework` prefix binds the Verifier's metadata
  (`ClientBinding::metadata`), which replaces `client_metadata` (OpenID4VP 1.0 §5.9.3
  `openid_federation`). Phase 1 reads no `client_metadata` under it, and a matcher declares it
  through `RegistryBuilder::declared_prefix`. A binding against the declaration is
  `PrefixFault::Unresolved` or `PrefixFault::Unsolicited`. `Decided::metadata` makes the
  binding's `StatedMetadata` from an access decision's context. `Request::authenticated` reads
  the request with the Verifier's metadata, and `Request::metadata` gives it.
  `Verifier::metadata_source` names the metadata's source. `Envelope::client_metadata` is
  crate-private.
- `siros-consent-ui`'s `VerifierRule::NotString` and `VerifierRule::ClientName` carry the
  metadata's source, and their texts name it: `client_metadata` or the framework's metadata.
- `ClientBinding::redirect_uris` carries the Redirect URIs a framework lists (OpenID Federation
  for Wallet Architectures draft 06 §6.4.1). `Delivery::Post` carries them as `Redirects`.
  `ResponseUriAnswer::parse` takes them, and refuses another `redirect_uri`
  (`AnswerError::Unlisted`).
- `siros-zkp-catalogues`: nym_auth's transcript reads the authenticated Verifier's metadata.
  `check_request` takes the route's encryption keys as an argument.
- `SessionStore::get` and `Peer::session` answer `Result<Option<Session>, StoreError>`.
  `PeerContext::session` answers `Option<Session>`, and reads a store failure as an absent
  session.
  A request whose session the store fails to read answers `-32603`. An absent session answers
  `-31000`.
  `GET /readyz` answers `503` when the session store fails a `list`.
- `wmp_core::session::StoreError::Backend` reports a failed store: a poisoned lock, a failed file
  write or a failed Valkey command. `StoreError::Unsupported` reports an operation that the store
  lacks, and `SessionService` and the peer run their in-process fallbacks for it. `SessionService`
  also answers it for its own poisoned stripe lock (`wmp-core/src/sessionservice.rs:671`).
- `SessionStore::rotate_resumption_token` refuses an empty replacement token, or one equal to the
  old token, as `InvalidNewToken`. It checks the session expiry, the old token in constant time
  and the token's own expiry (core §4.5.2).
- The memory, file and Valkey session stores each apply that rule in their own
  `rotate_resumption_token`. Each refuses an expired session or token, and answers
  `NoSuchSession` and `TokenMismatch` where the rule names them.
- `wmp_core::authzen::Decision::parse` reads an AuthZEN evaluation response (Authorization API 1.0
  §5.5, §6.2). It refuses an answer without a boolean `decision` or with a non-object `context`.
  `BackendProxyPdp` reads its PDP through it, and answers a `PdpError` where it read a missing
  decision as untrusted.
- `wmp_core::binding::prove_leaf_key`, behind the feature `binding`, proves that a signer holds a
  leaf certificate's key (RFC 9420 §5.3). The signer signs a probe that the certificate's key
  verifies.
- wmp-mls's `OpenMlsProvider::for_identity_with_certificate_and_key` refuses a key that is not the
  leaf's, and a chain without a key. `main` signed such a chain with a fresh Ed25519 key.
  `OpenMlsProvider::cipher_suite` names the suite of the signer.
- wmp-member reads the binding from the provider. `key_public`, `leaf_public_key` and `PublicKey`
  leave.
- The server signs an invitation as the detached JWS of wmp-invitation §2.3: compact
  `protected..signature`, `b64: false`, `crit: ["b64"]`, and the `kid` `<sender>#<thumbprint>`,
  whose fragment is the `kid` of its `/wmp/jwks` entry.
  `Invitation::signing_payload` answers the RFC 8785 form of every field except `signature`.
  `InvitationKey::verify` answers `InvitationError::Signature` for each check that fails.
- `FileSessionStore::open` answers `StoreError::Backend`, naming the path, for a file that does
  not read or parse. An absent file is the empty store. The server stops its start on that error,
  and on a persistence directory it cannot create.
- `InvitationStore::reserve` holds a nonce for one create, `consume` tombstones it, and `release`
  frees it (wmp-invitation §5.2). `reserve` and `consume` answer `InvitationError::Store` when the
  store fails, and the create then answers `-32603`.
- `wmp_core::sessionservice::Clock` stays `main`'s infallible `Fn() -> i64`. The engine server
  reads the system time through a fallible read where it can refuse (`main`'s 790b7c1e) and refuses
  a time before the unix epoch:
  - a session create that carries an invitation nonce, and the invitation mint, answer `-32603`;
  - the mailbox drops the delivery, and the log names it;
  - the readiness probe, the event-stream ticket's mint and the event stream answer `503`.
  The `Clock` it gives the session service names such a time in its log. The wasm engine reads the
  page's `now` at the start of each request. A `now` that throws or answers no finite number fails
  the request with `-32603`.
- `Profile::on_session_close` runs after `wmp.session.close` closed the session. A refused close
  runs no hook.
- `siros-wallet-state` refuses a repeated member name in every object it reads, a `presentations` entry included. `CredentialEntry::format` is optional: the empty string reads as unknown. `PresentationRecord::new` takes `PresentationData` and `Audience`.
- `siros-trust`: `Certificate::p256_key` and `p384_key` return `P256Point` and `P384Point`.
- `siros-zkp-catalogues` refuses a device key off P-256 for the nym_auth form
  (`FormError::DeviceKey`).
- A malformed `aki` value of a Trusted Authorities Query equals no held value
  (OpenID4VP section 6.1.1): `siros-trust` no longer refuses its form.
- `siros-zkp-req`, `siros-zkp-catalogues`, `siros-trust` and `proving/` read
  DCQL, CBOR, JSON, identifiers, sessions and authenticated requests through
  `siros-openid4vp`. `siros-zkp-req` holds its member faults and value macros,
  and refuses an indefinite length through the core's definite reading.
- `siros-zkp-catalogues` reads the semantics identifier from the trust
  service's facts and its stored mdocs through `siros-mdoc::stored`, and holds
  its calendar dates and ES256 signatures. Its session binds the key that
  `siros-openid4vp`'s key rule chooses for the response.
- `siros-zkp-req`'s `ReturnHandle` holds the core's `ids::DcqlIdentifier`, which holds OpenID4VP
  1.0 §6.1's identifier rule. `ReturnHandle::parse` gives the core's `InvalidId`.
  `ReturnFault::Syntax` takes no payload, and `ReturnHandleError` leaves.
- `ZkpReqQuery::parse` reads the query as the core's DCQL reader holds it, a `json::Node` tree.
  That reader refuses a repeated member name at any depth (`DcqlRule::NotObject`). `ReqItem::params`
  and `CredentialType::Profiled`'s `meta` are the core's `json::Object`. The query keeps a number
  beyond f64's range, such as `1e400`, as the core's token: a member that no rule converts accepts
  it. An `_req_sets` entry that is an unsigned integer beyond `u64` is `OptionFault::OutOfRange`.
  A `ver` that is an integer other than 1, of any size, is `ParamFault::Value`.
- `siros-zkp-catalogues`' `policy::encrypted_mode` is nym_auth's Response Mode rule: a mode the
  rulebook names on the request's channel, whose answers the core's `Registry` seals
  (`Registry::seals`). `check_request`, `signed_and_encrypted`, `admitted` and
  `NymAuthRequest::new` take the `Registry` and call it. `direct_post.cwt` passes once a
  registration seals it; the core registers none (design doc, decision 14).
- `siros-zkp-catalogues` reads a registration certificate through the trust service's verdict
  (design doc, reading 22). A request whose `verifier_info` carries a `registration_cert` needs
  a `registration_cert` verdict in the decision's facts. Without one it is
  `VerifierIdRule::RegistrationCertificate`. The `x509_san_dns` form refuses a
  verdict that names an intermediary. The `semantic` form takes the verdict's semantics
  identifier, else the access certificate's. `policy::admitted` gives the `verifier_id` of both
  forms, `PolicyRequest::facts` reads the decision's facts, and `SEMANTICS_IDENTIFIER` moves to
  `verifier_id`. `PolicyRule::VerifierInfo` follows OpenID4VP 1.0, Section 5.1: a non-empty
  array, each attestation with a string `format` and an object or string `data`.
- `siros-zkp-req` names `siros-mdoc` without its default features, and
  `CredentialType::MsoMdoc` holds `siros-mdoc`'s `DocType`. `siros-zkp-req`'s own `DocType`
  leaves, and `siros_zkp_req::DocType` re-exports `siros-mdoc`'s. `siros_mdoc::DocType` builds
  without `resolve`; `siros_mdoc::stored::DocType` re-exports it.
- `siros-trust` takes the core's `Timestamp` and identifiers. Its chain
  reader is part of the crate, without a feature, on the workspace's
  `x509-cert`, `der`, `p256` and `p384`.
- `siros-wallet-state` holds its own errors and timestamp.
- `clippy.toml` disallows `BTreeMap` and `BTreeSet`, and `split_off` and
  `split_at` on vectors, strings, slices and `str`. `wmp-core`, `wmp-mls` and
  `engine-conformance` keep their ordered maps under `#[expect]`. engine-adapter-server allows
  the lint at its crate root.
- `scripts/check_panic_sites.py` reads a `const` item's initialiser and an
  inline `const` block as build-time code.
- `engine-adapter-wasm`'s mini host builds its presentations itself. The
  PID's holds the disclosures the match named and the KB-JWT over `iat`,
  `aud`, `nonce` and `sd_hash` (RFC 9901 §4.3), with `base64` for the
  segments. The mDL's is the DeviceResponse of the selected items with the
  device signature over the OpenID4VPHandover's session transcript
  (OpenID4VP B.2.6.1); `ciborium` writes its CBOR in the core deterministic
  encoding (RFC 8949 §4.2.1).
- Rust 1.89 is the floor of every crate. The msrv job checks the workspace on
  1.89, then each crate with and without its default features. The workspace
  resolves with resolver 3. Both container images build on Rust 1.99.1, the
  pinned toolchain.
- CI builds the documentation with warnings denied, runs clippy over the
  libraries without default features, and denies warnings when it checks each
  crate alone.
- `proving/Cargo.lock` holds what proving's manifests name. AGENTS.md's gates and CI's proving
  job run `cargo metadata --locked` on proving, which refuses a lock that lags the manifests.
- `engine-core`'s OpenID4VCI flow carries `main`'s fixes up to `e441a7b8`:
  - The resume checks the authorization response's `iss` before the token
    exchange (RFC 9207). `require_authorization_response_issuer` makes it
    required. The browser page forwards the callback's `iss` and refuses two.
  - An auxiliary-data claims path reads by OpenID4VCI 1.0 Appendix C for the
    credential's format. An unrecognised `to_wallet` entry refuses the
    credential.
  - The flow issues every configuration of the selected set, under one token.
  - `credential_response_encryption` reads at the issuer level (§12.2.4). A
    configuration's member overrides it. An auxiliary-data delivery forces
    the encryption offer.
  - The Credential Request is a JWE when the issuer publishes
    `credential_request_encryption` (§11.3).
  - The host may hold the response-encryption key and open the response. Its
    ask carries the negotiated `alg` and `enc`.
  - An ask made for one configuration names its `credential_configuration_id`.
    The completion carries each entry's format, the flow's
    `credential_issuer`, the response's `credential_metadata` and the
    encrypted flag.
  - The wallet's notification flow is the only §10 sender.
  - The runtime routes an `authorization_complete` to the flow its `state`
    names.
  - `engine-adapter-server`'s response-encryption asks wait 90 seconds.
  - `engine-adapter-wasm` forwards the `signingKey` host callback.
  - The engine logs each credential response's status.
    `ENGINE_LOG_REFUSAL_BODIES=1` logs a refusal's first 256 bytes.
  - The engine decrypts a credential response JWE of up to 4 MiB, the fetch
    cap, on jose-rs 0.13.1.
- `engine-core`'s OpenID4VCI tests live in `tests/`. `engine-adapter-server`'s
  tests live in `tests/`, apart from four tests of private functions in
  `ports.rs`.

### Removed

- `crates/legacy/`: `main`'s 13 presentation crates, which no crate links. Their architecture
  document moves to `docs/legacy/wallet-core-architecture.md`.
- engine-host-match's matching on the legacy port, under decision D-M (a), pending Leif
  Johansson's agreement:
  `EngineMatchRequest`, `match_request`, `match_store`, `parse_entries`, `Match`, `MatchConfig`,
  `MatchError`, `PickError`, `NoTransactions`, `now`, and the re-exports of `main`'s presentation
  types. A host matches on the core path through the engine.
- `siros-trust`'s `QueryAuthorities`, `Admission`, `Issuer`, `Ground`, `Refusal`,
  `FactRefusal`, `Authority`, `AkiError`, `AuthorityError` and
  the generic parameter of `Unadmitted`: the core's `Facts::admits` and `Query`
  replace them.
- `siros-codec`, `siros-dcql` and `siros-oid4vp`: `siros-openid4vp` reads
  DCQL, CBOR, JSON and requests, and the crates that read them name it.
  siros-zkp-req's `DirectPostCwt` answers `direct_post.cwt`.
  crates.io's `siros-dcql` stays as siros-dc-matcher published it.
- `siros-credential`, `siros-display`, `siros-transaction-data` and
  `siros-presentation`. `docs/wallet-core-design.md`, section 10.3, names the
  crate and milestone that takes each of their capabilities; `zkp_req`
  matching and its phase 2 wait for the `zkp_req` plug-in (Appendix A). The
  generated Unicode tables and `scripts/gen_unicode_tables.py` leave with them.
- `docs/wallet-core-architecture.md`: `docs/wallet-core-design.md` is the
  contract of the presentation core.
- The selection handle, with `main`'s #363. WMP OpenID4x 3.2.3.1 keys the selection record on the
  flow id. The handle leaves these surfaces:
  - engine-ports' `MatchResult.handle` and `VpParams.selection_handle`;
  - the SDK's records, and their Kotlin and Swift bindings;
  - engine-adapter-wasm's `engine.d.ts`;
  - the mini-wallet's `match` answer and `vp` ask.

### Fixed

- engine-adapter-wasm drops each flow notification when the page gives no `onNotification`, as
  the config states. The peer had no transport, so the core path's first notification failed the
  presentation with `-32603`.
- engine-adapter-wasm's `now` dates the flows too. Each request reads `now` once, at its start.
  The WMP sessions and the flows read that time. The flows read `Date.now`, so a fixed `now`
  left them on the browser's time.
- The `txCode` ask names the started flow in `flow_id`. It named `"oid4vci-token"`, as `main`'s
  does (`main`'s `engine-core/src/oid4vci/token.rs:129`).
- engine-adapter-wasm builds under a Content Security Policy without `'unsafe-eval'`. Its
  constructor built a stand-in for each missing host callback with `new Function`, as `main`'s
  does. Such a policy refuses `new Function`. The ask of a missing callback fails at once, as the
  stand-in's rejection did.
- engine-adapter-wasm's typings and docs state that a failed flow rejects its `request` call. They
  promised a `wmp.flow.error` notification, and `FlowContext::error` has no caller outside the
  tests.
- The engine verifies the host's signature under every holder key the formats register, where it
  verified ES256 on P-256 and ES384 on P-384 alone (I1). An SD-JWT VC bound to an Ed25519 key, for
  one, ended with an error after the End-User's consent. The registration refuses a key the check
  cannot read, so no such fault follows a consent.
- The 0.7 item-layout witness raises an error where an unexpected state arises, with no default
  after it (F38):
  - a date read without a digit at an offset the circuit reads (`BuildError::Digits`);
  - a buffer that is no 𝔅_b of 192 bytes, or an offset outside the exponent's range
    (`HintError`, through `BuildError::Hints`); the hints read 𝔅_b's windows of 17 bytes;
  - an archive read past its end (`ArchiveError::Truncated`);
  - a circuit of more public inputs than inputs (`ProveError::Length`), and a proof shorter
    than its Merkle nodes (`ProofShape::fixed_len` gives `None`).

  `WidthError` names the width alone: the value is a private input, such as a position. The
  witness of each of the 24 item-layout instances is byte-identical before and after.
- An SCA attestation whose TS12 types do not compose stays reserved for TS12's entries. TS12 §3's
  `category` makes it an SCA attestation, which rb-sca-iban §9 keeps for presentations with
  transaction data. Its registration dropped the `ts12` document, so it answered a query without
  transaction data.
- A TS12 request that `main` served restarts on `main`'s path under the new width rule TS12, where
  the core path's refusal was final:
  - a TS12 entry of an unsigned request (PaSO Core §3; TS12 §3.1 lets the Wallet Unit warn);
  - a TS12 entry whose `transaction_data_hashes_alg` is a string, as CS-12 §8.1 writes it.

  Neither refusal guards security: TS12's Key Binding JWT binds no signed request, and `main` read
  a string as a list of one.
- O8 also restarts the core's C3 and C4 over `owf_payment_initiation` entries: an entry naming two
  required queries, and an entry of another profile naming the query an `owf` entry names. `owf.rs`
  names B.3.3.1's `SchemeRule::Hashes` among the type's narrowings.
- `owf.rs` states that an exclusion restarts the flow even when another credential matched the
  query. The restart keeps `main`'s offer whole, under the no-loss rule.
- siros-paso reads a metadata JWT's key and `iat` as `main`'s port did (Proof Metadata §4,
  §5.2). With x5c-based keys, a `kid` beside the chain stays unread. A JWT without an `iat`
  NumericDate fails. An `x5c` beside a key set's `kid` stays refused: §4 says "`x5c` SHALL NOT be
  used".
- siros-paso's scheme binding excludes a credential whose entries allow no hash algorithm in
  common (`BindExcluded::NoCommonAlgorithm`; OpenID4VP 1.0 B.3.3.1). Phase 2 faulted after the
  consent. engine-oid4vp registers SHA-256 alone, so no engine flow reached the fault.
- `BindExcluded::NoEntry` and `BindExcluded::UnboundEntry` carry the `Outcome` of each entry that
  does not render, such as TS12's `NotCompatible::Required`. The exclusion named no reason.
- A7 leaves ES256K out: jose-rs 0.13 verifies no ES256K, so `main`'s path refused such a
  Request Object after the restart. The core path's refusal of it is final.
- `direct_post.cwt` seals to the first key of HAIP §5's shape: `kty` `EC`, with 32-octet `x` and
  `y` (zkp_req §6.2; OpenID4VP 1.0 §8.3). It took a key of another shape, and the engine faulted
  after the consent and the proof. siros-openid4vp's `modes::p256_shaped` states the shape once.
- siros-qes reads a document's link once, when it reads the entry, and the approval's rendering
  and phase 2's fetches and checks use that reading. A URL of another scheme is a document that
  came with the request. A link that is no such URL, such as `https://` without a host or text
  that is no URL, refuses the request with `invalid_transaction_data` (`Problem::Link`; CSC
  §7.1.1, OpenID4VP 1.0 §5.1). The rendering showed such a link as included in the request, and
  phase 2 neither fetched nor refused it.
- siros-paso's `Verified::of` refuses an ad-hoc metadata JWT that does not read (Proof Metadata
  §5.2) for each credential holding a PaSO document, with the reason. It left the entry out, so
  the URI flow refused it as unverified and the reason was lost.
- siros-i18n's `Context::compile` refuses a message whose text the catalog would hold and that
  does not resolve: a message that names no argument, and a held message, its argument that
  does not display included (`CompileError::Unresolved`). It compiled the catalog without the
  text, and the failure showed only when a reader resolved the message.
- The claims kit's `statements` fails when the card refuses a statement it would show, and the
  fault names the credential: a title, a description, an issuer line or a value's label that
  breaks the rule of display text, and a literal the schemas read no value of. It left the
  statement out, so the failure surfaced only when a card was drawn.
- A credential display entry without a string `name` is skipped, and the next display source
  applies (V15). The core composes the display, so it decides by role and ignores what it does
  not understand. The credential stays usable. OpenID4VCI 1.0 §12.2.4 and SD-JWT VC §8 make
  `name` REQUIRED in such an entry.
- A risk signal measured after the wallet's time fails the PaSO response, which names the signal
  (Risk Signals §4.3). Its age clamped to 0 and passed every `max_age`. siros-paso's `respond`
  catches it from any `Paso` module. engine-oid4vp refuses it earlier, at the wallet's read
  (`WalletError::SignalAhead`).
- engine-adapter-wasm's mini host refuses a PID signing key whose `x5c` is no array of one or
  more standard-base64 strings, and names the entry (RFC 7515 §4.1.6). It dropped such an entry,
  so the mDL's `issuerAuth` carried a shorter chain, and a non-array `x5c` issued no mDL.
- engine-adapter-sdk's `HttpResponse` carries the app's header fields as `headers`, its last
  member, empty by default. The core path reads the `Content-Type` of a Request Object (RFC 9101
  §5.2.3). Without it, an SDK app's request by reference failed with "another media type".
- engine-adapter-wasm refuses a fetch answer whose flat header array holds an odd count of items.
- The engine images build again: Dockerfile and Dockerfile.headless copy `xtask/`, a workspace
  member since the build gates moved into it. Cargo refused the workspace without it.
- `cargo clippy -p engine-adapter-wasm --target wasm32-unknown-unknown -- -D warnings` passes, and
  CI's WASM job runs it. siros-openid4vp's `Reply` expects `clippy::large_enum_variant` on 64-bit
  targets alone, and wmp-core's `write_map` closes its file by scope.
- engine-adapter-wasm hands each value it gives the page through JSON text and `JSON.parse`, as
  `request` answers. A number in an ask reads as a JavaScript number. serde_wasm_bindgen wrote it
  as `{"$serde_json::private::Number": "0"}`, so the consent screens' `selected` indices arrived
  tagged.
- A page's callback declines by rejecting with an object whose `declined` member is `true`.
  engine-adapter-wasm reads it as `HostError::Declined`, which the core path answers the Verifier
  as `access_denied` (OpenID4VP 1.0 §8.5). Every rejection was a failure, so a cancelled consent
  ended with -31006 and no answer to the Verifier.
- engine-adapter-wasm's fetch request names its redirect policy `"none"` or `"max:N"`, as its
  documentation states. It wrote Rust's debug form, `"None"` or `"Max(N)"`. `purpose` is the
  `FetchPurpose` variant's serde name, the same text as before.
- The wasm config's documentation names the fetch request's members as the wire holds them:
  `max_response_bytes`, `allow_plaintext` and `timeout_ms`. It states that each flow's progress
  reaches the page through `onNotification`: no flow calls `host.progress`. engine-ports' and
  engine-adapter-sdk's `Host::progress` state the same.
- engine-adapter-server's host bridge reads a child flow's `wmp.flow.error` whose `data.reason` is
  `rejected` as the wallet's decline (WMP Core §6.2, WMP OpenID4x §3.2.6). `main`'s flow then
  answers the Verifier `access_denied`. It read every child error as a failure.
- engine-oid4vp reads a flow start that is an object without `origin` as `main`'s parameter
  form: the link's query members, which the SDKs' `startPresentation` sends. Members with a
  `request_uri` and a `client_id`, or with a `client_id` under the `redirect_uri` prefix, make the
  link `openid4vp://?<members>`, which the core path reads. Any other parameter form restarts on
  `main`'s path. The core path read every object as a
  DC API request, and ended these starts with -31006 "the DC API request names no origin".
- engine-core reads the issuer's `auxiliary_data_conflict` on the 400 error response (Credential
  Auxiliary Data §6.5). It read it on a 200 before.
- A plain Credential Response or Deferred Credential Response that carries auxiliary data or a
  secret seed is refused. The deferred response missed the check before.
- The mini-wallet reads `seedCommits` and `credentialUsable` from the presenter wasm's module.
  It looked for them on `ZkpPresenter`, so the receipt check and the expiry filter never ran the
  wasm's check.
- The realeyes example's presenter wasm is rebuilt. Its `prepare` required `system`, which the
  mini-wallet leaves to the wasm's selection.
- The engine server runs `run_lifecycle_sweeps` every `SWEEP_PERIOD_SECS`, 60 s, through
  `spawn_lifecycle_sweeps`. A pass removes the expired sessions and runs their expire hooks. It
  removes the expired nonces (wmp-invitation §2.4) and releases the state of ended sessions. Each
  step runs whatever the others answer, and the log names each step that fails.
- `ValkeySessionStore` rotates a resumption token through a compare-and-set script. Of the
  rotations that present one token at once, exactly one succeeds (core §4.5.2).
- `ValkeyInvitationStore::put` writes with `SET NX` and refuses a taken nonce (wmp-invitation
  §2.4).
- wmp-mls writes each certificate length of the X.509 credential as RFC 9420 §2.1.2's
  variable-size integer: one byte to 63, two to 16383, four beyond. A length from 64 to 127 took
  one byte, and a length beyond 16383 was clamped. The provider refuses an empty chain.
- `POST /wmp/invitation` refuses a body that is not a JSON object with `-32602`. A `ttl_secs` that
  is absent, no integer or not positive gives the configured TTL. A request without valid
  credentials answers `401` (wmp-transport §4.3.1). A server failure answers `500`. A session
  store or a replay cache that cannot answer gives `503`.
- `FileSessionStore` and `FileInvitationStore` survive a power loss. Each write syncs the temporary
  file, renames it over the store file and, on unix, syncs the directory. The store answers only
  after that. A `FileSessionStore` write that fails leaves the memory as the file holds it: the old
  records, or the new ones when only the directory sync failed. Its edit that changes nothing
  writes nothing.
- Each `credentials` entry of an issuance's completion carries the `format` of its credential
  configuration (OpenID4VCI 1.0 §12.2.4). The 1.0 Credential Response carries no `format` (§8.3).
  `main` copied the response's `format`, so it reported an empty `format` against a 1.0 issuer.
  - A response `format` that differs from the configuration's fails the issuance, and the reason
    names both formats.
  - An offered configuration without a `format` refuses the flow before the token request, so the
    grant stays unspent. The reason names the configuration. `main` issued that credential and
    reported `""` as its `format`. engine-vectors d7 gives `"format": "dc+sd-jwt"` to the 26 VCI
    configurations that had none.
  - engine-core resolves the offered configurations once, before the grant. The result is an
    `OfferedConfigurations`, and each of its `OfferedConfiguration`s has a `format`. These
    functions take it in place of the offered ids:
    - `IssuerKeys::gather`;
    - `entitlement::check_entitlement`;
    - `selection::select_configurations` and `selection::available_of`, which also drop the
      metadata.

    `auxiliary::secret_delivery_of` takes one `OfferedConfiguration` in place of the raw
    configuration.
  - engine-core's `CredentialResponse` drops `format_specific`. It held a copy of the response's
    `format`, and no code read it.
- engine-conformance leaves no vector out silently. `main` has each defect below.
  - The loader stops at the first unexpected state and names its path and cause. `main` skipped an
    unreadable `vectors` directory, an unreadable file and any entry that is no `.json` file.
  - Each entry of `vectors` is a `.json` vector, except `PROVENANCE.txt`. A directory without a
    vector fails the load.
  - The schema validator applies each keyword beside its siblings (JSON Schema 2020-12 Core
    §7.7.1.1). `main` returned after a `oneOf`, a `$ref` or an `enum`.
  - Since engine-vectors bf27eaf, the schema's top level holds a `oneOf`. `main` then accepted a
    vector without `id`, with an unknown member or with an invalid step.
  - A `false` subschema refuses every value, and `const` and `uniqueItems` apply. A keyword the
    validator does not implement refuses the document.
  - A go-observed vector without a valid `review_by` fails. `main` let it gate. The sunset now
    applies to a JSON-RPC vector too.
  - `ENGINE_VECTORS_DIR` may name a non-UTF-8 path. An empty override is an error, and so is a
    path that exists as no directory. Without a repository, its vectors still do not run, and
    stderr says so.
  - `run_all` returns the load error. `main` reported it as one skipped vector.
  - `VectorFile` carries its kind as `VectorKind`: a script, or an RPC `input` and
    `expected_error`. `load_from` loads the repository at a path, and `vectors_dir` is gone.
- wmp-core's WMP vector harness reads `manifest.json`. `main` never read it, so a new vector file
  would never run.
  - A `.json` file that the manifest does not list fails the run. So does a kind without a harness.
  - The structural checks cover each `rpc` and `interop` file that the manifest lists.
  - stderr names the `transport-http` vectors as not run. This repository has no WMP HTTP/SSE
    transport server.
  - A vector file that cannot be read fails with its cause.
- engine-conformance runs no vector on a value that it invents. `main` has each defect below.
  - A transcript's `setup` names `time`, an integer `entropy_seed` and `pdp`. A missing one fails
    the vector. `main` defaulted the clock and the seed, and it trusted every issuer.
  - A `setup` or step member that the runner does not build stops the vector, and the report names
    it. `main` ignored such a member, for example a session record's `version`.
  - A JSON-RPC vector's invitation and session records parse whole. `main` defaulted an absent
    member and dropped a member of the wrong type.
  - A response or a message that is no JSON fails the step with its cause. `main` compared it as
    `null`.
  - A host answer of another shape fails the vector. An ask that no step answers is refused.
    `main` answered empty values, and it wrapped a signature byte above 255.
  - An expected header or array element that the engine leaves out fails, under `*` too. On
    `main`, a vector that expects `"DPoP": "*"` passed a request without a `DPoP` header.
  - A `$.` reference to a binding that no step captured fails. `main` used it as text.
  - A `wmp_out` step names `error_code` exactly when it names `must_refuse`. `main` ignored a lone
    `error_code`.
  - An `encrypt_to_offer` reply reads the offer's `jwk`, `alg` and `enc`. `main` defaulted the
    algorithms, and a failed encryption gave an empty body.
  - A failure that a JSON-RPC vector's world records fails the vector. `main` never read it.
  - A JSON-RPC vector holds no PDP, so a trust evaluation fails it. `main` trusted every issuer.
  - Of several session records, the record that the input's envelope names gives the principal.
    `main` sent the request without a principal.
  - A `null` client certificate sends the request without a principal. `main` used the session
    record's principal.
  - A reply status outside 100..599 fails (RFC 9110 §15). `main` truncated it to 16 bits.
  - A long failure text is cut between characters. `main` could panic inside a multibyte character.
- siros-openid4vp runs every case of the WMP repository's
  `vectors/openid4x/transaction-data-hashes.json` from `WMP_VECTORS_DIR`. `main` ran a vendored copy
  of an older revision, and this branch had lost that test.
- The WMP vector harnesses read a non-UTF-8 `WMP_VECTORS_DIR`. `main` fell back to the sibling
  checkout.

## [0.8.0] — 2026-12-02

### Added

- **The `did:mls` method — the group as the audience identifier (#169, spec PR #60's self-resolving model)**: the wallet half of the CS-15 §13 acceptance model. A request whose `client_id` is `did:mls:<group_id>` (the RFC 9420 GroupId, base64url, untransformed) resolves **locally, in the did:key model**: the resolver constructs the DID document from the identifier — deterministic, identical for every resolver, fetched from nothing and no one; no port call, no network, no dependence on the KeyPackage publication path. The derived document is minimal and **empty by design** (id, empty `verificationMethod`, empty `authentication`) — the honest difference from did:key: its identifiers carry key bytes (self-certifying), `did:mls` carries the group *name* (self-resolving in the no-fetch sense, not self-certifying). The empty verification set routes the request's signature check to the **x5c chain** the JAR header carried (verified before any scheme processing): no DID key ever vouches for the verifier; the trust evaluation reads the chain. The KB's `aud` binds to the client_id per OpenID4VP 1.0 (`aud = did:mls:<group_id>` — the presentation is *for the group*, wmp-mls §9.2); the session correlation rides the `nonce` (§9.4, the proven pass-through). The did scheme's JWT-secured rule fires first: an unsigned `did:mls` request refuses — the chain is the entire signature story. Three tests: the acceptance round's own group id resolves locally (the resolve port never runs; the chain is the key material; the group id itself the evaluated subject), an unsigned request refuses, and a non-mls `did:` method still resolves (gap A2 unchanged). The verifier half needs no change (`caller_client_id`, verifier-core v0.3.0).
- **The ssc fixture contract pin (#166)**: the issuer's delivered §4.1 entry — the vocabulary exactly, sha-256, the `[doctype, ssc]` path, the 16-byte opening — reads through `secretSeedOf` with the exact bytes back; the Kotlin SDK's `AuxiliaryDataV01` twin runs the same fixture (SDK #457), so drift on either side of the wire fails visibly in both readers.

## [0.7.8] — 2026-12-01

### Added

- **The presenter-refusal event — the vp refusal's cause reaches the page (#164, finding 2's follow-up)**: the presenter's honest seed refusal surfaced to the page as a bare `SIGN_REFUSED` — indistinguishable from a load blip or an unverified request, though the record class alone has a remedy (reset-and-receive). The presenter's `vp` refusals each carry their cause now, as a typed `PresenterRefusalCause` (six classes: `presenter-load-failed`, `match-context-missing`, `query-not-found`, `record-seed-missing`, `verifier-unverified`, `engine-refusal` — the wasm's own code rides in the message). The wallet surfaces it as the **`presenter-refusal` onEvent** (`flowId`, `code`, `cause`, `message`); the engine still gets the allowlisted `{refusal: {code}}` alone, never the presenter's internals. The checks run honest-first — a seed-less record, an absent query, or an unverified request names its own refusal without waiting on a wasm load that could not fix it (#146's retry logic unchanged, just later). Four seam tests, each asserting the engine's stripped answer beside the paged cause.

## [0.7.7] — 2026-12-01

### Fixed

- **The match does not offer expired credentials (#162, issue #161 — the SDK's #451 parity, found on-device validating it)**: the mini-wallet's default match selected by format + vct only — never validity — so an expired credential that matched the filter was selected, the flow ran `credential_selection` + consent, and the wasm presenter's validity test refused at `prepare` → `SIGN_REFUSED` → the `access_denied` error JARM. The doomed-consent UX. Per format, fail-open at every seam it cannot judge:
  - **mso_mdoc**: the wasm presenter's **new `credentialUsable` export** — the same credential half `prepare` tests (form, signature, validity), at the wasm's own clock, answering `{usable, code}` with the first failed test's own code (the #146 diagnostic lesson). The wasm not loaded (the #147 retry handles transients), the export absent (older builds), or the check thrown: the record stays; the `vp` step refuses honestly.
  - **dc+sd-jwt**: the payload's unverified `exp` (a filter input, never a trust decision). No `exp`, or the payload does not decode: the record stays.

  When the wallet holds an expired AND a fresh credential of the same type, the expired is skipped and the fresh one answers; an expired-only wallet answers empty — the engine's `no_matching_credential`, the honest refusal, never a doomed flow through consent. Four TS match tests + three wasm `credentialUsable` tests.

## [0.7.6] — 2026-11-30

### Fixed

- **The metadata parse reads the documents' `svg_templates` spelling (#159, found live by the realeyes session)**: #154's parse guessed the camel shape (`svgTemplates`, `color_scheme` top-level on the template) and missed the array **entirely** — a document carrying an SVG template parsed as `svgTemplates: []`, and the web host fell back to the flat color card while the SDK sample apps rendered the published artwork. The documents' contract (the Kotlin `MddlTypes`' model, the `MddlSchemaFetcherTest` raw-JSON decode, the registry's live `nym_auth` document) is `rendering.svg_templates` (snake) with the template's `color_scheme` and `orientation` nested under `properties`. The parse now reads that shape first with the camel spellings kept as back-compat, and `SvgTemplateInfo` gains `orientation`. Verified against the live document: `properties.orientation: landscape` beside the flat pair.

## [0.7.5] — 2026-11-30

### Added

- **The credential display metadata module (#154)**: the Kotlin SDK's `CredentialMetadata`/`CredentialCard` logic, ported to the TS library so every web host renders the same card truth the Android app does — `parseCredentialMetadata` (the VCTM/MDDL document parse, `vct` and `doctype` both accepted), `cardLabels` (the two text slots decided together so neither repeats the other), `issuerLabel`/`credentialTypeBadge` (URL-shaped identifiers shortened to the last path segment, reverse-DNS/URN left whole), the **color contract** (`parseColor`/`luminance`/`contrastRatio`, a declared pairing below the 3:1 floor falls to the computed `contrastingTextColor` — no issuer metadata can produce an unreadable card), and `typeTintColor` (the FNV-1a-derived tint, stable per type, written out so it cannot drift across runtimes). Five test suites mirroring the SDK's rules.
- **The TS11 registry client (#157)**: `Ts11TypeMetadataClient` — `docs/ts11-registry.md` (#156, the contract) implemented over the wallet's injected seams (fetch/clock/storage; never inside the wasm engine, R-G2). The three resolution strategies in order (the TS11 registry `<registryUrl>/type-metadata?vct=<type>`, the issuer type-metadata endpoint, the well-known VCT path), the `vct#integrity` pin **directing** resolution (SRI over the raw bytes, sha256/384/512, constant-time, URL-safe tolerated), and the two cache layers (in-memory 1800s positive-only; the optional persistent positive-AND-negative layer with fresh 24h / hard 7d windows and background revalidation). Eight tests; 48/48 green.

### Docs

- **The TS11 registry client contract (#156)**: `docs/ts11-registry.md` — the resolution rules pinned spec-first (the `zkp_req_core.md` pattern, one truth two readers), for the TS port to implement and the Kotlin SDK's `VctmFetcher`/`MddlSchemaFetcher` to be audited against. Records the SDK's locale-aware display selection (exact tag → language prefix → first) superseding the parse module's `display[0]` simplification at the resolution layer.

## [0.7.4] — 2026-11-29

### Fixed

- **The poisoned wallet instance (#146, #147 + #148; found live at the realeyes demo, resolved by reinterpretation from the finding-2 "stale record")**: one transient failure loading the proving assets permanently killed every subsequent zkp_req presentation in that wallet instance — until a page reload. Two halves landed:
  - **The presenter's load retry can actually retry (#147)**: the JS module map caches a failed `import(url)` for that URL permanently, so the retry as written re-imported the same URL and received the same cached rejection. The retry now imports a **cache-busted URL** (`?retry=N`), `vp` makes **one more load attempt** before the honest refusal, and the load failure **logs loudly** (it was fully silent: the page's message area claimed the proof was submitted while the verifier received an error JARM).
  - **The wasm prover pin-retry contract (#148)**: the wasm surface holds no poison state — `ZkpProvers` stores `Option` (a refused pin leaves `None`, nothing half-loaded), `loadLongfellow` is re-callable (the retry on the SAME instance loads clean after a failure; a failed reload leaves the loaded system intact; the reload replaces, never stacks), `ZkpPresenter::prepare` is stateless per call. Two wasm tests pin it over the pinned artifact itself. The CI's Proving workspace job now fetches the artifacts **before** the build steps (the tests embed them at compile time).

## [0.7.3] — 2026-11-29

### Fixed

- **The zkp_req ask selects by the source format it names (#144, found live at the realeyes demo)**: 0.7.2's format filter demanded strict equality between the query's `format` and the stored record's — but a zkp_req query is a proof-format ASK satisfied BY a stored credential of the SOURCE format it names in `meta.source_format` (the nym_auth presentation: query `format: zkp_req`, `meta.source_format: mso_mdoc`, against the stored `mso_mdoc` record; confirmed against the deployed verifier's own catalog). Strict equality never accepts it, so 0.7.2 selected NOTHING for every zkp_req presentation — one held credential and two alike. `firstAccepted` now accepts the formats the query's own members name: the query's `format` and, for the zkp_req ask, `meta.source_format`. Plain-format queries unchanged; a `vct_values` filter unchanged; a zkp_req query naming an absent source format still refuses (the honest `no_matching_credential`). Three regression tests; 34/34 green.

> **The [0.7.2] correction**: its format filter unselected every zkp_req presentation — the nym_auth demo's entire present leg. The single-credential successes that passed its live verification were the pre-#142 module served from the browser's HTTP cache (the demo server's 5-minute lib max-age masked the regression in both directions). Superseded by 0.7.3; the tag and its artifacts are left as cut. The accumulated-wallet half of its entry stands.

## [0.7.2] — 2026-11-29

### Fixed

- **The mini-wallet's default match answers the accumulated wallet (#142, found at the realeyes demo's #141 verification)**: with more than one credential stored, the presenter's default match refused — `stored.length !== 1` answered every DCQL query empty, so the flow died at `no_matching_credential` and posted `access_denied`; a wallet that accumulated credentials could not present at all (one matching credential beside an unrelated one refused identically). The default now answers **per query** with the first stored record the query's own filter accepts — `format` equality when the query names one, `meta.vct_values` membership when the query names them (the record's *unverified* `vct` decode — a filter input, never a trust decision; the proof construction verifies later; an mdoc record decodes no `vct` and honestly fails a `vct` query) — first matching in storage order, deterministic. A query nothing satisfies stays unanswered — the engine's required-query check answers the honest `no_matching_credential`. Pages keep `ui.match` for the deliberate choice. Five regression tests; the engine's selection-forwarding was verified faithful (the truncation was the presenter's alone).

## [0.7.1] — 2026-11-28

### Added

- **The §14.2 Response Code relay (#138, issue #136)**: the verifier's v0.3.0 answers a done `direct_post` with `{"redirect_uri": "<verifier>/vp/complete?response_code=<one-time code>"}` — the flow's completion notification (`wmp.flow.complete`, the outgoing wire the wallet consumes) now carries **`redirect_uri`** and **`response_code`** beside `presented`/`credential_ids`: the cross-device material the wallet UX surfaces when it cannot reach the starting browser (the code shown to the user, the completion URL rendered as a QR). The same-device relay keeps riding the `open_authorization` ask. Both members additive — old wallets parse unchanged, bound flows stay fail-closed. The SDK-side relay (custom tab / QR) rides the SDK version line that pins verifier-core v0.3.0.

## [0.7.0] — 2026-11-27

### Changed

- **The jose-rs re-pin to upstream 0.13.1 — the fork ride retired (#130)**: kushaldas/jose-rs#33 (merged as `cf9e7e81`) raised `MAX_TOKEN_BYTES` 1 MiB → 4 MiB and **v0.13.1 is published on crates.io**; the workspace pins move `0.10` → `0.13.1` across every crate and the `[patch.crates-io]` section is removed — the removal condition 0.6.2's entry named, met the same day. One test-only API change rides along: `Claims.extra` moved `HashMap` → `BTreeMap`.

### Added

- **The signed well-known + the `participant_id` (#132, #100 gaps 1–2)**: `Accept: application/jwt` answers the WMP well-known as a compact JWS — the same document, the participant chain in the `x5c` header (RFC 7515 §4.1.6: standard-alphabet base64 DER, not base64url), the signature under the chain's leaf, self-verified before serving (CS-15 §7.2: the configuration as **attestation**, the eDelivery profile's trust model — verifiable without the TLS session). Unconfigured answers `406`; a broken pair answers `500`. `participant_id` joins the document (CS-15 §7.2's MUST, the `x509:san:dns:…` form), from `ENGINE_PARTICIPANT_ID`.
- **The participant credential port — the PKCS#11 home (#133)**: the certs&keys behind `ParticipantCredential` (chain + JOSE alg + `sign_compact`) — two homes shipped: the config's PEM pair, and a PKCS#11 token (the off-by-default `pkcs11` feature: kryptering's `Pkcs11Signer` through jose-rs's own `&dyn Signer` seam — the key never leaves the token, CS-15 §8.4's WSCA/QSCD). Both probe at construction (the key signs, the leaf must verify — a broken pair fails at the start line); `EngineServer::with_participant_credential` is the injection point for other homes. Knobs: `ENGINE_PKCS11_MODULE` (set = the token wins), `ENGINE_PKCS11_SLOT`, `ENGINE_PKCS11_PIN`, `ENGINE_PKCS11_KEY_LABEL`, `ENGINE_PKCS11_ALG`.

### Fixed

- **The x509 SAN binding (#129)**: the `x509_san_dns`/`x509_san_uri` arms verified the request object's signature under the `x5c` leaf's key but never compared the client_id's **value** against the certificate's own SAN entries — any signed request could claim a SAN name the certificate never carried. The arms now parse the leaf (x509-cert) and refuse with `ClientIdSanDnsMismatch`/`ClientIdSanUriMismatch` on a mismatch; an absent SAN extension binds none.
- **The wmp-mls Welcome hardening (#134, issue #127)**: `process_welcome_for_group` refuses — committing **nothing**, both ids named — when the Welcome's MLS GroupId is not the declared one (the GroupInfo is encrypted, so the check belongs inside the provider); `stage_welcome`/`commit_staged` hold the join between the caller's checks and the commit. `generate_key_package` carries the **configured signer** and the `credential()` path (the X.509 chain when configured, basic otherwise) — RFC 9420 §5.3.1 end to end — and a suite whose signature algorithm the signer does not serve refuses loudly, never a fresh per-suite key beside the identity.
- **The jose fork pin's reachability (#126)**: 0.6.2's fork pin (rev `5e8ada5`) was orphaned when the test-fix amend moved the `cap-4m-0.10` tip to `a21303e`; the pin named the reachable tip from here on. *(0.6.2's tagged tree predates this fix — see the note under [0.6.2].)*
- **The zkp-req formats reader (96d441f)**: accepts the deployed chain's `proof_system_values` beside the rulebook's `proof_backend_values` — the draft-era spelling the deployed verifier's config schema names.

> **The [0.6.2] correction**: the 0.6.2 release was cut 19 minutes before the fork pin's reachability fix (#126) and one day before the upstream re-pin (#130) — its tagged tree and its release artifacts bundle the orphaned fork-pin state the workspace no longer carries. Superseded by 0.7.0; the tag and its artifacts are left as cut (nothing reached Maven Central from it). Its behavioural claims stand: tokens under 1 MiB behave byte-identically, and the 4 MiB cap holds in both the fork and the upstream pin.

## [0.6.2] — 2026-11-26

### Changed

- **The workspace rides our jose-rs fork — the 1 MiB emit cap lifted to 4 MiB (#125)**: jose-rs 0.10's `MAX_TOKEN_BYTES` refused the ~1.1 MiB JARM JWE the wasm engine emits for zkp presentations (the Longfellow proof alone is ~620 KiB) — at the last inch, after the proof builds and the token assembles. The `[patch.crates-io]` section points at `sirosfoundation/jose-rs` (the `cap-4m-0.10` line): the one-constant raise, the same patch the realeyes demo proved live. The raise rides upstream as kushaldas/jose-rs#33 (the fork's `raise-max-token-bytes` branch); the section is removed when upstream ships it and the workspace re-pins. Tokens under 1 MiB behave byte-identically.

> **Corrected in 0.7.0**: this release was cut 19 minutes before the fork pin's reachability fix (#126) and one day before the upstream re-pin retired the fork (#130) — the tagged tree and its release artifacts bundle the orphaned pin state the workspace no longer carries. Superseded by 0.7.0; the tag and its artifacts are left as cut (nothing reached Maven Central from it).

## [0.6.1] — 2026-11-26

### Fixed

- **The wasm peer's message cap fits the JARM (#122)**: the Longfellow zkp proofs are ~620KB, the JWE-wrapped presentation ~1.1MB — the wmp-core default 1MB peer cap refused the JARM at the last inch (the flow reached `submitting_response` and the peer dropped it). The wasm engine's peer is an in-process boundary; the dispatcher raises the cap to 4MB.
- **The wasm presenter's assemble writes the rulebook's `ZkpPresentation` (#122)**: the nym_auth rulebook v0.4's shape (flat — `system_id`, the raw `proof` bytes, `issuer_key_set`, `? proof_time`, `results`; no `proof_backend`, no envelope) is what the deployed verifier's parser and the native SDK presenters speak. The draft-0.1 envelope the assemble used to emit carried `proof_backend` — the unknown member the verifier refused (the demo's `presentation_unknown_member`). The prover still produces the envelope internally; the boundary promotes its `inputs` to the rulebook's top level. Live-proven: the verifier accepted the assembled presentation.

## [0.6.0] — 2026-11-26

### Added

- **`export_group_info` on the `WmpMls` FFI surface (#118, issue #108)**: the wallet-driven group create can now mint spec §3.1's `group_info` param — the pass-through follows the surface's own pattern, and the regenerated Kotlin/Swift bindings carry `exportGroupInfo`.
- **The Valkey-backed session and invitation stores (#113, issue #109)**: `ValkeySessionStore` (JSON values, the session's own expiry as the TTL, `SCAN` not `KEYS`) and `ValkeyInvitationStore` (single-use via `GETDEL`), behind the `valkey` feature, wired by `EngineServer::with_stores()`.

### Fixed

- **The wasm host asks cross as plain objects (#121)**: every JS crossing in `engine-adapter-wasm` serializes maps as plain objects (`serialize_maps_as_objects`), never `Map` — a JS host reading `params.dcql_query.credentials` saw `undefined` and `JSON.stringify(Map)` answered `{}` (found live in the realeyes demo: every raw-JSON member of the match ask read as empty).
- **The engine advertises and accepts the security modes it serves (#116, issue #110)**: `tls` always, `mls` iff the build carries the MLS handler — one list (`handler::security_modes`), the well-known and the session create both reading it, so a wallet that offers an advertised mode never meets a `-31002`.
- **The tools gate answers the session's own semantics (#117, issue #104)**: a `tools/*` call naming a lost session answers `-31000` (not the misleading `-31005` that bricked wallets until a hard restart), an expired record answers `-31001`.
- **The mini-wallet host-UX contract (#120)**: the library ships no renderer — `modal.ts` moved to the example, `AdoptModal` is the contract in `types.ts`; the store put is awaited, the flow-start answer is bounded, the fresh-key ask is get-or-create per flow, `dispose()` exists.
- **The zkp presenter seam (#119)**: `mini-wallet` answers the engine's `vp` ask over the browser proving wasm — the Handover CBOR pinned against the catalogues' vectors, the verifier id strictly the engine-verified `client_id`.

## [0.5.0] — 2026-11-26

### Changed

- **openmls 0.10 (issue #115)**: wmp-mls upgrades openmls 0.8.3 → 0.10.0-rc.1, openmls_rust_crypto 0.5.1 → 0.7.0-rc.1 (hpke 0.8, hpke-rs-libcrux 0.8.1, libcrux ≥0.0.10), openmls_basic_credential and openmls_traits → 0.7.0-rc.1. **All eight RUSTSEC advisories lifted** (2026-0124/0330/0331/0207/0208/0209/0211/0212); cargo audit: 11 → 3 vulnerabilities (the 3 remaining are pre-existing and unrelated).

### Fixed

- **`create_group` never passed the caller's `cipher_suite` to the builder** (`let _ = suite;`) — every group was silently minted on the default 0x0001, and a 0x0002 member's add failed valn0201. The spec's `cipher_suite` param now governs the group (a pre-existing latent bug surfaced by the 0.10 upgrade's Capabilities Reject policy).
- **`Capabilities::new` Reject policy** (the 0.10 semantic break): an unset ciphersuite list is now *empty* and every group create refused its own group. Fixed by advertising both wire suites (0x0001, 0x0002) explicitly, and the KeyPackage leaf also advertises both credential types (a package must be addable to a group holding an X.509 member).

### Added

- **The signer-accepting constructor** (`for_identity_with_certificate_and_key`): reads the leaf's PKCS#8 key, derives the signer type from the key's own OID (Ed25519 RFC 8410 / P-256 RFC 5915), falls back to the fresh-Ed25519 behaviour on `None`, and fails closed (-31004) on any other algorithm. The X.509 credential's signature key now matches the certificate's key (RFC 9420 §5.3.1's key binding) — the coherence the siros-verifier-core WMP surface was waiting on.

### MSRV

- **The workspace floor raised 1.89 → 1.94** — the openmls 0.10 line declares 1.94. The `msrv` CI job installs 1.94 with this release.

## [0.4.2] — 2026-11-25

### Fixed
- **The certificate length in the X.509 credential uses the MLS varint encoding** ([Jochen's analysis from the interop]):
  the certificate data used a uint16 length prefix (`03 36` for 822 bytes) where RFC 9420 §5.3 expects the MLS varint
  (`43 36`). Echo's ts-mls stopped with "Data length exceeds buffer" on the uint16 form — the basic-credential runs
  joined fine, so it was specific to the X.509 path.

## [0.4.3] — 2026-11-25

### Added
- **The DPoP per-request proof** (wmp-core §4.4.8): the DPoP model (RFC 9449) for HTTPS sessions that cannot carry
  the client's credential at TLS. The proof is a compact JWS with `x5c`/`kid` in the header, payload
  `{htm, htu, iat, jti, sid}` (the session binding), sent as `Authorization: DPoP <proof-jws>`. The transport
  verifies the proof and stamps the principal from the certificate's subject. Deployments terminating TLS without
  forwarding the client certificate accept DPoP-authenticated requests.

## [0.4.4] — 2026-11-25

### Fixed
- **DPoP `sid` on session.create** (wmp PR #46): the proof payload omits `sid` for `session.create` messages and
  requires an exact session-id match on every other request. `for_session_create` builds the omitted-sid payload;
  the transport enforces the same rule and identifies `wmp.session.create` from the JSON-RPC body.

## [Unreleased]

## [0.4.1] — 2026-11-25

### Added
- **The invitation bootstrap auth** (wmp-invitation §5.2, #112): when a `wmp.session.create` carries a valid
  `invitation_nonce` and the caller is unauthenticated, the engine stamps a synthetic principal — the invitation IS
  the identity for the join. The engine stays in strict mode; the bootstrap is the only relaxation.
- **The file-backed session and invitation stores** (#109, #112): `ENGINE_PERSISTENCE_PATH` wires `FileSessionStore`
  and `FileInvitationStore` — sessions and invitations survive restarts. Empty path = the memory stores (the default).
- **`EngineServer::with_stores()`** (#112): the pluggable injection point — deployments bring their own
  `SessionStore` + `InvitationStore` (the Android SDK's Room, the iOS SDK's Core Data, a Go backend's database).
- **The X.509 MLS credential** (#112): `OpenMlsProvider::for_identity_with_certificate()` carries the subscriber
  certificate chain — the MLS credential is X.509 for certificate-backed schemes (wmp-mls §2.3), the BasicCredential
  otherwise. Found live at the Cleverbase interop: Echo's MLS refused to decrypt our first message because our
  member carried a BasicCredential while the scheme called for X.509.

## [0.4.0] — 2026-11-24

### Fixed
- **The group's advertised credentials + the GroupInfo export** ([#107](https://github.com/sirosfoundation/siros-wallet-core/pull/107), found live at the Cleverbase interop):
  the provider's `create_group` never advertised the accepted credential types (wmp-mls spec §2.3's MUST; RFC 9420 valn0104) — adding a peer whose KeyPackage carries an X.509 credential refused with "Credentials are not acceptable". The builder now advertises both `x509` and `basic`. `MlsProvider` gained `export_group_info` (spec §3.1's create param — the peer's validator demanded it live).

## Unreleased

### Added

- `siros-explain` is the error contract: `Explain` gives an error's stable id,
  `err.<scope>.<id>`, and each named argument by its key: the field, which a
  reader takes by its type or by its `Display`.
  `#[derive(Explain)]` (`siros-explain-derive`) sits beside thiserror's derive:
  each struct or variant carries `#[explain(id = "…")]` or
  `#[error(transparent)]`, a named field is an argument, a cause is `#[source]`
  or `#[explain(skip)]`, a tuple argument and a field spelled `r#source` are
  refused, and an id given twice in a crate fails the build. `scope!` names a
  crate's scope once, at its root. Under `check`, each derived id registers a
  row that `check::rows` reads.
- `siros-derive-internals`: the field rules `#[derive(Explain)]` and
  `#[derive(Message)]` share, which siros-explain-derive and siros-i18n-derive
  call through its `Derive` trait.
- `siros-syntax` holds the checked texts and values: `checked!`, `Keyed` with
  `Entry` and `Repeated`, the non-empty `AllOf`, and `Count`, `Decimal`,
  `Amount`, `Currency` with ISO 4217 List One (SIX's `list-one.xml`, published
  2026-09-17, vendored and read by the build script), `Date`, `Time`,
  `OffsetTime`, `Offset` and `DateTime`. Each value type writes its literal form
  as `Display` and parses exactly that form, refusing any other text with
  `Malformed`. `Digits`, one or more ASCII digits as written, give their count
  through `Count::from`. Its errors derive `Explain`.
- `siros-i18n` resolves the wallet's texts. A `Context` holds the
  MessageFormat 2 sources of one locale, each loaded whole and checked
  (`LoadError`); `Context::resolve` makes a `Text`, styled spans, from an error
  or a statement (`ResolveError`), and no other code makes one. A statement
  derives `Message` (`siros-i18n-derive`). Every argument is typed: the
  context's `Formatters` give each type the functions a call may name on it and
  at most one default, which a placeholder, a declaration and a selector that
  name no function take (`ResolveError::Unformatted`, `ResolveError::Selector`,
  `RegisterError`). Every type takes `:string`, which writes its `Display` as
  given, by default where it registers no other. The functions read the
  argument's text: `:number` and `:integer` parse an MF2 number literal and
  show its fraction digits as written; `:currency` (its `currency` option
  literal or variable), `:siros:date`, `:siros:time` and `:siros:datetime`
  parse their operand. An option's value is a literal or a variable's value: an
  argument's text, a literal, or the value of a declared call. The load refuses
  an option of the `u:` namespace. Names, variant keys and selector literals
  compare as written. A load takes memory in proportion to its source, and time
  in proportion to its source and, for each use of a call, to the calls its
  operand's value applies. Each function sits behind its feature: `number`,
  `currency` and `date`, the defaults with `derive`. `check` holds
  `Context::check`. `escape` writes a resource value that resolves to a given
  text, and `Context::bidi` takes the app's bidi strategy. ICU4X 2.4 over CLDR
  49.0.0 is its oracle.
- siros-i18n's `check` feature is the wallet's one completeness test: each
  derive registers its id and argument names, and `Context::check` refuses an
  id two crates share, an id no source words, a message that names an
  argument its row lacks, and a formatter whose options no module defines.
- `siros-i18n-derive`: `#[derive(Message)]` on a statement, its id under the
  crate's scope and its named fields as arguments. A repeated id fails the
  build; under `check` each id registers a row for `Context::check`.
- `siros-cldr` writes a language's format options from CLDR's JSON release
  49.0.0 as MF2 source: a resource head and `[formats.<format>]` sections.
- Each is edition 2024 and unpublished.
- CI's per-merge job runs siros-i18n's ignored tests on a push to `main`.
- The architecture contract's messages component (§4.19, layer L0): an error
  is a stable id and named arguments, a statement a `Message` of the same
  shape, and the wallet words both in MessageFormat 2 sources that a `Context`
  loads and resolves into `Text`; the UI lays out the result (D4, §4.17).

### Changed

- Rust 1.89 is the floor of every crate. The msrv job checks the workspace on
  1.89, then each crate with and without its default features. The workspace
  resolves with resolver 3. The test image builds on Rust 1.99.1, the pinned
  toolchain.
- `engine-adapter-sdk` links UniFFI and tokio in every build; the
  `tokio-runtime` feature and the default features leave.

## [0.3.9] — 2026-11-24

### Fixed
- **An authorization answer routes to the flow its state names** ([#106](https://github.com/sirosfoundation/siros-wallet-core/pull/106), closes
  [#105](https://github.com/sirosfoundation/siros-wallet-core/issues/105)): the EBW-OID issuance with PID authentication died at the credential
  step (`flow.action failed: Method not found`) — the apigw's openid4vp login is its own flow here, and the oid4vp family refuses every action
  with -32601, while the Go engine ran the login and the issuance as one flow so its `resumeWithAuthCode` always landed on the stash's owner.
  The handoff now writes a `state → flow` index beside the stash (same 600s TTL), and the runtime routes an `authorization_complete` whose
  state names a live owner to that owner — the CSRF check, the token exchange and the whole issuance tail run where the stash lives, the Go
  topology restored for the resume. Found live at the Cleverbase interop (the Pixel, twice reproduced); an answer whose state names no stash
  keeps its own family's answer, the oid4vp -32601 included.

## [0.3.8] — 2026-11-24

### Added
- **The invitation signing key publishes** ([#101](https://github.com/sirosfoundation/siros-wallet-core/pull/101)):
  `GET /wmp/jwks` serves the JWKS (RFC 7517 — each JWK carrying its `kid`, the thumbprint the invitation
  JWS's `kid` names), and the well-known document embeds the same set as `invitation_jwks` and names the
  `jwks` endpoint. The kid-resolution path wmp-core §12.2 REQUIRES — an external verifier resolving a minted
  invitation's JWS `kid` had no path before (found live at the Cleverbase interop: the key signed, nothing
  published it). The key stays ephemeral per-boot, self-signed (the operational trust plane; the test CA is
  the mTLS/SMP layer).
- **Multi-tenant well-known discovery** ([#99](https://github.com/sirosfoundation/siros-wallet-core/pull/99)):
  the `DiscoveryBase` (host + tenant path), the `discovery_base` document field and its validation, the
  `BaseMismatch` refusal — wmp PR #41's client half.

### Fixed
- **The bindgen's LIBRARY builds with mls** ([#98](https://github.com/sirosfoundation/siros-wallet-core/pull/98)):
  the `--features mls` rode the bindgen binary's cargo run, not the library file it reads — the released
  bindings.zip shipped without the MLS surface (and the v0.3.7 XCFramework's **headers** came from the same
  MLS-less bindgen: binary with the symbols, headers without the declarations — the Swift iOS compile
  error's true cause). One release, one surface: **AAR ✓ binary ✓ XCFramework binary ✓ XCFramework headers ✓
  bindings ✓**.

## [0.3.7] — 2026-11-24

### Fixed
- **The artifacts are feature-symmetric** ([#96](https://github.com/sirosfoundation/siros-wallet-core/pull/96)): the
  `android-%` recipe built with `--features mls` while the iOS targets and both bindgen recipes built without — the
  v0.3.6 release shipped an AAR with 24 `wmpmls` symbols and an XCFramework with **zero** (measured), and its
  `bindings.zip` carried no MLS surface. The iOS targets and both bindgens now carry `mls`: one release, one surface
  across AAR / XCFramework / bindings. This is the release the Swift SDK's MLS line needs (the vendored MLS bindings
  link against the XCFramework's iOS slices at last).

## [0.3.6] — 2026-11-24

### Added
- **The group's name rides the signed invitation** ([#94](https://github.com/sirosfoundation/siros-wallet-core/pull/94)):
  `POST /wmp/invitation` accepts `group_name` (the front's label — wmp-mcp's two-random-words
  name or the operator's rename) and embeds it into the invitation's `label`, **inside the ES256
  signing payload** (set before `key.sign()`), so consumers render the name without trusting an
  unsigned field. 40-char cap; absent/empty leaves it unset and consumers fall back to the group's
  session id. The e2e (`group_e2e`) asserts the label on the minted join invitation.

*The engine image (`ghcr.io/sirosfoundation/engine-server:v0.3.6`) carries this + the full MLS
feature line since v0.3.5 (the FFI surface, the GroupId contract, the commit merge).*

## [0.1.2] — 2026-11-06

The first release whose run completed: the 0.1.0 and 0.1.1 tags' runs
failed at their packaging jobs (the AAR action's v4 line, then the
image job's action pins - both fixed on main by then) and produced no
GitHub releases. This cut carries the fixes and the complete artifact
set: the
AAR, the XCFramework, the bindings, and the engine server's container
image (ghcr.io/sirosfoundation/engine-server, this release's new
publish).

### Added (since the 0.1.0 cut)

- The engine server's container image: built by the release workflow
  on tags (ghcr, the version tag + latest) and verified on every push
  by CI - a static musl binary on distroless, built with the pinned
  toolchain (rust-toolchain.toml, the single source of truth).
- The engine server's environment configuration
  (`Config::from_env`): the `ENGINE_*` variables over the defaults -
  the container platform's deployment shape (the compose file, the
  chart), beside the `ENGINE_CONFIG`-named JSON file. Includes the AS
  trust knobs the dev stacks need: `ENGINE_AS_JWKS_URL` (the Go
  backend's own AS publishes under `/auth/.well-known/`),
  `ENGINE_AS_ISSUER` (its configured issuer) and
  `ENGINE_AS_AUDIENCES` (set-but-empty accepts every audience).
- CI: the AAR/XCFramework recipes verified on every push (was:
  release-time only), the engine image build with its health probe
  asserted.

## [0.1.0] — 2026-11-05

The first release: the wallet core (presentation side, imported
unchanged) and the WMP engine — `siros-wallet-core` as the primary WMP
engine across the deployment models (wasm, cloud, native), the
drop-in replacement of `go-wallet-backend --mode=engine` and the
legacy WebSocket protocol (the plan and its record:
`docs/engine-parity.md`).

### Added

- Initial import of the wallet core, presentation side, ported unchanged from
  the siros-dc-matcher workspace (pull requests
  [#54](https://github.com/sirosfoundation/siros-dc-matcher/pull/54) and
  [#55](https://github.com/sirosfoundation/siros-dc-matcher/pull/55), closed
  2026-11-01 for placement, not content): `siros-codec`, `siros-credential`,
  `siros-dcql`, `siros-display`, `siros-mdoc`, `siros-oid4vp`,
  `siros-presentation`, `siros-sdjwt`, `siros-transaction-data`, `siros-trust`,
  `siros-wallet-state`, `siros-zkp-req`, `siros-zkp-catalogues`, with the
  architecture contract and the `zkp_req` specifications under `docs/`.
- The WMP engine core, on the go-wmp v0.13.0 mechanics:
  - `wmp-core`: the peer (dispatch, sessions, sub-flow routing), the session
    service (single-use rotating tokens, owner binding, capability
    negotiation), the typed JSON-RPC error codes, `wmp.resolve` (the vctm
    lookup), typed protocol version negotiation.
  - `engine-ports`: the port traits — the engine core's only interface with
    the world (`Host`, `HttpClient`, `Clock`, `Rng`, `Pdp`, `KeyValue`,
    `Telemetry`) — including the verifier attestation, client-held DPoP and
    credential-selection asks, the DID resolution and the eval context of
    the trust port, and the issuer entitlement (ARF 6.6.2.3) with its
    bounded wire shapes.
  - `engine-core`: the flow runtime (the capability gate) and the OpenID4
    flow family — OpenID4VCI (both grants, PKCE, PAR + the RFC 7523
    assertion, tx_code, deferred, §10/§11 notifications, DPoP, response
    encryption, the credential selection, the issuer entitlement check)
    and OpenID4VP (request parsing with the per-scheme rules — the signed
    + x5c form of `x509_san_dns`, the constant-time `x509_hash` binding,
    the `verifier_attestation` extraction and `cnf.jwk` verification —
    the four response modes, JARM, the DCQL assembly, the consent vetting
    with its modes, the sign-stage refusals) — plus the
    `credential_notification` flow over its single-use, TTL-bounded
    notification context store (WMP OpenID4x 3.4).
  - The adapters: `engine-adapter-server` (the drop-in engine server: the
    HTTP+SSE WMP binding with the outbox and `Last-Event-ID` replay, the
    host bridge — the engine's asks as child flows — the TAC principal and
    the lifecycle gate, the backend proxy PDP), `engine-adapter-wasm` (the
    in-page dispatcher for the browser wallet), `engine-adapter-sdk` (the
    UniFFI bindings for Kotlin and Swift: `createEngine` over the full
    ports, the `WmpEngine` transport handle), and `engine-conformance`
    (the OIDF-suite runner).
  - The mobile packaging: the AAR (the native `.so` per ABI, the empty
    classes.jar — the Kotlin bindings are vendored source) and the
    XCFramework (the iOS device + simulator static slices), published per
    tag as the Maven coordinate `org.siros:siros-wallet-core` (GitHub
    Packages) and as release assets; the packaging recipes verified on
    every push by CI.

### Changed

- `siros-zkp-req-nym-auth` is renamed to `siros-zkp-catalogues` on import. The
  ZK stack is two crates permanently: `siros-zkp-req` (protocol) and
  `siros-zkp-catalogues` (every rulebook as modules and features). nym_auth is
  the first rulebook in the catalogue crate; further rulebooks, credential
  forms and systems land in it rather than in new crates.

### Not ported

The Android credential picker and its registration (`siros-picker`,
  `siros-registration`, `siros-picker-testhost`, `android-credman`,
  `siros-dc-matcher-ffi`) remain in siros-dc-matcher, which consumes this core.
