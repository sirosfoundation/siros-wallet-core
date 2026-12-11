# The host's callbacks

The engine calls back into the page for every effect. This page gives the contract of each
callback of `WasmEngineConfig`. The field shapes of each ask and each answer are in
[`engine.d.ts`](https://github.com/sirosfoundation/siros-wallet-core/blob/main/crates/engine-adapter-wasm/src/engine.d.ts).

Each block lists, in this order:

- **Called:** when the engine calls the callback;
- **Answer:** what the Promise resolves with;
- **Decline:** the effect of the user's refusal;
- **Error:** the effect of any other throw or rejection;
- **Without it:** the effect of an absent optional callback.

## The common contract

- A callback takes one ask, and answers a Promise.
- A callback declines for the user by throwing, or rejecting with, an object whose `declined`
  member is `true`. A decline is the user's refusal or cancellation. The `Declined` type is
  `{ declined: true }`.
- Any other throw or rejection is an error.
- The engine reads the answers of `wallet`, `coreConsent`, `authentication`, `act`, `seed` and
  `prove` as JSON. A member that the answer's type does not declare fails the ask.
- Each ask names its flow in `flow_id`.

The effects use these terms:

- **The flow fails:** the flow's `engine.request` call rejects with `-31006`. `data.reason` names
  the cause.
- **The configuration fails:** the issuance leaves this credential configuration out. The
  completion lists it in `failures`, and the other configurations proceed.
- **`access_denied` to the verifier:** the verifier receives the OpenID4VP error `access_denied`.
  On the standard flow, the reply waits for the user's `act`.

## `fetch`

### `fetch(request)`

- **Called:** for each HTTP request of the engine. `request.purpose` names its reason, such as
  `"Credential"` or `"RequestObject"`.
- **Answer:** `{status, headers, body}`. `headers` is a flat `[name, value, name, value, ...]`
  array, and `body` is an array of bytes. The request's own `headers` and `body` take the same
  forms.
- **Decline:** none. A rejection is an error.
- **Error:** fails the step that fetched. An answer whose `headers` hold an odd number of items
  fails it too.

The request carries limits that the page applies:

| Member | Limit |
| --- | --- |
| `redirects` | `"none"`, or `"max:N"` for at most N hops |
| `max_response_bytes` | The most bytes that the answer's body may hold |
| `timeout_ms` | The time the request may take |
| `allow_plaintext` | Whether a plain `http` URL is allowed |

## `host`: keys

### `sign(ask)`

- **Called:**
  - for each key proof of an issuance;
  - for the RFC 7523 client assertion, under the `key_id` `client-auth` or the start's
    `client_key_kid`;
  - on the standard flow, for each presentation. `key_id` is the registered credential's `id`.
- **Answer:** `{signature}`, the signature's bytes. For ES256, the signature is R ‖ S, 64 bytes.
  WebCrypto's ECDSA answers this form.
- **Decline:** on the standard flow, `access_denied` to the verifier. In an issuance, a decline
  is an error.
- **Error:** an issuance's configuration fails. A failed client assertion sends the token request
  without one. On the standard flow, the flow fails.
- **Without it:** the constructor throws.

On the standard flow, the engine verifies each signature under the credential's holder key. A
signature that does not verify fails the flow before any presentation leaves.

`ask.purpose` names what `ask.to_sign` is. Your key store should sign only the purposes it
expects, and check that `to_sign` has the purpose's structure. A host may ignore `purpose`.

The JWS purposes sign a JWS Signing Input (RFC 7515 §5.1): `BASE64URL(header)`, a `.`, then
`BASE64URL(payload)`. The header's `alg` is `ask.algorithm`. The COSE purposes sign a COSE
`Sig_structure` (RFC 9052 §4.4).

| `purpose` | `to_sign` | Key | Asked |
| --- | --- | --- | --- |
| `key_proof` | A JWS whose header's `typ` is `openid4vci-proof+jwt` (OpenID4VCI 1.0 Appendix F.1) | The key that the credential binds to. `key_id` names it when the engine knows it | For each credential of an issuance |
| `client_assertion` | A JWS whose header's `typ` is `JWT` (RFC 7523 §2.2) | The client key: `key_id` `client-auth`, or the start's `client_key_kid` | For each pushed authorization request and each token request to an authorization server that accepts `private_key_jwt` |
| `dpop_proof` | A JWS whose header's `typ` is `dpop+jwt` (RFC 9449 §4.2) | The key of the header's `jwk` | Never by the browser engine. `dpopProof` or the engine's own key signs its DPoP proofs |
| `sd_jwt_key_binding` | A JWS whose header's `typ` is `kb+jwt` (RFC 9901 §4.3) | The credential's `cnf.jwk`. `key_id` is the credential's `id` | On the standard flow, for each SD-JWT VC it presents |
| `mdoc_device_authentication` | `["Signature1", protected, h'', DeviceAuthenticationBytes]` (ISO/IEC 18013-5 §9.1.3.6). `protected` holds the COSE algorithm under label 1 | The mdoc's `deviceKey`. `key_id` is the credential's `id` | On the standard flow, for each mdoc it presents with a device signature |
| `zkp_statement` | The `mdoc_device_authentication` structure under ES256, with the query's doctype and an empty `DeviceNameSpaces` (nym_auth rulebook, "Binding") | The mdoc's `deviceKey`. `key_id` is the credential's `id` | On the standard flow, for each `zkp_req` presentation, before `prove` |

`DeviceAuthenticationBytes` is the CBOR tag 24 around the encoded array `["DeviceAuthentication",
SessionTranscript, DocType, DeviceNameSpacesBytes]` (ISO/IEC 18013-5 §9.1.3.4). A
`zkp_statement` signature stays inside the zero-knowledge proof, and the verifier never receives
it.

### `signingKey(ask)`

- **Called:** before each key proof of an issuance. `fresh: true` asks for a new key for each
  credential of a batch. `algorithm` names the key's algorithm.
- **Answer:** `{jwk}`, the public JWK of a key of that algorithm. Its `kid` becomes the `key_id`
  of the next `sign` ask.
- **Decline:** the proof goes without a key.
- **Error:** the configuration fails.
- **Without it:** the proofs name no key.

## `host`: issuance

### `txCode(ask)`

- **Called:** when the pre-authorized grant requires a transaction code.
- **Answer:** the code, as a string.
- **Decline:** the flow fails.
- **Error:** the flow fails.
- **Without it:** the flow fails.

### `openAuthorization(ask)`

- **Called:** with a URL to open in the user's browser, in `url`:
  - the authorization URL of an authorization-code grant;
  - the `redirect_uri` that a verifier answered to a presentation.
- **Answer:** nothing, once the page has opened the URL.
- **Decline:** an issuance fails. A presentation completes, and reports the progress step
  `redirect_unopened` on the standard flow.
- **Error:** as a decline.
- **Without it:** as a decline.

An issuance's `wmp.flow.start` call resolves once this callback resolves.
[Resume a flow after a page reload](../how-to/resume-after-reload.md) completes the grant.

### `credentialSelection(ask)`

- **Called:** under the policy `issuanceSelection: "user_selects"`, for an offer of several
  configurations. `available` lists each one.
- **Answer:** `{credential_configuration_ids}`, the configurations the user chose. A one-element
  answer may use `credential_configuration_id`.
- **Decline:** the flow fails, and its reason names the user's refusal.
- **Error:** the flow fails.
- **Without it:** the flow fails.

### `keyAttestation(ask)`

- **Called:** when the start's `proof_types` prefers `attestation`, and the configuration lists
  it. `count` names the number of fresh keys to attest.
- **Answer:** `{key_attestation}`, a compact JWT of type `key-attestation+jwt`.
- **Decline:** the configuration fails.
- **Error:** the configuration fails.
- **Without it:** the configuration fails.

### `holderCommitment(ask)`

- **Called:** for a configuration that advertises `org.siros.holder_commitments`.
- **Answer:** `{psc}`, the base64url of 32 bytes.
- **Decline:** the configuration fails.
- **Error:** the configuration fails.
- **Without it:** the configuration fails.

### `auxiliaryData(ask)`

- **Called:** for a configuration that announces `to_issuer` Credential Auxiliary Data entries.
  `entries` lists each one, as the issuer wrote it.
- **Answer:** `{values}`, each `{entry, value}` for an entry the page knows.
- **Decline:** the configuration fails.
- **Error:** the configuration fails.
- **Without it:** the optional entries go unsent, and a `required` entry fails the configuration.

### `responseEncryptionKey(ask)`

- **Called:** when the engine offers the issuer a key to encrypt the Credential Response.
  `required: true` marks an issuer that requires encryption, or a configuration that delivers a
  secret.
- **Answer:** `{public_jwk}`. The page holds the private key. An answer without `public_jwk`
  leaves the key with the engine.
- **Decline:** the engine holds the key.
- **Error:** the engine holds the key.
- **Without it:** the engine holds the key.

### `decryptCredentialResponse(ask)`

- **Called:** for each Credential Response encrypted to the page's key. `jwe` holds the response.
- **Answer:** `{response}`, the decrypted response.
- **Decline:** the configuration fails.
- **Error:** the configuration fails.
- **Without it:** the configuration fails.

### `dpopProof(ask)`

- **Called:** for each DPoP proof, with `htm`, `htu` and the optional `access_token` and `nonce`.
- **Answer:** `{proof}`, the DPoP proof JWT.
- **Decline:** the engine's own DPoP key signs.
- **Error:** the engine's own DPoP key signs.
- **Without it:** the engine's own DPoP key signs.

### `attestation(ask)`

- **Called:** for the OAuth client attestation, with `audience`, `client_id` and the optional
  `challenge`.
- **Answer:** `{wia, pop}`, the wallet instance attestation and its proof of possession.
- **Decline:** the requests go without an attestation.
- **Error:** the requests go without an attestation.
- **Without it:** the requests go without an attestation.

## `host`: the standard presentation flow

A host gives all four of `wallet`, `coreConsent`, `authentication` and `act`, or none. With
them, presentations run on the standard flow. Without them, every presentation runs on the legacy
flow. The engine calls them in this order.

### `wallet(ask)`

- **Called:** at the start of every `oid4vp` flow.
- **Answer:** `{credentials, wording, paso?, issuer_trust_store?}`:
  - `credentials`: each held credential in each form that `registerCredential` registered;
  - `wording`: `{locales, sources}`, the texts of the consent screens. `locales` lists BCP 47
    tags, preferred first. `sources` lists MessageFormat 2 resources, loaded in order;
  - `paso`: the wallet's PaSO state: its `version` and the last measurement of each risk signal.
    Without it, the standard flow answers no PaSO transaction type;
  - `issuer_trust_store`: siros-trust's JSON record of the issuers' trust store. It anchors the
    `x5c` chain of a PaSO metadata JWT.
- **Decline:** the flow fails.
- **Error:** the flow fails.

The engine asks `wallet` as soon as the flow starts. Answer once your credential store has loaded.
An answer from a store that is still loading lists no credentials. The engine then treats the
request as one that no held credential matches.

A text that the wording lacks fails the step that shows it.

### `coreConsent(ask)`

- **Called:** with the consent screens, in `consents`. The screens follow the
  [wire schema of siros-consent-ui](https://github.com/sirosfoundation/siros-wallet-core/blob/main/crates/siros-consent-ui/README.md#wire-schema):
  `{verifier, ui_labels, plans}`.
- **Answer:** `{ids}`, the `id` of each option the user chose.
- **Decline:** `access_denied` to the verifier. The completion holds `declined: true`.
- **Error:** the flow fails.

### `authentication(ask)`

- **Called:** after the consent. `need` names the strength the presentation needs: `presence` or
  `strong`.
- **Answer:** `{completed_at, factors}`. `completed_at` is in seconds since the Unix epoch. Each
  factor is a knowledge, possession or inherence factor.
- **Decline:** `access_denied` to the verifier.
- **Error:** the flow fails.

### `act(ask)`

- **Called:** with a held error, before any reply leaves. `error` names the error's code.
  `recipient` names where the reply goes: `dc_api`, `verifier` with its `host`, or `unverified`
  with its `host`.
- **Answer:** `{act}`. `"return"` sends the error once, to the recipient. `"dismiss"` drops it.
- **Decline:** as `"dismiss"`.
- **Error:** the flow fails.

## `host`: zero-knowledge proofs

A host gives both `seed` and `prove`, or neither, and only beside the four standard-flow
callbacks. With them, the standard flow answers `zkp_req` queries. Without them, a request with a
`zkp_req` query runs on the legacy flow.

### `seed(ask)`

- **Called:** after the authentication, for each chosen `zkp_req` credential, named in
  `credential_id`.
- **Answer:** `{secret_seed}`, the 16 bytes that the issuer delivered, in base64url.
- **Decline:** `access_denied` to the verifier.
- **Error:** the flow fails. A seed of another length than 16 bytes fails it too.

### `prove(ask)`

- **Called:** after the device key signed, with the proof job in `job`, base64url.
- **Answer:** `{answer}`, the prover's answer, base64url. The prover package's
  `ZkpProvers.answer` makes it.
- **Decline:** `access_denied` to the verifier.
- **Error:** the flow fails.

The engine awaits the answer.

The page's `ZkpProvers` must hold the job's system. A job of a system that is not loaded gets the
refusal `prover_unavailable` inside the answer, and the verifier gets `access_denied`.

To load a system on demand:

1. Read the job's system identifier with the prover package's `jobSystem(job)`.
2. If `ZkpProvers.systems()` lacks it, load it with `obtainProver({system, ...})`, and hold it
   with `ZkpProvers.add`.
3. Answer the job with `ZkpProvers.answer(job)`.

[Present with zero-knowledge proofs](../how-to/present-with-zero-knowledge-proofs.md#2-run-the-prover-in-a-web-worker)
runs these steps in a Web Worker. [The prover package](prover.md#systems) maps each credential
layout to its systems.

## `host`: the legacy presentation flow

The legacy flow asks `match`, `consent` and `vp`. It runs every presentation of a host without
the four standard-flow callbacks. With them, it runs each request outside the standard flow.

### `match(ask)`

- **Called:** after the request's checks, with the DCQL query, the verifier and the transaction
  data.
- **Answer:** `{selections}`: for each credential to present, its `credential_id`, its
  `credential_query_id` and its `disclosed_claims`.
- **Decline:** `access_denied` to the verifier.
- **Error:** the flow fails.
- **Without it:** the flow fails.

### `consent(ask)`

- **Called:** after `match`, with the purpose, the requested claims and the transaction data.
- **Answer:** `{consented}`. `false` declines.
- **Decline:** `access_denied` to the verifier.
- **Error:** the flow fails.
- **Without it:** the flow fails.

### `vp(ask)`

- **Called:** after the consent, with the selections, the audience, the nonce and the response
  endpoint.
- **Answer:** `{vp_token}`, or `{refusal: {code}}`. The code `UNSUPPORTED_TRANSACTION_DATA` sends
  the verifier `invalid_transaction_data`. Every other code sends `access_denied`.
- **Decline:** `access_denied` to the verifier.
- **Error:** the flow fails.
- **Without it:** the flow fails.

The policy `consentCheck` compares the `match` answer with the DCQL query.

With the four standard-flow callbacks, three refusals of the legacy flow wait for `act`:

- the refusal of the registration policy;
- a query that no credential matches;
- the refusal of the consent policy.

Without the four, these refusals reach the verifier at once.

## `pdp`

### `evaluate(request)`

- **Called:** for each trust question:
  - for an issuer, with `resource_type` `credential-issuer`, once for each key set:
    - the signer of signed issuer metadata;
    - the issuer's JWK Set;
    - an mdoc issuer's IACA certificates, in `mdoc_iacas`;
  - for a verifier, with `resource_type` `credential-verifier`. `subject` is the verifier's client
    identifier, and `key_material` its key.
- **Answer:** `{trusted, decision?, context?}`.
- **Decline:** none. A rejection is an error.
- **Error:** for an issuer, the flow fails. For a verifier, the engine refuses the request.

An issuer is trusted when every evaluation trusts it. An untrusted issuer fails the flow, with
`data.reason` `untrusted_issuer`. An untrusted verifier has its request refused.

### `resolve(request)`

- **Called:** for a verifier that a DID identifies, with the DID in `uri`.
- **Answer:** `{metadata}`, the DID document.
- **Decline:** none. A rejection is an error.
- **Error:** the engine refuses the request.
- **Without it:** the engine refuses each request of a verifier that a DID identifies.

## `kv`

A `kv` gives all three of `get`, `put` and `del`, or none. The engine writes four kinds of
entries:

- each running flow's registration, for 600 seconds;
- the stash of an authorization-code grant, for 600 seconds;
- the grant's `state` index, for 600 seconds. It leads the authorization answer to its flow;
- each WMP session's record, under `wmp:session:<id>`, for the session's lifetime.

### `get(key)`

- **Called:** to read an entry.
- **Answer:** the stored string, or `null` or `undefined` for none. Any other answer is an error.
- **Decline:** none. A rejection is an error.
- **Error:** see [the `kv` errors](#the-kv-errors).

### `put(key, value, ttlSecs)`

- **Called:** to store an entry. `value` is UTF-8 text. `ttlSecs` is the entry's time to live in
  seconds, or `undefined` for none. The page drops the entry once it passes.
- **Answer:** nothing.
- **Decline:** none. A rejection is an error.
- **Error:** see [the `kv` errors](#the-kv-errors).

### `del(key)`

- **Called:** to delete an entry.
- **Answer:** nothing.
- **Decline:** none. A rejection is an error.
- **Error:** see [the `kv` errors](#the-kv-errors).

### The `kv` errors

- A WMP session method rejects with `-32603`. The method's change stays in the engine's memory.
- A flow's registration rejects its call with `-32603`.
- A flow start fails when the engine cannot write an authorization-code grant's stash or `state`
  index.
- While the engine looks for an authorization answer's flow, a failure rejects the
  `wmp.flow.action` call with `-32603`. The search reads the `state` index, and it may move the
  waiting flow into the answering session. The flow keeps waiting.
- Once the answer reaches its flow, a failure fails the flow.

## `onNotification`

### `onNotification(message)`

- **Called:** with the JSON-RPC text of each notification:
  - `wmp.flow.progress`, at each step of a flow, with `step` and `payload`;
  - `wmp.flow.complete`, at the end of a flow, with its `result`.
- **Answer:** nothing. The engine ignores an exception that the callback throws.
- **Without it:** the engine drops the notifications. Each flow runs to its end.

A flow's `wmp.flow.complete` arrives before its `engine.request` call resolves.
[WMP methods, notifications and errors](methods.md#notifications) gives each result.

## `now`

### `now()`

- **Called:** once at the start of each `engine.request`.
- **Answer:** the time, in seconds since the Unix epoch. The WMP sessions and the flows of that
  request read it.
- **Error:** a throw, or an answer that is no finite number, rejects the request with `-32603`.
- **Without it:** the engine reads `Date.now`.
