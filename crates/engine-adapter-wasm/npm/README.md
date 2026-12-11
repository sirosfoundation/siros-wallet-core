# @sirosfoundation/siros-wallet-core

The SIROS wallet engine for the browser, compiled to WebAssembly. It runs OpenID4VCI issuance and
OpenID4VP presentation inside the page. The page drives it with WMP JSON-RPC calls and answers its
asks through callbacks.

- [What the page provides](#what-the-page-provides)
- [Install](#install)
- [Quick start](#quick-start)
- [Construction](#construction)
- [Host callbacks](#host-callbacks)
- [engine.request](#enginerequestmethod-params)
- [Session persistence and reload resume](#session-persistence-and-reload-resume)
- [Trust](#trust)
- [registerCredential](#registercredential)
- [Policies](#policies)
- [zkp_req in the browser](#zkp_req-in-the-browser)
- [Security properties](#security-properties)
- [Changes that break a page written for a published release](#changes-that-break-a-page-written-for-a-published-release)
- [Build from source](#build-from-source)
- [Licence](#licence)

## What the page provides

The engine holds every protocol rule of issuance and presentation. Every effect goes through the
page:

| Effect | Config member |
| --- | --- |
| HTTP to issuers, Verifiers and trust services | `fetch` |
| Keys, consent, authentication and the End-User's acts | `host` |
| Trust decisions on issuers and Verifiers | `pdp` |
| Flow state and WMP sessions across a page reload | `kv` |
| Flow progress and results | `onNotification` |

The engine draws randomness from `crypto.getRandomValues`, and its flows read the time from
`Date.now`.

The package's TypeScript declarations,
[`engine.d.ts`](https://github.com/sirosfoundation/siros-wallet-core/blob/main/crates/engine-adapter-wasm/src/engine.d.ts),
give the shape of every config member and of every callback's ask and answer. This document gives
the contract of each part: when the engine asks, and what each answer does.

## Install

```sh
npm install @sirosfoundation/siros-wallet-core
```

A page may vendor a local build instead. [Build from source](#build-from-source) writes the package
to `target/npm-pkg`. Copy that directory into the page's repository and depend on it by path:

```sh
npm install ./vendor/siros-wallet-core
```

### Browser requirements

- WebAssembly and ES modules. The package is an ES module of wasm-bindgen's `web` target.
- `crypto.getRandomValues`.
- `await init()` before `new WasmEngine(...)` and before `registerCredential`. `init` is the
  package's default export. It fetches `engine_adapter_wasm_bg.wasm` beside the JavaScript module.
  To load the module from elsewhere, pass `init({ module_or_path })` with an `InitInput`, such as a
  URL. A second call answers the first call's instance.
- The server sends the `.wasm` file as `application/wasm`. Under another media type, `init` compiles
  the module without streaming and logs a warning.
- A Content Security Policy admits what the code does:
  - The script-src directive holds 'wasm-unsafe-eval'. `init` compiles the module with
    `WebAssembly.instantiateStreaming` or `WebAssembly.instantiate`.
  - The script-src directive holds 'unsafe-eval' when a page's own host leaves out a callback that
    the engine stands in for. The constructor builds each stand-in with `new Function`. Those
    callbacks are:
    - `match`, `consent` and `vp`, of [`main`'s path](#presentation-on-mains-path-match-consent-vp);
    - `txCode`, `openAuthorization`, `dpopProof` and `attestation`, of [issuance](#issuance).
  - The connect-src directive admits every origin that the page's `fetch` reaches. The engine takes
    those URLs from the offers and requests it reads.
- The browser applies CORS to every request of the page's `fetch`. An issuer or Verifier without
  CORS headers needs the page's own proxy.
- In TypeScript, the typings declare `[Symbol.dispose]`. A page compiles them with the TypeScript
  library ESNext.Disposable or later, or with `skipLibCheck`.

## Quick start

The built-in mini host (`host: "mini"`) generates a device key and consents to every ask. It runs a
first issuance with no wallet code, and it is the wallet side of the OIDF conformance suites. A
wallet gives its own host ([Host callbacks](#host-callbacks)).

```ts
import init, { WasmEngine } from "@sirosfoundation/siros-wallet-core";
import type { EngineHttpRequest, EngineHttpResponse } from "@sirosfoundation/siros-wallet-core";

// The engine's HTTP over the browser's fetch.
async function engineFetch(request: EngineHttpRequest): Promise<EngineHttpResponse> {
  const headers = new Headers();
  for (let i = 0; i + 1 < request.headers.length; i += 2) {
    headers.append(request.headers[i], request.headers[i + 1]);
  }
  const response = await fetch(request.url, {
    method: request.method,
    headers,
    body: request.body.length > 0 ? new Uint8Array(request.body) : undefined,
    redirect: request.redirects === "none" ? "manual" : "follow",
    signal: AbortSignal.timeout(request.timeout_ms),
  });
  const flat: string[] = [];
  response.headers.forEach((value, name) => flat.push(name, value));
  const body = Array.from(new Uint8Array(await response.arrayBuffer()));
  return { status: response.status, headers: flat, body };
}

await init();

const engine = new WasmEngine({
  fetch: engineFetch,
  host: "mini",
  // This PDP trusts every issuer and Verifier: replace it before any real use.
  pdp: { evaluate: async () => ({ trusted: true }) },
  onNotification: (message) => console.log(JSON.parse(message)),
});

const session = (await engine.request("wmp.session.create", {
  wmp: { version: "0.1" },
  capabilities_offered: { flows: { max_concurrent: 4 } },
})) as { wmp: { session_id: string }; resumption_token: string };

// A pre-authorized offer. The issued credentials arrive in `wmp.flow.complete`.
await engine.request("wmp.flow.start", {
  wmp: { version: "0.1", session_id: session.wmp.session_id },
  flow_id: crypto.randomUUID(),
  flow_type: "oid4vci",
  params: "openid-credential-offer://?credential_offer_uri=https%3A%2F%2Fissuer.example%2Foffer%2F42",
});
```

## Construction

`new WasmEngine(config)` checks the config and builds the engine. It throws a string that names
the fault. The engine's `free()` releases its memory.

| Member | Role |
| --- | --- |
| `fetch` | Required. Performs each HTTP request of the engine. |
| `host` | Required. The wallet's callbacks, or `"mini"` for the built-in host. |
| `pdp` | Required. `evaluate` judges trust; the optional `resolve` resolves a Verifier's DID. |
| `kv` | The flow stash and the WMP session records. The engine's memory holds them without it. |
| `onNotification` | Receives each `wmp.flow.progress` and `wmp.flow.complete` as JSON-RPC text. |
| `policy` | The deployment policies ([Policies](#policies)). |
| `now` | The WMP session clock, in seconds since the Unix epoch. |
| `txCode`, `openAuthorization`, `clientKeyJwk`, `pidSigningJwk`, `wording` | The mini host's settings. The engine reads them only with `host: "mini"`. |

A member that is `undefined` or `null` is absent. The constructor throws:

- when a required callback is missing:
  - `fetch`;
  - `pdp.evaluate`;
  - the `sign` of a page's own host;
- when a member has another type than its declaration. A callback that is no function is one case;
- for a `policy` member that is unknown or of the wrong type, and for an unknown `policy` value.
  The message names the values the member accepts;
- for a `host` that gives some of the core path's four asks. The message names the members given
  and the members missing;
- for a `host` that gives one of `seed` and `prove`, or gives both without the core path's four;
- for a `kv` that gives some of its three callbacks. The message names each one missing;
- with the mini host, for a `wording` that is no `{locales, sources}`, and for a key JWK that does
  not parse.

### `fetch`

The engine calls `fetch(request)` for each HTTP request. The request names its `purpose`, such as
`"RequestObject"` or `"Credential"`. The headers on both sides are flat
`[name, value, name, value, ...]` arrays, and each body is an array of bytes. The page applies the
request's limits:

- `redirects`: `"none"`, or `"max:N"` for at most N hops;
- `max_response_bytes`;
- `timeout_ms`;
- `allow_plaintext`: whether plain `http` is allowed.

A rejection fails the step that fetched. An answer whose header array holds an odd number of items
fails it too.

### `onNotification`

The engine calls `onNotification(message)` with the JSON-RPC text of each notification:

- `wmp.flow.progress`, at each step of a flow, with `step` and `payload`;
- `wmp.flow.complete`, at the end of a flow, with its `result`.

A flow's `wmp.flow.complete` arrives before its `engine.request` call resolves. A failed flow
rejects that call instead ([Errors](#errors)). The engine ignores an exception that the callback
throws.

Give `onNotification` to every engine that presents on the core path
([The core path](#the-core-path-wallet-coreconsent-authentication-act)). The core path sends its
progress and its completion through it, and it fails with `-32603` without one.

### `now`

`now()` answers the clock that dates each WMP session and its record. The engine reads it once at
the start of each `engine.request`. A `now` that throws or answers no finite number fails the
request with `-32603`. The flows read `Date.now`.

### The mini host

`host: "mini"` selects the conformance host. It generates a P-256 device key and holds a PID as a
fixture. It consents to every ask. Its settings:

- `txCode`: the transaction code it answers. Without it, an offer that requires one fails;
- `openAuthorization(url)`: the navigation to the authorization URL. Without it, an
  authorization-code grant fails;
- `clientKeyJwk`: the private JWK of the wallet's client key, as JSON text;
- `pidSigningJwk`: the private JWK that signs its PID, as JSON text. A key with an `x5c` chain
  also issues an mDL;
- `wording`: the wording of the core path's screens. With it, the mini host presents on the core
  path.

`engine.mini_public_jwk()` answers the device key's public JWK, and `null` for a page's own host.

## Host callbacks

### The contract of every callback

- A callback takes one ask and answers a Promise. `engine.d.ts` gives each shape.
- A callback declines for the End-User by throwing, or rejecting with, an object whose `declined`
  member is `true`. A decline is the End-User's refusal or cancellation. Each section below states
  its effect.
- Any other throw or rejection fails the ask. Each section below states the effect.
- The engine reads the answers of the core path's asks, `seed` and `prove` as JSON. A member that
  the answer's type does not declare fails the ask.
- Each ask names its flow in `flow_id`, except the `txCode` ask, whose `flow_id` holds
  `"oid4vci-token"`.

```ts
import type { Declined, JsonValue, WalletHost } from "@sirosfoundation/siros-wallet-core";

const declined: Declined = { declined: true };

// The page's ES256 key on P-256. WebCrypto's ECDSA answers R ‖ S, as ES256 needs.
const key = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, [
  "sign",
  "verify",
]);
const publicJwk = await crypto.subtle.exportKey("jwk", key.publicKey);

const host: WalletHost = {
  async sign(ask) {
    if (ask.algorithm !== "ES256") throw new Error(`the wallet holds no ${ask.algorithm} key`);
    const input = new Uint8Array(ask.to_sign);
    const signature = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key.privateKey, input);
    return { signature: Array.from(new Uint8Array(signature)) };
  },
  async signingKey(ask) {
    // A decline sends the key proof without a key.
    if (ask.algorithm !== "ES256") throw declined;
    const jwk: JsonValue = { kty: "EC", crv: "P-256", x: publicJwk.x ?? "", y: publicJwk.y ?? "", kid: "device-1" };
    return { jwk };
  },
  async txCode() {
    const code = window.prompt("Transaction code");
    if (code === null) throw declined;
    return code;
  },
  async openAuthorization(ask) {
    window.location.assign(ask.url);
  },
};
```

### Presentation on `main`'s path: `match`, `consent`, `vp`

`main`'s path is the engine's own OpenID4VP flow. It runs every presentation of a host without the
core path's four asks. With the four, it runs a request that the dispatcher restarts there.

| Callback | Asked | Answer | Decline |
| --- | --- | --- | --- |
| `match` | after the request's checks | `selections`: the credentials and the claims to disclose | `access_denied` to the Verifier |
| `consent` | after `match` | `consented`; `false` declines | `access_denied` to the Verifier |
| `vp` | after the consent | `vp_token`, or `refusal` with a `code` | `access_denied` to the Verifier |

- A `refusal` whose `code` is `UNSUPPORTED_TRANSACTION_DATA` answers the Verifier
  `invalid_transaction_data`. Every other code answers `access_denied`.
- Any other rejection ends the flow with `-31006`.
- A missing callback rejects through the constructor's stand-in, which ends the flow with `-31006`.
- `policy.consentCheck` compares the `match` answer with the DCQL query.
- With the core path's four, three refusals wait for `act`, as on the core path:
  - the registration policy's refusal;
  - the unmatched query;
  - the consent policy's refusal.

  Without the four, they reach the Verifier at once.

### Issuance

An issuance sends one Credential Request for each selected configuration. A failure at that request
fails its configuration alone. A failure before it fails the flow.

| Callback | Asked | Absent | A rejection |
| --- | --- | --- | --- |
| `sign` | for each key proof, and for the RFC 7523 client assertion | required | fails the configuration; for the client assertion, the token request goes without one |
| `signingKey` | before each key proof; `fresh` asks for a new key for each credential of a batch | the proofs name no key | a decline sends the proof without a key; any other fails the configuration |
| `txCode` | when the pre-authorized grant requires a transaction code | fails the flow | fails the flow |
| `openAuthorization` | with the authorization URL of an authorization-code grant | fails the flow | fails the flow |
| `credentialSelection` | under `issuanceSelection: "user_selects"`, for an offer of several configurations | fails the flow | fails the flow; a decline names the End-User's refusal |
| `keyAttestation` | when the start's `proof_types` prefers `attestation` and the configuration lists it | fails the configuration | fails the configuration |
| `holderCommitment` | for a configuration that advertises `org.siros.holder_commitments` | fails the configuration | fails the configuration |
| `auxiliaryData` | for a configuration that announces `to_issuer` entries | optional entries go unsent; a `required` one fails the configuration | fails the configuration |
| `responseEncryptionKey` | when the engine offers a response-encryption key | the engine holds the key | the engine holds the key |
| `decryptCredentialResponse` | for each response encrypted to the page's key | fails the configuration | fails the configuration |
| `dpopProof` | for each DPoP proof | the engine's DPoP key signs | the engine's DPoP key signs |
| `attestation` | for the OAuth client attestation | the requests go without one | the requests go without one |

- A decline has the effect of any other rejection, except at `signingKey`.
- A failed flow rejects its `engine.request` call with `-31006`.
- The issued credentials arrive in the flow's `wmp.flow.complete`. Each entry of its `credentials`
  names its `credential_configuration_id` and `format`. Each failed configuration appears in
  `failures` with its `error`. The flow fails with `-31006` when no configuration issues.
- `sign` signs the client assertion under `key_id` `client-auth`, or the start's `client_key_kid`.
- `signingKey` answers a key of the asked `algorithm`. Its `kid` becomes the next `sign` ask's
  `key_id`.
- `responseEncryptionKey` names `required: true` when the issuer requires encryption, or when the
  configuration delivers a secret. An answer without `public_jwk` leaves the key with the engine.

### The core path: `wallet`, `coreConsent`, `authentication`, `act`

A host gives all four or none. With the four, the presentation core runs each presentation.

**The dispatcher.** Every `oid4vp` flow first asks `wallet`. The core path then reads the request.
It restarts the flow on `main`'s path for a request outside its width:

- an unsigned Request Object, or parameters or `request` by value outside the `redirect_uri` prefix;
- a client identifier prefix it registers no plug-in for, such as `verifier_attestation`;
- a Request Object signed under ES384, ES512, EdDSA or an RSA algorithm;
- a request without a `response_uri`, or in the `fragment` or `query` mode;
- a request with a `zkp_req` query, on a host without `seed` and `prove`.

The restart comes before any reply and before any End-User ask. A `wmp.flow.progress` with step
`legacy_path` names its reason. [The design, section 10.4](https://github.com/sirosfoundation/siros-wallet-core/blob/main/docs/wallet-core-design.md#104-the-engine-and-the-core)
lists the whole width rule. Every other refusal of the core path is final. A page with the four
therefore also gives `match`, `consent` and `vp`, which `main`'s path asks.

**The hold point.** Every reply of the core path waits for an End-User act:

- The consent releases the answer, and a decline releases `access_denied`.
- An error before the consent waits for `act`. `"return"` sends it once, to the route's target.
  `"dismiss"` and a decline drop it.
- An error without a recipient ends the flow with its completion alone.

| Callback | Asked | Answer | Decline | Other rejection |
| --- | --- | --- | --- | --- |
| `wallet` | at the start of every `oid4vp` flow | `credentials`, `wording`, and the optional `paso` and `issuer_trust_store` | `-31006` | `-31006` |
| `coreConsent` | with siros-consent-ui's screens | `ids`: the option ids the End-User chose | `access_denied` to the Verifier | `-31006` |
| `authentication` | after the consent, with the strength `need`: `presence` or `strong` | the `factors` and `completed_at` | `access_denied` to the Verifier | `-31006` |
| `act` | with a held error: its `error` code and its `recipient` | `act`: `"return"` or `"dismiss"` | as `"dismiss"` | `-31006` |

- `wallet` answers each held credential as [`registerCredential`](#registercredential) registers
  it, at each ask.
- The `wording` holds every text of the screens. [The wording](https://github.com/sirosfoundation/siros-wallet-core/blob/main/docs/sdk-integration.md#the-wording)
  names the message sources a wallet provides. A text the wording lacks fails the step that shows it.
- The `recipient` is `dc_api`, `verifier` with its host, or `unverified` with its host.
- On the core path, `sign` signs each presentation. Its `key_id` is the registered credential's
  `id`. A decline answers `access_denied`. The engine checks each signature under the credential's
  holder key ([Security properties](#security-properties)).
- The completion names the outcome in one of these members:
  - `presented`, with the `credential_ids`;
  - `declined`;
  - `refused`, with its `reason`.

  It carries the Verifier's `redirect_uri`, or the `dc_api_response` that the page hands back to
  the Digital Credentials API.

```ts
import { registerCredential } from "@sirosfoundation/siros-wallet-core";
import type {
  AuthenticationResult,
  JsonValue,
  RegisteredCredential,
  StoredCredential,
  WalletHost,
  Wording,
} from "@sirosfoundation/siros-wallet-core";

// The page's own parts.
declare const mainPath: WalletHost; // sign, signingKey, match, consent, vp, ...
declare const wording: Wording;
declare function heldCredentials(): Promise<StoredCredential[]>;
declare function issuerTrustStore(): Promise<string | undefined>;
declare function showConsent(screens: JsonValue): Promise<string[] | null>;
declare function unlock(need: "presence" | "strong"): Promise<AuthenticationResult | null>;
declare function askReturn(error: string): Promise<boolean>;

const declined = { declined: true };

async function registered(): Promise<RegisteredCredential[]> {
  const trustStore = await issuerTrustStore();
  const now = Math.floor(Date.now() / 1000);
  const forms: RegisteredCredential[] = [];
  for (const credential of await heldCredentials()) {
    const registration = registerCredential(credential, trustStore, now);
    if (registration !== null && "registered" in registration) forms.push(...registration.registered);
  }
  return forms;
}

const host: WalletHost = {
  ...mainPath,
  wallet: async () => ({ credentials: await registered(), wording }),
  coreConsent: async (ask) => {
    const ids = await showConsent(ask.consents);
    if (ids === null) throw declined;
    return { ids };
  },
  authentication: async (ask) => {
    const result = await unlock(ask.need);
    if (result === null) throw declined;
    return result;
  },
  act: async (ask) => ({ act: (await askReturn(ask.error)) ? "return" : "dismiss" }),
};
```

### `zkp_req`: `seed` and `prove`

A host gives both or neither, and only beside the core path's four. With them, the core path
answers `zkp_req` queries. Without them, such a request restarts on `main`'s path.

| Callback | Asked | Answer | Decline | Other rejection |
| --- | --- | --- | --- | --- |
| `seed` | after the authentication, for each chosen `zkp_req` credential | `secret_seed`: the 16 bytes the issuer delivered, base64url | `access_denied` to the Verifier | `-31006` |
| `prove` | after the device key signed, with the `job` on siros-zkp-catalogues' wire, base64url | `answer`: the prover's answer on that wire, base64url | `access_denied` to the Verifier | `-31006` |

The engine awaits the `prove` answer. A seed of another length than 16 bytes ends the flow with
`-31006`. [zkp_req in the browser](#zkp_req-in-the-browser) shows the prover in a Web Worker.

## `engine.request(method, params)`

`engine.request` handles one WMP method call. `params` is the object the wire carries. The Promise
resolves with the method's result, or rejects with the JSON-RPC error object `{code, message,
data?}`.

| Method | Effect | Result |
| --- | --- | --- |
| `wmp.session.create` | Creates a session; its record goes to `kv` | `wmp.session_id`, `capabilities`, `resumption_token` |
| `wmp.session.resume` | Restores a session from `kv` after a reload, and rotates its token | `resumed`, the new `resumption_token` |
| `wmp.session.close` | Closes the session and deletes its record | `null` |
| `wmp.session.authenticate` | Rejects with `-32601` | |
| `wmp.flow.start` | Runs a flow of `flow_type` `oid4vci`, `oid4vp` or `credential_notification` | `flow_id`, `flow_type` |
| `wmp.flow.action` | Resumes an `oid4vci` flow with its authorization response | `flow_id`, `action`, `status` |
| `wmp.flow.cancel` | Ends a flow | `flow_id`, `status` |
| `wmp.flow.progress`, `wmp.flow.complete`, `wmp.flow.error` | Notifications from the page; a completion or an error ends the flow's registration | `null` |

- A session offers the `flows` capability in `capabilities_offered`. A session that runs
  `credential_notification` also offers that capability.
- `ttl` sets a session's lifetime in seconds: one hour by default, 24 hours at most.
- `wmp.flow.start` resolves when the flow ends, or when an authorization-code grant has opened the
  authorization URL.

**`oid4vci` start parameters.** `params` is the offer, in one of three forms:

- an `openid-credential-offer:` URI as a string;
- an object with `credential_offer`, that URI, or with `credential_offer_uri`;
- the offer object itself.

The object form also carries the wallet's choices. `redirect_uri` is required for an
authorization-code grant. `client_id` defaults to it. `selected_credential_configuration_ids` names
the configurations to issue. `proof_types` orders the key proof types, `jwt` first by default.

**`oid4vp` start parameters.** `params` takes one of three forms:

- an `openid4vp:` link as a string;
- a Digital Credentials API request, as an object with `origin`;
- the link's query members, as an object.

### Errors

| Code | When |
| --- | --- |
| `-32601` | An unknown method; `wmp.session.authenticate`; a `wmp.flow.action` on an `oid4vp` flow |
| `-32602` | Params of the wrong shape; a malformed WMP version; a security mode other than `tls`; a negative `ttl` |
| `-32603` | `now` failed; a `kv` callback failed for a session method or a flow's registration; a core-path flow ran without `onNotification` |
| `-31000` | A resume of an unknown session, or with a wrong resumption token |
| `-31001` | A resume of an expired session or token |
| `-31005` | An unknown `flow_type`; a start whose session is unknown or did not negotiate the capability |
| `-31006` | A flow that failed; `data.reason` names why. Also an action or cancel on an unknown flow |
| `-31013` | A WMP version the engine does not support; the `supported_versions` of `data` lists `0.1` |

## Session persistence and reload resume

A `kv` keeps the flow stash and each WMP session's record across a page reload (G12). The engine
writes three kinds of entries:

- each running flow's registration, for 600 seconds;
- an authorization-code grant's stash, for 600 seconds. The End-User returns from the
  authorization server within that time;
- each session's record, under `wmp:session:<id>`, for the session's lifetime.

The `kv` contract:

- `get(key)` answers the stored string, or `null` or `undefined` for none. Any other answer fails
  the read.
- `put(key, value, ttlSecs)` stores UTF-8 text. `ttlSecs` is the entry's time to live in seconds,
  or `undefined` for none. The page drops the entry once it passes.
- `del(key)` deletes the entry.
- A callback that throws or rejects fails the call that needed it. A session method and a flow's
  registration answer `-32603`, and an issuance's stash fails the flow with `-31006`.

A session method changes the engine's memory first. A failed record write then answers `-32603`,
and the change stays in memory.

To resume an authorization-code issuance after the redirect:

1. Save the session id, the latest `resumption_token` and the flow id before the page leaves.
2. After the reload, build the engine with the same `kv`.
3. Call `wmp.session.resume`. Save the rotated `resumption_token`.
4. Call `wmp.flow.action` with `action` `authorization_complete` and the authorization response.

The engine checks the response's `state` and `iss` (RFC 9207).

```ts
import type { WasmEngine } from "@sirosfoundation/siros-wallet-core";

declare const engine: WasmEngine; // built over the same kv as before the reload
declare const saved: { sessionId: string; resumptionToken: string; flowId: string };

const resumed = (await engine.request("wmp.session.resume", {
  wmp: { version: "0.1" },
  session_id: saved.sessionId,
  resumption_token: saved.resumptionToken,
})) as { resumed: boolean; resumption_token: string };
sessionStorage.setItem("wmp-resumption-token", resumed.resumption_token);

const response = new URLSearchParams(window.location.search);
const iss = response.getAll("iss");
if (iss.length > 1) throw new Error("the authorization response carries two iss values");
await engine.request("wmp.flow.action", {
  wmp: { version: "0.1", session_id: saved.sessionId },
  flow_id: saved.flowId,
  action: "authorization_complete",
  params: { code: response.get("code") ?? "", state: response.get("state") ?? "", ...(iss.length === 1 ? { iss: iss[0] } : {}) },
});
```

An `iss` that is present must be a string. The engine requires it when the authorization server
advertises it, or under the policy `requireAuthorizationResponseIssuer`.

## Trust

`pdp.evaluate(request)` answers each trust question. A trusted answer is `{trusted: true}`; its
`decision` and `context` are optional.

- **Issuers.** The engine asks one evaluation for each key set it judges, with `resource_type`
  `credential-issuer`, in this order:
  - the signer of signed Credential Issuer Metadata: its key material, and the header's
    `trust_chain` in the `context`;
  - the issuer's JWK Set, as `key_material`;
  - an mdoc issuer's IACA certificates, in `mdoc_iacas` with an empty `key_material`. Each is the
    standard base64 of one DER certificate.

  The issuer is trusted when every evaluation trusts it. An untrusted answer ends the flow with
  `-31006` and `data.reason` `untrusted_issuer`. A rejection fails the flow too.
- **Verifiers.** The engine evaluates the Verifier it authenticated. Only a trusted answer admits
  it. An untrusted answer or a rejection refuses its request.
- `pdp.resolve({uri, resource_type})` answers the DID document of a DID-identified Verifier, in
  `metadata`. A page without `resolve` gets each such request refused.

Two trust stores come from the page, each siros-trust's record as JSON text: an array of
`{type, value, certificates}`.

- `registerCredential`'s `trustStore` gives each credential its Trusted Authorities values. The
  core matches a query's `trusted_authorities` against them.
- The `wallet` answer's `issuer_trust_store` anchors the `x5c` chain of an ad-hoc PaSO metadata JWT.

## `registerCredential`

`registerCredential(credential, trustStore, now)` registers one stored credential as the core path
reads it. The `wallet` answer carries the registered forms.

- `credential` is a `StoredCredential`: the credential as the page stores it, with the metadata the
  page resolved beside it.
- `trustStore` is siros-trust's record of the issuers' trust store, or `undefined`.
- `now` is the time in seconds since the Unix epoch. The issuer chain and the validity resolve at it.

The answer:

| Answer | Meaning | The page |
| --- | --- | --- |
| `{registered, refused?}` | `registered` holds the credential under each format it presents in, its own format first, all with one `id`. `refused` lists each form left out, `ts12` or `zkp_req`, with its reason. | puts each `registered` form in `credentials` |
| `{unusable}` | The credential does not register; `unusable` names the broken rule. | leaves the credential out |
| `null` | The core path reads no credential of this format. | leaves the credential out |

- A credential of the nym_auth `docType` registers under `zkp_req` alone.
- An item-layout mdoc of another `docType` registers under `mso_mdoc` and `zkp_req`. Its `zkp_req`
  form requires an ES256 device key on P-256; another key gives `refused` with the form `zkp_req`.
- An SCA attestation whose TS12 types do not compose gives `refused` with the form `ts12`. The
  credential stays reserved for TS12's entries.
- The page also leaves out each credential that its status check revokes.

`registerCredential` throws a string for a malformed argument. A member that `StoredCredential`
does not declare is malformed: the message names the unknown field.

[The registration](https://github.com/sirosfoundation/siros-wallet-core/blob/main/docs/sdk-integration.md#the-registration)
describes the resolved metadata and the documents a registration carries.

## Policies

`policy` sets the deployment policies, each a setting of the Go engine. An absent member keeps its
default.

| Member | Value | Effect |
| --- | --- | --- |
| `metadataType` | `"prefer-signed"` (default) | Asks for signed issuer metadata first, and falls back to unsigned on HTTP 406. |
| | `"require-signed"` | Accepts signed issuer metadata alone. |
| | `"prefer-unsigned"` | Asks for unsigned issuer metadata first, and falls back to signed on HTTP 406. |
| | `"require-unsigned"` | Accepts unsigned issuer metadata alone. |
| | `"any"` | Accepts either form. |
| `requireAuthorizationResponseIssuer` | `false` (default), `true` | `true` requires `iss` in every authorization response (RFC 9207). |
| `opportunisticRequestEncryption` | `true` (default) | Encrypts each Credential Request when the issuer publishes `credential_request_encryption`. |
| | `false` | Encrypts when the issuer requires it, or when the request offers a response key. |
| `consentCheck` | `"warn"` (default; `""` names it too) | Records a `match` answer that does not fit the DCQL query, and proceeds. |
| | `"enforce"` | Refuses such an answer with `access_denied` before anything is signed. |
| | `"off"` | Switches the check off. |
| `registrationPolicy` | `"notify"` (default) | Records a Verifier's request beyond its registration, and proceeds. |
| | `"enforce"` | Refuses such a request with `access_denied` before the End-User is asked. |
| | `"off"` | Switches the check off. |
| `issuanceSelection` | `"issue_all"` (default) | Issues every configuration of an offer. |
| | `"user_selects"` | Asks `credentialSelection` for the configurations of an offer of several. |

A start's `issuance_selection_policy` overrides `issuanceSelection` for that flow.

## `zkp_req` in the browser

The prover is a second module, `siros-zkp-req-wasm`. It ships as a local build: [build it from
source](#build-from-source), and vendor it. It proves on one thread. Run it in a Web Worker to keep
the page responsive.

`obtainProver({system, cache?, url?, mirrors?})` obtains a system's circuit artifact and loads its
prover. It tries its sources in order:

1. the Cache Storage cache named `cache`;
2. `url`;
3. each mirror, a base URL ending in `/`. Each file sits under it by its pinned name.

- Only a file whose size and SHA-256 match the system's pin loads. A cached copy that fails the pin
  is evicted, and a mirror's copy that passes is kept in the cache.
- Cache Storage needs a secure context. A `cache` without it throws `cache_unavailable`.
- `ZkpProvers` holds the loaded provers, which its `add` takes. Its `answer(job)` answers the
  engine's `prove` ask: the job's bytes in, the answer's bytes out. A job for a system that is not
  loaded gets a refusal inside the answer.
- A failure throws `{error_code, kind, code}`, with `kind` `host` for the page's inputs and files.

| System | Artifact |
| --- | --- |
| `urn:circuits:longfellow:nym_auth:v1` | `circuits.zst` |
| `urn:circuits:vega:nym_auth:v1` | `shapes.zst` |
| `urn:circuits:sha256:218a72dea317cfcde2e715860e6b3a5dda2c67260f4cf9e8311c62ef900c34bd` | `nym_auth_mdoc_v07.lfa2.zst` |
| `urn:circuits:sha256:8f4da4177413586c2c54fe0ec358fb2b3ae8dc83c5d4ffd8453066a62cb6c173` | `nym_auth_mdoc_v07_item.lfa2.zst` |

The credential's layout selects the system. The circuit artifacts come from the public nym_auth
rulebook, which pins each one. The page serves copies from its mirrors.

```ts
// prover.worker.ts
import initZkp, { ZkpProvers, obtainProver } from "siros-zkp-req-wasm";

const systems = ["urn:circuits:sha256:8f4da4177413586c2c54fe0ec358fb2b3ae8dc83c5d4ffd8453066a62cb6c173"];

const provers = (async () => {
  await initZkp();
  const loaded = new ZkpProvers();
  for (const system of systems) {
    loaded.add(await obtainProver({ system, cache: "nym-auth-circuits", mirrors: ["https://wallet.example/circuits/"] }));
  }
  return loaded;
})();

self.onmessage = async (event: MessageEvent<{ id: number; job: Uint8Array }>) => {
  const { id, job } = event.data;
  try {
    self.postMessage({ id, answer: (await provers).answer(job) });
  } catch (error) {
    self.postMessage({ id, error });
  }
};
```

```ts
import type { WalletHost } from "@sirosfoundation/siros-wallet-core";

declare const corePath: WalletHost; // sign, the core path's four, and main's path
// null: the End-User cancelled the keystore prompt.
declare function storedSeed(credentialId: string): Promise<Uint8Array | null>;

const toBase64url = (bytes: Uint8Array) =>
  btoa(String.fromCharCode(...bytes)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const fromBase64url = (text: string) =>
  Uint8Array.from(atob(text.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));

const worker = new Worker(new URL("./prover.worker.ts", import.meta.url), { type: "module" });
const pending = new Map<number, { resolve: (answer: Uint8Array) => void; reject: (error: unknown) => void }>();
let next = 0;
worker.onmessage = (event: MessageEvent<{ id: number; answer?: Uint8Array; error?: unknown }>) => {
  const { id, answer, error } = event.data;
  const waiting = pending.get(id);
  pending.delete(id);
  if (answer) waiting?.resolve(answer);
  else waiting?.reject(error);
};

const host: WalletHost = {
  ...corePath,
  seed: async (ask) => {
    const seed = await storedSeed(ask.credential_id);
    if (seed === null) throw { declined: true };
    return { secret_seed: toBase64url(seed) };
  },
  prove: (ask) =>
    new Promise<Uint8Array>((resolve, reject) => {
      const id = next++;
      pending.set(id, { resolve, reject });
      worker.postMessage({ id, job: fromBase64url(ask.job) });
    }).then((answer) => ({ answer: toBase64url(answer) })),
};
```

## Security properties

- **Replies follow the End-User's act.** On the core path, only the consent's answer or `act`'s
  `"return"` releases a reply to the Verifier. A restart onto `main`'s path comes before any reply.
- **The hold point.** An error before the consent waits for the End-User's `act`. A `"dismiss"` or
  a decline drops it. On `main`'s path, the three held refusals wait for `act` when the host
  gives the core path's four.
- **The holder-signature check.** The engine verifies each signature of `sign` under the holder key
  that the credential binds, before the core reads it. A signature that does not verify ends the
  flow with `-31006` before any presentation leaves. `registerCredential` refuses a bound credential
  whose holder key the check cannot read.
- **Strict OpenID4VCI §8.2.** A Credential Request that offers a response-encryption key is
  encrypted:
  - A request whose response delivers a secret, such as a nym_auth seed, is always encrypted. Without
    a usable `credential_request_encryption`, it fails before it is sent.
  - A request for an issuer that requires response encryption is encrypted, or fails before it is
    sent.
  - Any other request that cannot be encrypted leaves the response key out and goes plain.
  - A plain response after an offered key is refused.
- **Pinned circuits.** The prover loads only a circuit artifact that matches its system's pin.

## Changes that break a page written for a published release

The published releases run from 0.2.19 to 0.18.3. A page written for any of them meets these
changes:

- **Construction refusals.** The constructor throws for configs that the published releases ran:
  - a present member of the wrong type, such as a callback that is no function;
  - a `kv` that gives some of its three callbacks;
  - a `policy` with an unknown member or value. The published releases ignored `policy`;
  - a `host` that gives some of the core path's four, or one of `seed` and `prove`.
- **`kv` failures.** A `kv` callback that throws or rejects fails the flow or the session method now.
  The published releases ignored the failure. `put` takes a third argument, `ttlSecs`. The `kv`
  also holds the WMP session records.
- **`signingKey`.** A rejection other than a decline fails the issuance. The published releases sent
  the proof without a key.
- **Declines.** A rejection with `{declined: true}` is the End-User's decline. The published
  releases read every rejection as a failure.
- **`now`.** A `now` that throws or answers no finite number fails the request with `-32603`. The
  published releases read it as 0.
- **`fetch`.** The request's `redirects` reads `"none"` or `"max:N"`. The published releases wrote
  `"None"` or `"Max(N)"`. An answer with an odd number of header items fails.
- **Types.** The constructor takes `WasmEngineConfig`, and `request` answers `Promise<unknown>`. The
  published typings declared `any` for both.
- **The selection handle.** In releases up to 0.18.2, a page answered `match` with a `handle` and
  read it back in `vp` as `selection_handle`. The selection record is keyed on the flow id now
  (WMP OpenID4x 3.2.3.1). A page keys its selection state on `flow_id`.
- **`registerCredential`.** It is new to the npm package. Prerelease builds of this line answered
  one `RegisteredCredential`, and threw for a credential that does not register. It answers
  `{registered, refused?}` or `{unusable}` now, and it refuses a member that `StoredCredential`
  does not declare.

The [CHANGELOG](https://github.com/sirosfoundation/siros-wallet-core/blob/main/CHANGELOG.md) lists
every change.

## Build from source

The build needs these tools:

- the Rust toolchain that `rust-toolchain.toml` pins, with the `wasm32-unknown-unknown` target;
- `wasm-pack`;
- Node.js.

From the repository's root:

```sh
make npm-pkg VERSION=0.0.0-local
```

`make npm-pkg` runs two steps, which a build may run alone:

```sh
wasm-pack build --release --target web crates/engine-adapter-wasm --out-dir "$PWD/target/npm-pkg"
node crates/engine-adapter-wasm/npm/prepare.mjs target/npm-pkg --version 0.0.0-local
```

`prepare.mjs` writes the package's npm identity and version, and copies this README and the
licence. `make npm-publish-dry VERSION=…` checks the tarball.

The prover's crate sits in a second Cargo workspace, `proving/`. Its zstd dependency compiles C for
wasm32, so its build also needs clang:

```sh
wasm-pack build --release --target web proving/siros-zkp-req-wasm --out-dir "$PWD/target/zkp-pkg"
```

The release builds measure:

| File | Raw | gzip -9 |
| --- | --- | --- |
| `engine_adapter_wasm_bg.wasm` | 4,715,692 B | 1,855,334 B |
| `siros_zkp_req_wasm_bg.wasm` | 4,174,725 B | 1,523,171 B |

`make wasm-page` builds the conformance harness in `crates/engine-adapter-wasm/page`, a page that
drives the mini host.

## Licence

BSD-2-Clause: see
[LICENSE](https://github.com/sirosfoundation/siros-wallet-core/blob/main/LICENSE). The prover module
links code under MPL-2.0 and Apache-2.0. A page that serves it carries their notices
([zkp_req, Browser](https://github.com/sirosfoundation/siros-wallet-core/blob/main/docs/zkp_req_core.md#browser)).
