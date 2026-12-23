# @sirosfoundation/siros-wallet-core

A wallet engine for web apps, compiled to WebAssembly. Your web app runs a digital identity wallet.
The engine handles the protocols. It receives credentials from issuers over OpenID4VCI 1.0. It
presents them to verifiers over OpenID4VP 1.0, including the browser's Digital Credentials API.
Your app keeps the keys, the screens, the storage and the trust decisions.

## One session per unlock

Initialize Wasm once. Pass the session a live inventory reader, a network factory
and your key store. Bind screens and cancellation to each operation. The same
session supports offline `match` and `matchDcApi`, presentation and issuance.

```ts
import init from '@sirosfoundation/siros-wallet-core';
import {
  openWallet, consumePresentationSignature,
} from '@sirosfoundation/siros-wallet-core/session.js';

await init();
const wallet = openWallet({
  account, inventory, network, check, authenticate, save,
  sign: request => keys.withLock(request.kid, async key => {
    const bytes = consumePresentationSignature(request);
    try {
      return await key.sign(request.algorithm, bytes);
    } finally {
      bytes.fill(0);
    }
  }),
});

// On unlock and when credentials change, independently of incoming requests
await wallet.refreshStatus({ onlyStale: true });

// For each request, supply the screen callbacks and a fresh signal
const result = await wallet.present(request, { review, heldError, signal, deliver });

// On lock, logout, tenant change or a new unlock
await wallet.dispose();
```

For SIROS wallet-state records, use `sirosInventory({ account, read })` from
`@sirosfoundation/siros-wallet-core/siros.js` and spread its result into
`openWallet`. Return the current credentials, presentations and public key references
from `read()`. Replace the credential list on changes. Keep signing keys in the host.
An optional `prover` loads on the first approved proof.

Use `beginReview(screen, strongAuthentication)` from `review.js` for preselection,
transaction confirmation and disclosure readiness. Pass `'dc_api'` as the third
argument to display the transaction and all disclosures on one screen. Render each returned view,
report image loads and failures, and return `view.choice` only on final approval.

The example uses app-provided services. `inventory.read()` returns current copies,
key availability and revision information. `check()` throws when the original
unlock ends. The session rejects overlapping tasks with `busy`. Return a plan and
option indices from `review`, or null to decline. Keep receipts and renewal
material inside protected storage.

- For QR and link requests, choose `local` (the SDK default), `remote` or
  `local-first`. The latter selects remote only when `localAvailable()` is false
  before starting. Use `createWmpPresentation` from `/wmp.js` for `createRemote`
  and `createBrowserNetwork` from `/browser.js` for HTTP and trust callbacks.
  The SIROS frontend sets `remote` by default. Never retry a one-use request on
  another transport, including after `delivery_unknown`.
- For Digital Credentials API requests pass the original bytes as JSON text and
  the platform-verified origin. `deliver` hands the response to that caller
  before history is saved. Without it the caller owns handoff and history.
  A `historyWarning` means the local record may be missing after delivery.
- To enable `wallet.issue(offer, handlers)` and `wallet.resume(callbackUri)`,
  provide `issuance` with `createKey`, `signProof` and a single atomic `save`.
  The SDK checks all batches before invoking storage. Provide a persistent,
  protected account-specific `kv` for full-page redirects. A popup may instead
  return the complete callback URI from `authorize` on the same handle.

See `session.d.ts` for service types. The [runnable example](https://github.com/sirosfoundation/siros-wallet-core/blob/main/crates/engine-adapter-wasm/tests/presentation.test.mjs)
uses one session with a local verifier and an in-process WMP peer. Run it from
the source checkout with `make npm-pkg && make sdk-fixture && node --test crates/engine-adapter-wasm/tests/presentation.test.mjs`.

For a custom host use the lower-level
bindings described below.

## Lower-level bindings

Create one `createMatcher()` per unlocked account. Use `register(records)` for the
initial inventory, then `update(record)` and `remove(id)` for changes. The same matcher
runs standalone DCQL searches and supplies the presenter's `wallet` callback.

Open `engine.wallet(account)` for `issue(offer)`, `resume(redirect)`, `present(request)`
and `cancel()`. Stage issuance receipts in protected storage. Return a fresh
`matcher.read(current)` on each wallet callback, including after authentication.
Show the actual disclosures and transactions in `review(screen)`. On approval return
the chosen plan and the option indices for each slot. A picker choice only preselects.
Authorization recovery requires the same account and persistent protected storage.

For remote QR or link presentations, call `wallet.presentRemote(link, channel)` with a
fresh authenticated `PresentationChannel` that negotiated `org.siros.wallet.presentation`
version 1. The wallet verifies the request and uses the same review and key callbacks.
Once retrieval starts, never retry the link locally. Keep DC API and binary CWT local.

## Status and requirements

- **Version:** below 1.0, so a minor release can change the API. The
  [CHANGELOG](https://github.com/sirosfoundation/siros-wallet-core/blob/main/CHANGELOG.md) lists
  each change. A page written for 0.18 or earlier follows
  [Upgrade from 0.18](https://github.com/sirosfoundation/siros-wallet-core/blob/main/docs/browser/how-to/upgrade-from-0.18.md).
- **Tested in:** Chromium, by the conformance suites, and Node.js, by the engine's own tests.
- **Needs:** WebAssembly, ES modules, `fetch` and `crypto.getRandomValues`. The prover also needs
  Web Workers and Cache Storage.
- **TypeScript:** include the `ESNext.Disposable` library (TypeScript 5.2 or later), or set
  `skipLibCheck`. The typings use `Symbol.dispose`.

## Install

```sh
npm install @sirosfoundation/siros-wallet-core
```

To use your own build, follow
[Build the packages from source](https://github.com/sirosfoundation/siros-wallet-core/blob/main/docs/browser/how-to/build-from-source.md).

The browser SDK includes English, German, Greek, Finnish, European Portuguese and Swedish
consent messages. Pass the wallet’s current UI language to `locales`. The SDK loads the
requested languages and English fallback for each review. Issuer and requester labels
still depend on the translations supplied with their metadata.

## A quick example

This page presents a test credential to a verifier. The built-in demo host (`host: "mini"`) holds
the test credential and accepts every request. Your wallet replaces it with its own screens and
keys.

```ts
import init, { WasmEngine } from "@sirosfoundation/siros-wallet-core";
import type { EngineHttpRequest } from "@sirosfoundation/siros-wallet-core";

declare const verifierLink: string; // the verifier's openid4vp:// link, often a QR code
import { wording } from "@sirosfoundation/siros-wallet-core/wording.js";

async function engineFetch(request: EngineHttpRequest) {
  const headers = new Headers();
  for (let i = 0; i + 1 < request.headers.length; i += 2) headers.append(request.headers[i], request.headers[i + 1]);
  const body = request.body.length > 0 ? new Uint8Array(request.body) : undefined;
  const response = await fetch(request.url, {
    method: request.method, headers, body, credentials: "omit", redirect: "error",
    referrerPolicy: "no-referrer", signal: AbortSignal.timeout(request.timeout_ms),
  });
  const flat: string[] = [];
  response.headers.forEach((value, name) => flat.push(name, value));
  return { status: response.status, headers: flat, body: Array.from(new Uint8Array(await response.arrayBuffer())) };
}

await init();
const engine = new WasmEngine({
  host: "mini",
  wording: wording(navigator.languages),
  network: {
    fetch: engineFetch,
    pdp: { evaluate: async () => ({ trusted: true }) }, // demo trust only
  },
  onNotification: (text) => {
    const { params } = JSON.parse(text);
    console.log(params.step ?? JSON.stringify(params.result));
  },
});
const session = (await engine.request("wmp.session.create", {
  wmp: { version: "0.1" },
  capabilities_offered: { flows: { max_concurrent: 1 } },
})) as { wmp: { session_id: string } };
await engine.request("wmp.flow.start", {
  wmp: { version: "0.1", session_id: session.wmp.session_id },
  flow_id: "first-presentation",
  flow_type: "oid4vp",
  params: verifierLink,
});
```

The console shows each step of the flow, then the result:

```text
parsing_request
request_parsed
evaluating_verifier_trust
trust_evaluated
credential_selection
submitting_response
{"answer_error":null,"credential_ids":["mini-pid"],"dc_api_response":null,"presented":true,"redirect_uri":null,"response_code":null}
```

The [tutorial](https://github.com/sirosfoundation/siros-wallet-core/blob/main/docs/browser/tutorial.md)
builds this page step by step, with a verifier to run it against.

## What your app provides

| Your app provides | Config member |
| --- | --- |
| Requests to issuers and verifiers | `network.fetch` |
| The keys, the screens and the user's decisions | `host` |
| The trust decisions on issuers and verifiers | `network.pdp` |
| Storage that outlives a page reload | `kv` |
| A listener for the progress and the result of each flow | `onNotification` |

Direct browser requests require CORS. Pass a transport that enforces the request limits
and sends each request once. Use the same `network` for `matcher.resolveStatus` and
issuance verification. For issuer status, expose unchecked copies only in
`host.status.candidates`. Rust calls `host.status.refresh(ids)` for viable plans after
verifier authentication and reads `host.wallet` again for verified copies. Recheck
the approved copies after user authentication and before signing.

## Documentation

- Tutorial: [Present your first credential](https://github.com/sirosfoundation/siros-wallet-core/blob/main/docs/browser/tutorial.md)
- How-to guides:
  - [Connect your wallet's screens and keys](https://github.com/sirosfoundation/siros-wallet-core/blob/main/docs/browser/how-to/connect-screens-and-keys.md)
  - [Receive credentials from an issuer](https://github.com/sirosfoundation/siros-wallet-core/blob/main/docs/browser/how-to/receive-credentials.md)
  - [Present credentials to a verifier](https://github.com/sirosfoundation/siros-wallet-core/blob/main/docs/browser/how-to/present-credentials.md)
  - [Register the credentials your wallet holds](https://github.com/sirosfoundation/siros-wallet-core/blob/main/docs/browser/how-to/register-credentials.md)
  - [Resume a flow after a page reload](https://github.com/sirosfoundation/siros-wallet-core/blob/main/docs/browser/how-to/resume-after-reload.md)
  - [Decide which issuers and verifiers to trust](https://github.com/sirosfoundation/siros-wallet-core/blob/main/docs/browser/how-to/decide-trust.md)
  - [Present with zero-knowledge proofs](https://github.com/sirosfoundation/siros-wallet-core/blob/main/docs/browser/how-to/present-with-zero-knowledge-proofs.md)
  - [Run under a strict Content Security Policy](https://github.com/sirosfoundation/siros-wallet-core/blob/main/docs/browser/how-to/run-under-strict-csp.md)
  - [Upgrade from 0.18](https://github.com/sirosfoundation/siros-wallet-core/blob/main/docs/browser/how-to/upgrade-from-0.18.md)
  - [Build the packages from source](https://github.com/sirosfoundation/siros-wallet-core/blob/main/docs/browser/how-to/build-from-source.md)
- Reference:
  - [The engine and its configuration](https://github.com/sirosfoundation/siros-wallet-core/blob/main/docs/browser/reference/engine.md)
  - [The host's callbacks](https://github.com/sirosfoundation/siros-wallet-core/blob/main/docs/browser/reference/callbacks.md)
  - [WMP methods, notifications and errors](https://github.com/sirosfoundation/siros-wallet-core/blob/main/docs/browser/reference/methods.md)
  - [Policies](https://github.com/sirosfoundation/siros-wallet-core/blob/main/docs/browser/reference/policies.md)
  - [The prover package](https://github.com/sirosfoundation/siros-wallet-core/blob/main/docs/browser/reference/prover.md)
- Explanation: [How the browser engine works](https://github.com/sirosfoundation/siros-wallet-core/blob/main/docs/browser/explanation.md)

## Related packages

- **The prover**, `siros-zkp-req-wasm`, makes the zero-knowledge proofs in a Web Worker. You build
  it from source in this repository.
- **The Kotlin SDK**, [siros-sdk-kotlin](https://github.com/sirosfoundation/siros-sdk-kotlin), and
  **the Swift SDK**, [siros-sdk-swift](https://github.com/sirosfoundation/siros-sdk-swift), run the
  same engine in Android and iOS apps.

## Support

Report bugs and ask questions in the
[issue tracker](https://github.com/sirosfoundation/siros-wallet-core/issues).

## Licence

BSD-2-Clause: see
[LICENSE](https://github.com/sirosfoundation/siros-wallet-core/blob/main/LICENSE). The prover
links code under MPL-2.0 and Apache-2.0. A page that serves the prover carries their notices.
