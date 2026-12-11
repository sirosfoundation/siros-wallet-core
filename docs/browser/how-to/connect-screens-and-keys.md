# Connect your wallet's screens and keys

This guide replaces the demo host with your wallet's own callbacks. Your page then answers each
question of the engine: the network, the keys, the consent screens and the user's decisions.

Before you start, you need:

- the package, loaded with `await init()`;
- a key store that signs with ES256 on P-256, such as WebCrypto;
- the wording of your consent screens: MessageFormat 2 sources for every text the screens show.

[The host's callbacks](../reference/callbacks.md) gives the full contract of each callback.

## 1. Send the engine's HTTP requests

Write a `fetch` callback over the browser's `fetch`. Apply the limits that each request carries.

```ts
import type { EngineHttpRequest, EngineHttpResponse } from "@sirosfoundation/siros-wallet-core";

export async function engineFetch(request: EngineHttpRequest): Promise<EngineHttpResponse> {
  if (!request.allow_plaintext && new URL(request.url).protocol !== "https:") {
    throw new Error(`plain http is not allowed for ${request.url}`);
  }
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
  const body = new Uint8Array(await response.arrayBuffer());
  if (body.length > request.max_response_bytes) {
    throw new Error(`the response holds more than ${request.max_response_bytes} bytes`);
  }
  const flat: string[] = [];
  response.headers.forEach((value, name) => flat.push(name, value));
  return { status: response.status, headers: flat, body: Array.from(body) };
}
```

The browser applies CORS to each request. For an issuer or a verifier that sends no CORS headers,
route its requests through your own proxy.

## 2. Sign with your keys

Give `sign` and `signingKey`.

- `sign` finds the key by `key_id`. On a presentation, `key_id` is the credential's `id`. In an
  issuance, it is the `kid` that `signingKey` answered.
- `signingKey` creates a key for a new credential, and answers its public JWK with its `kid`.

```ts
import type { Declined, JsonValue, WalletHost } from "@sirosfoundation/siros-wallet-core";

// Your key store.
declare function privateKey(keyId: string | null | undefined): Promise<CryptoKey>;
declare function createKey(): Promise<{ publicJwk: JsonValue }>; // the JWK holds its kid

const declined: Declined = { declined: true };

export const keys: Pick<WalletHost, "sign" | "signingKey"> = {
  async sign(ask) {
    if (ask.algorithm !== "ES256") throw new Error(`no ${ask.algorithm} key`);
    const key = await privateKey(ask.key_id);
    const signature = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key, new Uint8Array(ask.to_sign));
    return { signature: Array.from(new Uint8Array(signature)) };
  },
  async signingKey(ask) {
    if (ask.algorithm !== "ES256") throw declined;
    const { publicJwk } = await createKey();
    return { jwk: publicJwk };
  },
};
```

WebCrypto's ECDSA signature is R ‖ S, the form that ES256 needs.

## 3. Connect the consent screens

Give all four of `wallet`, `coreConsent`, `authentication` and `act`. Presentations then run on
the standard flow.

1. In `wallet`, answer the credentials your wallet holds, and your wording. Follow
   [Register the credentials your wallet holds](register-credentials.md) for the credentials.
2. In `coreConsent`, show the screens of `ask.consents`, and answer the `id` of each option the
   user chose. The screens follow the
   [wire schema of siros-consent-ui](https://github.com/sirosfoundation/siros-wallet-core/blob/main/crates/siros-consent-ui/README.md#wire-schema).
3. In `authentication`, unlock the wallet at the strength `ask.need` names, and answer the
   factors the user presented.
4. In `act`, show the held error, and answer `"return"` to send it to the verifier, or
   `"dismiss"` to drop it.
5. Throw `{ declined: true }` when the user cancels.

```ts
import type { AuthenticationResult, JsonValue, RegisteredCredential, WalletHost, Wording } from "@sirosfoundation/siros-wallet-core";

// Your wallet's parts.
declare const wording: Wording;
declare function registeredCredentials(): Promise<RegisteredCredential[]>;
declare function showConsent(screens: JsonValue): Promise<string[] | null>;
declare function unlock(need: "presence" | "strong"): Promise<AuthenticationResult | null>;
declare function askToReturn(error: string): Promise<boolean>;

const declined = { declined: true };

export const consent: Pick<WalletHost, "wallet" | "coreConsent" | "authentication" | "act"> = {
  async wallet() {
    return { credentials: await registeredCredentials(), wording };
  },
  async coreConsent(ask) {
    const ids = await showConsent(ask.consents);
    if (ids === null) throw declined;
    return { ids };
  },
  async authentication(ask) {
    const result = await unlock(ask.need);
    if (result === null) throw declined;
    return result;
  },
  async act(ask) {
    return { act: (await askToReturn(ask.error)) ? "return" : "dismiss" };
  },
};
```

## 4. Answer the requests outside the standard flow

Some requests run on the legacy flow, which asks `match`, `consent` and `vp`. Choose one option:

- To serve them, give all three. `vp` builds the presentation with your keys.
- To refuse them, decline in `match`. The verifier receives `access_denied`.

```ts
import type { WalletHost } from "@sirosfoundation/siros-wallet-core";

export const legacy: Pick<WalletHost, "match" | "consent" | "vp"> = {
  match: async () => Promise.reject({ declined: true }),
  consent: async () => ({ consented: false }),
  vp: async () => ({ refusal: { code: "access_denied" } }),
};
```

## 5. Receive credentials

Give `txCode` and `openAuthorization`.

- `txCode` asks the user for the transaction code that the issuer sent.
- `openAuthorization` opens a URL in the user's browser: an authorization server's login, or a
  verifier's page after a presentation.

```ts
import type { WalletHost } from "@sirosfoundation/siros-wallet-core";

export const issuance: Pick<WalletHost, "txCode" | "openAuthorization"> = {
  async txCode() {
    const code = window.prompt("Enter the transaction code from your issuer");
    if (code === null) throw { declined: true };
    return code;
  },
  async openAuthorization(ask) {
    window.location.assign(ask.url);
  },
};
```

An authorization server returns to your page in a new page load. Follow
[Resume a flow after a page reload](resume-after-reload.md).

## 6. Build the engine

Combine the parts into one host, and build the engine with your trust decisions and your storage.

```ts
import { WasmEngine } from "@sirosfoundation/siros-wallet-core";
import type { EngineHttpRequest, EngineHttpResponse, FlowStash, TrustPdp, WalletHost } from "@sirosfoundation/siros-wallet-core";

declare function engineFetch(request: EngineHttpRequest): Promise<EngineHttpResponse>;
declare const keys: Pick<WalletHost, "sign" | "signingKey">;
declare const consent: Pick<WalletHost, "wallet" | "coreConsent" | "authentication" | "act">;
declare const legacy: Pick<WalletHost, "match" | "consent" | "vp">;
declare const issuance: Pick<WalletHost, "txCode" | "openAuthorization">;
declare const pdp: TrustPdp;
declare const kv: FlowStash;
declare function onFlowMessage(message: unknown): void;

const engine = new WasmEngine({
  fetch: engineFetch,
  host: { ...keys, ...consent, ...legacy, ...issuance },
  pdp,
  kv,
  onNotification: (text) => onFlowMessage(JSON.parse(text)),
});
```

- For `pdp`, follow [Decide which issuers and verifiers to trust](decide-trust.md).
- For `kv`, follow [Resume a flow after a page reload](resume-after-reload.md).
- To use the engine, follow [Receive credentials from an issuer](receive-credentials.md) and
  [Present credentials to a verifier](present-credentials.md).
