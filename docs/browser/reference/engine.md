# The engine and its configuration

The package `@sirosfoundation/siros-wallet-core` is an ES module. Its TypeScript declarations,
[`engine.d.ts`](https://github.com/sirosfoundation/siros-wallet-core/blob/main/crates/engine-adapter-wasm/src/engine.d.ts),
give the shape of every type that this page names.

## Exports

| Export | Kind | Purpose |
| --- | --- | --- |
| `init` | default export, async function | Fetches and compiles the WebAssembly binary. |
| `initSync` | function | Compiles a binary that the page already holds. |
| `WasmEngine` | class | Call `engine.wallet(account)` to open an unlocked account. |
| `Wallet` | class | Local `issue`, `resume`, `present` and `cancel` operations. |
| `createMatcher` | function | Construct a [standalone, incremental matcher](../how-to/register-credentials.md). |
| `registerCredentials` | function | Registers a batch with a shared trust store and timestamp. |
| `registerCredential` | function | Registers a stored credential for the standard presentation flow. |
| `WasmEngineConfig`, `WalletHost`, `TrustPdp`, `FlowStash`, `EnginePolicy` and the ask and answer types | TypeScript types | The shapes of the configuration and of each callback. |

## `init(input?)`

```ts
import type { InitInput, InitOutput } from "@sirosfoundation/siros-wallet-core";

declare function init(input?: { module_or_path: InitInput | Promise<InitInput> }): Promise<InitOutput>;
```

- Without `input`, `init` fetches `engine_adapter_wasm_bg.wasm` from beside the JavaScript module.
- `module_or_path` loads the binary from elsewhere: a URL, a `Response`, the bytes or a
  `WebAssembly.Module`. A bare `InitInput` still works, and logs a deprecation warning.
- A second call answers the first call's instance.
- `new WasmEngine` and both registration functions need a completed `init`.
- A server that sends the binary under another media type than `application/wasm` slows the
  compilation, and `init` logs a warning.

## `initSync(input)`

```ts
import type { InitOutput } from "@sirosfoundation/siros-wallet-core";

declare function initSync(input: { module: BufferSource | WebAssembly.Module }): InitOutput;
```

Compiles the binary that `module` holds, on the calling thread.

## `WasmEngine`

```ts
import type { WasmEngineConfig } from "@sirosfoundation/siros-wallet-core";

declare class WasmEngine {
  constructor(config: WasmEngineConfig);
  request(method: string, params: object): Promise<unknown>;
  mini_public_jwk(): any;
  free(): void;
  [Symbol.dispose](): void;
}
```

### `new WasmEngine(config)`

Checks `config` and builds the engine. A member that is `undefined` or `null` is absent.

The constructor throws a string that names the fault:

- for an absent `fetch`, an absent `pdp.evaluate`, or a page's own host without `sign`;
- for a present member of another type than its declaration, such as a callback that is no
  function;
- for an unknown member of `policy`, a member of the wrong type, or an unknown value. The message
  names the values that the member accepts;
- for a host that gives some of `wallet`, `review`, `authentication` and `act`. The message
  names the members given and the members missing;
- for a host that gives one of `seed` and `prove`, or both without the four above;
- for a `kv` that gives some of `get`, `put` and `del`. The message names each one missing;
- with the demo host, for a `wording` that is no `{locales, sources}`, and for a key JWK that does
  not parse.

### `engine.request(method, params)`

Handles one WMP method call. `params` is the object that the method's message carries. The
Promise resolves with the method's result. It rejects with the JSON-RPC error object
`{code, message, data?}`. [WMP methods, notifications and errors](methods.md) lists each method.

### `engine.mini_public_jwk()`

Answers the public JWK of the demo host's device key. Answers `null` for a page's own host.

### `engine.free()` and `engine[Symbol.dispose]()`

Each releases the engine's WebAssembly memory.

## `WasmEngineConfig`

| Member | Type | Required | Role |
| --- | --- | --- | --- |
| `fetch` | `(request) => Promise<EngineHttpResponse>` | yes | Performs each HTTP request of the engine. |
| `host` | `WalletHost` or `"mini"` | yes | Answers the questions for the user and the keys. `"mini"` selects the demo host. |
| `pdp` | `TrustPdp` | yes | Decides trust: `evaluate`, and the optional `resolve`. |
| `kv` | `FlowStash` | no | Stores the flow stash and the WMP session records. Without it, the engine's memory holds them, and they end with the page. |
| `onNotification` | `(message: string) => void` | no | Receives each notification, as JSON-RPC text. Without it, the engine drops the notifications. |
| `policy` | `EnginePolicy` | no | The deployment policies. See [Policies](policies.md). |
| `now` | `() => number` | no | The clock, in seconds since the Unix epoch. The WMP sessions and the flows read it. |
| `wording` | `Wording` | no | The demo host's wording of the consent screens. |
| `txCode` | `string` | no | The demo host's transaction code. |
| `openAuthorization` | `(url: string) => Promise<void>` | no | The demo host's navigation to an authorization URL. |
| `clientKeyJwk` | `string` | no | The demo host's client key: a private JWK, as JSON text. |
| `pidSigningJwk` | `string` | no | The key that signs the demo host's PID: a private JWK, as JSON text. |

[The host's callbacks](callbacks.md) gives the contract of each callback: `fetch`, every member
of `host`, `pdp`, `kv`, `onNotification` and `now`.

The engine draws its randomness from `crypto.getRandomValues`. Without `now`, it reads the time
from `Date.now`.

## The demo host: `host: "mini"`

The demo host answers every question of the engine without a user:

- It generates a P-256 device key at construction.
- It holds a PID as an SD-JWT VC, with the identifier `mini-pid`, bound to the device key. Its
  claims hold test values, such as `given_name` `Alice` and `family_name` `Smith`.
- With a `pidSigningJwk` whose JWK carries an `x5c` chain, it also holds an mDL, `mini-mdl`.
- It consents to every request, and it answers each held error with `"return"`.
- Its authentication reports one factor: the possession of a software key. The presentation core
  refuses a request that needs a strong authentication.

The demo host reads these members of the config:

- `wording` supplies the consent screen text. The demo host requires it to present.
- `txCode`: the transaction code it answers. Without it, an offer that requires one fails;
- `openAuthorization(url)`: the navigation to the authorization URL. Without it, an
  authorization-code grant fails;
- `clientKeyJwk`: the key that signs the RFC 7523 client assertion;
- `pidSigningJwk`: the key that signs its PID. Without it, a key that the demo host generates signs
  the PID.

The engine ignores these members with a page's own host.

## `registerCredentials(credentials, trustStore, now)`

```ts
import type { Registration, StoredCredential } from "@sirosfoundation/siros-wallet-core";

declare function registerCredentials(credentials: StoredCredential[], trustStore: string | null | undefined, now: number): (Registration | null)[];
```

Returns one result per input in order, with the same fields and errors as the single-record
function below. A bad trust store or timestamp fails the batch. A credential that cannot
register has its own `unusable` result. An unsupported format gives `null` in its position.

## `registerCredential(credential, trustStore, now)`

```ts
import type { Registration, StoredCredential } from "@sirosfoundation/siros-wallet-core";

declare function registerCredential(credential: StoredCredential, trustStore: string | null | undefined, now: number): Registration | null;
```

Registers one stored credential for the standard presentation flow. The host's `wallet` answer
carries the registered forms.

| Parameter | Value |
| --- | --- |
| `credential` | A `StoredCredential`: the credential as the page stores it, with the metadata the page resolved beside it. |
| `trustStore` | The issuers' trust store, as siros-trust's JSON record: an array of `{type, value, certificates}`. `undefined` or `null` for none. |
| `now` | The time in seconds since the Unix epoch. The issuer chain and the validity resolve at it. |

| `StoredCredential` member | Value |
| --- | --- |
| `id` | The page's identifier of the credential. The `sign` ask names it in `key_id`. |
| `format` | `dc+sd-jwt`, `vc+sd-jwt` or `mso_mdoc`. |
| `data` | The compact SD-JWT, or the base64url of an mdoc's `IssuerSigned`, `Document` or one-document `DeviceResponse`. |
| `key_id` | The identifier of the key that the credential binds, when the page holds it. |
| `type_metadata` | An SD-JWT VC's Type Metadata, as JSON text. |
| `extends` | Each type that an SD-JWT VC's type extends, nearest first. |
| `issuer_display` | The Credential Issuer Metadata's `display`, as JSON text. |
| `configuration` | The `credential_metadata` of the credential's configuration, as JSON text. |
| `response` | The Credential Response's `credential_metadata`, as JSON text. |

The answer:

| Answer | Meaning |
| --- | --- |
| `{registered, refused?}` | `registered` holds the credential under each format it presents in, its own format first, all with one `id`. `refused` lists each form left out, `ts12` or `zkp_req`, with its reason. |
| `{unusable}` | The credential does not register. `unusable` names the broken rule. |
| `null` | The presentation core reads no credential of this format. |

The registration's forms:

- A credential of the nym_auth `docType` registers under `zkp_req` alone.
- An item-layout mdoc of another `docType` registers under `mso_mdoc` and `zkp_req`. Its `zkp_req`
  form requires an ES256 device key on P-256. Another key gives `refused` with the form `zkp_req`.
- An SCA attestation whose TS12 types do not compose gives `refused` with the form `ts12`. The
  credential stays reserved for TS12's entries.

`registerCredential` throws a string for a malformed argument. A member that `StoredCredential`
does not declare is malformed, and the message names it.
