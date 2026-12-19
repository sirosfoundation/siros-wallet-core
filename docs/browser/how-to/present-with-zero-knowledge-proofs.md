# Present and verify zero-knowledge proofs

The wallet engine and the standalone module share the Rust `zkp_req` catalogue.
The web module packages the [native Rust API](../../zkp_req_core.md#native-rust-api) for browsers.
The engine handles OpenID4VP, credential matching and consent. The standalone API
takes one authenticated query and the user's approved choice.

## 1. Build the module

Use the repository's Rust toolchain, the `wasm32-unknown-unknown` target, clang,
and the wasm-bindgen CLI version in `proving/Cargo.lock`. From the repository root,
run the following commands for a self-contained module.

```sh
proving/scripts/fetch-artifacts.sh
make check-zkp
```

Serve the contents of `target/zkp/` together, with the Wasm file as
`application/wasm`. `make zkp` skips the Node proof tests. The
[TypeScript declarations](../../../proving/siros-zkp-req-wasm/npm/index.d.ts)
describe the inputs and results.

## 2. Run the prover in a Web Worker

`createZkp()` starts a module worker on first use in a browser window.
It keeps the checked circuits for the lifetime of the instance.
Give your [wallet host](connect-screens-and-keys.md) both callbacks.

```ts
import { createZkp } from "./zkp/index.js";
import type { WalletHost } from "@sirosfoundation/siros-wallet-core";

const zkp = createZkp();
declare function storedSeed(id: string): Promise<Uint8Array | null>;

export const proofs: Pick<WalletHost, "seed" | "prove"> = {
  async seed({ credential_id }) {
    const seed = await storedSeed(credential_id);
    if (!seed) throw { declined: true };
    const encoded = btoa(String.fromCharCode(...seed));
    return { secret_seed: encoded.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "") };
  },
  prove: zkp.proofHost,
};
```

Merge `proofs` into the host. Keep each credential's issued 16-byte seed in the
wallet. Proof jobs contain the seed. Never log, persist or forward them to a server.
Call `zkp.close()` when the wallet closes.

## 3. Prove or verify without the engine

```ts
const holder = createZkp();
const eligibility = await holder.canProve(request, credential);
if (!eligibility.compatible) {
  holder.close();
  throw new Error(eligibility.reason); // Keep the reason local to the holder.
}
const presentation = await holder.prove(request, credential, data =>
  crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, deviceKey, data.slice())
);
holder.close();

// At the verifier, after decrypting the response.
const verifier = createZkp();
const checked = await verifier.verify(originalRequest, presentation, {
  anchors: issuerAnchorsDer, maxAge: 300, skew: 10,
});
verifier.close();
```

- Authenticate the request and obtain consent before proving. Pass the original DCQL
  credential query, client metadata, client ID, nonce and response encryption key
  or its thumbprint. Supply the actual DC API origin or redirect response URI.
  For several alternatives set `option` to the approved zero-based index.
- Pass `issuerSigned` as unpadded base64url and `seed` as bytes. The device signer
  receives the COSE signing input and returns a raw 64-byte ES256 signature.
- `canProve` is optional. It checks the selected assertions without loading a
  circuit or signing, even in a slim build without a loader. It returns
  `{ compatible: true, system }` or `{ compatible: false, reason }`.
  An age outside the range gives `age_out_of_range`. A successful check does
  not guarantee the signing key or circuit file will be available later.
- `prove` returns the CBOR `ZkpPresentation`. The caller packages and encrypts the
  response. The legacy `ZkpPresenter.assemble` and `vpTokenJson` pair uses the
  earlier rulebook envelope.
- Verify using the verifier's own request, session, trust anchors and freshness
  policy in seconds. Use only the successful return value. An age-only assertion
  sets `ageCheck` and has no pseudonym in `results`.

## 4. Choose systems and circuits

The default is the four original systems. `await availablePlugins()` lists compiled
system IDs. To restrict them, pass the same nonempty list of unique IDs as
`plugins` to `createZkp` and `proofSystems` to the engine configuration.
Enable only systems supported by the deployed prover and verifier.

For external circuits use `ZKP_BUNDLE=0 make zkp` and serve `target/zkp-slim/`.
A loader also overrides bundled archives. Return the compressed file as bytes.

```ts
const zkp = createZkp({
  plugins,
  loadCircuit: ({ system, file }) => readLocalArchive(system, file),
});
```

Key storage by system ID or digest. Two versions may use the same filename.
Rust checks length and SHA-256 before use. A failed load rejects the operation
and may be retried. The loader receives only the public descriptor. Prefer local
storage when fetching a circuit would reveal the user's choice.

The [optional v2 build](../../zkp_req_core.md#installing-catalogues-and-backends)
uses a separate kit. Carry the MPL-2.0 and Apache-2.0 third-party notices when
serving the package.

## Load the system that a presenter names

A page that uses the prover alone builds each presentation with `ZkpPresenter`. It can load each
system on demand. `presenter.system()` names the system that the credential's layout and the
verifier's list select.

1. Prepare the presenter with `ZkpPresenter.prepare`.
2. Load the system that `presenter.system()` names, unless `provers.systems()` lists it.
3. Sign `presenter.dataToSign()`, make the job with `presenter.job`, and prove it with
   `provers.prove`.

```ts
import { obtainProver } from "siros-zkp-req-wasm";
import type { ZkpPresenter, ZkpProvers } from "siros-zkp-req-wasm";

export async function loadSystemOf(presenter: ZkpPresenter, provers: ZkpProvers): Promise<string> {
  const system = presenter.system();
  if (!provers.systems().includes(system)) {
    provers.add(await obtainProver({ system, cache: "zkp-circuits", mirrors: [`${location.origin}/circuits/`] }));
  }
  return system;
}
```

[The prover package](../reference/prover.md) lists every export, system and error code.
