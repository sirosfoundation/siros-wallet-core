# Present with zero-knowledge proofs

This guide lets your wallet answer `zkp_req` queries. The verifier then receives a proof of a
fact about a nym_auth credential, such as an age range or a pseudonym for that verifier.

Steps 1 to 4 serve a wallet that takes the engine. A page that uses the prover alone follows
steps 1 and 4, and then
[loads the system that a presenter names](#load-the-system-that-a-presenter-names).

Before you start, you need:

- a host with the four standard-flow callbacks. Follow
  [Connect your wallet's screens and keys](connect-screens-and-keys.md);
- the prover package `siros-zkp-req-wasm`, built from source. Follow
  [Build the packages from source](build-from-source.md);
- each nym_auth credential's 16-byte seed, kept with the credential. The issuance's completion
  entry delivers it, in `auxiliary_data` or `credential_metadata`, and the engine has checked it
  against the credential.

## 1. Serve the circuit artifacts

1. In a clone of the repository, run `proving/scripts/fetch-artifacts.sh`. It downloads each
   pinned artifact into `proving/artifacts/`, and checks its SHA-256.
2. Copy the files to one directory of your web server, under their own names:
   `circuits.zst`, `shapes.zst`, `nym_auth_mdoc_v07.lfa2.zst` and
   `nym_auth_mdoc_v07_item.lfa2.zst`.
3. Serve your page from a secure context, such as `https`. The prover keeps the files in Cache
   Storage.

## 2. Run the prover in a Web Worker

The prover proves on one thread. Run it in a worker, so that the page stays responsive.

The layout of a nym_auth credential decides the system that proves over it. The issuer decides
the layout.

| Credential layout | System | Artifact file |
| --- | --- | --- |
| The v1 items: `birth_date`, `ssc` and `psc` as items of the `docType`'s namespace | `urn:circuits:longfellow:nym_auth:v1` or `urn:circuits:vega:nym_auth:v1` | `circuits.zst` or `shapes.zst` |
| nym_auth 0.7's decoy-digest layout: `bsc` and `psc` as digests of the MSO | `urn:circuits:sha256:218a72dea317cfcde2e715860e6b3a5dda2c67260f4cf9e8311c62ef900c34bd` | `nym_auth_mdoc_v07.lfa2.zst` |
| nym_auth 0.7's item layout: `bsc` and `psc` as items of the namespace `eu.nym_auth.v1` | `urn:circuits:sha256:8f4da4177413586c2c54fe0ec358fb2b3ae8dc83c5d4ffd8453066a62cb6c173` | `nym_auth_mdoc_v07_item.lfa2.zst` |

The verifier's `system_id_values` choose between the two v1 systems. The engine takes the first
listed system that reads the credential's layout and runs on a listed proof backend.

1. Load the systems of your issuers' layouts before the first job arrives. When you cannot tell
   the layouts in advance, load all four systems. A job for a system that is not loaded gets the
   refusal `prover_unavailable` in its answer.
2. Answer each message with the prover's answer to its job.

```ts
// prover.worker.ts
import initProver, { ZkpProvers, obtainProver } from "siros-zkp-req-wasm";

// The systems that prove over each credential layout.
const systemsOf = {
  v1: ["urn:circuits:longfellow:nym_auth:v1", "urn:circuits:vega:nym_auth:v1"],
  decoyDigest: ["urn:circuits:sha256:218a72dea317cfcde2e715860e6b3a5dda2c67260f4cf9e8311c62ef900c34bd"],
  item: ["urn:circuits:sha256:8f4da4177413586c2c54fe0ec358fb2b3ae8dc83c5d4ffd8453066a62cb6c173"],
};
// The layouts of your issuers' credentials.
const layouts: (keyof typeof systemsOf)[] = ["item"];

const provers = (async () => {
  await initProver();
  const loaded = new ZkpProvers();
  for (const system of layouts.flatMap((layout) => systemsOf[layout])) {
    loaded.add(await obtainProver({ system, cache: "zkp-circuits", mirrors: [`${self.location.origin}/circuits/`] }));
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

## 3. Give the host `seed` and `prove`

1. In `seed`, answer the credential's seed in base64url. Decline when the user cancels the
   unlock of your key store.
2. In `prove`, send the job's bytes to the worker, and answer its result in base64url.

```ts
import type { WalletHost } from "@sirosfoundation/siros-wallet-core";

declare function storedSeed(credentialId: string): Promise<Uint8Array | null>; // null: the user cancelled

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

export const proofs: Pick<WalletHost, "seed" | "prove"> = {
  async seed(ask) {
    const seed = await storedSeed(ask.credential_id);
    if (seed === null) throw { declined: true };
    return { secret_seed: toBase64url(seed) };
  },
  async prove(ask) {
    const answer = await new Promise<Uint8Array>((resolve, reject) => {
      const id = next++;
      pending.set(id, { resolve, reject });
      worker.postMessage({ id, job: fromBase64url(ask.job) });
    });
    return { answer: toBase64url(answer) };
  },
};
```

Add `proofs` to your host beside the four standard-flow callbacks.

## 4. Carry the licence notices

The prover links code under MPL-2.0 and Apache-2.0. Carry their notices on the page that serves
it.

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
