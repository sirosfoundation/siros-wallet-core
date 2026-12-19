# Present with zero-knowledge proofs

This guide lets your wallet answer `zkp_req` queries. The verifier then receives a proof of a
fact about a nym_auth credential, such as an age range or a pseudonym for that verifier.

## Experimental v2 from this checkout

Follow [the source build](../../../proving/v2/README.md) to create the bundled or slim
worker, then install the resulting local directory in your application.
The [typed callback](../../../proving/siros-zkp-req-wasm/npm/README.md) loads the prover
on first use. Supply the same system list for matching and presentation.

```ts
import { createZkpProver } from "@siros/zkp-prover";

const prover = createZkpProver();
const proofs = { seed: readProtectedSeed, prove: prover.prove, proofSystems: prover.proofSystems };
const host = { ...walletCallbacks, ...proofs };
```

Return a fresh 16-byte seed array. The engine clears the array after reading it.
Close the prover on completion, cancellation or account change.

In the SIROS web wallet run `pnpm wallet-prover` before building. Set the
`AppProvider` prop `openProofs={browserProofs(readProtectedSeed)}`. The reader
receives the account, credential ID and abort signal. The wallet manages the
worker lifetime. Leave the prop unset without protected storage.

The slim variant accepts
`createZkpProver({ loadCircuit: ({file}) => assets.readBytes(file) })`. The callback
receives public descriptors only. Return the compressed file containing both LFC3 entries.

## Earlier profiles

Steps 1 to 4 serve a wallet that takes the engine. A page that uses the prover alone follows
steps 1 and 4, and then
[loads the system that a presenter names](#load-the-system-that-a-presenter-names).

Before you start, you need:

- a host with the four presentation callbacks. Follow
  [Connect your wallet's screens and keys](connect-screens-and-keys.md);
- the prover package `siros-zkp-req-wasm`, built from source. Follow
  [Build the packages from source](build-from-source.md);
- each nym_auth credential's 16-byte seed from its protected issuance receipt.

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

The worker loads the system of each job on demand:

1. Read the job's system with `jobSystem(job)`.
2. If `provers.systems()` lacks that system, load it with `obtainProver`, and hold it with
   `provers.add`.
3. Answer the job with `provers.answer(job)`.

The first job of a system waits for the download of its artifact. To spare that wait, list the
systems of your issuers' credentials in `preload`.
[The prover package](../reference/prover.md#systems) maps each credential layout to its systems.

```ts
// prover.worker.ts
import initProver, { ZkpProvers, jobSystem, obtainProver } from "siros-zkp-req-wasm";

// The systems to load when the worker starts. Each other system loads at its first job.
const preload: string[] = [];

async function load(provers: ZkpProvers, system: string): Promise<void> {
  if (!provers.systems().includes(system)) {
    provers.add(await obtainProver({ system, cache: "zkp-circuits", mirrors: [`${self.location.origin}/circuits/`] }));
  }
}

const provers = (async () => {
  await initProver();
  const loaded = new ZkpProvers();
  for (const system of preload) await load(loaded, system);
  return loaded;
})();

self.onmessage = async (event: MessageEvent<{ id: number; job: Uint8Array }>) => {
  const { id, job } = event.data;
  try {
    const loaded = await provers;
    await load(loaded, jobSystem(job));
    self.postMessage({ id, answer: loaded.answer(job) });
  } catch (error) {
    self.postMessage({ id, error });
  }
};
```

## 3. Give the host `seed` and `prove`

Return bytes from both callbacks. A cancelled keystore prompt rejects with
`{declined: true}`. The worker passes the received job directly to the prover.

```ts
import type { WalletHost } from "@sirosfoundation/siros-wallet-core";

declare function storedSeed(credentialId: string): Promise<Uint8Array | null>; // null: the user cancelled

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
  async seed(credentialId) {
    const seed = await storedSeed(credentialId);
    if (seed === null) throw { declined: true };
    return seed;
  },
  async prove(job) {
    return new Promise<Uint8Array>((resolve, reject) => {
      const id = next++;
      pending.set(id, { resolve, reject });
      worker.postMessage({ id, job });
    });
  },
};
```

Add `proofs` to your host beside the four presentation callbacks.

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
