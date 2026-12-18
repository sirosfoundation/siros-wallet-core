# Experimental Longfellow v2 wallet prover

From the wallet-core checkout, run `python3 proving/v2/stage.py` and
`bash proving/v2/package.sh`. See the [runtime prerequisites](../../v2/README.md).
In the wallet app use `npm install ../siros-wallet-core/target/zkp-v2/bundled`
or use `slim` for your own loader. Build the engine from that same revision.


```ts
import { createZkpProver } from "@siros/zkp-prover";

const prover = createZkpProver();
const host = { ...walletCallbacks, seed: readProtectedSeed,
  proofSystems: prover.proofSystems, prove: prover.prove };
```

The host supplies the consent UI, authentication, protected seed and signing callbacks.
For standalone matching pass `{ proofs: true, proof_systems: prover.proofSystems }`.
Call `prover.close()` on logout or cancellation. Create a fresh instance when resuming.

For the slim package, supply `createZkpProver({ loadCircuit: ({file}) => assets.readBytes(file) })`.
Return the original compressed bytes. The loader receives only a public file name, size
and system ID. Rust checks the archive against the system's pinned hash before use.
The full package ships the same files under `circuits/`. Serve the module directory intact,
including the worker and WASM, or copy it to a static path and import its `index.js`.
Proof jobs contain sensitive wallet data and must stay local. Keep them out of logs.
The browser defaults to a module worker. The WASM loads on the first job.

Supports the fixed layout and item layout, each with a separate SSC age-only system.
Experimental circuits require independent validation before production use.
