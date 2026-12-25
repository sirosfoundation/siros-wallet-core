# Run under a strict Content Security Policy

This guide runs the engine on a page whose Content Security Policy refuses `'unsafe-eval'`.

Before you start, you need:

- the origins of the wallet backend, trust service and WMP server, plus any issuers
  and verifiers the browser contacts directly
- for zero-knowledge proofs, the origin that serves the circuit artifacts.

## Steps

1. Allow the compilation of WebAssembly. Add `'wasm-unsafe-eval'` to `script-src`:

   ```text
   Content-Security-Policy: script-src 'self' 'wasm-unsafe-eval'
   ```

   Without it, `init` fails with a `CompileError`.

2. Allow each origin that your `fetch` callback reaches in `connect-src`:

   ```text
   Content-Security-Policy: script-src 'self' 'wasm-unsafe-eval'; connect-src 'self' https://issuer.example https://verifier.example
   ```

   For presentations over WMP, allow the engine origin in `connect-src`. The WMP server
   fetches the request and delivers the response. For direct presentation, include the
   verifier origin and check that it allows [browser requests](connect-screens-and-keys.md).

3. For zero-knowledge proofs, allow the prover's worker:
   - allow the worker's script in the page's `worker-src`;
   - send the worker's script with its own policy, whose `script-src` holds
     `'wasm-unsafe-eval'`. The worker compiles the prover under that policy;
   - allow the origin of the circuit artifacts in the worker's `connect-src`.

[The engine and its configuration](../reference/engine.md#new-wasmengineconfig) lists every
constructor error.
