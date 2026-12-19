// The Rust catalogue owns selection, validation and the statement on both sides.
import init, * as wasm from "./siros_zkp_req_wasm.js";

export const fault = code => ({ kind: "host", code });
let ready;
async function initialize() {
  const url = new URL("./siros_zkp_req_wasm_bg.wasm", import.meta.url);
  const local = url.protocol === "file:" && globalThis.process?.versions?.node;
  const input = local ? await (await import("node:fs/promises")).readFile(url) : url;
  await init({ module_or_path: input });
}

export function start() {
  return ready ??= initialize().catch(() => {
    ready = undefined;
    throw fault("wasm_unavailable");
  });
}

export async function availablePlugins() {
  await start();
  return wasm.availablePlugins();
}

// One cache per caller, including when several callers share a JS realm.
export function runtime(plugins, external) {
  let providers, closed = false;
  const loading = new Map();
  function check() {
    if (closed) throw fault("closed");
  }
  async function load(system, call) {
    check();
    const file = providers.missingCircuit(system);
    if (file === undefined) return;
    if (!loading.has(system)) {
      const promise = (async () => {
        let bytes;
        if (external) {
          bytes = await call("loadCircuit", { system, file });
          check();
          if (!(bytes instanceof Uint8Array)) throw fault("artifact_type");
          if (bytes.length !== wasm.circuitSize(system)) throw fault("artifact_size");
        }
        providers.loadCircuit(system, bytes);
      })();
      loading.set(system, promise.finally(() => loading.delete(system)));
    }
    await loading.get(system);
    check();
  }

  return {
    close() {
      closed = true;
      providers?.free();
      providers = undefined;
    },
    async run(op, args, call) {
      let prepared, pending;
      const job = op === "answer" ? args[0] : undefined;
      const seed = op === "prove" || op === "canProve" ? args[1].seed : undefined;
      try {
        await start();
        check();
        providers ??= plugins ? wasm.ZkpProvers.withPlugins(plugins) : new wasm.ZkpProvers();
        const [request, input, trust] = args;
        if (op === "canProve") return providers.canProve(request, input);
        if (op === "verify") {
          pending = wasm.PendingVerification.check(request, input, trust);
          await load(pending.system(), call);
          check();
          const checked = pending;
          pending = undefined; // verify consumes it, including on rejection
          return checked.verify(providers);
        }
        if (op === "answer") {
          let system;
          try { system = wasm.jobSystem(job); }
          catch { return providers.answer(job); } // Return the protocol refusal.
          await load(system, call);
          check();
          return providers.answer(job);
        }
        prepared = providers.prepare(request, input);
        seed.fill(0);
        await load(prepared.system(), call);
        check();
        const signature = await call("sign", prepared.dataToSign());
        check();
        if (!(signature instanceof Uint8Array)) throw fault("device_signature_invalid");
        return prepared.prove(signature, providers);
      } finally {
        seed?.fill(0);
        job?.fill(0);
        prepared?.free();
        pending?.free();
      }
    },
  };
}
