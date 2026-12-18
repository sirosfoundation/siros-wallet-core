export const fault = code => Object.assign(new Error(code), { code });

async function read(url) {
  if (url.protocol === "file:" && globalThis.process?.versions?.node) {
    const fs = "node:fs/promises";
    return (await import(/* @vite-ignore */ fs)).readFile(url);
  }
  const response = await fetch(url);
  if (!response.ok) throw fault("artifact_unavailable");
  return new Uint8Array(await response.arrayBuffer());
}

async function initialize() {
  const wasm = await import("./siros_zkp_req_wasm.js");
  const url = new URL("./siros_zkp_req_wasm_bg.wasm", import.meta.url);
  await wasm.default({ module_or_path: url.protocol === "file:" ? await read(url) : url });
  return wasm;
}

let ready;
export function localProver(load = ({file}) => read(new URL("./circuits/" + file, import.meta.url))) {
  const loading = new Map();
  let provers, closed = false;
  function check() {
    if (closed) throw fault("closed");
  }
  async function obtain(wasm, system) {
    const file = wasm.circuitFile(system);
    const size = wasm.circuitSize(system);
    const bytes = await load({system, file, size});
    check();
    if (!(bytes instanceof Uint8Array) || bytes.length !== size) throw fault("artifact_size");
    provers.add(wasm.loadProver(system, bytes));
  }
  return {
    async prove(job) {
      const wasm = await (ready ??= initialize().catch(() => {
        ready = undefined;
        throw fault("wasm_unavailable");
      }));
      check();
      provers ??= new wasm.ZkpProvers();
      let system;
      try {
        system = wasm.jobSystem(job);
      } catch (error) {
        if (error?.kind === "prover") return provers.answer(job);
        throw error;
      }
      if (!provers.systems().includes(system)) {
        if (!loading.has(system)) {
          loading.set(system, obtain(wasm, system).finally(() => loading.delete(system)));
        }
        await loading.get(system);
        check();
      }
      return provers.answer(job);
    },
    close() {
      closed = true;
      provers?.free();
    },
  };
}
