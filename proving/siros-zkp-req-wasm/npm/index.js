import { runtime, fault } from "./runtime.js";
export { availablePlugins } from "./runtime.js";

// Workers receive snapshots. Only signing input and the public circuit descriptor
// cross back to the wallet callbacks. Each operation has its own reply port.
function background(plugins, external) {
  const worker = new Worker(new URL("./worker.js", import.meta.url), { type: "module" });
  const pending = new Set();
  let stopped;
  function stop(code) {
    stopped = code;
    worker.terminate();
    for (const fail of pending) fail(fault(code));
  }
  worker.onerror = worker.onmessageerror = () => stop("worker_failed");
  worker.postMessage({ plugins, external });
  return {
    close: () => stop("closed"),
    run(op, args, call) {
      if (stopped) return Promise.reject(fault(stopped));
      return new Promise((resolve, reject) => {
        const { port1, port2 } = new MessageChannel();
        function finish(fn, value) {
          port1.close();
          pending.delete(fail);
          fn(value);
        }
        const fail = error => finish(reject, error);
        pending.add(fail);
        port1.onmessage = async ({ data }) => {
          if (data.error) return fail(data.error);
          if (!data.method) return finish(resolve, data.value);
          try {
            const value = await call(data.method, data.value);
            port1.postMessage({ value });
          } catch (error) {
            port1.postMessage({ error: fault("callback_failed") });
            fail(error);
          }
        };
        try { worker.postMessage({ op, args, port: port2 }, [port2]); }
        catch (error) { fail(error); }
      });
    },
  };
}

export function createZkp({ plugins, loadCircuit, worker = typeof window !== "undefined" } = {}) {
  if (plugins !== undefined && (!Array.isArray(plugins) || !plugins.length ||
      plugins.some(id => typeof id !== "string" || !id) || new Set(plugins).size !== plugins.length))
    throw fault("invalid_plugins");
  if (loadCircuit !== undefined && typeof loadCircuit !== "function") throw fault("circuit_loader_invalid");
  const config = plugins?.slice();
  let instance, closed = false;
  async function run(op, args, sign) {
    if (closed) throw fault("closed");
    instance ??= (worker ? background : runtime)(config, !!loadCircuit);
    return instance.run(op, worker ? args : structuredClone(args), async (method, value) => {
      if (closed) throw fault("closed");
      if (method === "loadCircuit") return loadCircuit(value);
      if (method !== "sign" || !sign) throw fault("callback_invalid");
      const signature = await sign(value);
      return signature instanceof ArrayBuffer ? new Uint8Array(signature) : signature;
    });
  }
  return {
    async canProve(request, credential) {
      if (!(credential?.seed instanceof Uint8Array)) throw fault("prepare_input");
      return run("canProve", [request, credential]);
    },
    async prove(request, credential, signer) {
      if (!(credential?.seed instanceof Uint8Array) || typeof signer !== "function") throw fault("prepare_input");
      return run("prove", [request, credential], signer);
    },
    async verify(request, presentation, trust) {
      if (!(presentation instanceof Uint8Array)) throw fault("presentation_type");
      return run("verify", [request, presentation, trust]);
    },
    async answer(job) {
      if (!(job instanceof Uint8Array)) throw fault("job_type");
      return run("answer", [job]);
    },
    // The existing browser engine exposes CBOR as unpadded base64url.
    async proofHost({ job }) {
      const bytes = Uint8Array.from(atob(job.replace(/-/g, "+").replace(/_/g, "/")), c => c.charCodeAt(0));
      try {
        const answer = await run("answer", [bytes]);
        let raw = "";
        for (let i = 0; i < answer.length; i += 0x8000)
          raw += String.fromCharCode(...answer.subarray(i, i + 0x8000));
        return { answer: btoa(raw).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "") };
      } finally {
        bytes.fill(0);
      }
    },
    close() {
      closed = true;
      instance?.close();
    },
  };
}
