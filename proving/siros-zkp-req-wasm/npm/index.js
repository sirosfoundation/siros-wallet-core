import { proofSystems } from "./systems.js";
import { localProver, fault } from "./runtime.js";

function backgroundProver(loadCircuit) {
  const pending = new Map();
  let worker, sequence = 0;
  function stop(code) {
    worker?.terminate();
    worker = undefined;
    for (const { reject } of pending.values()) reject(fault(code));
    pending.clear();
  }
  function launch() {
    const w = new Worker(new URL("./worker.js", import.meta.url), { type: "module" });
    w.onmessage = async ({ data: { id, answer, error, circuit } }) => {
      if (worker !== w) return;
      if (circuit) {
        try {
          const bytes = await loadCircuit(circuit);
          if (worker === w) w.postMessage({ loaded: circuit.system, bytes }, [bytes.buffer]);
        } catch (e) {
          if (worker === w) w.postMessage({ loaded: circuit.system, code: e?.code ?? "artifact_unavailable" });
        }
        return;
      }
      const call = pending.get(id);
      if (!call) return;
      pending.delete(id);
      if (error) call.reject(error);
      else call.resolve(answer);
    };
    w.onerror = w.onmessageerror = () => {
      if (worker === w) stop("worker_failed");
    };
    return w;
  }
  return {
    prove(job) {
      return new Promise((resolve, reject) => {
        const id = ++sequence;
        try {
          worker ??= launch();
          pending.set(id, { resolve, reject });
          // The job belongs to this function. Do not copy the seed through another JS buffer.
          worker.postMessage({ id, job, custom: !!loadCircuit }, [job.buffer]);
        } catch {
          pending.delete(id);
          reject(fault("worker_unavailable"));
        }
      });
    },
    close: () => stop("closed"),
  };
}

// Each instance owns its worker and the public circuits loaded for this wallet.
export function createZkpProver({ worker = typeof window !== "undefined", loadCircuit } = {}) {
  if (loadCircuit !== undefined && typeof loadCircuit !== "function") throw fault("circuit_loader_invalid");
  const load = loadCircuit && (async ({system, file, size}) => {
    const bytes = await loadCircuit({system, file, size});
    if (!(bytes instanceof Uint8Array) || bytes.byteLength !== size) throw fault("artifact_size");
    return new Uint8Array(bytes);
  });
  const impl = worker ? backgroundProver(load) : localProver(load);
  let closed = false;
  return {
    proofSystems,
    async prove(job) {
      if (closed) throw fault("closed");
      if (!(job instanceof Uint8Array)) throw fault("job_type");
      const copy = new Uint8Array(job);
      try {
        return await impl.prove(copy);
      } finally {
        if (copy.byteLength) copy.fill(0);
      }
    },
    close() {
      if (!closed) impl.close();
      closed = true;
    },
  };
}
