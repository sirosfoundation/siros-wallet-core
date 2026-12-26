// Only the proof job crosses this boundary. There is no signing capability here.
import { localProver, fault } from "./runtime.js";

// The prover coalesces concurrent loads by system. The wallet receives only public
// circuit information and keeps ownership of its cache and loader callback.
const loading = new Map();
function requestCircuit(circuit) {
  return new Promise((resolve, reject) => {
    loading.set(circuit.system, { resolve, reject });
    self.postMessage({ circuit });
  });
}

let prover;
self.onmessage = async ({ data: { id, job, custom, loaded, bytes, code } }) => {
  if (loaded) {
    const call = loading.get(loaded);
    if (!call) return;
    loading.delete(loaded);
    if (code) call.reject(fault(code));
    else call.resolve(bytes);
    return;
  }
  prover ??= localProver(custom ? requestCircuit : undefined);
  try {
    const answer = await prover.prove(job);
    self.postMessage({ id, answer }, [answer.buffer]);
  } catch (error) {
    self.postMessage({ id, error: error?.kind ? error : fault("worker_failed") });
  } finally {
    job.fill(0);
  }
};
