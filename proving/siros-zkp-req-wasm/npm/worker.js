import { runtime, fault } from "./runtime.js";

let library;
self.onmessage = async ({ data }) => {
  const { port, op, args } = data;
  if (!port) {
    library = runtime(data.plugins, data.external);
    return;
  }
  function call(method, value) {
    return new Promise((resolve, reject) => {
      port.onmessage = ({ data }) => data.error ? reject(data.error) : resolve(data.value);
      port.postMessage({ method, value });
    });
  }
  try {
    port.postMessage({ value: await library.run(op, args, call) });
  } catch (error) {
    port.postMessage({ error: error?.code ? error : fault("worker_failed") });
  } finally {
    port.close();
  }
};
