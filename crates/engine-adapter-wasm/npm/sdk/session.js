// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
import { WasmEngine } from './engine_adapter_wasm.js';
import { abortable } from './browser.js';
import { pickerConfirmation } from './review.js';
import { createInventory } from './inventory.js';
import { createIssuance } from './issuance.js';

function failure(code) {
  return Object.assign(new Error(code), { code });
}

function requireApproval(ok) {
  if (!ok) throw Object.assign(new Error('Declined'), { declined: true });
}

// A request is usable once, by object identity, during the originating callback.
// A signer queued behind another key operation must recheck inside its lock.
const signatures = new WeakMap();
export function consumePresentationSignature(request) {
  const consume = signatures.get(request);
  requireApproval(consume);
  signatures.delete(request);
  return consume();
}

async function signOnce(sign, ask, kid, authorized) {
  const request = Object.freeze({
    credentialId: ask.key_id, kid, purpose: ask.purpose, algorithm: ask.algorithm,
  });
  let bytes;
  signatures.set(request, () => {
    authorized();
    bytes = new Uint8Array(ask.to_sign);
    return bytes;
  });
  try {
    const signature = await sign(request);
    authorized();
    requireApproval(bytes && signature instanceof Uint8Array && signature.length);
    return { signature: Array.from(signature) };
  } finally {
    signatures.delete(request);
    if (bytes?.byteLength) bytes.fill(0);
  }
}

// Rust validates the review positions and builds the exact response. Retain the
// corresponding local copies only for the key store, rechecks and history.
function approval(screen, choice, reading) {
  const plan = screen.plans[choice.plan];
  requireApproval(plan && choice.slots.length === plan.slots.length);
  const selected = plan.slots.flatMap((slot, i) => choice.slots[i].map(index => slot.options[index]));
  const ids = new Set(selected.map(option => option.credential_id));
  requireApproval(ids.size);
  const purposes = {
    'dc+sd-jwt': 'sd_jwt_key_binding', 'vc+sd-jwt': 'sd_jwt_key_binding',
    mso_mdoc: 'mdoc_device_authentication', zkp_req: 'zkp_statement',
  };
  return {
    audience: screen.verifier.id, selected, ids, reading,
    allows: (id, purpose) => selected.some(option =>
      option.credential_id === id && purposes[option.format] === purpose),
  };
}

function presentation(options, inventory, task, handlers, proofs, request) {
  const { signal, network, check } = task;
  let flow, reading, approved, authenticated, confirmation;

  function authorized() {
    check();
    requireApproval(approved && authenticated);
    approved.reading.check(approved.ids);
    return approved;
  }

  task.host = {
    async wallet({ flow_id }) {
      requireApproval(!flow || flow === flow_id);
      flow = flow_id;
      reading = inventory.read(proofs ?? { proofSystems: [] });
      return reading.result;
    },
    async review(screen) {
      approved = undefined;
      authenticated = false;
      requireApproval(reading);
      const shown = reading;
      // Deployment policy in addition to expected_origins (OpenID4VP A.2).
      // A DNS-bound verifier on the web must be the site Android or the browser identified.
      if (request?.verifiedOrigin?.startsWith('https://') && screen.verifier.type === 'x509_san_dns' &&
          screen.verifier.id.toLowerCase() !== 'x509_san_dns:' + new URL(request.verifiedOrigin).hostname) {
        throw failure('untrusted_verifier');
      }
      const compact = options.confirmPicker && pickerConfirmation(screen, request, handlers.pickerRows);
      confirmation = compact && await options.confirmPicker(compact.details, signal);
      if (compact) requireApproval(confirmation);
      const choice = compact?.choice ?? await handlers.review(structuredClone(screen));
      check();
      requireApproval(choice);
      const answer = structuredClone(choice);
      approved = approval(screen, answer, shown);
      approved.reading.check(approved.ids);
      return answer;
    },
    async authentication(ask) {
      requireApproval(approved && ask.flow_id === flow);
      requireApproval(!confirmation || ask.need === 'presence');
      const result = confirmation ?? await options.authenticate(ask, signal);
      confirmation = undefined;
      check();
      requireApproval(result);
      await approved.reading.refreshStatus(network, approved.ids, check);
      check();
      approved.reading.check(approved.ids);
      authenticated = true;
      return result;
    },
    async sign(ask) {
      const permit = authorized();
      requireApproval(ask.flow_id === flow && ask.key_id && permit.allows(ask.key_id, ask.purpose));
      const kid = permit.reading.key(ask.key_id, ask.algorithm);
      return signOnce(options.sign, ask, kid, authorized);
    },
    async act(ask) {
      approved = undefined;
      authenticated = false;
      return handlers.heldError(ask);
    },
    async seed(id) {
      requireApproval(proofs && authorized().allows(id, 'zkp_statement'));
      const seed = await proofs.seed(id);
      requireApproval(seed instanceof Uint8Array);
      try {
        authorized();
        requireApproval(seed.byteLength === 16);
        return new Uint8Array(seed);
      } finally {
        if (seed.byteLength) seed.fill(0);
      }
    },
    async prove(job) {
      try {
        requireApproval(proofs && authorized().selected.some(o => o.format === 'zkp_req'));
        const answer = await proofs.prove(job);
        authorized();
        return answer;
      } finally {
        if (job.byteLength) job.fill(0);
      }
    },
  };

  return async outcome => {
    const { delivery } = outcome;
    if (delivery.channel === 'dc_api') {
      check();
      if (!handlers.deliver) return outcome;
      if (outcome.status === 'presented') authorized();
      try {
        await handlers.deliver(delivery.response);
      } catch {
        throw failure('delivery_failed');
      }
    }
    if (outcome.status !== 'presented') return outcome;
    if (delivery.channel === 'unavailable') throw failure('delivery_unknown');
    // Once handed off, a local write failure must never suggest retrying the presentation.
    try {
      const permit = authorized();
      const used = new Set(outcome.credential_ids);
      requireApproval(used.size === permit.ids.size && [...used].every(id => permit.ids.has(id)));
      await options.save?.(permit.audience, permit.selected, check);
    } catch {
      return { ...outcome, historyWarning: true };
    }
    return outcome;
  };
}

async function chooseChannel(options, request, signal) {
  if (typeof request !== 'string') return;
  const mode = typeof options.mode === 'function' ? options.mode() : options.mode ?? 'local';
  if ((mode === 'local' || mode === 'local-first') && (options.localAvailable?.() ?? true)) return;
  if (mode === 'remote' || mode === 'local-first') {
    const remote = await options.createRemote?.(signal);
    if (remote) return remote;
  }
  throw failure('missing_capability');
}

async function present(options, inventory, task, handlers, wallet, request) {
  if (!inventory || !options.authenticate) throw failure('missing_capability');
  const { check, signal } = task;
  const proofs = await options.openProofs?.({ account: options.account, signal });
  let channel, closed;
  const disconnected = () => task.abort(failure('delivery_failed'));
  const cleanup = () => {
    if (closed) return;
    closed = true;
    signal.removeEventListener('abort', cleanup);
    try { proofs?.close(); } catch { /* The operation has ended. */ }
  };
  signal.addEventListener('abort', cleanup, { once: true });
  try {
    check();
    const finish = presentation(options, inventory, task, handlers, proofs, request);
    channel = await chooseChannel(options, request, signal);
    check();
    if (channel) {
      channel.failed.addEventListener('abort', disconnected, { once: true });
      if (channel.failed.aborted) throw failure('delivery_failed');
    }
    // Select the engine before giving it the one-use link. Never replay a failed request.
    const remote = channel && {
      start: link => channel.start(link),
      matched: () => channel.matched(),
      unmatched: () => channel.unmatched(),
      decline: () => channel.decline(),
      select: decision => channel.select(decision),
      submit: answer => {
        check();
        task.submitted = true;
        return channel.submit(answer);
      },
      cancel: () => channel.cancel(),
    };
    let outcome;
    try {
      outcome = remote ? await wallet.presentRemote(request, remote) : await wallet.present(request);
    } catch (error) {
      if (task.submitted) throw failure('delivery_unknown');
      if (signal.aborted) throw signal.reason;
      throw error;
    }
    if (task.submitted && signal.aborted && outcome.delivery.channel === 'unavailable') throw failure('delivery_unknown');
    // A disconnected channel cancels the Rust future before it can return its error.
    if (outcome.status === 'cancelled' && channel?.failed.aborted) signal.throwIfAborted();
    return await finish(outcome);
  } finally {
    signal.removeEventListener('abort', cleanup);
    cleanup();
    if (channel) {
      channel.failed.removeEventListener('abort', disconnected);
      try { await channel.cancel(); } catch { /* Preserve delivery outcome. */ }
    }
  }
}

// Wasm captures callback references at construction. Only bind these dispatchers
// once. Each invocation captures the current operation before awaiting any effects.
function bindings(options, current) {
  function callback(name) {
    return async value => {
      const task = current();
      const handler = task.host[name];
      if (!handler) throw failure('missing_capability');
      return handler(value);
    };
  }
  const host = { sign: callback('sign') };
  if (options.inventory) {
    for (const name of ['wallet', 'review', 'authentication', 'act']) host[name] = callback(name);
    if (options.openProofs) {
      host.seed = callback('seed');
      host.prove = callback('prove');
      host.proofSystems = options.inventory.proofs?.proofSystems;
    }
  }
  if (options.issuance) {
    for (const name of ['credentialSelection', 'txCode', 'openAuthorization', 'signingKey', 'receiveIssuance']) {
      host[name] = callback(name);
    }
  }
  const network = {
    async fetch(request) {
      const task = current();
      if (request.purpose === 'DirectPost') task.submitted = true;
      return task.network.fetch(request);
    },
    pdp: {
      async evaluate(request) { return current().network.pdp.evaluate(request); },
      async resolve(request) { return current().network.pdp.resolve(request); },
    },
  };
  return { host, network, kv: options.kv };
}

export function openWallet(options) {
  const { account, issuance, kv } = options;
  options.check();
  if (!account || (options.inventory && options.inventory.account !== account)) throw failure('wallet_locked');
  const lifetime = new AbortController();
  let active, background, disposal, inventory, engine, wallet;

  function check() {
    if (lifetime.signal.aborted) throw failure('wallet_locked');
    options.check();
  }

  function current() {
    if (!active) throw failure('wallet_locked');
    active.check();
    return active;
  }

  function copies() {
    check();
    if (!inventory) throw failure('missing_capability');
    return inventory;
  }

  function free() {
    wallet?.free();
    engine?.free();
    inventory?.close();
  }

  try {
    if (options.inventory) inventory = createInventory(options.inventory);
    engine = new WasmEngine(bindings(options, current));
    wallet = engine.wallet(account);
  } catch (error) {
    free();
    throw error;
  }

  async function run(external, operation) {
    check();
    if (active) throw failure('busy');
    const controller = new AbortController();
    const signals = [lifetime.signal, controller.signal];
    if (external) signals.push(external);
    const signal = AbortSignal.any(signals);
    signal.throwIfAborted();
    let cancelling;
    const task = {
      signal, submitted: false,
      abort: reason => controller.abort(reason),
      check() {
        signal.throwIfAborted();
        if (active !== task) throw failure('wallet_locked');
        check();
      },
    };
    const cancel = () => { cancelling = wallet.cancel().catch(() => false); };
    active = task;
    signal.addEventListener('abort', cancel, { once: true });
    task.done = Promise.resolve().then(() => {
      task.check();
      task.network = options.network(signal);
      return operation(task);
    }).catch(error => {
      if (typeof error === 'string') throw failure(error);
      throw error;
    }).finally(async () => {
      signal.removeEventListener('abort', cancel);
      await cancelling;
      active = undefined;
    });
    return task.done;
  }

  function receive(method, value, handlers) {
    return run(handlers?.signal, task => {
      if (!issuance) throw failure('missing_capability');
      const operation = createIssuance({
        account, issuance, handlers, kv, signal: task.signal, check: task.check, network: task.network,
      });
      task.host = operation.host;
      return operation[method](wallet, value);
    });
  }

  return {
    account,
    picker: () => copies().picker(),
    match: (...args) => copies().match(...args),
    matchDcApi: (...args) => copies().matchDcApi(...args),
    present: (request, handlers) => run(handlers.signal, async task => {
      // Join an independent refresh already started at unlock. Never start a list
      // request because of the verifier. Missing evidence still excludes the copy.
      if (background) {
        await abortable(task.signal, () => background.catch(() => {}));
        task.check();
      }
      return present(options, inventory, task, handlers, wallet, request);
    }),
    issue: (offer, handlers) => receive('issue', offer, handlers),
    resume: (redirect, handlers) => receive('resume', redirect, handlers),
    async refreshStatus({ onlyStale = false } = {}) {
      check();
      background ??= copies().refreshStatus(options.network(lifetime.signal), check, onlyStale)
        .finally(() => { background = undefined; });
      return background;
    },
    dispose() {
      if (!disposal) {
        disposal = Promise.allSettled([active?.done, background]).then(free);
        lifetime.abort(failure('wallet_locked'));
      }
      return disposal;
    },
  };
}

export * from './review.js';
