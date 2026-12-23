// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
// HTTP/SSE binding adapted from yitbarekyohannes's WmpClient (#458, dfa903e46).
import { abortable, boundedReply, browserFetch } from './browser.js';

// WMP OpenID4x §§3.2–3.3, 7 and wallet-core-design §10.4 (SIROS presentation v1).
const stepTimeout = { match: 30_000, consent: 300_000, sign: 180_000 };
const version = '0.1';
const capability = 'org.siros.wallet.presentation';
const unavailable = Symbol();

function supportsWallet(capabilities) {
  function includes(name, key, value) {
    const list = object(capabilities[name] ?? {})[key];
    return Array.isArray(list) && list.includes(value);
  }
  if (!capabilities.flows || !capabilities.oid4vp) return false;
  object(capabilities.flows);
  object(capabilities.oid4vp);
  return (
    includes(capability, 'versions', 1) &&
    includes('transaction_data', 'versions', 1) &&
    includes('transaction_data', 'hash_algs', 'sha-256')
  );
}

function requireFrame(ok) {
  if (!ok) throw new Error('Unexpected WMP response');
}

function object(value) {
  requireFrame(value && typeof value === 'object' && !Array.isArray(value));
  return value;
}

function text(value) {
  requireFrame(typeof value === 'string' && value.length);
  return value;
}

// One stream per presentation. Never resume or replay a single-use operation.
async function readEvents(response, receive) {
  requireFrame(
    response.status === 200 &&
      response.body &&
      response.headers.get('content-type')?.split(';')[0].trim() === 'text/event-stream',
  );
  const reader = response.body.getReader();
  const decoder = new TextDecoder('utf-8', { fatal: true });
  let buffer = '';
  let last = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) throw new Error('WMP stream ended');
    buffer += decoder.decode(value, { stream: true });
    const parts = buffer.split(/\r?\n\r?\n/);
    buffer = parts.pop();
    requireFrame(buffer.length <= 4 * 1024 * 1024);
    for (const part of parts) {
      requireFrame(part.length <= 4 * 1024 * 1024);
      const lines = part.split(/\r?\n/);
      const data = lines
        .filter(l => l.startsWith('data:'))
        .map(l => l.slice(5))
        .join('\n');
      if (!data) continue; // keep-alive
      const id = Number(lines.find(l => l.startsWith('id:'))?.slice(3));
      requireFrame(Number.isSafeInteger(id) && id > 0);
      if (id <= last) continue;
      requireFrame(id === last + 1);
      last = id;
      receive(object(JSON.parse(data)));
    }
  }
}

/** Bind exactly one remote presentation to its original account, tenant, session and parent. */
export async function createWmpPresentation({
  url: engineUrl,
  tenant,
  authorize,
  signal,
  check = () => {},
  onUnauthorized,
}) {
  const url = new URL(engineUrl);
  requireFrame(
    !url.username &&
      !url.password &&
      !url.search &&
      !url.hash &&
      (url.protocol === 'https:' ||
        (url.protocol === 'http:' && ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname))),
  );
  url.pathname += url.pathname.endsWith('/') ? 'wmp' : '/wmp';
  const endpoint = url.href;
  const flowId = crypto.randomUUID();
  const stop = new AbortController();
  const failure = new AbortController();
  let sessionId;
  let principal;
  let headers;
  let stage = 'idle';
  let child;
  let trust;
  let waiting;
  let timer;
  let cleanup;
  let started = false;
  let terminal = false;

  function frame(method, params, id) {
    return JSON.stringify({
      jsonrpc: '2.0',
      method,
      id,
      params: { wmp: { version, session_id: sessionId }, ...params },
    });
  }

  // Best effort, using only the original session's credentials. Never issue another token here.
  async function finish(body) {
    try {
      check();
      const response = await browserFetch(endpoint, {
        headers,
        method: 'POST',
        body,
        signal: AbortSignal.timeout(3000),
      });
      await response.body?.cancel();
    } catch {
      /* The engine also expires abandoned sessions. */
    }
  }

  function dispose(reason) {
    if (cleanup !== undefined) return cleanup;
    stage = 'closed';
    clearTimeout(timer);
    signal.removeEventListener('abort', abort);
    // Aborting the wallet may call cancel() synchronously.
    cleanup = Promise.resolve().then(async () => {
      if (!sessionId) return;
      if (started && !terminal)
        await finish(frame('wmp.flow.cancel', { flow_id: flowId }, crypto.randomUUID()));
      await finish(frame('wmp.session.close', { reason: 'normal' }));
    });
    stop.abort(reason);
    if (reason) failure.abort(reason);
    return cleanup;
  }

  function abort() {
    void dispose(signal.reason);
  }
  function timeout(ms) {
    clearTimeout(timer);
    timer = setTimeout(() => void dispose(new DOMException('WMP timed out', 'TimeoutError')), ms);
  }

  async function send(body) {
    check();
    stop.signal.throwIfAborted();
    const token = await abortable(stop.signal, authorize);
    check();
    stop.signal.throwIfAborted();
    requireFrame(token.authorization && tenant && token.principal);
    principal ??= token.principal;
    requireFrame(principal === token.principal);
    headers = {
      Authorization: token.authorization,
      'X-Tenant-ID': tenant,
      'Content-Type': 'application/json',
      ...(sessionId && { 'Wmp-Session-Id': sessionId }),
    };
    const stream = endpoint + '/events?session_id=' + encodeURIComponent(sessionId);
    const response = await browserFetch(body ? endpoint : stream, {
      signal: stop.signal,
      ...(body
        ? { method: 'POST', body, headers }
        : { method: 'GET', headers: { ...headers, Accept: 'text/event-stream' } }),
    });
    check();
    if (response.status === 401) onUnauthorized?.();
    if (!response.ok) {
      await response.body?.cancel();
      if (!sessionId && [404, 405, 501].includes(response.status)) throw unavailable;
      throw new Error('WMP request failed');
    }
    return response;
  }

  function correlated(params) {
    const wmp = object(params.wmp);
    requireFrame(wmp.version === version && wmp.session_id === sessionId && params.flow_id === flowId);
  }

  async function call(method, params) {
    const id = crypto.randomUUID();
    const response = await send(frame(method, params, id));
    const { body } = await boundedReply(response, 4 * 1024 * 1024);
    stop.signal.throwIfAborted();
    check();
    const reply = object(JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(body)));
    requireFrame(reply.jsonrpc === '2.0' && reply.id === id && !('error' in reply));
    const result = object(reply.result);
    if (sessionId) correlated(result);
    return result;
  }

  function awaitingConsent(progress, expected) {
    if (progress.step === 'trust_evaluated') {
      requireFrame(expected === 'match' && !trust);
      trust = object(progress.payload);
      requireFrame(trust.verifier_trust === 'permit');
    }
    if (progress.step !== 'awaiting_consent') return false;
    requireFrame(expected === 'consent' && object(progress.payload).verifier_trust === 'permit');
    return true;
  }

  function receive(event) {
    check();
    requireFrame(waiting && event.jsonrpc === '2.0' && !('id' in event));
    const p = object(event.params);
    const { expect, resolve } = waiting;
    if (event.method === 'wmp.flow.start') {
      const params = object(p.params);
      correlated({ wmp: p.wmp, flow_id: params.parent_flow_id });
      requireFrame(
        (expect === 'match' || expect === 'sign') &&
          p.flow_type === expect &&
          p.flow_id !== flowId &&
          p.flow_id !== child &&
          trust,
      );
      requireFrame(params.verifier_trust === 'permit');
      child = text(p.flow_id);
      resolve(params);
    } else {
      correlated(p);
      if (event.method === 'wmp.flow.progress') {
        if (!awaitingConsent(p, expect)) return;
        resolve({});
      } else if (expect === 'refused') {
        requireFrame(event.method === 'wmp.flow.error' && p.code === -31006);
        resolve(p.data?.redirect_uri);
      } else {
        requireFrame(expect === 'complete' && event.method === 'wmp.flow.complete');
        resolve(object(p.result));
      }
    }
    waiting = undefined;
  }

  async function step(from, expect, post) {
    requireFrame(stage === from);
    stage = 'busy';
    timeout(30_000);
    try {
      const [params] = await abortable(stop.signal, () => {
        const event = new Promise(resolve => {
          waiting = { expect, resolve };
        });
        return Promise.all([event, post()]);
      });
      stop.signal.throwIfAborted();
      check();
      if (expect === 'complete' || expect === 'refused') await dispose();
      else {
        stage = expect;
        timeout(stepTimeout[expect]);
      }
      return params;
    } catch (error) {
      void dispose(error);
      throw error;
    }
  }

  async function complete(result, reject = false) {
    const body = reject
      ? frame('wmp.flow.error', {
          flow_id: child,
          code: -31006,
          message: 'Declined',
          data: { reason: 'rejected' },
        })
      : frame('wmp.flow.complete', { flow_id: child, result });
    requireFrame((await send(body)).status === 204);
  }

  async function selection(params) {
    const ack = await call('wmp.flow.action', { flow_id: flowId, action: 'select_credentials', params });
    requireFrame(ack.action === 'select_credentials' && ack.status === 'in_progress');
  }

  // Negotiate before disclosing the link. Only this stage can return "unavailable".
  signal.throwIfAborted();
  signal.addEventListener('abort', abort, { once: true });
  timeout(30_000);
  try {
    const session = await call('wmp.session.create', {
      security: { mode: 'tls' },
      capabilities_offered: {
        flows: {},
        oid4vp: {},
        [capability]: { versions: [1] },
        transaction_data: { versions: [1], hash_algs: ['sha-256'] },
      },
    });
    const meta = object(session.wmp);
    requireFrame(meta.version === version);
    sessionId = text(meta.session_id);
    headers['Wmp-Session-Id'] = sessionId;
    if (!supportsWallet(object(session.capabilities))) throw unavailable;
    stop.signal.throwIfAborted();
  } catch (error) {
    await dispose();
    check();
    failure.signal.throwIfAborted();
    if (error === unavailable) return undefined;
    throw error;
  }

  return {
    failed: failure.signal,
    async start(link) {
      const params = await step('idle', 'match', async () => {
        // WMP expects an OpenID4VP link even when the OS opened a wallet callback.
        // Keep the encoded query intact and leave the wallet path and fragment local.
        if (/^(?:https?|haip):/i.test(link)) link = 'openid4vp://' + new URL(link).search;
        const stream = await send();
        void readEvents(stream, receive).catch(dispose);
        started = true;
        const ack = await call('wmp.flow.start', {
          flow_id: flowId,
          flow_type: 'oid4vp',
          params: { request_uri: link },
        });
        requireFrame(ack.flow_type === 'oid4vp');
      });
      return { sessionId, flowId, params, trust };
    },
    async matched() {
      await step('match', 'consent', () => complete({ satisfiable: true }));
    },
    async unmatched() {
      await step('match', 'refused', () => {
        terminal = true;
        return complete({ satisfiable: false, code: 'no_match' });
      });
    },
    async select(params) {
      const signing = await step('consent', 'sign', () => selection(params));
      return { sessionId, flowId, params: signing, trust };
    },
    async submit(result) {
      const answer = await step('sign', 'complete', () => {
        terminal = true;
        return complete(result);
      });
      return {
        ...(answer.redirect_uri !== undefined && { redirect_uri: text(answer.redirect_uri) }),
        ...(answer.response_code !== undefined && { response_code: text(answer.response_code) }),
      };
    },
    async decline() {
      const from = stage;
      requireFrame(from === 'match' || from === 'consent' || from === 'sign');
      const redirect = await step(from, 'refused', () => {
        terminal = true;
        return from === 'consent' ? selection({ consent: false }) : complete(null, true);
      });
      if (typeof redirect === 'string') return redirect;
    },
    cancel: () => dispose(),
  };
}
