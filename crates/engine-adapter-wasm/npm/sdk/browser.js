// Copyright 2026 SIROS Foundation. BSD 2-Clause License.

function endpoint(raw, allowHttp = false) {
  const url = new URL(raw);
  if (
    url.username ||
    url.password ||
    (url.protocol !== 'https:' && !(allowHttp && url.protocol === 'http:'))
  ) {
    throw new Error('Unsupported wallet endpoint');
  }
  return url;
}

// A host token refresh can outlive an operation. Unblock disposal even if it never settles.
export async function abortable(signal, run) {
  signal.throwIfAborted();
  let cancel;
  const stopped = new Promise((_, reject) => {
    cancel = () => reject(signal.reason);
    signal.addEventListener('abort', cancel, { once: true });
  });
  try {
    return await Promise.race([stopped, run()]);
  } finally {
    signal.removeEventListener('abort', cancel);
  }
}

// Fetch has no per-request redirect hop limit. Never allow a browser to forward a POST.
export function browserFetch(url, init) {
  return fetch(url, {
    ...init,
    mode: 'cors',
    credentials: 'omit',
    cache: 'no-store',
    referrerPolicy: 'no-referrer',
    redirect: 'error',
  });
}

export async function boundedReply(response, maxBytes) {
  let size = 0;
  const limited = response.body?.pipeThrough(
    new TransformStream({
      transform(chunk, controller) {
        size += chunk.byteLength;
        if (size > maxBytes) throw new Error('Wallet response exceeds the declared limit');
        controller.enqueue(chunk);
      },
    }),
  );
  const body = limited ? new Uint8Array(await new Response(limited).arrayBuffer()) : new Uint8Array();
  return { status: response.status, headers: response.headers, body };
}

/** One browser adapter per operation. Transport is independent of the presentation engine. */
export function createBrowserNetwork({
  url: backendUrl,
  tenant,
  authorize,
  onUnauthorized,
  check = () => {},
  signal,
  direct: allowDirect = false,
  proxy: allowProxy = false,
  allowHttp = false,
  oblivious = () => undefined,
  session,
  owner,
}) {
  const cors = corsMemory(session ?? {}, tenant, owner);
  let principal;
  function checkSession() {
    signal.throwIfAborted();
    check();
  }
  function deadline(timeout) {
    return AbortSignal.any([signal, AbortSignal.timeout(timeout)]);
  }

  async function send(url, method, headers, body, maxBytes, stop, relayAuth) {
    stop.throwIfAborted();
    checkSession();
    const privacy = oblivious();
    if (!privacy) {
      const result = await browserFetch(url, {
        method,
        headers,
        body: body.length ? body : undefined,
        signal: stop,
      });
      return boundedReply(result, maxBytes);
    }
    const relay = endpoint(privacy.url, allowHttp);
    const fields = {};
    headers.forEach((value, name) => {
      fields[name] = value;
    });
    let submitted = false;
    const response = await abortable(stop, () => privacy.encrypt(
      {
        url: url.href,
        method,
        headers: fields,
      },
      {
        rawBody: body,
        async submit(ciphertext) {
          stop.throwIfAborted();
          checkSession();
          if (submitted) throw new Error('Oblivious request already sent');
          submitted = true;
          const outer = new Headers({ 'Content-Type': 'message/ohttp-req' });
          // A verifier or issuer's Authorization header must stay inside the envelope.
          if (relayAuth && relay.origin === url.origin) outer.set('Authorization', relayAuth);
          // Reserve space for the encrypted bHTTP headers, framing and padding.
          const outerReply = await browserFetch(relay, {
            method: 'POST',
            headers: outer,
            body: ciphertext,
            signal: stop,
          });
          const answer = await boundedReply(outerReply, maxBytes + 65536);
          if (answer.status !== 200) throw new Error('Oblivious relay failed');
          return answer.body.buffer;
        },
      },
    ));
    stop.throwIfAborted();
    if (!response || response.body.length > maxBytes) throw new Error('Invalid oblivious response');
    return { ...response, headers: new Headers(response.headers) };
  }

  async function backend(path, payload, limit, stop) {
    stop.throwIfAborted();
    checkSession();
    const url = endpoint(backendUrl.replace(/\/$/, '') + path, allowHttp);
    const token = await abortable(stop, authorize);
    stop.throwIfAborted();
    checkSession();
    principal ??= token.principal;
    if (!token.authorization || !tenant || !principal || principal !== token.principal)
      throw new Error('Wallet session unavailable');
    const bearer = token.authorization;
    const reply = await send(
      url,
      'POST',
      new Headers({
        'Content-Type': 'application/json',
        'X-Tenant-ID': tenant,
        Authorization: bearer,
      }),
      new TextEncoder().encode(JSON.stringify(payload)),
      limit,
      stop,
      bearer,
    );
    checkSession();
    if (reply.status === 401) onUnauthorized?.();
    return reply;
  }

  async function trust(action, payload) {
    const reply = await backend(`/v1/${action}`, payload, 1 << 20, deadline(30000));
    if (reply.status !== 200) throw new Error('Trust service request failed');
    return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(reply.body));
  }

  async function exchange(request, url, method, headers) {
    const stop = deadline(request.timeout_ms);
    const limit = request.max_response_bytes;
    const direct = () => send(url, method, headers, new Uint8Array(request.body), limit, stop);

    async function proxy() {
      checkSession();
      if (oblivious()) throw new Error('Oblivious transport unavailable');
      // Allow for JSON escaping and enforce the body limit again after decoding.
      const outer = await backend('/proxy', proxyRequest(request, headers), 6 * limit + 65536, stop);
      return proxyResponse(request, outer);
    }

    if (oblivious() || !allowProxy) return direct();
    if (!allowDirect) return proxy();
    if (url.origin === globalThis.location?.origin || !proxySupportsBody(request, headers))
      return direct();

    // A browser can hide the reply after a POST has reached its destination.
    // Check reachability without the payload. Avoid HEAD on single-use GET
    // routes, where servers may dispatch it to the GET handler.
    const singleUse = request.purpose === 'RequestObject' || request.purpose === 'Offer';
    let probe;
    if (singleUse) probe = 'OPTIONS';
    else if (method === 'POST') probe = 'HEAD';
    const route = cors.endpoint(url, method, probe);
    if (route.skip) return proxy();

    let response;
    try {
      response = await browserFetch(url, {
        method: probe ?? 'GET',
        headers: probe ? undefined : headers,
        signal: stop,
      });
    } catch (error) {
      stop.throwIfAborted();
      if (!(error instanceof TypeError)) throw error;
      // A browser network failure alone cannot establish that the proxy works.
      const reply = await proxy();
      if (reply.status >= 200 && reply.status < 300) route.remember();
      return reply;
    }
    if (!probe) return boundedReply(response, limit);
    await response.body?.cancel();
    return direct();
  }

  return {
    async fetch(request) {
      checkSession();
      if (!allowDirect && !allowProxy) throw new Error('Wallet network disabled');
      const url = endpoint(request.url, allowHttp && request.allow_plaintext);
      // Reject literals and local names. The browser does not expose DNS answers to this callback.
      const host = url.hostname.replace(/\.$/, '');
      if (
        !host.includes('.') ||
        /^\d+(\.\d+){3}$/.test(host) ||
        /\.(localhost|local|internal|home\.arpa)$/.test(host)
      )
        throw new Error('Unsupported wallet host');
      const { method, headers, body } = request;
      if (
        (method !== 'GET' && method !== 'POST') ||
        (method === 'GET' && body.length) ||
        headers.length % 2
      ) {
        throw new Error('Invalid wallet request');
      }
      const fields = new Headers();
      for (let i = 0; i < headers.length; i += 2) fields.append(headers[i], headers[i + 1]);

      const reply = await exchange(request, url, method, fields);
      checkSession();
      const pairs = [];
      reply.headers.forEach((value, name) => pairs.push(name, value));
      return { status: reply.status, headers: pairs, body: Array.from(reply.body) };
    },
    pdp: {
      async evaluate(request) {
        const core = await import('./engine_adapter_wasm.js');
        return core.authzenDecision(await trust('evaluate', core.authzenEvaluation(request)));
      },
      async resolve(request) {
        const core = await import('./engine_adapter_wasm.js');
        return core.authzenResolved(await trust('resolve', core.authzenResolution(request)));
      },
    },
  };
}

const sessions = new WeakMap();
const retryAfter = 5 * 60_000;
const maxEntries = 64;

/** One transient routing hint per endpoint. Never retain query strings, headers or payloads. */
function corsMemory(session, tenant, owner) {
  let current = sessions.get(session);
  if (!current || current.tenant !== tenant || current.owner !== owner) {
    current = { tenant, owner, blocked: new Map() };
    sessions.set(session, current);
  }
  const { blocked } = current;
  return {
    endpoint(url, method, probe) {
      const key = `${method} ${probe ?? ''} ${url.origin}${url.pathname}`;
      return {
        skip: (blocked.get(key) ?? 0) > performance.now(),
        remember() {
          blocked.delete(key);
          if (blocked.size >= maxEntries) blocked.delete(blocked.keys().next().value);
          blocked.set(key, performance.now() + retryAfter);
        },
      };
    },
  };
}

export function forgetCors(session) {
  sessions.delete(session);
}

// SIROS /proxy text envelope.
const protocolHeaders = new Set([
  'accept',
  'content-type',
  'authorization',
  'dpop',
  'oauth-client-attestation',
  'oauth-client-attestation-pop',
]);
const replyHeaders = [
  'Content-Type',
  'DPoP-Nonce',
  'WWW-Authenticate',
  'Retry-After',
  'OAuth-Client-Attestation-Challenge',
];
const text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

function proxySupportsBody(request, headers) {
  const mime = headers.get('Content-Type')?.split(';')[0].trim().toLowerCase();
  return (
    !request.body.length || mime === 'application/x-www-form-urlencoded' || mime === 'application/json'
  );
}

/** The backend accepts text in data. Never coerce binary submissions into a string. */
function proxyRequest(request, headers) {
  for (const name of headers.keys()) {
    if (!protocolHeaders.has(name)) throw new Error('Unsupported wallet proxy header');
  }
  if (!proxySupportsBody(request, headers)) {
    throw new Error('The wallet proxy does not support binary submissions');
  }
  return {
    url: request.url,
    method: request.method,
    headers: Object.fromEntries(headers),
    data: request.body.length ? text.decode(new Uint8Array(request.body)) : undefined,
  };
}

/** Most replies are JSON envelopes. The Go handler sends image bytes directly. */
function proxyResponse(request, outer) {
  const invalid = new Error('Invalid wallet proxy response');
  let reply;
  if (
    request.purpose === 'Logo' &&
    outer.headers.get('Content-Type')?.toLowerCase().startsWith('image/')
  ) {
    reply = outer;
  } else {
    if (outer.status !== 200) throw new Error('Wallet proxy request failed');
    let raw;
    try {
      raw = JSON.parse(text.decode(outer.body));
    } catch {
      throw invalid;
    }
    const { status, headers, data } = raw ?? {};
    if (
      !Number.isInteger(status) ||
      status < 200 ||
      status > 599 ||
      !headers ||
      typeof headers !== 'object' ||
      Array.isArray(headers) ||
      Object.values(headers).some(value => typeof value !== 'string')
    )
      throw invalid;
    const fields = new Headers(headers);
    // Binary image formats cannot survive the backend's text conversion.
    const mime = fields.get('Content-Type')?.split(';')[0].trim().toLowerCase();
    if (mime === 'application/octet-stream' || (request.purpose === 'Logo' && mime !== 'image/svg+xml'))
      throw invalid;
    const value = typeof data === 'string' ? data : JSON.stringify(data);
    reply = { status, headers: fields, body: new TextEncoder().encode(value) };
  }
  if (reply.body.byteLength > request.max_response_bytes)
    throw new Error('Wallet response exceeds the declared limit');
  const headers = new Headers();
  for (const name of replyHeaders) {
    const value = reply.headers.get(name);
    if (value !== null) headers.set(name, value);
  }
  return { ...reply, headers };
}
