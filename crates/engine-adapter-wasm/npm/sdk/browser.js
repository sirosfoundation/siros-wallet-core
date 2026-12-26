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
  allowHttp = false,
  oblivious = () => undefined,
}) {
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
      if (!relayAuth && !allowDirect) throw new Error('Direct wallet requests disabled');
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

  async function trust(action, payload) {
    const stop = deadline(30000);
    stop.throwIfAborted();
    checkSession();
    const url = endpoint(backendUrl.replace(/\/$/, '') + `/v1/${action}`, allowHttp);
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
      1 << 20,
      stop,
      bearer,
    );
    checkSession();
    if (reply.status === 401) onUnauthorized?.();
    if (reply.status !== 200) throw new Error('Trust service request failed');
    return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(reply.body));
  }

  return {
    async fetch(request) {
      checkSession();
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

      const reply = await send(
        url, method, fields, new Uint8Array(body), request.max_response_bytes, deadline(request.timeout_ms),
      );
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
