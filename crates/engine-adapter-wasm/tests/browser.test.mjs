// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
import assert from 'node:assert/strict';
import test from 'node:test';
import { createBrowserNetwork, forgetCors } from '../npm/sdk/browser.js';

const request = {
  method: 'GET', url: 'https://verifier.example/request', headers: [], body: [],
  purpose: 'RequestObject', max_response_bytes: 1024, redirects: 'none', allow_plaintext: false, timeout_ms: 5000,
};
const form = 'response=example%2Btest&state=a+b';
const submit = {
  ...request, url: 'https://verifier.example/submit', method: 'POST', purpose: 'DirectPost',
  headers: ['Content-Type', 'application/x-www-form-urlencoded'], body: Array.from(Buffer.from(form)),
};
const binary = { ...submit, headers: ['Content-Type', 'application/cwt'], body: [0, 255] };
const metadata = { ...request, purpose: 'IssuerMetadata' };
const blocked = new TypeError('CORS');
const success = () => Response.json({ status: 204, headers: {} });

function setup(t, policy = {}) {
  const calls = [];
  const replies = [];
  const session = {};
  const methods = () => calls.map(c => c.method);
  t.mock.method(globalThis, 'fetch', async (url, init) => {
    calls.push({ url: String(url), ...init });
    const answer = replies.shift();
    if (answer instanceof Error) throw answer;
    return answer;
  });
  const network = () => createBrowserNetwork({
    url: 'https://wallet.example/api/', tenant: 'acme', session,
    direct: true, proxy: true, signal: new AbortController().signal,
    authorize: async () => ({ authorization: 'Bearer fixture', principal: 'alice' }),
    ...policy,
  });
  return { calls, replies, methods, session, network, ...network() };
}

test('never retries binary CWT through a text proxy', async t => {
  const { calls, replies, fetch } = setup(t);
  replies.push(new Response('ok'), blocked);
  assert.equal((await fetch(binary)).status, 200);
  await assert.rejects(fetch(binary), TypeError);
  assert.equal(calls.length, 2);
  for (const call of calls) {
    assert.equal(call.url, binary.url);
    assert.equal(call.method, 'POST');
    assert.equal(call.headers.get('content-type'), 'application/cwt');
    assert.deepEqual(call.body, Uint8Array.of(0, 255));
    assert.equal(call.credentials, 'omit');
    assert.equal(call.redirect, 'error');
  }
});

test('may switch before sending a form, never after dispatch', async t => {
  const { calls, replies, fetch, methods } = setup(t);
  replies.push(blocked, success(), new Response(null, { status: 405 }), blocked);
  assert.deepEqual(await fetch(submit), { status: 204, headers: [], body: [] });
  await assert.rejects(fetch({ ...submit, url: submit.url + '/other' }), TypeError);
  assert.deepEqual(methods(), ['HEAD', 'POST', 'HEAD', 'POST']);
  const [probe, viaProxy, , direct] = calls;
  assert.equal(probe.body, undefined);
  assert.equal(probe.headers, undefined);
  assert.equal(probe.signal, viaProxy.signal);
  assert.equal(viaProxy.url, 'https://wallet.example/api/proxy');
  assert.deepEqual(JSON.parse(new TextDecoder().decode(viaProxy.body)), {
    url: submit.url, method: 'POST', headers: { 'content-type': submit.headers[1] }, data: form,
  });
  assert.equal(new TextDecoder().decode(direct.body), form);
});

test('checks one-use links before GET, retries only unreadable public GETs', async t => {
  const { replies, fetch, methods } = setup(t);
  replies.push(new Response(null, { status: 204 }), blocked, blocked,
    Response.json({ status: 200, headers: {}, data: {} }),
    new Response(null, { status: 503 }), new Response('123'));
  await assert.rejects(fetch(request), TypeError);
  assert.deepEqual((await fetch(metadata)).body, [123, 125]);
  const other = { ...metadata, url: 'https://other.example/request', max_response_bytes: 2 };
  assert.equal((await fetch(other)).status, 503);
  await assert.rejects(fetch(other));
  assert.deepEqual(methods(), ['OPTIONS', 'GET', 'GET', 'POST', 'GET', 'GET']);
});

test('remembers only the route for five minutes and submits the current body', async t => {
  const { calls, replies, network, methods } = setup(t);
  let now = 0;
  t.mock.method(performance, 'now', () => now);
  replies.push(blocked, success(), success(), new Response('ok'), new Response(null, { status: 204 }), new Response('ok'));
  await network().fetch(submit);
  now = 299_000;
  const fresh = { ...submit, url: submit.url + '?id=2', body: Array.from(Buffer.from('response=new')) };
  await network().fetch(fresh);
  const proxy = JSON.parse(new TextDecoder().decode(calls[2].body));
  assert.equal(proxy.url, fresh.url);
  assert.equal(proxy.data, 'response=new');
  await network().fetch({ ...metadata, url: submit.url });
  now = 300_000;
  await network().fetch(submit);
  assert.deepEqual(methods(), ['HEAD', 'POST', 'POST', 'GET', 'HEAD', 'POST']);
});

test('ignores failed proxy routes and discards hints on session clear', async t => {
  const { network, replies, session, methods } = setup(t);
  for (const status of [401, 200]) {
    replies.push(blocked, Response.json({ status, headers: {} }));
    assert.equal((await network().fetch(metadata)).status, status);
  }
  forgetCors(session);
  replies.push(new Response('ok'));
  await network().fetch(metadata);
  assert.deepEqual(methods(), ['GET', 'POST', 'GET', 'POST', 'GET']);
});

test('preserves image bytes and rejects malformed or oversized proxy envelopes', async t => {
  const { calls, replies, fetch } = setup(t, { direct: false });
  replies.push(new Response(Uint8Array.of(255, 0), { headers: { 'Content-Type': 'image/png' } }),
    new Response('invalid'), Response.json({ status: 200, headers: { x: 7 } }),
    Response.json({ status: 200, headers: {}, data: '123' }));
  assert.deepEqual((await fetch({ ...request, purpose: 'Logo' })).body, [255, 0]);
  await assert.rejects(fetch(submit));
  await assert.rejects(fetch(submit));
  await assert.rejects(fetch({ ...request, max_response_bytes: 2 }));
  assert.equal(calls.length, 4);
});

test('rejects binary submissions and ambient headers before proxy dispatch', async t => {
  const { calls, fetch } = setup(t, { direct: false });
  await assert.rejects(fetch(binary));
  await assert.rejects(fetch({ ...submit, body: [255] }));
  await assert.rejects(fetch({ ...request, headers: ['Cookie', 'private'] }));
  assert.equal(calls.length, 0);
});

test('cancellation during proxy authorization releases the caller without dispatch', async t => {
  const stop = new AbortController();
  const { calls, fetch } = setup(t, {
    direct: false, signal: stop.signal, authorize: () => new Promise(() => {}),
  });
  const result = fetch(request);
  stop.abort();
  await assert.rejects(result, { name: 'AbortError' });
  assert.deepEqual(calls, []);
});

test('an oblivious request can reach the relay only once', async t => {
  const { calls, fetch, replies } = setup(t, {
    oblivious: () => ({
      url: 'https://relay.example',
      async encrypt(_, { submit }) {
        const ciphertext = new ArrayBuffer(16);
        await submit(ciphertext);
        return submit(ciphertext);
      },
    }),
  });
  replies.push(new Response('answer'));
  await assert.rejects(fetch(request));
  assert.equal(calls.length, 1);
  assert.equal(calls[0].url, 'https://relay.example/');
});
