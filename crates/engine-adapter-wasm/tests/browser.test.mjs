// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
import assert from 'node:assert/strict';
import test from 'node:test';
import { createBrowserNetwork } from '../npm/sdk/browser.js';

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
function setup(t, policy = {}) {
  const calls = [];
  const replies = [];
  t.mock.method(globalThis, 'fetch', async (url, init) => {
    calls.push({ url: String(url), ...init });
    const answer = replies.shift();
    if (answer instanceof Error) throw answer;
    return answer;
  });
  const network = createBrowserNetwork({
    url: 'https://wallet.example/api/', tenant: 'acme',
    direct: true, signal: new AbortController().signal,
    authorize: async () => ({ authorization: 'Bearer fixture', principal: 'alice' }),
    ...policy,
  });
  return { calls, replies, ...network };
}

test('a browser error never replays a one-use request or submission', async t => {
  const { calls, replies, fetch } = setup(t);
  for (const operation of [request, submit, binary]) {
    const error = new TypeError('Failed to fetch');
    replies.push(error);
    await assert.rejects(fetch(operation), error);
    assert.equal(calls.length, 1);
    const call = calls.pop();
    assert.equal(call.url, operation.url);
    assert.equal(call.method, operation.method);
    assert.equal(call.credentials, 'omit');
    assert.equal(call.redirect, 'error');
    if (operation.body.length) assert.deepEqual(call.body, new Uint8Array(operation.body));
  }
});

test('direct access is opt-in even when a backend session exists', async t => {
  const { calls, fetch } = setup(t, { direct: false });
  await assert.rejects(fetch(request));
  assert.deepEqual(calls, []);
});

test('an oblivious request can reach the relay only once', async t => {
  const { calls, fetch, replies } = setup(t, {
    direct: false,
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
