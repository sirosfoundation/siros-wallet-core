// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
// Run with node --test crates/engine-adapter-wasm/tests/session.test.mjs.
import assert from 'node:assert/strict';
import { cpSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { pathToFileURL } from 'node:url';

const link = 'openid4vp://?request_uri=https%3A%2F%2Fverifier.example%2Fonce';
const dcApi = { verifiedOrigin: 'https://verifier.example', protocol: 'openid4vp', data: '{}' };
const flow_id = 'presentation';
const selected = { credential_id: 'chosen', format: 'zkp_req' };
const posted = { status: 'presented', credential_ids: ['chosen'], delivery: { channel: 'posted' } };
const cancelled = { status: 'cancelled', delivery: { channel: 'unavailable' } };

// Exercise the real session, inventory and issuance modules. Only the generated
// bindings are replaced, so each test controls when the engine yields to a host.
async function fixture(t, options = {}) {
  const dir = mkdtempSync(join(tmpdir(), 'wallet-session-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  cpSync(new URL('../npm/sdk/', import.meta.url), dir, { recursive: true });
  writeFileSync(join(dir, 'package.json'), '{"type":"module"}');
  writeFileSync(join(dir, 'wording.js'), 'export const wording = () => ({ locales: [], sources: [] });');
  writeFileSync(join(dir, 'engine_adapter_wasm.js'), `
    export const bindings = {};
    export class WasmEngine { constructor(config) { return bindings.engine(config); } }
    export const createMatcher = () => bindings.matcher;
    export const pickerSystems = () => { throw new Error('Unexpected picker'); };
    export const verifyIssuanceBatch = () => { throw new Error('Unexpected issuance'); };
  `);
  const load = name => import(pathToFileURL(join(dir, name)));
  const { bindings } = await load('engine_adapter_wasm.js');
  const { openWallet, consumePresentationSignature } = await load('session.js');
  const entries = ['chosen', 'other'].map(id => ({
    record: { id, format: 'mso_mdoc', data: id },
    key: { status: 'signature', algorithm: 'ES256', key_id: 'key-' + id },
    issuer: 'https://issuer.example',
  }));
  const matcher = bindings.matcher = {
    register() {}, update() {}, remove() {}, free: t.mock.fn(),
    statusChecks: () => [],
    read: live => ({ credentials: live.instances, wording: live.settings.wording }),
  };
  const wallet = {
    present: t.mock.fn(async () => cancelled),
    presentRemote: t.mock.fn(async () => cancelled),
    cancel: t.mock.fn(async () => true),
    free: t.mock.fn(),
  };
  const engine = { wallet: t.mock.fn(() => wallet), free: t.mock.fn() };
  bindings.engine = ({ host, network }) => {
    Object.assign(engine, { host, network });
    return engine;
  };
  const stop = new AbortController();
  const seed = new Uint8Array(16).fill(11);
  const provider = {
    proofSystems: ['v2'], available: id => id === 'chosen',
    seed: t.mock.fn(async () => seed),
    prove: t.mock.fn(async () => Uint8Array.of(23)),
    close: t.mock.fn(),
  };
  const save = t.mock.fn(async () => {});
  const openProofs = t.mock.fn(() => provider);
  const handlers = {
    signal: stop.signal,
    review: async () => ({ plan: 0, slots: [[0]] }),
    heldError: async () => ({ act: 'dismiss' }),
  };
  const session = openWallet({
    account: 'alice', mode: 'local', check() {}, sign: assert.fail,
    inventory: { account: 'alice', read: () => ({ entries }) },
    network: () => ({ fetch: assert.fail, pdp: { evaluate: assert.fail } }),
    authenticate: async () => ({ completed_at: 1, factors: [{ category: 'possession', holder: 'software' }] }),
    openProofs, save, ...options,
  });
  t.after(() => session.dispose());
  const start = () => session.present(link, handlers);
  return { session, start, stop, handlers, engine, wallet, matcher, entries,
    provider, seed, openProofs, save, consumePresentationSignature };
}

async function review(host) {
  await host.wallet({ flow_id });
  await host.review({
    verifier: { id: 'rp' },
    plans: [{ slots: [{ options: [selected] }] }],
  });
}

const auth = { flow_id, need: 'presence' };
async function approve(host) {
  await review(host);
  await host.authentication(auth);
}

test('only the authenticated choice can read a seed and the worker is released once', async t => {
  const { start, wallet, engine, provider, openProofs, seed, stop, save } = await fixture(t);
  const job = Uint8Array.of(17);
  wallet.present.mock.mockImplementation(async () => {
    await review(engine.host);
    await assert.rejects(engine.host.seed('chosen'), { declined: true });
    await engine.host.authentication(auth);
    await assert.rejects(engine.host.seed('other'), { declined: true });
    assert.equal(provider.seed.mock.callCount(), 0);
    assert.deepEqual(await engine.host.seed('chosen'), new Uint8Array(16).fill(11));
    assert.deepEqual(await engine.host.prove(job), Uint8Array.of(23));
    return posted;
  });
  assert.deepEqual(await start(), posted);
  assert.equal(openProofs.mock.callCount(), 1);
  assert.equal(openProofs.mock.calls[0].arguments[0].account, 'alice');
  assert.ok(seed.every(byte => !byte));
  assert.equal(job[0], 0);
  assert.equal(save.mock.callCount(), 1);
  assert.deepEqual(save.mock.calls[0].arguments.slice(0, 2), ['rp', [selected]]);
  stop.abort();
  assert.equal(provider.close.mock.callCount(), 1);
});

test('withdrawal during a seed read clears the late bytes and stops presentation', async t => {
  const { start, wallet, engine, entries, provider, seed, save } = await fixture(t);
  provider.seed.mock.mockImplementation(async () => {
    entries.shift();
    return seed;
  });
  wallet.present.mock.mockImplementation(async () => {
    await approve(engine.host);
    await engine.host.seed('chosen');
    return posted;
  });
  await assert.rejects(start());
  assert.equal(provider.seed.mock.callCount(), 1);
  assert.ok(seed.every(byte => !byte));
  assert.equal(provider.close.mock.callCount(), 1);
  assert.equal(save.mock.callCount(), 0);
});

test('cancellation stops a worker immediately and drops the late proof', async t => {
  const { start, wallet, engine, stop, provider, save } = await fixture(t);
  const job = Uint8Array.of(17);
  let closedAtAbort;
  provider.prove.mock.mockImplementation(async () => {
    stop.abort();
    closedAtAbort = provider.close.mock.callCount();
    return Uint8Array.of(42);
  });
  wallet.present.mock.mockImplementation(async () => {
    await approve(engine.host);
    await engine.host.seed('chosen');
    await engine.host.prove(job);
    return posted;
  });
  await assert.rejects(start(), { name: 'AbortError' });
  assert.equal(closedAtAbort, 1);
  assert.equal(job[0], 0);
  assert.equal(provider.close.mock.callCount(), 1);
  assert.equal(save.mock.callCount(), 0);
});

const signing = {
  flow_id, purpose: 'zkp_statement', key_id: 'chosen', algorithm: 'ES256', to_sign: [5, 6, 7],
};

test('only the original signing request can be consumed, exactly once', async t => {
  const sign = t.mock.fn(async request => {
    assert.equal(request.credentialId, 'chosen');
    assert.equal(request.kid, 'key-chosen');
    assert.equal(request.purpose, signing.purpose);
    assert.throws(() => consumePresentationSignature({ ...request }));
    const data = consumePresentationSignature(request);
    assert.deepEqual(data, Uint8Array.from(signing.to_sign));
    data.fill(0);
    assert.throws(() => consumePresentationSignature(request));
    return new Uint8Array(64);
  });
  const { start, wallet, engine, consumePresentationSignature } = await fixture(t, { sign });
  wallet.present.mock.mockImplementation(async () => {
    await approve(engine.host);
    await assert.rejects(engine.host.sign({ ...signing, purpose: 'key_proof' }));
    await engine.host.sign(signing);
    return posted;
  });
  await start();
  assert.equal(sign.mock.callCount(), 1);
});

test('a key change while waiting for the signer invalidates the approval', async t => {
  let received;
  const sign = t.mock.fn(async request => {
    entries[0].key.key_id = 'replacement';
    received = consumePresentationSignature(request);
    return new Uint8Array(64);
  });
  const { start, wallet, engine, entries, consumePresentationSignature, save } = await fixture(t, { sign });
  wallet.present.mock.mockImplementation(async () => {
    await approve(engine.host);
    await engine.host.sign(signing);
    return posted;
  });
  await assert.rejects(start());
  assert.equal(sign.mock.callCount(), 1);
  assert.equal(received, undefined);
  assert.equal(save.mock.callCount(), 0);
});

test('one retained wallet rejects competing requests before a second dispatch', async t => {
  const { start, wallet, engine, session, handlers } = await fixture(t);
  const began = Promise.withResolvers();
  const done = Promise.withResolvers();
  wallet.present.mock.mockImplementationOnce(() => {
    began.resolve();
    return done.promise;
  });
  const first = start();
  await began.promise;
  try {
    await assert.rejects(start(), { code: 'busy' });
    await assert.rejects(session.issue('openid-credential-offer:', {}), { code: 'busy' });
    assert.equal(wallet.present.mock.callCount(), 1);
  } finally {
    done.resolve(cancelled);
  }
  await first;
  await session.present(link + '2', handlers);
  assert.equal(wallet.present.mock.callCount(), 2);
  assert.equal(engine.wallet.mock.callCount(), 1);
});

test('dispose cancels, waits for outstanding work, then frees the handle once', async t => {
  const { start, wallet, engine, matcher, session } = await fixture(t);
  const began = Promise.withResolvers();
  const release = Promise.withResolvers();
  wallet.present.mock.mockImplementation(() => {
    began.resolve();
    return release.promise;
  });
  const result = start();
  await began.promise;
  const disposing = session.dispose();
  try {
    await Promise.resolve();
    assert.equal(wallet.cancel.mock.callCount(), 1);
    assert.equal(wallet.free.mock.callCount(), 0);
    assert.equal(engine.free.mock.callCount(), 0);
  } finally {
    release.resolve(cancelled);
  }
  await Promise.all([disposing, result]);
  await session.dispose();
  for (const resource of [wallet, engine, matcher]) assert.equal(resource.free.mock.callCount(), 1);
  await assert.rejects(start(), { code: 'wallet_locked' });
  assert.equal(wallet.present.mock.callCount(), 1);
});

test('a remote failure after dispatch cannot replay the link, and DC API stays local', async t => {
  const lost = new Error('session lost');
  const channel = {
    failed: new AbortController().signal, cancel: t.mock.fn(async () => {}),
    start: t.mock.fn(async () => { throw lost; }),
  };
  const createRemote = t.mock.fn(async () => channel);
  const { session, start, wallet, handlers, save } = await fixture(t, {
    mode: 'local-first', localAvailable: () => false, createRemote,
  });
  wallet.presentRemote.mock.mockImplementation((uri, remote) => remote.start(uri));
  await assert.rejects(start(), error => error === lost);
  assert.equal(wallet.presentRemote.mock.callCount(), 1);
  assert.equal(channel.start.mock.callCount(), 1);
  assert.deepEqual(channel.start.mock.calls[0].arguments, [link]);
  assert.equal(channel.cancel.mock.callCount(), 1);
  assert.equal(wallet.present.mock.callCount(), 0);
  assert.equal(save.mock.callCount(), 0);
  await session.present(dcApi, { ...handlers, deliver: assert.fail });
  assert.equal(createRemote.mock.callCount(), 1);
  assert.equal(wallet.present.mock.callCount(), 1);
  assert.deepEqual(wallet.present.mock.calls[0].arguments, [dcApi]);
});

test('missing WMP capability in remote-only mode never downgrades to direct', async t => {
  const { wallet, start } = await fixture(t, { mode: 'remote', createRemote: async () => undefined });
  await assert.rejects(start(), { code: 'missing_capability' });
  assert.equal(wallet.present.mock.callCount() + wallet.presentRemote.mock.callCount(), 0);
});

test('a failed WMP channel before consent is not a user cancellation', async t => {
  const disconnected = new AbortController();
  const channel = { failed: disconnected.signal, cancel: async () => {} };
  const { start, wallet } = await fixture(t, { mode: 'remote', createRemote: async () => channel });
  wallet.presentRemote.mock.mockImplementation(async () => {
    disconnected.abort();
    return cancelled;
  });
  await assert.rejects(start(), { code: 'delivery_failed' });
});

test('cancellation while waiting for the WMP receipt cannot establish non-delivery', async t => {
  const disconnected = new AbortController();
  const channel = {
    failed: disconnected.signal, cancel: async () => {},
    submit: t.mock.fn(async () => { disconnected.abort(); }),
  };
  const { start, wallet, engine, save } = await fixture(t, {
    mode: 'remote', createRemote: async () => channel,
  });
  wallet.presentRemote.mock.mockImplementation(async (_uri, remote) => {
    await approve(engine.host);
    await remote.submit({ response_jwe: 'answer' });
    // Rust LocalWallet resolves with a cancellation when its active future was aborted.
    return cancelled;
  });
  await assert.rejects(start(), { code: 'delivery_unknown' });
  assert.equal(channel.submit.mock.callCount(), 1);
  assert.equal(save.mock.callCount(), 0);
});

test('a lost direct POST receipt means delivery is unknown, with no switch to WMP', async t => {
  const createRemote = t.mock.fn();
  const fetch = t.mock.fn(async () => { throw new Error('disconnected'); });
  const { start, wallet, engine, save } = await fixture(t, {
    mode: 'local-first', localAvailable: () => true, createRemote,
    network: () => ({ fetch, pdp: { evaluate: assert.fail } }),
  });
  wallet.present.mock.mockImplementation(async () => {
    await approve(engine.host);
    await engine.network.fetch({ purpose: 'DirectPost', method: 'POST' });
  });
  await assert.rejects(start(), { code: 'delivery_unknown' });
  assert.equal(fetch.mock.callCount(), 1);
  assert.equal(createRemote.mock.callCount(), 0);
  assert.equal(save.mock.callCount(), 0);
});

test('a completed denial without a redirect stays a cancellation', async t => {
  const { start, wallet, engine, handlers, save } = await fixture(t, {
    network: () => ({ fetch: async () => ({ status: 200, headers: [], body: [] }) }),
  });
  handlers.review = async () => null;
  wallet.present.mock.mockImplementation(async () => {
    await assert.rejects(review(engine.host), { declined: true });
    // Rust can post access_denied successfully with no response for the caller to relay.
    await engine.network.fetch({ purpose: 'DirectPost', method: 'POST' });
    return cancelled;
  });
  assert.deepEqual(await start(), cancelled);
  assert.equal(save.mock.callCount(), 0);
});

test('unknown status excludes a copy from review without contacting the issuer', async t => {
  const { start, wallet, engine, matcher } = await fixture(t);
  matcher.statusChecks = () => [{ id: 'chosen', list: { uri: 'https://issuer.example/list', idx: 1 } }];
  matcher.resolveStatus = t.mock.fn(async () => []);
  wallet.present.mock.mockImplementation(async () => {
    const snapshot = await engine.host.wallet({ flow_id });
    assert.deepEqual(snapshot.credentials.map(c => c.id), ['other']);
    return cancelled;
  });
  await start();
  assert.equal(matcher.resolveStatus.mock.callCount(), 0);
});

test('expiry during authentication refreshes only the approved copy', async t => {
  let now = 100;
  t.mock.method(Date, 'now', () => now * 1000);
  const { start, wallet, engine, matcher, session } = await fixture(t, {
    authenticate: async () => { now += 10; return { completed_at: now, factors: [] }; },
  });
  const calls = [];
  matcher.statusChecks = () => ['chosen', 'other'].map((id, idx) => ({
    id, list: { uri: 'https://issuer.example/list', idx },
  }));
  matcher.resolveStatus = async issuers => {
    const ids = Object.keys(issuers);
    calls.push(ids);
    return ids.map(id => ({ id, issuedAt: now, expiresAt: now + 10, status: 'valid' }));
  };
  await session.refreshStatus();
  wallet.present.mock.mockImplementation(async () => {
    await review(engine.host);
    assert.deepEqual(calls, [['chosen', 'other']]);
    await engine.host.authentication(auth);
    return posted;
  });
  await start();
  assert.deepEqual(calls, [['chosen', 'other'], ['chosen']]);
});

test('history failure after submission keeps the approved redirect and cannot retry', async t => {
  const { start, wallet, engine, save } = await fixture(t);
  const delivery = { channel: 'redirect', uri: 'https://verifier.example/done', response_code: null };
  save.mock.mockImplementation(async () => { throw new Error('storage unavailable'); });
  wallet.present.mock.mockImplementation(async () => {
    await approve(engine.host);
    return { ...posted, delivery };
  });
  assert.deepEqual(await start(), { ...posted, delivery, historyWarning: true });
  assert.equal(save.mock.callCount(), 1);
  assert.equal(wallet.present.mock.callCount(), 1);
});

test('a replaced copy after delivery keeps the success and skips the history entry', async t => {
  const { start, wallet, engine, entries, save } = await fixture(t);
  wallet.present.mock.mockImplementation(async () => {
    await approve(engine.host);
    entries[0].record.data = 'replacement';
    return posted;
  });
  assert.deepEqual(await start(), { ...posted, historyWarning: true });
  assert.equal(save.mock.callCount(), 0);
});

test('DC API handoff happens before history and an unreturned response is never logged', async t => {
  const { session, wallet, engine, handlers, save } = await fixture(t);
  const response = { data: 'platform response' };
  wallet.present.mock.mockImplementation(async () => {
    await approve(engine.host);
    return { ...posted, delivery: { channel: 'dc_api', response } };
  });
  const deliver = t.mock.fn(async () => { throw new Error('no recipient'); });
  await assert.rejects(session.present(dcApi, { ...handlers, deliver }), { code: 'delivery_failed' });
  assert.equal(deliver.mock.callCount(), 1);
  assert.deepEqual(deliver.mock.calls[0].arguments, [response]);
  assert.equal(save.mock.callCount(), 0);
});

test('a cold presentation waits for the unlock refresh without triggering another lookup', async t => {
  const { start, wallet, engine, matcher, session } = await fixture(t);
  const pending = Promise.withResolvers();
  matcher.statusChecks = () => [{ id: 'chosen', list: { uri: 'https://issuer.example/list', idx: 1 } }];
  matcher.resolveStatus = t.mock.fn(() => pending.promise);
  const refresh = session.refreshStatus();
  wallet.present.mock.mockImplementation(async () => {
    const snapshot = await engine.host.wallet({ flow_id });
    assert.deepEqual(snapshot.credentials.map(c => c.id), ['chosen', 'other']);
    return cancelled;
  });
  const result = start();
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(wallet.present.mock.callCount(), 0);
  const now = Math.floor(Date.now() / 1000);
  pending.resolve([{ id: 'chosen', status: 'valid', issuedAt: now, expiresAt: now + 30 }]);
  await refresh;
  await result;
  assert.equal(wallet.present.mock.callCount(), 1);
  assert.equal(matcher.resolveStatus.mock.callCount(), 1);
});
