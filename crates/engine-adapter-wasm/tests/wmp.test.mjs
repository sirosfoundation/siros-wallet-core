// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
import assert from 'node:assert/strict';
import test from 'node:test';
import { createWmpPresentation } from '../npm/sdk/wmp.js';

const wmp = { version: '0.1', session_id: 'session' };
const link = 'openid4vp://?request_uri=single-use';

// WMP OpenID4x §§3.2–3.3, 7. A single stream carries both match and signing prompts.
function setup(t, mode, expectedLink = link) {
  const calls = [];
  let stream;
  let next = 0;
  let parent;
  let account = 'alice';
  const stop = new AbortController();
  const events = new ReadableStream({ start(controller) { stream = controller; } });
  t.after(() => { stop.abort(); stream.close(); });

  function notify(method, params) {
    const event = { jsonrpc: '2.0', method, params: { wmp, flow_id: parent, ...params } };
    stream.enqueue(new TextEncoder().encode('id: ' + ++next + '\ndata: ' + JSON.stringify(event) + '\n\n'));
  }

  function prompt(type) {
    notify('wmp.flow.start', {
      wmp: mode === 'other session' ? { ...wmp, session_id: 'other' } : wmp,
      flow_id: type + '-child', flow_type: type,
      params: { parent_flow_id: mode === 'other flow' ? 'other' : parent, verifier_trust: 'permit' },
    });
  }

  t.mock.method(globalThis, 'fetch', async (url, init) => {
    assert.equal(init.redirect, 'error');
    assert.equal(init.credentials, 'omit');
    assert.equal(init.headers.Authorization, 'Bearer fixture');
    assert.equal(init.headers['X-Tenant-ID'], 'acme');
    if (init.method === 'GET') {
      assert.equal(url, 'https://wallet.example/api/wmp/events?session_id=session');
      return new Response(events, { headers: { 'Content-Type': 'text/event-stream' } });
    }
    const { jsonrpc, method, params, id } = JSON.parse(init.body);
    calls.push({ method, params });
    assert.equal(url, 'https://wallet.example/api/wmp');
    const ack = fields => Response.json({ jsonrpc, id, result: { wmp, ...fields } });
    if (method === 'wmp.session.create') {
      assert.ok(!init.body.includes(link));
      if (mode === 'absent') return new Response(null, { status: 404 });
      const capabilities = params.capabilities_offered;
      const extension = 'org.siros.wallet.presentation';
      assert.deepEqual(capabilities[extension], { versions: [1] });
      assert.deepEqual(capabilities.transaction_data, { versions: [1], hash_algs: ['sha-256'] });
      if (mode === 'unsupported') delete capabilities[extension];
      return ack({ capabilities });
    }
    assert.equal(init.headers['Wmp-Session-Id'], wmp.session_id);
    assert.deepEqual(params.wmp, wmp);
    if (method === 'wmp.flow.start') {
      assert.equal(params.params.request_uri, expectedLink);
      if (mode === 'ambiguous') return new Response(null, { status: 404 });
      parent = params.flow_id;
      const payload = mode === 'no permit' ? { trusted: true } : { verifier_trust: 'permit' };
      notify('wmp.flow.progress', { step: 'trust_evaluated', payload });
      prompt('match');
      return ack({ flow_id: parent, flow_type: 'oid4vp' });
    }
    if (method === 'wmp.flow.action') {
      assert.equal(params.action, 'select_credentials');
      if (params.params.consent) prompt('sign');
      else notify('wmp.flow.error', { code: -31006, data: { redirect_uri: 'https://verifier.example/denied' } });
      return ack({ flow_id: parent, action: 'select_credentials', status: 'in_progress' });
    }
    if (method === 'wmp.flow.complete') {
      if (params.flow_id === 'match-child') {
        assert.deepEqual(params.result, { satisfiable: true });
        notify('wmp.flow.progress', { step: 'awaiting_consent', payload: { verifier_trust: 'permit' } });
      } else {
        assert.equal(params.flow_id, 'sign-child');
        notify('wmp.flow.complete', { result: { response_code: 'done' } });
      }
    }
    return new Response(null, { status: 204 });
  });
  const create = () => createWmpPresentation({
    url: 'https://wallet.example/api', tenant: 'acme', signal: stop.signal,
    authorize: async () => ({ authorization: 'Bearer fixture', principal: account }),
  });
  return { calls, create, stop, switchAccount() { account = 'bob'; } };
}

test('discloses a one-use link only after capability negotiation', async t => {
  for (const mode of ['absent', 'unsupported']) {
    await t.test(mode, async t => {
      const { create, calls } = setup(t, mode);
      assert.equal(await create(), undefined);
      assert.deepEqual(calls.map(c => c.method), mode === 'absent'
        ? ['wmp.session.create'] : ['wmp.session.create', 'wmp.session.close']);
    });
  }
});

test('binds match, consent, signing and delivery to the same parent', async t => {
  const { calls, create } = setup(t);
  const channel = await create();
  const match = await channel.start(link);
  assert.equal(match.sessionId, wmp.session_id);
  await channel.matched();
  const decision = { consent: true, selections: [{ query_id: 'age' }] };
  const sign = await channel.select(decision);
  assert.equal(sign.flowId, match.flowId);
  assert.deepEqual(calls.find(c => c.method === 'wmp.flow.action').params.params, decision);
  const response = { response_jwe: 'sealed' };
  assert.deepEqual(await channel.submit(response), { response_code: 'done' });
  assert.equal(channel.failed.aborted, false);
  await assert.rejects(channel.submit(response));
  await channel.cancel();
  assert.deepEqual(calls.filter(c => c.params.flow_id === 'sign-child').map(c => c.params.result), [response]);
  assert.equal(calls.at(-1).method, 'wmp.session.close');
});

test('WMP forwards only the original authorization query from a wallet callback', async t => {
  const query = '?client_id=client&request_uri=https%3A%2F%2Fverifier.example%2Fonce%3Fa%3D%252B&x=a+b&x=b';
  const { create } = setup(t, undefined, 'openid4vp://' + query);
  const channel = await create();
  await channel.start('https://wallet.example/id/tenant/cb' + query + '#local');
  await channel.cancel();
});

test('a decline releases no signature and closes exactly once', async t => {
  const { calls, create } = setup(t);
  const channel = await create();
  await channel.start(link);
  await channel.matched();
  assert.equal(await channel.decline(), 'https://verifier.example/denied');
  await channel.cancel();
  assert.deepEqual(calls.filter(c => c.method === 'wmp.flow.action').map(c => c.params.params), [{ consent: false }]);
  assert.deepEqual(calls.slice(-2).map(c => c.method), ['wmp.flow.action', 'wmp.session.close']);
});

for (const mode of ['no permit', 'other session', 'other flow', 'ambiguous']) {
  test('stops without replay on ' + mode, async t => {
    const { calls, create } = setup(t, mode);
    const channel = await create();
    channel.failed.addEventListener('abort', () => void channel.cancel());
    await assert.rejects(channel.start(link));
    assert.equal(channel.failed.aborted, true);
    await assert.rejects(channel.start(link));
    await channel.cancel();
    assert.deepEqual(calls.map(c => c.method), [
      'wmp.session.create', 'wmp.flow.start', 'wmp.flow.cancel', 'wmp.session.close',
    ]);
  });
}

for (const mode of ['abort', 'switch']) {
  test('invalidates an outstanding prompt on ' + mode, async t => {
    const { calls, create, stop, switchAccount } = setup(t);
    const channel = await create();
    await channel.start(link);
    if (mode === 'abort') stop.abort();
    else switchAccount();
    await assert.rejects(channel.matched());
    await channel.cancel();
    assert.equal(channel.failed.aborted, true);
    assert.ok(!calls.some(c => c.method === 'wmp.flow.complete'));
  });
}

test('cancellation during token refresh ends negotiation before any request', async t => {
  const calls = t.mock.method(globalThis, 'fetch', () => assert.fail('unexpected request'));
  const stop = new AbortController();
  const channel = createWmpPresentation({
    url: 'https://wallet.example', tenant: 'acme', signal: stop.signal,
    authorize: () => new Promise(() => {}),
  });
  stop.abort();
  await assert.rejects(channel, { name: 'AbortError' });
  assert.equal(calls.mock.callCount(), 0);
});
