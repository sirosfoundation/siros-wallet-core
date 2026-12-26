// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
// A framework-free session example. Use only disposable keys and test data here.
// Run from the repository root after make npm-pkg and make sdk-fixture.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import init from '../../../target/npm-pkg/engine_adapter_wasm.js';
import { sirosInventory, sirosTransactionMetadata } from '../../../target/npm-pkg/siros.js';
import { pickerConfirmation } from '../../../target/npm-pkg/review.js';
import { beginReview, openWallet, consumePresentationSignature } from '../../../target/npm-pkg/session.js';

const read = file => readFileSync('target/sdk-fixture/' + file);
const data = read('personal-id.sd-jwt').toString();
const query = JSON.parse(read('query.json'));
const endpoint = 'https://verifier.example/response';
const client = 'redirect_uri:' + endpoint;
const account = 'alice';

test('SIROS v4 keeps TS12 declarations separate without letting partial metadata introduce a type or ancestor', () => {
  const category = 'urn:eu:europa:ec:eudi:sua:sca';
  const metadata = sirosTransactionMetadata({
    type_metadata: { category, vct: 'other', extends: 'base' },
    response: { transaction_data_types: {}, get auxiliary_data() { throw new Error('unexpected read'); } },
  });
  assert.throws(() => sirosTransactionMetadata({ response: { transaction_data_types: { auxiliary_data: null } } }));
  const source = { account, read: () => ({ credentials: [{ credentialId: 1, metadata }], presentations: [] }) };
  const record = options => sirosInventory({ ...source, ...options }).inventory.read().entries[0].record;
  assert.deepEqual(JSON.parse(record().type_metadata), { category });
  assert.deepEqual(JSON.parse(record().response), { transaction_data_types: {} });
  assert.equal(record({ metadata: () => ({ type_metadata: '{}' }) }).type_metadata, '{}');
});

test('discovery uses actual paths with configuration labels and rematches every shown row', async () => {
  await init({ module_or_path: readFileSync('target/npm-pkg/engine_adapter_wasm_bg.wasm') });
  const metadata = sirosTransactionMetadata({ configuration: {
    display: [{ name: 'Identity', locale: 'en' }],
    claims: ['given_name', 'absent'].map(key => ({ path: [key], display: [{ name: 'Given name', locale: 'en' }] })),
  } });
  const session = openWallet({ account, check() {}, network() { return {}; },
    ...sirosInventory({ account, read: () => ({
      credentials: [{ credentialId: 1, format: 'dc+sd-jwt', data, kid: 'key', metadata }],
      keys: [{ kid: 'key', algorithm: 'ES256' }], presentations: [],
    }) }),
  });
  const card = session.picker().get('1');
  await session.dispose();
  const path = '["given_name"]';
  assert.deepEqual(card.claimLabels[path], { en: 'Given name' });
  assert.deepEqual(card.claimLabels['["birthdate"]'], {});
  assert.equal(card.claimLabels['["absent"]'], undefined);
  const items = [{ id: ['given_name'], label: 'Given name', value: 'Personal value' }];
  const option = { credential_id: '1', card: { title: 'Identity' }, items };
  const screen = { verifier: { type: 'origin', id: 'https://verifier.example' },
    ui_labels: { transaction_title: 'Share', affirmative_action_label: 'Yes', denial_action_label: 'No' },
    plans: [{ slots: [{ required: true, selected: [0], options: [option] }] }] };
  const request = { verifiedOrigin: screen.verifier.id, selection: [{ credentialId: '1' }] };
  const shown = [[[path, 'Given name']]];
  assert.deepEqual(pickerConfirmation(screen, request, shown).choice.slots, [[0]]);
  items.push({ id: ['birthdate'], label: 'Birth date' });
  assert.equal(pickerConfirmation(screen, request, shown), undefined);
  option.format = 'zkp_req';
  option.items = [{ id: ['_req', 0], label: 'Age', value: 'Between \u206813\u2069 and \u206817\u2069 years old' }];
  const proof = [[['["_req",0]', 'Age']]];
  assert.equal(pickerConfirmation(screen, request, proof).details.summary, 'Between 13 and 17 years old');
  option.items[0].value = 'Age \u206818+';
  assert.equal(pickerConfirmation(screen, request, proof), undefined);
});

function personalId() {
  return sirosInventory({
    account,
    read: () => ({
      credentials: [{ credentialId: 1, format: 'dc+sd-jwt', data, kid: 'key' }],
      keys: [{ kid: 'key', algorithm: 'ES256', version: '1' }], presentations: [],
    }),
  }).inventory;
}

test('local and remote presentation use the same wallet, approval screen and key', async () => {
  await init({ module_or_path: readFileSync('target/npm-pkg/engine_adapter_wasm_bg.wasm') });
  const key = await crypto.subtle.importKey('pkcs8', read('test-signer.pk8'),
    { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
  const inventory = personalId();
  const reviewed = [], sent = [], saved = [];
  const handlers = {
    async review(screen) {
      // A real wallet renders the disclosures and waits for explicit user consent.
      reviewed.push(screen.verifier.id);
      const [slot] = screen.plans[0].slots;
      assert.equal(slot.options[0].credential_id, '1');
      const review = beginReview(screen);
      return review.choice ?? review.select(0, 0).choice;
    },
    async heldError() { return { act: 'dismiss' }; },
  };
  let mode = 'local';
  const session = openWallet({
    account, inventory, check() {}, mode: () => mode,
    network: () => ({
      pdp: { evaluate: async () => ({ trusted: true }) },
      async fetch(request) {
        assert.equal(request.purpose, 'DirectPost');
        assert.equal(request.url, endpoint);
        sent.push('local');
        return { status: 200, headers: ['Content-Type', 'application/json'], body: [123, 125] };
      },
    }),
    createRemote: async () => peer(sent),
    authenticate: async () => ({
      completed_at: Math.floor(Date.now() / 1000), factors: [{ category: 'possession', holder: 'software' }],
    }),
    async sign(request) {
      assert.equal(request.kid, 'key');
      const bytes = consumePresentationSignature(request);
      return new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key, bytes));
    },
    async save(audience, options) { saved.push([audience, options[0].credential_id]); },
  });
  try {
    for (mode of ['local', 'remote']) {
      const params = new URLSearchParams({
        client_id: client, response_type: 'vp_token', response_mode: 'direct_post',
        nonce: mode + '-nonce', dcql_query: JSON.stringify(query),
      });
      const result = await session.present('openid4vp://?' + params, handlers);
      assert.equal(result.status, 'presented', JSON.stringify(result));
    }
    assert.deepEqual(reviewed, [client, client]);
    assert.deepEqual(sent, ['local', 'remote']);
    assert.deepEqual(saved, [[client, '1'], [client, '1']]);
  } finally {
    await session.dispose();
  }
});

test('a remote decline only returns to the reviewed verifier origin, without signing or saving', async () => {
  await init({ module_or_path: readFileSync('target/npm-pkg/engine_adapter_wasm_bg.wasm') });
  const inventory = personalId();
  const uri = 'https://verifier.example/finish#response_code=abc';
  const invalid = [
    undefined, '/relative', 'https://other.example/', 'http://verifier.example/',
    'https://verifier.example:8443/', 'https://verifier.example/finish#response_code=%FF',
  ];
  for (const redirect of [uri, ...invalid]) {
    let declines = 0;
    const session = openWallet({
      account, inventory, check() {}, mode: 'remote',
      network: () => ({ pdp: { evaluate: async () => ({ trusted: true }) }, fetch: assert.fail }),
      createRemote: async () => ({
        ...peer([]), select: assert.fail, submit: assert.fail,
        async decline() { ++declines; return redirect; },
      }),
      authenticate: assert.fail, sign: assert.fail, save: assert.fail,
    });
    try {
      const params = new URLSearchParams({
        client_id: client, response_type: 'vp_token', response_mode: 'direct_post',
        nonce: 'remote-nonce', dcql_query: JSON.stringify(query),
      });
      const result = await session.present('openid4vp://?' + params, { review: async () => null });
      assert.equal(declines, 1);
      assert.deepEqual(result, { status: 'cancelled', delivery: redirect === uri
        ? { channel: 'redirect', uri, response_code: 'abc' } : { channel: 'unavailable' } });
    } finally {
      await session.dispose();
    }
  }
});

// In-process SIROS presentation v1 peer for the by-value request above (design §10.4).
// In an application use createWmpPresentation from /wmp.js.
function peer(sent) {
  const parent = 'example';
  const common = {
    parent_flow_id: parent, verifier_trust: 'permit', nonce: 'remote-nonce',
    audience: client, response_mode: 'direct_post',
    verified_request: {
      client_id: client, client_id_scheme: 'redirect_uri', response_mode: 'direct_post',
      response_uri: endpoint, signed: false, signature_verification: 'none',
    },
  };
  const prompt = params => ({
    sessionId: 'test', flowId: parent,
    trust: { verifier_trust: 'permit', verifier: client }, params: { ...common, ...params },
  });
  return {
    failed: new AbortController().signal,
    async start() { return prompt({ dcql_query: query, 'org.siros.wallet.presentation': {} }); },
    async matched() {},
    async select({ selections }) {
      assert.deepEqual(selections, [{ query_id: 'identity' }]);
      return prompt({ action: 'sign_presentation' });
    },
    async submit({ vp_token }) {
      assert.equal(vp_token.identity.length, 1);
      sent.push('remote');
      return {};
    },
    async cancel() {},
    unmatched: assert.fail,
    decline: assert.fail,
  };
}
