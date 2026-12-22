// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
// Run with node --test crates/engine-adapter-wasm/tests/issuance.test.mjs after make npm-pkg.
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign, verify } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import init, { WasmEngine } from '../../../target/npm-pkg/engine_adapter_wasm.js';
import { openWallet } from '../../../target/npm-pkg/session.js';
import { createIssuance } from '../../../target/npm-pkg/issuance.js';

await init({ module_or_path: readFileSync('target/npm-pkg/engine_adapter_wasm_bg.wasm') });

const issuer = 'https://issuer.example';
const server = 'https://as.example';
const redirectUri = 'https://wallet.example/cb';
const encode = data => Buffer.from(JSON.stringify(data)).toString('base64url');
const generate = () => generateKeyPairSync('ec', { namedCurve: 'P-256' });
const signature = (key, bytes) => sign('sha256', bytes, { key, dsaEncoding: 'ieee-p1363' });
const signing = generate();

function offer(ids, authorization = false) {
  const grants = authorization ? { authorization_code: {} } : {
    'urn:ietf:params:oauth:grant-type:pre-authorized_code': {
      'pre-authorized_code': 'private-offer', tx_code: { length: 6 },
    },
  };
  const body = { credential_issuer: issuer, credential_configuration_ids: ids, grants };
  const uri = 'openid-credential-offer:?credential_offer=' + encodeURIComponent(JSON.stringify(body));
  return authorization ? { uri, authorization: { redirectUri, clientId: 'wallet' } } : uri;
}

function fixture() {
  const keys = new Map(), saved = [], events = [], stash = new Map();
  const protectedStore = {
    get: async key => stash.get(key) ?? null,
    put: async (key, value) => { stash.set(key, value); },
    del: async key => { stash.delete(key); },
  };
  const config = id => ({
    scope: id, vct: 'urn:test:' + id, format: 'dc+sd-jwt',
    proof_types_supported: { jwt: { proof_signing_alg_values_supported: ['ES256'] } },
  });
  const reply = data => ({ status: 200, headers: ['Content-Type', 'application/json'], body: [...Buffer.from(JSON.stringify(data))] });
  const network = {
    pdp: { evaluate: async () => ({ trusted: true }) },
    fetch: async ({ url, body }) => {
      switch (url) {
        case issuer + '/.well-known/openid-credential-issuer':
          return reply({
            credential_issuer: issuer, authorization_servers: [server],
            credential_endpoint: issuer + '/credential',
            credential_configurations_supported: { ID: config('ID'), Degree: config('Degree') },
          });
        case server + '/.well-known/oauth-authorization-server':
          return reply({ issuer: server, token_endpoint: server + '/token', authorization_endpoint: server + '/authorize' });
        case server + '/token':
          events.push('token');
          return reply({ access_token: 'access', token_type: 'Bearer', c_nonce: 'nonce', refresh_token: 'private-grant' });
        case issuer + '/.well-known/jwt-vc-issuer':
          return reply({ issuer, jwks: { keys: [signing.publicKey.export({ format: 'jwk' })] } });
        case issuer + '/credential': {
          if (fixtureState.retry) {
            fixtureState.retry = false;
            return { ...reply({ error: 'invalid_nonce', c_nonce: 'new-nonce' }), status: 400 };
          }
          const request = JSON.parse(Buffer.from(body));
          const id = request.credential_configuration_id;
          const [header, payload, sig] = request.proofs.jwt[0].split('.');
          const { jwk } = JSON.parse(Buffer.from(header, 'base64url'));
          assert(verify('sha256', Buffer.from(header + '.' + payload), {
            key: jwk, format: 'jwk', dsaEncoding: 'ieee-p1363',
          }, Buffer.from(sig, 'base64url')));
          const cnf = { jwk: fixtureState.wrongHolder === id ? signing.publicKey.export({ format: 'jwk' }) : jwk };
          const claims = { iss: issuer, vct: config(id).vct, iat: Math.floor(Date.now() / 1000), cnf };
          const input = encode({ alg: 'ES256', typ: 'dc+sd-jwt' }) + '.' + encode(claims);
          const credential = input + '.' + signature(signing.privateKey, Buffer.from(input)).toString('base64url') + '~';
          return reply({ credentials: [{ credential }] });
        }
        default: assert.fail('Unexpected network request');
      }
    },
  };
  const issuance = {
    async createKey(check) {
      check();
      const keyId = 'key-' + keys.size;
      const { publicKey, privateKey } = generate();
      keys.set(keyId, privateKey);
      return { keyId, publicKey: publicKey.export({ format: 'jwk' }) };
    },
    async signProof(keyId, bytes, check) {
      check();
      events.push('proof');
      return signature(keys.get(keyId), bytes);
    },
    async save(receipt, check) {
      check();
      saved.push(receipt);
    },
  };
  const handlers = {
    async select({ issuer: subject, configurations }) {
      assert.equal(subject, issuer);
      assert(!JSON.stringify(configurations).includes('private-offer'));
      return configurations.map(c => c.id);
    },
    async txCode(prompt) {
      assert.equal(prompt.length, 6);
      return '123456';
    },
    async authorize(url) {
      const state = new URL(url).searchParams.get('state');
      assert(state);
      fixtureState.callback = redirectUri + '?code=private-code&state=' + state;
    },
  };
  function open(account = 'account') {
    const kv = fixtureState.inMemory ? undefined : protectedStore;
    function check() { if (fixtureState.locked) throw new Error('locked'); }
    if (!fixtureState.challenge) {
      const session = openWallet({ account, network: () => network, issuance, kv, check });
      return {
        issue: offer => session.issue(offer, handlers),
        resume: () => session.resume(fixtureState.callback),
        close: () => session.dispose(),
      };
    }

    // Only the adversarial signer test needs access to the raw callback.
    const task = createIssuance({
      account, network, kv, signal: new AbortController().signal, issuance, handlers, check,
    });
    const sign = task.host.sign;
    task.host.sign = async ask => {
      await assert.rejects(sign({ ...ask, purpose: 'client_assertion' }));
      await assert.rejects(sign({ ...ask, credential_configuration_id: 'other' }));
      await assert.rejects(sign({ ...ask, flow_id: 'other' }));
      await assert.rejects(sign({ ...ask, to_sign: [1, 2, 3] }));
      const answer = await sign(ask);
      await assert.rejects(sign(ask));
      return answer;
    };
    const engine = new WasmEngine({ network, kv, host: task.host });
    const wallet = engine.wallet(account);
    return {
      issue: offer => task.issue(wallet, offer),
      resume: () => task.resume(wallet, fixtureState.callback),
      close() { wallet.free(); engine.free(); },
    };
  }
  const fixtureState = { open, saved, events, handlers, stash, issuance };
  return fixtureState;
}

test('All approved copies and renewal share one protected commit. Only a summary leaves issuance', async () => {
  const f = fixture();
  const session = f.open();
  const result = await session.issue(offer(['ID', 'Degree']));
  assert.equal(result.status, 'issued');
  assert.equal(f.saved.length, 1);
  const [receipt] = f.saved;
  assert.equal(receipt.renewal.refresh_token, 'private-grant');
  assert(JSON.parse(receipt.renewal.dpop_jwk).d);
  assert.deepEqual(receipt.batches.map(b => b.credentials[0].key_id), ['key-0', 'key-1']);
  const summary = JSON.stringify(result);
  assert(!summary.includes('private-grant') && !summary.includes(receipt.batches[0].credentials[0].data));
  await session.close();
});

test('A later holder mismatch prevents storage of the whole grant', async () => {
  const f = fixture();
  f.wrongHolder = 'Degree';
  const session = f.open();
  await assert.rejects(session.issue(offer(['ID', 'Degree'])));
  assert.deepEqual(f.events, ['token', 'proof', 'proof']);
  assert.deepEqual(f.saved, []);
  await session.close();
});

test('Declining never consumes a code or generates a proof', async () => {
  const f = fixture();
  f.handlers.select = async () => null;
  const session = f.open();
  assert.equal((await session.issue(offer(['ID']))).status, 'cancelled');
  assert.deepEqual(f.events, []);
  await session.close();
});

test('Locking while the keystore creates a key stops signing and storage', async () => {
  const f = fixture();
  const create = f.issuance.createKey;
  f.issuance.createKey = async check => {
    const key = await create(check);
    f.locked = true;
    return key;
  };
  const session = f.open();
  await assert.rejects(session.issue(offer(['ID'])));
  assert.equal(f.locked, true);
  assert.deepEqual(f.events, ['token']);
  assert.deepEqual(f.saved, []);
  await session.close();
});

test('A holder key signs exactly one approved proof for the matching flow and configuration', async () => {
  const f = fixture();
  f.challenge = true;
  const session = f.open();
  assert.equal((await session.issue(offer(['ID']))).status, 'issued');
  assert.deepEqual(f.events, ['token', 'proof']);
  await session.close();
});

test('A nonce retry binds storage to the successful proof', async () => {
  const f = fixture();
  f.retry = true;
  const session = f.open();
  assert.equal((await session.issue(offer(['ID']))).status, 'issued');
  assert.equal(f.saved[0].batches[0].credentials[0].key_id, 'key-1');
  await session.close();
});

test('A popup can return a complete callback URI without persistent storage', async () => {
  const f = fixture();
  f.inMemory = true;
  const record = f.handlers.authorize;
  f.handlers.authorize = async url => {
    await record(url);
    return f.callback;
  };
  const session = f.open();
  assert.equal((await session.issue(offer(['Degree'], true))).status, 'issued');
  assert.equal(f.saved.length, 1);
  await session.close();
});

test('A protected redirect resumes once with the approved account and configurations after reload', async () => {
  const f = fixture();
  const first = f.open();
  assert.equal((await first.issue(offer(['Degree'], true))).status, 'authorization_required');
  await first.close();
  const other = f.open('other');
  await assert.rejects(other.resume());
  assert.deepEqual(f.events, []);
  await other.close();
  const resumed = f.open();
  assert.equal((await resumed.resume()).status, 'issued');
  assert.equal(f.saved[0].batches[0].credential_configuration_id, 'Degree');
  await assert.rejects(resumed.resume());
  assert.equal(f.saved.length, 1);
  assert.equal(f.stash.size, 0);
  await resumed.close();
});

test('a malformed popup reply releases the grant and the account for a new offer', async () => {
  const f = fixture();
  f.handlers.authorize = async () => redirectUri + '?code=broken';
  const session = f.open();
  try {
    await assert.rejects(session.issue(offer(['Degree'], true)), { code: 'invalid_redirect' });
    assert.equal(f.stash.size, 0);
    assert.equal((await session.issue(offer(['ID']))).status, 'issued');
  } finally {
    await session.close();
  }
});

test('locking the wallet dismisses an unanswered authorization prompt', { timeout: 5000 }, async () => {
  const f = fixture();
  const shown = Promise.withResolvers();
  f.handlers.authorize = () => {
    shown.resolve();
    return new Promise(() => {});
  };
  const session = f.open();
  const result = assert.rejects(session.issue(offer(['Degree'], true)), { code: 'wallet_locked' });
  await shown.promise;
  await session.close();
  await result;
  assert.equal(f.stash.size, 0);
});
