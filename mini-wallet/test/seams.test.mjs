// The library's engine and backend seams — the review's coverage asks:
// the notification-completion path (the double-store regression, finding
// 1), the backend's 304 answers (finding 4), the tagged-binary wire, the
// authzen decision mapping (the non-boolean decisions), and the offer
// resolution through the page's fetch port.

import test from "node:test";
import assert from "node:assert/strict";

import {
  MiniWallet,
  MemoryWalletStorage,
  AlwaysTrustedPlugin,
  AuthzenTrustPlugin,
  GoWalletBackendTarget,
  NullCipher,
  extractClaims,
  sscOf,
} from "../dist/index.js";
import { reviveTaggedBinary, stringifyWithTaggedBinary } from "../dist/adopt.js";

const fakeEngineWallet = (options) =>
  new MiniWallet({
    storage: new MemoryWalletStorage(),
    pdp: new AlwaysTrustedPlugin(),
    ui: { consent: async () => ({ consented: true }) },
    engine: { init: async () => {}, WasmEngine: options.WasmEngine },
    onEvent: options.onEvent,
    fetch: options.fetch,
  });

// ── The notification completion (finding 1's regression pin) ───────────

test("a flow completing through the notification sink stores each credential exactly once", async () => {
  const events = [];
  let flowId = null;
  let sink = null;
  class FakeEngine {
    constructor(config) {
      sink = (text) => config.onNotification(text);
    }
    async request(method, params) {
      if (method === "wmp.session.create") return { wmp: { session_id: "ses-test" } };
      if (method === "wmp.flow.start") {
        flowId = params.flow_id;
        // The bare started envelope — the completion joins via the sink.
        return { flow_id: params.flow_id, flow_type: "oid4vci", wmp: {} };
      }
      throw new Error(`unexpected engine call: ${method}`);
    }
  }
  const wallet = fakeEngineWallet({
    WasmEngine: FakeEngine,
    onEvent: (e) => events.push(e),
  });
  const pending = wallet.receiveCredential({
    credential_issuer: "https://issuer.example",
    credential_configuration_ids: ["nym_auth"],
    grants: {},
  });
  // The flow is in flight (the start answered the bare envelope); the
  // completion arrives as a notification frame.
  await new Promise((resolve) => setImmediate(resolve));
  sink(JSON.stringify({
    method: "wmp.flow.complete",
    params: {
      flow_id: flowId,
      result: {
        credentials: [{
          format: "mso_mdoc",
          credential_configuration_id: "nym_auth",
          credential: "AAECAw",
          credential_metadata: { auxiliary_data: [] },
        }],
      },
    },
  }));
  const result = await pending;
  assert.ok(result, "the flow resolves with the completion's result");
  const list = await wallet.credentials();
  assert.equal(list.length, 1, "exactly ONE stored credential (the regression stored two)");
  const received = events.filter((e) => e.type === "credential-received");
  assert.equal(received.length, 1, "exactly ONE credential-received event");
});

test("a late wmp.flow.error for a settled flow never reaches the page", async () => {
  const events = [];
  let flowId = null;
  let sink = null;
  class FakeEngine {
    constructor(config) {
      sink = (text) => config.onNotification(text);
    }
    async request(method, params) {
      if (method === "wmp.session.create") return { wmp: { session_id: "ses-test" } };
      if (method === "wmp.flow.start") {
        flowId = params.flow_id;
        return {
          flow_id: params.flow_id,
          flow_type: "oid4vci",
          credentials: [{ format: "mso_mdoc", credential: "AA", credential_configuration_id: "c" }],
        };
      }
      throw new Error(`unexpected engine call: ${method}`);
    }
  }
  const wallet = fakeEngineWallet({
    WasmEngine: FakeEngine,
    onEvent: (e) => events.push(e),
  });
  const result = await wallet.receiveCredential({
    credential_issuer: "https://issuer.example",
    credential_configuration_ids: ["nym_auth"],
    grants: {},
  });
  assert.ok(result.credentials, "the sync completion settles");
  // The stale frame for the long-settled flow: neither a rejection nor a
  // page event — nothing changes.
  sink(JSON.stringify({ method: "wmp.flow.error", params: { flow_id: flowId, error: { code: -31006, message: "stale" } } }));
  assert.equal(events.filter((e) => e.type === "flow-error").length, 0, "a settled flow's late error is not the page's news");
  assert.equal((await wallet.credentials()).length, 1);
});

// ── The backend's 304 answers (finding 4's regression pin) ─────────────

test("a 304 private-data answer returns the cached records — the next put keeps every key", async () => {
  const cipher = new NullCipher();
  const firstBlob = Array.from(await cipher.wrap({ a: "1", b: "2" }));
  let posted = null;
  const realFetch = globalThis.fetch;
  globalThis.fetch = async (url, init = {}) => {
    const u = String(url);
    const method = init.method ?? "GET";
    if (u.endsWith("/user/session/private-data") && method === "GET") {
      const headers = init.headers ?? {};
      if (headers["If-None-Match"] === "e1") return new Response(null, { status: 304 });
      return new Response(JSON.stringify({ privateData: { data: firstBlob } }), {
        status: 200,
        headers: { "Content-Type": "application/json", ETag: "e1" },
      });
    }
    if (u.endsWith("/user/session/private-data") && method === "POST") {
      posted = JSON.parse(String(init.body));
      return new Response("{}", { status: 200, headers: { ETag: "e2" } });
    }
    throw new Error(`unexpected fetch: ${method} ${u}`);
  };
  try {
    const target = new GoWalletBackendTarget("https://backend.example");
    const storage = target.storage(cipher);
    assert.equal(await storage.get("a"), "1", "the first read primes the cache and the etag");
    await storage.put("c", "3", ); // the read 304s: the cache must answer
    const unwrapped = await cipher.unwrap(new Uint8Array(posted.privateData.data));
    assert.deepEqual(Object.keys(unwrapped).sort(), ["a", "b", "c"],
      "the rewrite carries EVERY record (the regression kept only the new key)");
  } finally {
    globalThis.fetch = realFetch;
  }
});

test("a 404 private-data answer is EMPTY — a wiped backend is not resurrected from the cache", async () => {
  const cipher = new NullCipher();
  let posted = null;
  const realFetch = globalThis.fetch;
  globalThis.fetch = async (url, init = {}) => {
    const u = String(url);
    const method = init.method ?? "GET";
    if (u.endsWith("/user/session/private-data") && method === "GET") {
      return new Response("not found", { status: 404 });
    }
    if (u.endsWith("/user/session/private-data") && method === "POST") {
      posted = JSON.parse(String(init.body));
      return new Response("{}", { status: 200, headers: { ETag: "e-new" } });
    }
    throw new Error(`unexpected fetch: ${method} ${u}`);
  };
  try {
    const target = new GoWalletBackendTarget("https://backend.example");
    const storage = target.storage(cipher);
    await storage.put("only-key", "x");
    const unwrapped = await cipher.unwrap(new Uint8Array(posted.privateData.data));
    assert.deepEqual(Object.keys(unwrapped), ["only-key"],
      "the post-wipe rewrite carries exactly what the (empty) server state plus the new key says");
  } finally {
    globalThis.fetch = realFetch;
  }
});

// ── The tagged-binary wire ─────────────────────────────────────────────

test("the tagged-binary wire round-trips buffers inside nested structures", () => {
  // The Uint8Array shape AND the raw ArrayBuffer members
  // navigator.credentials.create returns (rawId, attestationObject,
  // clientDataJSON): the ArrayBuffer alone serialized as {} and the AS
  // could not verify the registration.
  const value = {
    name: "ceremony",
    challenge: new Uint8Array([1, 2, 3, 250]),
    list: [{ rawId: new Uint8Array([9, 8]) }, "plain"],
    credential: {
      rawId: new ArrayBuffer(3),
      response: {
        attestationObject: new ArrayBuffer(4),
        clientDataJSON: new Uint8Array([7, 7, 7]),
      },
    },
  };
  new Uint8Array(value.credential.rawId).set([11, 22, 33]);
  new Uint8Array(value.credential.response.attestationObject).set([44, 55, 66, 77]);
  const back = reviveTaggedBinary(JSON.parse(stringifyWithTaggedBinary(value)));
  assert.equal(back.name, "ceremony");
  assert.ok(back.challenge instanceof Uint8Array);
  assert.deepEqual(Array.from(back.challenge), [1, 2, 3, 250]);
  assert.ok(back.list[0].rawId instanceof Uint8Array);
  assert.deepEqual(Array.from(back.list[0].rawId), [9, 8]);
  assert.equal(back.list[1], "plain");
  assert.ok(ArrayBuffer.isView(back.credential.rawId), "the raw ArrayBuffer member arrives as bytes, not {}");
  assert.deepEqual(Array.from(back.credential.rawId), [11, 22, 33]);
  assert.deepEqual(Array.from(back.credential.response.attestationObject), [44, 55, 66, 77]);
  assert.deepEqual(Array.from(back.credential.response.clientDataJSON), [7, 7, 7]);
});

// ── The authzen decision mapping ────────────────────────────────────────

test("the authzen plugin maps boolean and non-boolean decisions to the engine's trust answer", async () => {
  const cases = [
    [{ decision: "Permit" }, { trusted: true, decision: "Permit" }],
    [{ decision: "Deny" }, { trusted: false, decision: "Deny" }],
    [{ decision: true }, { trusted: true, decision: "Permit" }],
    [{ decision: false }, { trusted: false, decision: "Deny" }],
    [{ decision: "Indeterminate", context: { why: "no registry" } }, { trusted: false, decision: "Indeterminate" }],
    [{}, { trusted: false, decision: "Deny" }],
    ["not json", { trusted: false, decision: "Deny" }],
  ];
  const realFetch = globalThis.fetch;
  try {
    for (const [wire, expected] of cases) {
      globalThis.fetch = async () =>
        new Response(typeof wire === "string" ? wire : JSON.stringify(wire), { status: 200 });
      const plugin = new AuthzenTrustPlugin("https://pdp.example/evaluation");
      const answer = await plugin.evaluate({});
      assert.deepEqual({ trusted: answer.trusted, decision: answer.decision }, expected);
      if (wire.context) assert.deepEqual(answer.context, wire.context, "the context rides along");
    }
  } finally {
    globalThis.fetch = realFetch;
  }
});

// ── The offer resolution through the page's fetch port ─────────────────

test("an https offer URI resolves through the page's fetch port into the flow's start params", async () => {
  const starts = [];
  class FakeEngine {
    constructor(config) {
      this.config = config;
    }
    async request(method, params) {
      if (method === "wmp.session.create") return { wmp: { session_id: "ses-x" } };
      if (method === "wmp.flow.start") {
        starts.push(params);
        // The bare started envelope: the flow stays open (the sink never
        // fires in this test) — the start params are the assertion.
        return { flow_id: params.flow_id, flow_type: "oid4vci", wmp: {} };
      }
      throw new Error(`unexpected engine call: ${method}`);
    }
  }
  const offer = {
    credential_issuer: "https://issuer.example",
    credential_configuration_ids: ["nym_auth"],
    grants: { "urn:ietf:params:oauth:grant-type:pre-authorized_code": { "pre-authorized_code": "x" } },
  };
  const wallet = fakeEngineWallet({
    WasmEngine: FakeEngine,
    onEvent: () => {},
    fetch: async (request) => ({
      status: 200,
      headers: ["content-type", "application/json"],
      body: Array.from(new TextEncoder().encode(JSON.stringify(offer))),
    }),
  });
  wallet.receiveCredential("https://issuer.example/offers?session_id=abc");
  await new Promise((resolve) => setTimeout(resolve, 50));
  assert.equal(starts.length, 1, "exactly one flow start");
  assert.equal(starts[0].params.credential_issuer, "https://issuer.example");
  assert.deepEqual(starts[0].params.credential_configuration_ids, ["nym_auth"]);
  assert.ok(starts[0].params.grants["urn:ietf:params:oauth:grant-type:pre-authorized_code"],
    "the pre-authorized grant rides the start params");
});

// ── The presenter-refusal channel (the refusal-cause channel) ───────────
//
// The presenter's vp refusals each carry their cause; the wallet surfaces
// it as the presenter-refusal onEvent and the engine gets the allowlisted
// code alone. The classes the page must tell apart: a seed-less record has
// a remedy (reset-and-receive) the unverified request and the load blip do
// not share.

/** The presenter-seam harness: a wallet whose FakeEngine captures the
 *  match and vp host ports, a storage the test seeds directly, an onEvent
 *  collector. The wasm urls are nonexistent — every refusal under test
 *  answers BEFORE the load (the honest-first order), except the load
 *  failure itself. The engine constructs lazily, so the harness warms it
 *  with a throwaway issuance flow before handing the ports over. */
async function presenterHarness(presenter = { wasmUrl: "./nonexistent.wasm", circuitsUrl: "./nonexistent.zst" }) {
  const events = [];
  const ports = {};
  class FakeEngine {
    constructor(config) {
      ports.match = config.host.match;
      ports.vp = config.host.vp;
    }
    async request(method, params) {
      if (method === "wmp.session.create") return { wmp: { session_id: "ses-test" } };
      if (method === "wmp.flow.start") {
        // A bare started envelope — the throwaway flow resolves on the
        // start's answer and leaves nothing pending.
        return { flow_id: params.flow_id, flow_type: "oid4vci", wmp: {} };
      }
      throw new Error(`unexpected engine call: ${method}`);
    }
  }
  const storage = new MemoryWalletStorage();
  const wallet = new MiniWallet({
    storage,
    pdp: new AlwaysTrustedPlugin(),
    engine: { init: async () => {}, WasmEngine: FakeEngine },
    presenter,
    onEvent: (e) => events.push(e),
  });
  // The warm-up: constructs the engine (the ports capture). The
  // throwaway flow never completes — its completion rides the
  // notification sink, which never fires here — so it stays pending,
  // which is exactly the fire-and-forget shape the constructor's own
  // preload uses.
  wallet.receiveCredential({
    credential_issuer: "https://issuer.example",
    credential_configuration_ids: ["nym_auth"],
    grants: {},
  });
  await new Promise((resolve) => setImmediate(resolve));
  if (!ports.match || !ports.vp) throw new Error("the harness failed to capture the host ports");
  return { wallet, storage, ports, events };
}

// A minimal real mdoc for the ssc tests: the namespaces carrying one
// tag-24-encoded element ({elementIdentifier, elementValue}), the same
// per-element serialization the issuance writes (#167's walk reads it).
const buildMdocWithSsc = async (seed) => {
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", seed));
  const head = (major, n) => (n < 24 ? [major * 32 + n] : [major * 32 + 24, n]); // the low bits carry short lengths
  const text = (s) => { const b = Buffer.from(s, "utf8"); return [...head(3, b.length), ...b]; };
  const bytes = (b) => [...head(2, b.length), ...b];
  const map = (pairs) => { const flat = pairs.flatMap(([k, v]) => [...text(k), ...v]); return [...head(5, flat.length / 2), ...flat]; };
  const arr = (items) => { const flat = items.flatMap((i) => i); return [...head(4, items.length), ...flat]; };
  // element = tag(24, bstr(cbor({...}))) — the per-element serialization
  const elementOf = (pairs) => [0xd8, 24, ...bytes(Uint8Array.from(map(pairs)))];
  const sscElement = elementOf([["elementIdentifier", text("ssc")], ["elementValue", bytes(digest)]]);
  const birthDateElement = elementOf([["elementIdentifier", text("birth_date")], ["elementValue", text("1994-06-06")]]);
  const elements = arr([sscElement, birthDateElement]);
  const namespace = map([["eu.europa.ec.eudi.nym_auth.1", elements]]);
  const doc = map([["nameSpaces", namespace]]);
  return Buffer.from(doc).toString("base64url");
};

test("a seed that does not commit to the record's ssc refuses with the mismatch cause (#167)", async () => {
  const { storage, ports, events } = await presenterHarness();
  await ports.match({
    flow_id: "flow-mismatch",
    dcql_query: { credentials: [{ id: "q1", format: "zkp_req", meta: { source_format: "mso_mdoc" } }] },
  });
  // The credential commits to SHA256(other seed); the metadata delivers
  // THIS seed — the stale-seed shape (an engine state from a replaced
  // record would carry exactly this mismatch).
  const seed = Buffer.alloc(16, 7);
  const otherSeed = Buffer.alloc(16, 9);
  await storage.put("credential:deadbeef", JSON.stringify({
    format: "mso_mdoc",
    credential: await buildMdocWithSsc(otherSeed),
    credential_metadata: { auxiliary_data: [{ path: ["ssc"], opening: seed.toString("base64url") }] },
  }));
  const answer = await ports.vp({
    flow_id: "flow-mismatch",
    audience: "https://verifier.example",
    nonce: "n",
    response_uri: "https://verifier.example/response",
    selections: [{ credential_query_id: "q1", credential_id: "credential:deadbeef", disclosed_claims: [] }],
  });
  assert.deepEqual(answer, { refusal: { code: "SIGN_REFUSED" } }, "the engine's answer is the allowlisted code alone");
  const refusals = events.filter((e) => e.type === "presenter-refusal");
  assert.equal(refusals.length, 1, "exactly one presenter-refusal event");
  assert.equal(refusals[0].cause, "record-seed-mismatch", "the cause names the mismatch class");
  assert.match(refusals[0].message, /reset-and-receive/, "the message carries the remedy");
});

test("a seed committing to the record's ssc passes the check — the flow proceeds", async () => {
  const { storage, ports, events } = await presenterHarness();
  await ports.match({
    flow_id: "flow-match-ok",
    dcql_query: { credentials: [{ id: "q1", format: "zkp_req", meta: { source_format: "mso_mdoc" } }] },
  });
  const seed = Buffer.alloc(16, 7);
  await storage.put("credential:deadbeef", JSON.stringify({
    format: "mso_mdoc",
    credential: await buildMdocWithSsc(seed),
    credential_metadata: { auxiliary_data: [{ path: ["ssc"], opening: seed.toString("base64url") }] },
  }));
  await ports.vp({
    flow_id: "flow-match-ok",
    audience: "https://verifier.example",
    nonce: "n",
    response_uri: "https://verifier.example/response",
    selections: [{ credential_query_id: "q1", credential_id: "credential:deadbeef", disclosed_claims: [] }],
  });
  const mismatch = events.filter((e) => e.type === "presenter-refusal" && e.cause === "record-seed-mismatch");
  assert.equal(mismatch.length, 0, "a committing seed never refuses the mismatch class");
});

test("a record whose seed no check can judge never proves", async () => {
  // privatedata-spec 5A.2: a seed is verified before each use. The fake
  // credential "AAECAw" decodes but is no mdoc: the walk cannot read its
  // ssc, and the presenter's seedCommits throws its refusal shape.
  const moduleText = `export default async () => {};
export const ZkpPresenter = { prepare() { throw new Error("never reached"); } };
export const seedCommits = () => { throw { error_code: "access_denied", kind: "host", code: "mdoc_cbor" }; };
export class ZkpProvers { add() {} systems() { return []; } }
export const obtainProver = async (input) => ({ system: () => input.system });
export const vpTokenJson = () => "{}";`;
  const { storage, ports, events } = await presenterHarness({
    wasmUrl: `data:text/javascript;base64,${Buffer.from(moduleText).toString("base64")}`,
    circuitsUrl: "data:application/octet-stream,AAAA",
  });
  await ports.match({
    flow_id: "flow-unjudged",
    dcql_query: { credentials: [{ id: "q1", format: "zkp_req", meta: { source_format: "mso_mdoc" } }] },
  });
  const seed = Buffer.alloc(16, 7);
  await storage.put("credential:deadbeef", JSON.stringify({
    format: "mso_mdoc",
    credential: "AAECAw",
    credential_metadata: { auxiliary_data: [{ path: ["ssc"], opening: seed.toString("base64url") }] },
  }));
  const answer = await ports.vp({
    flow_id: "flow-unjudged",
    audience: "https://verifier.example",
    nonce: "n",
    response_uri: "https://verifier.example/response",
    verified_request: { client_id: "x509_san_dns:verifier.example" },
    selections: [{ credential_query_id: "q1", credential_id: "credential:deadbeef", disclosed_claims: [] }],
  });
  assert.ok(answer.refusal, "the ask refuses");
  const refusals = events.filter((e) => e.type === "presenter-refusal");
  assert.equal(refusals.length, 1);
  assert.equal(refusals[0].cause, "record-seed-unjudged");
});

test("extractClaims answers the textual claims — the byte-valued commitments are not claims", async () => {
  const seed = Buffer.alloc(16, 7);
  const credential = await buildMdocWithSsc(seed);
  const claims = extractClaims(credential);
  assert.equal(claims.birth_date, "1994-06-06", "the textual element is a claim");
  assert.equal("ssc" in claims, false, "the byte-valued ssc is not a claim");
  assert.equal("psc" in claims, false, "absent elements are absent");
});

test("extractClaims fails safe on the undecodable — the empty map, never a throw", async () => {
  // The map is prototype-less by design (a template token can never reach
  // Object.prototype through it), so the comparison reads its entries.
  for (const garbage of ["AAECAw", "", "not-base64-at-all!!!"]) {
    const claims = extractClaims(garbage);
    assert.deepEqual(Object.keys(claims), [], `"${garbage}" answers no claims`);
  }
});

test("sscOf survives the shared-walk refactor — the #168 behavior unchanged", async () => {
  const seed = Buffer.alloc(16, 7);
  const otherSeed = Buffer.alloc(16, 9);
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", seed));
  const found = sscOf(await buildMdocWithSsc(seed));
  assert.ok(found && Buffer.from(found).equals(Buffer.from(digest)), "the ssc reads, and commits to the seed");
  assert.equal(sscOf(await buildMdocWithSsc(otherSeed)) != null, true, "a different record's ssc reads too");
});

// ── The record-replace seam (#186, #167's engine-side follow-up) ─────────
//
// The engine's record/seed state is the stored record — the credential
// and its `credential_metadata` (the ssc opening) store together, and the
// match/vp seam reads the seed back at present time. The invariant: the
// seed bound to a record's presentation MUST be the seed that record's
// ssc commits to, at every point the engine hands it to a flow. Two
// halves hold it at the store seam, where #168's present-time check
// cannot: the receipt-time commitment check (a delivered opening that
// does not commit to its own record's ssc — the stale-seed shape —
// never enters the state) and the retirement (a re-receive of the same
// configuration deletes the superseded record, its seed with it).

/** A receive harness over ONE wallet: each `receive` call runs one
 *  issuance flow whose start answer carries the synchronous completion
 *  (the shape #runFlow resolves as the flow's result) — the store seam
 *  runs on the entries before the promise resolves. Returns the
 *  wallet, its storage, the events the page saw, and the `receive`
 *  driver for re-receives on the SAME wallet (the engine instance is
 *  the wallet's own: the second flow is a second start on it). */
async function receiveHarness(presenter) {
  const events = [];
  const storage = new MemoryWalletStorage();
  let entries = [];
  class FakeEngine {
    async request(method, params) {
      if (method === "wmp.session.create") return { wmp: { session_id: "ses-test" } };
      if (method === "wmp.flow.start") {
        // The synchronous completion: no bare started envelope — the
        // answer IS the flow's result, and #complete stores it.
        void params;
        return { credentials: entries };
      }
      throw new Error(`unexpected engine call: ${method}`);
    }
  }
  const wallet = new MiniWallet({
    storage,
    pdp: new AlwaysTrustedPlugin(),
    engine: { init: async () => {}, WasmEngine: FakeEngine },
    onEvent: (e) => events.push(e),
    ...(presenter ? { presenter } : {}),
  });
  const receive = (next) => {
    entries = next;
    return wallet.receiveCredential({
      credential_issuer: "https://issuer.example",
      credential_configuration_ids: ["nym_auth"],
      grants: {},
    });
  };
  return { wallet, storage, events, receive };
}

test("a delivered seed that does not commit to the record's ssc never stores (#186)", async () => {
  // The stale-seed shape at the door: the credential commits to
  // SHA256(other seed) — an earlier, replaced record's ssc — while the
  // metadata delivers THIS seed. The receipt check refuses the record:
  // the engine's record/seed state never holds the stale seed, so it can
  // never supply one to a proving flow.
  const seed = Buffer.alloc(16, 7);
  const otherSeed = Buffer.alloc(16, 9);
  const { wallet, events, receive } = await receiveHarness();
  await receive([{
    format: "mso_mdoc",
    credential_configuration_id: "nym_auth",
    credential: await buildMdocWithSsc(otherSeed),
    credential_metadata: { auxiliary_data: [{ path: ["ssc"], opening: seed.toString("base64url") }] },
  }]);
  assert.equal((await wallet.credentials()).length, 0, "the record was not stored");
  const losses = events.filter((e) => e.type === "flow-error");
  assert.equal(losses.length, 1, "exactly one flow-error names the refusal");
  assert.match(losses[0].message, /does not commit/, "the message names the commitment relation");
  assert.match(losses[0].message, /reset-and-receive/, "the message carries the remedy");
  assert.equal(events.filter((e) => e.type === "credential-received").length, 0,
    "no credential-received event — the wallet holds nothing");
});

test("a delivered seed committing to the record's ssc stores (#186's receipt check)", async () => {
  const seed = Buffer.alloc(16, 7);
  const { wallet, events, receive } = await receiveHarness();
  await receive([{
    format: "mso_mdoc",
    credential_configuration_id: "nym_auth",
    credential: await buildMdocWithSsc(seed),
    credential_metadata: { auxiliary_data: [{ path: ["ssc"], opening: seed.toString("base64url") }] },
  }]);
  const held = await wallet.credentials();
  assert.equal(held.length, 1, "the committing record stores");
  assert.equal(held[0].configurationId, "nym_auth");
  assert.equal(events.filter((e) => e.type === "flow-error").length, 0, "no loss named");
  assert.equal(events.filter((e) => e.type === "credential-received").length, 1, "the page hears the record");
});

test("a delivered seed the receipt check cannot judge never stores", async () => {
  // privatedata-spec 5A.2: the wallet verifies the commitment before it
  // stores the seed. The credential "AAECAw" decodes but is no mdoc, so
  // its ssc does not read and the seed cannot be checked.
  const seed = Buffer.alloc(16, 7);
  const { wallet, events, receive } = await receiveHarness();
  await receive([{
    format: "mso_mdoc",
    credential_configuration_id: "nym_auth",
    credential: "AAECAw",
    credential_metadata: { auxiliary_data: [{ path: ["ssc"], opening: seed.toString("base64url") }] },
  }]);
  assert.equal((await wallet.credentials()).length, 0, "the unjudged record was not stored");
  const losses = events.filter((e) => e.type === "flow-error");
  assert.equal(losses.length, 1, "exactly one flow-error names the refusal");
  assert.match(losses[0].message, /cannot be checked/);
});

test("a delivery with no seed stores as before — the record class answers at present time", async () => {
  const { wallet, events, receive } = await receiveHarness();
  await receive([{
    format: "mso_mdoc",
    credential_configuration_id: "nym_auth",
    credential: "AAECAw",
    credential_metadata: { auxiliary_data: [] },
  }]);
  assert.equal((await wallet.credentials()).length, 1, "a plain delivery stores");
  assert.equal(events.filter((e) => e.type === "credential-received").length, 1);
});

test("a re-receive of the same configuration retires the superseded record — its seed with it (#186)", async () => {
  // The receive-REPLACE semantic the realeyes issuance runs: a fresh PAN
  // (a fresh ssc) per issuance retires the person's earlier credential.
  // The superseded record is deleted, its seed retiring with it — the
  // record IS the record/seed association — so the engine state can
  // never again supply the retired record's seed to a proving flow
  // (#167's live class: the match kept selecting the retired record).
  const oldSeed = Buffer.alloc(16, 1);
  const newSeed = Buffer.alloc(16, 2);
  const { wallet, storage, receive } = await receiveHarness();
  await receive([{
    format: "mso_mdoc",
    credential_configuration_id: "nym_auth",
    credential: await buildMdocWithSsc(oldSeed),
    credential_metadata: { auxiliary_data: [{ path: ["ssc"], opening: oldSeed.toString("base64url") }] },
  }]);
  const first = (await wallet.credentials())[0];
  assert.ok(first, "the first issuance stores");
  // The re-receive: the same configuration, a fresh credential.
  await receive([{
    format: "mso_mdoc",
    credential_configuration_id: "nym_auth",
    credential: await buildMdocWithSsc(newSeed),
    credential_metadata: { auxiliary_data: [{ path: ["ssc"], opening: newSeed.toString("base64url") }] },
  }]);
  const held = await wallet.credentials();
  assert.equal(held.length, 1, "exactly one record of the configuration — the replacement");
  assert.notEqual(held[0].key, first.key, "the held record is the new one");
  assert.equal(await storage.get(first.key), null, "the superseded record is gone");
  assert.equal(await wallet.rawCredential(first.key), null, "its seed retired with it — nothing reads back");
});

test("a different configuration's record is never retired by the replace seam", async () => {
  const seed = Buffer.alloc(16, 7);
  const other = Buffer.alloc(16, 3);
  const { wallet, receive } = await receiveHarness();
  await receive([{
    format: "mso_mdoc",
    credential_configuration_id: "nym_auth",
    credential: await buildMdocWithSsc(seed),
    credential_metadata: { auxiliary_data: [{ path: ["ssc"], opening: seed.toString("base64url") }] },
  }]);
  const nym = (await wallet.credentials())[0];
  // A DIFFERENT configuration arrives — the accumulated wallet keeps
  // both (#142): the replace seam retires only what the delivery
  // supersedes, its own configuration's records.
  await receive([{
    format: "mso_mdoc",
    credential_configuration_id: "other_config",
    credential: await buildMdocWithSsc(other),
    credential_metadata: { auxiliary_data: [{ path: ["ssc"], opening: other.toString("base64url") }] },
  }]);
  const held = await wallet.credentials();
  assert.equal(held.length, 2, "both configurations' records are held");
  assert.ok(held.some((c) => c.key === nym.key), "the untouched configuration's record survives");
});



test("a seed-less record refuses the vp ask with its cause; the engine sees the code alone", async () => {
  const { storage, ports, events } = await presenterHarness();
  // The match ask captures the flow's context (the presenter's inputs).
  await ports.match({
    flow_id: "flow-1",
    dcql_query: { credentials: [{ id: "q1", format: "zkp_req", meta: { source_format: "mso_mdoc" } }] },
  });
  // A stored record with credential bytes but NO presentation seed — the
  // record class (an old record from before the seed metadata, or a
  // plain delivery).
  await storage.put("credential:deadbeef", JSON.stringify({
    format: "mso_mdoc",
    credential: "AAECAw",
    credential_metadata: { auxiliary_data: [] },
  }));
  const answer = await ports.vp({
    flow_id: "flow-1",
    audience: "https://verifier.example",
    nonce: "n",
    response_uri: "https://verifier.example/response",
    selections: [{ credential_query_id: "q1", credential_id: "credential:deadbeef", disclosed_claims: [] }],
  });
  assert.deepEqual(answer, { refusal: { code: "SIGN_REFUSED" } },
    "the engine's answer is the allowlisted code alone — never the cause");
  const refusals = events.filter((e) => e.type === "presenter-refusal");
  assert.equal(refusals.length, 1, "exactly one presenter-refusal event");
  assert.equal(refusals[0].cause, "record-seed-missing", "the cause names the record class");
  assert.equal(refusals[0].flowId, "flow-1");
  assert.equal(refusals[0].code, "SIGN_REFUSED");
  assert.match(refusals[0].message, /seed/, "the message carries the remedy story");
});

test("the #167 reproduction: the stripped record, the engine state, a fresh request — the honest refusal, never a stale seed (#186)", async () => {
  const { storage, ports, events } = await presenterHarness();
  // The engine state a live demo wallet carries: the flow stash keys
  // (the persisted proving state #167's repro cleared by hand) — planted
  // here to pin that the seam NEVER reads a seed out of them. The
  // stored record's credential_metadata is STRIPPED (the auxiliary-data
  // opening gone — an old Map-era record).
  await storage.put("stash:oid4vci:auth-code:flow-earlier", "the persisted flow state");
  await storage.put("credential:deadbeef", JSON.stringify({
    format: "mso_mdoc",
    credential: await buildMdocWithSsc(Buffer.alloc(16, 7)),
  }));
  await ports.match({
    flow_id: "flow-repro",
    dcql_query: { credentials: [{ id: "q1", format: "zkp_req", meta: { source_format: "mso_mdoc" } }] },
  });
  const answer = await ports.vp({
    flow_id: "flow-repro",
    audience: "https://verifier.example",
    nonce: "n",
    response_uri: "https://verifier.example/response",
    selections: [{ credential_query_id: "q1", credential_id: "credential:deadbeef", disclosed_claims: [] }],
  });
  // The honest refusal fires — and it is the RECORD class, the first of
  // the honest checks: a seed that reached the presenter would have
  // carried the flow past this refusal to the load class (the wasm urls
  // are nonexistent — the LAST honest check). The cause pins the order:
  // no seed reached the proving path, from the stash or anywhere else.
  assert.deepEqual(answer, { refusal: { code: "SIGN_REFUSED" } }, "the engine's answer is the allowlisted code alone");
  const refusals = events.filter((e) => e.type === "presenter-refusal");
  assert.equal(refusals.length, 1, "exactly one presenter-refusal event");
  assert.equal(refusals[0].cause, "record-seed-missing",
    "the record-seed-missing refusal fires — not the load class, so no seed crossed to the presenter");
  assert.match(refusals[0].message, /reset-and-receive/, "the message carries the remedy");
});

test("an unverified request refuses with its own cause, distinct from the record class", async () => {
  const { storage, ports, events } = await presenterHarness();
  await ports.match({
    flow_id: "flow-2",
    dcql_query: { credentials: [{ id: "q1", format: "zkp_req", meta: { source_format: "mso_mdoc" } }] },
  });
  // A COMPLETE record this time — the seed is present (the ssc opening,
  // 16 bytes as base64url), so the refusal cannot be the record's.
  const seed = Buffer.alloc(16, 7).toString("base64url");
  await storage.put("credential:deadbeef", JSON.stringify({
    format: "mso_mdoc",
    credential: "AAECAw",
    credential_metadata: { auxiliary_data: [{ path: ["ssc"], opening: seed }] },
  }));
  // The ask carries NO verified_request: the engine could not verify the
  // request, and the proof refuses — a different class, a different
  // remedy, than the seed-less record above.
  const answer = await ports.vp({
    flow_id: "flow-2",
    audience: "https://verifier.example",
    nonce: "n",
    response_uri: "https://verifier.example/response",
    selections: [{ credential_query_id: "q1", credential_id: "credential:deadbeef", disclosed_claims: [] }],
  });
  assert.deepEqual(answer, { refusal: { code: "SIGN_REFUSED" } });
  const refusals = events.filter((e) => e.type === "presenter-refusal");
  assert.equal(refusals.length, 1);
  assert.equal(refusals[0].cause, "verifier-unverified");
  assert.match(refusals[0].message, /verify/);
});

test("the ask without a match context and the selection naming an absent query each carry their cause", async () => {
  const { ports, events } = await presenterHarness();
  // No match ever ran for this flow: no context captured.
  const noContext = await ports.vp({
    flow_id: "flow-3",
    selections: [{ credential_query_id: "q1", credential_id: "credential:x", disclosed_claims: [] }],
  });
  assert.deepEqual(noContext, { refusal: { code: "SIGN_REFUSED" } });
  assert.equal(events.at(-1).cause, "match-context-missing");

  // The context exists; the selection names a query id it does not hold.
  await ports.match({
    flow_id: "flow-4",
    dcql_query: { credentials: [{ id: "q-real", format: "zkp_req", meta: { source_format: "mso_mdoc" } }] },
  });
  const noQuery = await ports.vp({
    flow_id: "flow-4",
    selections: [{ credential_query_id: "q-absent", credential_id: "credential:x", disclosed_claims: [] }],
  });
  assert.deepEqual(noQuery, { refusal: { code: "SIGN_REFUSED" } });
  assert.equal(events.at(-1).cause, "query-not-found");
});

test("a load that fails even after the retry refuses as the load class — the page reload is the remedy", async () => {
  const { storage, ports, events } = await presenterHarness();
  await ports.match({
    flow_id: "flow-5",
    dcql_query: { credentials: [{ id: "q1", format: "zkp_req", meta: { source_format: "mso_mdoc" } }] },
  });
  const seed = Buffer.alloc(16, 7).toString("base64url");
  await storage.put("credential:deadbeef", JSON.stringify({
    format: "mso_mdoc",
    credential: "AAECAw",
    credential_metadata: { auxiliary_data: [{ path: ["ssc"], opening: seed }] },
  }));
  // A VERIFIED request this time: only the load remains to fail — the
  // wasm url is a path that does not exist, so both attempts refuse.
  const answer = await ports.vp({
    flow_id: "flow-5",
    audience: "https://verifier.example",
    nonce: "n",
    response_uri: "https://verifier.example/response",
    verifier_jwk_thumbprint: "",
    verified_request: { client_id: "x509_san_dns:verifier.example" },
    selections: [{ credential_query_id: "q1", credential_id: "credential:deadbeef", disclosed_claims: [] }],
  });
  assert.deepEqual(answer, { refusal: { code: "SIGN_REFUSED" } });
  const refusals = events.filter((e) => e.type === "presenter-refusal");
  assert.equal(refusals.length, 1);
  assert.equal(refusals[0].cause, "presenter-load-failed");
  assert.match(refusals[0].message, /load/);
});

// ── G8 (#198): the receipt check reads the rulebook's declared seed-path ─
//
// The store seam's commitment check (#186) goes through the presenter port
// when one is configured: the presenter's own `seedCommits` answers first —
// the RULEBOOK's check (the claim row its table declares, on the wasm side)
// — with this module's `ssc` walk as the fallback for a build without the
// export. The delegation test makes the two DISAGREE on purpose: the fake
// module's export answers what the walk would not, proving the export's
// answer is the one taken; the old-build fake omits the export and the walk
// answers — the calibration (the two agree for nym_auth is the equivalence
// the wasm's own tests pin, not this seam's to prove).

test("the port's receipt check delegates to the presenter's seedCommits when the build has it (G8)", async () => {
  const { ZkpPresenterPort } = await import("../dist/index.js");
  const seed = Buffer.alloc(16, 7);
  const credential = await buildMdocWithSsc(seed); // the walk's answer for THIS seed is true
  const moduleText = `export default async () => {};
export const ZkpPresenter = { prepare() {} };
export const seedCommits = (_credential, _seed) => ({ commits: false });
export class ZkpProvers { add() {} systems() { return []; } }
export const obtainProver = async (input) => ({ system: () => input.system });
export const vpTokenJson = () => "{}";`;
  const port = new ZkpPresenterPort(
    {
      wasmUrl: `data:text/javascript;base64,${Buffer.from(moduleText).toString("base64")}`,
      circuitsUrl: "data:application/octet-stream,AAAA",
    },
    { sign: async (b) => b, rawCredential: async () => null, credentials: async () => [] },
  );
  assert.equal(await port.seedCommitsToRecordSsc(seed, credential), false, "the export's answer wins over the walk's");
});

test("an old-build presenter (no seedCommits) falls back to the walk — the answer the #186 tests pin", async () => {
  const { ZkpPresenterPort } = await import("../dist/index.js");
  const seed = Buffer.alloc(16, 7);
  const credential = await buildMdocWithSsc(seed);
  const moduleText = `export default async () => {};
export const ZkpPresenter = { prepare() {} };
export class ZkpProvers { add() {} systems() { return []; } }
export const obtainProver = async (input) => ({ system: () => input.system });
export const vpTokenJson = () => "{}";`;
  const port = new ZkpPresenterPort(
    {
      wasmUrl: `data:text/javascript;base64,${Buffer.from(moduleText).toString("base64")}`,
      circuitsUrl: "data:application/octet-stream,AAAA",
    },
    { sign: async (b) => b, rawCredential: async () => null, credentials: async () => [] },
  );
  assert.equal(await port.seedCommitsToRecordSsc(seed, credential), true, "the walk answers for the committing seed");
  assert.equal(await port.seedCommitsToRecordSsc(Buffer.alloc(16, 9), credential), false, "and refuses a foreign seed");
  assert.equal(await port.seedCommitsToRecordSsc(seed, "AAECAw"), null, "the walk cannot judge garbage");
});

test("a presenter whose seedCommits throws refuses the record at the store", async () => {
  // The wasm's seedCommits throws its refusal shape when its reader refuses
  // the credential: the store seam takes nothing.
  const seed = Buffer.alloc(16, 7);
  const credential = await buildMdocWithSsc(seed);
  const moduleText = `export default async () => {};
export const ZkpPresenter = { prepare() {} };
export const seedCommits = () => { throw { error_code: "access_denied", kind: "host", code: "shortest_heads" }; };
export class ZkpProvers { add() {} systems() { return []; } }
export const obtainProver = async (input) => ({ system: () => input.system });
export const vpTokenJson = () => "{}";`;
  const { wallet, events, receive } = await receiveHarness({
    wasmUrl: `data:text/javascript;base64,${Buffer.from(moduleText).toString("base64")}`,
    circuitsUrl: "data:application/octet-stream,AAAA",
  });
  await receive([{
    format: "mso_mdoc",
    credential_configuration_id: "nym_auth",
    credential,
    credential_metadata: { auxiliary_data: [{ path: ["ssc"], opening: seed.toString("base64url") }] },
  }]);
  assert.equal((await wallet.credentials()).length, 0, "the refused record was not stored");
  const losses = events.filter((e) => e.type === "flow-error");
  assert.equal(losses.length, 1);
  assert.match(losses[0].message, /shortest_heads/, "the message carries the reader's code");
});
