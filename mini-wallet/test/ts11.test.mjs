// ── The TS11 registry client: the resolution contract ─────────────────────
// Every rule here pins docs/ts11-registry.md — the three strategies in
// order, the integrity pin directing resolution, the two cache layers
// with their windows, and the never-throws answer. The fetch is
// scriptable; the storage is in-memory; the clock is fixed.

import assert from "node:assert";
import { test } from "node:test";
import { webcrypto } from "node:crypto";

// SubtleCrypto (Node's webcrypto) — the client's digest path.
if (!globalThis.crypto) globalThis.crypto = webcrypto;

const { Ts11TypeMetadataClient } = await import("../dist/index.js");

const VCTM = (name) => JSON.stringify({
  vct: "https://example.com/credentials/student-id",
  display: [{ locale: "en-US", name }],
});

/** A scriptable fetch: url -> body, and a log of every ask. */
function scriptedFetch(routes, log = []) {
  return {
    fetch: async (url) => {
      log.push(url);
      return routes[url] ?? null;
    },
    log,
  };
}

/** An in-memory Ts11CacheStorage. */
function memoryStorage() {
  const map = new Map();
  return {
    get: async (key) => map.get(key) ?? null,
    put: async (key, value) => void map.set(key, value),
    list: async () => [...map.keys()],
    delete: async (key) => void map.delete(key),
  };
}

const base = (overrides = {}) => ({
  fetch: async () => null,
  now: () => 1_000_000,
  storage: memoryStorage(),
  diagnostic: () => {},
  ...overrides,
});

test("the three strategies run in the contract's order, first parseable match wins", async () => {
  const registryDoc = VCTM("from the registry");
  const issuerDoc = VCTM("from the issuer");
  const { fetch, log } = scriptedFetch({
    "https://registry.example/type-metadata?vct=https%3A%2F%2Fexample.com%2Fcredentials%2Fstudent-id": registryDoc,
    "https://issuer.example/type-metadata/scope-1": issuerDoc,
  });
  const client = new Ts11TypeMetadataClient(base({ fetch }));
  const doc = await client.resolve({
    issuerUrl: "https://issuer.example/",
    scope: "scope-1",
    type: "https://example.com/credentials/student-id",
    registryUrl: "https://registry.example/",
  });
  assert.equal(doc?.metadata?.name, "from the registry");
  // The registry first — one ask, and the issuer endpoint never ran.
  assert.equal(log.length, 1);
  assert.ok(log[0]?.startsWith("https://registry.example/type-metadata?vct="));
});

test("the registry miss falls through to the issuer endpoint, then well-known", async () => {
  const { fetch, log } = scriptedFetch({
    "https://issuer.example/type-metadata/scope-1": VCTM("from the issuer"),
  });
  const client = new Ts11TypeMetadataClient(base({ fetch }));
  const doc = await client.resolve({
    issuerUrl: "https://issuer.example/",
    scope: "scope-1",
    type: "https://example.com/credentials/student-id",
    registryUrl: "https://registry.example/",
  });
  assert.equal(doc?.metadata?.name, "from the issuer");
  assert.equal(log.length, 2);
  // The third strategy (well-known) never ran — the issuer answered.
  assert.ok(!log.includes("https://example.com/.well-known/vct/credentials/student-id"));
  // And well-known answers when the issuer does not.
  const second = await new Ts11TypeMetadataClient(base({
    fetch: async () => VCTM("from well-known"),
  })).resolve({
    issuerUrl: "https://issuer.example/",
    scope: "scope-1",
    type: "https://example.com/credentials/student-id",
  });
  assert.equal(second?.metadata?.name, "from well-known");
});

test("a non-URL type skips the well-known strategy (reverse-DNS identifiers)", async () => {
  const { fetch, log } = scriptedFetch({ "https://issuer.example/type-metadata/s": VCTM("x") });
  const client = new Ts11TypeMetadataClient(base({ fetch }));
  await client.resolve({ issuerUrl: "https://issuer.example/", scope: "s", type: "eu.europa.ec.eudi.nym_auth.1" });
  assert.equal(log.length, 1); // the issuer endpoint only
});

test("the integrity pin directs resolution — a cached body that does not match is not served", async () => {
  const good = VCTM("signed");
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(good));
  const digestB64 = btoa(String.fromCharCode(...new Uint8Array(digest)));
  const bad = VCTM("impostor");
  const { fetch, log } = scriptedFetch({
    "https://issuer.example/type-metadata/scope-1": bad,
    // Well-known rides the TYPE identifier's host (the contract), not
    // the issuer's.
    "https://example.com/.well-known/vct/credentials/student-id": good,
  });
  const client = new Ts11TypeMetadataClient(base({ fetch }));
  const doc = await client.resolve({
    issuerUrl: "https://issuer.example/",
    scope: "scope-1",
    type: "https://example.com/credentials/student-id",
    integrity: `sha256-${digestB64}`,
  });
  // The impostor answered first but did not match: resolution continued
  // to well-known, which produced the signed document.
  assert.equal(doc?.metadata?.name, "signed");
  assert.equal(log.length, 2);
  // A second resolve: the same pin, from the memory cache, matching.
  const again = await client.resolve({
    issuerUrl: "https://issuer.example/",
    scope: "scope-1",
    type: "https://example.com/credentials/student-id",
    integrity: `sha256-${digestB64}`,
  });
  assert.equal(again?.metadata?.name, "signed");
});

test("the memory cache: 1800s positive only, a miss past it", async () => {
  let clock = 1_000_000;
  let asks = 0;
  const client = new Ts11TypeMetadataClient(base({
    fetch: async () => { asks += 1; return VCTM("cached"); },
    now: () => clock,
    storage: null, // the memory layer under test alone — the persistent
    // layer's fresh window would serve and mask the TTL boundary.
  }));
  const input = { issuerUrl: "https://i/", scope: "s" };
  await client.resolve(input);
  clock += 30 * 60 * 1000 - 1;
  const hit = await client.resolve(input);
  assert.equal(hit?.metadata?.name, "cached");
  assert.equal(asks, 1); // the window never re-asked
  clock += 1; // past 1800s
  await client.resolve(input);
  assert.equal(asks, 2); // re-resolved
});

test("the persistent layer: negative caching with the retry window", async () => {
  let clock = 1_000_000;
  let asks = 0;
  const storage = memoryStorage();
  const client = new Ts11TypeMetadataClient(base({
    fetch: async () => { asks += 1; return null; },
    now: () => clock,
    storage,
  }));
  const input = { issuerUrl: "https://i/", scope: "s" };
  assert.equal(await client.resolve(input), null);
  assert.equal(asks, 1); // both strategies ran before the negative cached
  clock += 60 * 1000; // inside the retry window
  assert.equal(await client.resolve(input), null);
  assert.equal(asks, 1); // no re-fetch
  clock += 5 * 60 * 1000; // past it
  assert.equal(await client.resolve(input), null);
  assert.equal(asks, 2); // re-resolved (both strategies again)
});

test("the persistent layer: a fresh hit serves with no network, a stale hit revalidates", async () => {
  let clock = 1_000_000;
  let ask = 0;
  const storage = memoryStorage();
  const client = new Ts11TypeMetadataClient(base({
    fetch: async () => { ask += 1; return VCTM("first"); },
    now: () => clock,
    storage,
  }));
  const input = { issuerUrl: "https://i/", scope: "s" };
  await client.resolve(input); // network, cached
  // A new instance over the same storage (a page reload): the fresh hit.
  const reloaded = new Ts11TypeMetadataClient(base({
    fetch: async () => { ask += 1; return VCTM("should not be asked"); },
    now: () => clock,
    storage,
  }));
  assert.equal((await reloaded.resolve(input))?.metadata?.name, "first");
  // Past the fresh window (24h), inside the hard (7d): serve, revalidate in
  // background — the served body stays the old one this tick.
  clock += 25 * 60 * 60 * 1000;
  const stale = new Ts11TypeMetadataClient(base({
    fetch: async () => { ask += 1; return VCTM("second"); },
    now: () => clock,
    storage,
  }));
  assert.equal((await stale.resolve(input))?.metadata?.name, "first"); // served stale
  await new Promise((r) => setTimeout(r, 20)); // the background revalidation
  const after = new Ts11TypeMetadataClient(base({
    fetch: async () => { ask += 1; return VCTM("never"); },
    now: () => clock,
    storage,
  }));
  assert.equal((await after.resolve(input))?.metadata?.name, "second"); // replaced
});

test("no strategy answers: null, never a throw", async () => {
  const client = new Ts11TypeMetadataClient(base({
    fetch: async () => { throw new Error("network down"); },
  }));
  const doc = await client.resolve({ issuerUrl: "https://i/", scope: "s", type: "https://e.com/x", registryUrl: "https://r/" });
  assert.equal(doc, null);
});