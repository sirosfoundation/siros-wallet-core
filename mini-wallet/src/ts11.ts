// The TS11 credential-type registry client — the resolution contract
// (docs/ts11-registry.md) implemented over the wallet's injected seams:
// the fetch, the clock, and (optionally) the storage. NEVER inside the
// wasm engine (R-G2: the core is pure and offline); this is a
// library-layer client, the same seams every effect rides.
//
// The three strategies in order (the contract's §Resolution): the TS11
// registry service, the issuer's type-metadata endpoint, the well-known
// VCT path. A body that does not parse — or, with an integrity
// expectation set, does not hash to it — is no better than no answer:
// resolution continues, and the fetch answers null, never throws.
//
// The caches (the contract's §Caches): in-memory positive-only (1800s),
// and the optional persistent positive-AND-negative layer over the
// wallet's storage (fresh 24h / hard 7d, background revalidation, a
// short negative-retry window). The key carries every resolution input
// — no aliasing between deployments.
//
// The integrity pin (§Integrity): SRI digests over the RAW bytes — never
// a re-serialisation — sha256/384/512 only, any of several matching,
// URL-safe base64 tolerated. An expectation DIRECTS resolution: a cached
// document that does not hash to it is not served.
//
// The card truth is metadata.ts's (never re-implemented here): the
// resolved document feeds parseCredentialMetadata, and the locale-aware
// display selection (exact tag → language prefix → first, the SDK's
// rule) runs BEFORE it — the resolution layer owns which document,
// the parse layer owns what it says.

import { parseCredentialMetadata, type CredentialMetadata } from "./metadata.js";

/** The document the client answers: the raw bytes beside the parse. */
export interface CredentialMetadataDocument {
  /** The raw body — the integrity digest is computed over these. */
  raw: string;
  /** The card truth, parsed. */
  metadata: CredentialMetadata | null;
}

/** A resolved metadata document with its display entry pre-selected. */
export interface ResolvedTypeMetadata extends CredentialMetadataDocument {
  /** The raw document (again — the interface's flat member). */
  raw: string;
  metadata: CredentialMetadata | null;
}

/** The client's resolution input (the contract's §The client's shape). */
export interface TypeResolutionInput {
  /** The credential issuer's base URL. */
  issuerUrl: string;
  /** The credential configuration id / scope. */
  scope: string;
  /** The type identifier (vct / doctype), when known at call time. */
  type?: string;
  /** The TS11 registry base URL, when configured. */
  registryUrl?: string;
  /** The `vct#integrity` the credential pinned, when it did. */
  integrity?: string;
}

/** The storage the persistent cache rides (the wallet's own seam). */
export interface Ts11CacheStorage {
  get(key: string): Promise<string | null>;
  put(key: string, value: string): Promise<void>;
  list(prefix?: string): Promise<string[]>;
  delete(key: string): Promise<void>;
}

/** The resolution diagnostics — every cache outcome and strategy miss. */
export type Ts11Diagnostic = (line: string) => void;

// ── The integrity pin (the contract's §Integrity) ───────────────────────────

type Algorithm = "SHA-256" | "SHA-384" | "SHA-512";

/** SRI's algorithms, by every spelling the contract accepts. */
const ALGORITHMS: Record<string, Algorithm> = {
  "sha-256": "SHA-256",
  "sha-384": "SHA-384",
  "sha-512": "SHA-512",
  sha256: "SHA-256",
  sha384: "SHA-384",
  sha512: "SHA-512",
};

/** One `algorithm-digest` part of an integrity string. */
interface IntegrityPart {
  algorithm: Algorithm;
  /** Standard base64 text, URL-safe tolerated (normalized on read). */
  digest: string;
}

/** Parse an SRI integrity string into its parts (several, any matching). */
function parseIntegrity(value: string): IntegrityPart[] {
  const parts: IntegrityPart[] = [];
  for (const part of value.trim().split(/\s+/).filter(Boolean)) {
    const dash = part.indexOf("-");
    const name = (dash > 0 ? part.slice(0, dash) : part).toLowerCase();
    const digestText = dash > 0 ? part.slice(dash + 1) : "";
    const algorithm = ALGORITHMS[name];
    if (!algorithm || !digestText) continue; // unknown: skipped, never accepted
    // A valid base64 length: no length % 4 === 1 (impossible base64).
    const normalized = digestText.replace(/-/g, "+").replace(/_/g, "/").replace(/=+$/, "");
    if (normalized.length % 4 === 1) continue; // unparseable: skipped, never a match
    parts.push({ algorithm, digest: normalized });
  }
  return parts;
}

/** The raw-byte digest of a body, as UNPADDED standard base64 — async
 * (SubtleCrypto). Unpadded to match parseIntegrity's normalized parts;
 * SRI digests are written both ways and the length padding is not
 * semantic. */
async function digestOf(raw: string, algorithm: Algorithm): Promise<string | null> {
  const bytes = new TextEncoder().encode(raw) as unknown as ArrayBuffer;
  try {
    const digest = await crypto.subtle.digest(algorithm, bytes);
    const binary = Array.from(new Uint8Array(digest), (b) => String.fromCharCode(b)).join("");
    return btoa(binary).replace(/=+$/, "");
  } catch {
    return null;
  }
}

/** Whether the raw body satisfies the pin — async (SubtleCrypto). */
async function satisfiesIntegrity(raw: string, integrity: string | undefined): Promise<boolean> {
  if (!integrity) return true;
  const parts = parseIntegrity(integrity);
  if (parts.length === 0) return false; // a digest that cannot be checked fails
  for (const part of parts) {
    const digest = await digestOf(raw, part.algorithm);
    if (digest == null) continue;
    if (timingSafeEqual(digest, part.digest)) return true;
  }
  return false;
}

/** Constant-time-ish equality (the digest comparison). */
function timingSafeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}


/** The body as a parsed document — null when it is not JSON. */
function parseJson(raw: string): unknown {
  try {
    return JSON.parse(raw);
  } catch {
    return null;
  }
}

// ── The cache windows (the contract's §Caches) ─────────────────────────────

const MEMORY_TTL_MS = 1800 * 1000; // 30 min, positive only
const FRESH_TTL_MS = 24 * 60 * 60 * 1000; // a HIT younger: no network
const HARD_TTL_MS = 7 * 24 * 60 * 60 * 1000; // a HIT older: a miss
const NEGATIVE_RETRY_MS = 5 * 60 * 1000; // a negative entry's retry window

interface CacheEntry {
  /** The raw body (or null for a negative entry). */
  raw: string | null;
  /** When it was stored, unix ms. */
  storedAt: number;
}

/** The one in-memory map (positive only) + the persistent layer's bookkeeping. */
export class Ts11TypeMetadataClient {
  readonly #fetch: (url: string) => Promise<string | null>;
  readonly #now: () => number;
  readonly #storage: Ts11CacheStorage | null;
  readonly #diagnostic: Ts11Diagnostic;
  readonly #memory = new Map<string, CacheEntry>();
  readonly #revalidating = new Set<string>();

  constructor(options: {
    /** GET a URL, answering the body or null. */
    fetch: (url: string) => Promise<string | null>;
    /** The clock — unix ms. */
    now?: () => number;
    /** The persistent cache (the wallet's storage), when supplied. */
    storage?: Ts11CacheStorage | null;
    /** The diagnostics channel (the wallet's onEvent or a console). */
    diagnostic?: Ts11Diagnostic;
  }) {
    this.#fetch = options.fetch;
    this.#now = options.now ?? Date.now;
    this.#storage = options.storage ?? null;
    this.#diagnostic = options.diagnostic ?? (() => {});
  }

  /** The persistent cache key: every resolution input (the contract — no aliasing). */
  #key(input: TypeResolutionInput): string {
    return JSON.stringify([
      "ts11",
      input.issuerUrl.replace(/\/+$/, ""),
      input.scope,
      input.type ?? "",
      (input.registryUrl ?? "").replace(/\/+$/, ""),
    ]);
  }


  /** Resolve, per the contract: memory → persistent (fresh/hard/stale) → the strategies. */
  async resolve(input: TypeResolutionInput): Promise<CredentialMetadataDocument | null> {
    const key = this.#key(input);
    // The memory layer: positive only, 1800s.
    const memory = this.#memory.get(key);
    if (memory) {
      const age = this.#now() - memory.storedAt;
      if (age < MEMORY_TTL_MS && memory.raw != null) {
        if (await satisfiesIntegrity(memory.raw, input.integrity)) {
          this.#diagnostic(`memory hit (${Math.round(age / 1000)}s old)`);
          return { raw: memory.raw, metadata: parseCredentialMetadata(parseJson(memory.raw)) };
        }
        this.#diagnostic("memory hit does not match the integrity pin — resolving fresh");
      }
      this.#memory.delete(key);
    }
    // The persistent layer: positive AND negative.
    if (this.#storage) {
      const stored = await this.#readStored(key);
      if (stored) {
        const age = this.#now() - stored.storedAt;
        if (stored.raw == null) {
          // A negative entry inside the retry window: no re-fetch.
          if (age < NEGATIVE_RETRY_MS) {
            this.#diagnostic(`negative-cached, retry in ${Math.round((NEGATIVE_RETRY_MS - age) / 1000)}s`);
            return null;
          }
        } else if (age < FRESH_TTL_MS) {
          if (await satisfiesIntegrity(stored.raw, input.integrity)) {
            this.#diagnostic("persistent fresh hit — no network");
            this.#memory.set(key, { raw: stored.raw, storedAt: stored.storedAt });
            return { raw: stored.raw, metadata: parseCredentialMetadata(parseJson(stored.raw)) };
          }
        } else if (age < HARD_TTL_MS) {
          // Fresh-window-miss but hard-window hit: serve, revalidate in
          // the background — never block the resolution on the re-fetch.
          if (await satisfiesIntegrity(stored.raw, input.integrity)) {
            this.#diagnostic("persistent hit (stale, revalidating in background)");
            this.#memory.set(key, { raw: stored.raw, storedAt: stored.storedAt });
            void this.#revalidate(key, input);
            return { raw: stored.raw, metadata: parseCredentialMetadata(parseJson(stored.raw)) };
          }
        }
      }
    }
    // The strategies, in the contract's order.
    const raw = await this.#resolveStrategies(input);
    if (raw == null) {
      this.#diagnostic("no strategy answered");
      if (this.#storage) await this.#store(key, { raw: null, storedAt: this.#now() });
      return null;
    }
    this.#memory.set(key, { raw, storedAt: this.#now() });
    if (this.#storage) await this.#store(key, { raw, storedAt: this.#now() });
    return { raw, metadata: parseCredentialMetadata(parseJson(raw)) };
  }


  /** The three strategies (the contract's §Resolution), first parseable match wins. */
  async #resolveStrategies(input: TypeResolutionInput): Promise<string | null> {
    const candidates: string[] = [];
    // 1. The TS11 registry: both formats keyed by `vct`, URL-encoded.
    if (input.registryUrl && input.type) {
      const base = input.registryUrl.replace(/\/+$/, "");
      candidates.push(`${base}/type-metadata?vct=${encodeURIComponent(input.type)}`);
    }
    // 2. The issuer's type-metadata endpoint.
    const issuer = input.issuerUrl.replace(/\/+$/, "");
    candidates.push(`${issuer}/type-metadata/${input.scope}`);
    // 3. The well-known VCT path — URL-shaped identifiers only.
    if (input.type) {
      const wellKnown = this.#wellKnownUrl(input.type);
      if (wellKnown) candidates.push(wellKnown);
    }
    for (const url of candidates) {
      let body: string | null = null;
      try {
        body = await this.#fetch(url);
      } catch {
        body = null;
      }
      if (body == null) continue;
      const document = parseJson(body);
      if (document == null || parseCredentialMetadata(document) == null) continue; // does not parse: no answer
      if (!(await satisfiesIntegrity(body, input.integrity))) continue; // does not match: no answer
      this.#diagnostic(`resolved from ${url.slice(0, 80)}`);
      return body;
    }
    return null;
  }

  /** `<scheme>://<authority>/.well-known/vct/<path>` — http(s) only, a path required. */
  #wellKnownUrl(type: string): string | null {
    try {
      const url = new URL(type);
      if (url.protocol !== "http:" && url.protocol !== "https:") return null;
      const path = url.pathname.replace(/^\/+/, "");
      if (!path) return null;
      return `${url.protocol}//${url.host}/.well-known/vct/${path}`;
    } catch {
      return null;
    }
  }

  /** A background revalidation (the stale-hit path): the response replaces the entry. */
  async #revalidate(key: string, input: TypeResolutionInput): Promise<void> {
    if (this.#revalidating.has(key)) return;
    this.#revalidating.add(key);
    try {
      const raw = await this.#resolveStrategies(input);
      if (raw != null) {
        this.#memory.set(key, { raw, storedAt: this.#now() });
        if (this.#storage) await this.#store(key, { raw, storedAt: this.#now() });
        this.#diagnostic("background revalidation landed");
      }
    } finally {
      this.#revalidating.delete(key);
    }
  }

  /** The persistent entry under the key — null when absent or unreadable. */
  async #readStored(key: string): Promise<CacheEntry | null> {
    if (!this.#storage) return null;
    const text = await this.#storage.get(key);
    if (text == null) return null;
    try {
      const entry = JSON.parse(text) as Partial<CacheEntry>;
      if (typeof entry.storedAt !== "number") return null;
      return { raw: typeof entry.raw === "string" ? entry.raw : null, storedAt: entry.storedAt };
    } catch {
      return null;
    }
  }

  async #store(key: string, entry: CacheEntry): Promise<void> {
    if (!this.#storage) return;
    await this.#storage.put(key, JSON.stringify(entry));
  }
}