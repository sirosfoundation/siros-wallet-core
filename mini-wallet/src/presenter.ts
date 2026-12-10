// The zkp presenter seam: the library's default answer to the engine's
// `vp` ask, over the browser presenter wasm (proving/siros-zkp-req-wasm,
// wasm-pack --target web) and the circuit artifacts the page's mirrors
// serve. The page's CONSENT stays the page's (the separate consent ask);
// a page providing its own `ui.vp` replaces this construction entirely.
//
// The chain mirrors the Kotlin/Swift presenters exactly (the same wasm
// module the conformance page uses):
//
//   prepare(query, metadata, credential, seed, handover, verifier_id)
//     → the selected system's prover (obtainProver) → dataToSign → the
//     DEVICE KEY's ES256 (WebCrypto; the key never crosses the wasm
//     boundary) → job → prove → assemble → vpTokenJson
//
// The handover is OpenID4VP 1.0 B.2.6.1's redirect form, built from the
// engine's verified facts:
//   ["OpenID4VPHandover", SHA-256(cbor([client_id, nonce, thumbprint,
//                                       response_uri]))]
// the thumbprint the engine passed (base64url of RFC 7638's digest),
// null when the request carried no response encryption.

/** The presenter configuration. The wasm obtains each system's circuit
 *  artifact from `cacheName`'s cache first, then from `circuitsUrl` for
 *  the v1 Longfellow system, then from each of `mirrors`. It checks each
 *  file's size and SHA-256 against the system file's pin
 *  (`systems/longfellow-nym_auth-0.7.md`, Section 8). */
export interface PresenterOptions {
  /** The presenter wasm's JS glue URL (wasm-pack --target web: the
   *  generated .js; the .wasm sits beside it). */
  wasmUrl: string;
  /** The URL of the v1 Longfellow file (`circuits.zst`) the page serves,
   *  under any name: the same pinned file the verifier's image bakes. */
  circuitsUrl?: string;
  /** The mirrors' base URLs, each ending in `/`, tried in order. A
   *  system's file is a base followed by its pinned file name, such as
   *  `nym_auth_mdoc_v07.lfa2.zst`. */
  mirrors?: string[];
  /** The Cache Storage cache that keeps the obtained files. It needs a
   *  secure context. Absent: every load fetches. */
  cacheName?: string;
  /** The systems whose provers load with the wasm, before any
   *  presentation: a fetch at a presentation tells the mirror which
   *  system the wallet uses, and when (system file §8). A presentation
   *  obtains any other system's prover when it selects that system.
   *  Absent: the v1 Longfellow system when `circuitsUrl` is set, else
   *  none. */
  systems?: string[];
  /** The system to prove with. Absent: the presenter selects the first of
   *  the request's `system_id_values` that reads the credential's layout. */
  system?: string;
}

/** The v1 Longfellow system, whose file `circuitsUrl` locates. */
const LONGFELLOW_V1 = "urn:circuits:longfellow:nym_auth:v1";

/** The wasm module's surface as this seam uses it (wasm-bindgen's
 *  generated names; the module is loaded dynamically from the page).
 *  `credentialUsable` and `seedCommits` are module exports: the wasm
 *  declares them as functions, outside `ZkpPresenter`. */
interface PresenterModule {
  default: (input?: string | URL) => Promise<void>;
  ZkpPresenter: {
    prepare(input: unknown): PresenterPrepared;
  };
  /** #161: whether an mdoc credential can present at the current time —
   * the same credential half `prepare` tests (form, signature,
   * validity), without a query. Absent when the build predates it. */
  credentialUsable?(credential: string): { usable: boolean; code?: string } | null;
  /** G8 (#198): whether a delivered seed opens the credential's own
   * commitment — the receipt-time check: the v1 items' ssc through the
   * rulebook's declared seed-path, or nym_auth 0.7's bsc. Throws the
   * refusal shape when the check cannot judge (another doctype, a form
   * its reader refuses). Absent when the build predates it. */
  seedCommits?(credential: string, seed: Uint8Array): { commits: boolean };
  ZkpProvers: new () => PresenterProvers;
  /** Obtains a system's circuit artifact through the wasm's sources and
   *  loads its prover; throws the refusal shape when no source gives the
   *  pinned file. */
  obtainProver(input: ObtainInput): Promise<SystemProver>;
  vpTokenJson(entries: unknown): string;
}

/** `obtainProver`'s input. */
interface ObtainInput {
  system: string;
  cache?: string;
  url?: string;
  mirrors: string[];
}

/** A loaded prover, opaque but for its system. */
interface SystemProver {
  system(): string;
}

interface PresenterPrepared {
  /** The system the statement proves with. */
  system(): string;
  dataToSign(): Uint8Array;
  job(deviceSignature: Uint8Array): unknown;
  assemble(output: unknown): Uint8Array;
}

interface PresenterProvers {
  /** Holds a loaded prover in place of its system's. */
  add(prover: SystemProver): void;
  /** The identifiers of the loaded systems. */
  systems(): string[];
  prove(job: unknown): { pseudonym(): Uint8Array; zkProof(): Uint8Array };
}

/** The refusal the wasm throws ({error_code, kind, code}) — the engine's
 *  sign-refusal answer when the presenter cannot construct the proof. */
export interface PresenterRefusal {
  error_code: string;
  kind: string;
  code: string;
}

/** Why the presenter refused a `vp` ask — the refusal-cause channel. The
 *  wallet surfaces each as a `presenter-refusal` onEvent, so the page can
 *  tell the classes apart: a seed-less record has a remedy
 *  (reset-and-receive) the load blip and the unverified request do not
 *  share. */
export type PresenterRefusalCause =
  /** The proving assets did not load, even after the cache-busted retry
   *  (#146): the wasm, or the selected system's circuit artifact. The
   *  page reload is the remedy. */
  | "presenter-load-failed"
  /** The ask carries no selection, or no match context was captured for
   *  the flow. */
  | "match-context-missing"
  /** The selection's query id is not in the captured query. */
  | "query-not-found"
  /** The selected record has no credential bytes or no presentation seed —
   *  an old record from before the seed metadata, or a plain delivery;
   *  reset-and-receive is the remedy. */
  | "record-seed-missing"
  /** The record's seed does not open its own commitment (#167): the v1
   *  items' ssc, or nym_auth 0.7's bsc. A stale seed reaching the proving
   *  path (an engine state from a replaced record) would build an INVALID
   *  proof and the verifier answers 'invalid response'; the honest answer
   *  is the refusal. */
  | "record-seed-mismatch"
  /** The record's seed cannot be checked against its credential: the
   *  credential's commitment does not read, or the presenter build has no
   *  `seedCommits`. A seed no check judged never proves (privatedata-spec
   *  5A.2). */
  | "record-seed-unjudged"
  /** The engine could not verify the request (no certificate-authenticated
   *  client_id) — binding a proof to an unverified verifier would let a
   *  hostile one name itself as the proof's subject. */
  | "verifier-unverified"
  /** The wasm presenter itself refused — its own code rides in the
   *  event's message. */
  | "engine-refusal";

/** The engine's `vp` ask, the members this seam reads (snake_case, the
 *  ports' serde shape). */
export interface VpAskParams {
  flow_id: string;
  audience: string;
  nonce: string;
  selections: Array<{
    credential_query_id: string;
    credential_id: string;
    disclosed_claims: string[];
  }>;
  response_uri: string;
  verifier_jwk_thumbprint: string;
  verifier_session_id: string;
  transaction_data: string[];
  selection_handle?: string | null;
  verified_request?: {
    client_id: string;
    client_id_scheme?: string;
    signed?: boolean;
    signature_verification?: string;
  } | null;
  response_encryption?: unknown;
}

/** The engine's `match` ask, the members this seam captures (the query
 *  and the client metadata are the presenter's inputs; the trust context
 *  carries the PDP's verified verifier ids). */
export interface MatchAskParams {
  flow_id: string;
  dcql_query?: { credentials?: Array<Record<string, unknown>> } | null;
  scope?: string;
  verifier?: {
    name?: string;
    client_id?: string;
    client_id_scheme?: string;
    trust_context?: { verifier_ids?: string[] } | null;
  } | null;
  client_metadata?: Record<string, unknown> | null;
  transaction_data?: string[];
}

// ── The host-ask shapes ─────────────────────────────────────────────────

/**
 * The engine's host asks serialize raw-JSON members as JS **Map**
 * objects (serde_wasm_bindgen's default), not plain objects — a host
 * that reads `params.dcql_query.credentials` sees undefined and every
 * zkp query reads as empty (the typed STRUCT members — the verifier
 * info, the selections — arrive as plain objects; only the raw
 * `serde_json::Value` members are Maps). This adapter reads both.
 */
export const asRecord = (value: unknown): Record<string, unknown> | null => {
  const deep = fromEngineJson(value);
  return deep && typeof deep === "object" && !Array.isArray(deep)
    ? (deep as Record<string, unknown>)
    : null;
};

/**
 * The engine's raw-JSON members serialize as JS Maps RECURSIVELY — a
 * nested DCQL credential query is a Map too, and `JSON.stringify(Map)`
 * silently answers `{}`. This walks the whole value and rebuilds plain
 * objects; use it for EVERY raw-JSON member the host asks carry.
 */
export const fromEngineJson = (value: unknown): unknown => {
  if (value instanceof Map) {
    const out: Record<string, unknown> = {};
    for (const [key, member] of value) out[String(key)] = fromEngineJson(member);
    return out;
  }
  if (Array.isArray(value)) return value.map(fromEngineJson);
  if (value && typeof value === "object") {
    const entries = Object.entries(value);
    // serde_wasm_bindgen wraps raw JSON numbers in its internal tagged
    // object — a `ver: 1` param arrives as {"$serde_json::private::Number":"1"}
    // and a strict parser reads an object where the number belongs
    // (found live: the presenter refused the query as dcql_malformed).
    // Unwrap the artifact back to the number it is.
    const [firstKey, firstValue] = entries[0] ?? [];
    if (entries.length === 1 && firstKey === "$serde_json::private::Number") {
      const parsed = Number(firstValue);
      if (Number.isFinite(parsed)) return parsed;
    }
    const out: Record<string, unknown> = {};
    for (const [key, member] of entries) out[key] = fromEngineJson(member);
    return out;
  }
  return value;
};

// ── The small codecs the handover needs (definite-length CBOR) ──────────

const cborHead = (major: number, length: number): number[] => {
  if (length < 24) return [major * 0x20 + length];
  if (length < 0x100) return [major * 0x20 + 24, length];
  throw new Error("cbor: length beyond this encoder's needs");
};

const cborText = (value: string): Uint8Array => {
  const bytes = new TextEncoder().encode(value);
  return new Uint8Array([...cborHead(3, bytes.length), ...bytes]);
};

const cborBytes = (value: Uint8Array): Uint8Array =>
  new Uint8Array([...cborHead(2, value.length), ...value]);

const cborNull = (): Uint8Array => new Uint8Array([0xf6]);

const cborArray = (items: Uint8Array[]): Uint8Array => {
  const head = cborHead(4, items.length);
  const total = items.reduce((n, item) => n + item.length, 0);
  const out = new Uint8Array(head.length + total);
  out.set(head, 0);
  let at = head.length;
  for (const item of items) {
    out.set(item, at);
    at += item.length;
  }
  return out;
};

const sha256 = async (bytes: Uint8Array): Promise<Uint8Array> =>
  new Uint8Array(await crypto.subtle.digest("SHA-256", bytes as unknown as ArrayBuffer));

/** base64url (unpadded) decode — the thumbprint and the seed's opening. */
const fromBase64Url = (value: string): Uint8Array => {
  const pad = value.length % 4 === 2 ? "==" : value.length % 4 === 3 ? "=" : "";
  const binary = atob(value.replace(/-/g, "+").replace(/_/g, "/") + pad);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) out[i] = binary.charCodeAt(i);
  return out;
};

/**
 * OpenID4VP 1.0 B.2.6.1's `OpenID4VPHandover`, the redirect channel's
 * binding: `["OpenID4VPHandover", SHA-256(cbor([client_id, nonce,
 * thumbprint, response_uri]))]` — the thumbprint null when the request
 * carried no response encryption (the engine passed it empty).
 */
export async function openId4VpHandover(clientId: string, nonce: string, thumbprintB64u: string, responseUri: string): Promise<Uint8Array> {
  const thumbprint = thumbprintB64u ? cborBytes(fromBase64Url(thumbprintB64u)) : cborNull();
  const info = cborArray([cborText(clientId), cborText(nonce), thumbprint, cborText(responseUri)]);
  const digest = await sha256(info);
  return cborArray([cborText("OpenID4VPHandover"), cborBytes(new Uint8Array(digest))]);
}

/** The record's `vct`, from the sd-jwt payload's UNVERIFIED decode —
 *  a filter input, never a trust decision (the proof construction
 *  verifies everything later; a wrong pick here only wastes a flow,
 *  it never proves a lie). Null when the record does not decode one
 *  (an mdoc record, a malformed payload): a query that names
 *  `vct_values` does not accept it. */
function unverifiedVctOf(record: Record<string, unknown> | null): string | null {
  const credential = typeof record?.credential === "string" ? record.credential : "";
  if (!credential) return null;
  const segments = credential.split(".");
  if (segments.length < 2) return null;
  try {
    const payload = JSON.parse(new TextDecoder().decode(fromBase64Url(segments[1]!)));
    const vct = (payload as { vct?: unknown }).vct;
    return typeof vct === "string" ? vct : null;
  } catch {
    return null;
  }
}

/** The records the match may still select (#161, the SDK's #451 parity):
 * the stored records minus the expired. Per format, fail-open at every
 * seam it cannot judge:
 *
 * - **mso_mdoc**: the wasm presenter's `credentialUsable` — the same
 *   credential half `prepare` tests (form, signature, validity), at the
 *   wasm's own clock. The wasm not loaded (still loading, a transient the
 *   #147 retry handles), the export absent (an older build), or the check
 *   thrown: the record stays — the `vp` step refuses honestly.
 * - **dc+sd-jwt**: the payload's unverified `exp` (the same decode
 *   `unverifiedVctOf` runs — a filter input, never a trust decision).
 *   No `exp`, or the payload does not decode: the record stays.
 * - any other format: the record stays (nothing here can judge it).
 */
async function usableRecords(
  records: Array<{ key: string; record: Record<string, unknown> | null }>,
  load: () => Promise<{ module: PresenterModule; provers: PresenterProvers } | null>,
): Promise<Array<{ key: string; record: Record<string, unknown> | null }>> {
  let module: PresenterModule | null = null;
  const mdocCheck = async (credential: string): Promise<boolean> => {
    // The wasm loads lazily; the load's null is fail-open (the record
    // stays), and it is resolved ONCE for the whole filter, not per
    // record.
    module ??= (await load())?.module ?? null;
    if (!module?.credentialUsable) return true;
    try {
      const answer = module.credentialUsable(credential);
      if (answer == null) return true; // the build predates the check
      return answer.usable;
    } catch {
      return true; // a thrown check is no check: fail-open
    }
  };
  const sdjwtCheck = (credential: string): boolean => {
    const exp = unverifiedExpOf(credential);
    // No exp (absent or undecodable): unknown expiry, offered.
    if (exp == null) return true;
    return exp > Date.now() / 1000;
  };
  const out: Array<{ key: string; record: Record<string, unknown> | null }> = [];
  for (const entry of records) {
    const record = entry.record;
    if (!record) {
      out.push(entry); // unreadable: nothing here can judge it either
      continue;
    }
    const format = typeof record.format === "string" ? record.format : "";
    const credential = typeof record.credential === "string" ? record.credential : "";
    if (!credential) {
      out.push(entry); // nothing to check: offered
      continue;
    }
    if (format === "mso_mdoc") {
      if (await mdocCheck(credential)) out.push(entry);
      continue;
    }
    if (format === "dc+sd-jwt") {
      if (sdjwtCheck(credential)) out.push(entry);
      continue;
    }
    out.push(entry);
  }
  return out;
}

/** The payload's unverified `exp` (unix seconds) — the same decode
 * `unverifiedVctOf` runs, read for the expiry instead of the `vct`. A
 * filter input, never a trust decision. Null when absent or the payload
 * does not decode. */
function unverifiedExpOf(credential: string): number | null {
  const segments = credential.split(".");
  if (segments.length < 2) return null;
  try {
    const payload = JSON.parse(new TextDecoder().decode(fromBase64Url(segments[1]!)));
    const exp = (payload as { exp?: unknown }).exp;
    return typeof exp === "number" ? exp : null;
  } catch {
    return null;
  }
}

/** The first stored record a DCQL query's own filter accepts — the
 *  default selection's pick (a wallet that accumulates credentials
 *  still presents; `ui.match` decides for pages that want the choice).
 *  The filter is the query's declared shape: `format` (the record's
 *  must equal it, when the query names one) and `meta.vct_values` (the
 *  record's unverified `vct` must be among them, when the query names
 *  them — an sd-jwt-shaped filter; an mdoc record does not decode one
 *  and does not pass it). An mdoc query's `doctype_values` is not
 *  cheaply decodable from the stored record — it accepts on `format`
 *  alone, and a page that needs it tighter supplies `ui.match`. */
function firstAccepted(
  query: Record<string, unknown>,
  records: Array<{ key: string; record: Record<string, unknown> | null }>,
): string | null {
  const meta = asRecord(query.meta);
  // The formats this query's own filter accepts: the query's format —
  // and, for the zkp_req ask, the SOURCE format it names in
  // meta.source_format. A zkp_req query is a proof-format ASK satisfied
  // BY a stored credential of the source format: the nym_auth query
  // (format zkp_req, meta.source_format mso_mdoc) presents the stored
  // mso_mdoc record — strict format equality can never accept it, which
  // unselected every zkp_req presentation on 0.7.2 (found live at the
  // realeyes demo: the flow answered no_matching_credential for one and
  // two held credentials alike).
  const acceptedFormats = new Set(
    [query.format, meta?.source_format].filter((value): value is string => typeof value === "string"),
  );
  const vctValues = Array.isArray(meta?.vct_values)
    ? meta.vct_values.filter((value): value is string => typeof value === "string")
    : [];
  for (const { key, record } of records) {
    if (!record) continue;
    const recordFormat = record.format;
    if (acceptedFormats.size > 0) {
      if (typeof recordFormat !== "string" || !acceptedFormats.has(recordFormat)) continue;
    }
    if (vctValues.length > 0) {
      const vct = unverifiedVctOf(record);
      if (typeof vct !== "string" || !vctValues.includes(vct)) continue;
    }
    return key;
  }
  return null;
}

// ── The credential document's own elements (#167) ─────────────────────────
//
// The mdoc namespaces and their per-element serialization: each element
// rides tag(24) wrapped encoded-CBOR (a byte string that is itself a
// CBOR map) — a walker that skips byte strings misses every element. The
// parse is bounded and defensive: any foreign shape answers null and the
// CALLER decides what that means — the seam judges only what it can read.
// Written as the base of the extractClaims port (the onboarding-wallet
// plan's Phase 1), so the walk is generic even though today's only
// question is the ssc.

/** One parsed CBOR item: maps as pair lists, byte strings as boxes. */
type CborItem = { value: unknown; at: number };

const parseCbor = (buf: Uint8Array, pos: number, depth: number): CborItem => {
  if (pos >= buf.length || depth > 12) return { value: undefined, at: pos };
  const b = buf[pos] ?? 0; pos += 1;
  const major = b >> 5;
  const len = b & 0x1f;
  if (len === 31) return { value: undefined, at: pos }; // indefinite: not in an mdoc
  let val: number;
  if (len < 24) val = len;
  else if (len === 24) { val = 0; for (let i = 0; i < 1; i += 1) val = val * 256 + (buf[pos + i] ?? 0); pos += 1; }
  else if (len === 25) { val = 0; for (let i = 0; i < 2; i += 1) val = val * 256 + (buf[pos + i] ?? 0); pos += 2; }
  else if (len === 26) { val = 0; for (let i = 0; i < 4; i += 1) val = val * 256 + (buf[pos + i] ?? 0); pos += 4; }
  else { val = 0; for (let i = 0; i < 8; i += 1) val = val * 256 + (buf[pos + i] ?? 0); pos += 8; }
  if (major === 0 || major === 1) return { value: val, at: pos };
  if (major === 2) return { value: { __bytes: buf.subarray(pos, pos + val) }, at: pos + val };
  if (major === 3) return { value: new TextDecoder().decode(buf.subarray(pos, pos + val)), at: pos + val };
  if (major === 4) {
    const out: unknown[] = [];
    for (let i = 0; i < val; i += 1) { const r = parseCbor(buf, pos, depth + 1); out.push(r.value); pos = r.at; }
    return { value: out, at: pos };
  }
  if (major === 5) {
    const out: Array<[unknown, unknown]> = [];
    for (let i = 0; i < val; i += 1) {
      const k = parseCbor(buf, pos, depth + 1);
      const v = parseCbor(buf, k.at, depth + 1);
      out.push([k.value, v.value]);
      pos = v.at;
    }
    return { value: { __map: out }, at: pos };
  }
  if (major === 6) {
    const inner = parseCbor(buf, pos, depth + 1);
    // Tag 24 — encoded CBOR: the mdoc's per-element serialization. The
    // byte string that follows is itself a CBOR item; parse it, don't box.
    const boxed = inner.value as { __bytes?: Uint8Array } | undefined;
    if (val === 24 && boxed && boxed.__bytes instanceof Uint8Array) {
      const decoded = parseCbor(boxed.__bytes, 0, depth + 1);
      return { value: decoded.value, at: inner.at };
    }
    return inner;
  }
  return { value: undefined, at: pos };
};

/** A map's value by key, null when either side is not the expected shape. */
const cborMapGet = (node: unknown, key: string): unknown => {
  const pairs = (node as { __map?: Array<[unknown, unknown]> } | undefined)?.__map;
  if (!Array.isArray(pairs)) return null;
  const hit = pairs.find(([k]) => k === key);
  return hit ? hit[1] : null;
};

/** One parsed mdoc element: its identifier and its boxed or textual value. */
interface MdocElement {
  elementIdentifier: string | null;
  elementValue: { __bytes?: Uint8Array } | string | null;
}

/**
 * The credential document's parsed elements, every namespace flattened
 * in document order — each element the tag-24 per-element serialization
 * decoded to its {elementIdentifier, elementValue} map. Null when the
 * document does not decode: the caller decides what that means (the
 * seam's rule is to judge only what it can read).
 */
const mdocElements = (credential: string): Array<MdocElement> | null => {
  try {
    const b64 = credential.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (credential.length % 4)) % 4);
    const data = Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
    const nameSpaces = cborMapGet(parseCbor(data, 0, 0).value, "nameSpaces");
    const pairs = (nameSpaces as { __map?: Array<[unknown, unknown]> } | null)?.__map ?? null;
    if (!pairs) return null;
    const out: Array<MdocElement> = [];
    for (const [, elements] of pairs) {
      if (!Array.isArray(elements)) continue;
      for (const element of elements) {
        const id = cborMapGet(element, "elementIdentifier");
        const value = cborMapGet(element, "elementValue");
        out.push({
          elementIdentifier: typeof id === "string" ? id : null,
          elementValue:
            typeof value === "string"
              ? value
              : value && (value as { __bytes?: Uint8Array }).__bytes instanceof Uint8Array
                ? (value as { __bytes?: Uint8Array })
                : null,
        });
      }
    }
    return out;
  } catch {
    return null;
  }
};

/**
 * The credential document's own ssc — the 32-byte commitment carried as
 * an element in its namespace (SHA256(secret_seed) == ssc is the very
 * relation the receipt-time check validates). Null when the document
 * does not decode or carries no ssc: the caller decides what that means.
 */
export function sscOf(credential: string): Uint8Array | null {
  for (const element of mdocElements(credential) ?? []) {
    if (element.elementIdentifier === "ssc" && element.elementValue && typeof element.elementValue !== "string") {
      const bytes = (element.elementValue as { __bytes?: Uint8Array }).__bytes;
      if (bytes instanceof Uint8Array && bytes.length === 32) return bytes;
    }
  }
  return null;
}

/**
 * Whether `seed` commits to the `ssc` of `credential`'s OWN document —
 * SHA256(seed) == ssc, the relation the auxiliary-data v0.1 shape
 * validates at receipt (#167 re-runs it at present time; #186 runs it
 * at the store seam, so the engine's record/seed state never holds a
 * stale seed in the first place). Null when the document's ssc does
 * not read: the check judges only what it can read, and the caller
 * decides what that means — the seam fails open (the proving step
 * validates the document itself), the store takes the record as
 * delivered.
 *
 * G8 (#198): this module's `ssc` walk is the FALLBACK — the
 * [`ZkpPresenterPort.seedCommitsToRecordSsc`]'s first answer is the
 * presenter's own `seedCommits` (the rulebook's declared seed-path:
 * the claim row its table carries, not a hardwired name), with this
 * walk kept for a presenter build that predates the export. The two
 * agree for nym_auth (the calibration: the same relation, the same
 * claim), so mixed deployments judge identically.
 */
export async function seedCommitsToRecordSsc(seed: Uint8Array, credential: string): Promise<boolean | null> {
  const ssc = sscOf(credential);
  if (ssc == null) return null;
  const digest = await sha256(seed);
  return digest.every((byte, i) => byte === ssc[i]);
}

/**
 * The credential document's textual claims, keyed by element identifier
 * — the SDKs' CredentialUtils.extractClaims in miniature, the
 * interpolation source the card's {{token}} fields substitute from. The
 * byte-valued elements (the ssc commitment, the psc) are NOT claims:
 * only the textual values ride, exactly as the receipt-side display
 * treats them. An undecodable document answers an empty map — the
 * template strips what it cannot interpolate, and the caller never
 * infers presence from an absence.
 */
export function extractClaims(credential: string): Record<string, string> {
  const out: Record<string, string> = Object.create(null) as Record<string, string>;
  for (const element of mdocElements(credential) ?? []) {
    if (typeof element.elementIdentifier === "string" && typeof element.elementValue === "string") {
      out[element.elementIdentifier] = element.elementValue;
    }
  }
  return out;
}

/**
 * The credential's `secret_seed` from its stored metadata: the auxiliary
 * data v0.1 delivery whose path ends in `ssc` — the opening the issuer
 * delivered beside the credential (the same extraction the Kotlin and
 * WMP wallets' seed sources run; fails closed to null on any other
 * shape, so the presenter refuses rather than proves with garbage).
 */
export function secretSeedOf(metadata: unknown): Uint8Array | null {
  const entries = (metadata as { auxiliary_data?: Array<Record<string, unknown>> } | null)?.auxiliary_data;
  if (!Array.isArray(entries)) return null;
  const slots = entries.filter((entry) => {
    const path = (entry as { path?: unknown }).path;
    return Array.isArray(path) && path.length > 0 && path[path.length - 1] === "ssc";
  });
  if (slots.length !== 1) return null;
  const opening = (slots[0] as { opening?: unknown }).opening;
  if (typeof opening !== "string") return null;
  const seed = fromBase64Url(opening);
  return seed.length === 16 ? seed : null;
}

// ── The seam itself ─────────────────────────────────────────────────────

/**
 * The zkp presenter port: answers the engine's `vp` ask for `zkp_req`
 * queries. One instance per wallet; the wasm module and the provers of
 * `options.systems` load once (a page that wants them warm calls
 * {@link ZkpPresenterPort.ready}). A presentation obtains the prover of a
 * system outside them when it selects that system.
 */
export class ZkpPresenterPort {
  readonly #options: PresenterOptions;
  readonly #sign: (bytes: Uint8Array) => Promise<Uint8Array>;
  readonly #rawCredential: (key: string) => Promise<Record<string, unknown> | null>;
  readonly #credentials: () => Promise<Array<{ key: string }>>;
  #loaded: Promise<{ module: PresenterModule; provers: PresenterProvers } | null> | null = null;
  /** The match asks captured per flow — the presenter's inputs. */
  readonly #context = new Map<string, { query: string | null; metadata: string | null }>();

  constructor(options: PresenterOptions, seam: {
    /** The device key's ES256 over raw bytes (WebCrypto; the wallet's custody). */
    sign: (bytes: Uint8Array) => Promise<Uint8Array>;
    /** The stored record of a wallet credential (the base64url credential + its metadata). */
    rawCredential: (key: string) => Promise<Record<string, unknown> | null>;
    /** The wallet's stored credentials (the default match picks among them). */
    credentials: () => Promise<Array<{ key: string }>>;
  }) {
    this.#options = options;
    this.#sign = seam.sign;
    this.#rawCredential = seam.rawCredential;
    this.#credentials = seam.credentials;
  }

  /** The load attempts so far — a retry imports a cache-busted url (the
   *  module map keeps a failed import for the url permanently). */
  #loadAttempts = 0;

  /** Loads the wasm module and the provers of the preloaded systems; null
   *  when the load fails — a FAILED IMPORT IS NOT A VERDICT: the next
   *  call retries with a
   *  fresh url (the module map caches the rejection for the exact url
   *  it happened on; a cache-busting query forces the browser to fetch
   *  again — without it, one transient blip on a phone's network
   *  poisoned the wallet instance for every later flow until a page
   *  reload: issue #146, found live at the realeyes demo).
   *  The failure is logged — a silent null is undiagnosable from the
   *  page, whose message area keeps claiming the proof was submitted. */
  ready(): Promise<{ module: PresenterModule; provers: PresenterProvers } | null> {
    this.#loaded ??= (async () => {
      const bust = this.#loadAttempts > 0 ? `?retry=${this.#loadAttempts}` : "";
      this.#loadAttempts += 1;
      try {
        const module = (await import(this.#options.wasmUrl + bust)) as unknown as PresenterModule;
        await module.default();
        const provers = new module.ZkpProvers();
        const preloaded = this.#options.systems ?? (this.#options.circuitsUrl ? [LONGFELLOW_V1] : []);
        for (const system of preloaded) {
          provers.add(await module.obtainProver(this.#obtainInput(system)));
        }
        return { module, provers };
      } catch (error) {
        console.warn("[presenter] the proving assets failed to load (attempt " + this.#loadAttempts + ") — the flow refuses; the next call retries with a fresh url:", error);
        this.#loaded = null; // a later flow may retry — now genuinely able to
        return null;
      }
    })();
    return this.#loaded;
  }

  /** `obtainProver`'s input for `system`: the cache, the v1 Longfellow
   *  file's own URL, then the mirrors. */
  #obtainInput(system: string): ObtainInput {
    return {
      system,
      cache: this.#options.cacheName,
      url: system === LONGFELLOW_V1 ? this.#options.circuitsUrl : undefined,
      mirrors: this.#options.mirrors ?? [],
    };
  }

  /** Whether `loaded` holds `system`'s prover, obtaining it when it does
   *  not. One failed attempt does not kill the flow (#146): a second
   *  attempt follows a network blip. */
  async #holds(loaded: { module: PresenterModule; provers: PresenterProvers }, system: string): Promise<boolean> {
    if (loaded.provers.systems().includes(system)) return true;
    for (let attempt = 1; attempt <= 2; attempt += 1) {
      try {
        loaded.provers.add(await loaded.module.obtainProver(this.#obtainInput(system)));
        return true;
      } catch (error) {
        console.warn(`[presenter] the circuit artifact of ${system} failed to load (attempt ${attempt}):`, error);
      }
    }
    return false;
  }

  /** The receipt-time commitment check (#186's class), G8-read (#198):
   * the presenter's own `seedCommits` answers first — the rulebook's
   * declared seed-path (the claim row its table carries), not a
   * hardwired name — and this module's `ssc` walk is the fallback for a
   * presenter build that predates the export or a load that failed (a
   * failed import is not a verdict; the walk judges what it can read).
   * Null when the walk cannot judge, and a throw when the export cannot:
   * either way the store refuses the record.
   */
  async seedCommitsToRecordSsc(seed: Uint8Array, credential: string): Promise<boolean | null> {
    const loaded = await this.ready();
    const exported = loaded?.module.seedCommits;
    if (exported) return exported(credential, seed).commits;
    return seedCommitsToRecordSsc(seed, credential);
  }

  /** Captures the match ask (the query + the client metadata — the
   *  presenter's inputs) and, when the page has no `ui.match`, answers
   *  it: every DCQL query selects the first stored credential, with the
   *  claims the query names. Returns null when the page answered. */
  async match(flowId: string, params: MatchAskParams): Promise<{
    selections: Array<{ credential_query_id: string; credential_id: string; disclosed_claims: string[] }>;
    handle: string | null;
  } | null> {
    // The raw-JSON members arrive as Maps, NESTED ones included (see
    // fromEngineJson): the query objects inside credentials are Maps too.
    const dcql = asRecord(params.dcql_query);
    this.#context.set(flowId, {
      query: dcql ? JSON.stringify(dcql) : null,
      metadata: params.client_metadata ? JSON.stringify(asRecord(params.client_metadata) ?? params.client_metadata) : null,
    });
    const queries = ((dcql?.credentials as unknown[] | undefined) ?? [])
      .map((entry) => asRecord(entry) ?? {});
    if (queries.length === 0) return null;
    const stored = await this.#credentials();
    // Read each stored record once: the default picks PER QUERY, and a
    // query's filter reads each record's own shape — the {key}[] listing
    // alone does not carry it.
    const records: Array<{ key: string; record: Record<string, unknown> | null }> = [];
    for (const entry of stored) {
      records.push({ key: entry.key, record: await this.#rawCredential(entry.key) });
    }
    // #161 (the SDK's #451 parity): the candidates exclude the EXPIRED —
    // an expired credential can never satisfy the `vp` ask that follows
    // the consent, so the default never selects one. The check is
    // fail-open at every seam it cannot judge: an mdoc whose usability
    // the wasm cannot answer (not loaded, no credentialUsable export, a
    // thrown check — the old builds), an sd-jwt whose payload does not
    // decode, and any record with no expiry at all are still offered —
    // the `vp` step refuses honestly, exactly as before.
    const usable = await usableRecords(records, () => this.ready());
    // The default answers per query with the FIRST stored record the
    // query's own filter accepts (the seam's documented default): a
    // wallet that accumulates credentials still presents,
    // deterministically — first matching in storage order, never guessed
    // among non-matching ones (found live at the realeyes demo: with TWO
    // credentials held, the old exactly-one-stored refusal answered
    // every match empty — no_matching_credential — so an accumulating
    // wallet could not present at all). A page that wants the choice
    // puts `ui.match` on its wallet options and decides itself; a query
    // with no matching record stays unanswered — the engine's
    // required-query check answers the honest no_matching_credential.
    const selections = [];
    for (const query of queries) {
      const key = firstAccepted(query, usable);
      if (!key) continue;
      selections.push({
        credential_query_id: typeof query.id === "string" ? query.id : "",
        credential_id: key,
        disclosed_claims: Array.isArray(query.claims)
          ? (query.claims as Array<Record<string, unknown>>)
              .map((claim) => claim.path)
              .filter((path): path is unknown[] => Array.isArray(path))
              .map((path) => JSON.stringify(path))
          : [],
      });
    }
    return { selections, handle: null };
  }

  /** The sign refusal with its cause — the wallet surfaces the cause as
   *  the `presenter-refusal` onEvent; the engine's answer below carries
   *  the allowlisted code alone, never the presenter's internals. */
  #refusal(cause: PresenterRefusalCause, message: string, code = "SIGN_REFUSED"): { refusal: { code: string; cause: PresenterRefusalCause; message: string } } {
    return { refusal: { code, cause, message } };
  }

  /** The `vp` ask's answer: the vp_token of the zkp presentation, or the
   *  sign refusal when the chain cannot construct it — the refusal
   *  carries its cause. The checks run honest-first: a seed-less record
   *  names its own refusal without waiting on a wasm load that could not
   *  fix it (the refusal answers the actual blocker, never a masking
   *  one). */
  async vp(flowId: string, params: VpAskParams): Promise<{ vp_token: string } | { refusal: { code: string; cause: PresenterRefusalCause; message: string } }> {
    const selection = params.selections?.[0];
    const context = this.#context.get(flowId);
    if (!selection || !context?.query) {
      return this.#refusal(
        "match-context-missing",
        !selection
          ? "the vp ask carries no selection"
          : "no match context captured for this flow",
      );
    }
    // The presenter's `query` input is ONE credential query (§6.1 — the
    // entry the selection answers), never the whole DCQL root: the root
    // has no id/format of its own and the strict parse refuses it as
    // malformed. Find the selected entry by the selection's query id.
    let selectedQuery: string | null = null;
    try {
      const whole = context.query ? (JSON.parse(context.query) as { credentials?: Array<Record<string, unknown>> }) : null;
      const entry = (whole?.credentials ?? []).find((q) => q.id === selection.credential_query_id);
      if (entry) selectedQuery = JSON.stringify(entry);
    } catch { /* the captured query unreadable: the refusal below */ }
    if (!selectedQuery) return this.#refusal("query-not-found", "the selection's query id is not in the captured query");

    const record = await this.#rawCredential(selection.credential_id);
    const credential = typeof record?.credential === "string" ? record.credential : null;
    const seed = secretSeedOf(record?.credential_metadata);
    if (!credential || !seed) {
      // The record's seed is the presentation's fuel: absent (an old
      // record stored before the Map fix, or a plain delivery), the
      // honest answer is the refusal.
      return this.#refusal(
        "record-seed-missing",
        !credential
          ? "the selected record is not in storage"
          : "the record has no presentation seed — an old record from before the seed metadata, or a plain delivery; reset-and-receive is the remedy",
      );
    }
    // #167: the seed must commit to THIS record's ssc — the receipt-time
    // check (SHA256(opening) == ssc) re-run at present time. A seed that
    // reaches the proving path from anywhere else — a stale one held in
    // engine state from a record the replace semantics have since
    // retired — builds an INVALID proof and the verifier answers
    // 'invalid response'. A READABLE ssc the seed does not commit to
    // refuses here; a document whose ssc the walk cannot read goes to the
    // presenter's own check below, once the module loads.
    const walked = await seedCommitsToRecordSsc(seed, credential);
    if (walked === false) {
      return this.#refusal(
        "record-seed-mismatch",
        "the record's seed does not commit to its own ssc — a stale seed from an earlier record; reset-and-receive is the remedy",
      );
    }

    // The system: the option's, else the presenter selects the first of the request's
    // system_id_values that reads the credential's layout (nym_auth 0.7, "Systems").
    const system = this.#options.system;

    // The verifier id: ONLY the certificate-authenticated client_id the
    // engine verified (the x509_san_dns form the presenter parses) —
    // never the request's own `audience`. The audience is an
    // unauthenticated string the requesting party chooses; binding a
    // pseudonym proof's handover to it would let a hostile verifier name
    // itself as the subject of the proof. The engine passes the verified
    // facts whenever the authorization request carried a client_id (it
    // always does on a real request); their absence means the engine
    // could not verify the request, and the proof refuses.
    const verifierId = params.verified_request?.client_id;
    if (!verifierId) {
      this.#context.delete(flowId);
      return this.#refusal("verifier-unverified", "the engine did not verify the request (no certificate-authenticated client_id)");
    }
    const handover = await openId4VpHandover(
      verifierId,
      params.nonce,
      params.verifier_jwk_thumbprint,
      params.response_uri,
    );

    // The load, LAST of the honest checks: every refusal above names a
    // blocker the wasm cannot fix, so none of them waits on it. One load
    // attempt must not kill the flow (issue #146): a phone's network blip
    // during the presenter's lazy load refused the presentation and
    // poisoned the instance until reload. One more attempt — the retry
    // imports a cache-busted url, so it can actually succeed — before
    // the honest refusal.
    let loaded = await this.ready();
    if (!loaded) {
      loaded = await this.ready();
    }
    if (!loaded) {
      return this.#refusal("presenter-load-failed", "the proving assets did not load, even after the cache-busted retry — the page reload is the remedy");
    }
    // The walk reads the v1 items' `ssc` alone. A decoy-digest or item-layout credential holds
    // `bsc`, and the presenter's seedCommits judges its opening (nym_auth 0.7, "Issuance of
    // the seeds"). A seed neither check judges never proves.
    if (walked === null) {
      const exported = loaded.module.seedCommits;
      if (!exported) {
        return this.#refusal(
          "record-seed-unjudged",
          "the record's seed cannot be checked: its ssc does not read, and the presenter build has no seedCommits",
        );
      }
      let commits: boolean;
      try {
        commits = exported(credential, seed).commits;
      } catch (thrown) {
        return this.#refusal(
          "record-seed-unjudged",
          `the record's seed cannot be checked against its credential (${(thrown as Partial<PresenterRefusal>)?.code ?? String(thrown)})`,
        );
      }
      if (!commits) {
        return this.#refusal(
          "record-seed-mismatch",
          "the record's seed does not open its own commitment — a stale seed from an earlier record; reset-and-receive is the remedy",
        );
      }
    }

    let prepared: PresenterPrepared;
    try {
      prepared = loaded.module.ZkpPresenter.prepare({
        system,
        query: selectedQuery,
        clientMetadata: context.metadata ?? "{}",
        credential,
        seed: Array.from(seed),
        handover: Array.from(handover),
        verifierIdForm: "x509_san_dns",
        verifierId,
      });
    } catch (thrown) {
      return this.#wasmRefusal(flowId, thrown);
    }
    // The prover of the system prepare selected, obtained before the
    // device key signs: a missing artifact refuses without a signature.
    if (!(await this.#holds(loaded, prepared.system()))) {
      return this.#refusal("presenter-load-failed", "the circuit artifact of the selected system did not load, even after a retry — the page reload is the remedy");
    }

    try {
      const signature = await this.#sign(prepared.dataToSign());
      const job = prepared.job(new Uint8Array(signature));
      const output = loaded.provers.prove(job);
      const presentation = prepared.assemble(output);
      // The vp_token for the JSON response mode, built directly: the
      // assembled bytes (the rulebook v0.4's flat ZkpPresentation —
      // system_id, proof, issuer_key_set, proof_time, results) as a
      // base64url string per query id. The wasm's vpTokenJson still
      // validates the draft-0.1 shape (with proof_backend) and refuses
      // the rulebook's flat bytes; when the typed surface aligns to
      // v0.4, this can go back to vpTokenJson.
      const b64u = (bytes: Uint8Array): string => {
        let binary = "";
        for (const b of bytes) binary += String.fromCharCode(b);
        return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
      };
      const vpToken = JSON.stringify({
        [selection.credential_query_id]: [b64u(presentation)],
      });
      this.#context.delete(flowId);
      return { vp_token: vpToken };
    } catch (thrown) {
      return this.#wasmRefusal(flowId, thrown);
    }
  }

  /** The wasm's uniform refusal shape — the engine's ask gets the
   *  allowlisted code, never the presenter's internals. The refusal's
   *  cause is the wasm itself (its own {error_code, kind, code} shape
   *  rides in the event's message) for the integrator's diagnostics. */
  #wasmRefusal(flowId: string, thrown: unknown): { refusal: { code: string; cause: PresenterRefusalCause; message: string } } {
    const refusal = thrown as Partial<PresenterRefusal>;
    this.#context.delete(flowId);
    const code = typeof refusal.code === "string" ? refusal.code : "SIGN_REFUSED";
    const detail =
      [refusal.kind, refusal.error_code].filter((part): part is string => typeof part === "string").join("/") || code;
    return this.#refusal("engine-refusal", `the wasm presenter refused (${detail})`, code);
  }
}
