# The TS11 credential-type registry client — the resolution contract

> Status: **normative draft** — the contract the TS port (`mini-wallet/src/ts11.ts`, the
> follow-up to #154's parse module) implements and the Kotlin SDK's
> `VctmFetcher`/`MddlSchemaFetcher` is audited against. One truth, two readers.
> The document pins **which document, from where, validated how** — what a
> credential type's published metadata is and how a client resolves it. The
> **card truth** (what the document says once resolved) is #154's
> `metadata.ts`, not this.

## Scope

A credential type publishes a metadata document — a **VCTM** (SD-JWT VC Type
Metadata) for SD-JWT VC types, an **MDDL schema** for `mso_mdoc` doctypes.
The document names the type (`vct` / `doctype`), its display identity
(name, description, logo, colors, SVG templates), and its claim metadata.
The wallet resolves it to render cards, to label consents, and to name
disclosures.

**TS11** is the backend's credential-type registry service: an authoritative,
server-side cache of type metadata, keyed by the type identifier. The client
here resolves a type's metadata through it first, then through the issuer's own
endpoints.

## The resolution strategies, in order

Every fetch runs the strategies in this order and answers with the **first
parseable** body that satisfies the integrity expectation (§Integrity):

1. **The TS11 registry service** — `<registryUrl>/type-metadata?vct=<type>` —
   only when BOTH a `registryUrl` is configured and the type identifier is
   known at call time. This is the authoritative source (server-side cached,
   TS11-backed) and the reference wallet-frontend's behavior (`VCT_REGISTRY_URL`
   queried first, always). The query parameter is named `vct` for BOTH SD-JWT VC
   and mdoc lookups — the registry keys both by it. The value is
   `URLEncoder.encode`d (UTF-8, `application/x-www-form-urlencoded` spaces).
2. **The issuer's type-metadata endpoint** — `<issuer>/type-metadata/<scope>`
   — issuer-hosted, `scope` being the credential configuration ID. Always
   attempted (the SIROS apigw serves this).
3. **The well-known VCT path** — `<scheme>://<authority>/.well-known/vct/<path>`
   — only for a URL-shaped type identifier (`http`/`https` schemes only), the
   identifier's own path mirrored under `.well-known/vct/`. A non-URL
   identifier (reverse-DNS, URN) skips this strategy.

A strategy that answers a body that does not parse, or (when an integrity
expectation is set) does not satisfy it, is **no better than one that does not
answer**: resolution continues to the next. Nothing errors loudly — the fetch
answers `null` and logs; no document found is not a protocol failure.

## The integrity pin — `vct#integrity`

An issued credential may pin the exact bytes of its type metadata with an SRI
string (`vct#integrity`: `sha256-<base64 digest>`). The digest is computed over
the document's **raw bytes** — never a re-serialisation of the parsed form,
which differs in key order and whitespace and hashes to something else.

- The algorithms SRI defines are accepted (`sha256`, `sha384`, `sha512`);
  nothing weaker. An unknown algorithm **fails the check** (a digest that cannot
  be checked is not a digest that passed).
- Several space-separated digests, strongest first: **any one matching is a
  match**.
- Standard base64, with the URL-safe alphabet **tolerated** — rejecting a
  correct digest over its encoding would be a worse failure than accepting
  either spelling of the same bytes.
- With an expectation set, resolution is **directed** by it, not merely checked
  after: a cached document that does not hash to it is not served, and each
  source is tried until one produces the document the issuer actually signed
  over.

## The caches

Two layers, per instance (the fetchers are constructed once and held for the
wallet session's lifetime):

1. **In-memory, per instance, positive only** — TTL `1800s` (30 min), matching
   the reference wallet-frontend's IndexedDB-backed HTTP cache default. Repeat
   resolutions within the window (re-issuance, re-hydrating stored
   credentials of the same type) never touch the network.
2. **Persistent, optional, positive AND negative** — a `FetchCache` the host
   supplies (the SDK's IndexedDB on Android; the mini-wallet's injected
   `storage` is the seam):
   - a **HIT** younger than the fresh TTL (`24h`) serves with **no network**;
   - a HIT older than that but younger than the hard TTL (`7d`) serves
     immediately and **revalidates in the background** (the response replaces
     the entry when it lands);
   - a HIT past the hard TTL is a miss (network resolution, then store);
   - a **negative entry** (a resolution that found nothing) is retained with a
     short retry window — a type that resolved to nothing last time is not
     re-fetched per credential render.

The cache key carries **every** resolution input: `(namespace, issuerUrl,
scope, type, registryUrl)` — two deployments of the same type under different
registries or issuers never alias.

## The client's shape (the TS port's contract)

```ts
interface TypeMetadataClient {
  /** Resolve the type's VCTM/MDDL document, or null when nothing resolves. */
  resolve(input: {
    issuerUrl: string;        // the credential issuer's base
    scope: string;            // the credential configuration id
    type?: string;            // vct / doctype, when known at call time
    registryUrl?: string;     // the TS11 registry base, when configured
    integrity?: string;       // vct#integrity the credential pinned
  }): Promise<CredentialMetadataDocument | null>;
}

interface CredentialMetadataDocument {
  /** The raw bytes — the integrity digest is computed over these. */
  raw: string;
  /** The parsed document — the card truth (metadata.ts) reads it. */
  parsed: unknown;           // Vctm | MddlSchema
}
```

- **No clock, no network, no storage of its own**: the constructor takes the
  wallet's injected `fetch`, a clock function, and the persistent cache
  (optional) — the same seams every effect rides. Never inside the wasm
  engine (R-G2: the core is pure and offline); this is a library-layer client.
- **The parse is #154's**: the resolved document feeds
  `parseCredentialMetadata`; the client never re-implements the card truth.
- **Diagnostics, not errors**: every strategy miss and cache outcome logs
  through the wallet's `onEvent` (`ts11-resolve` progress events), never
  throws into the flow.

## Open questions for the zkp/spec owners (non-blocking for the port)

- Whether the TS11 registry service's response envelope is documented
  somewhere I haven't found (the Kotlin client parses the body **as** the VCTM
  itself, no envelope; if the backend wraps, the port must too).
- Whether `extends#integrity` and `uri#integrity` (the recursive pins inside
  VCTM documents) are followed anywhere today — the Kotlin client checks only
  `vct#integrity` at resolution; the port matches, and following deeper pins is
  a named follow-up, not silent.