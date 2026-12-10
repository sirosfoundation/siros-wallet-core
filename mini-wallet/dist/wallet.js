// The MiniWallet: the whole wallet a page hosts. The engine is the
// published @sirosfoundation/siros-wallet-core WASM (the peer dep — the
// page installs it; the library never bundles a second copy); every
// environmental effect stays the page's (fetch, the PDP, the UI
// callbacks, the storage), exactly as the engine's ports demand.
//
// The design brief, mapped:
//   - 100% TS/JS + wasm; ALL UI delegated: the ui callbacks pass through
//     to the engine's host port; the library renders nothing.
//   - pluggable storage: the WalletStorage interface; localStorage now,
//     @smncd's private-data library (passkey + PRF-derived key) when it
//     lands — via migrate(), with no onboarding required first.
//   - nym_auth: the credential + its response metadata (the ssc opening
//     the zkp proofs need) store together, verbatim — a re-receive of
//     the same configuration replaces the earlier record, its seed
//     retiring with it (#186, the record-replace seam).
//   - cross-device presentation: present(authorizationRequest) drives the
//     oid4vp flow; the zkp_req proof path plugs in through ui.vp.
import { LocalStorageWalletStorage, MemoryWalletStorage, } from "./storage.js";
import { asPdp, AuthzenTrustPlugin } from "./trust.js";
import { GoWalletBackendTarget, NullCipher } from "./adopt.js";
import { ZkpPresenterPort, fromEngineJson, secretSeedOf, seedCommitsToRecordSsc } from "./presenter.js";
import { migrateWalletStorage } from "./migration.js";
import { isOfferUri, normalizeOffer, unwrapAuthorizationRequest, unwrapOffer, } from "./offer.js";
const CREDENTIAL_PREFIX = "credential:";
export class MiniWallet {
    #opts;
    #storage;
    #deviceJwk = null;
    /** The late frames' joins (an error after the start answered, a
     *  completion the transport carries) — the standard flows resolve on
     *  the start's request itself. */
    #pending = new Map();
    #trustToken;
    /** The zkp presenter seam, when the option configured one. */
    #presenter = null;
    /** The live engine + its session — dispose()'s handles (A5). */
    #engine = null;
    #sessionId = null;
    constructor(options) {
        if (!options.pdp && !options.backend) {
            throw new Error("MiniWallet needs a trust layer: a pdp plugin or a backend (its PDP-proxy)");
        }
        this.#trustToken = options.backend?.token;
        this.#opts = options;
        this.#storage =
            options.storage ??
                (typeof localStorage !== "undefined"
                    ? new LocalStorageWalletStorage()
                    : new MemoryWalletStorage());
        // The zkp seam: the wasm presenter + the wallet's own custody (the
        // device key signs dataToSign between the presenter's steps; the key
        // never crosses the wasm boundary).
        this.#presenter = options.presenter
            ? new ZkpPresenterPort(options.presenter, {
                sign: (bytes) => this.#signWithDeviceKey(bytes),
                rawCredential: (key) => this.rawCredential(key),
                credentials: async () => (await this.credentials()).map((c) => ({ key: c.key })),
            })
            : null;
        // The SDKs' optimization, web-side: START THE PROVING LOAD EARLY.
        // The presenter's wasm and the provers of its preloaded systems load
        // while the person reads the page, so the first presentation pays
        // neither the load time in-flow (seconds on a phone's network) nor the
        // in-flow exposure to a load blip — a page-load failure retries here,
        // long before any flow needs the prover. Fire-and-forget: ready()
        // never rejects (its catch answers null and re-arms the retry).
        if (options.presenter?.wasmUrl) {
            void this.#presenter?.ready();
        }
    }
    /** The wallet's trust layer: the backend's PDP-proxy when configured
     *  (the token provider riding along), the pdp option otherwise. */
    #pdpOf() {
        const backend = this.#opts.backend;
        if (backend) {
            return new AuthzenTrustPlugin(`${backend.url.replace(/\/$/, "")}/v1/evaluate`, () => this.#evaluationToken());
        }
        return this.#opts.pdp;
    }
    /** The evaluation token: the session's after the adopt, the
     *  configured pre-registration provider before it. */
    async #evaluationToken() {
        return this.#sessionToken ? await this.#sessionToken() : (this.#trustToken ? await this.#trustToken() : null);
    }
    #sessionToken;
    // ── The engine: loaded once, the session created once ──────────────────
    /** Memoized SYNCHRONOUSLY: two concurrent flows (a receiveCredential
     *  racing a present) must not each import the module, build an engine
     *  and open a session — one promise, both callers, one orphaned-less
     *  session. A failed creation clears the slot so a retry can run. */
    #ready = null;
    async #ensureEngine() {
        if (!this.#ready) {
            this.#ready = this.#createEngine().catch((err) => {
                this.#ready = null;
                throw err;
            });
        }
        return this.#ready;
    }
    async #createEngine() {
        // The page's module when it injected one; the dynamic import (which
        // a bundler resolves) otherwise.
        const mod = this.#opts.engine
            ?? (await import("@sirosfoundation/siros-wallet-core"));
        await mod.init(this.#opts.wasmUrl);
        const engine = new mod.WasmEngine({
            fetch: this.#opts.fetch ?? defaultFetch(),
            pdp: asPdp(this.#pdpOf()),
            host: {
                sign: (params) => this.#hostSign(params),
                signingKey: (params) => this.#hostSigningKey(params),
                consent: this.#opts.ui?.consent,
                // The match: the seam captures every ask (the presenter's
                // inputs); the page's own match — when present — answers it,
                // the seam's default otherwise.
                match: this.#presenter
                    ? (params) => this.#hostMatch(params)
                    : this.#opts.ui?.match,
                txCode: this.#opts.ui?.txCode,
                // The vp: the page's own construction when it provides one; the
                // presenter seam otherwise (the consent ask already gated the
                // presentation — the vp ask is construction, not consent).
                vp: this.#opts.ui?.vp
                    ?? (this.#presenter
                        ? (params) => this.#hostVp(params)
                        : undefined),
                openAuthorization: this.#opts.ui?.openAuthorization,
                attestation: this.#opts.ui?.attestation,
            },
            kv: {
                get: (key) => this.#storage.get(`stash:${key}`),
                put: (key, value) => this.#storage.put(`stash:${key}`, value),
                del: (key) => this.#storage.del(`stash:${key}`),
            },
            // The completions (and the errors) arrive here — the start's answer
            // alone never carries the credential (the same rule the WMP wire
            // has).
            onNotification: (text) => this.#onNotification(text),
        });
        const created = (await engine.request("wmp.session.create", {
            wmp: { version: "0.1", sender: "mini-wallet" },
            capabilities_offered: {
                flows: { max_concurrent: 4 },
                credential_notification: {
                    events: ["credential_accepted", "credential_failure"],
                    context_ttl_seconds: 300,
                },
            },
            security: { mode: "tls" },
        }));
        const sessionId = created?.wmp?.session_id;
        if (!sessionId)
            throw new Error("the engine created no session");
        // A fresh engine session: no prior flow can still be signing, so any
        // per-flow key a crashed flow left is garbage. Sweep them (the
        // settle-time deletion is the normal path; this is the belt).
        for (const stale of await this.#storage.list("key:flow:")) {
            await this.#storage.del(stale).catch(() => { });
        }
        this.#engine = engine;
        this.#opts.onEvent?.({ type: "session", sessionId });
        return { engine, sessionId };
    }
    /** A settled flow's fresh key is gone with it (the batch rule's keys
     *  are per-flow; leaving them accumulates private EC JWKs in storage —
     *  and post-migration, in the backend's blob). Best-effort: a failed
     *  delete leaves one key for the session-start sweep. */
    #flowCleanup(flowId) {
        this.#storage.del(`key:flow:${flowId}`).catch(() => { });
    }
    #onNotification(text) {
        // The transport envelope: {jsonrpc, method, params} — the progress
        // frames and (for anything completing after the start's answer) the
        // completions. The standard flows resolve ON the start's request
        // (the engine runs them inside it); this sink carries the progress
        // and any late frame.
        let message;
        try {
            message = JSON.parse(text);
        }
        catch {
            return; // a non-JSON frame — nothing to surface
        }
        const params = message.params ?? {};
        const flowId = typeof params.flow_id === "string" ? params.flow_id : undefined;
        if (!flowId)
            return;
        if (message.method === "wmp.flow.error") {
            // Only a LIVE flow's error reaches the page: a late frame for a
            // settled flow is stale news, not a new failure.
            const error = (params.error ?? {});
            const pending = this.#pending.get(flowId);
            if (pending) {
                this.#pending.delete(flowId);
                pending.reject(new Error(error.message ?? "the flow failed"));
                this.#flowCleanup(flowId);
                this.#opts.onEvent?.({ type: "flow-error", flowId, code: error.code, message: error.message ?? "the flow failed" });
            }
            return;
        }
        if (message.method === "wmp.flow.progress") {
            this.#opts.onEvent?.({
                type: "progress",
                flowId,
                step: typeof params.step === "string" ? params.step : "",
            });
            return;
        }
        if (message.method === "wmp.flow.complete") {
            // The completion frame: {wmp, flow_id, …result}. The credentials
            // ride the result members (params.result when the transport wraps
            // one, the params themselves when they ARE the result).
            const result = (params.result ?? params);
            const pending = this.#pending.get(flowId);
            this.#pending.delete(flowId);
            // The RAW result: the pending wrapper (set in #runFlow) owns the
            // single #complete — calling it here as well stored every credential
            // twice and emitted credential-received twice. The wrapper's finish
            // runs the flow-key cleanup.
            pending?.resolve(result);
        }
    }
    /** The completion of a START's answer: the result the engine resolved
     *  the request with — {flow_id, credentials?, redirect_uri?, …}. The
     *  delivered credentials store here. */
    async #complete(flowId, rawResult) {
        // The engine's return values serialize raw-JSON members as nested JS
        // Maps (the same serde default the host asks carry): the completion's
        // `credential_metadata` is a Map, and a Map stringifies as {} — the
        // ssc opening (the zkp proofs' seed) died HERE at storage before the
        // deep conversion. Convert ONCE, at the boundary.
        const result = fromEngineJson(rawResult);
        const credentials = (result.credentials ?? []);
        // The record-replace seam's snapshot (#186): the wallet's records
        // BEFORE this completion stores anything. A delivered credential
        // replaces the stored records of its own configuration — the
        // receive-REPLACE semantic the realeyes issuance runs (a fresh PAN,
        // a fresh ssc, per issuance retires the person's earlier
        // credential) — and the retirement runs AFTER every put landed, so
        // a failed put never loses the record it was replacing, never
        // touches a sibling of the same batch (#28's sets), and never the
        // new record itself. The record IS the record/seed association:
        // deleting it deletes the seed with it — #186's invariant, "where
        // the replace semantics retire a record, its seed must retire with
        // it". Without the retirement the accumulated store kept answering
        // the match with the retired record, and its seed — still
        // committing to the RETIRED record's own ssc, so #168's
        // present-time check passes — kept reaching the proving path
        // (#167's live invalid-response class).
        const before = credentials.length ? await this.credentials() : [];
        // A1: the puts are AWAITED — a resolved receiveCredential means a
        // persisted credential, not a put still in flight that a reload in
        // the window would lose. The put's own failure names the loss as the
        // flow-error below; the flow settles either way. A record the
        // receipt check refused (#186, in #storeCredential) returns null: it
        // is not the page's news as a "credential-received" — its
        // flow-error already said the record was not stored.
        const stored = [];
        for (const entry of credentials) {
            const record = await this.#storeCredential(entry, flowId);
            if (record)
                stored.push(record);
        }
        const received = stored[0] ?? null;
        // The retirement: each landed record retires the snapshot's records
        // of its own configuration — their seeds with them. Only a record
        // the storage actually holds retires its predecessor (a put the
        // storage refused keeps the superseded record in place — its
        // flow-error already fired in #storeCredential — so a failed store
        // never leaves the wallet without the old credential). Best-effort
        // per key: a delete the storage refused leaves the superseded
        // record (the seam's #168 present-time check still guards it) and
        // names the loss as a flow-error.
        for (const record of stored) {
            if (typeof record.configurationId !== "string")
                continue;
            if ((await this.#storage.get(record.key)) == null)
                continue;
            for (const old of before) {
                if (old.configurationId !== record.configurationId)
                    continue;
                await this.#storage.del(old.key).catch(() => {
                    this.#opts.onEvent?.({
                        type: "flow-error",
                        flowId,
                        message: `the superseded record did not retire: ${old.key}`,
                    });
                });
            }
        }
        if (received || credentials.length === 0) {
            this.#opts.onEvent?.({
                // "presented": a flow completing WITHOUT credentials — a verifier
                // presentation, or an issuance that ended in a redirect alone
                // (both are "nothing stored"; the flow type is not the event's
                // business — the page distinguishes by context if it must).
                type: received ? "credential-received" : "presented",
                flowId,
                configurationId: received?.configurationId,
            });
        }
        return result;
    }
    // ── The flows ───────────────────────────────────────────────────────────
    /**
     * Probe the trust layer directly — the page's own trust question
     * (the backend's PDP-proxy when configured; the token rides along).
     */
    async evaluateTrust(ask) {
        const pdp = this.#pdpOf();
        const plugin = ("evaluate" in pdp ? pdp : asPdp(pdp));
        return plugin.evaluate(ask);
    }
    /**
     * Receive a credential: an offer URI (https), the
     * `openid-credential-offer://` deep link, or the offer object an
     * embedded issuer flow already holds. Resolves when the flow completes
     * (the stored credential records ride the result); rejects when the
     * flow errors or the page's UI refuses a sub-flow.
     */
    async receiveCredential(offer) {
        const normalized = typeof offer === "string" ? await this.#resolveOffer(offer) : normalizeOffer(offer, "inline");
        const { engine, sessionId } = await this.#ensureEngine();
        const flowId = `flow-${crypto.randomUUID()}`;
        return this.#runFlow(flowId, () => engine.request("wmp.flow.start", {
            wmp: { session_id: sessionId, version: "0.1" },
            flow_id: flowId,
            flow_type: "oid4vci",
            params: {
                credential_issuer: normalized.credential_issuer,
                credential_configuration_ids: normalized.credential_configuration_ids,
                grants: normalized.grants,
            },
        }));
    }
    /**
     * Present to a verifier: the scanned cross-device request — the
     * `openid4vp://` link or the https request URI. The zkp_req proof
     * path plugs in through the ui.vp callback; the page owns the approval.
     */
    async present(request) {
        const { params } = unwrapAuthorizationRequest(request);
        const { engine, sessionId } = await this.#ensureEngine();
        const flowId = `flow-${crypto.randomUUID()}`;
        return this.#runFlow(flowId, () => engine.request("wmp.flow.start", {
            wmp: { session_id: sessionId, version: "0.1" },
            flow_id: flowId,
            flow_type: "oid4vp",
            params,
        }));
    }
    /** Run one flow: the start's request may resolve WITH the completion
     *  (the synchronous shape — the conformance smoke's) or with the bare
     *  started envelope ({flow_id, flow_type, wmp}), the completion joining
     *  later through the notification sink. Both paths resolve the same
     *  promise exactly once. */
    #runFlow(flowId, start) {
        return new Promise((resolve, reject) => {
            let settled = false;
            const finish = (value) => {
                if (settled)
                    return;
                settled = true;
                this.#pending.delete(flowId);
                this.#flowCleanup(flowId);
                resolve(value);
            };
            this.#pending.set(flowId, {
                resolve: (result) => {
                    // A1's other half: the completion's store is awaited before the
                    // flow settles.
                    void this.#complete(flowId, result).then(finish, finish);
                },
                reject: (err) => {
                    if (settled)
                        return;
                    settled = true;
                    this.#pending.delete(flowId);
                    reject(err);
                },
            });
            // A2: the START's answer is bounded — a transport that never
            // answers (a hung engine, a dead worker) rejects the flow instead
            // of hanging it forever. The user-paced asks run INSIDE the
            // request, so the default is generous; 0 disables the bound.
            let timer;
            const bound = this.#opts.requestTimeoutMs !== 0
                ? Promise.race([
                    start(),
                    new Promise((_, reject) => {
                        timer = setTimeout(() => reject(new Error("the engine never answered the flow start")), this.#opts.requestTimeoutMs ?? 300_000);
                    }),
                ])
                : start();
            bound
                .then((answer) => {
                const result = answer;
                // The synchronous completion carries the flow's result members
                // (credentials, redirect_uri); the bare started envelope
                // ({flow_id, flow_type, wmp} and nothing else) does not — its
                // completion joins via the sink. ANY other non-null answer is a
                // result and settles the flow: a shape carrying neither
                // credentials nor a redirect is still an answer, never a hang.
                const started = result && typeof result.flow_type === "string" && result.wmp !== undefined;
                if (result && !started) {
                    void this.#complete(flowId, result).then(finish, finish);
                }
            })
                .catch((err) => {
                if (settled)
                    return;
                settled = true;
                this.#pending.delete(flowId);
                this.#flowCleanup(flowId);
                // DEBUG(one run): the engine's rejections are wasm-bindgen
                // objects with no string form — surface the raw shape.
                const detail = err && typeof err === "object"
                    ? (() => { try {
                        return JSON.stringify(err);
                    }
                    catch {
                        return `keys:[${Object.getOwnPropertyNames(err).join(",")}]`;
                    } })()
                    : String(err);
                reject(err instanceof Error ? err : new Error(`the flow rejected: ${detail.slice(0, 600)}`));
            })
                .finally(() => {
                if (timer)
                    clearTimeout(timer);
            });
        });
    }
    async #resolveOffer(uri) {
        if (!isOfferUri(uri))
            return normalizeOffer(JSON.parse(uri), "inline");
        const unwrapped = unwrapOffer(uri);
        if ("offer" in unwrapped)
            return normalizeOffer(unwrapped.offer, unwrapped.source);
        // Through the page's fetch port — the same one the engine's HTTP
        // uses: a page that proxies its issuer (a browser wallet cannot
        // cross-origin it) serves the offer fetch too.
        const fetchPort = this.#opts.fetch ?? defaultFetch();
        const answer = await fetchPort({ method: "GET", url: unwrapped.uri, headers: [] });
        if (answer.status !== 200)
            throw new Error(`the offer fetch answered ${answer.status}`);
        const text = new TextDecoder().decode(new Uint8Array(answer.body));
        return normalizeOffer(JSON.parse(text), unwrapped.source);
    }
    // ── The custody ─────────────────────────────────────────────────────────
    /** Store one delivered credential — the value plus its format and
     *  configuration, and the response-level metadata verbatim (the
     *  nym_auth ssc opening rides it; the zkp proofs read it back).
     *
     *  #186, the record-replace seam's other half — the receipt-time
     *  commitment check: the engine's record/seed state never HOLDS a
     *  seed that does not commit to its own record's ssc, so it can never
     *  supply one to a proving flow. The same relation the
     *  auxiliary-data v0.1 shape validates at receipt (the #168
     *  present-time check's twin — the Kotlin SDK's
     *  DeliveredCredentialMetadata receipt check is the native twin): a
     *  delivered opening that does not commit refuses the store — the
     *  record is not held, the flow-error names the loss and the remedy.
     *  A seed the check cannot judge refuses the store too: a document
     *  whose commitment does not read, or a check that throws
     *  (privatedata-spec 5A.2: the wallet verifies the commitment before
     *  it stores the seed). A record with no opening stores as before
     *  (the honest record-seed-missing refusal answers at present time).
     *  Returns null when the record was refused — #complete counts only
     *  what the wallet actually took. */
    async #storeCredential(entry, flowId) {
        const id = crypto.randomUUID();
        const record = {
            format: entry.format,
            credential_configuration_id: entry.credential_configuration_id,
            credential: entry.credential,
            // The response-level metadata (the ssc opening), when the
            // completion carried it.
            credential_metadata: entry.credential_metadata,
            received_at_unix: Math.floor(Date.now() / 1000),
        };
        // The receipt-time commitment check (#186): a seed that does not
        // commit to THIS record's own ssc — the stale-seed shape (#167's
        // live class: an opening from an earlier, replaced record) — never
        // enters the engine's record/seed state. G8 (#198): through the
        // presenter port when one is configured — the rulebook's declared
        // seed-path — with the module's own walk as the no-port fallback.
        const seed = secretSeedOf(record.credential_metadata);
        if (seed && typeof record.credential === "string") {
            const commitsOf = this.#presenter
                ? (s, c) => this.#presenter.seedCommitsToRecordSsc(s, c)
                : seedCommitsToRecordSsc;
            let commits;
            try {
                commits = await commitsOf(seed, record.credential);
            }
            catch (err) {
                this.#opts.onEvent?.({
                    type: "flow-error",
                    flowId,
                    message: `the delivered record's seed cannot be checked against its credential (${refusalCode(err)}) — the record was not stored`,
                });
                return null;
            }
            if (commits === null) {
                this.#opts.onEvent?.({
                    type: "flow-error",
                    flowId,
                    message: "the delivered record's seed cannot be checked: its credential's ssc does not read — the record was not stored",
                });
                return null;
            }
            if (!commits) {
                this.#opts.onEvent?.({
                    type: "flow-error",
                    flowId,
                    message: "the delivered record's seed does not commit to its own ssc — the record was not stored; reset-and-receive is the remedy",
                });
                return null;
            }
        }
        const key = `${CREDENTIAL_PREFIX}${id}`;
        // A rejected put is the page's storage failing: name the loss as a
        // flow-error (the credential-received event alone would lie). The
        // put stays async — #complete is the flow's result builder, and the
        // event order (received, then the store's failure) is documented.
        try {
            await this.#storage.put(key, JSON.stringify(record));
        }
        catch (err) {
            this.#opts.onEvent?.({
                type: "flow-error",
                flowId,
                message: `the credential did not store: ${err instanceof Error ? err.message : String(err)}`,
            });
        }
        return {
            key,
            format: typeof record.format === "string" ? record.format : "",
            configurationId: typeof record.credential_configuration_id === "string"
                ? record.credential_configuration_id
                : undefined,
            receivedAtUnix: record.received_at_unix,
        };
    }
    /** The stored credentials (the listing the page renders). The values
     *  stay in the storage; only the records' envelopes come back. */
    async credentials() {
        const keys = await this.#storage.list(CREDENTIAL_PREFIX);
        const out = [];
        for (const key of keys) {
            const raw = await this.#storage.get(key);
            if (!raw)
                continue;
            try {
                const record = JSON.parse(raw);
                out.push({
                    key,
                    format: typeof record.format === "string" ? record.format : "",
                    configurationId: typeof record.credential_configuration_id === "string"
                        ? record.credential_configuration_id
                        : undefined,
                    receivedAtUnix: typeof record.received_at_unix === "number" ? record.received_at_unix : 0,
                });
            }
            catch {
                // A foreign record under the prefix — leave it; the listing only
                // reports what it can read.
            }
        }
        return out;
    }
    /** The raw stored record (the credential + its metadata) — the zkp
     *  presenter reads the ssc opening from here. */
    async rawCredential(key) {
        if (!key.startsWith(CREDENTIAL_PREFIX))
            return null;
        const raw = await this.#storage.get(key);
        if (!raw)
            return null;
        try {
            return JSON.parse(raw);
        }
        catch {
            return null; // a foreign or quota-truncated record: unreadable, not a crash
        }
    }
    // ── The device key: generated once, stored (unencrypted until the
    // passkey migration — the design brief's deferred onboarding) ───────────
    /** The engine's SignParams: {flow_id, to_sign (the raw bytes),
     *  credential_configuration_id?, key_id?, algorithm}. The answer is
     *  SignResult: {signature (bytes)}. The batch rule (fresh keys) lives
     *  in #hostSigningKey; the sign ask names its configuration, so the
     *  key lookup pairs the two. */
    async #hostSign(params) {
        // This wallet signs ES256 (P-256) and nothing else: an ask naming
        // another algorithm signs WRONG here, so it fails loudly instead.
        if (params.algorithm && params.algorithm !== "ES256") {
            throw new Error(`this wallet signs ES256 only; the ask names ${params.algorithm}`);
        }
        const jwk = await this.#keyFor(params.flow_id, params.credential_configuration_id, params.key_id);
        const cryptoKey = await crypto.subtle.importKey("jwk", jwk, { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
        const signature = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, cryptoKey, new Uint8Array(params.to_sign));
        return { signature: Array.from(new Uint8Array(signature)) };
    }
    /** The key an ask pairs with: the FLOW's fresh key first (the batch
     *  rule's keys are per-flow — two concurrent flows on one
     *  configuration each keep their own, so neither overwrites the
     *  other's proofs), then the configuration's, then the device key. */
    async #keyFor(flowId, configurationId, keyId) {
        // Every tier's parse is guarded: a corrupt (quota-truncated) record
        // is an ABSENT key — fall through to the next tier, never a crash out
        // of a credential read.
        if (flowId) {
            const flow = await this.#storage.get(`key:flow:${flowId}`);
            if (flow) {
                try {
                    return JSON.parse(flow);
                }
                catch { /* unreadable: fall through */ }
            }
        }
        if (configurationId) {
            const stored = await this.#storage.get(`key:config:${configurationId}`);
            if (stored) {
                try {
                    return JSON.parse(stored);
                }
                catch { /* unreadable: fall through */ }
            }
        }
        if (!this.#deviceJwk) {
            const stored = await this.#storage.get("key:device");
            if (stored) {
                try {
                    this.#deviceJwk = JSON.parse(stored);
                }
                catch { /* unreadable: a fresh device key */ }
            }
            if (!this.#deviceJwk)
                this.#deviceJwk = await this.#generateKey("key:device");
        }
        return this.#deviceJwk;
    }
    /** The engine's SigningKeyParams: {flow_id, credential_configuration_id?,
     *  key_id?, fresh} — the OID4VCI batch rule (SDJWT-10.1): a fresh ask
     *  generates a new key for that configuration, so credentials in a
     *  batch do not link. The answer is the public JWK. */
    async #hostSigningKey(params) {
        if (params.fresh && params.credential_configuration_id) {
            // Per-FLOW, get-or-create: a concurrent second flow on the same
            // configuration used to overwrite `key:config:<id>` and orphan
            // the first flow's proofs; `key:flow:<flow_id>` cannot collide.
            // Two fresh asks on ONE flow (a same-flow race) return the SAME
            // key — the second would otherwise orphan the first's proofs.
            const storeKey = `key:flow:${params.flow_id}`;
            const existing = await this.#storage.get(storeKey);
            if (existing) {
                try {
                    return { jwk: publicOf(JSON.parse(existing)) };
                }
                catch { /* unreadable: a fresh key below */ }
            }
            const key = await this.#generateKey(storeKey);
            return { jwk: publicOf(key) };
        }
        return { jwk: publicOf(await this.#keyFor(params.flow_id, params.credential_configuration_id, params.key_id)) };
    }
    /** The match ask through the seam: the capture always runs (the
     *  presenter's inputs); the page's match answers when present, the
     *  seam's default (the first stored credential each query's own
     *  filter accepts) otherwise. */
    async #hostMatch(params) {
        const captured = await this.#presenter?.match(params.flow_id, params);
        if (this.#opts.ui?.match)
            return await this.#opts.ui.match(params);
        return captured ?? { selections: [] };
    }
    /** The vp ask through the seam: the presenter's answer, in the
     *  engine's VpResult shape ({vp_token} or {refusal:{code}}). The
     *  presenter's refusal carries its cause — the `presenter-refusal`
     *  onEvent surfaces it (the page can tell a seed-less record from a
     *  load blip; the engine gets the allowlisted code alone, never the
     *  presenter's internals). */
    async #hostVp(params) {
        const port = this.#presenter;
        if (!port)
            throw new Error("the presenter seam is not configured");
        const answer = await port.vp(params.flow_id, params);
        if (!("vp_token" in answer)) {
            this.#opts.onEvent?.({
                type: "presenter-refusal",
                flowId: params.flow_id,
                code: answer.refusal.code,
                cause: answer.refusal.cause,
                message: answer.refusal.message,
            });
            return { refusal: { code: answer.refusal.code } };
        }
        return answer;
    }
    /** The device key's ES256 over raw bytes — the zkp presenter's
     *  dataToSign (the same custody #hostSign serves the engine's asks). */
    async #signWithDeviceKey(bytes) {
        const jwk = await this.#keyFor();
        const cryptoKey = await crypto.subtle.importKey("jwk", jwk, { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
        const signature = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, cryptoKey, bytes);
        return new Uint8Array(signature);
    }
    async #generateKey(storeKey) {
        const pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
        const jwk = (await crypto.subtle.exportKey("jwk", pair.privateKey));
        jwk.alg = "ES256";
        jwk.use = "sig";
        await this.#storage.put(storeKey, JSON.stringify(jwk));
        return jwk;
    }
    // ── The deferred onboarding: the storage migration ─────────────────────
    /**
     * Migrate to a new storage backend — the unencrypted → passkey-
     * encrypted swap. The default backend swaps to `target` AFTER every
     * key verified against it; the wallet keeps working throughout, and a
     * failure leaves the source intact (the report names the key).
     */
    async migrate(target) {
        const report = await migrateWalletStorage(this.#storage, target);
        if (!report.failed)
            this.#storage = target;
        return report;
    }
    /**
     * A5: the lifecycle the library owed. Best-effort: the session closes
     *  on the engine (a transport that already died is not an error), the
     *  pending flows reject (a page tearing down mid-flow hears it), and a
     *  later call re-creates the engine — dispose is a stop, not a tomb.
     */
    async dispose() {
        const engine = this.#engine;
        this.#engine = null;
        this.#ready = null;
        const pending = [...this.#pending.values()];
        this.#pending.clear();
        for (const entry of pending) {
            entry.reject(new Error("the wallet was disposed"));
        }
        if (engine) {
            const sessionId = this.#sessionId;
            await engine.request("wmp.session.close", {
                wmp: { session_id: sessionId, version: "0.1" },
                reason: "complete",
            }).catch(() => {
                /* already gone: the close is best-effort */
            });
        }
    }
    /**
     * Adopt a permanent wallet: the page's mini-wallet moves onto a
     * go-wallet-backend — the ask ("add a permanent wallet?"), the
     * passkey (the AS's WebAuthn registration, the page's ceremony), the
     * credential MOVE (the migration contract: copy, verify, then wipe
     * the local copy), and from then on the wallet's authz is the
     * backend's PDP-proxy. Every UI decision is the page's callbacks.
     *
     * The private-data cipher is the pluggable slot for the private-data
     * library (the passkey's PRF-derived key wrapping the blob) — the
     * NullCipher until it lands, the same accepted posture as the
     * unencrypted localStorage phase, upgraded to a server-side account.
     */
    async adopt(options) {
        const target = options.target === undefined && this.#opts.backend
            ? new GoWalletBackendTarget(this.#opts.backend.url, this.#opts.backend.tenantId)
            : typeof options.target === "string"
                ? new GoWalletBackendTarget(options.target)
                : options.target;
        const modal = options.modal ?? null;
        // Everything from HERE on lives inside the try: the overlay is mounted,
        // so a rejected ask — or a throwing credentials() — must close it, never
        // leave it stuck on the page.
        try {
            const credentials = await this.credentials();
            const ask = { credentials, backend: target.backend };
            // BOTH ask, and BOTH must consent: the page's ask is a veto even when
            // a modal renders beside it (a page returning false is never overridden
            // by the modal's buttons — the promise only settles after the modal's
            // answer too, so a declined modal closes the ask, not a race).
            const go = modal
                ? (await Promise.all([options.ui.ask(ask), modal.ask(ask)])).every(Boolean)
                : await options.ui.ask(ask);
            if (!go) {
                modal?.declined();
                return null;
            }
            modal?.passkey();
            // The passkey: the AS's begin/finish around the page's ceremony.
            const { account } = await target.registerPasskey(options.ui);
            // The move: the migration contract onto the backend's storage.
            const cipher = options.cipher ?? new NullCipher();
            modal?.moving(credentials.map((c) => c.key));
            const report = await this.migrate(target.storage(cipher));
            if (report.failed) {
                modal?.failed(report.failed);
                return { account, keys: report.keys, failed: report.failed };
            }
            // The authz of the adopted configuration: the backend's PDP-proxy
            // carries the SESSION's token now (the adopt's continuity — the
            // pre-registration token's job ended with the user's arrival).
            const factory = target.sessionToken?.();
            this.#sessionToken = typeof factory === "function" ? factory : undefined;
            if (this.#opts.backend) {
                this.#opts = { ...this.#opts, backend: { ...this.#opts.backend, url: target.backend } };
            }
            else {
                this.#opts = { ...this.#opts, backend: { url: target.backend } };
            }
            this.#opts.onEvent?.({ type: "adopted", account, backend: target.backend });
            modal?.done({ account, backend: target.backend, keys: report.keys });
            return { account, keys: report.keys };
        }
        catch (error) {
            modal?.close();
            throw error;
        }
    }
}
// ── The helpers ─────────────────────────────────────────────────────────────
function publicOf(jwk) {
    const out = { ...jwk };
    delete out.d;
    // The private export's key_ops says ["sign"] — a public JWK advertising
    // sign-only makes every verifier refuse to verify with it (found on
    // the wire: the issuer's invalid_proof, "JWK key_ops does not include
    // verify"). The public half carries no key_ops at all.
    delete out.key_ops;
    return out;
}
/** The `code` of the presenter's thrown refusal shape (`{error_code, kind,
 *  code}`), else the error's message. */
function refusalCode(err) {
    const code = err?.code;
    if (typeof code === "string")
        return code;
    return err instanceof Error ? err.message : String(err);
}
/** The browser fetch adapted to the engine's port — the shape the
 *  published .d.ts documents (the flat [name, value, ...] headers). */
function defaultFetch() {
    return async (request) => {
        const req = request;
        const headers = {};
        for (let i = 0; i + 1 < req.headers.length; i += 2) {
            headers[req.headers[i]] = req.headers[i + 1];
        }
        const init = { method: req.method, headers };
        // The port sends body: null on bodyless requests (the fetch API
        // refuses a body on GET/HEAD), and its bodies are BYTE ARRAYS —
        // fetch stringifies a bare array comma-joined, so the bytes must
        // cross as bytes.
        if (req.body != null && req.method !== "GET" && req.method !== "HEAD") {
            init.body = typeof req.body === "string" ? req.body : new Uint8Array(req.body);
        }
        const response = await fetch(req.url, init);
        const flat = [];
        response.headers.forEach((value, name) => flat.push(name, value));
        // The port's body is BYTES (the engine's Vec<u8>), not text.
        const text = await response.text();
        const body = Array.from(new TextEncoder().encode(text));
        return {
            status: response.status,
            headers: flat,
            body,
        };
    };
}
