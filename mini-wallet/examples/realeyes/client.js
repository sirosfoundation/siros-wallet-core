// The realeyes example page — the PHONE WALLET beside the demo-web: the
// presenter's laptop shows the demo page, and this phone's ONE primary
// action scans its QR codes (the issuance offer, the verification
// request). The UI stays deliberately terminal-simple: the message area
// carries all flow state, the presence badge says whether a nym_auth
// credential is here — presence only, NEVER a claim or a value — and
// the page owns every decision (the consent answers true for the
// harness; a real page asks its person).
//
// The wallet is ONE instance at module scope: both legs (receive,
// present) share the engine, the storage and the presenter — the
// storage is this browser's localStorage, so the credential persists
// across reloads and the presence badge finds it at page load.

import { MiniWallet, LocalStorageWalletStorage, DemoAlwaysTrustedPlugin } from "/lib/index.js";
import init, { WasmEngine } from "/engine2/engine_adapter_wasm.js";

const out = document.getElementById("out");
const presence = document.getElementById("presence");

const log = (text) => {
  out.textContent = text;
  console.log("[flow]", text);
};

/** The friendly failure line — the same shape both legs catch with. */
const failure = (e) =>
  `the flow stopped: ${e && e.data ? JSON.stringify(e).slice(0, 700) : (e && e.message ? e.message : JSON.stringify(e).slice(0, 700))}`;

// The issuer/verifier the QRs name. Every engine request (the offer,
// the metadata, the token, the credential, the request object, the
// JARM) crosses the page's fetch and lands on this harness's proxy —
// the browser cannot reach the origins directly (CORS).
const ISSUER = "https://sirosid-realeyes-siros-issuer.fly.dev";
const VERIFIER = "https://sirosid-realeyes-siros-verifier.fly.dev";
const pageFetch = async (request) => {
  const req = request;
  const headers = {};
  for (let i = 0; i + 1 < req.headers.length; i += 2) headers[req.headers[i]] = req.headers[i + 1];
  const rewritten = (u) => u.startsWith(ISSUER)
    ? "/api/issuer" + u.slice(ISSUER.length)
    : u.startsWith(VERIFIER) ? "/api/verifier" + u.slice(VERIFIER.length) : u;
  const url = rewritten(req.url);
  // The POST bodies stay the engine's bytes; the verifier's response
  // to the presentation (the JARM) posts to the response_uri inside
  // the signed request — the rewrite carries it through the proxy.
  const init = { method: req.method, headers };
  // The engine's port sends body: null on bodyless requests (the
  // fetch API refuses a body on GET/HEAD), and its bodies are BYTE
  // ARRAYS - fetch stringifies a bare array comma-joined, so the
  // bytes must cross as bytes.
  if (req.body != null && req.method !== "GET" && req.method !== "HEAD") {
    init.body = typeof req.body === "string" ? req.body : new Uint8Array(req.body);
  }
  let response;
  try {
    response = await fetch(url, init);
    console.log("[pageFetch]", req.method, url, "->", response.status, "| body type:", typeof req.body, "| rewritten:", req.url.slice(0, 60));
  } catch (fetchError) {
    console.warn("[pageFetch] THREW:", req.method, req.url.slice(0, 80), "|", String(fetchError));
    throw fetchError;
  }
  const flat = [];
  response.headers.forEach((value, name) => flat.push(name, value));
  // The port's body is BYTES (the engine's Vec<u8>), not text.
  const body = Array.from(new TextEncoder().encode(await response.text()));
  return { status: response.status, headers: flat, body };
};

// The ONE wallet — the wasm engine behind the localStorage storage,
// every UI decision delegated to this page.
const wallet = new MiniWallet({
  // The storage: this browser's localStorage — unencrypted for now; a
  // passkey migrates it later without losing anything.
  storage: new LocalStorageWalletStorage("realeyes-example"),
  fetch: pageFetch,
  // The trust layer — the DEMO SHIM for the INITIAL issuance
  // (DemoAlwaysTrustedPlugin — the demo shim names itself; a real
  // deployment brings the authzen client or the backend's PDP-proxy). The backend
  // configuration flips this to gdc's PDP-proxy the moment
  // go-wallet-backend#566's pre-registration tenant token ships
  // (the slot is wired below); post-adopt the session's token
  // carries the evaluations either way.
  pdp: new DemoAlwaysTrustedPlugin(),
  // ALL UI delegated: the consent is this page's answer (the harness
  // says yes; a real page asks).
  ui: { consent: async (p) => { console.log("[consent]", JSON.stringify(p).slice(0, 200)); return { consented: true }; } },
  // The zkp presenter: the browser proving wasm + the circuits the
  // page serves. The CONSENT above stays this page's; the vp ask (the
  // construction) is the library's default over the seam.
  presenter: {
    wasmUrl: "/presenter/siros_zkp_req_wasm.js",
    circuitsUrl: "https://api.circuits.siros.org/v1/artifacts/sha256/6c4b96ed431ee547a3a2e5b62621943a9a0a44646267653bf2db0fcc269b5c3b",
  },
  wasmUrl: "/engine2/engine_adapter_wasm_bg.wasm",
  // The engine module, loaded the page's way (a URL import here; a
  // bundler resolves the package name in a real app).
  engine: { init, WasmEngine },
  onEvent: (e) => {
    if (e.type === "progress") log(`… ${e.step}`);
  },
});

// ── The presence badge: presence only, never a value ──────────────────────
// Checked at page load (the localStorage wallet persists) and refreshed
// after every receive and present — the badge says a nym_auth credential
// is HERE, nothing about its contents.
const refreshPresence = async () => {
  try {
    const list = await wallet.credentials();
    const on = list.length > 0;
    presence.classList.toggle("on", on);
    presence.textContent = on ? "nym_auth ✓" : "no credential yet";
  } catch (e) {
    presence.classList.remove("on");
    presence.textContent = "credential check failed";
    console.warn("[presence]", e);
  }
};
refreshPresence();

// ── The receive leg: the offer into the page's wallet ────────────────────
// The cross-device path (a scanned offer) and the page's own mint land
// here alike. NO credential display: the flow's result validates the
// record exists, the badge carries the presence, and nothing else
// renders — never a claim, never a value.
const receiveLeg = async (offerUri) => {
  log("receiving into the mini-wallet…");
  const result = await wallet.receiveCredential(offerUri);
  const list = await wallet.credentials();
  if (!list.length) throw new Error(`the flow completed with no credential: ${JSON.stringify(result).slice(0, 300)}`);
  await refreshPresence();
  log("the credential received — stored in this browser. The adopt runs as a modal…");

  // The permanent-wallet arc: the ask (this page's), the passkey (the
  // browser's real WebAuthn ceremony over gdc's AS), the move (the
  // migration contract onto gdc's private-data store). The backend
  // rides the page's proxy (the browser cannot cross-origin it); a
  // real deployment serves the page from the backend's own origin or
  // its CORS list. The demo's hardened deployment serves NO /api/backend
  // route: the decline below is the verified demo outcome — the
  // credential STAYS in the page's wallet.
  let adopt = null;
  try {
    adopt = await wallet.adopt({
      target: new (await import("/lib/index.js")).GoWalletBackendTarget("/api/backend", "default"),
      // The adopt's modal is THIS PAGE'S renderer (the library ships no
      // UI — every string and style is the host's, per the design brief).
      // The ceremony stays the browser's own prompt.
      modal: (await import("/adopt-modal.mjs")).renderAdoptModal(),
      ui: {
        ask: async () => true,
        create: (options) => navigator.credentials.create(options),
      },
    });
  } catch (e) {
    // The adopt is the PASSKEY arc: an origin that cannot mint passkeys
    // (the local harness's 127.0.0.1) declines it — the credential
    // STAYS in the page's wallet either way.
    log(`the adopt did not complete (${e && e.message ? e.message : "no detail"}) — the credential stays in the page's wallet.`);
    await refreshPresence();
    return;
  }
  if (!adopt) {
    log("done — the credential stays in the page's wallet (the adopt declined).");
  } else if (adopt.failed) {
    log(`the adopt's move failed at ${adopt.failed} — the page's wallet is intact.`);
  } else {
    log(`done — a permanent wallet on the gdc backend holds the credential (${adopt.keys.length} records moved; the wallet's authz is now the backend's PDP-proxy).`);
  }
  await refreshPresence();
};

// ── The present leg, scanned: the laptop's verification QR ───────────────
// The demo-web minted the session ON THE LAPTOP — its page shows the
// verdict, so this phone only presents. The engine fetches the request
// object through the page's proxy (the QR's request_uri), proves over
// 18 zero-knowledge, and posts the JARM through the same proxy.
const presentScanned = async (authorizationRequest) => {
  log("presenting — the engine fetches the request the laptop minted, the wasm proves…");
  await wallet.present(authorizationRequest);
  await refreshPresence();
  log("the proof submitted — the verdict shows on the demo screen.");
};

// ── The present leg, self-contained: the page's own proof leg ─────────────
// The no-second-screen path's proof half: the page mints the verifier's
// request through its own /api/verify/start (the catalog's preset dcql,
// never a reconstruction), presents it, and polls its own session for
// the verdict.
const presentSelf = async () => {
  log("minting the verifier's request (the page's own proof leg)…");
  const minted = await fetch("/api/verify/start", { method: "POST" }).then((r) => r.json());
  if (!minted.authorization_request) throw new Error(`the mint gave no request: ${JSON.stringify(minted).slice(0, 200)}`);
  log("presenting — the engine fetches the request, the wasm proves…");
  await wallet.present(minted.authorization_request);
  log("the proof submitted; awaiting the verifier's verdict…");
  for (let i = 0; i < 60; i += 1) {
    await new Promise((resolve) => setTimeout(resolve, 1500));
    const status = await fetch(`/api/verify/session/${encodeURIComponent(minted.session_id)}/status`).then((r) => r.json());
    if (status.status === "done") {
      const result = await fetch(`/api/verify/session/${encodeURIComponent(minted.session_id)}/complete`);
      const type = result.headers.get("content-type") || "";
      if (type.includes("application/json")) {
        const r = await result.json();
        const rows = (r.predicates ?? []).map((p) => `  ${p.fn_id}${p.config ? ` (${p.config})` : ""}: ${typeof p.result === "boolean" ? String(p.result) : String(p.result).slice(0, 24) + "…"}`).join("\n");
        log(`VERIFIED — the zero-knowledge answer:\n${rows}\nproof system: ${r.proof_system ?? "?"}`);
      } else {
        log("VERIFIED — the verifier's own result page (see the relay).");
      }
      await refreshPresence();
      return;
    }
    if (["failed", "expired", "unknown"].includes(status.status)) {
      log(`the presentation ${status.status}${status.description ? `: ${status.description}` : ""}.`);
      return;
    }
  }
  log("the verifier did not answer in time.");
};

// ── The no-second-screen flow: the page's own demo, no laptop needed ──────
// Today's self-contained arc, whole: the integrator mint, the receive,
// then the page's own verify/start + present + poll.
const selfContained = async () => {
  try {
    log("minting the offer through the page's issuer flow (the integrator mint)…");
    const minted = await fetch("/api/mint", { method: "POST" }).then((r) => r.json());
    if (!minted.offer_uri) throw new Error(`the mint gave no offer: ${JSON.stringify(minted).slice(0, 200)}`);
    log(`the offer: ${minted.offer_uri.slice(0, 60)}…`);
    await receiveLeg(minted.offer_uri);
    await presentSelf();
  } catch (e) {
    log(failure(e));
  }
};

// ── The scheme routing: what the scan hands the page ──────────────────────
// demo-web's issuance card renders an openid-credential-offer://
// wallet_redirect (the offer rides credential_offer_uri); its
// verification card renders openid4vp:// (client_id + request_uri).
// Anything else is not this demo's QR.
const routeUri = async (text) => {
  try {
    const value = String(text ?? "").trim();
    const scheme = /^([a-zA-Z][a-zA-Z0-9+.-]*):/.exec(value)?.[1]?.toLowerCase() ?? "";
    if (scheme === "openid-credential-offer") {
      // The offer rides the credential_offer_uri query member — the
      // wallet's receive path takes it verbatim.
      const query = value.slice(value.indexOf("?") + 1);
      const offer = new URLSearchParams(query).get("credential_offer_uri");
      if (!offer || !/^https?:/i.test(offer)) {
        log(`that QR is an offer but carries no credential_offer_uri — not a demo QR? (got ${value.slice(0, 60)}…)`);
        return;
      }
      log(`a credential offer — receiving ${offer.slice(0, 48)}…`);
      await receiveLeg(offer);
      return;
    }
    if (scheme === "openid4vp") {
      // The whole URI is the authorization request (client_id +
      // request_uri): the wallet's present path fetches and verifies it.
      log(`a verification request — proving over 18 at the verifier…`);
      await presentScanned(value);
      return;
    }
    log(`not a demo QR — this wallet scans the demo's offer and verification codes (got "${value.slice(0, 40)}…").`);
  } catch (e) {
    log(failure(e));
  }
};

// ── The ONE button: the scan modal ────────────────────────────────────────
// The wallet's iconic action. The modal (this example's own, mirroring
// adopt-modal.mjs's pattern — the library ships no UI) owns the camera,
// the paste fallback and the no-second-screen link; decoded and pasted
// text hands to routeUri, the mint link to selfContained.
document.getElementById("scan").addEventListener("click", async () => {
  const { renderScanModal } = await import("/scan-modal.mjs");
  renderScanModal({ onUri: routeUri, onSelfMint: selfContained });
});