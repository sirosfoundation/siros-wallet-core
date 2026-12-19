// Test-only host for tests/v2.rs. Serves the two local builds and accepts a synthetic fixture on stdin.
import { createECDH } from "node:crypto";
import { readFileSync } from "node:fs";
import { readFile } from "node:fs/promises";
import { createServer } from "node:http";
import { createRequire } from "node:module";

const name = process.argv[2];
const browserType = createRequire(import.meta.url)("playwright")[name];
const bundled = name === "firefox";
const target = new URL("../../target/", import.meta.url);
const { sources } = (await import(new URL("npm-pkg/wording.js", target))).wording();
const server = createServer(async ({ url }, res) => {
  if (url === "/") return res.writeHead(200, {"content-type": "text/html"}).end("<!DOCTYPE html><title>Wallet test</title>");
  if (!/^\/(npm-pkg|zkp-v2\/(bundled|slim))\/(?:[a-z_]+\.js|[a-z_]+\.wasm|circuits\/[a-z_0-9]+\.lfa2\.zst)$/.test(url)) {
    return res.writeHead(404).end();
  }
  res.setHeader("content-type", url.endsWith(".js") ? "text/javascript" : url.endsWith(".wasm") ? "application/wasm" : "application/octet-stream");
  try { res.end(await readFile(new URL(url.slice(1), target))); }
  catch { res.writeHead(404).end(); }
});

const fixture = JSON.parse(readFileSync(0));
const p256 = createECDH("prime256v1");
p256.setPrivateKey(Buffer.from(fixture.key, "base64url"));
const pub = p256.getPublicKey();
const jwk = { kty: "EC", crv: "P-256", d: fixture.key, x: pub.subarray(1,33).toString("base64url"), y: pub.subarray(33).toString("base64url") };
const browser = await browserType.launch({executablePath: process.env[name.toUpperCase() + "_BIN"]});
try {
  await new Promise(resolve => server.listen(0, "127.0.0.1", resolve));
  const page = await browser.newPage({ viewport: null });
  await page.goto("http://127.0.0.1:" + server.address().port);
  const result = await page.evaluate(async ({ fixture: f, sources, jwk, bundled }) => {
    const { default: init, createMatcher, proofSeed, WasmEngine } = await import("/npm-pkg/engine_adapter_wasm.js");
    const { createZkpProver } = await import(bundled ? "/zkp-v2/bundled/index.js" : "/zkp-v2/slim/index.js");
    await init();
    Date.now = () => f.clock * 1000;
    const matcher = createMatcher();
    const events = [];
    let loads = 0, response, elapsed;
    const prover = createZkpProver(bundled ? {} : { loadCircuit: async descriptor => {
      if (++loads !== 1 || Object.keys(descriptor).sort().join() !== "file,size,system") throw Error("unexpected circuit request");
      const bytes = await fetch("/zkp-v2/bundled/circuits/" + descriptor.file);
      return new Uint8Array(await bytes.arrayBuffer());
    }});
    const key = await crypto.subtle.importKey("jwk", jwk, {name:"ECDSA", namedCurve:"P-256"}, false, ["sign"]);
    matcher.register([{ id:"nym", format:"mso_mdoc", data:f.credential, key_id:"key" }]);
    const current = {
      instances: [{id:"nym", status:"signature", key_id:"key", algorithm:"ES256"}],
      settings: {wording:{locales:["en"], sources}, proofs:true, proof_systems:prover.proofSystems, proof_credentials:["nym"]}
    };
    async function http({url,method,body}) {
      const ok = (type, text) => ({status:200, headers:["content-type",type], body:Array.from(new TextEncoder().encode(text))});
      if (url === f.requestUri && method === "GET") return ok("application/oauth-authz-req+jwt", f.request);
      if (url !== f.responseUri || method !== "POST" || response) throw Error("unexpected delivery");
      response = new URLSearchParams(new TextDecoder().decode(Uint8Array.from(body))).get("response");
      events.push("post");
      return ok("application/json","{}");
    }
    let seedBytes, jobBytes;
    const host = {
      proofSystems: prover.proofSystems,
      wallet: async () => matcher.read(current),
      review: async screen => {
        events.push("review");
        const slot = screen.plans[0].slots[0];
        if (slot.options[0].credential_id !== "nym" || slot.options[0].format !== "zkp_req") throw Error("selection");
        return {plan:0, slots:[slot.selected]};
      },
      authentication: async () => {
        events.push("authenticate");
        return {completed_at:f.clock, factors:[{category:"knowledge",method:"pin",length:6},{category:"possession",holder:"software"}]};
      },
      seed: async id => {
        if (id !== "nym" || events.join() !== "review,authenticate") throw Error("seed order");
        events.push("seed");
        seedBytes = proofSeed(f.credential, f.auxiliary);
        return seedBytes;
      },
      sign: async ({to_sign,algorithm,key_id}) => {
        if (algorithm !== "ES256" || key_id !== "nym") throw Error("key");
        events.push("sign");
        const signature = await crypto.subtle.sign({name:"ECDSA", hash:"SHA-256"}, key, new Uint8Array(to_sign));
        return {signature:Array.from(new Uint8Array(signature))};
      },
      prove: async job => {
        events.push("prove");
        jobBytes = job;
        const start = performance.now();
        const answer = await prover.prove(job);
        elapsed = Math.round(performance.now() - start);
        return answer;
      },
      act: async () => ({act:"dismiss"})
    };
    const engine = new WasmEngine({host,fetch:http,pdp:{evaluate:async()=>({trusted:true})},now:()=>f.clock});
    const wallet = engine.wallet("alice");
    try {
      const outcome = await wallet.present(f.link);
      if (outcome.status !== "presented" || events.join() !== "review,authenticate,seed,sign,prove,post" ||
          !response || loads !== Number(!bundled)) throw Error("incomplete presentation");
      for (const buffer of [seedBytes, jobBytes]) {
        if (buffer.byteLength && buffer.some(byte => byte !== 0)) throw Error("retained proof input");
      }
      return {response, elapsed};
    } finally { wallet.free(); engine.free(); matcher.free(); prover.close(); }
  }, {fixture, sources, jwk, bundled});
  console.error(name, browser.version(), result.elapsed, "ms");
  process.stdout.write(result.response);
} finally { await browser.close(); server.close(); }
