// Test the built package with public rulebook vectors. No private device key is needed.
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { createHash } from "node:crypto";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";

const [directory, artifacts, mode] = process.argv.slice(2);
const url = pathToFileURL(resolve(directory, "index.js"));
const { createZkp, availablePlugins } = await import(url);
const plugins = await availablePlugins();
assert.throws(() => createZkp({ plugins: [] }), { code: "invalid_plugins" });
assert.throws(() => createZkp({ plugins: [plugins[0], plugins[0]] }), { code: "invalid_plugins" });
const bytes = hex => Uint8Array.from(Buffer.from(hex, "hex"));
const base64 = hex => Buffer.from(hex, "hex").toString("base64url");
const source = "../../../crates/siros-zkp-catalogues/src/testing/vectors/";
const realTime = Date.now;
let clock;
Date.now = () => clock;

async function roundtrip(version, item, age, channel) {
  const name = item ? "nym_auth_v0.7_item/vectors_pid.json" : "nym_auth_v0.7/nym_auth_v07_vectors.json";
  const vector = JSON.parse(await readFile(new URL(source + name, import.meta.url), "utf8"));
  const file = "nym_auth_mdoc_v07" + (item ? "_item" : "") + (age ? "_age" : "") + ".lfa2.zst";
  const folder = "longfellow-" + version + (item ? "-item" : "") + (age ? "-age" : "");
  const archive = await readFile(resolve(artifacts, folder, file));
  const system = "urn:circuits:sha256:" + createHash("sha256").update(archive).digest("hex");
  assert(plugins.includes(system), folder);
  const backend = version === "v07" ? "longfellow-libzk-v1"
    : "longfellow-libzk-v2" + (item ? "" : "-compact") + "-experimental";
  const session = vector.sessions[channel];
  const inputs = session.inputs;
  const request = {
    query: {
      id: "nym", format: "zkp_req",
      meta: { source_format: "mso_mdoc", doctype_value: vector.doc_type ?? "eu.europa.ec.eudi.nym_auth.1" },
      _req: age ? [{ fn_id: "age_check", params: { range: "16+" } }]
        : [{ fn_id: "pseudonym", return: "nym", params: { config: "known-offender-matching-ssc", ver: 1, prf: "aes-128" } }],
    },
    clientMetadata: { vp_formats_supported: { zkp_req: {
      system_id_values: [system], proof_backend_values: [backend],
    } } },
    clientId: vector.sessions.redirect.inputs.client_id, nonce: inputs.nonce,
    jwkThumbprint: base64(inputs.jwk_thumbprint),
    channel: inputs.origin ? { origin: inputs.origin } : { responseUri: inputs.response_uri },
  };
  clock = Date.parse(vector.expected.age_check.proof_time);
  const credential = { issuerSigned: base64(vector.issuer_signed_cbor), seed: bytes(vector.holder_openings.secret_seed) };
  const trust = { anchors: [bytes(vector.keys.iaca.cert_der)], maxAge: 300, skew: 10 };
  let signs = 0;
  function sign(data) {
    signs++;
    assert.deepEqual(data, bytes(session.device_sig_structure));
    return bytes(session.device_signature_r_s);
  }
  let loads = 0;
  const external = mode === "slim" || item;
  const loadCircuit = descriptor => {
    assert.deepEqual(descriptor, { system, file });
    loads++;
    if (loads === 1) return new Uint8Array(archive.length);
    return archive;
  };
  const api = createZkp({ plugins: [system], loadCircuit: external ? loadCircuit : undefined });
  const denied = createZkp({ plugins: plugins.filter(id => id !== system), loadCircuit });
  try {
    const impossible = structuredClone(request);
    if (age) impossible.query._req = [];
    impossible.query._req.push({ fn_id: "age_check", params: { range: "99+" } });
    assert.deepEqual(await api.canProve(request, credential), { compatible: true, system });
    assert.deepEqual(await api.canProve(impossible, credential),
      { compatible: false, reason: "age_out_of_range" });
    assert.equal((await denied.canProve(request, credential)).compatible, false);
    if (mode === "slim") {
      const offline = createZkp({ plugins: [system] });
      try {
        assert.deepEqual(await offline.canProve(request, credential), { compatible: true, system });
        await assert.rejects(offline.prove(request, credential, sign), { code: "circuit_loader_required" });
      } finally { offline.close(); }
    }
    await assert.rejects(api.prove(impossible, credential, sign), { code: "credential" });
    await assert.rejects(denied.prove(request, credential, sign));
    assert.equal(loads, 0);
    assert.equal(signs, 0);
    if (external) await assert.rejects(api.prove(request, credential, sign), { code: "artifact_pin" });
    assert.equal(signs, 0);
    const presentation = await api.prove(request, credential, sign);
    assert.deepEqual(credential.seed, bytes(vector.holder_openings.secret_seed));
    const verified = await api.verify(request, presentation, trust);
    assert.equal(verified.system, system);
    assert.equal(verified.ageCheck, age);
    if (age) assert.deepEqual(verified.results, {});
    else assert.equal(verified.results.nym.length, 32);
    await assert.rejects(denied.verify(request, presentation, trust), { code: "plugin_disabled" });
    await assert.rejects(api.verify({ ...request, nonce: "different-nonce" }, presentation, trust));
    await assert.rejects(api.verify(request, presentation, { ...trust, anchors: [] }));
    clock += 301000;
    await assert.rejects(api.verify(request, presentation, trust), { code: "proof_time" });
    assert.equal(loads, external ? 2 : 0);
    assert.equal(signs, 1);
    // The engine gives the same proof job to the base64url callback as to a native host.
    if (!item && (version === "v07" || age)) {
      clock -= 301000;
      const { PreparedProof } = await import(new URL("./siros_zkp_req_wasm.js", url));
      const prepared = PreparedProof.prepare(request, credential, [system]);
      try {
        const job = prepared.job(sign(prepared.dataToSign()));
        try {
          const encoded = Buffer.from(job).toString("base64url");
          const { answer } = await api.proofHost({ job: encoded });
          const presented = prepared.assemble(Buffer.from(answer, "base64url"));
          const checked = await api.verify(request, presented, trust);
          assert.equal(checked.system, system);
          assert.equal(checked.ageCheck, age);
          assert.equal(loads, external ? 2 : 0);
        } finally {
          job.fill(0);
        }
      } finally {
        prepared.free();
      }
    }
    console.log("PASS", folder, channel, external ? "external" : "bundled");
  } finally {
    api.close();
    denied.close();
  }
  await assert.rejects(api.prove(request, credential, sign), { code: "closed" });
}
try {
  for (const item of [false, true]) {
    await roundtrip("v07", item, false, item ? "dcapi" : "redirect");
    if (process.argv.includes("--v2")) {
      for (const age of [false, true]) {
        await roundtrip("v2", item, age, item === age ? "redirect" : "dcapi");
      }
    }
  }
} finally {
  Date.now = realTime;
}
