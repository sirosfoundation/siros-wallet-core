// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
// Run from the core root after make npm-pkg sdk-fixture.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import init, { authzenEvaluation, createMatcher, proofSeed, verifyIssued, verifyIssuanceBatch, WasmEngine } from "../../../target/npm-pkg/engine_adapter_wasm.js";
import { wording } from "../../../target/npm-pkg/wording.js";

const read = file => readFileSync("target/sdk-fixture/" + file);
const data = read("personal-id.sd-jwt").toString();
const query = read("query.json").toString();
const key = await crypto.subtle.importKey("pkcs8", read("test-signer.pk8"),
    { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
await init({ module_or_path: readFileSync("target/npm-pkg/engine_adapter_wasm_bg.wasm") });
// OpenID4VCI Appendix A.2. The credential, holder and issuer all have to
// agree with the reviewed offer before an application may store any copy.
const licence = read("driving-licence.mdoc").toString();
const issuerId = "https://issuer.example/tenant";
const configuration = { id: "licence", format: "mso_mdoc", doc_type: "org.iso.18013.5.1.mDL" };
const proof = { key_id: "holder", thumbprint: read("driving-licence.thumbprint").toString() };
const decisions = [];
let trusted = true;
const network = {
    fetch: async () => assert.fail("IssuerSigned has its own chain"),
    pdp: { evaluate: async request => {
        decisions.push(authzenEvaluation(request));
        return { trusted };
    } },
};
function receive(credential = licence, subject = issuerId, offer = configuration, binding = proof) {
    return verifyIssued(subject, offer, [credential], [binding], network);
}
assert.deepEqual(await receive(), [proof]);
const [decision] = decisions;
assert.equal(decision.action.name, "mdoc-issuer-auth");
assert.equal(decision.subject.id, issuerId);
assert.equal(decision.resource.type, "x5c");
assert.equal(decision.resource.key.length, 2);
assert.equal(decision.context.doc_type, configuration.doc_type);
const corrupt = Buffer.from(licence, "base64url");
corrupt[corrupt.length - 1] ^= 1;
await assert.rejects(receive(corrupt.toString("base64url")));
await assert.rejects(receive(licence, "https://issuer.example/other"));
await assert.rejects(receive(licence, issuerId, { ...configuration, doc_type: "other" }));
await assert.rejects(receive(licence, issuerId, configuration, { ...proof, thumbprint: "other" }));
assert.equal(decisions.length, 1, "Invalid local evidence never reaches the trust service");
trusted = false;
await assert.rejects(receive());
assert.equal(decisions.length, 2);
const now = Date.now;
try {
    // Mobile and browser hosts use the same fixed and item-layout credentials.
    Date.now = () => Date.UTC(2026, 10, 18);
    trusted = true;
    for (const [id, doc_type] of [["nym", "eu.europa.ec.eudi.nym_auth.1"], ["nym-pid", "eu.europa.ec.eudi.pid.1"]]) {
        const copy = read(id + ".mdoc").toString();
        const key = { key_id: id, thumbprint: read(id + ".thumbprint").toString() };
        assert.deepEqual(await receive(copy, issuerId, { ...configuration, id, doc_type }, key), [key]);
        const entries = JSON.parse(read(id + ".auxiliary.json"));
        const approved = { ...configuration, id, doc_type };
        const batch = {
            credential_configuration_id: id, format: approved.format, proof_keys: [key],
            credentials: [{ data: copy }], protected: { encrypted: true, auxiliary_data: entries },
        };
        const checked = await verifyIssuanceBatch(issuerId, approved, batch, network);
        assert.deepEqual(checked, {
            credential_configuration_id: id, format: approved.format,
            credentials: [{ data: copy, key_id: id, auxiliary_data: entries }],
        });
        batch.protected.encrypted = false;
        await assert.rejects(verifyIssuanceBatch(issuerId, approved, batch, network),
            error => error === "issuance_failed");
        const seed = proofSeed(copy, entries);
        assert.equal(Buffer.from(seed).toString("base64url"), entries[0].opening);
        seed.fill(0);
    }
    Date.now = now;
    // The MSO expires while waiting for the issuer trust decision.
    await assert.rejects(verifyIssued(issuerId, configuration, [licence], [proof], {
        ...network, pdp: { evaluate: async () => {
            Date.now = () => Date.UTC(2035, 0, 1);
            return { trusted: true };
        } },
    }));
    assert.notEqual(Date.now, now, "The document must be valid before the trust call");
} finally {
    Date.now = now;
}

const inventory = createMatcher();
const ids = ["1", "2"];
inventory.register(ids.map(id => ({ id, format: "dc+sd-jwt", data, key_id: "key" })));
const current = {
    instances: ids.map(id => ({ id, status: "signature", key_id: "key", algorithm: "ES256" })),
    settings: { wording: wording(["sv-SE"]) },
};
assert.deepEqual(inventory.match(query, current).candidates[0].ids, ids);
const request = {
    protocol: "openid4vp-v1-unsigned", verifiedOrigin: "https://verifier.example",
    data: JSON.stringify({ response_type: "vp_token", response_mode: "dc_api", nonce: "xyz", dcql_query: JSON.parse(query) }),
    selection: [{ queryIndex: 0, credentialId: "2" }],
};
const events = [];
let decline = true;
const engine = new WasmEngine({
    fetch: async () => assert.fail("Unexpected network call"),
    pdp: { evaluate: async () => ({ trusted: true }) },
    host: {
        wallet: async () => inventory.read(current),
        review: async screen => {
            events.push("review");
            assert.equal(screen.ui_labels.affirmative_action_label, "Dela");
            const slot = screen.plans[0].slots[0];
            assert.deepEqual(slot.options.map(option => option.credential_id), ["2"]);
            if (decline) throw { declined: true };
            return { plan: 0, slots: [slot.selected] };
        },
        authentication: async () => {
            events.push("authenticate");
            return { completed_at: Math.floor(Date.now() / 1000), factors: [
                { category: "knowledge", method: "pin", length: 6 }, { category: "possession", holder: "software" },
            ] };
        },
        sign: async ({ key_id, to_sign }) => {
            events.push("sign " + key_id);
            const bytes = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key, new Uint8Array(to_sign));
            return { signature: [...new Uint8Array(bytes)] };
        },
        act: async () => ({ act: "dismiss" }),
    },
});
const wallet = engine.wallet("alice");
try {
    assert.equal((await wallet.present(request)).status, "cancelled");
    assert.deepEqual(events, ["review"]);
    decline = false;
    const outcome = await wallet.present(request);
    assert.deepEqual(events, ["review", "review", "authenticate", "sign 2"]);
    assert.equal(outcome.status, "presented");
    assert.deepEqual(outcome.credential_ids, ["2"]);
    assert.equal(outcome.delivery.channel, "dc_api");
    const { identity: [token] } = outcome.delivery.response.vp_token;
    const [issuer, disclosure, binding] = token.split("~");
    const decode = value => JSON.parse(Buffer.from(value, "base64url"));
    assert.deepEqual(decode(disclosure).slice(1), ["given_name", "Erika"]);
    const [header, payload, signature] = binding.split(".");
    const jwk = decode(issuer.split(".")[1]).cnf.jwk;
    const holder = await crypto.subtle.importKey("jwk", jwk, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
    assert(await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, holder,
        Buffer.from(signature, "base64url"), Buffer.from(header + "." + payload)));
    assert.equal(decode(payload).aud, "origin:https://verifier.example");
    assert.equal(decode(payload).nonce, "xyz");
    inventory.remove("2");
    assert.notEqual((await wallet.present(request)).status, "presented");
    assert.equal(events.length, 4, "A removed choice must not become the other copy");

    // Match the bank subtype against the base VCT. Supplying the parent later must
    // refresh the existing registration and make the payment reviewable.
    const bank = JSON.parse(read("payment.json"));
    const records = [{ id: "1", format: "dc+sd-jwt", data: bank.credential, key_id: "key" }];
    const types = [bank.metadata, bank.base].map(text => ({ key: JSON.parse(text).vct, text }));
    const payment = () => inventory.matchDcApi("openid4vp-v1-signed", bank.request, request.verifiedOrigin, current);
    inventory.register(records, { types: types.slice(0, 1) });
    assert.equal(payment().satisfiable, false);
    inventory.register(records, { types });
    assert.deepEqual(payment().candidates, [{ query: "pay", ids: ["1"] }]);
} finally {
    wallet.free();
    engine.free();
    inventory.free();
}
