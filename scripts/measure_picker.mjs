// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
// Runs the shipped WASM with the Android Credential Manager host ABI.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";

const [script, file, mode] = process.argv.slice(1);
const wasm = readFileSync(file);
const query = {
    id: "q1", format: "mso_mdoc", meta: { doctype_value: "org.iso.18013.5.1.mDL" },
    claims: [{ path: ["org.iso.18013.5.1", "age_over_18"] }],
};
const base64 = value => Buffer.from(JSON.stringify(value)).toString("base64url");
// Only the wallet verifies signatures. This fixture uses an empty signature.
const token = [
    base64({ alg: "ES256", typ: "oauth-authz-req+jwt" }),
    base64({
        client_id: "x509_san_dns:verifier.example", response_mode: "dc_api.jwt",
        response_type: "vp_token", nonce: "n-0S6_WzA2Mj", expected_origins: ["https://verifier.example"],
        dcql_query: { credentials: [query] }, client_metadata: { jwks: { keys: [] } },
    }),
    Buffer.alloc(64).toString("base64url"),
].join(".");
const ageRequest = Buffer.from(JSON.stringify({
    requests: [{ protocol: "openid4vp-v1-signed", data: { request: token } }],
}));

function run(snapshot, compiled, audit = false, request = ageRequest) {
    const payments = [];
    const unrelated = snapshot.indexOf(Buffer.alloc(1024, 0x2b));
    let memory, calls = 0, reads = 0, bytes = 0, entries = 0, fields = 0, overlap = 0;
    const view = () => Buffer.from(memory.buffer);
    const string = ptr => view().toString("utf8", ptr, view().indexOf(0, ptr));
    const host = {
        credman: {
            GetWasmVersion(p) { calls++; view().writeUInt32LE(7, p); },
            GetRequestSize(p) { calls++; view().writeUInt32LE(request.length, p); },
            GetRequestBuffer(p) { calls++; request.copy(view(), p); },
            GetCredentialsSize(p) { calls++; view().writeUInt32LE(snapshot.length, p); },
            ReadCredentialsBuffer(p, offset, length) {
                calls++;
                reads++;
                const n = snapshot.copy(view(), p, offset, offset + length);
                bytes += n;
                if (unrelated >= 0) {
                    const end = Math.min(offset + n, unrelated + 1024);
                    overlap += Math.max(0, end - Math.max(offset, unrelated));
                }
                return n;
            },
        },
        credman_v2: {
            AddEntrySet() { calls++; },
            AddPaymentEntryToSet: assert.fail,
            AddPaymentEntryToSetV2(id, merchant, title, issuer, icon, length, amount, ...tail) {
                entries++;
                const { data } = JSON.parse(string(tail.at(-3)));
                assert.equal(data.display_complete, false);
                assert.equal(data.wallet_ui_required, true);
                assert.equal(string(issuer), "Test Bank");
                assert.equal(string(tail.at(-4)), "IBAN");
                payments.push([tail.at(-1), string(merchant), string(amount)]);
            },
            AddEntryToSet(id, icon, length, title, issuer, disclaimer, warning, metadata) {
                calls++;
                entries++;
                if (!audit) return;
                assert.equal(string(id), Buffer.alloc(16, 1).toString("base64url"));
                assert.deepEqual(view().subarray(icon, icon + length), Buffer.alloc(1024, 0x1a));
                assert.equal(string(title), "Driving Licence");
                assert.equal(string(issuer), "Transportstyrelsen");
                assert.equal(disclaimer | warning, 0);
                assert.deepEqual(JSON.parse(string(metadata)), {
                    host_level: 7, display_skipped: false,
                    data: { request: 0, set: 0, slot: 0, query: 0, display_complete: false, wallet_ui_required: true },
                });
            },
            AddFieldToEntrySet(_, name, value) {
                calls++;
                fields++;
                if (audit) {
                    assert.equal(string(name), "Driving Licence");
                    assert.equal(value, 0);
                }
            },
        },
        credman_v7: {
            SetDelegationTypeForEntryInSet(_, delegation) { calls++; assert.equal(delegation, 0); },
        },
    };
    const start = performance.now();
    const instance = new WebAssembly.Instance(compiled ?? new WebAssembly.Module(wasm), host);
    memory = instance.exports.memory;
    instance.exports._start();
    const ms = performance.now() - start;
    assert.equal(entries, request === ageRequest ? 1 : 2);
    assert.equal(fields, entries);
    assert.equal(overlap, 0, "Picker read an unrelated icon");
    return { payments, ms, calls, reads, bytes, linear: memory.buffer.byteLength };
}

const input = readFileSync(0);
if (mode === "cold") {
    console.log(run(input).ms);
} else {
    const compiled = new WebAssembly.Module(wasm);
    const median = values => values.sort((a, b) => a - b)[Math.floor(values.length / 2)].toFixed(4);
    console.log("count,encode_us,wasm,snapshot,request,bytes_read,reads,calls,linear_bytes,cold_ms,warm_ms");
    for (const row of input.toString().trim().split("\n")) {
        const [count, ns, data] = row.split(" ");
        const snapshot = Buffer.from(data, "base64");
        if (count === "payment") {
            // Same credential in both slots. Only the query named by TS12 may preview
            // this unverified request. Never round a malformed amount into a valid one.
            const credentials = ["other", "pay"].map(id => ({
                id, format: "dc+sd-jwt", meta: { vct_values: ["bank"] }, claims: [{ path: ["iban"] }],
            }));
            for (const amount of [129.95, 129.951]) {
                const payment = base64({
                    type: "urn:eudi:sca:payment:1", credential_ids: ["pay"],
                    payload: { amount, currency: "EUR", payee: { name: "Shop", id: "123" } },
                });
                const data = { dcql_query: { credentials }, transaction_data: [payment] };
                const body = JSON.stringify({ requests: [{ protocol: "openid4vp-v1-unsigned", data }] });
                const { payments } = run(snapshot, compiled, false, Buffer.from(body));
                assert.deepEqual(payments, amount === 129.95 ? [[1, "Shop", "129.95 EUR"]] : []);
            }
            continue;
        }
        assert.equal(snapshot.includes(Buffer.alloc(1024, 0x2b)), count !== "1");
        const { bytes, reads, calls, linear } = run(snapshot, compiled, true);
        const cold = Array.from({ length: 21 }, () =>
            Number(execFileSync(process.execPath, [script, file, "cold"], { input: snapshot })));
        for (let n = 0; n < 10; n++) run(snapshot, compiled);
        const warm = Array.from({ length: 101 }, () => run(snapshot, compiled).ms);
        console.log([count, ns / 1000, wasm.length, snapshot.length, ageRequest.length, bytes, reads, calls,
            linear, median(cold), median(warm)].join(","));
    }
}
