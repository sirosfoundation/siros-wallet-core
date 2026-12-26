// Verify the shipped Android module against android-credman-sys/ABI.md §§2–6.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { basename } from "node:path";

const file = process.argv[2];
const bytes = readFileSync(file);
assert(bytes.length <= 400 * 1024, `Picker exceeds 400 KiB (${bytes.length} bytes)`);

// Linking against only these functions also catches accidental WASI imports.
const noop = () => {};
const { exports } = new WebAssembly.Instance(new WebAssembly.Module(bytes), {
    credman: {
        GetWasmVersion: noop,
        GetRequestSize: noop,
        GetRequestBuffer: noop,
        GetCredentialsSize: noop,
        ReadCredentialsBuffer: noop,
    },
    credman_v2: {
        AddEntrySet: noop, AddEntryToSet: noop, AddFieldToEntrySet: noop,
        AddPaymentEntryToSet: noop, AddPaymentEntryToSetV2: noop,
    },
    credman_v7: { SetDelegationTypeForEntryInSet: noop },
});
assert(exports.memory instanceof WebAssembly.Memory);
assert.equal(typeof exports._start, "function");
assert.equal(exports._start.length, 0);

console.log(`${createHash("sha256").update(bytes).digest("hex")}  ${basename(file)}`);
