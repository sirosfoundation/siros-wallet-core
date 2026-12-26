// From the repository root, after provisioning the pinned artifacts:
// node proving/siros-zkp-req-wasm/npm/package.mjs <package-directory>
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";

import { pathToFileURL } from "node:url";

const dir = resolve(process.argv[2]);
const read = file => readFileSync(file, "utf8");
const out = ["SIROS Longfellow v2 experimental prover", "", "Compatible circuit archives", ""];
writeFileSync(join(dir,"package.json"), JSON.stringify({
  name: "@siros/zkp-prover", version: "0.11.0-v2.0", type: "module", private: true,
  exports: { ".": {types: "./index.d.ts", import: "./index.js"} }, types: "./index.d.ts",
  license: "BSD-2-Clause"
}, null, 2));
const wasm = await import(pathToFileURL(join(dir,"siros_zkp_req_wasm.js")));
await wasm.default({module_or_path:readFileSync(join(dir,"siros_zkp_req_wasm_bg.wasm"))});
const systems=[];
for (const file of readdirSync(join(dir, "circuits")).sort()) {
  const bytes = readFileSync(join(dir, "circuits", file));
  const system = "urn:circuits:sha256:" + createHash("sha256").update(bytes).digest("hex");
  if (wasm.circuitFile(system) !== file || wasm.circuitSize(system) !== bytes.length) throw Error(file);
  wasm.loadProver(system, bytes).free();
  systems.push(system);
  out.push(file + " " + bytes.length + " bytes", system);
}
if (new Set(systems).size !== 4) throw Error("Four distinct v2 archives are required");
writeFileSync(join(dir,"systems.js"), "export const proofSystems = Object.freeze(" + JSON.stringify(systems) + ");\n");
out.push("", "Longfellow ZK with experimental SIROS nym_auth runtime changes",
 "https://github.com/google/longfellow-zk/tree/fde2947ad7d3b9a7ea603711da63739faf26ae21",
 read("proving/v2/LICENSE"), "");

// Metadata alone unifies dev features from the workspace. Select the actual normal
// target dependencies with Cargo's resolver, excluding proc macros and build tools.
const target = "wasm32-unknown-unknown";
const cargo = (...args) => execFileSync("cargo", [...args, "--locked", "--offline",
  "--manifest-path", "proving/siros-zkp-req-wasm/Cargo.toml", "--no-default-features",
  "--features", "v2"],
  { encoding: "utf8", maxBuffer: 16 * 1024 * 1024 });
const { packages } = JSON.parse(cargo("metadata", "--format-version", "1", "--filter-platform", target));
const tree = cargo("tree", "--target", target, "--edges", "normal,no-proc-macro", "--prefix", "none");
const names = new Set(tree.trim().split("\n").map(line => line.split(" ", 2).join(" ")));
const texts = new Map();
function ref(text) {
  text = text.trimEnd();
  if (!texts.has(text)) texts.set(text, texts.size + 1);
  return "[" + texts.get(text) + "]";
}

// These two crates.io archives omit the repositories' top-level MIT notices.
// Headers are from the pinned revisions below. The MIT terms also ship with serde.
const omitted = {
  blake2s_simd: ["47714dc3c424e82213d7f2eb4a833e3843017be5", "LICENSE", "Copyright (c) 2018 Jack O'Connor"],
  plonky2_maybe_rayon: ["6d1b99e5ca8f8f977be4809637c06f71237d45c7", "LICENSE-MIT", "Copyright (c) 2022 The Plonky2 Authors"],
};
const nested = {
  "zk-cred-longfellow": ["third_party/google-longfellow-zk/LICENSE"],
  "zstd-sys": ["zstd/LICENSE", "zstd/COPYING"],
  "regex-syntax": ["src/unicode_tables/LICENSE-UNICODE"],
  "tracing-core": ["src/spin/LICENSE"],
};

out.push("Wasm runtime dependencies", "Numbers refer to the full texts below.", "");
for (const id of [...names].sort()) {
  const matches = packages.filter(p => p.name + " v" + p.version === id);
  if (matches.length !== 1) throw Error("Ambiguous dependency " + id);
  const [p] = matches;
  if (!p.source) continue; // Workspace code ships under the package LICENSE.
  let dir = dirname(p.manifest_path);
  const git = /^git\+(https:\/\/github\.com\/[\w.-]+\/[\w.-]+?)(?:\.git)?\?[^#]*#([0-9a-f]{40})$/.exec(p.source);
  let source = "https://crates.io/crates/" + p.name + "/" + p.version;
  if (git) {
    source = git[1] + "/tree/" + git[2];
    while (!existsSync(join(dir, ".git"))) {
      if (dirname(dir) === dir) throw Error("Missing Git checkout for " + id);
      dir = dirname(dir);
    }
  } else if (!p.source.startsWith("registry+https://github.com/rust-lang/crates.io-index")) {
    throw Error("Unknown source for " + id);
  }
  out.push(id + " — " + (p.license || "see repository LICENSE"), source);
  const files = readdirSync(dir).filter(name => /^(?:licen[cs]e|copying|copyright|notice|unlicense|authors)(?:$|[-.])/i.test(name));
  for (const file of [...files.sort(), ...(nested[p.name] ?? [])]) {
    out.push("  " + file + " " + ref(read(join(dir, file))));
  }
  if (!files.length) {
    const [sha, file, copyright] = omitted[p.name] ?? [];
    if (!sha || JSON.parse(read(join(dir, ".cargo_vcs_info.json"))).git.sha1 !== sha)
      throw Error("Missing notices for " + id);
    const serde = packages.find(dep => dep.name === "serde");
    const mit = read(join(dirname(serde.manifest_path), "LICENSE-MIT"));
    out.push(p.repository + "/blob/" + sha + "/" + file, "  " + copyright + " — MIT " + ref(mit));
  }
  out.push("");
}
out.push("License and notice texts", "");
for (const [body, n] of texts) out.push("[" + n + "]", body, "");
writeFileSync(join(process.argv[2], "THIRD_PARTY_NOTICES.txt"), out.join("\n"));
