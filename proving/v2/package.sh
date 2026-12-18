#!/usr/bin/env bash
# Build the proof host outside the base wallet. Both module directories expose the same callback.
set -euo pipefail
cd "$(dirname "$0")/../.."
out=target/zkp-v2
python3 proving/v2/stage.py --check
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
pkg="$work/package"
mkdir -p "$pkg/circuits"
(
  cd proving
  CARGO_PROFILE_RELEASE_OPT_LEVEL=s CARGO_PROFILE_RELEASE_STRIP=symbols cargo build --locked --release \
    --target wasm32-unknown-unknown -p siros-zkp-req-wasm --no-default-features --features v2
  target=$(cargo metadata --locked --format-version 1 --no-deps | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')
  wasm-bindgen --target web --out-dir "$pkg" "$target/wasm32-unknown-unknown/release/siros_zkp_req_wasm.wasm"
)
wasm="$pkg/siros_zkp_req_wasm_bg.wasm"
wasm-opt -Oz --all-features "$wasm" -o "$work/slim.wasm"
mv "$work/slim.wasm" "$wasm"
src=proving/siros-zkp-req-wasm
cp "$src/LICENSE" "$src"/npm/{index.js,index.d.ts,worker.js,runtime.js,README.md} "$pkg/"
cp proving/artifacts/longfellow-v2/nym_auth_mdoc_v2_{compact,item}{,_age}.lfa2.zst "$pkg/circuits/"
node "$src/npm/package.mjs" "$pkg"
# Only stage generated modules after all four pins and notices have passed.
mkdir -p "$out"/{bundled,slim}
cp -R "$pkg/." "$out/bundled/"
cp "$pkg/"*.* "$pkg/LICENSE" "$out/slim/"
