#!/usr/bin/env bash
# Build the standalone ES module from the same Rust sources as the wallet.
set -euo pipefail
cd "$(dirname "$0")/../.."
out="$PWD/target/zkp"
features=()
workspace=proving
if [[ -n ${ZKP_V2_KIT:-} ]]; then
    python3 proving/scripts/stage-v2.py "$ZKP_V2_KIT"
    workspace=proving-v2
    features+=(v2)
    out+=-v2
    # The generated manifest adds two local path dependencies to the pinned graph.
    cargo metadata --format-version 1 --manifest-path "$workspace/Cargo.toml" >/dev/null
fi
case "${ZKP_BUNDLE:-1}" in
    1) features+=(bundled) ;;
    0) out+=-slim ;;
    *) echo "ZKP_BUNDLE must be 0 or 1" >&2; exit 1 ;;
esac
args=()
for feature in "${features[@]}"; do args+=(--features "$feature"); done
(
    cd "$workspace"
    cargo build --locked --release --target wasm32-unknown-unknown -p siros-zkp-req-wasm "${args[@]}"
    wasm-bindgen --target web --out-dir "$out" \
        "${CARGO_TARGET_DIR:-target}/wasm32-unknown-unknown/release/siros_zkp_req_wasm.wasm"
    cp siros-zkp-req-wasm/npm/* siros-zkp-req-wasm/LICENSE "$out/"
)
echo "Built $out"
if [[ ${1:-} == --test ]]; then
    if [[ ${ZKP_BUNDLE:-1} == 0 ]]; then opts=(slim); else opts=(bundled); fi
    if [[ $workspace == proving-v2 ]]; then opts+=(--v2); fi
    node proving/siros-zkp-req-wasm/tests/standalone.mjs "$out" "$workspace/artifacts" "${opts[@]}"
fi
