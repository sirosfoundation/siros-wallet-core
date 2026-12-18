#!/usr/bin/env bash
# Produce a self-contained Go module for this host and the matching sidecars.
set -euo pipefail
cd "$(dirname "$0")/.."
python3 v2/stage.py --check
# Longfellow uses PMULL on AArch64. Match the CPU check in nymauth/native.go.
if [[ $(uname -sm) == "Linux aarch64" ]]; then
  export RUSTFLAGS="${RUSTFLAGS:-} -C target-feature=+aes,+sha2"
fi
cargo build --locked --release -p siros-zkp-go-ffi
target=$(cargo metadata --locked --format-version 1 --no-deps | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')
out=../target/go-cabi
mkdir -p "$out"/{lib,nymauth,siros-zkp-go-ffi/include,artifacts/longfellow-v2}
cp ../LICENSE go.mod "$out/"
cp nymauth/*.go "$out/nymauth/"
cp siros-zkp-go-ffi/include/*.h "$out/siros-zkp-go-ffi/include/"
cp artifacts/longfellow-v2/{files.go,*.lfa2.zst} "$out/artifacts/longfellow-v2/"
archive=libsiros_zkp_go_ffi.a
if [ "$(uname -s)" = Linux ]; then
  # Other cgo dependencies (including BBS) can statically link their own Rust
  # runtime. Resolve this archive internally and export only our public ABI.
  work=$(mktemp -d)
  trap 'rm -rf "$work"' EXIT
  ld -r -z noexecstack --whole-archive "$target/release/$archive" --no-whole-archive -o "$work/ffi.o"
  objcopy --keep-global-symbol=siros_nym_v2 --strip-debug "$work/ffi.o"
  test "$(nm -g --defined-only "$work/ffi.o" | awk '{print $NF}')" = siros_nym_v2
  ar rcs "$work/$archive" "$work/ffi.o"
  cp "$work/$archive" "$out/lib/"
else
  cp "$target/release/$archive" "$out/lib/"
fi
git rev-parse HEAD > "$out/REVISION"
(
  cd "$out"
  export GOWORK=off
  CGO_ENABLED=1 go test -tags 'nymv2 nymv2bundle' ./nymauth
  CGO_ENABLED=1 go test -tags nymv2 ./nymauth
  python3 - <<'PY'
from hashlib import sha256
from pathlib import Path
with open("SHA256SUMS", "w") as sums:
    for path in sorted(Path(".").rglob("*")):
        if path.is_file() and path.name != sums.name:
            print(sha256(path.read_bytes()).hexdigest(), path, sep="  ", file=sums)
PY
)
