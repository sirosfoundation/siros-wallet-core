# Build the browser wallet from source

Use a checkout of `siros-wallet-core` beside `wallet-frontend`. Install Git, Make,
Python 3, Node.js 24.15 or later in the 24.x line, and Rust through rustup.
In the core checkout, rustup reads [the pinned toolchain](../../../rust-toolchain.toml)
(currently 1.99.1). Set up the browser target and packaging tool once.

```sh
cd siros-wallet-core
rustup target add wasm32-unknown-unknown
cargo install wasm-pack --version 0.15.0 --locked
```

## Build the engine by itself

```sh
make npm-pkg
```

This creates the release package in `target/npm-pkg`, including the JavaScript
API, TypeScript declarations, Wasm and translations. To use it in another app,
run `npm install ../siros-wallet-core/target/npm-pkg` in the app directory.
For a debug build, run `make npm-pkg NPM_PROFILE=dev`.

## Develop against wallet-frontend

In a [configured wallet-frontend checkout](https://github.com/sirosfoundation/wallet-frontend#readme),
use the pnpm version pinned in its `package.json`.

```sh
cd ../wallet-frontend
pnpm install --frozen-lockfile
pnpm wallet-core:dev ../siros-wallet-core
pnpm start
```

The development command builds the working tree, including uncommitted changes
on any branch. It stages the engine in the ignored `vendor/siros-wallet-core`
directory. The frontend revision file stays unchanged.

For repeated edits, leave the following command running in a separate terminal.
Start Vite with `pnpm start` after the first build. Reload the page after a rebuild.

```sh
pnpm wallet-core:dev ../siros-wallet-core --watch
```

The development profile keeps Rust source locations as DWARF line tables in
the Wasm file. Use a debugger with WebAssembly DWARF support. For full type
and variable information, set `CARGO_PROFILE_DEV_DEBUG=full` before the command.
The resulting module is considerably larger.

Add `--test` to run the frontend integration tests against the built engine
and the core checkout's SDK fixtures. Subsequent `pnpm test` runs reuse the
fixtures in `vendor/wallet-core-fixtures`. Each engine build replaces them
with matching fixtures or clears them if you omit `--test`. Add `--proofs`
for the optional prover.

## Build the optional prover

The prover needs Clang with a wasm32 backend, Binaryen's `wasm-opt`,
`wasm-bindgen-cli` matching `proving/Cargo.lock`, and Git over SSH for the
[first runtime download](../../../proving/v2/README.md).

```sh
cd ../siros-wallet-core
cargo install wasm-bindgen-cli --version 0.2.129 --locked
make npm-prover
```

The build runs `python3 proving/v2/stage.py` and `bash proving/v2/package.sh`.
It produces `target/zkp-v2/bundled` with the circuits and `target/zkp-v2/slim`
for apps that provide a loader. To stage the bundled package and engine together
from the same local checkout, stop the watcher and run the following command.

```sh
cd ../wallet-frontend
pnpm wallet-core:dev ../siros-wallet-core --proofs --watch
```

Restart Vite when switching engines or enabling or disabling the prover.
The frontend reads the list of supported proof systems at startup.

## Return to the pinned release

Stop the watcher and Vite. In `wallet-frontend`, run the following commands.

```sh
pnpm wallet-core
pnpm start
```

For proofs, also run `pnpm wallet-prover` before starting Vite. The release
commands use the revision in `.siros-wallet-core-rev`. They can fetch it
from the sibling clone or GitHub without changing the branch or local edits.
If you set `SIROS_WALLET_CORE_DIR`, it must point to a clean checkout at
that revision. CI and production builds require the pinned engine.
