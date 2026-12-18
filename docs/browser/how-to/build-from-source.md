# Build the packages from source

This guide builds the engine package and the prover package from a clone of the repository, and
adds them to your app.

Before you start, install:

- the Rust toolchain that `rust-toolchain.toml` pins, with the target `wasm32-unknown-unknown`;
- `wasm-pack`;
- Node.js;
- `clang`, for the prover. Its zstd dependency compiles C for wasm32.

## Build the engine package

1. Clone the repository, and enter it:

   ```sh
   git clone https://github.com/sirosfoundation/siros-wallet-core.git
   cd siros-wallet-core
   ```

2. Add the WebAssembly target to the pinned toolchain:

   ```sh
   rustup target add wasm32-unknown-unknown
   ```

3. Build the package, and give it a version:

   ```sh
   make npm-pkg VERSION=0.0.0-local
   ```

   The package lands in `target/npm-pkg`. `make npm-pkg` runs two commands, which you may run
   yourself:

   ```sh
   wasm-pack build --release --target web crates/engine-adapter-wasm --out-dir "$PWD/target/npm-pkg"
   node crates/engine-adapter-wasm/npm/prepare.mjs target/npm-pkg --version 0.0.0-local
   ```

4. In your app, install the package from its directory:

   ```sh
   npm install ../siros-wallet-core/target/npm-pkg
   ```

   To keep a copy in your app's repository, copy `target/npm-pkg` to a directory such as
   `vendor/siros-wallet-core`, and install that directory.

## Build the prover package

1. From the repository's root, build the prover:

   ```sh
   wasm-pack build --release --target web proving/siros-zkp-req-wasm --out-dir "$PWD/target/zkp-pkg"
   ```

2. In your app, install the package from its directory. Its name is `siros-zkp-req-wasm`.

   ```sh
   npm install ../siros-wallet-core/target/zkp-pkg
   ```

## What to expect

A release build of this repository, with wasm-pack 0.15.0, measured:

| File | Raw | gzip -9 |
| --- | --- | --- |
| `engine_adapter_wasm_bg.wasm` | 4,717,009 bytes | 1,854,755 bytes |
| `siros_zkp_req_wasm_bg.wasm` | 4,174,728 bytes | 1,523,174 bytes |

The sizes vary with the source paths that the binaries embed.
