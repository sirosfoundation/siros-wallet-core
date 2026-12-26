# Optional Longfellow v2 runtime

The build downloads the four archives by digest from the
[SIROS circuit catalogue](https://github.com/sirosfoundation/go-zk-circuits/commit/40c460afe6c90eef76c9e0f4d9ed7315e4e684d1)
with curl. It checks them against the prover pins before staging them in the ignored
`proving/artifacts/longfellow-v2/` directory. Prepopulate that directory for offline builds.
`--check` verifies local files without fetching. Presentations never contact the catalogue.
From `proving/v2/`, stage the Longfellow runtime with Git over SSH, or use
`python3 stage.py --source /path/to/longfellow-zk` with a local clone.
Use Python 3, a C compiler and the wallet toolchain.

```sh
python3 stage.py
cargo check --locked
cargo check --locked --target wasm32-unknown-unknown
(cd .. && cargo test --release --locked -p siros-zkp-proving-e2e --features v2 --test v2)
```

The browser target also needs Clang, the wasm32 Rust target, and the parent
`proving/.cargo/config.toml` for Web Crypto randomness. Run Cargo from inside
`proving/` so it discovers this configuration. With Node, wasm-bindgen-cli
0.2.129 and wasm-opt installed, run `bash package.sh`.
The [wallet prover](../siros-zkp-req-wasm/npm/README.md) builds with the
circuits in `target/zkp-v2/bundled` and with a host loader in
`target/zkp-v2/slim` at the repository root.

The script stages only the runtime files listed in [runtime-files.txt](runtime-files.txt)
from [Google Longfellow](https://github.com/google/longfellow-zk/tree/fde2947ad7d3b9a7ea603711da63739faf26ae21/rust)
at `fde2947ad7d3b9a7ea603711da63739faf26ae21`. It applies
[nym-auth.patch](nym-auth.patch), checks the digest of the complete result and
installs it in the ignored `runtime/upstream/` directory. Rerunning the command
checks the existing tree without fetching. Use `python3 stage.py --check` to
require a staged tree. A mismatch fails without replacing local files.

## Exercise the signed wallet request

After the steps above, run `make npm-pkg` at the repository root. Put Playwright
and its browser executables on the test machine. Set `NODE_PATH` to the directory
containing the installed Playwright module if it lives outside this checkout.

```sh
cd proving
SIROS_V2_BROWSER=chromium cargo test --release --locked -p siros-zkp-proving-e2e --features v2 --test v2 -- --nocapture
SIROS_V2_BROWSER=firefox cargo test --release --locked -p siros-zkp-proving-e2e --features v2 --test v2 -- --nocapture
```

Chromium uses the slim loader and Firefox uses bundled circuits. Both run the
wallet and prover from local source builds. The synthetic host reviews and
authenticates, signs with WebCrypto and returns an encrypted response. The
Rust verifier checks the original session, exact profile and issuer trust,
then rejects an altered proof. The native test needs no browser.

## Source and build boundary

The patch adds the SIROS experimental joint proof adapter, reuses Google's
P-256 signature input encoding, and moves two crate lints into
[runtime/src/lib.rs](runtime/src/lib.rs). The local `runtime` manifest selects
only the proof roles. The `nym2` crate contains the SIROS witness encoders,
archive verification and four compressed-file SHA-256 pins. These files and the
runtime adapter come from the SIROS nym_auth 0.7 v2 experiment under the
[Apache 2.0 license](LICENSE). The same experiment's `compile-nym2` generated
the four circuit archives. Their bytes match the [SIROS VC verifier's pins](https://github.com/sirosfoundation/siros-vc/tree/dfd87cccc5fe2ff728573bfb2d6d26d016cb2d60/pkg/nymv2/circuits).
The wallet filenames include `v2` to distinguish them from earlier profiles.

The parent backend can depend on `nym2` at `../v2/nym2` behind a Cargo feature.
Both manifests are available before staging. The original LFC2 build remains
independent. Cargo uses this directory's lockfile for standalone checks and
the parent proving lockfile when the wallet links the backend.

Supply a whole zstd-compressed LFA2 archive containing the two LFC3 entries,
`sig` and `hash`. The loader checks its SHA-256 before decompression.

| Layout | Proof | Pin constant | Compressed bytes |
|---|---|---|---:|
| Fixed | Pseudonym with optional age check | `COMPACT_PIN` | 66,796 |
| Item | Pseudonym with optional age check | `PIN` | 79,801 |
| Fixed | Age only | `COMPACT_AGE_PIN` | 64,202 |
| Item | Age only | `AGE_PIN` | 74,861 |

Both age-only systems prove the birth date and seed open the issuer's `bsc`
commitment. Their statements have no pseudonym. The fixed form retains both
signed slots. The item age proof needs only the BSC item. The item limit is
1,015 bytes for the issuer's signature input and 183 bytes per encoded item.
The item profiles assume unambiguous placement and encoding of issuer-signed
fields. Their bounded reads do not verify a general CBOR hierarchy.
