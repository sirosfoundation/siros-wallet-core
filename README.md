# siros-wallet-core

[![CI](https://github.com/sirosfoundation/siros-wallet-core/actions/workflows/ci.yml/badge.svg)](https://github.com/sirosfoundation/siros-wallet-core/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/sirosfoundation/siros-wallet-core/badge)](https://scorecard.dev/viewer/?uri=github.com/sirosfoundation/siros-wallet-core)
[![License: BSD-2-Clause](https://img.shields.io/badge/License-BSD--2--Clause-blue.svg)](LICENSE)
[![rustc](https://img.shields.io/badge/rustc-1.99.1-9c6144.svg)](rust-toolchain.toml)

The Rust wallet core of SIROS: one workspace for what a wallet computes, on
both sides of the WMP engine seam.

**The presentation core** answers an OpenID4VP 1.0 request, received by the W3C
Digital Credentials API or by a URI: DCQL, SD-JWT VC and ISO mdoc, issuer
trust, transaction data on the PaSO model and CSC's QES, consent, and the
response; the caller performs every network call and key operation. `zkp_req`
extends DCQL so a verifier states a zero-knowledge request and a wallet
answers it; nym_auth is its first capability.

## Integrate from source

Build the [browser engine](docs/browser/how-to/build-from-source.md) or
[mobile bindings](docs/sdk-integration.md#build-and-verification) at the revision
pinned by your client repository. The optional [Longfellow v2 worker](proving/v2/README.md)
uses the four circuit archives in this repository. Ordinary presentations and the
Android picker build independently of the prover.

## Presentation architecture

Both deployments share request validation, verifier trust and the authenticated response
route. In-process hosts use the Rust presenter. A remote wallet keeps its choices under
the parent flow ID and seals its own `direct_post.jwt` response. A clear `direct_post`
passes through the orchestrator. See [the wallet contract](docs/wallet-core-design.md#104-the-engine-and-the-core)
and the [headless guide](crates/engine-adapter-headless/README.md).

```mermaid
flowchart TB
    Apps["Wasm · Kotlin · Swift<br/>Headless holder · CLI"] --> Core
    Server["WMP server"] --> Core
    Core["engine-oid4vp + siros-openid4vp<br/>Authenticate once · Validate DCQL · Bind response route"]
    Core -->|local| Local["Shared wallet presenter<br/>Match · Prepare consent · Recheck · Build VP"]
    Picker["Android Credential Manager<br/>Static labels and opaque selection hints"] --> Apps
    Host -->|"type and issuer labels"| Picker
    Local <-->|approved proof job| Prover["Optional local prover<br/>Pinned circuit and worker"]
    Local <-->|callbacks| Host["Wallet host<br/>Store · Approvals · Keys · Proofs"]
    Core -->|remote| Relay["WMP adapter<br/>Session · Parent flow · One-use decision"]
    Relay <-->|"match · select_credentials · sign"| Wallet["Remote wallet<br/>Credentials · Consent · Signing · JWE"]
    Local --> Route["Authenticated response route"]
    Relay -->|"DCQL VP or opaque JWE"| Route
    Route --> Verifier["Verifier"]
    classDef shared fill:#e7f1ff,stroke:#2c6093,color:#142d46
    classDef wallet fill:#def5ec,stroke:#29735e,color:#0a4335
    classDef wmp fill:#fff0d6,stroke:#a96020,color:#713b11
    class Core,Local,Route shared
    class Apps,Host,Wallet,Picker,Prover wallet
    class Server,Relay wmp
```

**Legend** · Blue represents shared Rust logic, green the wallet and orange the WMP
transport. A single arrow follows data flow. A double arrow marks a request and its reply.

## Crates

### The WMP engine core

| Crate | Role |
| --- | --- |
| `wmp-core` | The Wallet Messaging Protocol itself: the peer, the session service, both transports' message shapes — the complete mirror of go-wmp v0.13.0 |
| `engine-ports` | The port traits the core runs on: `HttpClient`, `Host`, `Pdp`, `Clock`, `Rng`, `KeyValue`, `Telemetry` — plus the wire contracts that cross the host boundary (the verifier info, the match and presentation asks, the DPoP and attestation asks) |
| `engine-core` | The flow runtime and the flow families. **OpenID4VCI**: the offer (by value, by reference, by URI scheme), the issuer and AS metadata resolvers, the pre-authorized-code and authorization-code grants (PKCE, PAR, the two-call resume), the renewal grant with the refresh-token and DPoP-key relay, the token exchange with DPoP (RFC 9449, nonce retry, client-held or engine-held keys) and OAuth-Client-Attestation (WIA from the wallet provider, challenge retry), the credential request (the `invalid_nonce` retry, the response-encryption offer and decrypt, the identifier substitution), deferred polling, the notification, and trust evaluation through the PDP — fail closed. |
| `engine-oid4vp` | Shared OpenID4VP request, verifier trust, presentation and delivery. Local hosts supply the wallet, consent and keys. WMP wallets retain their selection and return a clear DCQL VP or a sealed response. |
| `engine-adapter-sdk` | The UniFFI bindings for the native SDKs: the ports as Kotlin/Swift interfaces, the in-process engine handle, the async callbacks |
| `engine-adapter-server` | The standalone container: both WMP transports (HTTP+SSE and WebSocket), the token validation, the health probes |
| `engine-adapter-wasm` | The browser engine: the WMP JSON-RPC surface over JS Promises, the page's fetch behind `HttpClient`, the wallet's UI callbacks behind `Host`, the JS event loop bridged to the Send-bounded port traits |
| `engine-conformance` | The vector runner: loads the [engine-vectors](https://github.com/sirosfoundation/engine-vectors) scenarios, validates every one against the repository's schema, and runs them against the real engine — the scripted world asserts every fetch, every host ask, and every outgoing message |

### The presentation core

A wallet receives an OpenID4VP 1.0 request, by the W3C Digital Credentials API
or by a URI, and answers it; the caller performs every network call and key
operation. `docs/wallet-core-design.md` is the contract of these crates.

The crates ship no wording. Each declares its errors and statements as an id
and named arguments, and the wallet's MessageFormat 2 sources word every one:
the wallet's test of siros-i18n's `Context::check`, under its `check` feature,
proves its sources complete for each locale it ships.

| Crate | The problem it solves |
| --- | --- |
| `siros-openid4vp` | The core: a request in, a response built. Arrival, the envelope, routing, Verifier authentication, DCQL, matching and consent, phase 2, and every extension point's trait |
| `siros-x509` | The `x509_hash` and `x509_san_dns` Client Identifier Prefixes, and draft 22's `x509_san_uri` |
| `siros-did` | The `decentralized_identifier` Client Identifier Prefix: the `kid`'s verification method in the DID document the trust service resolves; under `mls`, `did:mls` with the Verifier named by its `x5c` leaf, and the drafts' `did` prefix of WMP's `did:mls` Client Identifier |
| `siros-federation` | The `openid_federation` Client Identifier Prefix: the key and the metadata of the Trust Chain the trust service resolves, which replace `client_metadata`; without `signed`, the prefix's declaration for a matcher |
| `siros-attestation` | The `verifier_attestation` Client Identifier Prefix: the Verifier Attestation JWT, its issuer's trust and signature, and the `cnf` key the request verifies under |
| `siros-mdoc` | `mso_mdoc`: B.2.6's handover, the `DeviceMac` module, the stored mdoc's reading (`stored`), and its registration: the view with `validityInfo` (`registration`) |
| `siros-sdjwt` | `dc+sd-jwt`: the issued SD-JWT read into its document and view with validity (`Registered`), and its presentation with a compact Key Binding JWT |
| `siros-paso` | PaSO's transaction data, with the `Paso`, `RandomIds`, `IssuerTrust` and `CoseEncrypt` modules; `sealed-signals` seals an mdoc's risk signals with the last. `scheme` renders another scheme's transaction data with PaSO's engine under that scheme's settings, its payment types under PaSO's Payment rulebook and its JSON numbers through value templates |
| `siros-qes` | CSC's QES transaction data; its SHA-3 approval hashes under `sha3` |
| `siros-ts12` | TS12's payments and logins under `urn:eudi:sca:`, the wallet's part: the registration document with each type's display definitions as PaSO metadata, TS12's settings of siros-paso's `scheme`, and phase 2's Key Binding JWT claims. The matcher renders TS12 entries with siros-paso alone |
| `siros-webuild` | WE BUILD's CS-02 rules: the Request Object claims CS-02 §8.2 requires (`Cs02Claims`) and the Verifier's error answer of CS-02 §8.3 (`Cs02ErrorAnswer`) |
| [`siros-picker`](crates/siros-picker/src/lib.rs) | Android labels-only registration encoder and discovery WASM. The wallet verifies each choice and asks for consent. |
| `siros-credman` | Historical full-display fixtures used by the conformance suite. |
| `siros-consent-ui` | The wallet app's own consent screen: a consent plan, the authenticated Verifier and the wallet's labels, written as JSON for the app's UI; the End-User's choice goes back through the plan |
| `siros-trust` | Issuer trust at registration: the trust store, issuer chains, the `Facts` the core matches a query's `trusted_authorities` against |
| `siros-wallet-state` | The decrypted wallet state of the private data container, and the instance of a batch a presentation uses |
| `siros-i18n` | The wallet's texts: a `Context` of MessageFormat 2 sources resolves an error or a statement (`Message`) to `Text` |
| `siros-i18n-derive` | `#[derive(Message)]` for statements |
| `siros-syntax` | Checked texts, keyed and non-empty lists, and values in their literal forms: numbers, amounts in the currencies of ISO 4217 List One (SIX, 2026-09-17), dates and times |
| `siros-explain` | The error contract: a stable id and named arguments, each a typed value with its `Display` |
| `siros-explain-derive` | `#[derive(Explain)]` beside `thiserror` |
| `siros-derive-internals` | The field rules the two derives share: arguments, `Option`, `Arg` bounds, the id marker, the `check` row |
| `siros-cldr` | Writes a language's CLDR format options as MF2 source |
| `siros-testkit` | The core's test doubles |
| `siros-integration` | The HAIP and WE BUILD builds end to end: every flow of the design, F1 to F13 |
| `siros-zkp-req` | The `zkp_req` protocol layer: extensions to DCQL (`_req`, `_req_sets`, `vp_formats_supported.zkp_req`, the presentation) that carry ZKP requests and responses. Holds no prover and no system; format-neutral by design |
| `siros-zkp-catalogues` | The catalogue crate: every `zkp_req` rulebook lands here as modules and features — capability growth never adds a crate. Today it holds nym_auth, a normal credential (an mdoc, stored in the wallet state and consented like any other) that happens to carry the capability of doing pseudonyms: its rulebook defines the functions (`pseudonym`, `age_check`) and the Longfellow and Vega systems that prove them |

Each mechanism of the core is a feature, which the crates that use it turn on;
a build compiles what it registers. The right column names the core's features
each crate turns on: those it always turns on, then `feature: core features`
for each of its own features that turns more on. siros-i18n-formats' `Numbers`
defines `:number` and `:integer`; the wallet's modules define every other
format its wording calls.

```text
siros-openid4vp       the core: a request in, a response built   match | resolve | register | dc-api | uri | signed | request-decryption | cbor | transaction-data | sha3 | blake2 | k12 | sri | claims
├── siros-x509        x509_hash, x509_san_dns, x509_san_uri       signed
├── siros-did         decentralized_identifier; mls: did:mls      signed; mls: siros-x509
├── siros-attestation verifier_attestation                        signed; siros-x509
├── siros-federation  openid_federation                           signed: signed
├── siros-mdoc        mso_mdoc; B.2.6's handover; module DeviceMac; the stored mdoc's reading and registration   claims; resolve: resolve, cbor; register: register
├── siros-sdjwt       dc+sd-jwt; the issued SD-JWT's registration and presentation   claims; resolve: resolve; register: register
├── siros-paso        PaSO's transaction data; modules Paso, RandomIds, IssuerTrust, CoseEncrypt; resolve: siros-x509's x5c   transaction-data, sri; resolve: resolve; sealed-signals: cbor; scheme; styled: siros-i18n's styled
├── siros-qes         CSC's QES transaction data                  sri; resolve: resolve; sha3: its SHA-3 approval hashes
├── siros-picker      Android type discovery and static labels             encoder / android
├── siros-consent-ui  the wallet app's consent screen and its JSON   resolve; styled: siros-i18n's styled
├── siros-ts12        TS12's PaSO metadata, settings and phase 2            transaction-data; siros-paso's scheme; resolve: resolve
├── siros-webuild     WE BUILD's CS-02 rules: Cs02Claims, Cs02ErrorAnswer   signed, uri
├── siros-trust       issuer trust at registration                match, resolve
├── siros-zkp-req     zkp_req's protocol layer                    resolve, cbor
├── siros-zkp-catalogues   the zkp_req rulebooks: nym_auth         resolve, cbor, dc-api, uri
├── siros-testkit     the core's test doubles                     resolve, register, dc-api, request-decryption, cbor, sha3, blake2, k12, sri, claims
└── siros-integration the HAIP and WE BUILD builds end to end     resolve
siros-i18n            Message, Context, Text; catalogs            derive | load | write | styled | check
siros-i18n-derive     #[derive(Message)]
siros-syntax          checked!, Keyed, AllOf; values in their literal forms; ISO 4217 List One   write
siros-cldr            CLDR format options as MF2 source
siros-explain         the error contract: Explain, scope!         derive | check
siros-explain-derive  #[derive(Explain)]
siros-derive-internals the derives' shared field rules
siros-wallet-state    the decrypted wallet state
xtask                 the repository's build gates: cargo xtask builds, cargo xtask alone
```

Rust 1.89 is the floor of the workspace (`rust-version` in `Cargo.toml`).
wmp-mls raises its own floor to 1.94 for openmls 0.10.

`proving/` is a second workspace — the `zkp_req` proof backends
(`siros-zkp-backend-longfellow`, `siros-zkp-backend-vega`) and the browser
presenter (`siros-zkp-req-wasm`) — with its own 1.95 floor; see
[CONTRIBUTING.md](CONTRIBUTING.md#development).

### Wallet hosts

| Crate | Role |
| --- | --- |
| `engine-adapter-headless` | The headless holder: the engine with policy and a WSCD in place of a screen (`docs/siros-wallet-headless-design.md`) |
| `engine-host-match` | A host's stored credentials as the presentation core's wallet: the registrations of its `request_wallet` answer, from a credential store or the wallet state |
| `siros-brainpool` | ECDSA verification on brainpoolP320r1 and brainpoolP512r1 (RFC 5639), for engine-host-match's holder check. No RustCrypto crate implements either curve |

The headless holder presents through siros-openid4vp, siros-sdjwt and siros-ts12.
engine-host-match registers through siros-sdjwt, siros-mdoc, siros-zkp-catalogues' `zkp_req`
plug-in, siros-trust and siros-wallet-state. `docs/legacy/wallet-core-architecture.md` is the
historical architecture of the superseded presentation crates. See the
[headless deployment guide](crates/engine-adapter-headless/README.md) for the current host.

The Android AAR pairs the `siros-picker` encoder with `assets/matcher.wasm`.
`make picker` builds the same discovery module separately. The two
[Credential Manager ABI crates](https://github.com/sirosfoundation/siros-dc-matcher)
supply its Android host calls. The Kotlin adapter generates a random
`newPickerReference()` for each instance, stores the association privately and
calls `encodePicker(groups, proofWording)` with static branding and the system
locale’s `siros/<language>/zkp.mf2` from the AAR. The SDK precomputes the labels
at registration. The picker can show each requested function and a validated
age range without reading any holder values. Clear the registry for empty
output. Reuse unchanged registrations.

Use `Accepted::match_wallet` in the wallet to turn a request and live credentials
into a decision. A picker result always requires review. Only the user's chosen
records from that review can reach the presentation step.

## Build and test

Rust, pinned exactly in `rust-toolchain.toml` (rustup installs it on first
use). The gates CI holds:

```sh
cargo fmt --all -- --check
cargo xtask layout   # no test code under src/, no error without Explain, no statement with Display or a string literal in a field, no message source outside the test app and tests/
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
cargo clippy --locked --workspace --lib --no-default-features -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked --all-features
cargo test --locked --workspace --all-features
cargo test --locked -p siros-paso -p siros-ts12 --no-default-features   # the matcher's unstyled texts
python3 scripts/check_panic_sites.py Cargo.toml proving/Cargo.toml
cargo metadata --locked --format-version 1 --manifest-path proving/Cargo.toml > /dev/null   # proving's lock holds what its manifests name
cargo xtask builds   # each build of xtask/builds.json against the crates it excludes and its count
cargo xtask alone    # each crate alone, built and documented, with and without its default features
```

On a push to `main`, CI's per-merge tier also runs the workspace's ignored tests. Among them
are siros-i18n-formats' differentials against ICU4X 2.4: dates, times and years, plural
categories, numbers and amounts in every currency.

```sh
cargo test --locked --workspace --all-features -- --ignored
```

Nothing panics outside the tests: a type makes the impossible state
unrepresentable, or the caller receives an error. CI holds each crate to it
with clippy and `scripts/check_panic_sites.py`.

### The adapters

```sh
make bindings          # the UniFFI Kotlin and Swift bindings
make kotlin-smoke      # the JVM smoke: the port traits over UniFFI
wasm-pack test --node crates/engine-adapter-wasm   # the browser smoke
```

The Kotlin smoke needs `kotlinc` and the JNA/coroutines jars on the path the
Makefile documents; everything else is plain cargo.

### The release artifacts

Built by the standard GitHub builders on a `v*` tag
([release.yml](.github/workflows/release.yml)):

- **Android**: `make aar` — the three ABIs cross-compiled through cargo-ndk,
  packaged as the AAR, published to GitHub Packages as
  `org.siros:siros-wallet-core`
- **iOS**: `make xcframework` — the aarch64 device and simulator slices, the
  FFI header and modulemap, packaged as the XCFramework
- **npm**: `make npm-pkg` — the wasm adapter (wasm-pack `--target web`)
  composed with the npm metadata, published as
  [`@sirosfoundation/siros-wallet-core`](https://www.npmjs.com/package/@sirosfoundation/siros-wallet-core)
  ([npm-publish.yml](.github/workflows/npm-publish.yml); `make npm-publish
  VERSION=<x.y.z>` is the first, manual publication, the tag-driven runs
  publish through OIDC trusted publishing)
- Both mobile artifacts consume the UniFFI bindings the release generates
  alongside

## Conformance

The engine's behaviours are gated by the scenarios in
[engine-vectors](https://github.com/sirosfoundation/engine-vectors) — the
runner executes them against the real engine in CI, and the recorded
decisions (the places where the spec allowed a choice, or the two engines
disagree and the disagreement is decided) live in that repository's
`docs/decisions.md`, cited by the vectors that test them.

## Provenance

The presentation crates are an independent implementation. The
[OpenWallet Foundation's Multipaz](https://github.com/openwallet-foundation/multipaz)
project is a **conformance oracle only** — see
[CONTRIBUTING.md](CONTRIBUTING.md#provenance) for the rule in full.

Every crate is `publish = false` until its first release.
