# The `zkp_req` core

`siros-zkp-req` and `siros-zkp-catalogues` are one implementation of the `zkp_req` protocol
layer and of the nym_auth function catalogue, for the matcher, the wallet hosts and the verifier.
They implement the draft of the nym_auth rulebook repository at commit `e65861c`:
`zkp_req.md` (0.1), `nym_auth_rulebook.md` (0.5), `systems/longfellow-nym_auth-v1.md` and
`systems/vega-nym_auth-v1.md`. They also implement nym_auth 0.7 at commit `8fafd9c`:
`nym_auth_rulebook.md` and `systems/longfellow-nym_auth-0.7.md`, and the item layout's system at
commit `f65ebd8`: `systems/longfellow-nym_auth-0.7-item.md`. The BBS-CD system is outside this
version.

The four default systems support these layouts (nym_auth 0.7, "Systems").

| Layout | Attestation | Systems |
| :-- | :-- | :-- |
| v1 items | `birth_date`, `ssc` and `psc` under the nym_auth `docType`'s namespace | `urn:circuits:longfellow:nym_auth:v1`, `urn:circuits:vega:nym_auth:v1` |
| decoy-digest | `bsc` and `psc` as the MSO's digests under `eu.nym_auth.v1`, in the compact profile | `urn:circuits:sha256:218a72dea317cfcde2e715860e6b3a5dda2c67260f4cf9e8311c62ef900c34bd` |
| item | `bsc` and `psc` items of `eu.nym_auth.v1`, in a credential of any `docType` | `urn:circuits:sha256:8f4da4177413586c2c54fe0ec358fb2b3ae8dc83c5d4ffd8453066a62cb6c173` |

The nym_auth catalogue handles the dedicated nym_auth mdoc and requests for its
functions on other mdocs. The device signature binds the query's `doctype_value`.
Other document types use item-layout circuits (nym_auth 0.7, "Credential Query").

`siros-zkp-req` holds no prover. The zk-cred repositories hold the provers and the witness
builders; `proving/siros-zkp-backend-longfellow` and `proving/siros-zkp-backend-vega` put them
behind the nym_auth prover interface and the rulebooks' artifact pins. The 0.7 systems run on
google/longfellow-zk's runtime with the backend's own witness programs.

## Crates

| Crate | Holds | Rust |
| :-- | :-- | :-- |
| `siros-zkp-req` | The protocol: the Credential Query with `_req` and `_req_sets`, `vp_formats_supported.zkp_req`, the usable pair of Section 1.3, `ZkpPresentation`, the backends' `Proof`, the `vp_token`, the Verifier's steps 1 to 5 of Section 4.1. Depends on `serde_json`, `siros-mdoc` without features for its `DocType`, and `siros-openid4vp`, whose DCQL reader parses the Credential Query: `ZkpReqQuery::parse` reads the core's `Query` through the core's `Node`, which refuses a repeated member name. | 1.89 |
| `siros-zkp-catalogues` | The catalogue (`pseudonym`, `age_check` with E and C), `verifier_id`, the Longfellow and Vega systems, the session binding, the request policy. With the default feature `credential`: the nym_auth form of an mdoc, the Wallet's credential tests, the prover interface and the verifier (`siros-mdoc`'s stored mdoc, `siros-trust`, `zeroize`). With `request`: the nym_auth request of the core's authenticated request, the answer of an option and its presentation. With `test-fixtures`: a test issuer, signed requests through the core and `siros-x509`, and a test host. | 1.89 |
| `siros-dc-matcher-core` | The matcher. It plans `zkp_req` with the two crates above, without `credential`. | 1.82 |
| `siros-dc-matcher-ffi` | Module `zkp_req`: the session, the `vp_token` and the verifier for Kotlin and Swift (UniFFI), around a host's proof verifier. | 1.88 |
| `siros-zkp-backend-longfellow` | `urn:circuits:longfellow:nym_auth:v1` on `longfellow-libzk-v1`: `LongfellowProver` and `LongfellowVerifier` over zk-cred-longfellow. nym_auth 0.7's decoy-digest system: `v07::V07Prover` and `v07::V07Verifier`; its item-layout system: `v07::V07ItemProver` and `v07::V07ItemVerifier`. Both run over google/longfellow-zk's runtime, with the crate's own witness programs, the module `witness`. | 1.95 |
| `siros-zkp-backend-vega` | `urn:circuits:vega:nym_auth:v1` on `vega-v1`: `VegaNymAuth` over zk-cred-vega. | 1.95 |
| `siros-zkp-req-wasm` | Web wallet bindings, worker, browser circuit sources and optional bundled archives. | 1.95 |

The last three and the real-proof tests in `proving/e2e` form the `proving/` workspace.
Their dependencies need Rust 1.95, above the root workspace's floor. The matcher plans with the
nym_auth catalogue and compiles no prover.

The matcher decides which credentials can serve a query. Signing and proving follow the user's
consent. Every `zkp_req` rule has one owner: the matcher, the wallet's plan, the FFI and the
browser module call the same functions.

## Native Rust API

Use [`siros_zkp_catalogues::Zkp`](../crates/siros-zkp-catalogues/src/zkp.rs)
with feature `request`. Link only the native backends the application needs.
The host supplies an authenticated `standalone::Request`, a borrowed
`standalone::Credential`, its clock and a device signer.

```rust
use siros_zkp_catalogues::Zkp;

let mut zkp = Zkp::new(
    siros_zkp_backend_longfellow::providers()
        .chain(siros_zkp_backend_vega::providers()),
)?;

let system = zkp.can_prove(&request, credential, now)?;
if let Some(pin) = zkp.circuit(system)? {
    zkp.load_circuit(system, read_archive(pin.cache_key())?)?;
}
let presentation = zkp.prove(&request, credential, now, sign)?;
let verified = zkp.verify(&request, &presentation, now, tolerance, &anchors)?;
```

`can_prove` checks the selected option, issuer, credential, opening and assertions
without loading a circuit or signing. Keep local refusals such as
`age_out_of_range` in the wallet. Proving repeats the checks at the supplied time.
The verifier uses its own original request, clock and anchors. It can call
`request.check(&presentation)` to select the circuit before `zkp.verify_checked`.
Only the latter establishes the proof.

The [native round trip](../proving/e2e/tests/rust_api.rs) runs without a browser
or Wasm dependency. The separate [web wallet crate](../proving/siros-zkp-req-wasm/src/backends.rs)
selects the shipped providers and archives. Its async adapter uses `prepare` and
`finish` around the browser's signing callback.

## Installing catalogues and backends

1. `siros-zkp-req` owns the protocol. Implement `WalletCatalogue<H>` in
   `siros-zkp-catalogues` for a new credential capability. Register it with
   `ZkpReq::from_catalogue` or `register` and give the registry to
   `Oid4vpFlow::with_zkp`. The same installation controls metadata, matching and
   presentation. Ambiguous ownership and duplicate system IDs fail closed.
2. A catalogue declares the systems and proof backends it supports. For a new
   circuit, add its system, applicability rules and artifact pin to its catalogue.
   Register the matching prover and verifier readers together as a `Provider<R>`.
   `Providers<R>` dispatches both operations using the selected system and backend.
   Bundled and externally loaded archives use the same pin checks.
3. Use `Zkp::with_systems` to restrict the registered providers to specific IDs.
   The [browser API](browser/how-to/present-with-zero-knowledge-proofs.md)
   passes the wallet's configured IDs to this same constructor.
   The [independent catalogue test](../crates/engine-oid4vp/tests/catalogues.rs)
   shows how to plug another capability into both wallet phases.

For the experimental Longfellow v2 build, set
`ZKP_V2_KIT=/path/to/nym-auth-v2 make check-zkp`. Python 3.11+ stages the pinned
kit under the ignored `proving-v2/`, linking the same Rust sources with the kit's
local runtime. The resulting `target/zkp-v2/` also supports four opt-in systems
(`NymAuthSystem::V2`). The fixed and item layouts each have a pseudonym circuit
and an age-only circuit. The latter takes a single `age_check` assertion without
a return handle, verifier input or pseudonym. The seed remains required.

The default build has no dependency on that kit. Select v2 IDs explicitly at
both ends. The wallet advertises only the configured IDs. The browser package
accepts compiled system IDs and loads circuit data separately.

## Flow

```
Wallet (the plan)                                   host                  prover (a backend)
──────────────────────────────────────────────      ───────────────────   ──────────────────
intake → VerifiedRequest → NymAuthRequest (N2)
NymAuthQuery, ZkpFormats, NymAuthOption::pair
TestedAttestation::of(mdoc, proof_time)          ←  wallet state, now
AdmittedIssuer::resolve(query,                   ←  trust store
                        issuer chain, store, now)
UsableAttestation::new(tested, admitted, query)
Answer::new(pair, usable, secret_seed)
                    the wallet's one consent screen
Prepared::new(answer, &NymAuthRequest)
  → data_to_sign                                 →  sign(kid, "ES256", data)
job(device_signature) → ProofJob                 ─────────────────────────→  prove(job)
assemble(ProofOutput)                            ←─────────────────────────  zk_proof, optional pseudonym
  → ZkpPresentation, vp_token

Verifier: verify(query, client_metadata, session, presentation, now, tolerance,
                 trust_anchors, ProofVerifier<NymAuthSystem>) → system, results
```

`job` verifies the device signature under the MSO's device key. The presenter
checks the selected system's proof and pseudonym requirements before assembly.

## The prover interface

`siros_zkp_catalogues::prover` defines a rulebook's prover and verifier — **generic over the
rulebook** (G4, the algorithm-agility core of #198): the traits and their types carry the
rulebook's `System` tag and its typed `Attestation` (the `Rulebook` trait,
`crate::pattern`), never nym_auth's. A new circuit family reaches the seam as a new
rulebook's host library; the core does not move. nym_auth is the instantiation —
`Prover<NymAuthRulebook>` / `ProofVerifier<NymAuthSystem>` — which the two backend crates
implement; a host with its own zk-cred binding, such as the Kotlin SDK, implements it through
the FFI.

```rust
pub trait Prover<R: Rulebook + ?Sized> {
    fn prove(&self, job: &ProofJob<R>) -> Result<ProofOutput, ProverFailure>;
}
pub trait ProofVerifier<S> {
    fn verify(&self, statement: &Statement<S>, pseudonym: &PseudonymValue, zk_proof: &ZkProof)
        -> Result<(), ProofFailure>;
    fn verify_age(&self, statement: &Statement<S>, zk_proof: &ZkProof)
        -> Result<(), ProofFailure>;
}
```

**Input: `ProofJob<R>`.** The rulebook's `job` closure assembles it from its witness
instances: the typed attestation, the `OpenedSeed` of its seed commitment and a device
signature that verifies under the MSO's device key. It gives `statement` (below),
`issuer_signed` (the credential's `IssuerSigned` as issued — the rulebook's
`issuer_signed` of the attestation), `secret_seed` (16 bytes, zeroed on drop) and
`device_signature` (`r ‖ s`).

**`Statement<S>`**, the public values of system rulebooks Section 4, over the rulebook's system
tag. The Wallet and the Verifier build it independently; equal statements are the binding.

| Field | Value | Longfellow (Section 4) | Vega (Section 4) |
| :-- | :-- | :-- | :-- |
| `system`, `proof_backend` | the pair of the candidate | selects the circuits | selects the circuits |
| `issuer` | `inputs.issuer_key_set[0]` and its P-256 key Q | signature slots 1, 2 | values 0, 1 |
| `proof_time` | T, `inputs.proof_time` | hash slots 1–160, 20 ASCII bytes | value 4, YYYYMMDDhhmmss |
| `earliest` | E, or `None` | hash slots 161–240, `YYYY-MM-DD`; `0000-00-00` for `None` | value 2, YYYYMMDD; 0 for `None` |
| `cutoff` | C, or `None` | hash slots 241–320, `YYYY-MM-DD`; `9999-12-31` for `None` | value 3, YYYYMMDD; 99991231 for `None` |
| `verifier_input` | `SHA-256(verifier_id)` for `known-offender-matching-ssc` | hash slots 321–576 | values 13 to 15 |
| `session_transcript` | the encoded `SessionTranscript` | seeds the Fiat-Shamir transcript | unused |
| `challenge_digest` | e2 | signature slots 3–258 | values 5, 6 |

**Output: `ProofOutput`.** `zk_proof` in the backend's format (Vega: exactly 96,079 bytes) and
the 32-byte pseudonym when requested. Age-only systems omit the pseudonym.
The presenter writes `Proof.inputs` (`issuer_key_set`, `proof_time`) from the statement.

**Failures.** `ProverFailure`: `CredentialForm` (the system's `credential_form` code: the
credential lies outside the form of Section 2), `Cancelled`, `Unavailable`, `Failed`.
`ProofFailure` of the verifier: `Encoding` (`proof_encoding`), `Invalid` (`proof_invalid`),
`PublicInput` (`public_input`), the three codes of Section 9, and `Internal`
(`verifier_internal`): the verifier failed on its own inputs, artifacts or code.

## The backends

| Outcome | Longfellow (zk-cred-longfellow) | Vega (zk-cred-vega) |
| :-- | :-- | :-- |
| `credential_form` | `Credential` | none: `Input` and `Refused(Credential)` also hold other causes |
| `proof_encoding` | `ProofEncoding` | `ProofEncoding` |
| `proof_invalid` | `Verification` | `ProofInvalid`: tests 1 and 2 |
| `public_input` | none: the Verifier builds every public input | `Mismatch`, or a pseudonym that differs from `results`: test 3 |

Every other error is `ProverFailure::Failed` or `ProofFailure::Internal`.

Each host obtains a system's circuit artifact through `CircuitSource`
(`siros_zkp_catalogues::artifact`). `Sources` asks the host's store first, then each mirror in
order. `Pinned::check` compares the size, then the SHA-256, with the pin of the system
rulebook's Section 8 (`NymAuthSystem::circuit_artifact`). A stored copy that fails it is
evicted, and a mirror's copy that passes is kept. Only a `Pinned` file reaches a backend, which
checks the decompressed content against its own pin.

| Host | Entry | Store | Mirrors |
| :-- | :-- | :-- | :-- |
| Browser | siros-zkp-req-wasm's `obtainProver` | a Cache Storage cache | the page's `fetch`: the v1 Longfellow file's URL, then base URLs |
| Mobile | engine-adapter-sdk's `circuit_artifact` | the app's bundle or storage (`CircuitFiles`) | the app's `CircuitDownload` |
| Server and headless | engine-adapter-server's `circuits::CircuitFiles` | a directory | none |

No host in this repository proves natively. A native prover of the server or the headless
holder obtains its file from `Sources` over `CircuitFiles`, and hands the `Pinned` file to its
loader. `proving/scripts/fetch-artifacts.sh` downloads every artifact from its reference copy.

| System | Artifact | Bytes | SHA-256 |
| :-- | :-- | --: | :-- |
| Longfellow v1 | `circuits.zst` | 395,608 | `6c4b96ed…5c3b` |
| Vega v1 | `shapes.zst` | 361,395 | `b457ba53…b4df` |
| Longfellow 0.7, decoy-digest | `nym_auth_mdoc_v07.lfa2.zst` | 152,142 | `218a72de…34bd` |
| Longfellow 0.7, item | `nym_auth_mdoc_v07_item.lfa2.zst` | 2,579,703 | `8f4da417…c173` |

Each 0.7 artifact is one zstd frame of an LFA2 archive of two LFC2 circuits. siros-zkp-catalogues
pins each archive's table (`system::V07_ARCHIVE`, `system::V07_ITEM_ARCHIVE`). The Longfellow
backend reads the archive and checks each entry's offset, field, circuit id, size and SHA-256
against the table. The circuit reader recomputes each id. The item artifact lies in the rulebook
repository itself; `fetch-artifacts.sh` takes it at commit `f65ebd8`.

## API

### Rust

* `catalogue::NymAuthQuery::from_query(ZkpReqQuery)` gives `Catalogued::NymAuth` for a query
  that follows the catalogue, `Catalogued::OtherType` for another credential type, or the
  `CatalogueRule` it breaks.
* `NymAuthQuery::options()` gives each option; `NymAuthOption::pair(formats, system, date)` gives
  its `UsablePair` or the `PairRefusal` of Section 1.3.
* `attestation::TestedAttestation::of(mdoc, proof_time)` runs the tests of system rulebooks
  Section 7, step 1, on an mdoc `siros-mdoc` parsed: the nym_auth form, the issuer signature
  under the Document Signer's key, and the validity; a parsed mdoc lists the digest of every
  item. `Unusable` carries the Section 9 codes of the failed tests.
* `attestation::UsableAttestation::new(tested, admitted, query)` takes the `AdmittedIssuer`
  (`siros-trust`) of the same Document Signer for the same query (N3), or gives `OtherIssuer`.
* `attestation::OpenedSeed::open(credential, &SecretSeed)` requires `SHA-256(secret_seed) = ssc`
  for the v1 items. For nym_auth 0.7 the seed must open `bsc`, which gives the committed
  `birth_date`. `Answer::new` opens it again for each answer.
* `registry::select(mdoc, formats)` gives the first of the Verifier's systems that reads the
  attestation's layout (`layout::Layout`).
* `request::NymAuthRequest::new(&Authenticated, VerifierIdForm, &Registry)` (feature `request`)
  gives the `Session` of a verified request, or the `RequestRefusal`. The request is signed
  (`openid4vp-v1-signed` over the DC API), trusted, and answered in a Response Mode that
  `policy::encrypted_mode` admits over the registry. A registration certificate in its
  `verifier_info` needs the trust service's verdict in the decision's facts (design doc,
  reading 22). Its `verifier_id` is one of two forms:
  - the Client Identifier, refused when the verdict names an intermediary;
  - `semantic_id:` and the end Relying Party's semantics identifier: the verdict's, else the
    access certificate's. Under a WRPAC natural-person policy it is the `serialNumber`, under a
    legal-person policy the `organizationIdentifier` (ETSI TS 119 475, Clauses 5.1.3 and 5.1.5;
    TS 119 411-8).
* `presenter::Answer::new(pair, attestation, secret_seed)` (feature `request`) holds when the
  attestation is usable for the pair's query, the seed opens `ssc` and the option's assertions
  hold, for an attestation tested at the pair's date; `Prepared::new(answer, &NymAuthRequest)`
  gives the `Prepared` of the answer in the request's session: `data_to_sign`, `statement`,
  `job(device_signature)`, `assemble(&ProofOutput)`, and `prove(device_signature, prover)` for a
  linked prover.
* `request_object::check_request(request_object, signing, channel, encryption_keys, &Registry)`
  takes the keys of the Verifier's metadata the host resolved, and its Response Mode meets
  `policy::encrypted_mode` as the wallet's does. `CheckedRequest::transcript(jwk_thumbprint)`
  refuses a thumbprint of none of those keys. With `VerifierId::x509_san_dns(&ClientId,
  Intermediary)` or `VerifierId::semantic(&SemanticIdentifier)`, they give the Verifier's
  `Session`.
* `LongfellowProver::load(circuits_zst)`, `LongfellowVerifier::load(circuits_zst)` and
  `VegaNymAuth::load(shapes_zst)` are the backends.
* `siros_zkp_req::vp_token_json` and `vp_token_cbor` build the `vp_token`.
* `verify::verify(&VerifyInput, &dyn ProofVerifier<NymAuthSystem>)` gives `Verified<NymAuthSystem>`
  or a `Rejection` with its Section 9 code. (The verdict is generic over the system tag — the
  standard pattern's `crate::pattern` `verify::<R>` returns `Verified<R::System>` for any
  rulebook.) Its `trust_anchors` are the Verifier's own certificates: the
  Document Signer is one, or one of them signs it under TR3's path rules
  (`IssuerChain::validate_path`): both certificates valid at the Verifier's clock, the anchor a
  CA whose keyUsage, when present, allows keyCertSign, no critical extension TR3 does not
  process, and ECDSA P-256 with SHA-256 or P-384 with SHA-384. `verify::check_presentation` runs
  the structural checks alone.

### FFI (Kotlin, Swift)

`zkp_req_session` (→ `FfiSession`), `zkp_req_jwk_thumbprint`, `zkp_req_vp_token_json`,
`zkp_req_vp_token_cbor`, and `zkp_req_verify` with a host-implemented `FfiProofVerifier` and the
verifier's DER `trust_anchors`. `ZkpReqError` carries the request's `error_code`
(`invalid_request`, `access_denied`) and a stable `code`. Indexes are `u64`. Proofs come from
the Holder's side (`presenter::Prepared`), which proves in-process through a
`Prover<NymAuthRulebook>`.

### Browser

`wasm-pack build proving/siros-zkp-req-wasm --target web`, for a desktop browser. JavaScript
receives `ZkpProvers` (its constructor, `loadLongfellow(circuits_zst)`, `loadVega(shapes_zst)` and
`systems()`) and `vpTokenJson`. `vpTokenJson` takes each presentation as `ZkpPresenter.assemble`
writes it, in the shape of the nym_auth rulebook's PR #12 (decision O7). Bytes are `Uint8Array`. A
refusal throws `{error_code, kind, code}`. Rust code proves through `ZkpProvers` as a
`Prover<NymAuthRulebook>`, on one thread, with no Web Worker pool and no cross-origin isolation.
The wasm surface itself is unchanged by G4: the generic machinery sits beneath it, instantiated at
the nym_auth rulebook.

Built with wasm-pack 0.15.0 and wasm-opt 116, the module is about 2.6 MB (0.68 MB with brotli at
quality 11) and its JavaScript glue 23 KB (5 KB); the exact sizes vary with the source paths the
module embeds. It links zk-cred-longfellow under MPL-2.0, part of it derived from Google's
longfellow-zk under Apache-2.0; a page that serves it carries their notices.

## The frontend package

`@sirosfoundation/zkp-req` (wallet-frontend, `packages/zkp-req`) defines the wallet's side:
`ZkpReq` runs `match`, the consent screen and `prove` across queries, and a host runs a
`ZkpPresenter`. Its host contract hands the presenter DER anchors per query
(`anchors(authorities)`). The core matches `trusted_authorities` against the facts siros-trust
computes at registration from the trust store the host provisions
([the design, section 10.3](wallet-core-design.md#103-the-superseded-presentation-crates)). The
browser facade
exports the provers and `vpTokenJson`.

## Acceptance gates

* **G1, honest path** (`crates/siros-zkp-catalogues/tests/flow.rs`,
  `crates/siros-dc-matcher-ffi/tests/zkp_req_api.rs`). For each system
  (`urn:circuits:longfellow:nym_auth:v1` on `longfellow-libzk-v1`,
  `urn:circuits:vega:nym_auth:v1` on `vega-v1`): a signed request passes intake, the credential
  is tested and its issuer admitted, the test host signs the data to sign with a P-256 device
  key and runs a test prover, the presenter assembles the presentation, ciborium reads it with
  the draft's structure, and the Verifier accepts it. The
  pseudonym equals `SHA-256(DST ‖ secret_seed ‖ 0^32 ‖ SHA-256(verifier_id))`, written out in
  the test.
* **G1 with real proofs** (`proving/e2e/tests/real_proofs.rs`, ignored: run with `--release`
  after `proving/scripts/fetch-artifacts.sh`). For each system the backend builds the witness
  and proves, and the Verifier with the same backend accepts; once with `age_check` `18+`, once
  with `0-2025`, whose E lies in year 0000.
* **G2, differential** (`crates/siros-zkp-catalogues/tests/readdit.rs`). readdit 1cf3f26, the reference code of the system
  rulebooks' Section 10, reads a credential of the test issuer in a redirect session. For both
  systems, this crate reaches readdit's mdoc fields, issuer key, `SessionTranscript`, data to
  sign, e2, `verifier_input` and pseudonym. readdit's v0.4 presentation maps onto the draft's:
  `issuer_key_set` and `proof_time` move into `Proof.inputs`, `proof` becomes
  `Proof.zk_proof`, and `proof_backend` is new.
* **G3, refusals** (`crates/siros-zkp-catalogues/tests/refusals.rs`). One table holds one fixture per refusal rule: the
  request rules (`invalid_request`), `vp_formats_not_supported`, the Wallet codes of the system
  rulebooks' Section 9, and the Verifier's codes. Each row asserts the exact typed error. An
  issuer the query's `trusted_authorities` do not admit matches nothing; `siros-trust` tests
  that rule, and `crates/siros-zkp-catalogues/tests/usable.rs` the binding of the admission to the Document Signer and the
  query.
* **G4, known answers** (`crates/siros-zkp-catalogues/tests/known_answers.rs`). The `age_check` examples of the specs, the
  29 February cases worked by hand from the catalogue's rule, and the pseudonym and session
  vectors the provers ship.
* **G5, tamper** (`crates/siros-zkp-catalogues/tests/flow.rs`). A changed public input, a changed result and a presentation
  for another request each reach the proof check and are refused there. With real proofs: a
  presentation for another session is `proof_invalid` with Longfellow and `public_input` with
  Vega, and a `zk_proof` one byte short is `proof_encoding` with both.
* **G6, build.** `matcher.wasm` within its budget, Kotlin and Swift bindings generated,
  `cargo clippy --workspace --all-targets --all-features -- -D warnings` and
  `cargo fmt --all -- --check` clean in both workspaces, the picker crates on Rust 1.89, and the
  browser module importing only wasm-bindgen's modules.

## Licence

BSD-2-Clause, as the rest of the repository. `session.json` and `pseudonym.json` come from
zk-cred-vega (BSD-2-Clause). `readdit.json` holds values readdit computed; readdit's code stays
upstream. The backends depend on zk-cred-longfellow (MPL-2.0) and zk-cred-vega (BSD-2-Clause).
