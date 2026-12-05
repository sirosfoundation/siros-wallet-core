# Adding a new mdoc + circuit credential — the concrete work after the generalization

The owner's question: after the ZKP architecture review's work lands, what does supporting a new mdoc-based credential with its own circuits actually entail? The answer, concretely, with the surfaces named and the non-changes proven.


## The operator's architectural directive (2026-12-05)

The circuits are out of scope for the rulebook architecture. Everything else is parametrized, config-driven library code:

**The standard pattern** (the 80%): claims → seed → derivation → witness → proof → verify. A rulebook that fits this pattern is expressed as configuration (the doctype, the claim names, the seed path, the system registrations, the artifact pins) plus derivation closures (how the pseudonym is computed, how the witness is assembled). The common library composes the entire flow from the config + the closures — the rulebook module is declarative registration, not structure.

**The escape hatch** (the 20%): a rulebook that doesn't fit the standard pattern (unusual seed delivery, non-standard witness structure, custom verification) implements the underlying traits directly — calling the same primitives the standard path composes, but by hand. The primitives stay public and composable; the standard path is sugar over them.

**The three layers:**
1. The primitives (the raw tools): the mdoc parsing, the seed extraction, the witness construction, the proof execution, the verification — public, composable APIs
2. The standard pattern (the library): a parameterized flow composing the primitives in the standard order, driven by the rulebook's config + closures
3. The rulebook (the config): the data + the derivations, expressed declaratively


## The shape of the answer

After the five gaps close (the dispatch seam, the witness split, the system-agnostic statements, the opened registry, the SDK retirement), adding a new mdoc credential is **one crate module + one circuit pipeline + one issuer + one verifier** — and **zero changes** to the protocol layer, the engine, the presentation matching, the SDKs, or the crate count.

## The rulebook registry (#198, 2026-12-05)

The rulebook lands in **`siros-zkp-catalogues`' registry** (`src/registry.rs`) in one of **two shapes**, and the registry's dispatch composes either behind the one selection:

- **`config nym_auth`** — the standard pattern (`src/pattern/`) driven by the config + derivation closures (`src/rulebook.rs`): the 80% form, **the default** (validated live as the default, v0.12.0).
- **`native nym_auth`** — the hand-written chain (`src/attestation.rs`, `src/presenter/`, `src/verify.rs`), calling the primitives by hand: the 20% form (the escape hatch), selectable, never the default. nym_auth's own hand-written modules are the **example native plugin** — the template a second native rulebook follows.

A host selects by entry ID (`registry::Shape::of("native nym_auth")`; the wasm presenter takes an optional `rulebook` member of its `prepare` input); an unknown ID refuses. Both entries produce byte-identical presentations — `tests/config_equivalence.rs` pins the chains, `tests/registry.rs` pins the dispatch. A new rulebook registers as either shape: a config entry is another `Rulebook` implementation over the pattern; a native entry is another chain over the primitives.

## What is built (per new credential)

### 1. The rulebook module (in `siros-zkp-catalogues/src/<rulebook>/`)

| Piece | What it is | The nym_auth precedent |
|---|---|---|
| The claims and grammar | The request grammar (which claims the query asks, the option/option-set structure) | `request.rs`: pseudonym, age_check |
| The catalogue entry | The doctype, the form (mdoc), the systems that prove it, the artifact pins | `catalogue/mod.rs`: `MDOC_DOCTYPE = "eu.europa.ec.eudi.nym_auth.1"` |
| The witness types | How the mdoc's claims map to the circuit's witnesses — the rulebook owns the types, not the prover | `attestation.rs`: the seed, the salt, the issuer key, the proof time |
| The seed delivery | How the issuer delivers the seed/salt to the wallet — the `[doctype, claim]` path | `plan/seed.rs`: the `[MDOC_DOCTYPE, "ssc"]` auxiliary data path |
| The prover implementation | The witness-to-proof mapping (if using an existing system: just the mapping; if a new system: the backend too) | `prover.rs`: the generic `Prover<R>` at the rulebook's instantiation |
| The verify check | The response-side verification of the proof | `verify.rs` |

**Size estimate**: ~500–1,500 lines per rulebook module, depending on the claim count and the option complexity. nym_auth itself is the calibration: the full module is ~4,650 lines, but much of that is the systems' Rust backends and the testing fixtures — the rulebook proper (the grammar, the catalogue entry, the witness, the seed) is ~1,200.

### 2. The circuit pipeline (in `proving/`)

| Piece | What it is | The Longfellow precedent |
|---|---|---|
| The circuit design | The R1CS constraints (the cryptographic work: what the proof proves, which claims it consumes, the public inputs vs the witnesses) | Longfellow's pseudonym derivation + age check |
| The compiled artifacts | The `.r1cs` files, the witness generators, the proving/verification keys | `proving/artifacts/longfellow/` |
| The backend crate (if a new system) | The prover that executes the circuit — the 1.95-scale backend | `proving/siros-zkp-backend-longfellow/` |
| The artifact pins | The SHA-256 digests registered in the system's catalogue entry (the pins the four prover hosts verify) | The `LONGFELLOW_ID` system's pinned artifacts |

**Size estimate**: the circuit design is the real work — the cryptographic engineering of the constraints. The backend implementation is mechanical if the circuit compiles through the standard toolchain (the proving workspace's existing infrastructure). If the new credential uses Longfellow or Vega (existing systems with new circuits), the backend is reused and only the witness mapping changes.

### 3. The issuer (in the environment)

The mdoc issuer that produces the new doctype with the right claims and the seed delivery. The vc-apigw's existing mdoc issuance machinery handles this — a new scope, a new document in the datastore, the seed riding the auxiliary data path.

### 4. The verifier (in the environment or the QTSP)

A verifier that requests the new credential type: a `zkp_req` query naming the new doctype and the systems. The request goes through `siros-zkp-req`'s existing grammar — no protocol change.

## What is NOT changed (the generalization's payoff)

| Layer | Why it needs nothing |
|---|---|
| `siros-zkp-req` (the protocol) | Already format-neutral and system-neutral — `CredentialType::SdJwt`, `W3c`, `Profiled` shapes already parse; the `System` trait already judges any system |
| `engine-core` (the flow) | The ZKP matching goes through the presentation core → the catalogue dispatch; the engine holds no ZKP |
| `siros-presentation` (the matching) | The dispatch seam routes to the new rulebook; the matching is the same code |
| The SDKs (Kotlin/Swift) | After the retirement: the core is the only implementation; the SDKs hold no ZKP |
| The crate count | "Capability growth never adds a crate" — the new rulebook is a module in `siros-zkp-catalogues` |
| The prover interface | The same four-host seam; the types it carries are the rulebook's, but the interface is unchanged |

## The concrete example

A "proof_of_residence" credential (the hypothetical):

```rust
// src/proof_of_residence/catalogue.rs — ~30 lines
pub const RESIDENCE_DOCTYPE: &str = "eu.europa.ec.eudi.proof_of_residence.1";

// The catalogue entry: the doctype, the form (mdoc), the systems
// (Longfellow V2 — a new circuit in the existing system), the pins.

// src/proof_of_residence/witness.rs — ~100 lines
// The witness: country, city (the claims), the issuer key, the proof time
// The seed delivery: [RESIDENCE_DOCTYPE, "residence_seed"]

// src/proof_of_residence/prover.rs — ~200 lines
// The witness-to-proof mapping for Longfellow V2's residence circuit

// proving/artifacts/longfellow-v2-residence/
// The compiled circuit, the proving/verification keys, the pins
```

The verifier's request goes through `siros-zkp-req` unchanged; the wallet's matching goes through the dispatch seam to the new module; the prover runs through the same interface; the SDKs know nothing.

## The critical path (the order of work)

1. **The SDK retirement** (gap 5) — the prerequisite: if the old copies remain, every new rulebook lands beside a competing implementation.
2. **The dispatch seam** (gap 1) — the registry that routes to the new rulebook.
3. **The witness split** (gaps 2–3, mdoc-scoped) — the rulebook-owned witness types, the per-doctype seed path (not per-format: mdoc stays the form).
4. **The system registry opening** (gap 4) — the `proves_over` parameterized, the systems list extendable.
5. **The new rulebook itself** — the work this section describes.

Steps 1–4 are the generalization (one deliberate refactor); step 5 is the first new credential (the proof that the generalization worked).

## The UX surface — what a new rulebook renders (G9)

A new rulebook's SDK-side cost is **zero wording work** if it declares its vocabulary: per feature, locale-keyed descriptions of what the feature proves. The manifest entry carries the vocabulary; the engine's match/consent asks carry the descriptors; the SDKs render generically with locale fallback. The per-VCT resource wording remains for plain (non-ZK) disclosures only.

## The general oracle — how a new rulebook proves itself (G7)

Without a hand-written twin to diff against, a new rulebook's equivalence proofs are: the **conformance vectors** (generated per rulebook: the request/presentation/refusal tables), the **proving e2e** (the real circuits proving the chain, each system's Verifier cross-accepting), and the **live deployment run** (every gate; the per-credential stability of every derived value). CI proves the bytes; the build proves the composition; the deployment proves the truth.
