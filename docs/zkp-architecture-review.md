# ZKP architecture review: the state of the `zkp_req` stack

Dec 4, 2026. A full review of the zero-knowledge presentation stack across the
SIROS ecosystem — `siros-wallet-core` (the two ZK crates, the presentation
core, the proving workspace), `siros-dc-matcher` (post PR #62), and the Kotlin
and Swift SDKs — against the question the owner is deciding: **what stands
between nym_auth-as-built and a generic ZKP capability, and what is the
investment?**

Method: every claim below cites the file that carries it. The normative
references are `docs/wallet-core-architecture.md` (the contract; its §4.7, §4.8
and N-rules), `docs/zkp_req_core.md`, `docs/zkp_req_request.md`,
`docs/zkp_req_response.md` (the specs), and AGENTS.md's invariants ("`zkp_req`
is protocol; nym_auth is a credential capability", "The ZK stack is two crates,
permanently"). The rulebook itself is external (`nym_auth_rulebook.md` 0.5 at
commit `e65861c`; the `_nymrb_recon/nym_auth_rulebook/` copy here is 0.4).

---


## Terminology note (the owner's refinement, 2026-12-05)

"Circuit discovery" is the mechanism — how a wallet discovers which circuits are available for a proof request. The "catalogue" (the rulebook's curated list of circuits with artifact pins) is ONE implementation of circuit discovery. Vendoring circuits is another. A dynamic registry is a third. The gap analysis below uses "circuit discovery" for the mechanism; "catalogue" for the current implementation.


## 1. The current architecture

### 1.1 What lives where

| Piece | Home | Role | Size |
| --- | --- | --- | --- |
| `zkp_req` protocol | `siros-wallet-core/crates/siros-zkp-req` (v0.11.0, `publish = false`) | The DCQL extension: `_req`/`_req_sets`, `vp_formats_supported.zkp_req`, the usable pair, `ZkpPresentation`, the `vp_token`, the Verifier's structural steps | 1,509 lines, 10 modules |
| nym_auth rulebook | `siros-wallet-core/crates/siros-zkp-catalogues` (v0.11.0, `publish = false`) | The function catalogue, the systems in code, the policy (N2), the witness chain (N3/N4), the prover interface, the Verifier | 4,653 lines |
| Matching (A2) | `siros-wallet-core/crates/siros-presentation/src/matching/zkp.rs` + `plan/proof.rs`, `plan/seed.rs`, `respond/*` | The wallet's plan and phase 2 over the catalogue | part of `siros-presentation` |
| The provers | `siros-wallet-core/proving/` (a separate workspace, Rust 1.95) | `siros-zkp-backend-longfellow`, `siros-zkp-backend-vega`, `siros-zkp-req-wasm`, `e2e` | 937 lines of glue |
| The picker's ZKP | `siros-dc-matcher/crates/siros-dc-matcher-engine` over the wallet core, git-pinned at `702a7b2` | K2 matching over the registered blob | the engine switch, PR #62 |
| The verifier-side remnants | `siros-dc-matcher/crates/siros-dc-matcher-core/src/{zkp_req,zkp_req_response,proof_time}.rs` | Published (crates.io) planner/response-check/proof-time for verifier builds; kept deliberately | 1,713 of the core crate's 2,481 lines |
| SDK copies | `siros-sdk-kotlin` (~34 KLOC of main-source files carrying ZK identifiers), `siros-sdk-swift` (~19 KLOC excluding generated bindings) | The pre-core ZK stack: CircuitZk profiles, proof systems, `ZkpReq` ports, native provers | §6 below |

### 1.2 The layering, as built

The dependency graph the architecture fixes (§4, L1) and the code agrees with:

```
siros-dcql (L1: the query model, trusted_authorities)
     ▲
siros-zkp-req (L1: protocol — no prover, no system, format-neutral)
     ▲                       siros-oid4vp, siros-mdoc, siros-trust (L1)
siros-zkp-catalogues (L1: the rulebook — features carve it:
     │   default `credential`; `request` adds N2 + the presenter chain)
     ▲
siros-presentation (L3: matching/zkp.rs, plan/proof.rs, respond/prepare.rs)
     ▲
proving/* (a second workspace: the backends behind NymAuthProver;
     │   zk-cred-longfellow needs Rust 1.91, above the root floor)
siros-dc-matcher-engine (the picker, K2: presentation's no-`wallet` subset)
```

The engine crates hold **no ZKP of their own**: `engine-core/src/oid4vp/mod.rs`
passes the verifier's `client_metadata` through `MatchParams` to the host —
"the wallet's planner reads `vp_formats_supported.zkp_req`'s circuit lists for
the plan's system_filter" (lines 186–193) — and the issuance side reads only
the auxiliary-data advertisement (`engine-core/src/oid4vci/auxiliary.rs`,
"Credential Auxiliary Data v0.1": the engine decides that a secret-delivering
response MUST be encrypted and never touches a secret value). The ZKP logic
all lives in the three crates above, exactly as R-G1 demands.

### 1.3 What PR #62 changed in the picker

`siros-dc-matcher` at `34ba08b` (merge of `6d798cf`, Dec 3 2026) deleted the
second copy of the matching semantics — `core::evaluator`, `core::profile`,
`core::purpose`, `core::request`, `core::circuit_capabilities`, and the
in-repo `siros-dcql` fork — and now runs `siros-presentation`'s K2 subset over
its registered blob through the new `siros-dc-matcher-engine` crate
(`docs/engine-switch.md`, "What was deleted, and what replaced it"). The
`zkp_req` registration parameters retired with it: "the nym_auth systems in
code know their circuits and their functions (N5)". The verifier-side trio
stays in the published core crate because published verifier builds resolve
it from crates.io; `docs/engine-switch.md` names the condition for its
removal: "the wallet core supersedes them only when the verifier migrates."

---

## 2. nym_auth in detail

### 2.1 The rulebook, as code

The catalogue crate maps one-to-one onto the rulebook's sections
(`crates/siros-zkp-catalogues/src/lib.rs` module table):

| Module | Rulebook part |
| --- | --- |
| `catalogue/` | `pseudonym`, `age_check`, the query rules (0.5) |
| `age.rs` | `range`, E and C |
| `verifier_id.rs` | Verifier identity, `verifier_input`, the `sha-256` pseudonym |
| `system.rs` | Longfellow and Vega, Sections 1–3 and the artifact pins (Section 8) |
| `policy.rs` | Binding and response confidentiality (the N2 rules) |
| `pair.rs` | The usable pair (`zkp_req` §1.3) |
| `mdoc.rs` | The ISO/IEC 18013-5 form of the attestation |
| `attestation.rs` | The credential tests (Section 7, step 1) and the witnesses |
| `presenter/` | The answer, the statement, the job, the presentation |
| `prover.rs` | The prover interface and the `Statement` |
| `verify.rs` | The Verifier (`zkp_req` §4.1; system rulebooks §9) |

The credential types: `eu.europa.ec.eudi.nym_auth.1` (mdoc `docType`,
`catalogue/mod.rs:19`) and `eu.europa.ec.eudi.nym_auth.bbs.1` (the `bbs_cd`
schema id, line 27). The undisclosable set is four claims — `ssc`, `psc`,
`secret_seed`, `birth_date` (line 35) — enforced at matching (A1: "No query
other than `zkp_req` may disclose a nym_auth undisclosable attribute") and by
`Debug` impls that print nothing (`mdoc.rs:194–217`, `attestation.rs:344`,
`proving.rs:96`).

Two grammars for `age_check` (catalogue/mod.rs:533–604): the rulebook's
`range` form (`"18+"`, ages at the proof date) and the bound form (`ge`/`le`
full dates) that the deployed verifier chains emit — the realeyes demo's
`nym_auth_pseudonym_age` preset and the native wallet's
`PredicateFunctions.AGE_CHECK` (the comment cites issue #149: the web wallet
could not answer a `le` request). One form per item, never mixed. This is a
deliberate deviation from rulebook v0.5's `range`-only direction, documented
in the code.

### 2.2 The systems

`system.rs` defines both systems as a **closed enum**:

| | Longfellow | Vega |
| --- | --- | --- |
| `system_id` | `urn:circuits:longfellow:nym_auth:v1` | `urn:circuits:vega:nym_auth:v1` |
| `proof_backend` | `longfellow-libzk-v1` | `vega-v1` |
| Artifact | `circuits.zst`, 395,608 B, pinned | `shapes.zst`, 361,395 B, pinned |
| `zk_proof` length | any ≤ 1 MiB | exactly 96,079 bytes |
| E/C window | 0000-01-01 .. 9999-12-31 | the same |
| Supports | `pseudonym` with `known-offender-matching-ssc`, `prf: sha-256` | the same |

Both prove over `Form::Mdoc` only — `NymAuthSystem::form()` returns
`Form::Mdoc` unconditionally (system.rs:171–173), and `proves_over` matches
only `MsoMdoc { doctype == MDOC_DOCTYPE }` (system.rs:245–250). `bbs_cd`
exists as a query shape (`Form::BbsCd` with `schema_id_value`,
`Prf::HashdhBls12381G1` defined for it) but no system proves it: "`urn:mms:
bbs-cd:nym_auth:v1` is not listed: no Wallet proves it yet" (system.rs:4).
`NymAuthSystem::ALL` is `[LongfellowV1, VegaV1]` — a second registry, in code,
exactly as N5 and R-G8 require.

### 2.3 The witness chain

The chain is a sequence of constructor-witnesses (R-G3), each carrying one
rule, each with a stable code:

```
Mdoc (siros-mdoc parse)
  → TestedAttestation::of(mdoc, proof_time)        attestation.rs:203   N3 step 1
      the nym_auth form (mdoc.rs read_mdoc), the issuer signature under the
      Document Signer's P-256 key, validity [validFrom, validUntil)
  → UsableAttestation::new(tested, AdmittedIssuer, query)   attestation.rs:278   N3 step 2
      the admission names this Document Signer, for this query's authorities
  → OpenedSeed::open(credential, secret_seed)      attestation.rs:361   N4
      SHA-256(secret_seed) == ssc; opened again for every use
  → Answer::new(pair, attestation, secret_seed)     presenter/answer.rs:53
      the query's authorities, the pair's proof date, the option's
      assertions (age bounds vs birth_date), the seed
  → Prepared::new(answer, &NymAuthRequest)         presenter/proving.rs:107
      the session (Handover + verifier_id), the statement, data_to_sign
  → job(device_signature)                          presenter/proving.rs:204
      the device signature verifies under the MSO's device key
  → prover.prove(job) → ProofOutput → assemble     presenter/proving.rs:226,267
      the prover's pseudonym equals the catalogue's; the zk_proof length fits
```

The delivered seed comes from the credential's auxiliary data:
`siros-presentation/src/plan/seed.rs` reads the one `hash_commitment` entry
whose `path` is exactly `[MDOC_DOCTYPE, "ssc"]` (line 15: `const SSC:
[&str; 2] = [MDOC_DOCTYPE, "ssc"]`), requires `alg: sha-256`, no `encoding`,
and a 16-byte base64url `opening` — the Credential Auxiliary Data v0.1
delivery (nym_auth rulebook PR #12), zeroized on drop.

### 2.4 The pseudonym and the statement

`verifier_id.rs` is the derivation, fully in code:

- `verifier_id`: `x509_san_dns` → the Client Identifier itself; `semantic` →
  `"semantic_id:"` + the access certificate's semantic identifier
  (ETSI TS 119 475 clauses 5.1.3/5.1.5 — `request.rs:62–70`).
- `verifier_input`: `SHA-256(verifier_id)` for the matching configs, zeros for
  `user-managed-pseudonym-xsite-ssc`, `SHA-256(id ‖ SHA-256(verifier_context))`
  for `account-recovery-ssc` (verifier_id.rs:160–169).
- The pseudonym, `ver` 1, `prf: sha-256`:
  `SHA256("nym_auth/v1/<config>" ‖ secret_seed(16) ‖ prover_input(32) ‖
  verifier_input(32))`, with `prover_input` the 32 zero bytes for the ssc
  configurations (verifier_id.rs:171–188). Both sides compute it; the
  prover's output is checked against it at `assemble`
  (proving.rs:227–229) and the honest-path test writes the formula out
  (`zkp_req_core.md`, gate G1).

The `Statement` (`prover.rs:24–43`) is what binds wallet and Verifier: system,
proof_backend, the Document Signer (DER certificate + P-256 point), T
(`proof_time`), E and C, `verifier_input`, the `SessionTranscript`, and e2
(the digest of the device-signed message). The wire form of the answer is the
`ZkpPresentation` CBOR map — `system_id`, `proof_backend`, `req_set`, `proof`
(the `ProofEnvelope`: `inputs {issuer_key_set, proof_time}` + `zk_proof`),
`results` (`zkp_req_response.md` §Shape; `presentation.rs`).

### 2.5 The policy

`NymAuthRequest::new` (request.rs:32–47) is N2 as a constructor: signed
(`openid4vp-v1-signed` over the DC API), a positive trust verdict, an
encrypted Response Mode whose key intake gave, no registration certificate,
the origin in `expected_origins`. `policy.rs` implements the same rules over
the picker's `UnverifiedRequest` through the `PolicyRequest` trait — the one
rule, two request types, satisfying K2's "the picker runs the presentation
component's matching".

---

## 3. The split assessment: protocol / capability / implementation

The three-way split the architecture fixes is real in the code, with one
structural exception and a set of named, contained leaks.

### 3.1 Where it holds

**The protocol crate is genuinely format-neutral and prover-free.**
`siros-zkp-req` holds no system and no catalogue: `select.rs` judges a system
through the `System` **trait** (`id`, `runs_on`, `proves_over`), not through
any nym_auth type; `query.rs`' `CredentialType` already models the forms a
second rulebook would arrive as — `MsoMdoc`, `SdJwt` (`vct_values`), `W3c`
(`type_values`), and `Profiled` ("a format whose own profile defines its
`meta` members, such as `bbs_cd`", query.rs:86–93). The `ProofEnvelope` keeps
`inputs` an open `Vec<(InputName, Value)>`; `structure.rs::answered_option`
(the Verifier's steps 1–5) checks no input names — the names
`issuer_key_set`/`proof_time` are `pub(crate)` constants of the **catalogue**
(`prover.rs:18–20`). The spec document `zkp_req_response.md` merges the two
layers in its `Proof` CDDL, but the code does not.

**The rulebook is one crate, carved by features for its consumers.** The
picker links `siros-zkp-catalogues` without `credential` (the catalogue, the
systems, the pairs, the policy); the wallet adds `credential` (the witnesses,
the presenter, the verifier); `request` adds N2 (Cargo.toml features,
`lib.rs:37–42`). This is the load-bearing reason the catalogue is a crate and
not a module of the protocol: "the rulebooks cross the layers… and its
consumers cut along its features" (AGENTS.md).

**The provers are behind an interface, and three host classes implement it.**
`NymAuthProver`/`NymAuthProofVerifier` (`prover.rs:140–179`) are implemented
by the two Rust backends, by the browser module (`ZkpProvers`,
`siros-zkp-req-wasm/src/lib.rs:91–96`), and by the Kotlin SDK through UniFFI
(`UniffiNymAuthNativeProver.kt`, the `NymAuthBinding` interface over
zk-cred-vega/zk-cred-longfellow/nymauth-native). The circuit artifacts are
data, pinned by digest and length (`system.rs::ArtifactPin`), checked before
decompression by every loader — N5's "a system is available exactly when its
circuits are loaded through the pinned `load`" holds.

**The split survived its first consumer migration intact.** The dc-matcher's
switch (§1.3) deleted that repository's copy of the semantics and re-planned
from the catalogue without touching `siros-zkp-req` — the evidence that the
protocol layer needs no change when a consumer changes.

### 3.2 Where it leaks

1. **The catalogue crate is one rulebook without a namespace.** Every module
   at its root is nym_auth-shaped (`catalogue`, `system`, `pair`, `policy`,
   `verifier_id`, `attestation`, `mdoc`, `presenter`, `prover`, `verify`).
   AGENTS.md knows: "When a second rulebook arrives, namespace its internals
   (`src/nym_auth/`, `src/<rulebook>/`) in the same change." Today a second
   rulebook cannot land without renaming every import of the first. This is
   the intended design's unpaid entry fee, not a flaw in the split.

2. **The presentation layer binds the one catalogue by name.**
   `matching/zkp.rs:144–147`:
   ```rust
   let query = NymAuthQuery::from_query(parsed)
       .map_err(ZkpRefusal::Catalogue)?
       .nym_auth()
       .ok_or(ZkpRefusal::OtherType)?;
   ```
   A `zkp_req` query for another credential type is refused as
   `other_credential_type` — there is no registry of catalogues to dispatch
   through, and `ZkpRefusal::OtherType` is terminal. The `Catalogued` enum
   (`NymAuth`/`OtherType`) is the seam a second rulebook would extend, and
   `siros-presentation`'s plan digest (A4), seed delivery (`plan/seed.rs`)
   and `plan/proof.rs` all name nym_auth types directly. The split is clean
   *inside* the ZK crates and *at* the matching boundary; it is a hard seam
   across it.

3. **The witness and statement types are nym_auth-mdoc types.**
   `Statement.issuer` is a `DocumentSigner` (DER certificate, P-256 point);
   `Statement.session_transcript` is the mdoc `SessionTranscript`;
   `ProofJob` carries the mdoc `IssuerSigned` bytes and a 16-byte seed
   (`prover.rs:47–94`); `Prepared::build` calls
   `device_signing_input(&session_transcript, &nym_auth_doc_type(),
   &DeviceNameSpaces::empty())` (proving.rs:129–133) — the 18013-5
   DeviceAuthentication structure; `verify.rs` rebuilds the same transcripts
   and checks `issuer_key_set` as one DER certificate with a P-256 key. This
   is the "capability" of nym_auth wearing the mdoc form, and it is *correct*
   for today's rulebook — but it is the code a second credential form cannot
   reuse (§5.1).

4. **The system registry is a closed enum.** `NymAuthSystem::ALL` has two
   members; `from_id` finds only them (system.rs:136–153). The trait seam
   (`siros_zkp_req::System`) exists precisely so this does not have to be
   closed — but the catalogue implements the trait for the enum and every
   consumer (`ZkpQuery::read`'s `systems: &[NymAuthSystem]` parameter,
   matching/zkp.rs:137) passes slices of the enum. Adding BBS-CD today means
   editing the enum and recompiling every consumer — which R-G8 endorses
   ("matching rules in code, versioned with the binary") but which makes
   "add a system" a core release, not a plug-in. The pluggability is in the
   *prover*, not in the *system list*.

5. **The trait names carry the rulebook's name.** `NymAuthProver`,
   `NymAuthProofVerifier`, `NymAuthQuery`, `NymAuthRequest`, `NymAuthSystem`,
   `NymAuthOption` — a second rulebook implementing "the prover interface"
   implements a trait named after the first. Cosmetic until rulebook two
   exists; renaming then is a breaking change of every binding.

6. **The published verifier trio is a protocol copy.**
   `siros-dc-matcher-core/src/zkp_req.rs` (772 lines, normative shape
   "rulebook v0.4") re-implements the planner the catalogue also implements,
   behind the 0.5-at-`e65861c` features: the drift is real (v0.4 vs v0.5;
   `docs/engine-switch.md`: "a request that the old planner accepted and the
   catalogue refuses… is refused now: the rulebook's rules, fail closed").
   It is a *published-artifact* constraint (crates.io consumers), not an
   architectural choice, and it has an owner and a removal condition.

7. **Minor doc drift.** `zkp_req_core.md`'s crate table and the architecture
   doc's R-G9 still say Rust 1.89; AGENTS.md and the root `Cargo.toml`
   (`rust-version = "1.94"`) and the dc-matcher CHANGELOG say 1.94 is the
   floor. The proving workspace is 1.95, zk-cred-longfellow needs 1.91 —
   the three-tier MSRV (1.94 core / 1.95 provers) is real but only AGENTS.md
   states it.

**Verdict.** The split is clean where it was hardest to keep clean — the
protocol layer — and it has been *proven* by one consumer migration (the
picker) and three prover hosts. The leaks are all of one kind: the capability
layer and its consumers name nym_auth's shapes instead of the rulebook's
seams. That is exactly the work "generalizing nym_auth" means.

---

## 4. The witness implementation, and what is hardcoded

What the witness chain assumes, item by item:

| Assumption | Where | What a new credential form needs |
| --- | --- | --- |
| The credential is an mdoc | `TestedAttestation::of(mdoc: &Mdoc, …)` (attestation.rs:203); `siros-presentation`'s `tested()` matches `Parsed::Mdoc` and returns `NotAnMdoc` otherwise (`plan/proof.rs:130–131`) | A per-form test constructor, or a form-generic `TestedCredential` the forms implement |
| The form is the nym_auth namespace: ES256 issuer signature, SHA-256 digests, exactly `birth_date` (tag-1004) + `ssc` (32 B) + optional `psc` (32 B) in one namespace named by the `docType` | `mdoc.rs::read_mdoc` (233–265), `read_elements` (276–299) — any other element is `FormError::Element` | A per-form reader; the nym_auth one stays as the mdoc profile |
| The seed is 16 bytes and `SHA-256(seed) == ssc` | `OpenedSeed::open` (attestation.rs:361–367); `SecretSeed([u8; 16])` | The commitment scheme is a rulebook parameter; the delivery already generalizes better than the opening (below) |
| The seed arrives as the auxiliary-data `hash_commitment` for the path `[doctype, "ssc"]` | `plan/seed.rs:15,91–104` | The path constant is mdoc-shaped; an SD-JWT form would carry a JSON-pointer-shaped path — the *entry format* (Auxiliary Data v0.1) already carries any path |
| The device binding is ES256 under the MSO device key over the 18013-5 DeviceAuthentication bytes of the nym_auth docType | `Prepared::build`/`job` (proving.rs:129–133, 204–217) | Per-form binding (an SD-JWT VC's would bind the KB-JWT-style input) |
| The proof's public inputs are one issuer certificate and a proof time | `ProofEnvelope` inputs written in `assemble` (proving.rs:233–250); checked in `verify.rs` (`ProofEncodingFault::Inputs`: "`inputs` holds other members than `issuer_key_set` and `proof_time`") | The system rulebook names its inputs; the envelope already carries any names — the *checks* are the system's to define |
| The statement is nym_auth's fields | `Statement` (prover.rs:24–43) | Per-system translation already lives in the backends; the *type* is shared |

The pattern: **everything hardcoded is either (a) the mdoc profile of
nym_auth — correct to hardcode, it *is* the rulebook's attestation section —
or (b) a name where a seam should be** (the `System` trait, the `Catalogued`
enum, the envelope's input names). The salt/hash-commitment derivation
itself (`pseudonym_sha256`) is config-parameterized and derives from two
32-byte values plus the seed — nothing in the formula is mdoc-specific; what
is mdoc-specific is where the two values come from.

---

## 5. The gaps for generalization

Three extension stories, in increasing order of work.

### 5.1 A new credential type: an SD-JWT VC with ZK capability

What exists: the protocol layer parses the query (`CredentialType::SdJwt`
with `vct_values`, query.rs:240–242); the catalogue declines it
(`form_of` returns `None` → `Catalogued::OtherType`, catalogue/mod.rs:399);
matching refuses (`ZkpRefusal::OtherType`).

What it takes:

1. **A rulebook for the SD-JWT form** (or an extension of nym_auth's — the
   rulebook's 0.4 text explicitly puts "SD-JWT VC encodings" out of scope, so
   this is a new rulebook section or a second rulebook): its attestation
   form (which claims commit to what), its seed delivery, its device
   binding, its proof inputs.
2. **Namespace the catalogue crate** (`src/nym_auth/`, `src/<new>/`) — the
   AGENTS.md-mandated change that everything else keys off.
3. **A form-generic witness chain or a second one**: the tests of a
   credential (issuer signature, validity, listed digests) as a trait the
   forms implement, with `TestedAttestation` the mdoc impl. The seed
   delivery needs its path decoupled from `[MDOC_DOCTYPE, "ssc"]`.
4. **Dispatch in `siros-presentation`**: `ZkpQuery::read` dispatches the
   parsed `ZkpReqQuery` to the catalogue its `CredentialType` names, instead
   of naming `NymAuthQuery`; `ZkpRefusal::OtherType` becomes "no catalogue
   for this type". `plan/seed.rs`, `plan/proof.rs`, the A4 digest's
   `verifier_id` member, and the A9 proof-statement rows follow.
5. **Undisclosable sets per rulebook**: `UNIDISCLOSABLE` is a nym_auth const
   consulted by the generic matching (`AskedType`); a second rulebook's
   undisclosable set arrives with its catalogue.
6. **A system that proves over the form**: `proves_over` is already
   credential-type-generic in the trait; the new system's rulebook pins its
   artifacts and its statement encoding; the backends' translations are
   per-system by construction.

### 5.2 A new proof system: BBS-CD is the test case

What exists: the query side is done — `Form::BbsCd`, `schema_id_value`,
`Prf::HashdhBls12381g1` defined for `known-offender-matching-ssc` on it
(catalogue/mod.rs:130–136); `zkp_req`'s `ProofEnvelope` names
`bbs-cd-plugins-v0.1` as a backend it carries (presentation.rs:246–247).

What it takes:

1. A `NymAuthSystem` variant: id `urn:mms:bbs-cd:nym_auth:v1`, its backends,
   its bound window, its `zk_proof` length rule, its artifact pins —
   `system.rs` is structured for exactly this addition.
2. A backend crate in `proving/` implementing `NymAuthProver`/
   `NymAuthProofVerifier` over the bbs-cd-plugins scheme, with the artifact
   pin check — the Longfellow backend (150 lines) and Vega backend show the
   shape of this work.
3. `proves_over` extended to `Form::BbsCd` — today both systems return
   `Form::Mdoc` from a match that ignores `self` (system.rs:171–173).
4. The hosts: the wasm `ZkpProvers` gains a `loadBbsCd`; the SDKs' UniFFI
   bindings gain the scheme; the SDK `BbsProofSystem`/`BbsCdPresenter`
   (Kotlin) and `BbsProofSystem` (Swift) already carry experimental versions
   of this — the core landing makes them the retired copies.

The `Statement` may not fit BBS-CD (its statement is a circuit-statement;
BBS proofs bind differently — no `SessionTranscript` for Vega either, per
`zkp_req_core.md`'s statement table). The backend interface takes the
statement by reference and the backends already translate per system; a
scheme whose statement is not the nym_auth fields is the case that decides
whether `Statement` stays shared or moves behind the rulebook.

### 5.3 A new rulebook

Everything in 5.1 plus: the `Catalogued` enum becomes a registry;
`NymAuth*` trait names generalize; the FFI/wasm surfaces
(`zkp_req_verify`'s host `FfiProofVerifier`, `ZkpProvers`) name their
systems per rulebook; the picker projection's "available system ids" (K1)
carries the union. The two-crate rule survives all of this by design — the
work is *inside* `siros-zkp-catalogues`, as AGENTS.md states.

---

## 6. The SDK retirement status

The architecture's §8 table names what each platform keeps and what the core
replaces. Measured against it:

### 6.1 Kotlin (`siros-sdk-kotlin`)

Roughly 70 main-source files (~34 KLOC) still reference the ZK identifiers
(`zkp_req`, `nym_auth`, `CircuitZk`, `ZkProofSystem`, `PPID`, Longfellow,
Vega). By the architecture's own classification:

| Class | Files (examples) | Architecture §8 verdict |
| --- | --- | --- |
| **The copies the core replaces** | `ZkpReqPolicy.kt` (a Kotlin re-statement of the N2 signed+encrypted policy — the exact rule `NymAuthRequest::new` owns); `VerifierIdSource.kt` (`verifier_id` derivation); `NymAuthFunctionHandlers.kt`, `PredicateFunctions.kt`, `NymPseudonym.kt` (the catalogue's functions); `SharedCircuitZkPlanner.kt`, `RulebookCircuitZkValidator.kt`, `CircuitZkResponse.kt` (the planner/validators); `ZkCircuitClient.kt` (562 lines: the circuit catalog client — N5 retired it); `DCAPIRequestRules.kt` | Replace with the core (R-G1: "Platforms MUST NOT keep their own copy of such a rule") |
| **Retired with the mdoc ZK path** | `ZkMdocPresentation.kt` (288), `LongfellowZkProofSystem.kt` (281), `VegaProofSystem.kt` (539), `LegacyZkCircuitZkAdapter.kt`, `CircuitZkLegacyDisclosure.kt`, the PPID context in `EngineTypes.kt:567` | Retire (architecture §9.8: "`mso_mdoc_zk`, `zk_system_type`… have no reference left", outside changelogs) |
| **The legitimate host surface** | `UniffiNymAuthNativeProver.kt`, `NymAuthBinding` (the prover host behind the core's interface), `ZkProverResidency.kt` (native memory management), the vendored UniFFI bindings (`zk_cred_longfellow`, `zk_cred_vega`, `nymauth_native`) | Keep as the prover host (F4: `secret_seed` stays in-process) |
| **A competing generalization** | `docs/CIRCUIT_ZK_PROFILES.md`: "nym_auth is one registered credential/circuit profile, not the generic engine… A host does not change SDK source code. It supplies a `CircuitZkProfile` in `WalletConfig`" | **Conflict**: R-G8 says "No rule MAY travel as data in the picker registration"; the SDK's profile model is rules-as-configuration |

### 6.2 Swift (`siros-sdk-swift`)

~19 KLOC excluding the generated bindings, same classes: the `ZkpReq/` port
(`ZkpReqPlanner.swift` 299 lines — its header cites "nym_auth rulebook v0.4"
and the **pre-#62** `siros-dc-matcher` docs; `ZkpReqResponseValidator.swift`
223; `ZkpReqProofTime.swift` 94; `ZkpReqVerifierId.swift`; `ZkpReqCbor.swift`;
`ZkpReqPresentationBuilder.swift`), the `CircuitZk/` native-prover surface,
`ZkProofSystem.swift` (555), `LongfellowZkProofSystem.swift` (299),
`VegaProofSystem.swift` (456), `BbsProofSystem.swift` (309),
`CircuitZkMatching.swift` (431 — the Swift port of Kotlin #404/#405, calling
the matcher FFI's `zkpReqPlan`), and `SirosWallet+ZkRegistry.swift`.
`CircuitZkMatching.swift`'s own header states the provenance: "over the
`siros-dc-matcher` FFI (`zkpReqPlan`, `matchDcqlWithContext`,
`SirosBlobBuilder` — vendored, loading)" — the FFI surface that PR #62 kept
but whose planner semantics the catalogue supersedes.

### 6.3 The state of the migration

- The engine path is live: both SDKs pin the engine AAR/XCFramework and carry
  `MatchParams.clientMetadata` so the wallet-core planner reads the verifier's
  `zkp_req` lists (the cross-repo backlog records the engine train at v0.2.20;
  Kotlin's `EngineTypes.kt:645` documents the requirement).
- The native ZK stack predates the core and is still the documented
  low-level API (`docs/TWO-APIS.md`: "ZK proving" listed as a native
  capability of the composed modules) — the retirement is **not started** in
  either SDK: every §8 "retired with the mdoc ZK path" file is still in the
  main source, and the acceptance grep (architecture §9.6, "No copies") would
  fail today.
- The Kotlin `ZkpReqPolicy`/`VerifierIdSource` copies are R-G1 violations
  *today* wherever both the engine path and the native path can answer one
  request; the Swift `ZkpReq` port targets rulebook v0.4 and the old FFI, so
  the drift has already begun (the catalogue's two-grammar `age_check` fix —
  issue #149 — exists only in the core).

---

## 7. The proving workspace's role

`proving/` is a separate workspace for one hard reason — zk-cred-longfellow
needs Rust 1.91 (`bigint_helper_methods`), above the core's floor, "and the
matcher plans with the nym_auth catalogue and compiles no prover"
(`zkp_req_core.md`). Its members:

- `siros-zkp-backend-longfellow` — `LongfellowProver`/`LongfellowVerifier`
  over `zk_cred_longfellow::nymauth`, artifact-pinned, translating the
  `Statement` into the hash-circuit slots (T in slots 1–160, E in 161–240,
  C in 241–320, `verifier_input` in 321–576, `params.tsv` constants inline).
- `siros-zkp-backend-vega` — `VegaNymAuth` over `zk_cred_vega::nymauth_vega`,
  same pin discipline, the statement as values 0–15.
- `siros-zkp-req-wasm` — the browser's `ZkpProvers` and, since #45, the
  `ZkpPresenter` chain (`prepare → dataToSign → sign (host WSCD/WebCrypto) →
  job → prove → assemble`), with the engine-validated facts as explicit
  inputs ("the engine validates the request… the presenter consumes the
  engine-verified facts… It does NOT re-validate the verifier's trust").
- `e2e` — the real-proof gates (`real_proofs.rs`, `--release`, after
  `scripts/fetch-artifacts.sh` pulls the pinned artifacts from the readdit
  reference copy at `1cf3f26`).

**Is the pluggability real?** At the prover seam, yes, and proven three times
over: two Rust backends, one wasm host, one UniFFI host, all behind
`NymAuthProver`, all checking the same pins, with the pseudonym checked
against the catalogue's own derivation at `assemble` — a wrong prover cannot
produce an accepted presentation (G5's tamper gates). At the *system* seam
it is deliberately not pluggable (§3.2 item 4): systems are code, versioned
with the binary, per R-G8. The one soft spot: `Statement` is shared by both
backends and both systems; a third system whose statement differs (BBS-CD)
will test whether the statement belongs behind the rulebook rather than in
the shared interface.

---

## 8. Recommendations, prioritized

**P0 — before any new rulebook or form is started.**

1. **Retire the SDK protocol copies.** Delete the Kotlin `ZkpReqPolicy`,
   `VerifierIdSource`, `NymAuthFunctionHandlers`/`PredicateFunctions`
   rule-keeping, `SharedCircuitZkPlanner`, `RulebookCircuitZkValidator`,
   `ZkCircuitClient`, and the Swift `ZkpReq/` port (Planner,
   ResponseValidator, ProofTime, VerifierId), routing both SDKs' engine path
   through the wallet core's FFI, whose bindings they already vendor. These
   are R-G1 violations today and the Swift port is already drifted (v0.4,
   pre-#62 FFI). Acceptance: the architecture §9.6 grep per repository.
   Estimate: mechanical, one release each.
2. **Decide the CircuitZk-profile question.** The Kotlin SDK's
   `CircuitZkProfile` configuration model (`CIRCUIT_ZK_PROFILES.md`) and the
   core's "systems in code" (N5, R-G8) are two incompatible generalization
   strategies living in one ecosystem. The architecture already decided this
   — rules in code — so the SDK profile surface shrinks to the prover host:
   `NymAuthBinding`/`ZkProverResidency` stay, profile registration goes.
   Doing this *before* generalizing the core avoids building the generic
   capability twice.
3. **Namespace `siros-zkp-catalogues`** (`src/nym_auth/`, per AGENTS.md) and
   introduce the catalogue dispatch seam — `Catalogued` as the registry,
   `siros-presentation`'s `ZkpQuery::read` dispatching on
   `CredentialType` — in the same change. Cheap now, a breaking change of
   every import after a second rulebook exists.

**P1 — the generalization itself.**

4. **Split the witness chain from the mdoc profile.** Keep
   `TestedAttestation`/`UsableAttestation`/`OpenedSeed`/`Answer`/`Prepared`
   as the *nym_auth mdoc* implementation; introduce the form-generic tests
   (issuer signature, validity, digest listing) each credential form
   implements, and decouple the seed delivery path from
   `[MDOC_DOCTYPE, "ssc"]`. An SD-JWT ZK form then reuses `Answer`,
   `Prepared`, `assemble` and the verifier's spine unchanged.
5. **Generalize the prover trait names and the `Statement` ownership** —
   either one trait per rulebook (honest) or a renamed generic trait whose
   statement type the rulebook fixes (cleaner). Do it with the namespace
   change (item 3) so the FFI breaks once.
6. **Land BBS-CD as the first proof of the seams** — the query side exists;
   the system variant, the `proves_over` extension, and a backend over
   bbs-cd-plugins validate items 3–5 against a real second form *inside the
   same rulebook*, which is the cheapest full test of the generalization.

**P2 — hygiene with deadlines.**

7. **Set the verifier-migration cutover for the dc-matcher trio.**
   `zkp_req.rs`/`zkp_req_response.rs`/`proof_time.rs` are a published v0.4
   protocol copy; the removal condition is named ("when the verifier
   migrates"). Convert the verifier builds to `siros-zkp-catalogues::verify`
   and delete the trio — until then it is the one place two rulebook
   interpretations ship.
8. **Fix the MSRV drift in the specs** (`zkp_req_core.md` 1.89 → 1.94;
   note the 1.95 provers tier) and the `zkp_req_response.md` `Proof` CDDL's
   nym_auth input names (move them to the catalogue's section, where the
   code already keeps them).
9. **Keep the SDK `BbsProofSystem`/`BbsCdPresenter` frozen** until the core
   lands the BBS-CD system (item 6), then retire them with the rest of §6 —
   they are the only places a second form is *already* attempted, and they
   will either become the core's first users or its first deleted copies.

**The investment picture.** The protocol layer needs no work — it is
neutral, tested, and survived one consumer migration untouched. The
capability layer needs one deliberate refactor (namespace + dispatch + the
witness split, items 3–5) before any second form is cheaper inside the
crates than beside them. The SDK retirement (items 1–2) is the largest
volume of work but the most mechanical, and it *must* precede the
generalization, or the generic capability will coexist with a
configuration-driven twin in the field. The proving workspace needs nothing
except the statement-ownership decision, which BBS-CD forces anyway.

## The operator's architectural directives (2026-12-05)

**The three-layer architecture**: primitives (the raw tools) → standard pattern (the library) → rulebook (the config). The standard pattern covers the 80% (claims → seed → derivation → witness → proof → verify); a non-standard rulebook calls the primitives by hand (the 20%).

**The priorities**: mdoc-based credentials first (the main generalization), SD-JWT stretch, BBS longer. Both Longfellow and Vega stay as first-class systems. The crate name stays `siros-zkp-catalogues`.

**"Circuit discovery"** is the mechanism; the "catalogue" is one implementation (vendoring and dynamic registries are others). The terminology lives in the docs; the crate identity is stable.

**The rulebook as config**: the target is ~120 lines per rulebook (config + derivation closures + the circuit), with the library composing the flow. The escape hatch provides raw access to the primitives.


## 9. The rulebook specification — the capability axes, the class, the versioning (2026-12-05)

Seen as a general capability system (not just nym_auth), the specification fixes **six axes** — every rulebook instantiates all six, and the manifest dispatches them:

| Axis | Where nym_auth fixes it | The general surface |
|---|---|---|
| The attestation form | `type Form` + `DOCTYPE` + `DIGEST_ALGORITHM` + the systems' curves + `CLAIMS` | the form profile, the doctype, the algorithms, the claims table |
| The claims grammar | `pattern/grammar.rs` + `form_of`/`read_config` | which query items the rulebook serves, with what parameters |
| The commitment | `SEED_CLAIM` + the witness phase's seed opening | which claim the seed commits to, how it opens |
| The pseudonym | `admits`/`verifier_input`/`pseudonym_value` | the verifier-scoped derivation and its policy |
| The systems | `systems()` → `SystemSpec` + the artifact pins | which circuits prove it, pinned |
| The proof | `job()` → `ProofJob` over the prover host seam | the statement, the witness instances, the proof |

Plus the **dispatch** (the manifest, per the confirmed shape): one file, one entry per rulebook, each entry carrying its impl (config inline or a library reference) and its circuit references.

### The class definition (G2, declared)

The pattern's class is **pseudonymous mdoc rulebooks**: verifier-scoped pseudonyms and seed commitments are the *defining* capabilities, not incidental features. Non-pseudonymous proofs (plain selective disclosure, attribute equality) are a different pattern — out of scope until asked for. A rulebook that does not commit a seed or derive a pseudonym does not fit this pattern and belongs elsewhere.

### The format boundary (G3, declared)

The pattern is **mdoc-coupled by design** (`type Form` is the form *within* mdoc; the claims machinery reads mdoc namespaces). The priorities ladder governs the stretch: SD-JWT-based credentials arrive at the **witness phase** (`pattern/witness.rs`) — the seam where a second form-family slots in. BBS is not this pattern's concern (a different paradigm: signature-based, not circuit-based).

### The versioning (G6, declared)

The **urn version is the version axis**: `urn:circuits:<system>:nym_auth:v1` names a system+rulebook+version triple. A v2 circuit = a second `SystemRef` in the entry's circuit references. A v2 rulebook = a new entry id (`nym_auth` stays; `nym_auth@2` or a renamed entry lands beside it). Migration machinery (the re-derivation of a stable pseudonym across circuit versions) is deferred until a v2 exists to migrate between — the pins make `v1` immutable by construction.

### The general oracle (G7, declared)

nym_auth's config-vs-reference byte-equivalence was a luxury of being first: a second rulebook has no hand-written twin to diff against. The **general oracle** for any new rulebook (config or native): the **conformance vectors** (the request/presentation/refusal tables generated per rulebook), the **proving e2e** (the real circuits proving the chain, each system's Verifier cross-accepting), and the **live deployment** (the realeyes-class run — every gate, the per-credential stability of every derived value). Three layers, same as the original validation: CI proves the bytes, the build proves the composition, the deployment proves the truth.

### The UX surface (G9 — the design declaration)

**ADDRESSED (#198's G9 PR): the vocabulary is the rulebook's own declaration.** The `Rulebook` trait carries `VOCABULARY` — per feature, locale-keyed, the `Wording` shape (`siros-display`: the label + what the feature proves, with the item's parameters as `{name}` slots). The display's proof rows read it with RFC 4647 Lookup (the wallet's language → the prefix truncations → the `fn_id` fallback — never the crate's own text); the plan view wires the rulebook's table beside the `language` the claims display already takes. nym_auth's wording is the declared one ("a stable identifier unique to this verifier", "that you are at least {range}"). The SDKs' rendering rides the ask data they already draw — the wording travels in the rows.

The original declaration, for the record:

The ZK consent wording is today **hardcoded per SDK** — three copies (Kotlin resources, Swift strings, the mini-wallet's TS), each enumerating nym_auth's strings ("a verifier-scoped pseudonym", "over 18"). That is the same anti-pattern the retirement killed for logic: per-platform copies of core-owned truth.

The generalized shape:

1. **The rulebook declares its presentation vocabulary** — per feature (see the feature library, G1), locale-keyed descriptions of what each feature proves ("a stable identifier unique to this verifier", "that you are at least {E}").
2. **The manifest entry carries the vocabulary** beside the impl and the circuit references — the entry is the rulebook's complete public description.
3. **The engine's ask surfaces carry the descriptors** — the match ask and the consent ask name the rulebook, its features, and their descriptions, so every consumer of the ask renders from the same source.
4. **The SDKs become generic renderers** — locale fallback, the rulebook's vocabulary for ZK asks, the per-VCT resources for plain disclosures. A second rulebook lands and every SDK renders its asks with zero SDK-side wording work.

One source, three renderers. The engine is the single implementation of the ZK capability; the manifest is the single declaration of its human surface.

### The follow-up gaps and their order (G1/G4/G8)

- **G4 — the prover interface is nym_auth-typed end to end** (`NymAuthProver`, `Statement { system: NymAuthSystem }`, `NymAuthProofVerifier`): a new circuit family cannot reach the host seam without nym_auth's types. The address: the job/statement types become rulebook-owned or opaque to the host; the hosts stay per-system libraries the manifest's `Impl::Library` references. **The algorithm-agility core.**
- **G1 — the grammar is hardwired** (`pattern/grammar.rs`'s `Item` is `{Pseudonym, AgeCheck}`; `BIRTH_DATE_CLAIM` is forced on every rulebook): a second rulebook cannot express its own claims. The address: the grammar becomes **rulebook-declared features** — `pseudonym` and `age_check` become the first two entries of a feature library, each binding its claim rows + parameters + derivation + presentation vocabulary (G9). nym_auth is unaffected (it fits today's grammar exactly — the calibration). **ADDRESSED (#198's G1 PR): the `Feature` library (`pattern/features.rs`) — the trait's `FEATURES` table replaces `PSEUDONYM_FN`/`AGE_CHECK_FN`/`BIRTH_DATE_CLAIM`/`has_result`; the grammar's readers dispatch over it; the `age_check` entry carries the claim row; the calibration holds (`tests/config_equivalence.rs` byte-identical).**
- **G8 — the issuance contract is unbound** (the rulebook's `SEED_CLAIM` and the issuer's auxiliary-data path `[doctype, claim]` must agree; nothing binds them — the #200 receipt check guards the store side only). The address: the manifest entry gains the seed-path field; the receipt check reads it. **ADDRESSED (#198's G8 PR): the seed-path is DERIVED, not hand-copied — `pattern::receipt::seed_path` (the doctype + the SEED row's identifier, one source with the check); the receipt check (`pattern::receipt::seed_commits`) reads the credential through the rulebook's claims table; the wasm surface exports `seedCommits` (the `credentialUsable` pattern) and the mini-wallet's store seam goes through the port with the `ssc` walk as the old-build fallback. nym_auth unaffected (the calibration).**

**The order: G5 (the registry PR, in flight) → G4 → G1 → G8 → G9** (G9 rides G1's vocabulary through the engine asks into the SDKs). G2/G3/G6/G7/G9's declarations are this section. **Progress: G5 landed (#205), G4 landed (#206), G1 landed (#213), G8 landed (#214), G9 landed — THE ORDER IS COMPLETE. The closing verification runs (realeyes + the fresh Pixel build) follow.**
