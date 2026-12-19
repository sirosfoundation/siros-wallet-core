# The prover package: `siros-zkp-req-wasm`

`siros-zkp-req-wasm` makes the zero-knowledge proofs of the `zkp_req` format. It is an ES module
of wasm-bindgen's `web` target, built from `proving/siros-zkp-req-wasm` in this repository. It
proves on one thread. The circuit artifacts come from the public nym_auth rulebook, which pins
each one by its size and SHA-256.

The [standalone package](../how-to/present-with-zero-knowledge-proofs.md) wraps these
bindings with `createZkp`, a module worker, optional circuit loading, and the same Rust
verifier as native callers. This reference covers the lower-level bindings.

Bytes cross the module boundary as `Uint8Array`.

## Exports

| Export | Kind | Purpose |
| --- | --- | --- |
| `init` | default export, async function | Fetches and compiles the WebAssembly binary. |
| `obtainProver` | async function | Obtains a system's circuit artifact, and loads its prover. |
| `availablePlugins`, `defaultPlugins` | functions | List compiled and default system IDs. |
| `circuitFile`, `circuitSize`, `hasBundle` | functions | Describe the expected archive and whether the package embeds it. |
| `ZkpProvers` | class | Holds shared prover and verifier archives through `loadCircuit` and answers engine proof jobs. |
| `PreparedProof`, `PendingVerification` | classes | Prepare the approved query or inspect the presentation before loading the required system. Only successful verification returns trusted results. |
| `jobSystem` | function | Names the system that a job of the engine's `prove` ask is for. |
| `SystemProver` | class | One system's loaded prover. |
| `ZkpPresenter` | class | The presentation steps, for [a page that builds the `zkp_req` presentation itself](../explanation.md#choose-how-your-wallet-uses-the-package). |
| `JsProofJob`, `JsProofOutput` | classes | A proof job and a proof, between the presenter's steps. |
| `vpTokenJson` | function | Writes a `vp_token` of `zkp_req` presentations. |
| `reviewZkpReqRequest` | function | Reviews a `zkp_req` credential query before the page looks for a credential. |
| `credentialUsable` | function | Checks whether a held nym_auth mdoc can present now. |
| `seedCommits` | function | Checks a delivered seed against the credential's commitment. |

## Systems

| System identifier | Proof backend | Artifact file |
| --- | --- | --- |
| `urn:circuits:longfellow:nym_auth:v1` | `longfellow-libzk-v1` | `circuits.zst` |
| `urn:circuits:vega:nym_auth:v1` | `vega-v1` | `shapes.zst` |
| `urn:circuits:sha256:218a72dea317cfcde2e715860e6b3a5dda2c67260f4cf9e8311c62ef900c34bd` | `longfellow-libzk-v1` | `nym_auth_mdoc_v07.lfa2.zst` |
| `urn:circuits:sha256:8f4da4177413586c2c54fe0ec358fb2b3ae8dc83c5d4ffd8453066a62cb6c173` | `longfellow-libzk-v1` | `nym_auth_mdoc_v07_item.lfa2.zst` |

A credential's layout decides which systems read it:

| Credential layout | Systems |
| --- | --- |
| The v1 items: `birth_date`, `ssc` and `psc` as data elements in the namespace of the nym_auth document type | `urn:circuits:longfellow:nym_auth:v1` with `circuits.zst`, or `urn:circuits:vega:nym_auth:v1` with `shapes.zst` |
| nym_auth 0.7's decoy-digest layout: `bsc` and `psc` as digests in the issuer's signed MSO | `urn:circuits:sha256:218a72…` with `nym_auth_mdoc_v07.lfa2.zst` |
| nym_auth 0.7's item layout: `bsc` and `psc` as data elements of `eu.nym_auth.v1`, in any document type | `urn:circuits:sha256:8f4da4…` with `nym_auth_mdoc_v07_item.lfa2.zst` |

The wallet takes the first system of the verifier's `system_id_values` that reads the
credential's layout. That system must run on a proof backend of the verifier's
`proof_backend_values`.

## Errors

A function throws an object `{error_code, kind, code, detail?, system?}`:

- `error_code` is the `zkp_req` error that the wallet sends the verifier: `access_denied`;
- `kind` is `host` for the page's inputs and files, or `prover` for a refused proof;
- `code` is a stable identifier of the cause;
- `detail` holds the page's reason for a failed source, such as an HTTP status, or the reason a
  job does not decode;
- `system` names the job's system when `ZkpProvers.prove` refuses a job. With
  `prover_unavailable`, it names the system to load.

## `obtainProver(input)`

```ts
import type { SystemProver } from "siros-zkp-req-wasm";

declare function obtainProver(input: { system: string; cache?: string; url?: string; mirrors?: string[] }): Promise<SystemProver>;
```

Obtains the circuit artifact of `system`, and loads its prover. It tries its sources in this
order:

1. the Cache Storage cache named `cache`;
2. `url`, the URL of this system's file;
3. each of `mirrors`, a base URL that ends in `/`. The file sits under it by its pinned name.

- Only a file whose size and SHA-256 match the system's pin loads.
- A cached copy that fails the pin is evicted. A mirror's copy that passes is kept in the cache.
- Cache Storage needs a secure context.

| `code` | Cause |
| --- | --- |
| `unknown_system` | `system` names no system of the table above. |
| `mirror_base` | A mirror ends in no `/`. |
| `cache_unavailable` | The cache does not open, such as outside a secure context. |
| `artifact_absent` | No source holds the file. |
| `artifact_unavailable` | A source failed. `detail` names why. |
| `artifact_size`, `artifact_pin` | A file's size or SHA-256 differs from the pin. |
| `artifact_decompress`, `artifact_content`, `artifact_archive`, `artifact_table`, `artifact_refused` | The loader refused the pinned file. |

## `ZkpProvers`

```ts
import type { JsProofJob, JsProofOutput, SystemProver } from "siros-zkp-req-wasm";

declare class ZkpProvers {
  constructor();
  add(prover: SystemProver): void;
  answer(job: Uint8Array): Uint8Array;
  systems(): string[];
  loadLongfellow(bytes: Uint8Array): void;
  loadVega(bytes: Uint8Array): void;
  loadLongfellowV07(bytes: Uint8Array): void;
  loadLongfellowV07Item(bytes: Uint8Array): void;
  prove(job: JsProofJob): JsProofOutput;
  free(): void;
  [Symbol.dispose](): void;
}
```

A new `ZkpProvers` holds no prover.

| Method | Effect |
| --- | --- |
| `add(prover: SystemProver)` | Holds `prover` for its system, in place of any prover of that system. |
| `answer(job: Uint8Array): Uint8Array` | Answers the engine's `prove` ask: the job's bytes in, the answer's bytes out. A job for a system that is not loaded gets a refusal inside the answer. `jobSystem` names that system before the page answers. Throws `answer_unencodable` when the answer does not encode. |
| `systems(): string[]` | The identifiers of the loaded systems. |
| `loadLongfellow(bytes)` | Loads `urn:circuits:longfellow:nym_auth:v1` from the bytes of `circuits.zst`. |
| `loadVega(bytes)` | Loads `urn:circuits:vega:nym_auth:v1` from the bytes of `shapes.zst`. |
| `loadLongfellowV07(bytes)` | Loads the decoy-digest system from the bytes of `nym_auth_mdoc_v07.lfa2.zst`. |
| `loadLongfellowV07Item(bytes)` | Loads the item-layout system from the bytes of `nym_auth_mdoc_v07_item.lfa2.zst`. |
| `prove(job: JsProofJob): JsProofOutput` | Proves a job of `ZkpPresenter.job`. Throws with `kind` `prover` for a job that the loaded systems cannot prove, and `system` names the job's system. |
| `free()`, `[Symbol.dispose]()` | Releases the provers' memory. |

Each `load` method checks the bytes against the pin, as `obtainProver` does. A refused file leaves
the held provers.

## `jobSystem(job)`

```ts
declare function jobSystem(job: Uint8Array): string;
```

Names the system that a job of the engine's `prove` ask is for. `job` holds the bytes that
`answer` takes. A page loads that system's prover, then calls `answer`.

It throws with `kind` `prover` for bytes that hold no job, or for a job that fails a check:
- `code` is the refusal that `answer` gives the same bytes: `credential_form` or
  `prover_failed`;
- `detail` names the first member that does not read, or the first check that fails.

## `SystemProver`

```ts
declare class SystemProver {
  system(): string;
  free(): void;
  [Symbol.dispose](): void;
}
```

| Method | Effect |
| --- | --- |
| `system(): string` | The system identifier. |

## `ZkpPresenter`

```ts
import type { JsProofJob, JsProofOutput } from "siros-zkp-req-wasm";

declare class ZkpPresenter {
  static prepare(input: object): ZkpPresenter;
  static prepareComposed(input: object): ZkpPresenter;
  system(): string;
  dataToSign(): Uint8Array;
  job(signature: Uint8Array): JsProofJob;
  assemble(output: JsProofOutput): Uint8Array;
  free(): void;
  [Symbol.dispose](): void;
}
```

The presentation core builds the presentation, and asks the page's `prove` callback for the
proof alone. [A page that builds the presentation itself](../explanation.md#choose-how-your-wallet-uses-the-package) uses these steps:

1. `ZkpPresenter.prepare(input)` prepares the answer to one `zkp_req` credential query.
2. The device key signs `presenter.dataToSign()` under ES256.
3. `presenter.job(signature)` makes the proof job from the 64-byte signature.
4. The page loads the prover of `presenter.system()`, unless `provers.systems()` lists it.
5. `provers.prove(job)` makes the proof.
6. `presenter.assemble(output)` writes the presentation's CBOR.

| `prepare` input member | Value |
| --- | --- |
| `query` | The verifier's `zkp_req` credential query, as JSON text. |
| `clientMetadata` | The request's `client_metadata`, as JSON text. |
| `credential` | The held nym_auth mdoc: the base64url of its `IssuerSigned`. |
| `seed` | The 16-byte secret seed. |
| `handover` | The CBOR of the request channel's OpenID4VP `Handover`. |
| `verifierIdForm` | `x509_san_dns` or `semantic`. |
| `verifierId` | The verifier's identifier, in that form. |
| `system` | Optional. The system to prove with. Without it, the system that the rule of [Systems](#systems) selects. |
| `rulebook` | Optional. `config nym_auth` (the default) or `native nym_auth`. Both give the same presentation. |

| Method | Effect |
| --- | --- |
| `ZkpPresenter.prepare(input)`, `ZkpPresenter.prepareComposed(input)` | Prepares the answer. The two names run the same steps. |
| `system(): string` | The system that the statement proves with. `prove` needs this system's prover. |
| `dataToSign(): Uint8Array` | The bytes that the device key signs. |
| `job(signature: Uint8Array): JsProofJob` | The proof job. Throws for a signature that the statement refuses. |
| `assemble(output: JsProofOutput): Uint8Array` | The presentation's CBOR, under the nym_auth rulebook's `ZkpPresentation`. |

`JsProofOutput` answers `pseudonym()`, 32 bytes, and `zkProof()`, the proof's bytes.

## `vpTokenJson(entries)`

```ts
declare function vpTokenJson(entries: { query_id: string; presentations: Uint8Array[] }[]): string;
```

Writes the `vp_token` of a JSON response mode. Each presentation is the bytes that `assemble`
returns. The token carries each one unchanged, in base64url without padding.

It throws with `kind` `host` and one of these codes:
- `vp_token_entries` for `entries` that do not have the declared shape;
- `query_id_empty` or `query_id_character` for a `query_id` that is no DCQL identifier;
- `query_id_repeated` for a `query_id` that appears twice;
- `presentation_not_cbor` for bytes that are not one CBOR item;
- `presentation_member` for a presentation with a missing, unknown or mistyped member.

## `reviewZkpReqRequest(query, clientMetadata)`

```ts
declare function reviewZkpReqRequest(
  query: object | null | undefined,
  clientMetadata: object | null | undefined,
):
  | { valid: { options: number[][]; req_sets: boolean } }
  | { error: string; item?: number; option?: number };
```

Reviews one `zkp_req` credential query of a request, with the request's `client_metadata`. A page
calls it before it looks for a credential, so it needs no credential, seed or key. `null` and
`undefined` stand for an absent argument.

It answers in one of two forms:

- `{valid: {options, req_sets}}` for a request that follows the rules. `options` lists each
  option's `_req` indexes, in the verifier's order of preference. A query without `_req_sets`
  offers one option, which holds every item. `req_sets` tells whether the query has `_req_sets`.
- `{error, item?, option?}` for a refused request. `error` names the first rule that the request
  breaks. `item` is the index of the `_req` item that the rule names, and `option` the index of
  the `_req_sets` option.

A refused request returns its answer. The answer's `error` is one of these codes:

| `error` | Position | Cause |
| --- | --- | --- |
| `dcql_malformed` | | The query is no object, or it breaks a DCQL rule of OpenID4VP 1.0, Section 6. |
| `query_id_empty` | | The query's `id` is no DCQL identifier. |
| `claim_sets_without_claims` | | The query has `claim_sets` without `claims`. |
| `format_not_zkp_req` | | The query's `format` is not `zkp_req`. |
| `claims_present` | | The query has `claims`. |
| `source_format_invalid` | | `meta.source_format` is absent, empty or no string. |
| `type_value_invalid` | | The `meta` member of the source format breaks its rule, such as `doctype_value`. |
| `req_invalid` | | `_req` is absent, empty or no array. |
| `item_not_object` | `item` | The item is no object. |
| `item_member_unknown` | `item` | The item has a member other than `fn_id`, `params` and `return`. |
| `fn_id_invalid` | `item` | `fn_id` is absent, or no function identifier. |
| `params_not_object` | `item` | `params` is no object. |
| `return_invalid` | `item` | `return` is no non-empty string of ASCII letters, digits, `_` and `-`. |
| `return_repeated` | `item` | `return` repeats the handle of an earlier item. |
| `req_sets_invalid` | | `_req_sets` is no non-empty array. |
| `option_invalid` | `option` | The option is no non-empty array of `_req` indexes, each at most once. |
| `formats_missing` | | `clientMetadata` has no object at `vp_formats_supported.zkp_req`. |
| `proof_backend_values_invalid` | | `proof_backend_values` is no non-empty array of strings. |
| `system_id_values_invalid` | | `system_id_values` is no non-empty array of strings. |

It throws with `kind` `host` and one of these codes:
- `query_not_json` or `client_metadata_not_json` for an argument that does not read as JSON, such
  as a function;
- `answer_not_serialized` for an answer that does not serialize.

## `credentialUsable(credential)`

For a specific query, use [`canProve(request, credential)`](../how-to/present-with-zero-knowledge-proofs.md#3-prove-or-verify-without-the-engine).
It also checks the selected option's assertions and the credential opening.

```ts
declare function credentialUsable(credential: string): { usable: boolean; code: string };
```

Checks the form, the issuer signature and the validity of a held nym_auth mdoc, given as
base64url, at the current time. `code` names the first failed check, or `credential_form` for an
mdoc that does not parse.

## `seedCommits(credential, seed)`

```ts
declare function seedCommits(credential: string, seed: Uint8Array): { commits: boolean };
```

Checks that `seed` opens the credential's commitment. Throws `seed_not_16` for a seed of another length than 16 bytes, and the parse
code for a credential that is no mdoc.
