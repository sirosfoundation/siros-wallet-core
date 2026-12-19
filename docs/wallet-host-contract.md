# Wallet host contract for presentation

**Proposal.** Give Kotlin, Swift and the web wallet one typed presentation interface.
The wallet supplies current facts, shows Rust's screens and controls its keys. Rust
chooses the eligible disclosures, checks the user's choice and constructs the reply.

## Current API at the reviewed commit

[Wallet-core #366 at cd8130b](https://github.com/sirosfoundation/siros-wallet-core/pull/366)
exposes two different ways to call the same flow.

- [Native](../crates/engine-adapter-sdk/src/lib.rs) uses
  `createEngineWithPresentation(config, http, host, pdp, presentation, issuance?)`.
  Even a presentation-only client must implement 13 methods on `Host`, including issuance
  and the unused `requestMatch`, `requestConsent` and `requestVp`. The four additional
  `PresentationHost` methods take and return JSON strings. Signing lives on `Host`.
- [Wasm](../crates/engine-adapter-wasm/src/engine.d.ts) uses
  `new WasmEngine({fetch, pdp, host, ...})`. Its promise callbacks take objects.
  The four presentation callbacks go together. Legacy match, consent and VP callbacks are optional.

The native call sequence for a signed presentation currently looks like this.

```text
Rust → PresentationHost.requestWallet(JSON)          → JSON {credentials, wording, ...}
Rust → PresentationHost.requestCoreConsent(JSON)     → JSON {ids}
Rust → PresentationHost.requestAuthentication(JSON)  → JSON {completed_at, factors}
Rust → Host.requestSign(SignParams)                  → SignResult
```

A held error goes to `requestAct`. A verifier redirect can call `Host.openAuthorization`.

| Native / Wasm | Current reply | Proposed replacement |
| --- | --- | --- |
| `requestWallet` / `wallet` | Host calls Rust registration, then returns registered forms, wording and trust to Rust | `snapshot` returns stored records, current status, key references, resolved metadata, wording and trust |
| `requestCoreConsent` / `coreConsent` | `{ids}` selected on the supplied screens | `review` returns opaque choices scoped to one offer, or declines |
| `requestAuthentication` / `authentication` | Completion time and factors | `authenticate` returns typed evidence for the requested strength |
| `requestSign` / `sign` | Signature over supplied bytes. For presentation, `key_id` contains a **credential ID** | `sign` receives the credential ID and keystore reference separately |
| `requestAct` / `act` | Return or dismiss a held error | `resolveError` keeps that decision explicit |

**Local patch.** The current interfaces remain usable. Both adapters now expose
`registerCredentials` for one ordered batch per wallet read. The engine reads the wallet
again after authentication. Hosts must refresh status and key availability on each call.
The following API is a design sketch, separate from that patch.

## One presentation capability

```ts
interface PresentationHost {
  snapshot(flow: Flow, phase: "initial" | "beforeSigning"): Promise<Snapshot>
  review(flow: Flow, offer: Offer): Promise<Selection | Declined>
  authenticate(flow: Flow, need: AuthNeed): Promise<AuthEvidence | Declined>
  sign(flow: Flow, request: SignRequest): Promise<Signature | Declined | Stale>
  resolveError(flow: Flow, error: HeldError): Promise<"return" | "dismiss">
}

type Snapshot = {
  credentials: HeldCredential[], wording: Wording, issuerTrust: IssuerTrust, paso?: PasoState
}
type HeldCredential = {
  stored: StoredRecord, metadata: ResolvedMetadata, status: Status,
  keyRef?: KeyRef, revision: CredentialRevision
}
type Selection = { offerId: OfferId, choices: OptionId[] }
type SignRequest = {
  credentialId: CredentialId, keyRef: KeyRef, revision: CredentialRevision,
  purpose: SignPurpose, algorithm: Algorithm, bytes: Uint8Array
}

type PresentInput =
  | { kind: "uri", uri: string }
  | { kind: "dcApi", origin: PlatformOrigin, protocol: Protocol, data: RequestData }

const wallet = createWallet({ services, presentation })
await wallet.present({ kind: "uri", uri })
```

Generate records and enums for native and web bindings from the same Rust types.
Keep HTTP, trust evaluation, clock, randomness, storage, navigation and progress in
`services`. Both presentation redirects and issuance use navigation.
Use a single constructor. Enable only complete capabilities. Issuance owns authorization, DPoP, key provisioning
and response decryption. Keep the existing seed and prover callbacks together in
the optional proof capability. Existing WMP transport can wrap the same Rust flow.
A flow carries its ID and cancellation signal. Host faults fail the flow locally.
Only an explicit return action releases a held error.

1. Rust reads the stored snapshot and registers it internally at one time. The host
   makes no registration call. Validate verifier display before matching.
2. The host displays the offer. Rust checks its ID, membership and allowed combinations.
   It retains the exact request, query, credential, format and disclosure through authentication.
3. Refresh before signing. If a selected record, binding or consent context changed, discard
   approval and ask again if possible. Reuse the authenticated request. An unrelated store
   change should leave the choice intact.
4. The keystore adapter checks the selected revision and key binding at use. A stale
   answer invalidates the approval. Rust verifies the signature. A decline stops all
   further prompts. A closed flow rejects late answers and releases callbacks.

## Android Credential Manager

The [Kotlin SDK pins 0.13.1](https://github.com/sirosfoundation/siros-sdk-kotlin/blob/bfefa3a27e9c4e932aa619d6105260e8b597590f/sdk/credentials/build.gradle.kts#L50-L53).
[That matcher](https://github.com/sirosfoundation/siros-dc-matcher/blob/b6de8278bde048643ae65c144e4c28e1271d2dc1/crates/siros-dc-matcher-wasm/src/main.rs#L184-L215)
already sends a structured pick and verified origin. The
[Activity](https://github.com/sirosfoundation/siros-sdk-kotlin/blob/bfefa3a27e9c4e932aa619d6105260e8b597590f/sdk/wallet/src/main/kotlin/org/siros/sdk/wallet/dcapi/DCAPIGetCredentialActivity.kt#L190-L202)
passes numeric credential IDs onward. The
[wallet](https://github.com/sirosfoundation/siros-sdk-kotlin/blob/bfefa3a27e9c4e932aa619d6105260e8b597590f/sdk/wallet/src/main/kotlin/org/siros/sdk/wallet/SirosWallet.kt#L4899-L4953)
matches again. Two options can use credential 42 and disclose different claims.
The number 42 alone cannot communicate which option the user picked.

[The PR's adapter](../crates/siros-credman/Cargo.toml) imports the Android ABI at
`baefbfc`. It expects a checked entry for each slot and display metadata.
Keep the lightweight picker. Preserve platform origin, protocol, original request data
and the ordered entry IDs with metadata at the Android boundary.

- **First delivery** — use legacy picks only to suggest a choice. Show the Rust offer in
  the wallet. If a pick cannot be mapped unambiguously, show the full offer.
- **Coordinated change** — build picker and wallet from the same plans. Rebuild the
  display set with current wallet data and the same locale and selection settings. Use `DisplaySet::select` and
  `WalletConsent::from_handoff` for preselection. Keep Android fields out of `PresentationHost`.
- **Background later** — only the trusted Android service may call
  [`select_background`](../crates/siros-credman/src/android.rs). Any incomplete display,
  unresolved choice or failed check requires wallet UI. Test these cases on a device.
