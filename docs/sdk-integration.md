# Integrate the native wallet

Use the Kotlin or Swift bindings generated from the same revision as the native library.
Keep account login, synchronization, encrypted storage, network access, user interaction and
device keys in the SDK. Rust owns credential registration, matching, presentation and issuance.
The [design](wallet-core-design.md) defines the presentation rules.

## One unlocked account

Create one `WalletMatcher` per unlocked account. Use `register` to replace the inventory,
`update` for one changed instance and `remove` on withdrawal. Keep instance IDs stable within
the account. Register each issued instance separately. The cache reuses unchanged credential
bytes when display metadata changes.

```kotlin
val matcher = WalletMatcher()
matcher.register(storedCredentials)
val matches = matcher.matchDcql(query, currentWallet())
val engine = createEngineWithPresentation(config, http, host, pdp, presentation, issuance)
val wallet = engine.wallet(accountId)
val result = wallet.present(PresentationRequest.Uri(link))
```

`currentWallet()` is the SDK's read of live availability and display settings. Each
`LiveInstance` supplies the exact key handle and algorithm, device MAC capability, unbound
status or an exclusion such as revocation. An absent instance has unknown status. Search
returns every query's candidates, whether a complete selection exists and reasons for
omissions. Only a wallet presentation obtains consent and sends an answer.

Before a platform provider receives a request, intersect its entitled types with
`matcher.documentTypes(current: current, transactions: transactionDataEnabled)` in Swift.
This includes inherited types and, when enabled, credentials reserved for a supported
transaction. Use the original request for matching and approval. A bare DCQL query
correctly excludes payment credentials that require a transaction.

Use `createEngineWithProofs` for a wallet with a prover. Use `createEngine` for an
issuance-only host. Route remote WMP sessions through the existing transport. Local calls
receive their own results directly. Keep each wallet handle for its account's lifetime.
Call `cancel()` on cancellation or lock, then release the wallet, matcher and engine
before opening another account. Cancellation cannot recall a response already sent.

## Presentation

| PresentationHost callback | SDK responsibility |
| --- | --- |
| `requestWallet(flowId)` | Return `WalletReading(matcher, currentWallet())` at entry and again after authentication. |
| `review(screen)` | Display the verifier, precise disclosures, payment and transaction details. Return `ReviewChoice(plan, slots)` on approval. |
| `authenticate(requirement)` | Enforce the requested strength. Return the completion time and the factors actually used. |
| `onHeldError(error)` | Ask whether to send the error to the displayed recipient or dismiss it. |

Positions are zero-based. Return all slots in order, including an empty list for an omitted
optional slot. Rust retains the private record IDs. Throw `SdkException.Declined` on Android
or the corresponding Swift error for cancellation. Never auto-approve a preselection.

For DC API use `PresentationRequest.DcApi` with the original protocol and data string,
the platform-verified origin and a `PickerSelection`. A wallet-only choice opens the
chooser. For explicit entries, resolve the picker references against the unlocked account
and supply each local instance ID with its original query index. Stop on an unresolved
reference. Preserve slot order. Review remains mandatory if there is only one possible answer.

The HTTP port must preserve header fields, including the Request Object's content type.
The signing port receives the wallet credential ID for a presentation. Resolve the matching
key in this account and sign exactly the supplied bytes. For ES256 return the 64-byte
`r ‖ s` representation (RFC 7518 §3.4). Return a DC API response only to the initiating
platform request. Handle a redirect or completed POST according to `PresentationOutcome`.

## Metadata and transactions

Keep response, configuration, type metadata and issuer display separate. Supply original
fetched type documents by VCT and TS12 display documents by HTTPS URL. Pass the applicable
document set to both `register` and `update`. Reapply the affected registrations on change.
The core resolves locale and property fallbacks, including nested claims and inheritance.
TS12 quirks are translated to fixed PaSO definitions. Bind the original transaction bytes.
Enable transactions with `transactionDataEnabled` and display the typed review through
`WalletInteraction`. Route the original request to the wallet. A remote WMP signing
projection alone lacks the original request needed for review and is refused for
transactions. Remove SDK-side schema validators and separate transaction prompts.

Supply preferred BCP 47 locales and the wallet's [MessageFormat resources](wallet-core-design.md#414-messages-and-their-texts)
through `LiveWallet`. Load format resources before statements and error messages. Include
English as a fallback. For PaSO, provide current measurements, the issuer trust store and
each held `PaymentMetadata` JWT with its source URL and issuer. When an issuer lacks a
certificate chain, supply its public keys by key ID. The core verifies the JWT at every
read and excludes credentials whose metadata fails verification.

## Proofs

For encrypted issuer delivery, pass a prover and its installed system IDs.

- Kotlin uses `PresentationServices(proofs = PresentationProofs.Wallet(::prove), proofSystems = ids)`.
- Swift uses `wallet.present(request, interaction: interaction, proofs: .wallet(prove), proofSystems: ids)`.

The SDK checks each opening against its signed credential before storage. Only copies
with an opening can offer these proofs. Other copies remain available for disclosure.
After authentication the SDK reopens the selected copy and checks it again at signing
and proving. Run `prove(job)` off the UI thread and return a typed `ProofAnswer`.
Keep the job, seed and issuance secrets out of logs, UI and picker data.

For a separate witness store, use `PresentationProofs.External(host)` or `.external(host)`.
The `ProofHost` also supplies `seed(credentialId)`. Direct UniFFI callers set
`LiveWallet.proofs`, restrict copies with `proofCredentials`, and pass the same
system IDs to the matcher and `EngineConfig.proofSystems`. An empty list disables
proofs. Omitting system IDs preserves the earlier profiles. Use `AgeProved` for a
predicate-only answer. The [v2 profiles](../proving/v2/README.md) remain experimental.

## Issuance

Use `wallet.issue(IssueOffer(uri))`. Supply the registered redirect URI and client ID for
authorization-code flows. When authorization is required, open the URL through the host,
then pass the callback to `wallet.resume(redirect)` for the same account. The native
in-process adapter currently uses volatile flow storage. Process restoration needs a
persistent protected store in the platform integration.

Local issuance requires an `IssuanceHost`. Call `verifyIssued` with the reviewed configuration,
issuer, delivered copies and proof keys before storage. The result gives the original key
for each copy in delivery order. The SDKs accept SD-JWT VCs and ordinary `mso_mdoc`
credentials. For mdoc issuance the device key must support ES256 on P-256 and the signer
certificate must name the HTTPS issuer URI in its SAN, including any tenant path. The
trust service must validate the supplied signer chain and authorize the requested
`doc_type` under `mdoc-issuer-auth`. A missing binding or refused decision rejects the batch.

Stage all instances, key references, signed and
display metadata, protected auxiliary values and renewal material in `receiveIssuance`.
A failed write stops completion. Keep the receipt inside protected storage and use the
public outcome for UI. Register newly committed instances in the account's matcher.
Key attestation, holder commitments and auxiliary answers use the same host's typed
callbacks when requested by the configuration.

## Build and verification

In a client repository, `.siros-wallet-core-rev` selects the matching core. For a
local build, check that revision out in a sibling `siros-wallet-core` directory or
set `SIROS_WALLET_CORE_DIR` to its path. Run the command from the client root.

| Client | Command | Result |
| --- | --- | --- |
| Kotlin | `bash tools/stage-wallet-core.sh` then `./gradlew :sample-app:assembleDebug` | Local Maven artifact including the picker and a sample APK |
| Swift | `bash scripts/stage-wallet-core.sh --test` | Apple framework on macOS, native SDK tests on Linux |
| Web | `pnpm install --frozen-lockfile` then `pnpm wallet-core` | Locally compiled browser package for the frontend |

When changing the exported interface, run `make bindings` in core to regenerate both language bindings. Android uses the Kotlin source
alongside the AAR built by `make aar`. The AAR carries three native ABIs and the
Android picker asset. Swift uses the Swift source and the XCFramework built by
`make xcframework` on macOS with Xcode. Android picker APIs are absent from Swift.
The release workflow in `.github/workflows/release.yml` builds the platform artifacts.

Run `bash tools/stage-wallet-core.sh --test` in Kotlin after staging the Android
artifacts. Both SDK test commands use `make sdk-fixture` from the pinned core.
Run `make npm-pkg sdk-fixture` and `node crates/engine-adapter-wasm/tests/sdk_fixture.mjs`
in core to verify the same holder-bound PID, signed mdoc and fixed and item proof openings in the browser package.
In the web wallet, `pnpm wallet-core --test` drives local issuance through the real WASM
using a simulated issuer and trust service. The shared `payment.json` contains a bank
SD-JWT, both type documents, the original TS12 entry, a signed DC API request and
the test recipient key. The SDKs decrypt the answer, check that only the IBAN was
disclosed and verify the holder signature over the disclosure and transaction hashes.
These credentials use public test keys.
Keep `target/sdk-fixture` out of applications.

### Picker cost and privacy

Run `make measure-picker` to exercise the shipped module with the Credential Manager ABI.
A 723-byte age request selects one mDL. All other entries use a PID type and a shared
1 KiB icon. On an AMD Ryzen 9 5950X with Node 24.15, the 220,351-byte module made
10 host calls, including three snapshot reads, and used 1,179,648 bytes of WASM linear
memory at each size. The harness checks the selected icon, exact metadata, mandatory
review and zero bytes read from the unrelated icon.

| Credentials | Snapshot bytes | Bytes read | Encode µs | Cold ms | Warm ms |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 1,231 | 1,231 | 1.49 | 3.99 | 0.136 |
| 10 | 2,572 | 1,367 | 3.02 | 3.98 | 0.124 |
| 100 | 4,013 | 1,368 | 5.06 | 4.07 | 0.122 |
| 1,000 | 18,418 | 1,373 | 32.47 | 4.06 | 0.124 |

Medians cover 101 encodes from prepared groups, 21 fresh processes timing compile,
instantiate and run, and 101 warm instantiations and runs after ten warmups.
The earlier v0.13.1 matcher read all 353,558 bytes at 1,000 entries, including the
unrelated icon, and took 4.14 ms warm on Node 24.11.1. Broad requests can read more.
These measurements exclude OS registration, process startup, host memory and device UI.

### Presenter coverage

Run `cargo test --locked --workspace --all-features --test end_to_end f11_f12_pa2`.
The WE BUILD PA2 fixture assumes suitable held credentials. It covers IBAN and SCA
user login and payment, plus card DPC payment. The 40 signed presentations vary the
claims, URI or DC API invocation and scalar or list hash algorithm spelling. The test
checks disclosure, signature and binding to the original transaction. It uses synthetic
parties. Live interoperability and device-key approval require separate checks.
