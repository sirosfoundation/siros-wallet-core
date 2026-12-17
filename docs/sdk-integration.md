# The native SDK integration: what the Rust engine plugs into

Nov 3, 2026. An analysis of siros-sdk-kotlin and siros-sdk-swift, and
how the Rust engine core (`wmp-core` + `engine-core` through
`engine-adapter-sdk`) integrates.

## What the SDKs have today

Both SDKs are **already structured for this integration** — they have the
WMP client layer, the profile seam, the flow event stream, and the keystore
that signs. The Rust engine replaces the *remote engine* with an
*in-process engine*, keeping every other layer.

### The WMP client layer (already in both SDKs)

| Kotlin | Swift | What it does |
| --- | --- | --- |
| `WmpSession` | `WmpSession` | Session create / resume / close, auth-token management, the transport lifecycle |
| `WmpPeer` | `WmpPeer` | Central dispatch node: routes flow events, method calls, and resolve requests to registered profiles |
| `WmpWebSocketTransport` | `WmpWebSocketTransport` | The WebSocket binding (`wmp.v1` subprotocol, okhttp / URLSession) |
| `WmpHttpSseTransport` | `WmpHttpSseTransport` | The HTTPS binding (POST + SSE) |
| `WmpRegistry` | `WmpRegistry` | Profile registration and dispatch by flow type / method name |
| `WmpCodec` | `WmpCodec` | JSON-RPC 2.0 encode/decode |
| `WmpProfile` | `WmpProfile` | The extension interface: `name`, `capabilities`, `init(ctx)` |
| `WmpFlowHandler` | `WmpFlowHandler` | Flow dispatch: `flowTypes`, `startFlow`, `handleAction`, `handleProgress`, `handleComplete`, `handleError` |

### The flow layer

| Kotlin | Swift | What it does |
| --- | --- | --- |
| `FlowClient` | `FlowClient` | Drives a flow: sends actions, collects progress |
| `FlowStepCatalog` | `FlowStepCatalog` | Named step constants (PARSING_OFFER, AWAITING_TX_CODE, etc.) |
| `FlowTypes` | `FlowTypes` | The flow result and error types |

### The OpenID4x profile (the flow families)

Both SDKs already have `OpenID4xProfile` — a Kotlin/Swift implementation
of the OID4VCI and OID4VP flow types, registered on the WMPPeer as a
`WmpFlowHandler`. Today these flows run on the remote Go engine (via the
`WmpWebSocketTransport` or `WmpHttpSseTransport` to `go-wallet-backend
--mode=engine`). The profile sends `wmp.flow.start` to the remote engine,
collects the flow events, and drives the UI.

### The keystore (the Host)

| Kotlin | Swift | What it does |
| --- | --- | --- |
| `Signer` interface | `Signer` protocol | `sign(keyId, data) -> ByteArray` — the exact shape of the engine's `Host::request_sign` |
| `WscdManager` | `WscdManager` | The UniFFI bindings of `siros-wscd-manager` — already an in-process Rust library, with plugins for FIDO2, R2PS, softkey |
| `KeystoreManager` | `KeystoreManager` | Key lifecycle, attestation, the PRF-derived wallet key |

### The wallet layer

| Kotlin | Swift | What it does |
| --- | --- | --- |
| `WalletViewModel` / `WalletEngineSession` | `WalletViewModel` / `WalletEngineSession` | Drives the engine session, handles sign requests (`signRequestChannel`), consent, credential selection |
| `EncryptedCredentialStore` | `EncryptedCredentialStore` | The private data container |
| `DCAPIGetCredentialActivity` / `SirosCredentialRegistry` | `DCAPIGetCredential` | The Android/iOS credential manager integration |

## What the Rust engine replaces

**Only the transport and the profile's backing.** The SDK's architecture
already separates the WMP client layer from the flow logic from the
keystore; the Rust engine slots in as:

1. **The in-process WMP peer** — `wmp-core` replaces the
   `WmpWebSocketTransport` + the remote engine. The SDK's `WmpPeer`
   talks to `wmp-core`'s `Peer` through the UniFFI bindings instead of
   through a WebSocket.

2. **The flow families** — `engine-core`'s registered `FlowHandler`s
   replace the `OpenID4xProfile`'s remote calls. The profile's
   `startFlow` calls the engine's exported async function instead of
   sending `wmp.flow.start` over the transport.

3. **The Host** — the SDK's existing `Signer` interface, consent UI, and
   credential selection become the `engine_ports::Host` implementation.
   The engine calls `request_sign`; the SDK's `signRequestChannel` already
   carries these.

## The integration, concretely

### Phase 1: in-process WMP (what works today)

The SDK registers the Rust WMP library as its transport, replacing the
WebSocket to the remote engine:

```kotlin
// The SDK's WmpSession gets a new Transport implementation:
// instead of WmpWebSocketTransport(url), it gets WmpUniFFITransport(),
// which is a thin Kotlin wrapper over the UniFFI bindings of wmp-core's
// ChannelTransport.
//
// The WmpPeer's registry, the profile dispatch, the flow events, and the
// FlowClient all work unchanged — they talk through the same
// WmpSession.send/receive interface.
```

No SDK changes beyond adding the `WmpUniFFITransport` class and the AAR
dependency. The existing `WmpWebSocketTransport` stays as the fallback
(the remote engine mode); the user chooses per-session, and the engine
never switches mid-flow (the spec's rule).

### Phase 2: in-process flow families (when S1–S3 land)

The `OpenID4xProfile` gets a second mode: instead of sending
`wmp.flow.start` through the transport, it calls the engine's exported
async function:

```kotlin
class InProcessOpenID4xProfile : WmpFlowHandler {
    override val flowTypes = listOf("oid4vci", "oid4vp")

    override suspend fun startFlow(params: FlowStartParams): FlowStartResult {
        // Call the engine core's FlowRuntime through the UniFFI bindings.
        return uniffi.engine_adapter_sdk.startFlow(
            httpClient = PlatformHttpClient(),   // the engine's HttpClient port
            host = SdkHost(),                    // the engine's Host port
            flowType = params.flowType,
            flowId = params.flowId,
            params = params.params,
        )
    }
}
```

The `PlatformHttpClient` is the engine's `HttpClient` port implemented
with OkHttp / URLSession — the same HTTP stack the SDK already uses, so
TLS, proxies and VPNs behave natively. The `SdkHost` is the engine's
`Host` port implemented by the SDK's existing `Signer` and consent UI:

```kotlin
class SdkHost : Host {
    override suspend fun requestSign(params: SignParams): SignResult {
        // The existing signRequestChannel, unchanged.
        val signature = keystoreManager.sign(params.keyId, params.toSign)
        return SignResult(signature)
    }

    override suspend fun requestConsent(params: ConsentParams): ConsentResult {
        // The existing consent UI, unchanged.
        val consented = consentDialog.show(params.purpose, params.requestedClaims)
        return ConsentResult(consented)
    }

    override suspend fun requestTxCode(flowId: String): String {
        // The existing PIN entry dialog, unchanged.
        return pinDialog.show()
    }
}
```

### Phase 3: the WASM module (the wallet-frontend)

The same `engine-core` + `engine-ports` compiled to wasm32, with the
browser's `fetch` as the `HttpClient` and the browser's consent dialog as
the `Host`. The wallet-frontend already uses the wallet-core presentation
crates in WASM; the engine core joins them in the same module.

### The presentation core's path: what an app implements

`create_engine_with_presentation` runs each presentation on the presentation core's path (design
§10.4). `create_engine_with_proofs` adds the `zkp_req` format. An engine built with
`create_engine` supports issuance only. Starting a presentation without the wallet callbacks
fails locally with `-31006`. Each constructor throws
`SdkException.Cannot` when the engine cannot be built, such as for an unknown `consent_check`.

```kotlin
val engine = createEngineWithPresentation(EngineConfig(...), http, host, pdp, AppPresentationHost(), issuance = null)
```

An app adds four parts to what it implements for `create_engine`:

1. **The HTTP answer's headers.** `HttpResponse.headers` carries the response's header fields.
   The core path reads the `Content-Type` of a Request Object (RFC 9101 §5.2.3). Without it,
   every request by reference ends with "another media type".
2. **A `PresentationHost`.** It answers four asks. Each ask and each answer is JSON text in
   engine-ports' serde shape (`crates/engine-ports/src/presentation.rs`).
3. **The signature of each presentation.** `Host.requestSign` signs `to_sign` with the holder key
   of the credential `key_id` names. `key_id` is the credential's id in the wallet the app
   answered. For ES256 the answer is `r ‖ s`, 64 bytes (RFC 7518 §3.4).
4. **The wording.** The app supplies every text of the consent screens (below).

| Ask | In | Out |
| --- | --- | --- |
| `requestWallet` | `{flow_id}` | `{credentials, wording, paso?, issuer_trust_store?}` |
| `requestCoreConsent` | `{flow_id, consents}`: siros-consent-ui's screens | `{ids}`: the option ids the End-User chose |
| `requestAuthentication` | `{flow_id, need}`: `presence` or `strong` | `{completed_at, factors}`, each factor `{category: "knowledge" \| "possession" \| "inherence", ...}` |
| `requestAct` | `{flow_id, error, recipient}`: a held error | `{act}`: `return` or `dismiss` |

Each callback throws `SdkException`. The engine reads any other exception as
`SdkException.Internal`. `SdkException.Declined` is the End-User's decline or cancellation. The engine then
answers the Verifier `access_denied` (OpenID4VP 1.0 §8.5). On `requestAct` a decline dismisses the
held error, and nothing goes to the Verifier. An ask the app cannot answer throws
`SdkException.Cannot`, and the flow ends with an error, on every ask.

The flow start carries the link as a string, or its query members as an object, as
`SirosWallet.startPresentation` sends them. Members with a `request_uri` and a `client_id`, or
with a `client_id` under the `redirect_uri` prefix, run on the core path. An object with
`origin` is a Digital Credentials API request. Other parameter forms fail locally.

#### The registration

`requestWallet` runs at flow start and again after authentication. Read current status
and key availability on both calls. The engine asks again for consent if a selected
registration changes and a new offer is possible. Stop on a decline. The example uses
the app's `availableForPresentation` check and its resolved metadata.

```kotlin
val inputs = store.all().filter { it.availableForPresentation() }.map { held ->
    StoredCredential(
        id = held.id, format = held.format, data = held.data, keyId = held.keyId,
        typeMetadata = held.typeMetadata, extends = held.extends,
        issuerDisplay = held.issuerDisplay, configuration = held.configuration,
        response = held.response,
    )
}
val rows = registerCredentials(inputs, trustStore, Instant.now().epochSecond)
val credentials = rows.flatMap { registration ->
    when (registration) {
        is Registration.Registered -> registration.credentials
        is Registration.Unusable -> emptyList()
        null -> emptyList()
    }
}
```

`registerCredentials` returns one result per input in the same order. The single-record
`registerCredential` remains available.

- `null` marks a format the core path reads none of. The app leaves that credential out, and
  also each credential its status check revokes.
- `Unusable` marks a credential that does not register, with the reason. An Issuer-signed `typ`
  other than `dc+sd-jwt` and `vc+sd-jwt` is one case. The app leaves that credential out, and
  the other credentials register.
- `Registered` holds the credential under each format it presents in, all of one id (nym_auth
  rulebook, "Non-disclosure"):
  - a credential of the nym_auth `docType` under `zkp_req` alone, so no `mso_mdoc` query
    presents it;
  - an item-layout mdoc of another `docType`, such as a PID with `bsc` and `psc`, under
    `mso_mdoc` and `zkp_req`. An `mso_mdoc` query for `bsc` or `psc` is refused.
- The registration computes `bound`, the Trusted Authorities values and `usable`. The trust store
  is siros-trust's record: an array of `{type, value, certificates}`.
- The display metadata the app resolved is optional: SD-JWT VC Type Metadata and `extends`, and
  OpenID4VCI's issuer `display` and `credential_metadata`.
- A PaSO Credential holds its signed credential metadata JWT (PaSO Proof Metadata §4). The app
  adds it to the registration's `documents` under the key `paso.jwt`, its content the base64url
  of `{"jwt", "served_from", "iss", "keys"?}`: the JWT as served, the URL that served it, the
  Credential Issuer Identifier, and the issuer's key set by `kid` for an issuer without an `x5c`
  chain. The core path verifies the JWT at each `requestWallet` answer (§6, §7). A JWT that fails
  a step leaves its credential out of the flow: the flow reports `credential_excluded` with the
  credential and the step.
- For TS12, pass the response, configuration and effective type metadata separately.
  The first declaration of `transaction_data_types` wins in that order, including an empty
  set. Any SCA designation reserves the credential. The app resolves each `claims_uri` and `ui_labels_uri` into its member before it
  registers. A member left unresolved, or a definition that breaks TS12 §3.3, gives the reserving
  `ts12` document, which lists no type: `Registered`'s `refused` holds the form `ts12` and the
  rule. The credential stays reserved for TS12's entries and answers none, because an SCA
  attestation is "exclusively used in presentation scenarios where transaction data is present"
  (rb-sca-iban §9).
- An item-layout mdoc of another `docType` registers under `mso_mdoc` and `zkp_req`. Its
  `zkp_req` form asks ES256 under the device key, which the nym_auth rulebook requires on P-256
  ("Item layout"). Another device key leaves that form out: `Registered`'s `refused` holds the
  form `zkp_req` and the rule, and the credential presents under `mso_mdoc`.

#### The wording

The app owns every text. The design states it: "The core gets no say on what gets said (the
owner): the wallet provides every message's text in every locale, English included, outside the
core" (`docs/wallet-core-design.md` §4.14, "Where the texts live"). AGENTS.md's "Wording" rule
adds: "A crate ships no End-User text in any language." So the SDK ships no wording.

`wording` holds `locales`, BCP 47 tags preferred first, and `sources`, MessageFormat 2 resources
loaded in order:

1. each locale's formats module, which siros-cldr writes from CLDR 49.0.0;
2. the statements of the screens: 74 ids;
3. the errors: 784 ids, each under `err.`.

The rows are each crate's `#[message(id` and `#[explain(id` attributes that the SDK links:

| Scope | Statements | Errors |
| --- | --- | --- |
| `openid4vp` | 15 | 305 |
| `paso` | 49 | 135 |
| `zkp` | 10 | 13 |
| `mdoc` | | 109 |
| `i18n` | | 72 |
| `sdjwt` | | 71 |
| `syntax` | | 26 |
| `ts12` | | 19 |
| `x509` | | 13 |
| `did` | | 11 |
| `consent_ui` | | 8 |
| `engine_oid4vp`, `direct_post` | | 1 each |

The minimal complete set in English holds four reviewed resources and the app's errors:
- `crates/siros-testkit/locales/cldr/en.mf2`, the formats;
- `crates/siros-testkit/locales/en/openid4vp.mf2`, `paso.mf2` and `zkp.mf2`, which word each
  statement;
- a module the app writes for the 784 error ids.

The test app words no error: its tests word each error row themselves. An app proves its wording
complete with siros-i18n's `Context::check`, under the features `siros-i18n/check` and
`siros-explain/check`. That check runs in a Rust test that links engine-adapter-sdk, as
`crates/siros-integration/tests/texts.rs` runs it for the workspace. A text the wording lacks
fails the step that shows it.

#### `zkp_req`

`create_engine_with_proofs` adds a `ProofHost` beside the `PresentationHost`. The presentation
core then answers `zkp_req` queries.

| Ask | In | Out |
| --- | --- | --- |
| `requestSeed` | `{flow_id, credential_id}` | `{secret_seed}`: the 16 bytes the issuer delivered, base64url |
| `requestProof` | `{flow_id, credential_id, job}` | `{answer}`: the prover's answer, base64url |

`job` and `answer` are siros-zkp-catalogues' wire form (its `wire` module): deterministic CBOR
maps. The SDK exports their reader and writer:

- `decodeProofJob(job)` reads the job into a `ProofJob` record. It checks the job as the wallet's
  chain does: the credential at `proof_time`, the seed's opening and the device signature. The
  record holds the statement and the witness, with 0.7's committed `birth_date`.
- `encodeProofAnswer(answer)` writes `ProofAnswer.Proved(zkProof, pseudonym)` or
  `ProofAnswer.Refused(refusal)`.
- A job that does not read throws `ProofWireException.JobUnread`. Its `refusal` is the answer the
  prover gives.

The engine asks the seed after the End-User authenticated. It asks the proof after the device key
signed through `requestSign`. The app proves on its own worker and answers when the proof is
made; the engine awaits it. A declined `requestSeed` answers `access_denied`, as a cancelled
signature does.

```kotlin
class AppProofHost(private val keystore: SeedStore, private val prover: NymAuthProver) : ProofHost {
    override suspend fun requestSeed(params: String): String {
        val ask = JSONObject(params)
        val seed = keystore.seed(ask.getString("credential_id"))   // a prompt may unlock it
        return JSONObject().put("secret_seed", base64Url(seed)).toString()
    }

    override suspend fun requestProof(params: String): String {
        val ask = JSONObject(params)
        val answer = withContext(Dispatchers.Default) {
            try {
                val job = decodeProofJob(base64UrlDecode(ask.getString("job")))
                val (zkProof, pseudonym) = prover.prove(job)
                encodeProofAnswer(ProofAnswer.Proved(zkProof, pseudonym))
            } catch (unread: ProofWireException.JobUnread) {
                encodeProofAnswer(ProofAnswer.Refused(unread.refusal))
            }
        }
        return JSONObject().put("answer", base64Url(answer)).toString()
    }
}

val engine = createEngineWithProofs(config, http, host, pdp, presentation, AppProofHost(store, prover))
```

```swift
final class AppProofHost: ProofHost {
    func requestSeed(params: String) async throws -> String {
        let ask = try JSONDecoder().decode(SeedAsk.self, from: Data(params.utf8))
        let seed = try await keystore.seed(for: ask.credential_id)
        return try encode(["secret_seed": seed.base64URL])
    }

    func requestProof(params: String) async throws -> String {
        let ask = try JSONDecoder().decode(ProofAsk.self, from: Data(params.utf8))
        let answer: Data
        do {
            let job = try decodeProofJob(job: Data(base64URL: ask.job))
            let proof = try await prover.prove(job)
            answer = try encodeProofAnswer(answer: .proved(zkProof: proof.zkProof,
                                                            pseudonym: proof.pseudonym))
        } catch let ProofWireError.JobUnread(_, refusal) {
            answer = try encodeProofAnswer(answer: .refused(refusal: refusal))
        }
        return try encode(["answer": answer.base64URL])
    }
}

let engine = try createEngineWithProofs(config: config, http: http, host: host, pdp: pdp,
                                        presentation: presentation, proofs: AppProofHost())
```

Without a `ProofHost`, the engine still checks request policy. A valid request requiring
`zkp_req` then fails locally because the prover is unavailable.

### The issuance asks

An `IssuanceHost`, given as a constructor's optional `issuance` argument, answers three issuance
asks. Each ask and answer is JSON text in engine-ports' serde shape:
- `requestKeyAttestation`: the Key Attestation of fresh WSCD keys for an `attestation` key proof
  (OpenID4VCI 1.0 Appendix F.3);
- `requestHolderCommitment`: the `psc` of the SIROS `org.siros.holder_commitments` extension;
- `requestAuxiliaryData`: the values of the `to_issuer` Credential Auxiliary Data entries, such
  as nym_auth's `psc` commitment.

An engine without an `IssuanceHost` answers each ask `Unsupported`. A configuration that needs
the answer then fails, and an optional auxiliary-data entry goes unsent.

## What the SDKs need from us

| What | Crate | Status |
| --- | --- | --- |
| WMP message types, session, peer | `wmp-core` | ✅ complete, tested |
| The port traits (HttpClient, Host, Pdp, Clock, Rng) | `engine-ports` | ✅ defined |
| UniFFI bindings with async callbacks | `engine-adapter-sdk` | ✅ smoke-tested on JVM |
| The flow runtime | `engine-core` | ✅ S0 shape (the seam is proven) |
| The OID4VCI / OID4VP flow families | `engine-core` | ⬜ S1–S3 (gated on the spike) |
| The AAR / XCFramework packaging | `engine-adapter-sdk` | ⬜ Makefile targets exist, need CI wiring |
| The thin transport adapter (`WmpUniFFITransport`) | SDK-side | ⬜ a Kotlin/Swift class wrapping the ChannelTransport |

## What the SDKs already provide (unchanged)

| What | Where |
| --- | --- |
| The consent UI, the PIN entry, the credential selection | The existing screens |
| The key custody (`Signer`, `WscdManager`, PRF-derived keys) | The keystore module |
| The credential storage (private data container) | `EncryptedCredentialStore` |
| The DC API / credential manager integration | `DCAPIGetCredentialActivity` |
| The existing remote-engine fallback | `WmpWebSocketTransport` to the Go engine |

## The summary

The SDKs are **already structured for this integration** — the WMP
profile seam, the flow event stream, the Signer interface, and the
transport abstraction are all in place. The Rust engine replaces the
transport (Phase 1) and the flow families' backing (Phase 2) without
changing the SDK's architecture. The Host implementation is the SDK's
existing UI and keystore, surfaced through the engine-ports traits.

The biggest SDK-side work is the **thin transport adapter** (a Kotlin/Swift
class wrapping wmp-core's ChannelTransport through UniFFI) and the
**AAR/XCFramework packaging** — both mechanical, neither architectural.

## The release pipeline and the verification host

Releases run on the **standard GitHub builders** (`.github/workflows/
release.yml`, on a `v*` tag): the bindings on Linux, the XCFramework on
`macos-latest`, the AAR on `ubuntu-latest` with cargo-ndk and the
Android NDK, the AAR published to GitHub Packages as
`org.siros:siros-wallet-core`, and the GitHub Release assembled from
the artifacts. Nothing about a release depends on any private machine.

The private Mac on the internal network is the **verification host**,
not a release builder: it runs the XCFramework recipe (`make
xcframework`) on real Xcode before the pipeline is trusted with a tag.
It has no GitHub credentials usable non-interactively, so it receives
the tree as a git bundle over SSH — `git bundle create` on the
workstation, `scp`, `git fetch <bundle> main` on the Mac — which also
pins exactly what was verified. The Xcode-26 era dropped the Intel
iOS-simulator target (`x86_64-apple-ios-sim` no longer exists in
current rustc), so the simulator slice is aarch64-only; the
verification run of `7a11e1a` confirmed both slices, the nested
modulemap headers, and the zip packaging end to end.

The Android half of the pipeline mirrors siros-wscd-manager's proven
release job exactly (the same cargo-ndk invocation, NDK pin, and
`setup-android` step); it gets its first real run on the first tag.
