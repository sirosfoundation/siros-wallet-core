# How the browser engine works

This page explains the two routes through the package, how the engine shares the work with your
app, which presentation flow runs, and why. The words in *italics* are defined in
the [glossary](#glossary).

## Your app and the engine

A digital identity wallet does two kinds of work. It follows the protocols: it parses requests,
checks signatures, matches queries and builds responses. It also owns the user's world: the
keys, the screens, the stored credentials and the trust decisions.

The engine takes the first kind of work. It holds every protocol rule of OpenID4VCI 1.0 and
OpenID4VP 1.0, compiled from Rust to WebAssembly. It performs no effect itself. Each effect goes
through a callback of your page, so the same engine runs in the browser, in the native SDKs and
on a server.

Your page drives the engine with *WMP* calls, and the engine answers through the callbacks.

```mermaid
flowchart LR
  subgraph browser["The user's browser"]
    subgraph page["Your page"]
      app["Your wallet code"]
      callbacks["Your callbacks<br/>host, fetch, kv, pdp"]
    end
    engine["Wallet engine<br/>WebAssembly"]
    prover["Prover<br/>Web Worker"]
  end
  issuers["Issuers and<br/>authorization servers"]
  verifiers["Verifiers"]
  service["Your trust service"]

  app -- "WMP calls" --> engine
  engine -- "questions and effects" --> callbacks
  callbacks -- "proof jobs" --> prover
  callbacks -- "HTTP" --> issuers
  callbacks -- "HTTP" --> verifiers
  callbacks -- "trust questions" --> service
```

- The page calls `engine.request` with a WMP method, such as `wmp.flow.start`.
- The engine calls back for each effect: an HTTP request, a signature, a consent, a trust
  decision.
- The prover runs in a Web Worker, because a proof is long work on one thread. The page passes
  the engine's proof jobs to it.
- The engine reaches issuers and verifiers through your `fetch` alone. Your page sees every
  request, and decides which network path it takes.

## Choose how your wallet uses the package

Take the engine, unless your wallet keeps an OpenID4VP implementation of its own.

### The engine

`WasmEngine` runs each OpenID4VCI and OpenID4VP flow from its start to its result. It takes over
this work:

- the checks of each offer and each request: signatures, the issuer's or the verifier's identity,
  and the questions to your PDP;
- the match of the query against the credentials that your wallet holds;
- the consent step: the engine asks `coreConsent`, and your page shows the screen;
- the presentation and its signatures, which your `sign` callback makes;
- the response to the verifier;
- each `zkp_req` query: the engine asks `seed` for the credential's seed, and `prove` for the
  proof.

Your page keeps the keys, the screens, the stored credentials, the storage and the trust
decisions.

### The prover alone

A page that keeps its own OpenID4VP implementation can use the prover package,
`siros-zkp-req-wasm`, alone. On this route, the page itself answers each `zkp_req` query:

1. It judges the request with `reviewZkpReqRequest`.
2. It builds the presentation with `ZkpPresenter`, and loads the system that the presenter names.
   [Present with zero-knowledge proofs](how-to/present-with-zero-knowledge-proofs.md#load-the-system-that-a-presenter-names)
   shows the loading.
3. It sends the presentation in its own response.

### Signatures on each route

- **The engine** asks your `sign` callback for its key proofs, client assertions and
  presentation signatures. Each ask's `purpose` names which of these it is. [The host's
  callbacks](reference/callbacks.md#signask) lists each purpose.
- **With the prover alone,** your page signs the bytes that `dataToSign` returns with the device
  key, under ES256. `ZkpPresenter.job` then takes the signature.

## Sessions and flows

A WMP *session* frames the work. A session holds *flows*: an issuance, a presentation, or a
notification to an issuer. Each flow has an identifier that the page chooses, unique in the
session. A flow reports its progress and its result as notifications.

The session's record and the state of a waiting flow live in the page's `kv`. An
authorization-code grant leaves the page for the authorization server's login. The page that
returns builds a new engine over the same storage. It resumes the session, and the flow continues
where it stopped. A session may have expired by then, and the page then opens a new one. The
authorization answer's `state` names the waiting flow, and the engine moves the flow into the new
session.

## Two presentation flows

The engine holds two implementations of OpenID4VP.

- The **standard flow** runs OpenID4VP 1.0 on the *core*, the presentation library of this
  repository. It follows the high-assurance profile, *HAIP*. The core matches the query, builds
  the consent screens and the response, and checks every signature of your keys.
- The **legacy flow** is the earlier implementation. It hands the matching, the consent and the
  presentation to your page's `match`, `consent` and `vp` callbacks.

The standard flow runs when your host gives its four callbacks: `wallet`, `coreConsent`,
`authentication` and `act`. A host without them runs every presentation on the legacy flow.

The standard flow serves:

- a signed Request Object by reference, signed under ES256, from a verifier that an X.509
  certificate or a DID identifies;
- an unsigned request from a verifier that its response address identifies: the `redirect_uri`
  client identifier prefix;
- a response by `direct_post` or `direct_post.jwt`, or through the Digital Credentials API.

The legacy flow serves the requests outside that set, such as:

- a signature under ES384, ES512 or EdDSA;
- a verifier identified by a verifier attestation or by OpenID Federation;
- a response in the `fragment` or `query` mode;
- a `zkp_req` query, on a host without `seed` and `prove`.

The engine reads a request on the standard flow first. A request outside the set restarts on the
legacy flow before any reply leaves and before any question to the user. The progress step
`legacy_path` names the reason. Every other refusal of the standard flow is final.

## Consent before any response

On the standard flow, no reply leaves the wallet without the user's act:

- A presentation leaves only after the user consents on your screens, and after the
  authentication that the presentation needs.
- A user's decline sends `access_denied`.
- An error before the consent waits. The `act` callback shows it to the user. `"return"` sends it
  to the verifier once, and `"dismiss"` drops it.

The hold serves the user's privacy. Without it, a verifier could probe the wallet: an error that
leaves at once tells the verifier which credentials the wallet holds. The design follows OpenID4VP
1.0 §15.4.1 and §15.9.2, and RFC 9700 §4.11.2.

The restart onto the legacy flow comes before any reply. With the four standard-flow callbacks,
three refusals of the legacy flow also wait for the user's `act`:

- the refusal of the registration policy;
- the refusal of the consent policy;
- a query that no credential matches.

## Trust

The engine asks your page each trust question. It decides none itself.

- **Issuers.** Before it accepts a credential, the engine asks your *PDP* about each key set of the
  issuer. The key sets are the signer of its metadata, its JWK Set and an mdoc issuer's IACA
  certificates. Each answer must trust the issuer.
- **Verifiers.** Before it answers a request, the engine authenticates the verifier by its client
  identifier prefix, and asks your PDP about it. An untrusted verifier has its request refused.
- **Trusted authorities.** A verifier's *DCQL* query may name the authorities it accepts. The
  standard flow matches them against facts that `registerCredential` computed from your issuers'
  trust store.

Your app keeps the trust decision because trust is a deployment's policy. Each deployment decides
whom to trust, and the same engine serves all of them.

### The holder-signature check

Your page signs each presentation with the credential's key. On the standard flow, the engine
then verifies the signature under the holder key that the credential binds. A signature that
does not verify ends the flow before any presentation leaves. `registerCredential` refuses a bound
credential whose holder key the check cannot read.

The check catches a key store that answers with the wrong key. A verifier would refuse such a
presentation. The engine refuses it first, and the verifier receives nothing.

### Encrypted Credential Requests

An issuance may deliver a secret, such as the seed of a nym_auth credential. The engine then
encrypts the Credential Request, and it fails before the request leaves when the issuer offers no
usable encryption. A request to an issuer that requires response encryption follows the same
rule. A plain response after an offered key is refused.

### Pinned circuits

The prover loads a circuit artifact only when its size and SHA-256 match the system's pin. The
pins come from the public nym_auth rulebook. A mirror or a cache serves the files, and the pin
decides which file loads.

## Glossary

- **Core:** the presentation library of siros-wallet-core. It implements the rules of OpenID4VP
  1.0 and has no effect of its own.
- **DCQL:** the Digital Credentials Query Language of OpenID4VP 1.0. A verifier states in it which
  credentials and claims it asks for.
- **Flow:** one protocol exchange in a WMP session: an issuance (`oid4vci`), a presentation
  (`oid4vp`) or a notification to an issuer (`credential_notification`).
- **HAIP:** the OpenID4VC High Assurance Interoperability Profile. It narrows OpenID4VCI and
  OpenID4VP to the choices that high-assurance credentials, such as a PID, need.
- **mdoc:** a credential in the ISO/IEC 18013-5 format, such as a mobile driving licence. Its
  format identifier is `mso_mdoc`.
- **nym_auth:** a credential capability whose holder proves facts and pseudonyms in zero
  knowledge. Its rulebook defines the functions and the proof systems.
- **PaSO:** a profile of transaction data for strong customer authentication: payments, mandates
  and other approvals that the user confirms on the consent screen. Its types start with
  `urn:paso:sca:`.
- **PDP:** a policy decision point, the service that answers trust questions. The config's `pdp`
  member connects it.
- **SD-JWT VC:** a credential in the IETF format of SD-JWT-based Verifiable Credentials. Its holder
  discloses each claim on its own. Its format identifiers are `dc+sd-jwt` and `vc+sd-jwt`.
- **Session:** the frame of a page's WMP calls. It holds the flows, and it survives a page reload
  through `kv`.
- **WMP:** the Wallet Messaging Protocol, a JSON-RPC protocol between a wallet's app and its
  engine. The page speaks it through `engine.request`.
- **zkp_req:** an extension of DCQL that lets a verifier ask for a zero-knowledge proof, and lets a
  wallet answer it.
