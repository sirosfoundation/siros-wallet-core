# Wallet presentation contract

## 1. Summary

A wallet should be able to change where it stores credentials, how it obtains consent
or which key service it uses without changing what it discloses. The Rust presenter owns
the OpenID4VP rules. The wallet owns credentials, policy, approvals and keys. A remote
server can orchestrate a request while the wallet keeps its selection private.

- [Architecture and legend](../README.md#presentation-architecture)
- [Register a credential](#103-the-superseded-presentation-crates)
- [Run a presentation locally or through WMP](#104-the-engine-and-the-core)
- [Implement an extension](#7-generic-mechanisms)
- [Check a change](#8-acceptance-gates)

Sections and rule IDs keep their original numbers for citations in code and tests.
The [original proposal](https://github.com/sirosfoundation/siros-wallet-core/blob/27032567c3b4a6794cec641f84189bdca235076d/docs/wallet-core-design.md)
records the alternatives, prototype signatures, requirement inventory, measurements and
migration history. Use this contract for ownership and guarantees, and the linked Rust
definitions for current signatures.

## 2. Scope

This contract covers presentation of credentials the wallet holds. Issuance provides
the issuer's bytes and metadata. Registration turns them into a local wallet view.
The verifier decides whether to accept the result. A successful match says what
the wallet *can* offer. Only an approved, still eligible selection may be presented.

## 3. Prior art

The core follows a sans-I/O model. The caller holds each continuation while it
performs effects. The same transition can run in a browser, a native SDK or a service.
The design derives from wallet-rs and the standards in [Appendix C](#appendix-c-sources).
For implementation provenance, follow [CONTRIBUTING.md](../CONTRIBUTING.md).
Multipaz can serve only as an independent behavioural oracle.

## 4. Design

### 4.1 Who owns what

| Owner | Responsibility |
| --- | --- |
| [siros-openid4vp](../crates/siros-openid4vp/src/lib.rs) | Request and DCQL semantics, authentication, matching, consent records, session binding, response construction and delivery targets |
| Format and profile plug-ins | Credential-specific disclosure and proof, transaction semantics and rendering, within the core's constraints |
| [engine-oid4vp](../crates/engine-oid4vp/src/lib.rs) | Drive the protocol through asynchronous ports and coordinate approvals |
| [Wallet host](../crates/engine-ports/src/presentation.rs) | Live snapshots, trust inputs, user interaction, authentication evidence, key custody and proof operations |
| [WMP adapter](../crates/engine-adapter-server/src/presentation.rs) | Session ownership, deadlines, cancellation, one-use decisions and transport to a remote wallet |

### 4.2 Core signatures (siros-openid4vp)

A transition consumes the evidence it needs. Keep that evidence typed until it
crosses a wire. The following links give the public types, lifetimes and error cases.

| Step | Evidence passed on |
| --- | --- |
| [Arrival](../crates/siros-openid4vp/src/arrival.rs) | `Received` commits to the arrival form and request bytes, including platform origin where applicable. A URI fetch must resume its own request. |
| [Trust](../crates/siros-openid4vp/src/authenticate/mod.rs) | The envelope identifies the prefix and its questions. `Pending` consumes the answers and produces `Authenticated` only after binding identity, key and endpoint under the relevant rules. |
| [Matching](../crates/siros-openid4vp/src/matching/mod.rs) | `Accepted` applies request rules. `Match` derives candidates and exclusions. Consent plans express all eligible choices for the required and optional queries. |
| [Selection](../crates/siros-openid4vp/src/resolve/selection.rs) | Re-derive returned records against the request, wallet, alternatives, transactions and text shown. An ID alone gives no authority. |
| [Preparation](../crates/siros-openid4vp/src/resolve/prepared.rs) | `Prepared` retains the selection and tells the caller which resources and authentication are required. Signing rounds carry pending signature or proof asks and consume their answers. |
| [Response](../crates/siros-openid4vp/src/resolve/route.rs) | The route binds channel, destination, response mode and encryption. Only its session supplies the presentation's binding facts. |

A background matcher can propose a choice before the wallet authenticates the
verifier. The wallet must re-establish the request and all selection guarantees
before release. Each [effect](../crates/siros-openid4vp/src/effects.rs) has a typed
answer slot. A missing, extra or mismatched answer cannot stand in for another.

### 4.3 The effects interface

The core receives time, trust, resources, randomness, key operations and authentication
through data and host modules. The caller is responsible for these external guarantees.

- **Invocation.** Register the application schemes and links. Pass the platform's
  actual origin for DC API. Decode a link or QR as one authorization URI.
- **Request Object.** Use HTTPS and the requested GET or POST. Apply DNS-ID verification
  and BCP 195 TLS (HTTP-U1, RFC 9101 §8). Enforce address, timeout and body limits.
  Allow at least 2 MiB for a wrapped request. Send no identifying headers, follow no
  redirects, and require status 200 and `application/oauth-authz-req+jwt`.
- **Trust.** Answer each evaluation separately. The trust service owns path validation
  and revocation against its anchors (R5280-U1). A failure gives no authorization.
- **Resources.** Fetch requested HTTPS documents and images under the caller's policy.
  Supply the bytes or an explicit failure. A profile decides whether the result is usable.
- **Interaction.** Show the authenticated name, destination, disclosures, transactions
  and relevant warnings. Support issuer images according to HAIP §4.1. Observe the
  release rules in [§10.4](#104-the-engine-and-the-core).
- **Delivery.** Return the DC API data to the platform or POST the supplied body to
  the bound endpoint without following HTTP redirects. Parse the bounded JSON reply
  through `ResponseUriAnswer` before following any returned URI. The engine's reply
  limit is 64 KiB.

### 4.4 Client Identifier Prefixes

The prefix owns its claim and trust questions. The core verifies any signature with
the key derived from the binding. A JWK supplied by a requester cannot replace it.

| Prefix | Required binding |
| --- | --- |
| `x509_hash` | SHA-256 of the DER leaf matches the unpadded base64url identifier. The trust decision governs the endpoint. |
| `x509_san_dns` | Compare complete DNS A-labels case-insensitively. Without an explicit endpoint list the HTTPS host must match (RFC 5280 §7.2). |
| `x509_san_uri` | Match the certificate URI under RFC 5280 §7.4 and RFC 3987 §5.3. Without an endpoint list bind the response URI to the identifier. |
| `decentralized_identifier` | Resolve the DID and authorize its named verification method separately. A successful resolution alone grants no permission (DID Core §5.3). |
| `redirect_uri` | Unsigned by-value parameters or an unsecured Request Object by reference only. The original identifier supplies the HTTPS target. Any supplied target must equal it. Apply origin policy (§5.9.3). |

The engine evaluates unsigned origins and the unsigned `redirect_uri` identifier.
The core also supports deployment-specific origin policy. Attestation and federation
prefixes are separate plug-ins. Enabling them in the engine requires corresponding
PDP proxy support for the action and context of each resolution or evaluation.

### 4.5 Rules

These identifiers link refusals to tests. The Rust error variants own the exact
codes and order. The first failing step determines which route is available.

| Rules | Boundary and condition | Source |
| --- | --- | --- |
| U1–U2 | Admitted DC API protocol and matching data shape | OpenID4VP A.1, A.3 |
| U3–U8 | Bounded JSON or URI, unique names, valid client ID, exclusive request forms, HTTPS reference and supported fetch method | RFC 8259 §4, RFC 6749 §3.1, RFC 9101 §5 |
| U9–U14 | Fetch success, valid JOSE structure and algorithms, decryption against the POST key, request type, no nesting, matching inner and outer identifiers | RFC 9101 §§4–6, OpenID4VP §5.10 |
| U16–U19 | Critical headers, protected per-signature client ID, allowed URI form and by-value restrictions | RFC 7515 §4.1.11, OpenID4VP A.3.2.2, HAIP §5.1 |
| A1–A3, A5 | Registered prefix and valid claim. The platform supplies an unsigned DC API origin. A signed request requires a client ID. | OpenID4VP §5.9.3, A.2 |
| A6–A11 | A trustworthy binding, permitted algorithm, signature, validity and audience. At least one signature must authenticate. | RFC 8725 §3.1, RFC 7519 §4, RFC 9101 §6.2 |
| A12–A15 | Authorized absolute HTTPS target, any extra profile requirements and the prohibition on signing under `redirect_uri` | OpenID4VP §§5.9.3, 8.2, CS-02 §8.2 |
| C0–C4 | Parse transaction data, bind registered types to existing queries, exclude conflicting alternatives and multiple profiles for one query | OpenID4VP §§5.1, 8.4 |
| C5–C8 | Admitted channel and mode, valid metadata, usable encryption and a matching expected origin for signed DC API | OpenID4VP §§5.2, 8.3, A.2 |
| P1, P5–P7, N1 | Registered response type, consistent URI fields, URL-safe state and nonce. A URI request waiving holder binding requires state. | OpenID4VP §§5.2–5.3, 8.2, RFC 6749 §3.1.1 |
| S3–S4 | Resolve every URI scope and reject a registered scope query combined with explicit DCQL | OpenID4VP §§5.1, 5.5, 8.5 |

See [matching rules](../crates/siros-openid4vp/src/matching/rules.rs),
[routing](../crates/siros-openid4vp/src/routing.rs) and
[recourse](../crates/siros-openid4vp/src/recourse.rs).
The limits on claim options, connected alternatives and consent plans apply
before expansion. Independent optional sets remain factored (OpenID4VP §6.4.2).

### 4.6 Readings of the specifications

Use the numbered readings below when requirements overlap.

| Reading | Interpretation |
| --- | --- |
| 2, 12 | Require `response_mode`. Refuse unknown URI scopes. DC API ignores unrecognized parameters, including `scope` and `response_uri` (A.2). |
| 3, 4 | A failed fetch or mismatched identifiers terminate locally (U9, U14). An example with mismatched IDs cannot override §5.10.1. Other errors follow §10.4. |
| 5 | Accept multisigned JWS JSON directly or inside `data.request`. Authenticate signatures in order (A.3.2.2). |
| 10, 16 | Hash the original response URI and the actual encryption key's thumbprint, or null for a plain mode (B.2.6). KB-JWT audience is the full prefixed client ID or `origin:<origin>` over DC API (B.3.6, A.4). |
| 13, 14 | An optional Request Object audience, if given, must identify `https://self-issued.me/v2` under static discovery. DNS matching follows §4.4. |
| 17, 21 | Restrict algorithms to those declared by the modules. Default to GET. POST lists wallet metadata and uses a fresh decryption key when encryption is offered (§§5.8, 5.10, 15.6). Only the unsigned exception in §4.4 permits `none`. |
| 22 | Pass the received `verifier_info` and query to the trust service. Use authenticated facts for display, intermediaries and pseudonyms (§§4.10, 10.5 below). |
| 23 | A returned redirect needs a scheme, may include a fragment and must exactly match a framework list when provided (§8.2). |
| 24, 25 | HAIP uses encrypted success responses. Its plain `direct_post` carries errors only. The general engine separately registers plain success. HAIP JWE requires P-256 and explicit ECDH-ES. Prefer a listed A256GCM, otherwise an acceptable A128GCM (§8.3, HAIP §5). |
| 26–28 | Match verified type ancestry. Apply the CS-12 single-hash exception only to the four supported URNs. The relying party checks the bank audience (§4.10.2 below). |
| 29–31 | The app chooses schemes. Expiry and nonce binding serve distinct purposes. SD-JWT registration retains the media-type exception in decision 22. |

### 4.7 Established crates

Prefer an existing implementation that preserves the required semantics, target
and feature budget. Keep protocol-specific constraints in the smallest owning
type. Check the [dependency policy](DEPENDENCIES.md) and actual build graph.

### 4.8 When a wrapper is necessary

A decoder must expose duplicate JSON names and CBOR keys at every depth, preserve
signed bytes and respect resource limits. A generic map that already discarded
duplicates or re-encoded a signed item cannot satisfy this contract.
Preserve JSON number tokens when hashing or displaying the received value.

### 4.9 Shared primitives

Use `base64`, `uuid`, `fluent-uri`, `serde_urlencoded`, RustCrypto and the
[CBOR module](../crates/siros-openid4vp/src/cbor) over `ciborium` and `coset`.
Use deterministic encoding when a new structure requires it (RFC 8949 §4.2.1).
Forward issuer-signed mdoc items and issuerAuth byte for byte, including valid
non-preferred CBOR (ISO/IEC 18013-5 §9.1.2.5, RFC 9052 §4.4).

### 4.10 The WE BUILD profile

#### 4.10.1 The core's part

The profile combines signed request processing, trust policy, the encrypted POST
exchange and transaction handling. These are separate deployment requirements.
An ordinary engine with TS12 enabled gives no assurance of full WE BUILD conformance.

#### 4.10.2 TS12 (siros-ts12)

TS12 is a translation boundary over PaSO. The [four fixed PaSO documents](../crates/siros-ts12/types)
cover `payment`, `login_risk_transaction`, `account_access` and `emandate` under
`urn:eudi:sca:<name>:1` (TS12 §4.3). Issuers supply claim order, display labels
and UI text within those definitions. The wallet controls value types, templates
and payment headers.

1. At registration resolve the verified SD-JWT type chain and replace
   `claims_uri` and `ui_labels_uri` with their contents. For TS12 use credential
   response, then configuration, then effective type metadata. The first declared
   `transaction_data_types` set wins as a whole, including an empty set. Any SCA
   designation reserves the credential. An unresolved or invalid definition keeps
   the reservation with a reason and offers no TS12 type.
2. Translate claims into PaSO metadata. A missing `display` keeps a declared
   claim internal. An empty display array is invalid. Require labels for payment
   amount and payee name or login action as applicable, and an affirmative action
   label in supplied UI labels (TS12 §3.3). PaSO enforces coverage, visible text,
   exact currency precision and the payment header. E-mandate dates show as written.
3. For each language without a generic label, convert its first regional label
   to the generic tag, preserving script and grandfathered tags. Apply PaSO View
   §4 lookup to the resulting labels. Exclude an entry with no complete locale.
4. Require a signed request, one TS12 entry with a payload object, one named
   query, one presentation and a supported hash (TS12 §4.2, CS-12 §8.1).
   Only these URNs accept the CS-12 single hash name as a singleton list.
   Hash the exact received base64url entry, including that spelling (B.3.3.1).
5. Require strong authentication across two categories. Bind a fresh UUID,
   response mode, ordered factor objects and transaction hashes in the KB-JWT
   (TS12 §3.6). An optional transaction log belongs to the caller (§5.3).

The [scheme settings](../crates/siros-ts12/src/lib.rs) also express conditional
requirements for AISP details and for a mandate's purpose or embedded payment.
Ignore `visualisation`, external schemas and bracket-path integrity claims.
Neither category nor transaction definitions inherit through `extends`. The app
resolves the type chain and verifies its integrity separately for `vct_values`.
The bank checks an SCA user's audience (CS-12 §7.4). The wallet has no defined
mapping from that URL to an `x509_hash` identifier.

#### 4.10.3 siros-paso's scheme

The matcher uses PaSO with registration metadata and scheme settings. It needs
no TS12 parser. Scheme entries bind every entry naming the query (§8.4).
Native PaSO uses its own first compatible entry (PaSO Core §7.4.2).
`owf_payment_initiation` is a separate deployment scheme for one exact type,
binding the OpenID4VP hashes without implying TS12 authentication (O8).

#### 4.10.4 The WE BUILD build

Apply [the profile](../crates/siros-webuild) to signed requests, including required
audience and expiry (CS-02 §8.2). Use `x509_hash`, signed DC API or URI delivery,
and encrypted responses. Support POST with signed or encrypted signed requests
(CS-12 §7.3). The trust service must check required verifier information, access
certificate binding, intended use and intermediary identity. Display the ultimate
relying party and warnings under CS-13 §§7.2, 7.5. The verifier generates and
checks the nonce. The wallet binds it into each presentation.

### 4.11 Crates and dependencies

Features add items without changing existing signatures. Each mechanism compiles
only for the builds that register it. The [build matrix](../xtask/builds.json)
specifies required and forbidden dependencies. Update it with each feature or
dependency edge. Keep registration writers, resolution, signers and provers out
of the constrained matcher. Each crate must build independently.

### 4.12 Documentation

Use the crate overview for purpose and a minimal usage example. Put the exact
contract on the public Rust item. Explain how to implement each extension and
cite the governing clause for non-obvious rules. Keep this document focused
on decisions and guarantees that span modules.

### 4.13 Errors as messages

An error implements `Explain` with a stable scoped ID and named arguments.
Changing the meaning requires a new ID. Keep secrets out of display arguments.
English diagnostics are for operators. A verifier receives only protocol errors
and allowed description characters (RFC 6749 §4.1.2.1).

### 4.14 Messages and their texts

**Where the texts live.** The wallet supplies MessageFormat 2 wording for every
locale, including English. Load formats before statements. The app chooses
locale preferences, fallback and bidirectional text policy. Check each locale
against its complete message inventory using `Context::check`.

Resolve messages in the core. Give the UI final text with optional styling.
The consent digest covers the displayed characters so plain and styled renderers
agree. Reject missing or unusable mandatory wording. A Credential Manager selection may use the wallet's biometric confirmation
when the authenticated disclosure exactly matches the displayed labels (§10.3).

### 4.15 Type audit

Parse untrusted inputs once into constrained types. Reserve constructors of
authentication, routing and approval evidence for the transition that proves
the property. Represent alternatives with enums, distinct roles with newtypes,
and non-empty collections with `AllOf` where appropriate. Time, trust and
availability can change. Refresh that evidence before it authorizes an effect.

## 5. Flows end to end

### 5.1 DC API

Take protocol, data and origin from the platform. For a signed request check
`expected_origins`. In a multisigned request use the first signature that
authenticates, with its own protected client ID. Return through the platform
even when the request contains an extraneous response URI (Appendix A.2).
The engine defaults to a DC API error response. A deployment may select cancellation
for privacy.

### 5.2 By URI

Obtain the Request Object once, bind the outer client ID to the inner one,
authenticate and select the return route. A bare HTTPS request reference
requires its associated client ID. Reject unsupported modes such as `fragment`
and `query`. Reuse the authenticated request if the wallet needs a new choice.

### 5.3 An SCA confirmation

Show the complete transaction in the wallet, obtain fresh authentication
evidence and sign the approved transaction binding. The assertion must reflect
the actual factors applied. A policy approval alone cannot satisfy strong
authentication.

### 5.4 Coverage

| Flows | Required cases |
| --- | --- |
| F1–F4 | DC API unsigned plain and encrypted, signed and multisigned |
| F5–F7 | Same-device link, cross-device QR, POST with signed and encrypted signed requests |
| F8–F9 | URI refusals after and before authentication |
| F10–F12 | WE BUILD trust and encrypted requests, SCA by URI and signed DC API |
| F13 | Extension mode with a bound key, response channel and destination |

## 6. Change inventory

For a protocol change, identify the affected rule and its owner. Change its
Rust definition, registration, independent test and any affected wire contract
together. A new host capability needs explicit behaviour when unavailable.
Migration targets for former crates are in [§10.3](#103-the-superseded-presentation-crates).

## 7. Generic mechanisms

Use [the registry](../crates/siros-openid4vp/src/plugins/registry.rs) for formats,
profiles, prefixes, response types and modes, parameters, hash algorithms,
scope mappings, request rules, metadata contributions and answer readers.
Refuse ambiguous registrations before processing a request.

Host capabilities belong to their consumers. Require mandatory modules through
`Has` and represent optional modules with `MayHave`. Module presence is stable
for a host. A capability bound says the module exists. Success of an operation
such as signature verification still requires runtime evidence.

A plug-in receives only the selected inputs and supplies its declared output.
Enforce the session, key, destination, disclosure and output constraints in
the core. Each plug-in gates resolution on its own `resolve` feature. A new
format should require no change to another format or to DCQL.

## 8. Acceptance gates

Use these requirements to assess a change. Report measured results separately.

### 8.1 Known answers

| IDs | Independent source and expected behaviour |
| --- | --- |
| KA1–KA6, KA13 | OpenID4VP B.2.6 and §8.3, RFC 7638. Check thumbprints, handovers, transcripts, key choice and decryption of the response. |
| KA8, KA12 | §8.2 and RFC 6749 Appendix B. Check error form encoding and terminate on the example's mismatched client IDs. |
| KA14–KA15, KA17–KA18, KA20 | A.3–A.4, §§5.2, 5.9.3 and B.3.6. Check signed DC API, cancellation, allowed state and nonce, KB-JWT audience and certificate digest. |
| KA21–KA24 | CS-12 §§7.2, 8.1, the WE BUILD backend at `179507e`, ISO 4217 and TS12 §3.6. Check payment and login display, precision and factor encoding. |
| KA25, KA27 | ISO/IEC 18013-5 and RFC 9052 for non-preferred mdoc bytes. RFC 5280, RFC 3987 and RFC 5891 for URI SAN equivalence and distinctness. |

### 8.2 Refusal fixtures

Exercise each distinct refusal at the boundary that can receive it. Assert the
specific error or externally visible consequence. Cover the [request rules](#45-rules),
binding failures, malformed plug-in output, missing evidence, altered consent,
declines, stale credentials and delivery to the wrong party. Delete tests of
dependency internals, wording or guarantees already enforced by the compiler.
Retain independent conformance vectors, including their provenance and licences.

### 8.3 Invariants

| IDs | Acceptance criterion |
| --- | --- |
| I1–I5 | Restrict construction of evidence. Deliver only to a permitted route. Derive selections from phase one. Separate arrival digest domains. Replaying identical inputs and effect answers gives identical delivery bytes. |
| I6–I8, I11 | Exercise core rules through public plug-in contracts. A build can omit X.509. The core stays independent of network code and concrete plug-ins. |
| I9, I12–I15 | Preserve differential coverage and known answers. Run merge checks. Retire superseded handlers. Reject duplicate keys and bound inputs before consumption. |
| I10, I16–I18, I20 | Keep the matcher within its 460,800-byte target. Keep X.509, form decoding, CBOR and curve arithmetic out of the minimal DC API matcher. PaSO handles original TS12 payloads with scheme settings alone. Preserve native PaSO outputs. |
| I19, I21 | Exercise an honest presentation for every build, including F5, F11 and F12. Record the CS-12 test-bed payment separately from simulated tests. |
| I22–I26 | Enforce module requirements, feature independence, standalone builds and runnable documentation. Swapping the host plumbing preserves protocol results for identical answers. |
| I27–I28, I30–I31 | Message IDs are unique. Every locale resolves the declared arguments. Refuse a changed display digest before signing. |
| I33–I37 | Check locale lookup, exact date, number and currency rendering against independent references. Keep heavyweight formatting engines in tooling and tests. The matcher reads only the needed registration data and renders the same characters as the wallet. |
| I39–I41 | Compile what is registered. Built-ins obey public extension contracts. Run the MF2 corpus with explicit, reviewed differences for unsupported constructs, normalization and fallback behaviour. |

### 8.4 Litmus G2

A core rule should be testable with public test doubles. Investigate behaviour
reachable only through a concrete format. The shared claims kit is the historical
exception. The original proposal records the instrumentation baseline.

### 8.5 The design's gates

Trace each normative requirement to a core rule, plug-in, caller duty or explicit
unsupported case. Record external test-bed results and unsupported vectors apart
from passing tests. Follow the [workspace checks](../AGENTS.md#build-and-test).

## 9. Decisions

The decision numbers below identify the enduring choices behind the contract.

| Decision | Choice |
| --- | --- |
| 1, 2, 4 | Allow DC API cancellation for privacy. Effects are explicit. A user must choose whether to return an error to an unverified endpoint. |
| 6–10 | Prefer existing libraries. Support DNS SAN and leaf hash. Keep the corresponding URL and CBOR constraints in the core. Account for CBOR and COSE at specification level. |
| 11, 12 | Each transaction profile encodes its authentication methods. Translate TS12 over PaSO (§4.10). |
| 13, 16, 20 | Typed host modules, independently usable crates and an open registry (§7). |
| 14, 15, O5, D2 | The ZKP extension owns CWT sealing. Register the catalogue as a format and keep proving backends separate. Signing and proving are effects. |
| 17–19, 21 | Public item documentation owns API detail. Errors have stable IDs. The app supplies wording and receives fully resolved output (§4.14). |
| 22 | Accept historical `vc+sd-jwt` alongside `dc+sd-jwt` using JOSE media-type comparison. Register both as `dc+sd-jwt` and preserve the original token. Other types give an unusable record. |
| D3, D4, O8, O9 | Resolve display metadata by specificity. Deployment payment types use PaSO metadata. Preserve mandate dates. |
| O1, D-M (a) | Remote replay and a separate user act remain open with Leif Johansson. The local matcher uses registration. Removal of remaining host callback declarations is a separate API decision. |

## 10. The repository

### 10.1 The base

The former architecture is [archived](legacy/wallet-core-architecture.md).
Its type names and migration steps are historical.

### 10.2 The workspace

See [the crate map](../README.md#crates) and [dependency boundaries](DEPENDENCIES.md).
The smaller matcher and the full wallet share protocol definitions.

### 10.3 The superseded presentation crates

The [registrar](../crates/engine-host-match/src/lib.rs) replaces per-host projection
and matching. Use `register_credentials` or `registerCredentials` for batches.
Keep result order, one time and trust snapshot, and independent refusal reasons.
One unusable credential must leave the others available.

- The wallet supplies issuer-signed data and validated issuer material. The
  format derives the view, validity, holder key and issuer chain. `siros-trust`
  computes issuer facts locally. Match `trusted_authorities` against those facts.
- Resolve each display field by claim path and locale. Use the credential response,
  configuration, then effective type metadata. Look up each field in the wallet's
  preferred languages before using untagged values and wallet defaults. Use issuer
  display for the issuer name. Keep type constraints intact. TS12 follows §4.10.2.
- A dedicated nym_auth mdoc registers only as `zkp_req`. A qualifying item-layout
  mdoc of another type can expose both forms under one ID. Rejecting that proof
  form leaves its ordinary mdoc registration available.
- [Android discovery](../crates/siros-picker/src/lib.rs) uses a versioned index of
  available paths with optional localized labels, shared branding, opaque references
  and supported combinations of proof functions per installed circuit. Treat the
  shape itself as sensitive. Keep values, witnesses, private metadata and stored
  transactions out of the registry. Never infer availability from a translation.
  Recheck every selection against the current wallet. The browser SDK refuses
  a signed DNS verifier on a different web host. Only short, unambiguous exact
  disclosures can combine consent with the wallet's biometric prompt, which
  must identify the site, disclosure and any missing registration certificate.
  Keep full review for transactions, other warnings, alternatives, skipped
  displays, unlabelled rows and any additional disclosure.
- `Accepted::match_wallet` owns the full matching decision. It retains the review
  across host callbacks. Resolve picker references locally in slot order against
  the original request, origin and current account. An ambiguous or stale pick
  requires a fresh explicit choice or refusal. Only an unambiguous unattended
  match can reach the unattended authorization policy.

### 10.4 The engine and the core

[The engine registry](../crates/engine-oid4vp/src/registry.rs) lists the exact
deployment capabilities. The SDK, Wasm, headless holder and CLI use `Oid4vpFlow`.
A remote WMP session uses the server adapter and the same Rust logic for request
authentication, DCQL and delivery. A refusal never dispatches to another presenter.
For cross-origin WMP, allow the configured wallet origins on the HTTP and SSE binding.
Select WMP before opening a link when the verifier does not support browser CORS.
The browser SDK never forwards requests through a generic HTTP proxy.

**Local wallet.** Require the trust service and a fresh wallet snapshot before
fetching a one-use request. Apply the verifier decision before offering choices.
The host supplies consent, authentication and the release of held errors. Signal
missing required capabilities locally. Check proof policy even on hosts without
a prover. An unavailable required proof stops the flow before consent.

Keep the prepared selection through authentication. Read the wallet again before
requesting secrets or signing. A changed or missing selected registration, its
usability, wording or issuer trust requires a fresh offer on the same request.
A change in PaSO availability ends the flow locally. Stop on the first decline or
invalid signature. Verify each signature against the selected credential's holder
key. The [unattended holder](../crates/engine-adapter-headless/README.md) refuses
ambiguous selections and unattended retries. Recheck the approval after each
key or proof callback before requesting another effect or releasing the response.

**Local release.** Consent or decline releases its own result. Earlier errors
wait for a separate act. Show the destination and warn about unverified sites.
A return releases the error once. Dismissal or absence of that act sends nothing.
A framework-listed endpoint remains eligible for a plain error after a signature,
time or audience failure. Other readable but unauthenticated HTTPS destinations
require explicit return. U9 and U14 terminate locally (OpenID4VP §§15.4.1, 15.9.2,
RFC 9700 §4.11.2, [issue 336](https://github.com/sirosfoundation/siros-wallet-core/issues/336)).

**Remote orchestration.** Scope each operation to the session and parent flow
(WMP OpenID4x §§3.2–3.3, 7). The wallet reports satisfiability and supplies one
`select_credentials` decision with query IDs. It retains the credential selection
and owns disclosure, authentication, signing and proving. The `sign_presentation`
request carries verified context and, with the version 1 capability, the original
transaction entries. Expiry or cancellation invalidates outstanding prompts.

**Temporary SIROS extension.** Until [WMP #108](https://github.com/sirosfoundation/wmp/issues/108)
is resolved, the web wallet and the Rust server negotiate
`org.siros.wallet.presentation` with `{"versions":[1]}` alongside `oid4vp`.
Transactions still require `transaction_data` v1. Other peers keep the standard
exchange. Remove this extension when the profile supplies equivalent evidence.

The orchestrator fetches a referenced request once. Only the match prompt
carries `org.siros.wallet.presentation.request_object`, the original compact
signed JWT after any request decryption. For an inline request the extension
object is empty. A positive verifier decision precedes matching. Match
also carries the nonce, audience, response mode, applicable encryption key
and ordered transaction entries. The wallet verifies the original against
the link, derives its own prompts and checks the session and parent flow.
It reviews TS12 through PaSO and verifies native PaSO metadata locally.
The wallet compares the sign prompt against the approved request before
authentication. A missing permit, changed prompt, stale selection or lost
session ends the operation. Never retry a consumed link or a submitted answer.

For `direct_post`, the server sees the approved VP and checks its query keys
and cardinality. For `direct_post.jwt`, the wallet seals to the selected recipient.
The server checks framing and protected header, then relays the original ciphertext.
Reject plaintext in that mode. Return any redirect to the parent. Browser delivery
and `direct_post.cwt` are local operations.

Ordinary unmet or unauthenticated remote requests end locally. An explicit decline
produces `access_denied`. Mandatory errors for missing transaction capability,
invalid closed messages and unusable encryption are protocol outcomes, independent
of a user act (§§2.3, 3.2.3.1, 3.2.6, 3.3.3, 7.7). A separate remote act remains
open under O1.

**Trust.** [engine-trust-map](../crates/engine-trust-map/src/lib.rs) maps each
evaluation to the PDP, including the query, prefix, key material, registration
certificate and intended use where supplied. Resolve a DID separately. Treat
unreadable responses and unavailable services as denial. Tenant policy can only
tighten registration policy. `notify` records a finding, `enforce` denies it.
The findings distinguish absent registration, an evaluation missing from the
answer, unintended use and excessive requests.

Issuer trust belongs to issuance. Evaluate the signed metadata signer and each
applicable IACA or JWK set separately. The proxy must distinguish key material
from mdoc IACAs. A federation resolution supplies metadata for a named key.
The engine must verify the signature and obtain a decision on the actual signer.

**Integration guides.** [Native SDK](sdk-integration.md),
[Wasm callbacks](browser/reference/callbacks.md),
[headless policy](../crates/engine-adapter-headless/README.md) and
[WMP engine](engine-spec.md).

### 10.5 The zkp_req crates

`siros-zkp-req` owns the protocol. `siros-zkp-catalogues` owns capability
rulebooks and their format implementations. The native and configured catalogue
paths share circuit pins, mdoc statements, presentation encoding and proof
checks. Check time, issuer trust and public inputs before backend verification.
Keep concrete provers under [proving](../proving).

Derive verifier identity from authenticated facts. In the semantic form, a
validated registration certificate supplies the end relying party's semantics
identifier. Reject a presented certificate without a validated verdict. In its
absence use the validated access certificate's identifier. The engine's DNS
form uses the authenticated prefixed identifier.

### 10.6 siros-dcql

[DCQL](../crates/siros-openid4vp/src/request) belongs in `siros-openid4vp`.
The historical crates.io publication has a separate release history.

### 10.7 Toolchain, lints, CI, scripts and documents

[Cargo.toml](../Cargo.toml) sets the language floor, with higher per-crate
requirements where declared. [The toolchain file](../rust-toolchain.toml) pins
builds. Enforce panic checks, standalone builds and the feature matrix in CI.

### 10.8 The differential harness

The external frozen wallet-ref model covers DC API. Exercise URI flows with
independent fixtures. Classify discrepancies explicitly, including encryption
key choice (reading 25), unusable reader keys, agreement-only keys, format
placement and alternative display labels. Preserve original number tokens.

### 10.9 Migration gates

R1 records the wallet-rs import at `a307cca`. R2 and R5 require removal of
superseded crates and duplicate protocol logic. R3 preserves the ZKP vector
contract. R4 requires the workspace gates. Report unmodified external vectors
separately from equivalent tests using the current wallet contract. The
[wallet scenarios](../crates/engine-conformance/tests/presentation/mod.rs)
and [WMP peer tests](../crates/engine-adapter-server/tests/presentation.rs)
cover different boundaries.

## Appendix A. ZKP integration

A host advertising proof support must supply both seed and proof callbacks.
The format asks for a proof only after device signing. The host can answer on
a worker. Keep the request and response rules in the
[ZKP contract](zkp_req_core.md), [request](zkp_req_request.md) and
[response](zkp_req_response.md) guides.

## Appendix B. Departures

The former architecture's fixed enum of effects and response modes gave way
to typed continuations and registered modes. Historical mode support and
error handling are superseded by §§4.5–4.6 and 10.4 above.

## Appendix C. Sources

The reference profile is OpenID4VP 1.0 and OpenID4VC HAIP 1.0 with AuthZEN 1.0,
RFCs 6749, 9700, 9101, 7515–7519, 7638, 3986 and 5280. WE BUILD references
are CS-02, CS-07, CS-12 and CS-13 at `b63c25a`, and TS12 v1.0.1 at `ee91a294`.
The [original source inventory](https://github.com/sirosfoundation/siros-wallet-core/blob/27032567c3b4a6794cec641f84189bdca235076d/docs/wallet-core-design.md#appendix-c-sources)
records the scope and limits of the requirement trace. Its scratch harnesses
and measurements describe the design study, separate from this workspace's CI.
