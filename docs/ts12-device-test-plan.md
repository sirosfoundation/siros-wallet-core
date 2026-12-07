# The TS12 device test plan — the Pixel, the SDK, the SCA payment flow

**For the operator's hands.** The closing verification's device leg: the TS12 (SCA payments)
flow driven personally on the Pixel, from the released SDK line — per the standing
directives: **the SDKs are the test tool for TS12**; **only siros-verifier-core and
siros-issuer-core** as verifier/issuer; **no SUNET/vc anywhere in it**.

EC TS12 v1.0.1 is the spec. The wallet obligations: §3.2 (the metadata-driven type
validation), §3.6 (the KB-JWT claims: `jti`, `amr`, `response_mode`,
`transaction_data_hashes`, `transaction_data_hashes_alg`), §4.3 (the four standard
transaction-data types), and the fail-closed refusals.

---

## The stack under test

| Side | The system | Where it stands |
|---|---|---|
| **The wallet** | The Kotlin sample app on the Pixel, **v0.28.0** (wallet-core **v0.16.0** in-process — the LOCAL engine mode: W1-W3, G8, G9 all in the AAR) | the release in flight (this plan runs after it) |
| **The verifier** | **siros-verifier-core v0.3.0** + the TS12 config — the gdc `siros-verifier-ts12` app, live (machine v130) | ✅ deployed |
| **The issuer** | **siros-issuer-core v0.9.0** — the SCA attestation type in its catalog | ⚠️ **the D1 prerequisite** (below) |
| **The WSCD** | The remote wscd-manager on gdc — the SCA key's home (the **possession** factor); the ClientPin dialog is the **knowledge** factor | ✅ live |

**The engine mode matters**: the gdc *remote* engine (HTTP_SSE) is the Go wallet-backend —
a different repo with its own TS12 story; the TS12 wallet fixes live in the **Rust core**.
Run the test in **LOCAL engine mode** (Settings → the engine mode → LOCAL): the v0.28.0
AAR carries wallet-core v0.16.0 in-process — the full TS12 wallet on the device itself.

## Phase 0 — the prerequisites

- [ ] **D1 — the SCA attestation type in issuer-core's catalog** (the one open deployment
      item): the sirosid-dev PR that puts the SCA credential types on the gdc issuer
      (siros-issuer-core's hardened `build_catalog` — the #65/#66 rules; the type-metadata
      routes come with it). **Blocked on the deployment PR — draft on my side, the
      operator's review. Without it there is no SCA credential to hold, and the flow below
      stops at Phase 1.**
- [ ] The Pixel build installed: the sample app v0.28.0 (the AAR pin = 0.16.0 — check
      Settings → About: the wallet-core version reads 0.16.0).
- [ ] The device reaches gdc: the backend URL configured; the wallet signs in; the WSCD
      mapping resolves (Settings → the WSCD: the remote wscd-manager, the key tier
      reachable).
- [ ] **The setting on**: Settings → "Payment confirmation requests" — ON. (The sample
      ships it OFF by default; the TS12 requests are refused `DISABLED` without it.)
- [ ] The engine mode: **LOCAL**.
- [ ] The verifier arm: the `siros-verifier-ts12` landing page opens on the device
      (the preset: "TS12: PID family_name + SCA payment transaction data").

## Phase 1 — the receive: the SCA credential issuance (§2.2)

The three §2.2 credential types, one pass each (or the one D1 catalogues first):

- [ ] **1.1** The issuer's pre-authorized offer (the QR / the deep link from the
      issuer-core deployment's offer surface) — the wallet's offer intake opens.
- [ ] **1.2** The issuance completes: the credential request, the response, the
      **auxiliary-data seed delivery** (the G8 receipt check answers — a mismatched seed
      refuses at the seam; the card lands in the wallet).
- [ ] **1.3** The credential card: the SCA type displays (the display metadata), the
      claims (the IBAN / the user attributes / the card DPC data per type).
- [ ] **1.4** The key: the SCA credential's device key shows in the WSCD (the remote
      key — the possession factor's source).

**Pass**: the credential held, displayed, its key in the WSCD; a re-issued offer with a
different seed REFUSES at the receipt (the G8 seam) — worth one negative tap if the
issuer's operator surface makes one easy.

## Phase 2 — the payment authorization (the core TS12 flow: §3.6)

The heart of the test — the SCA payment, end to end, by hand:

- [ ] **2.1** Arm the verifier: the `siros-verifier-ts12` page, the TS12 preset, the QR
      (the authorization request carrying the §4.3.1 payment transaction-data entry).
- [ ] **2.2** Scan: the wallet parses the request; the **transaction displays** — the
      payment details (the payee, the amount, the currency) rendered from the entry's
      payload, the `(unverified request)` marking until the signature verifies.
- [ ] **2.3** Consent: the confirmation dialog; accept.
- [ ] **2.4** **The PIN prompt** — the knowledge factor: the ClientPin dialog fires
      (the WSCD's `request_pin`); enter the PIN. *This is the amr's knowledge leg —
      if no PIN dialog fires, the amr cannot claim two categories and the request must
      refuse `INSUFFICIENT_AUTHENTICATION_FACTORS` — a refusal here is the fail-closed
      behavior, a silent success is the bug.*
- [ ] **2.5** The presentation submits: the KB-JWT carries §3.6's claims — `jti`, `amr`
      (the two category:method pairs: knowledge + possession), `response_mode`,
      `transaction_data_hashes` (SHA-256 over the entry's raw bytes),
      `transaction_data_hashes_alg`.
- [ ] **2.6** **The verdict**: the verifier's result page — the released attributes, the
      payment authorized (the verifier's §3.6 checks pass: the hash match — the dynamic
      linking — the amr's two categories, the jti presence).

**Pass**: the full arc by hand, the PIN entered, the verdict page green.

## Phase 3 — the integrity and negative paths

- [ ] **3.1 The changed-on-the-way request**: a tampered/edited entry (if the verifier's
      operator surface allows arming one) — the wallet refuses
      `INCONSISTENT_WITH_ORCHESTRATOR` (the orchestrator's record vs the served entry).
- [ ] **3.2 The malformed entry**: `INVALID_ENTRY` / `UNSUPPORTED_TYPE` /
      `SCHEMA_VIOLATION` — the §4.3 type gate and the payload schemas refuse loudly.
- [ ] **3.3 The refusal path**: decline at the consent dialog — the wallet refuses
      `DECLINED`, the verifier's status shows the refused session, no credential data
      moved.
- [ ] **3.4 The disabled path** (one toggle check): "Payment confirmation requests" OFF
      → the next request refuses `DISABLED` — the setting is real.

## Phase 4 — the record (after the hands pass)

The ITP's interactive mode re-run — the TS12 suite with the device as the wallet,
the conformance stamp on the device line:

- [ ] The ITB session in interactive execution; the wallet steps completed **on the
      Pixel** (the same flows, the ITB's harness observing).
- [ ] The DC-API trio's question resolved with the ITB's operators (the browser API
      vs the device surface — the SDK-first directive's scoping item).

## Known notes for the run

- The sample's settings text ("This build supplies no authentication factors…") is
  **stale copy** from before the ClientPin wiring — the PIN infrastructure is present
  (`PendingPinEntry`, the `request_pin` bridge); Phase 2.4 is the live check of that
  claim. If the refusal fires instead, the copy was right and the wiring is the bug —
  either way the run answers it.
- The gdc remote (HTTP_SSE) engine is the **Go** backend — a different TS12 story and
  NOT this test's engine. LOCAL mode only for this plan.
- The headless holder's six green ITP results stand as engine-level proofs; this run is
  the **human-surface** record the directive asks for.
