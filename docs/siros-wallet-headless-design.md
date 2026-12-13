# siros-wallet-headless — Design Document (DRAFT v0.3 — for review)

Status: **draft for discussion.** Nothing here is settled until the open
questions (§11) are worked through. v0.2 incorporated the CS-15 acceptance
round (2026-11-25/26), wallet-core v0.5.0–v0.6.2, the verifier-core WMP
surface, and the wmp-mcp orchestrator line. **v0.3 (2026-12-03) tracks the
build**: the first milestone landed as `crates/engine-adapter-headless`
(wallet-core branch `feat/headless-holder`, merged to main via #175),
`did:mls` shipped (wallet-core v0.8.0), and the **business-wallet system
design** (`docs/business-wallet-design.md`, #171) became the umbrella this
document elaborates for the holder. The v0.3 deltas: §1, §4, §4.3, §5.1,
§6.2, §7.2, §11, §12. **This copy travels with the code** — it is the
in-repo design document the adapter's doc comments cite; the siros.org
workspace copy is retired. Modeled on the issuer-core and flow-core
design docs; §-numbers are this document's own. This is the wallet-side
counterpart the flow-core design already anticipates (its design doc §7 and
§14 Q10 name this repo, the WMP interface, and the PKCS#11 plugin); this
document turns that line into a specification.

---

## 1. Summary

`siros-wallet-headless` is the **headless holder**: a server-side wallet for
**credentials owned by organizations, not people** — the ebw-oid (an
organization-identifier credential for the European Business Wallet) and
similar non-PID-bound credentials. It exposes a **WMP interface** to
counterparties (issuers, verifiers, flow-core orchestrators, other wallets),
holds the organization's credentials in a sealed store, keeps the
organization's keys in an HSM through a **PKCS#11 WSCD plugin**, and makes
every decision a human wallet's user would make through **SPOCP rules**
instead — fail-closed, evidence-recorded.

It is a **fourth deployment of the siros-wallet-core engine seam**. The
SDK adapter gives the engine's environmental effects a phone with a screen;
the WASM adapter gives it a page; the server adapter gives it a remote WMP
client. The headless adapter gives it **policy and an HSM** — the engine
core (`engine-core`, `engine-ports`, `wmp-core`, the presentation crates)
runs unmodified; the adapter supplies the ports.

**As of v0.3 the adapter exists**: `crates/engine-adapter-headless` in the
wallet-core workspace, beside its three siblings — the "separate repo"
premise of v0.1 is retired; the adapter is a wallet-core crate, exactly as
the engine-adapter family pattern implies, and what remains repo-shaped is
deployment, policy artifacts and runbooks, not code. The business-wallet
design (its §2.2) names this document as the holder's elaboration; its §5
principles (P1–P12) bind this design too.

What it is **not**:

- **not a second wallet implementation** — it embeds `engine-core` as a
  library and reuses the engine adapters as precedent, not as forks;
- **not a flow engine** — orchestration belongs to siros-flow-core; this
  wallet executes flows, it does not compose them (§8);
- **not a trust decision point** — issuer/verifier trust is go-trust's via
  the `Pdp` port, exactly as in the engine's other deployments; SPOCP is
  **authorization** (may *this wallet* do *this*), never trust;
- **not R2PS** — R2PS is remote signing for *humans* (every private-key use
  is 2FA: OPAQUE or a per-signature WebAuthn SAD ceremony). The headless
  wallet's keys are used under machine authentication and **policy** is the
  authorization ceremony. The R2PS plugin remains the right answer for
  person-held keys; the PKCS#11 plugin is for organization-held keys;
- **not human-shaped anywhere** — no consent dialogs, no browser redirects,
  no passkey ceremonies, no proximity, no DC API (§10).

## 2. Background and motivation

### 2.1 The holder gap in the business wallet

flow-core is the orchestration side of the WE BUILD "business wallet" (issuer
+ verifier + orchestration). Its design **deliberately resolves the holder
role out**: "flow-core has no holder primitive and never answers an inbound
presentation itself" (flow-core design §7). The reviewed flow
`flows/payment-receipt.yaml` — a business instance presents PoA+SCA to obtain
a payment receipt — has no presenter on the business side today. The
headless wallet is that presenter, and every business flow that needs the
organization to *hold* credentials needs it the same way.

### 2.2 Why the human wallets don't fit

The Kotlin/Swift SDKs are the reference for the primitive *surface* a wallet
provides, but every decision point in that surface is human: the
`WalletEventListener` taxonomy is passkey login, consent dialogs, browser
OAuth, PINs. An organization's credential has no finger to press a button.
Two existing answers cover adjacent cases and not this one:

- **R2PS** (`siros-wscd-manager` plugin `r2ps`): remote HSM signing where the
  second factor is a *human* ceremony (OPAQUE PIN / WebAuthn per signature,
  SCAL2-style SAD binding). Designed for person-held keys.
- **go-wallet-backend's `PKCS11Signer`**: server-side signing for the
  *backend's* keys — not a wallet, no credential store, no consent model.

The headless wallet is the missing combination: server-side key custody
(PKCS#11), a real credential store and protocol engine (wallet-core), and
authorization by policy instead of presence.

### 2.3 Why WMP fits

WMP requires no human anywhere: consent answers (`select_credentials`,
`approval`) are messages a program can send; the evidence event
`processed_confirmed` is *defined* as automated; the organizational
primitive is **delegation** (`sender_delegate` + `mandate` /
`power_of_attorney` with scope), which a policy engine can verify; and Core
§7.5.5 names exactly this deployment (Model 1: self-hosted server, mTLS/x5c
auth, well-known discovery). Wallet-to-wallet is a first-class WMP use case,
which is where ebw-oid presentations to other business wallets go.

## 3. Architecture

```text
┌──────────────────────────────────────────────────────────────────┐
│                      siros-wallet-headless                       │
│                                                                  │
│  ┌────────────────────────────────────────────────────────────┐  │
│  │ engine-core (flow runtime: oid4vci, oid4vp)  [library]      │  │
│  │ wmp-core (WMP peer, session, transports)    [library]      │  │
│  └───────────────▲──────────────────────────▲─────────────────┘  │
│        ports (engine-ports traits)      WMP endpoint surface      │
│  ┌───────────────┴──────────┐   ┌───────────┴──────────────────┐  │
│  │ Host (the headless host)  │   │ WMP transports:              │  │
│  │  request_match ──────────┼───▶ HTTP+SSE, WebSocket          │  │
│  │  request_consent ────────┤   │ identity: x509:san:dns /      │  │
│  │  request_vp              │   │   ebcore:iso6523              │  │
│  │  request_sign            │   │ auth: mTLS / x5c             │  │
│  │  request_signing_key      │   └──────────────────────────────┘  │
│  │  request_dpop_proof       │                                     │
│  │  request_attestation      │   ┌──────────────────────────────┐  │
│  │  request_credential_      │   │ Pdp  ──▶ go-trust (AuthZen)  │  │
│  │    selection              │   │ KeyValue ──▶ vault-backed    │  │
│  │  request_tx_code          │   │            sealed store      │  │
│  │  open_authorization       │   │ HttpClient/Clock/Rng/       │  │
│  └───────┬──────────┬────────┘   │ Telemetry: server impls     │  │
│          │          │            └──────────────────────────────┘  │
│          │          │                                            │
│  ┌───────▼──────┐ ┌─▼──────────────────────┐  ┌────────────────┐  │
│  │ wscd-manager│ │ Policy engine: SPOCP   │  │ Evidence store │  │
│  │  pkcs11     │ │  (go-spocp, via AuthZen│  │ (audit record  │  │
│  │  plugin ──▶ │ │   sidecar; §5)         │  │  per decision) │  │
│  │  HSM (CKA)  │ │ fail-closed rulebook   │  │                │  │
│  └─────────────┘ └────────────────────────┘  └────────────────┘  │
└──────────────────────────────────────────────────────────────────┘
        │ WMP (outbound)                    │
        ▼                                   ▼
  issuers / verifiers /              go-trust PDP, go-spocp sidecar,
  flow-core (WMP orchestrator),      go-wallet-backend (WIA),
  other business wallets             HSM via PKCS#11 module
```

### 3.1 What is reused, from where

| Concern | Source | Notes |
|---|---|---|
| WMP peer, sessions, transports | `siros-wallet-core/crates/wmp-core` | The one shared crate both flow-core (P-bw4) and this repo build on (flow-core design §13); dated spec versions advertised honestly |
| MLS groups, X.509 credentials | `siros-wallet-core` `wmp-mls` (openmls 0.10) | Live since wallet-core v0.5.0, proven against Echo's ts-mls in interop; the signer-abstracting constructor is the one addition needed (§6.4, 11.11) |
| Session/invitation persistence | wallet-core `ValkeySessionStore`/`ValkeyInvitationStore` (`valkey` feature, `EngineServer::with_stores()`) | Shipped v0.6.0; the headless service rides them instead of building stores — the vault remains for credential/record state only |
| Flow runtime (OID4VCI grants, OID4VP §5/§8, DPoP, deferred, notification) | `engine-core` | Unmodified library use |
| Port traits | `engine-ports` | The entire environmental surface; see §4 |
| DCQL/matching/presentation planning, formats, wallet state | `siros-dcql`, `siros-presentation`, `siros-sdjwt`, `siros-mdoc`, `siros-oid4vp`, `siros-wallet-state`, … | The Rust implementation is the *only* one used here (see §4.3) |
| Key custody | `siros-wscd-manager` + new `pkcs11` plugin (§6) | Per-key → per-operation → global plugin resolution already supports it with zero changes |
| Authorization | `go-spocp` (§5) | Go service, consumed over the decision boundary; not ported |
| Trust | go-trust via the `Pdp` port | AuthZEN, fail-closed, as in every engine deployment |
| WIA (instance attestation) | go-wallet-backend `/wallet-provider/wia/*` | The headless wallet is still a wallet *instance* to the provider (§9.4) |
| Sealed record split / vault | issuer-service vault pattern (as flow-core uses) | Clear/sealed split; AAD binds sealed bytes to the record id |

### 3.2 The deployment shape

A business deployment runs: flow-core (orchestration, embedded issuer/verifier)
+ **siros-wallet-headless** (the org's holder) + go-trust + go-spocp sidecar
+ go-wallet-backend (provider surface) + an HSM. The headless wallet is
single-organization per process in v1 (open question 11.7); a multi-tenant
variant is a later decision, not a refactor.

The public WMP listener and the administrative listener are separate routers.
The admin listener defaults to `127.0.0.1:8781` and holder startup requires a
base64url `HOLDER_ADMIN_AUTH_KEY` of at least 32 bytes. Every admin operation
requires an HS256 bearer token with the configured `HOLDER_ADMIN_AUDIENCE`, an
expiry no more than five minutes ahead, and the appropriate `read`, `write`,
`sign`, `join`, or `present` scope. Relay joins accept only HTTPS public
addresses in the configured relay origin; another origin is refused before a
request or relay bearer can be sent.

## 4. The consent seam: the Host port, policy-driven

The engine core already routes **every** decision and every key operation
through `engine_ports::Host`. The headless wallet *is*, in the most literal
sense, one `Host` implementation. The mapping of the human SDK's decision
points (the Kotlin `WalletEventListener` is the complete inventory) to the
headless drivers:

| Engine ask (`Host`) | Human wallet (SDK event) | Headless driver |
|---|---|---|
| `request_consent` (yes/no; SDK default **declines**) | `onConsentRequested` | **The SPOCP permit check** — same fail-closed semantics: no rule match = `HostError::Declined` |
| `request_match` (match + select against DCQL) | `onCredentialSelectionRequired` | Rust matcher over the sealed wallet state; selection constrained by the `disclose` rule-head; **deterministic tie-breaking** (§4.3) |
| `request_credential_selection` (offer names >1 config) | (issuance-side picker) | SPOCP `issue-receive` rule-head; exactly-one-config offers auto-select (engine rule) |
| `request_vp` (construct + sign the VP token) | facade's blind-presentation machinery | Presentation crates + wscd-manager sign; formats live in the host, keys never reach the engine (port contract unchanged) |
| `request_sign` / `request_signing_key` | keystore module | wscd-manager → pkcs11 plugin; `SigningKeyParams::fresh` maps to on-token key generation (OID4VCI batch rule) |
| `request_dpop_proof` | keystore (client-held DPoP) | HSM key DPoP proofs — the *preferred* mode; engine-ephemeral fallback disabled by config |
| `request_attestation` (WIA + PoP) | `retryInstanceKeyAttestation` | Instance key in HSM; WIA fetched from the provider with a machine session (§9.4) |
| `request_tx_code` | `onTxCodeRequired` | Config/secret source; flows without one are refused at load, not at runtime |
| `open_authorization` (browser step) | `onAuthorizationRequired` | **Always refuses** — the authorization-code-with-user-agent grant is not supported (§4.4) |
| `progress` | UI spinners / `onFlowComplete` | Telemetry + the evidence record |

### 4.1 Consent is authorization, and authorization is SPOCP's

Two questions, two engines, both fail-closed, never substituting for each
other (the flow-core discipline "binding is math, trust is go-trust's",
extended one step):

- **Trust** ("is this verifier accredited, is this issuer admitted?") — the
  `Pdp` port → go-trust. Unchanged from every engine deployment.
- **Authorization** ("may this wallet disclose that, to this peer, for this
  purpose?") — `request_consent`/`request_match` → SPOCP rulebook (§5).

An unconfigured or unreachable policy engine denies everything: the
`onConsentRequested` default-decline discipline, promoted to a deployment
invariant. **The headless wallet is never fail-open** (unlike vc's
attestation policy, which allows all when unconfigured — an in-family
precedent explicitly *not* followed here). The landed adapter honours
this: an empty `HOLDER_PDP_URL` refuses every disclosure, and a transport
error or non-200 is a refusal, never a silent yes.

**A third answer exists (v0.3, business-wallet P4): the ask.** Policy
answers what policy can; some decisions belong to a *person with
authority*, and for those the wallet **asks** — a human-in-the-loop ask
whose primitive lives with the orchestration layer and whose wire shape is
a WMP method (`wmp.user_signature` the candidate: the ask, the answer and
the attribution all riding the same evidence-recording wire a machine step
would). Neither policy nor the ask silently substitutes for the other.
This re-answers 11.9 (a renewal attribute-diff may notify, suspend, **or
ask**), and it shapes the refusal contract: refusals carry named,
machine-readable causes (the `-31xxx` family, the `presenter-refusal`
event classes, wallet-core v0.7.8) so the operator's console can say
*why* and a flow can branch on it.

### 4.2 Every automated decision is evidence

A human consent is its own evidence. A policy consent must *manufacture*
evidence or it is worthless to the auditor, the counterparty, and the
sub-group. Every permit/deny through the Host is recorded:

- flow id, WMP session/peer identity (x5c/ebcore + trust framework),
- the ask (kind, purpose, requested claims, transaction data hashes),
- the decision, the **matched rule and the rule-set digest** at decision time
  (rules hot-reload; the digest is read with the decision, not after),
- key operations: kid, algorithm — never key material.

Records follow the flow-core discipline: clear/sealed split at rest, sealed
bytes bound to the record id, no PII in logs/errors (refusals name codes and
paths, never values), no standing subject index.

### 4.3 Selection resolution is core code, not headless code

The `credential_sets` machinery — exclusive choice groups, satisfiable-option
rechecking, union-not-exclusion — lives today in the Kotlin `PresentationRequest`
(with a Swift twin), where review caught two real selection bugs. The
headless wallet must **not** become a third copy: the resolved alternatives
must cross the `MatchParams`/`request_match` boundary from the Rust
presentation core. If the engine's ask does not yet carry them, that is a
**siros-wallet-core change** (move the resolution into `siros-presentation`),
prerequisite to this repo's Host implementation. Determinism is then a
property of the rulebook: a rule-head either names the credential to select
or the selection is refused as ambiguous — a headless wallet never "picks the
first" silently.

**v0.3 status — the principle is now load-bearing, not theoretical.** The
landed adapter's `request_match` is an explicit placeholder: a format +
`vct_values` filter over the sealed store, a first-match pick, and an empty
`disclosed_claims` ("the vp step reads the query itself" — workable only
for the round's single-credential store, and 11.10 is the named follow-up
in the code's own comment). This is exactly the third-copy risk §4.3
exists to prevent, acknowledged as scaffolding: the full DCQL matcher and
the `credential_sets` resolution must move into `siros-presentation` and
cross the ask boundary before the adapter carries more than one
credential. The refusal-on-ambiguity rule stays: when the matcher lands,
ambiguity asks or refuses per policy — it never picks silently.

### 4.4 The grant surface is pinned, and refusal is a config-load error

The headless wallet supports exactly the machine-suitable OID4VCI surface,
all already implemented in engine-core:

- pre-authorized code grant (tx_code from the secret source),
- token exchange with DPoP (client-held or engine-held keys — here: HSM-held),
- OAuth-Client-Attestation (WIA + PoP challenge retry),
- deferred, notification, renewal with DPoP-key relay.

The authorization-code-with-user-agent grant requires a browser and a human
at the AS; a flow or config demanding it is a **load refusal with a stable
code**, not a runtime surprise. Same for `scope`-driven presentation where
policy requires DCQL transparency.

## 5. The policy engine

### 5.1 Deployment shape

go-spocp is a Go library; this wallet is Rust. Three options were considered
(11.3): **recommended** is the **go-spocp AuthZen sidecar** — go-spocp's HTTP
server exposes `POST /access/v1/evaluation`, the same decision-interface the
family already standardized on (go-trust's PDP, flow-core's `AuthZenPdp`).
One implementation of the semantics; the existing `.rules` corpus stays
shared; hot reload comes free. The headless repo ships a thin Rust client
with the fail-closed discipline: transport error = deny, malformed answer =
deny, decision false = deny. A local-caching PDP variant is out of scope for
v1: authorization answers are cached **never**, trust answers may be (the
engine already has a trust-decision cache concept).

**v0.3 — the wire contract must be pinned, not implied.** The landed
adapter's `ConsentPolicy` posts to `{pdp}/v1/evaluate` and reads
`decision.decision == "allow"` — the go-trust/wallet-backend proxy shape —
while go-spocp's HTTP server serves AuthZEN at `/access/v1/evaluation`
answering `{"decision": true}`. Both are fail-closed, but they are two
wires. The business-wallet design (P4) states the right frame: **the PDP
port is the seam, AuthZEN the wire, the rules engine an implementation
choice** — so the holder's consent client should speak one documented
AuthZEN contract that both go-trust-class and spocp-class evaluators can
serve (an evaluator-side adapter, or one client with the shape in config).
Until 11.13 is decided, the `/v1/evaluate` shape is an implementation
detail of the gdc deployment, not the contract.

### 5.2 The rulebook

SPOCP is permit-only with no deny rules, no obligations, no boundary
conditions: a query passes iff some rule is more permissive. Structure
accordingly — **one rule-head per decision dimension**, never subtraction:

```spocp
# sketch — field order is fixed and validated, gwb AS precedent
(disclose
  (verifier (type x509_san_dns) (id payments.example.org))
  (credential (doctype eu.europa.ec.sca))
  (claims (* set legal_name company_id))
  (purpose (* set payment_authorization)))

(issue-receive
  (issuer (id ebw-registry.example.eu))
  (credential (doctype eu.europa.ec.ebw-oid)))

(sign
  (purpose (* set wia_pop dpop))
  (key (* set instance-key)))
```

The headless repo owns a **query builder** that turns engine asks into
S-expressions with a fixed, validated field order (sorted keys, the
`BuildTokenQuery` discipline). Everything SPOCP cannot express is the
builder's job, evaluated before the query is built:

- **Delegation evidence**: a WMP `sender_delegate`'s `mandate`/`power_of_
  attorney` (scope, validity) is *verified and unpacked by the builder* —
  SPOCP sees ordinary fields (`(valid-until (* range date ...)))`), never a
  trust judgment. No delegation evidence where the rule requires it → deny.
- **Time bounds** (zero-padded numerics, RFC 3339 dates — go-spocp's
  `RangeNumeric` compares lexicographically).
- **Rulebook hygiene** at load: `persist.FormatAdvanced` only (the canonical
  loader breaks wildcards); RWMutex around the shared engine; per-head
  engines so one dimension's reload never widens another.

### 5.3 Rule-set identity

The normalized rulebook has a content digest (the flow-core definition
discipline); deployments pin the digest they reviewed, and the evidence
record carries it per decision (§4.2). A rule file that fails validation is
a load refusal — a policy typo cannot silently widen the permitted set.

### 5.4 Group membership — aligned with the verifier's WMP surface

siros-verifier-core's WMP surface design (`docs/WMP-SURFACE.md`) settled the
family pattern for a machine participant's WMP decisions while this document
was v0.1. The headless wallet adopts it unchanged rather than inventing a
second shape:

- **Two engines, two questions**: go-trust is *not* consulted for WMP
  decisions; join/present/relay decisions are authorization decisions at the
  deployment's go-spocp PDP over AuthZEN — fail-closed, external,
  replaceable. (This resolves 11.3: the spocp AuthZen sidecar is the
  deployed reality, e.g. the `sirosid-gdc-spocp` endpoint the verifier's
  config names.)
- **The subject is the resource owner**: every query is "may **this wallet**
  do X, given context C" — the same one-surface framing as the verifier's.
- **Rule-heads grow**: beside `disclose`, `issue-receive`, `sign`, the
  rulebook carries `join` (subject: this wallet's identifier; resource: the
  group name; context: orchestrator, provider, purpose — the same query
  shape the verifier's invite gate uses) and `consign` (may this wallet
  consign what to which group — the relay-leg analogue).
- **Config-defined groups, orchestrator-assembled**: the `[[wmp.groups]]`
  config names *candidate* groups; the PDP decides each membership; an
  orchestrating component (the wmp-mcp relay's class, a flow-core
  deployment) performs the MLS create/assembly. The headless wallet is a
  *member*, never a group creator. Permanent membership lives in the rules,
  not config rosters.
- **The enumeration drift flag applies verbatim**: when the rules name a
  group the config never lists, the wallet never asks — the divergence is
  silent. Same watch item as the verifier's; the candidate mechanisms stay
  a family decision.
- **Consignment participation**: evidence chains, unique message ids, the
  §5.4 content signature (raw P-1363), the mailbox fetch/**receive leg**
  (the leg integrations forget), and the MLS encrypt-at-current-epoch are
  owned by the embedded `wmp-core`/`wmp-mls` — the headless repo never
  re-implements the wmp-flows generic side.

## 6. Key custody: the PKCS#11 WSCD plugin

### 6.1 Why a new plugin, and why it is easy where it counts

The `WscdPlugin` trait is backend-agnostic; plugin resolution
(per-key binding → per-operation default → global default) needs **zero
manager changes**; `AuthMethod::None` exists (softkey precedent); lifecycle
methods default to `Unsupported`; the single-Mutex async-bridge pattern is
established by the r2ps plugin. The minimal required surface is ~10 methods
with `cryptoki` behind a `plugin-pkcs11` feature.

### 6.2 The design

- **Machine authentication**: the token PIN comes from the deployment's
  secret source (KMS/file/env, the gwb `PKCS11SigningConfig` /
  `pkcs11pool.Config` precedent), **never** from `AuthCallback` (whose two
  methods are PIN and WebAuthn — human-shaped). `AuthMethod::None`;
  lifecycle stays `Unsupported` in v1 — rotation is an HSM-officer runbook,
  not a protocol message (the r2ps `rotate = re-register` lesson).
- **Session management**: the plugin owns `C_Initialize`/`C_OpenSession`/
  `C_Login` and a session pool with auto-recovery — port the semantics of
  `go-cryptoutil/pkcs11pool`, which the family already hardened; the trait
  gives no teardown hook, so the pool is internal, `RwLock`-guarded.
- **Keys**: generated on-token (`generate_key`), kid ↔ CKA_LABEL/CKA_ID
  convention fixed in config; ES256 first (matches `Algorithm::ES256` and
  the r2ps hardcoding precedent); P-384/RSA only if the Algorithm enum is
  extended deliberately.
- **Config**: `Pkcs11Config { module, slot/token-label, pin_secret_ref,
  pool_size, key_label_prefix }` landing in the already-existing but
  unconsumed `WscdConfig.plugins` JSON slot.

**v0.3 status — the custody seam landed, softkey-first.** The adapter's
`wscd.rs` wraps `siros-wscd-manager` (a git dependency, `branch = "main"`,
features `["plugin-softkey-pure"]` — 11.6 answered in practice) behind a
small `Wscd` type: `generate_key`/`sign`/`public_jwk`, a `NoneAuth` whose
PIN and WebAuthn callbacks *refuse* (exactly this design's "AuthCallback
is never invoked"), and the softkey plugin as "the dev/staging posture …
the PKCS#11/HSM plugin is the production follow-up, the same trait away."
Two wiring lessons worth keeping: `plugin-softkey-pure` exists because the
full softkey feature pulls josekit, whose `preserve_order` feature
unification flipped every JSON object's iteration order workspace-wide —
and the wscd dependency's feature unification pushed a transitive error
enum past the `result_large_err` heuristic (a documented workspace lint
allow). **The pkcs11 plugin work (P-h1) is unchanged and not started.**
Note also the seal: `JweSeal` derives from a *softkey-held* sealing key
(`holder-seal`) — in production, whether the record seal moves into the
HSM or deliberately stays software-key-but-wscd-held is a small open
decision (the credential *binding* keys are the custody-critical ones).

### 6.3 The two honest gaps

1. **Key attestation**: PKCS#11 has no standardized key attestation (unlike
   FIDO2/r2ps, whose `attestation_chain` today answers `None` anyway). If
   the ebw-oid issuer requires proof that the key lives in a certified HSM,
   the story is the HSM's *vendor* attestation (cert chain exposed through
   `attestation_chain`) plus out-of-band CA certification of the token — this
   must be settled with the issuer's requirements **before** HSM selection
   (11.8).
2. **Key agreement**: the `WscdPlugin` trait has no ECDH/agree operation
   (r2ps has `agree_ecdh` at the protocol level only). If the credential
   response decryption key must be HSM-held, the trait needs a key-agreement
   method — a siros-wscd-manager change, gated on 11.4 (who decrypts the
   issuance response in the current engine-core flow).

`SecurityProperties` for org keys: `KeyStorageType::Hardware`; the
`user_authentication` field is documented as ISO 18045 *user* authentication
— for a no-user key the headless wallet reports no user authentication and
lets policy + evidence carry the authorization story (11.8 records the
LoA-claim decision).

### 6.4 The key-usage matrix — one org credential, five roles

The acceptance round consolidated what the wmp-flows pattern calls "one
credential, five roles": a single organisation certificate chain (leaf +
key + intermediates) serves every layer, and four of the five roles are
signing operations the pkcs11 plugin already covers:

| Role | Layer | HSM-backed? |
|---|---|---|
| mTLS client certificate | the TLS stack | TLS termination concern (proxy/engine); not a wscd op |
| DPoP per-request proof (§4.4.8, `typ: wmp-proof+jwt`, `x5c`/`kid`) | session auth | ✅ `sign` (ECDSA) |
| §5.4 content signature (`x5c`, raw P-1363) | consignments | ✅ `sign` |
| §5.6 `x509_chain` identity assertion (the EBWOID VP, KB proof) | identity | ✅ `sign` (the credential's bound key) |
| MLS leaf credential (RFC 9420 §5.3.1 key binding) | group membership | ⛔ **the new gap — see below** |

**The MLS-signer custody gap.** wallet-core v0.5.0's signer-accepting
constructor (`for_identity_with_certificate_and_key`) **reads the leaf's
PKCS#8 key** and derives the signer type from the key's OID — and the
verifier's WMP surface config requires exactly that
(`identity_key_path = ".../verifier_ec_private.pem" — the MLS signer`).
That is a file-based software key as the group-identity signer: acceptable
for a verifier's own leaf, **not acceptable for the organisation's identity
key** in the headless wallet. `wmp-mls` needs a **signer-abstracting
constructor** (the `kryptering::Signer`/wscd-backed path, the
ReaderAuth-precedent shape) before the headless wallet joins groups — the
third wallet-core custody item beside 11.4 (ECDH) and the standard ops. The
*encryption* keys (KeyPackage init keys, per-group epoch secrets) stay
process-held: they are protocol-ephemeral and carry no organisation
identity — the custody split is identity-key-in-HSM, encryption-keys-in-process
(11.11).

## 7. The WMP interface

### 7.1 Peer identity and transports

- Identity: `x509:san:dns:` (Core §7.5.5 Model 1) and/or
  `ebcore:iso6523:...` where eDelivery addressing is deployed; discovery via
  `/.well-known/wmp-configuration`.
- Transports: HTTP+SSE and WebSocket (both already mirrored in `wmp-core`),
  behind the same health-probe/token-validation scaffolding pattern as
  `engine-adapter-server`.
- Session auth: mTLS and/or `x5c` — both sides are servers; no browser, no
  QR, no deep links.
- Inbound: accepts `wmp.flow.start` (oid4vci/oid4vp) from accredited
  counterparties; completes presentations by POSTing `direct_post.jwt` to
  the verifier's `response_uri` (unchanged response path — flow-core's
  `/flow-response/{handle}` is one such).
- Outbound: initiates issuance from offers (the issuer catalog pattern the
  SDKs have, minus the UI), presents credentials to other wallets
  wallet-to-wallet.

### 7.2 The ebw-oid carrier — proven by the CS-15 acceptance round

The ebw-oid presentation path is no longer an open design question: the
CS-15 acceptance round (Cleverbase Echo, 2026-11-25/26) proved the carrier
end-to-end. A `verifiable_presentation` **identity assertion** (Core §5.6)
rides the MLS-encrypted consignment carrying an OID4VP-produced `vp_token`
whose KB proof binds `(aud, nonce) = (the consignment session id, the
session challenge)`. The verifier-side pass-throughs that make the binding
real landed in siros-verifier-core (`RequestConfig::caller_nonce` /
`caller_client_id` — the KB's `aud` reads the consignment session, the
signature still verifying under the verifier's own leaf).

Two wire-level requirements the round proved, which the headless wallet
inherits as hard rules:

- **The group-parameterized presentation (v0.3: `did:mls`).** The audience
  is the group: the authorization request carries
  `client_id = did:mls:<group_id>` (the RFC 9420 GroupId, base64url,
  untransformed — a *naming* method: no DID document, no resolution, no
  key material from the identifier; the verifier's authenticity is the
  request object's x5c signature and the trust evaluation over the verified
  chain), the KB binds `aud = did:mls:<group_id>`, and **the session
  correlation rides the nonce** (the session challenge via the
  pass-throughs). The wallet half is implemented — wallet-core v0.8.0
  (#169): the `DecentralizedIdentifier` trust arm routes `did:mls:` to
  best-effort key material and the resolve port never runs for the method
  — and the verifier half needs no change (`caller_client_id`, the
  tunnelbana `_siros_client_id` form pass-through). The 2026-11-26
  session-id-as-client_id shape remains the fallback the first round
  proved; `did:mls` is the settled model (spec `wmp-mls` §9, PRs
  #49/#60 in review).
- **The Interface-4 correspondence check** (CS-15 §14): the recipient
  verifies the organisation identifier disclosed in the EBWOID
  *corresponds to* the `wmp.sender` — and the forms differ
  (`SEBOLAG.5595421925`, the DS001 Article-9 form, vs
  `ebcore:iso6523:0007:5595421925`). The headless wallet normalizes
  registry identifier forms (Article-9 → ISO 6523) as a **named,
  cited normalization in the query builder** (§5.2) — a value-shape
  mapping in the bind-primitive discipline, never an ad-hoc comparison.

Two presentation paths, sequenced:

- **Path A — the verifier-proxy shape** (deployed and accepted): the
  presentation runs as plain OID4VP over HTTPS against a JAR request the
  counterpart parameterized (the pass-throughs above), then the raw
  `vp_token` rides the consignment. Works against today's ecosystem
  (Echo, the CS-15 gate). The HTTP verifier becomes the fallback, not the
  primary, as Path B lands.
- **Path B — MLS-native** (the target, per the wmp-mcp acceptance
  postmortem's architecture bridge and the verifier-core WMP surface
  design): `wmp.flow.start` (`oid4vp`) arrives on the group session; the
  group IS the session, the MLS credential IS the verifier identity, the
  session challenge IS the nonce — no HTTP request-object fetch. The
  verifier side of this (the `verifier.present` responder profile) is
  siros-verifier-core's own increment; the headless wallet implements the
  holder side of the same flow shape.

MLS is **live in the Rust stack** since wallet-core v0.5.0 (`wmp-mls`,
openmls 0.10, X.509 credentials with RFC 9420 §5.3.1 key binding, both
ciphersuites, proven against Echo's `ts-mls` in interop) — the headless
wallet builds on `wmp-core` + `wmp-mls`, not on go-wmp. The
`wmp-ebwoid-binding.md` file the v0.1 profile cites was never committed;
it is now a **write-down of the proven practice**, not a design
dependency (11.1). Delegation (`sender_delegate` + mandate with scope) is
verified per §5.2 wherever a counterparty acts for another participant.

The Nov-27 spec batch (merged to the wmp repo's main) sharpens the
consignment mechanics this section rides on: the **SCC profile merged**
(#58); `consignment_mode` and `recipient_assurance_level` are **plaintext
envelope fields** (#47 — "a mode the only acting party cannot read is a
mode that does nothing"); the §5.4 content signature is the **compact
detached JWS**; relays route encrypted messages **by the group_id in the
MLS framing**; `wmp.message.fetch` items are complete JSON-RPC messages; a
sender whose Welcome is lost starts a new group; `-31022 Group not
found` joins the error family. The holder's wire-level rules inherit these
verbatim.

## 8. Composition with siros-flow-core

The seam is small because flow-core designed for it:

- flow-core P-bw4 adds the WMP **carrier** that wraps its existing artifacts:
  `arm_presentation`'s JAR + `response_uri` ride `wmp.flow.start`/`oid4vp`;
  `IssuerClient::create_session`'s `offer_uri` rides
  `wmp.flow.start`/`oid4vci`. The headless wallet is the instance those
  flows target; **no flow-core primitive or schema change is needed for the
  headless wallet to consume them** (the `carrier:` field on wallet-facing
  steps is flow-core's own P-bw4 work).
- Correlation: WMP `flow_id` + the OID4VP challenge handle;
  `wmp.flow.progress` back to the orchestrator when the target is the
  headless instance.
- **Boundary rule** (flow-core design §7, boundary 1): when co-deployed,
  flow-core-as-orchestrator must not learn the wallet's credential choice or
  claims, while flow-core-as-verifier legitimately receives presentations.
  The headless wallet makes this concrete: its presentations arrive at
  `response_uri` like any wallet's — one process hosting both roles keeps
  the internal type boundary flow-core already mandates.
- **First exercising flow**: `flows/payment-receipt.yaml` — the headless
  wallet is its presenter (PoA+SCA over WMP). End-to-end test target for
  P-h6.
- Division of labor stays exact: if a deployment finds itself wanting
  *sequences* of wallet actions with business logic between them, that is a
  flow-core flow definition, not headless code. One flow language, one
  policy language, one presentation core in the family.

## 9. Security properties

1. **Fail-closed everywhere**: unconfigured policy = deny; unreachable PDP =
   trust refusal; unknown flow/ask shapes = stable-code refusal; no
   best-effort interpretation. (ConsentCheckMode `enforce` is the
   recommended deployment default for the DCQL consent check.)
2. **Keys never leave the HSM**; the engine never sees a private key (the
   port contract); zeroized secrets; PIN only ever in the secret source's
   custody.
3. **Subject data sealed at rest** (flow-core discipline): clear/sealed
   record split, vault-held keys, AAD = record id, plaintext context in
   memory only for the step, never logged.
4. **Instance lifecycle carries over**: suspended/revoked/deactivated
   instances are still meaningful for an org wallet; a lifecycle block halts
   flows and surfaces to ops (the human SDK's `onWalletLifecycleBlocked`,
   routed to an alert, not a dialog). WIA/PoP use the HSM instance key.
5. **The evidence record is the product** (§4.2): rule digest, matched rule,
   message hashes, peer identity, key operations — the auditor's view.
6. **Operational surface**: health/ready probes, metrics, an audit read-out
   API, and a manual **suspend** control — the ops replacement for the
   sample app's UI.

## 10. Non-goals (explicit, so they are not "added back")

- Proximity (ISO 18013-5 over BLE/NFC), the DC API / credential-manager
  surfaces, passkey/PRF account models, browser redirects of any kind.
- Human authentication factors of any kind (no OPAQUE, no WebAuthn, no
  PIN prompts — `AuthCallback` is never invoked).
- A flow language, a second DCQL matcher, a second WMP stack, or a
  Rust SPOCP port (§5.1).
- Multi-tenancy in v1 (11.7).
- Group *creation* — the headless wallet joins groups an orchestrator
  assembles (§5.4); it never creates them.

## 11. Open questions (blockers marked ⛔)

1. ~~⛔ **EBWOID binding spec**~~ **Resolved by practice (v0.2)**: the
   CS-15 acceptance round proved the carrier — §5.6 `identity_assertions`
   with an OID4VP-produced `vp_token` KB-bound to
   `(aud, nonce) = (consignment session id, session challenge)`. The
   `wmp-ebwoid-binding.md` file remains unwritten; it is now a write-down
   of proven practice, not a design dependency. *(owner: wmp repo)*
2. **Profile target** — **largely resolved (v0.2)**: the live ecosystem
   direction is the QERDS consignment pattern (evidence + messaging +
   **MLS mandated**) against Echo-class counterparties, which the Rust
   stack now serves (`wmp-mls` live, wallet-core v0.5.0+). ebcore/ISO 6523
   addressing is the proven form (the Interface-4 check compares against
   it). **v0.3 correction**: the dated versions `2025-06-18` /
   `2026-07-28` named in v0.2 are the **MCP gateway's protocol**
   versions, not WMP's — the WMP wire version stays `0.1`
   (MAJOR.MINOR, negotiated per session); the SCC profile merged to the
   wmp repo's main (#58) is the profile record. *(owner: product / EBW
   sub-group)*
3. ~~**Policy transport**~~ **Resolved (v0.2)**: the spocp AuthZen sidecar
   is the deployed family pattern (the verifier's WMP surface names its
   endpoint and reuses the `HttpPdp` client shape; `sirosid-gdc-spocp`
   runs). The headless wallet uses the same client and the same
   rule-head conventions. *(owner: this repo — done as a decision)*
4. ⛔ **Response decryption custody**: who decrypts the encrypted credential
   response in engine-core today, and must that key be HSM-held (trait ECDH
   addition, §6.3)? *(owner: siros-wallet-core; verify in engine-core/oid4vci)*
5. **Machine session to go-wallet-backend** for WIA challenge/generate:
   does the backend support non-passkey clients (mTLS/service accounts)?
   If not, that is a backend work item to schedule, not to work around.
6. ~~**Crate dependency strategy**~~ **Answered in practice (v0.3)**: the
   adapter lives in the wallet-core workspace; `siros-wscd-manager` rides
   as a git dependency (`branch = "main"`, features
   `["plugin-softkey-pure"]`). Residuals: the wallet-core AGENTS.md's
   "engine crates are stubs" note is stale and worth a refresh PR, and a
   wscd-manager release tag pin (over a branch pin) before production.
   *(owner: siros-wallet-core)*
7. **Multi-tenancy**: one org per process in v1 — confirm.
8. **ebw-oid issuer requirements** for key binding/attestation (§6.3) —
   constrains HSM selection; also the LoA/WSCD claim story for a no-user
   key. *(owner: product + issuer)*
9. **Renewal attribute-diff policy**: notify-only vs suspend-pending-
   re-authorization vs **the ask** (§4.1 v0.3 — the attribute-diff is the
   canonical case for a human-with-authority decision; the ISSU_59 human
   notification made organizational). *(owner: policy/rulebook design)*
10. **Selection-resolution ownership** — **live (v0.3)**: the landed
    adapter carries a simplified first-match matcher as scaffolding
    (§4.3); the full DCQL matcher and `credential_sets` resolution must
    land in `siros-presentation` and cross the ask boundary before the
    store holds more than one credential per type. *The* remaining
    wallet-core blocker for the Host implementation. *(owner:
    siros-wallet-core)*
11. ⛔ **MLS-signer custody (v0.2, unchanged)**: `wmp-mls`'s signer-accepting
    constructor reads a PKCS#8 file (§6.4); the adapter needs a
    signer-abstracting path backed by wscd before it joins groups with the
    org identity key. Sibling of 11.4. *(owner: siros-wallet-core)*
12. **Path A/B sequencing (v0.2, updated)**: Path A (verifier-proxy) is the
    new-shape round's shape — with `did:mls` now the audience model
    (wallet half shipped, v0.8.0). Path B (MLS-native flow on the group
    session) lands with the verifier's responder increment (its stated
    next milestone). *(owner: this repo + siros-verifier-core)*
13. **The consent wire contract (new, v0.3)**: one documented AuthZEN
    contract for the consent/authorization asks that both go-trust-class
    and spocp-class evaluators serve (§5.1) — or an explicit decision that
    `/v1/evaluate` is the holder's wire and spocp adapts. *(owner: this
    repo + go-trust/go-spocp)*
14. **The ask method (new, v0.3)**: `wmp.user_signature` — the P4
    human-in-the-loop ask as a WMP method proposal on the wmp repo (the
    bw §6 backlog names it); the holder's refusal surfaces (the
    presenter-refusal classes) should align with its answer shapes.
    *(owner: wmp repo + orchestration)*

## 12. Implementation plan

**v0.3 build status.** The first milestone **landed**: wallet-core branch
`feat/headless-holder` carries `crates/engine-adapter-headless` — the
engine-core embed, the JWE-sealed store, softkey custody via
`siros-wscd-manager`, the fail-closed consent policy, the
`EngineServer::with_stores_and_host` wiring, and the admin/presenter API
(`/join`, `/store/credentials`, `/present`, `/keys/generate` — "the
acceptance round's drive surface"). Against this plan: **P-h4's skeleton
is done** (in-repo, unmerged); **P-h3's client is done, its contract is
not** (11.13); **P-h1 is not started**; **P-h2's 11.10 is live and
named** in the landed code's own comments. The wmp-mcp handover's blocker
ledger agrees: (a) *the holder is a build, not a wiring* — this branch is
that build, awaiting review/merge and the operator's word; (b) the #188
EUID fix landed; (c) the engine pin (wallet-core v0.8.0) is verified.
**P-h5's acceptance run is now the "new-shape round"** — no Pixel, no
ADB, no QR-form mint, no log-scrape vp_token lift: the holder joins the
round group by invite, the agent line orchestrates (it mints, the holder
presents, the agent assembles the consignment with `sendQerds` + the
vp_token as the identity assertion), and the chain of evidence closes at
Echo's gate.

Work is split by repo so each lands reviewable and green. Phases P-h1…P-h4
can partly parallel; P-h5/P-h6 depend on the ⛔ items.

### P-h1 — wscd-manager: the pkcs11 plugin (`siros-wscd-manager`)

- `plugin-pkcs11` feature; `Pkcs11Config` (+FFI record, native-only);
  cryptoki backend; `AuthMethod::None`; PIN from the secret source.
- Session pool with auto-recovery (port `pkcs11pool` semantics); internal
  locking; no `AuthCallback` use.
- kid ↔ CKA_LABEL convention; ES256 `sign` (digest-then-`C_Sign`),
  `generate_key` on-token, `list_keys`, `export_public_key` (JWK),
  `delete_key`; `attestation_chain` from vendor certs where available.
- ECDH on the trait *only if* 11.4 says the issuance key must be HSM-held.
- Tests: SoftHSM2 fixtures (the go-r2ps-service dev pattern), zero-PANIC
  and no-`unwrap` gates per the family CI; lifecycle stays `Unsupported`
  with a stable code.

### P-h2 — wallet-core prerequisites (`siros-wallet-core`)

- Selection resolution across the ask boundary (11.10): the engine's
  `MatchParams`/match flow carries the `credential_sets` satisfiable
  options and the resolved alternatives; siros-presentation owns the
  union-not-exclusion semantics; vectors ported from the Kotlin bug cases
  (the two documented selection bugs become engine-vectors scenarios).
- Answer 11.4 (response-decryption custody) with an engine-core code
  citation; add the ECDH port/trait method if required.
- **The `wmp-mls` signer-abstracting constructor (11.11)**: accept a
  `kryptering::Signer`-shaped signer so the MLS leaf credential signs with
  a wscd-backed key instead of a PKCS#8 file; fixtures for both suite
  algorithms (the Ed25519/P-256 pair the verifier surface tests).
- Dependency strategy (11.6): git dependency pins or first crate release;
  refresh AGENTS.md's stale "engine crates are stubs" note; inherit the
  jose-rs 4 MiB-cap patch pin (v0.6.2) — zkp-scale presentations need it.

### P-h3 — the policy layer (this repo + go-spocp config)

- go-spocp sidecar: per-head engines, `FormatAdvanced` loading, hot reload;
  AuthZen mapping review against the §5.2 shapes (fall back to spocpd TCP
  if too rigid — 11.3).
- Rust: the fail-closed policy client port impl (transport error = deny),
  the query builder (fixed field order, delegation/validity unpacking,
  zero-padded numerics), rulebook load-and-digest (validation failure =
  load refusal).
- The minimal rulebook: `disclose`, `issue-receive`, `sign`; delegation
  evidence as query fields; renewal attribute-diff policy per 11.9.
- Tests: unconfigured = deny; malformed = deny; every rule-head has a
  fixture; the rule digest pins.

### P-h4 — the headless repo skeleton

- Cargo workspace: `headless-core` (ports wiring + Host impl), `headless-service`
  (WMP endpoint, config, health, audit API, ops suspend), `headless-evidence`
  (the §4.2 record store, clear/sealed split, vault).
- `Host`: P-h3 policy + P-h1 wscd; `Pdp`: AuthZen to go-trust; `KeyValue`:
  vault-backed; `HttpClient`/`Clock`/`Rng`/`Telemetry`: server impls.
  `open_authorization`: refusal. tx_code: secret source. Grant surface
  enforcement at config load (§4.4).
- WMP peer: both transports, well-known config, mTLS/x5c session auth;
  inbound `wmp.flow.start` handling; outbound offers/presentations.
- engine-vectors scenarios for the headless decisions (auto-allow, deny,
  ambiguous-selection refusal, no-delegation deny) — conformance covers the
  no-human paths the human wallets cover with UI tests.

### P-h5 — the ebw-oid consignment path (11.1/11.2 resolved by the round)

- Issuance: the org's ebw-oid issued to the headless instance (offer →
  pre-authorized/attestation grants), keys bound per issuer requirements
  (11.8).
- **The consignment leg (Path A)**: QERDS capability negotiation with the
  counterpart (Echo-class), MLS session, the §5.4-signed consignment with
  the §5.6 EBWOID identity assertion — the headless wallet drives its own
  engine's `oid4vp` flow parameterized by the consignment session
  (`client_id` = session id, `nonce` = session challenge), signs the KB with
  the HSM-held credential key, and owns the evidence poll and the
  **receive leg** (mailbox fetch). Identifier normalization (Interface-4,
  §7.2) in the query builder.
- **Group membership**: config-declared `[[wmp.groups]]` candidates, the
  spocp `join` decisions, orchestrator-assembled membership (§5.4);
  persisted group state rehydrated at boot.
- **Path B** when the verifier's responder increment lands: the
  group-session `oid4vp` flow (11.12), coordinated with siros-verifier-core
  — the HTTP verifier leg becomes the fallback.
- Acceptance target: **re-run the CS-15 acceptance round with the headless
  wallet as the EBWOID presenter** — the same gate, the same evidence
  chain, minus the human Pixel.

### P-h6 — flow-core carrier + the end-to-end

- flow-core P-bw4: the WMP carrier (flow-service `carriers/wmp.rs`),
  `wmp.flow.progress` notify — flow-core's own plan, listed here as the
  dependency it is.
- `flows/payment-receipt.yaml` end-to-end with the headless wallet as
  presenter (the flow's own header comment predicts this), as a live test
  mirroring flow-core's `live_gdc.rs` pattern.
- The wmp-mcp scripts (`qerds-send`, `qerds-receive`, `qerds-roundtrip`,
  `deliver-vp`) are the integration harness: the headless wallet replaces
  the human-wallet leg of the proven round, and the wmp-mcp relay remains
  the orchestrator for group assembly until flow-core takes that role.

### Milestone order and gates

| Milestone | Contents | Gate |
|---|---|---|
| M1 | P-h1 + P-h3 (plugin + policy, in isolation) | SoftHSM2 signing vectors; unconfigured=deny tests |
| M2 | P-h2 items resolved (11.4, 11.10) | engine-vectors green; wallet-core PRs merged |
| M3 | P-h4 skeleton | engine-vectors headless scenarios; config-load refusals |
| M4 | P-h5 ebw-oid issuance+presentation | issuer conformance; 11.8 settled |
| M5 | P-h6 e2e | payment-receipt live round trip |

## 13. Risks

- ~~**The profile moves underneath us**~~ **Largely retired (v0.2)**: the
  carrier is proven against the live counterpart (CS-15), not staked on a
  profile document. Residual: the ecosystem's gate parsers are young (the
  round's RE04 crash, the Interface-4 fix pending deploy) — the headless
  wallet keeps the acceptance round as its regression harness.
- **openmls 0.10 is an rc line** (wallet-core v0.5.0): the MLS dependency
  upgrades again before stable; P-h5's group machinery is isolated so the
  re-pin is a wallet-core change, not a headless redesign.
- **Policy drift**: SPOCP permit-only means adding rules only widens —
  a reviewed rulebook digest (§5.3) plus per-head engines are the controls;
  rule review is a deployment ceremony, like flow definition review.
- **HSM attestation expectations** (11.8) discovered late could force a
  vendor change; settle before M4.
- **Engine-core maturity**: the headless wallet inherits the engine's
  conformance surface — engine-vectors coverage of the policy-driven paths
  is the guard against "works in the SDK app, untested on the server".
- **The evidence store becomes a liability** if over-retained: retention
  policy per deployment; sealed at rest; the store holds decisions, never
  credential content.

---

*Companion documents: `docs/business-wallet-design.md` (the umbrella —
§2.2 the holder, §5 the principles P1–P12 that bind this design);
`siros-flow-core/docs/siros-flow-core-design.md` (§7, §13 P-bw4, §14 Q10 —
the orchestrator side of this seam); the `siros-wscd-manager` README (the
plugin/lifecycle surface); the wmp repository's spec set (Core, openid4x,
mls, evidence, edelivery, the SCC profile) and its analysis documents.*
