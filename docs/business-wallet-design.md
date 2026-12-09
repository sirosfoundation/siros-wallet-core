# The Business Wallet — System Design (DRAFT v0.1 — for iteration)

> Status: **draft for discussion.** This first cut lands two things only,
> per the phased plan: the **overview** (§1–§4) and the **design
> principles** (§5). The per-component elaboration and backlogs (§6,
> stubbed) come after these land. The sibling design docs live in the
> siros.org workspace (`siros-flow-core/docs/siros-flow-core-design.md`,
> `siros-wallet-headless-design.md`, `siros-issuer-core-design.md`);
> §-numbers are this document's own. Everything below is grounded in
> direction already staked out — the wmp specs, the shipped components,
> and the CS-15 acceptance-round record — not new invention.

---

## 1. Summary

The **business wallet** is the WE BUILD usage made concrete: an
organization-held credential stack that combines an **issuer**, a **wallet**,
a **verifier**, and an **orchestration layer**, grouped over WMP. For the
European Business Wallet it is the machine that holds the organization's
own credentials (the EBW-OID above all), presents them to counterparties
on MLS-encrypted channels, issues credentials to others, verifies what it
is shown, and leaves a non-repudiable evidence trail behind every exchange.

It is **one system with three classes of client**:

- **wallets** (the holder stack — headless for organizations, the SDK and
  mini-wallet builds for people and pages) speaking WMP over MLS;
- **agents** driving the same surfaces programmatically through an MCP
  gateway;
- **operators** watching and steering through a dashboard over the same
  events.

What it is **not**:

- not a second implementation of any protocol — every cryptographic verb
  (present, verify, sign, issue) is a library call into a core;
- not a trust decision point — trust is the policy layer's (the PDP,
  speaking AuthZEN),
  fail-closed everywhere;
- not a place where subject data transits in plaintext.

---

## 2. The components at a glance

### 2.1 MLS — the trust fabric (`wmp-mls`, spec `wmp-mls.md`)

OpenMLS 0.10 with X.509 credentials as group leaves: the group membership
IS the first hop of every trust chain. Groups form by invitation, join by
the Welcome exchange (certificate-bound KeyPackages,
`process_welcome_for_group`), and carry every message end-to-end encrypted.
The group is the audience boundary: `did:mls:<group_id>` (§5 P3) names it
in any `client_id`/`aud` slot without dragging key material where it does
not belong. Single-use KeyPackages resolve per group; the session–group
mapping is one-to-one and the relay's to know.

### 2.2 The headless wallet — the organization holder
(`siros-wallet-headless`, design v0.2)

The **fourth deployment of the engine seam**: the same `engine-core` that
runs in the phone SDK, the page WASM, and the server adapter, deployed
with **policy and an HSM** in place of a screen. Organization credentials
(the EBW-OID and its family) live in a sealed store; keys live behind a
PKCS#11 WSCD plugin and never cross its boundary; every decision a human
wallet would put to its user goes to **the PDP (AuthZEN)** instead —
fail-closed, evidence-recorded. What policy cannot decide — the
decisions that belong to a *person with authority* — is **asked**:
a human-in-the-loop ask whose primitive lives with the orchestration
layer (§2.5, §5 P4) and whose wire shape is a WMP method. Its defining use case is no longer
hypothetical: the CS-15 acceptance round drove an EBW-OID presented as a
§5.6 `verifiable_presentation`, KB proof signed by the credential's bound
key inside the WSCD, on an MLS-encrypted QERDS consignment — end to end.

### 2.3 The issuer (`siros-issuer-core`)

Rulebook-driven issuance: credentials and their derivations are data (the
rulebook layer) over a closed claim vocabulary; the ssc commitment/opening
pair rides every rulebook-bound delivery (strictly gated, oracle-pinned);
metadata is signed, optionally under its own key; trust is evaluated
before anything stores. **Mode B** already embeds the verifier in-process
for present-then-issue sequences — siros-flow-core's composition precedent.

### 2.4 The verifier (`siros-verifier-core`)

Explicitly **the responder twin of the headless wallet**: config-defined
groups, the headless compositions, machine-holder policy flows — the same
architecture answering from the relying side. The join machinery (the
gate, the Welcome exchange, the candidates) is merged; the **responder
increment (WMP step 4)** is the next milestone. The OID4VP surface is
fully in service: the nonce pass-through (`caller_nonce`), the
consignment audience (`caller_client_id` → `did:mls:<group_id>`), the
§14.2 one-time completion gate with non-consuming semantics.

### 2.5 The orchestration layer — a pluggable role (`siros-flow-core` is one implementation)

Orchestration is a **role with a contract**, not a fixed component. The
contract: a closed vocabulary of primitives — request presentation,
verify, cross-check, derive subject data, issue, notify, **ask a human**
(§5 P4) — each realized as a WMP method, with evidence recorded at every
step. Two implementations already exist in the family:

- **`siros-flow-core`, the deterministic implementation**: flows as data
  over the primitive vocabulary in a deliberately non-Turing-complete
  language (the pyFF precedent), interpreted by a fixed engine,
  embedding issuer-core and verifier-core as libraries. A new business
  flow is a flow definition plus at most a plugin — never an engine
  fork.
- **The MCP gateway + agent line, the LLM implementation**: an agent
  composing the *same* primitives through the *same* WMP methods over
  the gateway's typed tool surface. The intelligence in the loop
  differs; the wire and the evidence chain do not.

The constraint that binds every implementation: **no privileged paths** —
every action is a WMP method, every outcome an evidence event, and trust
stays in the PDP regardless of who composes the steps.

### 2.6 The MCP gateway and the dashboard (`wmp-mcp`)

One deployment serving both client classes: the **MCP tools**
(session create/bind, invite, message send/inbox, the QERDS script family)
expose the same WMP surfaces to agents; the **dashboard** is the
operator's console over the same relay events — the Cleverbase evidence
chain (`relay_accepted → relay_forwarded → delivery_confirmed →
acceptance_confirmed`) reads from it. The gateway adds no trust of its
own: it is a door with a lock (`GATE`), a view, and a typed tool surface
over the components above. Through the orchestration lens (§2.5, P5) the
agent behind these tools is a *second orchestration implementation* —
the LLM composing the same WMP methods siros-flow-core composes by rules.

---

## 3. The system in one trace (the proven path)

The CS-15 acceptance round (2026-11-25/26, against Cleverbase Echo's
erds-wb sandbox) is the system's first end-to-end proof, and it sets the
shape:

1. **The consignment session** — mTLS to the counterpart with the
   subscriber certificate; QERDS capability negotiation; MLS security
   mode; the session's `challenge` is the nonce everything binds to.
2. **The OID4VP presentation** — the wallet presents the EBW-OID through
   the engine's `oid4vp` flow: the request object names
   `client_id = did:mls:<group_id>` (the audience; §5 P3), the verifier's
   identity authenticates through the request's x5c signature, trust
   runs on the verified chain, and the KB proof binds
   `aud = did:mls:<group_id>`, `nonce = <the challenge>` — the
   presentation is *for the group*; the session correlation rides the
   nonce.
3. **The assertion and the deliver** — the vp_token rides
   `wmp.identity_assertions` on the MLS-encrypted consignment, signed per
   §5.4, with the `consented_signed` mode the acceptance events require.
4. **The gate and the evidence** — the recipient's acceptance policy
   verifies the assertions before opening the content (Interface-4); the
   evidence store dedupes by unique message id; the §14.2 one-time gate
   completes the human loop back at the starting browser; the chain of
   signed events is the product.

Every remaining gap on that path is named and owned, not architectural:
the recipient gate's `-31012` diagnostics (Cleverbase's), the QTSP
KeyPackage question (closed as resolved-by-discovery — the in-session
resolve is the live shape), the spec PRs in review (#59, #60).

---

## 4. What the direction already settles

Before principles, the settled frame — things this system has already
decided by building them:

- **The engine seam discipline holds.** One engine core; four deployments
  (phone SDK, page WASM, server adapter, headless policy+HSM); the ports
  carry the environmental effects; nothing forks the core.
- **MLS is live and stable** (openmls 0.10.0-rc.1 unchanged across the
  whole release line; state-compatible re-pins).
- **The wallet half of `did:mls` is implemented** (wallet-core #169) and
  the verifier half needs no change (`caller_client_id`, v0.3.0).
- **Trust is fail-closed and externalized** (the PDP port, speaking
  AuthZEN — rules-system independent; the sidecar answering in the gdc
  deployment is one rules engine, not the contract).
- **The evidence chain is real** (the e-Seal-signed ES256 JWT under the
   sandbox's ERDS trust domain — `submission_accepted` and the four-link
  dashboard chain).

---

## 5. Design principles

Each principle is stated with its provenance — where the direction was
already staked — so the elaboration phase inherits constraints, not
slogans.

### P1 — The layer that needs the keys already has them

Identifiers **name**; keys live in the layer that uses them. `did:mls`
is the canonical statement (wmp-mls §9.3): the request's signature is
the x5c chain's, the verifier's trust is the policy evaluation's, the
group's keys are the MLS layer's own machinery. No component duplicates
another's cryptography, and no identifier drags key material where it
does not belong. The corollary the acceptance round taught: a mode or
identifier the only acting party cannot read is a mode that does nothing.

*Provenance: the did:mls design (spec PR #60, wallet-core #169); the
consignment_mode plaintext finding (spec #47); the §14.2 gate contract
(verifier-core #136).*

### P2 — One credential, five roles

A single certificate chain (leaf + key + intermediates) serves the mTLS
client cert, the per-request DPoP proof's `x5c`, the §5.4 content
signature, the MLS leaf credential, and the §5.6 `x509_chain` identity
assertion. Configure it once; every layer derives. Key custody follows
the same rule from the other side: keys never cross their boundary — the
device key signs *between* the presenter's steps, the WSCD holds the
organization's, and no protocol step ever asks for the bytes.

*Provenance: the QERDS consignment method (the proven Echo pattern); the
headless PKCS#11 WSCD plugin design; the mini-wallet presenter seam.*

### P3 — The group is the audience

MLS membership is the first hop of the trust chain, and the group
identifier is the audience identifier: `did:mls:<group_id>` in the
`client_id`/`aud` slot, the RFC 9420 GroupId untransformed. The
presentation is *for the group*; the session correlation rides the nonce
beside it; the relay knows the one-to-one mapping. The MLS-native
verifier collapses the trust chain this makes possible: wallet → group
membership → the verifier's X.509 credential in the group → the
credential's issuer → the trust list — two hops, one protocol, one
group, replacing the five-hop verifier-proxy of the first round.

*Provenance: wmp-mls §9 (the self-resolving did:mls model, spec PR #60);
the acceptance-round architecture bridge; verifier-core's responder
increment (its stated design is the responder twin of the headless
wallet).*

### P4 — Policy where policy suffices; an ask where it does not

A headless wallet makes every decision a human wallet would put to its
user — consent, matching, ambiguity, transaction codes — through **the
PDP (AuthZEN)** — rules-system independent: the PDP port is the seam,
AuthZEN the wire, the rules engine an implementation choice — never by
silently defaulting yes. But some decisions belong to a *person with
authority*, and for those the wallet **asks**: a human-in-the-loop ask
whose primitive lives with the orchestration layer (P5) and whose wire
shape is a **WMP method** — `wmp.user_signature` the candidate (the
ask, the answer, and the attribution all riding the same
evidence-recording wire a machine step would). Policy answers what
policy can; the ask is for what it cannot; neither silently substitutes
for the other. Fail-closed, evidence-recorded, and honest at the seam:
refusals carry named, machine-readable causes (the `-31xxx` family; the
presenter's `presenter-refusal` classes) so the operator's console can
say *why*, and so a flow can branch on it.

*Provenance: the headless design §4–5 (the consent seam as a Host port);
the refusal-cause channel (wallet-core #164, v0.7.8); the
verifier-side gate contract (verifier-core #136); the operator's
design-note — the human ask as an orchestration primitive matching WMP
methods (`wmp.user_signature` the candidate name).*

### P5 — Flows over primitives; the orchestrator is pluggable

The orchestration layer's stable interface is the **primitive
vocabulary** — each primitive a WMP method with evidence at every step.
Implementations compose primitives differently, and the system is
deliberately open to more than one: `siros-flow-core` composes them as
**data over a fixed, non-Turing-complete flow engine** (the pyFF
precedent — a new flow is a definition plus at most a plugin, never an
engine fork); an **agent** composes them through an LLM over the
gateway's typed tool surface. The discipline that binds both: no
orchestrator gets a privileged path — every action is a WMP method,
every outcome is an evidence event, and trust stays in the PDP
regardless of who composes the steps. Cryptography stays in libraries;
sequencing is the orchestrator's; the orchestrator itself is a
replaceable part.

*Provenance: siros-flow-core/docs/siros-flow-core-design.md §5–6; the pyFF/goFF precedent;
issuer-core's rulebook layer as the in-family proof; the operator's
design-note — siros-flow-core and the MCP gateway + agent as two possible
answers to how orchestration works, one rules/steps, one LLM.*

### P6 — Judge when you can; name it when you cannot

Two honest defaults, deliberately distinct:

- **Trust fails closed.** Nothing proceeds unauthenticated, unresolved,
  or unverified — an unsigned audience request refuses, an unresolvable
  trust question refuses, a PDP error is never "no PDP".
- **Eligibility fails open only where hiding is worse than offering.**
  An expiry the wallet cannot judge leaves the credential offered (a
  hydration gap must not silently hide a valid credential); an expiry it
  *can* judge — the record's own field, the mdoc's own MSO bytes —
  excludes it. The refusal classes name which world you are in.

Never guess, never truncate, never silently drop: an honest refusal with
a named cause beats a fabricated success every time.

*Provenance: the expired-credential match line (wallet-core #162/#161,
SDK #451/#452, v0.7.7); the mdoc `validUntil` live read; the
`record-seed-missing` refusal class and its reset-and-receive remedy.*

### P7 — Specs are authoritative; one truth, two readers

The wmp specs govern the wire, and cross-repo contracts are pinned so
drift fails visibly on both sides: shared fixtures (the ssc delivery
entry, the catalogue vectors) or contract docs (the TS11 registry
pattern) with each side's reader tested against the same bytes.
Conformance evidence is per-release, not aspirational.

*Provenance: docs/ts11-registry.md; the ssc fixture contract pins
(wallet-core #166, SDK #457); the conformance-report artifacts on every
wallet-core release.*

### P8 — The evidence chain is the product

The business wallet exists for the non-repudiable record: §5.4
signatures over the content object, unique message ids (the evidence
store dedupes by them), acceptance events gated on the recipient's
explicit decision, one-time completion codes closing the loop to the
starting browser. A flow whose outcome is not an archived, verifiable
event chain did not happen. The diagnostic corollary: a failure the
counterparty cannot attribute (no `data.reason` riding `delivery_failed`)
is a defect on their side, not ours to paper over — name it in their
channel and hold the line.

*Provenance: the CS-15 acceptance round; the QERDS/ERDS pattern (the
Echo reference); the §31012 diagnostics ask to Cleverbase; the §14.2
gate.*

### P9 — Deterministic binding, never heuristics

Cross-identity checks are math, not similarity: mandatory PID `id` +
`nonce`, RP-scoped stable pseudonyms, exact-match bindings. No fuzzy
name/dob matching anywhere in the system — the binding vocabulary is
the deterministic one ADR 002 already staked.

*Provenance: WE BUILD ADR 002; siros-flow-core/docs/siros-flow-core-design.md
§8 (the identity binding, bind primitives).*

### P10 — Sealed by default; subject data never transits in plaintext

Subject data lives sealed (the credential store, the privatedata
container), never in logs, never in error text, never in flow state
beyond the step that needs it. Refusals and events carry codes and
identifiers, not payloads. The private-data-at-rest line (S1) is the
outstanding item this principle owns.

*Provenance: siros-flow-core/docs/siros-flow-core-design.md §10 (security
and PII); the headless sealed store; the
assert-no-secret-in tests across the SDKs; S1 (parked on the
siros-wallet-private-data release).*

### P11 — The same surfaces for every client class

Wallets, agents, and operators all meet the *same* WMP surfaces — the
MCP gateway and the dashboard are typed views and doors over the
components, never parallel paths with their own truth. An agent driving
a consignment through the gateway produces the identical evidence chain
a wallet-driven one does; the operator's console reads the same events.

*Provenance: the wmp-mcp tool surface over the same relay; the
dashboard's event view; sendQerds (wmp-js) and the script family being
the same flow the wallet runs.*

### P12 — Everything PR/CI-gated; releases cut per the evidence

No change lands outside the PR/CI discipline; releases are cut per fix
with the evidence attached (the conformance reports, the release notes
as the record). CI gates that exist must actually gate — golden files
and lint are part of the contract, and a red check is a stop, not a
nuisance.

*Provenance: the release line's own convention; the apiCheck/lint debt
paid down 2026-12-01 (the mergeable-vs-checks correction).*

---

## 6. Elaboration and backlogs (next phase — stubbed)

After the overview (§1–§4) and the principles (§5) land, per component:

- **MLS**: the KeyPackage lifecycle and publication story post-#59;
  the invitation machinery's operator surface; the `did:mls` conformance
  surface (the derived-document contract).
- **Headless wallet**: the CS-15 completion (Interface-4's counterpart
  asks); the flow-core composition (§8 of its design); the re-stage
  runbook.
- **Issuer**: the rulebook/versioning story; the ssc guarantee's
  conformance cross-checks; the Mode B composition surface for siros-flow-core.
- **Verifier**: the responder increment (WMP step 4) and its proof-out
  gate for the wallet-core `wmp-member` library move; the re-pin line.
- **siros-flow-core**: [v0.1.0 is
  out](https://github.com/sirosfoundation/siros-flow-core/releases/tag/v0.1.0)
  — P-bw1 through P-bw3 (the language, the bind vocabulary, the
  presentation/issuance/token/fetch/store/notify primitives, the
  deep-link and DC API carriers, the embedded-issuer merge). The tag
  sits three commits behind main, which carries the EUCC flow fix (#6)
  and the test temp-race fix (#12) — cite the release, read main. What
  remains: P-bw4 (the WMP carrier, the design doc §7/§13 — lands
  against siros-wallet-headless on the shared wmp-core crate);
  **the orchestration contract doc** — the pluggable seam (the primitive
  vocabulary + the WMP method shapes + the evidence discipline) that
  lets siros-flow-core, the agent line, and any future orchestrator
  compose the same primitives; **the
  `wmp.user_signature` method definition** (P4's human ask: the ask,
  the answer, the attribution — a WMP method proposal on the wmp repo
  with the same review path as #59/#60).
- **MCP gateway + dashboard**: the tool surface's contract doc; the
  operator's event model; the multi-tenant shape.

Each backlog lands as its own elaboration of this document, with issues
filed against the component repos.
