# siros-wallet-core security remediation plan

Source: three parallel deep reviews of main @ 9c6cbb3c (reports:
findings-wmp-mls.md, findings-engine-adapters.md,
findings-presentation-crypto.md). Operator authorized fixing ALL findings
("reason: security audit fix"), PR/CI-gated, with releases as needed.

Working rules (from AGENTS.md): no panics outside tests (clippy +
check_panic_sites.py enforce); parse-don't-validate; tests live in each
crate's tests/ and enforce a source of truth; commits `git -c
commit.gpgsign=false`; PRs merged with `gh pr merge --merge` after CI is
green. Fail closed on every auth/trust/verification decision.

## Wave 1 — CRITICAL + HIGH (auth bypass / unauthenticated / signature-verification class)

### Area A: wmp-core + wmp-mls
- CRITICAL forged flow.complete/error: ownership must be a dispatch
  invariant (peer.rs routing + host_bridge).
- HIGH invitation gate not wired (server handler path).
- HIGH encryption-required discarded at session creation; refuse plaintext.
- HIGH MLS accepted credential types/identity schemes ignored.
- HIGH MLS session/sender gates fail open.

### Area B: engine-adapter-server
- CRITICAL DPoP self-signed identity (dpop.rs anchors + real path validation).
- CRITICAL WebSocket anonymous session reads + child-flow injection
  (transport.rs + host_bridge).
- HIGH SSRF/redirect policy (ports.rs + handler resolve).
- HIGH response limits after unbounded buffering (ports.rs + all clients).
- HIGH JTI cache eviction → replay (dpop.rs fail-closed at cap).
- HIGH issuer-metadata JWS not verified (engine-core/oid4vci — coordinate w/ C).

### Area C: engine-core + headless + wasm + codec + credential + zkp-catalogues
- CRITICAL headless holder unauthenticated admin API (api.rs).
- HIGH holder join SSRF exfiltrating relay bearer (api.rs).
- HIGH DID NotImplemented fallback to unverified + false "verified".
- HIGH entitlement fail-open on PDP errors (only NotImplemented may proceed).
- HIGH CBOR semantic duplicate keys + non-canonical encodings (siros-codec).
- HIGH consent authorization omits verifier identity (engine-ports ConsentParams).

## Wave 2 — remaining HIGH + structural MEDIUM
metadata JWS verification, terminal-flow consumption, sealed-store
atomicity, WASM limits, Valkey rotation, outbox redaction, JWKS bounds,
ClaimTree leak, CBOR/JSON size limits, FileSessionStore atomicity,
flow-id scoping, unbounded flow workers, session-expiry gate.

## Wave 3 — remaining MEDIUM + LOW
timestamp panic, process_commit shape, create-hook rollback, close-hook
ownership, invitation nonce settlement, plaintext-listener defaults,
Debug redaction, file permissions, entropy fail-open, constant-time seed
comparisons, WASM page logging.

Each wave: one focused PR per area, CI-green, merged under the standing
security-fix authority. A patch release (v0.18.5+) propagates once wave 1
lands; further releases per wave.
