# WMP core / MLS security-audit fixes

Scope: `wmp-core` and `wmp-mls` only, addressing the CRITICAL/HIGH findings in `findings-wmp-mls.md` (security audit fix).

## 1. CRITICAL — forged flow completion/error and unauthorized session-scoped routing

- Made authenticated session ownership a pre-middleware dispatch invariant for every external session-scoped method, including profile methods and all sessions selected by `wmp.message.fetch`.
- Foreign, anonymous, and unknown sessions now share `ERR_SESSION_NOT_FOUND`; notifications are dropped before middleware, handlers, or flow-registry operations. Store failures remain internal errors rather than becoming not-found responses.
- Rechecks ownership after middleware in case it rewrote params. Flow progress/action/complete/error/cancel/close routing uses the resolved `Session::id`, not the envelope string. Close hooks also use only the resolved session.
- Added the explicit `SessionAccess::TrustedInProcess` witness for deliberate in-process drives. The default is `SessionAccess::External`; absence of a principal is never an implicit bypass.
- Files: `crates/wmp-core/src/context.rs`, `crates/wmp-core/src/peer.rs`; compatibility updates in `crates/wmp-core/tests/{capability_gate,conformance,invitation_gate,orchestrator_messages}.rs` and `crates/wmp-mls/tests/engine_handler.rs` make trusted test drives explicit.
- Guard: `crates/wmp-core/tests/security_dispatch.rs::a_foreign_principal_cannot_supply_another_sessions_flow_outcome` verifies foreign/unknown indistinguishability, notification dropping, and that only the owner's completion/error reaches the routed profile.

## 2. HIGH — MLS session and sender gates failed open

- Removed anonymous unrestricted session lookup and fail-open MLS session/directory arms for external dispatch.
- `wmp.sender` is checked against and derived from the authenticated principal at the peer boundary. MLS membership uses `ctx.sender`, never `params.wmp.sender`.
- Missing external sessions return `ERR_SESSION_NOT_FOUND`; a missing group directory returns `ERR_GROUP_NOT_FOUND` before the handler.
- The concrete `EngineMlsHandler` also uses the peer-resolved session for create/join/add/remove/update instead of trusting the parameter session id.
- Files: `crates/wmp-core/src/{peer,mls}.rs`, `crates/wmp-mls/src/engine.rs`.
- Guards: `security_dispatch.rs::mls_dispatch_requires_ownership_and_principal_bound_membership` and `mls_codes.rs::a_sessionless_external_mls_request_fails_closed` cover anonymous, foreign, sender-spoofed, directory-less, and valid owner cases.

## 3. HIGH — encryption requirements discarded and plaintext accepted

- Session creation now preserves the complete `SecurityMode`, negotiates an MLS cipher suite explicitly, rejects unsupported/downgraded mode parameters, and rejects encryption requirements for capabilities that were not negotiated.
- `Session::requires_encryption` implements wmp-core §4.2.3: all application capabilities in `mls` mode and listed capabilities in `mls-optional` mode.
- `wmp.message.deliver` checks the negotiated `messaging` capability before observers or handlers. An encryption-required delivery must have `encrypted=true`, an epoch, non-empty ciphertext, and no plaintext body; otherwise it fails with `ERR_ENCRYPTION_REQUIRED` before state changes.
- Files: `crates/wmp-core/src/{sessionservice,session,peer}.rs`.
- Guard: `security_dispatch.rs::negotiated_encryption_is_preserved_and_plaintext_never_reaches_the_handler` checks persisted security parameters, plaintext refusal without handler invocation, and a valid encrypted-envelope control.

## 4. HIGH — MLS credential types / identity schemes and participant binding ignored

- Added persisted per-group credential/identity policy. `EngineMlsHandler::group_create` now passes both accepted lists into the provider; restricted groups advertise exactly their accepted MLS credential types rather than always Basic + X.509.
- Locally generated adds validate the actual KeyPackage credential against policy and, through `add_member_for_participant`, against the authorized WMP identity.
- Incoming `group.add` processing requires exactly one add and no removal, inspects the staged commit's actual added credential, and enforces policy and participant binding before merge. Other commit paths cannot bypass restricted add policy.
- Basic credentials bind by exact identity bytes. X.509 credentials bind the leaf's SAN DNS/URI (including DIDs in SAN URI) to the participant; unsupported mappings fail closed. Added `install_group_policy` for policy delivered out of band to Welcome joiners.
- Files: `crates/wmp-mls/src/{lib,engine}.rs`, `crates/wmp-mls/Cargo.toml`, and the `x509-cert` entry for `wmp-mls` in `Cargo.lock`.
- Guards: `crates/wmp-mls/tests/group_policy.rs::{locally_generated_adds_enforce_credential_policy_and_participant_binding,incoming_commits_enforce_policy_and_actual_added_participant_before_merge}`. They use independent OpenMLS members and OpenSSL SAN fixtures under `crates/wmp-mls/tests/policy-fixtures/`; disallowed or misannounced adds leave the receiving epoch unchanged.

## Verification

- `cargo fmt --all` — passed.
- `cargo clippy --locked -p wmp-core -p wmp-mls --all-targets --all-features -- -D warnings` — passed.
- `cargo test --locked -p wmp-core -p wmp-mls --all-features` — passed (including the new security tests).
- `python3 scripts/check_panic_sites.py Cargo.toml` — passed, zero panic sites.
- The requested workspace-wide clippy command was also run. It reached unrelated `engine-adapter-headless/src/api.rs` errors (unstable `IpAddr::is_global` and a moved `backend` value), outside this task's permitted scope; both WMP crates pass the equivalent strict command above.

## Deliberately not changed

- No `engine-adapter-*`, `engine-core`, headless, wasm, or `siros-*` source was changed. Their DPoP, invitation transport, presentation, and adapter findings belong to other owners.
- No MEDIUM/LOW findings outside the requested four fixes were addressed as a campaign. Some existing behavior necessarily moved behind the new central ownership gate; no flow-ID registry redesign, resource limits, or session-expiry redesign was attempted.
- MLS ciphertext decryption and X.509 trust-anchor validation were not reimplemented. The peer now enforces the required encrypted envelope before dispatch, while MLS cryptographic validation remains in OpenMLS and certificate trust policy remains at the deployment authentication boundary; this change adds the missing group-policy and SAN-to-participant binding checks.
