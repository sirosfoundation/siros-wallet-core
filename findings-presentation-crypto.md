# Presentation, codec, trust and crypto security review

Scope: `siros-wallet-core` main at `9c6cbb3c`, reviewed read-only. I read the full `src` of `siros-codec`, `siros-trust`, `siros-oid4vp`, and `siros-sdjwt`, all of `siros-mdoc`, `siros-zkp-req`, and `siros-dcql`, and the presentation, transaction-binding, nym_auth, and credential paths of the remaining crates.

## Summary

- **CRITICAL:** none found.
- **HIGH:** 1 finding: semantic duplicate CBOR keys and non-canonical encodings can create parser differentials.
- **MEDIUM:** 2 findings: nym_auth claims exposed by the registration/tree API and its `Debug` output; attacker-controlled CBOR/JSON can cause multi-GB allocations.
- **LOW:** 1 finding: secret-seed commitment comparisons are not constant-time.

No exploit was found that lets a relying party bypass the nym_auth issuer-signature check, lets a wallet emit an unconsented ordinary claim, lets a verifier choose its own issuer trust anchor, or lets transaction data change without invalidating the KB-JWT binding.

---

## CRITICAL

None.

## HIGH

### [HIGH] CBOR accepts non-canonical encodings and semantic duplicate keys; security-critical decoders then overwrite values

**Locations:**

- `crates/siros-codec/src/cbor.rs:263-290` (`Reader::head`)
- `crates/siros-codec/src/cbor.rs:359-369` (`distinct_keys`)
- `crates/siros-zkp-req/src/presentation.rs:152-159,173-193` (`ZkpPresentation::decode` / `Partial::read`)
- `crates/siros-zkp-req/src/presentation.rs:281-302` (`ProofEnvelope::decode`)

**Exact code path:**

`Reader::head` accepts every definite-length integer encoding without checking that it is shortest. For example, an integer can be `0x01` or `0x18 0x01`, and a five-byte text key can use the direct length `0x65` or the non-shortest `0x78 0x05`. `distinct_keys` then sorts and compares **raw encodings**, not decoded keys:

```rust
keys.extend(entries.iter().map(|(key, _)| key.raw));
keys.sort_unstable();
if keys.windows(2).any(|pair| matches!(pair, [a, b] if a == b)) { ... }
```

Consequently, two entries with the same decoded integer or text key but different encodings are both accepted. This contradicts the codec's canonical-strict contract (`docs/wallet-core-architecture.md:116-119`). Non-shortest simple values and non-deterministically ordered maps are accepted for the same reason. `decode` also does not enforce the documented decode/re-encode byte-equality property.

The ZKP decoders make this security-relevant rather than merely non-conformant. `Partial::read` assigns `Some(...)` for each `system_id`, `proof_backend`, `req_set`, `proof`, and `results` entry, so a later semantic duplicate silently replaces the earlier value. `ProofEnvelope::decode` does the same for `inputs` and `zk_proof`.

**Exploit scenario:**

A malicious holder submits a `ZkpPresentation` containing two `proof` members: one with key text encoded canonically and one with the same key encoded non-canonically. The raw-byte duplicate check accepts both. This decoder uses the last proof. A gateway, policy engine, or another CBOR implementation using first-wins semantics, or simply re-serializing the map before verification, can act on the other proof. The same technique works for `system_id`, `proof_backend`, `results`, and the nested proof envelope, creating a parser differential at the exact point where a proof and its security context are selected. Integer keys in COSE/MSO structures have the same underlying ambiguity; a malicious issuer can also create signed structures whose interpretation differs across implementations.

**Fix recommendation:**

At the codec boundary, enforce the core deterministic encoding: shortest argument encoding for every head (including simple values), definite lengths (already enforced), and the required map-key ordering. Compare decoded map keys for duplicates, not just their bytes. A round-trip invariant test should require that accepted input encodes back to exactly the same bytes. Add vectors where the same integer and text keys occur once canonically and once with an overlong head, including conflicting values. This is a **small, localized parser fix**, with tests propagated to ZKP and mdoc callers.

**Confidence:** High. The raw-byte comparison and last-write-wins paths are explicit.

## MEDIUM

### [MEDIUM] `ClaimTree` includes undisclosable nym_auth attributes in registrations and prints them in `Debug`

**Locations:**

- `crates/siros-credential/src/tree.rs:42-48` (`Debug for ClaimTree`)
- `crates/siros-credential/src/tree.rs:120-151` (`ClaimTree::of`)
- `crates/siros-credential/src/tree.rs:154-185` (opt-in `without`)
- `crates/siros-zkp-catalogues/src/catalogue/mod.rs:29-35` (the undisclosable type/attribute list)

**Exact code path:**

For an mdoc, `ClaimTree::of` iterates every namespace and every `IssuerSignedItem`, converts its complete value, and stores it in the tree. It does not special-case the nym_auth doctype or filter `ssc`, `psc`, or `birth_date`. Filtering exists only as a separate, optional call to `ClaimTree::without`. The crate's documented registration-tree construction therefore produces a projection containing attributes that R-G6/K1 say must never leave the wallet in a picker registration.

The same type has:

```rust
f.debug_struct("ClaimTree")
    .field("format", &self.format)
    .field("claims", &self.to_cbor())
    .finish()
```

so `format!("{:?}", tree)` emits those values as well. `UNDISCLOSABLE` is defined in `siros-zkp-catalogues`, but there is no production use of it to make this construction safe. The separate presentation matcher does block ordinary claim presentations of nym_auth (`siros-presentation/src/matching.rs:339-342`), but that does not protect the registration or logging paths.

**Exploit scenario:**

A host builds its picker registration using the documented `ClaimTree::of(credential)?.to_cbor()` path, or logs the tree while diagnosing a registration. The picker/another process and any debug logs receive the user's exact birth date and the `ssc`/`psc` commitments. This crosses the privacy boundary even though no claim presentation is made. `secret_seed` is not read from `auxiliary_data` by this constructor, so this finding is about the mdoc-resident undisclosable attributes, not a claim that the delivered seed is directly included.

**Fix recommendation:**

Make the safe projection the default/only registration constructor: identify nym_auth credentials and remove every undisclosable attribute before the tree can be serialized. Keep a separate explicitly internal, redacted type for any legitimate prover-only access. Redact claim values from `Debug` regardless of credential type. Add an end-to-end registration test asserting that no `ssc`, `psc`, `secret_seed`, or `birth_date` key/value occurs. The clean fix is **structural at the type/API boundary** (a safe registration type); the filtering and `Debug` changes themselves are small. No in-tree registration call site was present to establish which deployed hosts currently take the unsafe path.

**Confidence:** High for the API behavior and leak when the documented constructor is used; medium for current deployed reachability because no registration call site exists in this checkout.

### [MEDIUM] CBOR/JSON size limits permit multi-GB allocations from small attacker messages

**Locations:**

- `crates/siros-codec/src/cbor.rs:18-35` (`HEAP_PER_BYTE`, `MAX_INPUT`)
- `crates/siros-codec/src/cbor.rs:334-369` (incremental array/map vectors and duplicate-key vector)
- `crates/siros-codec/src/json/reader.rs:14-44` (`HEAP_PER_BYTE`, `MAX_TEXT`)

**Exact code path:**

`MAX_INPUT` and `MAX_TEXT` are calculated as `isize::MAX / HEAP_PER_BYTE`, rather than as operational message limits. On wasm32, the CBOR comment gives `MAX_INPUT = 21,474,836` bytes with an estimated 100 heap bytes per input byte: approximately **2.0 GiB of allocations** for one accepted item. The JSON reader gives `MAX_TEXT = 10,275,041` bytes at 209 heap bytes per byte: again approximately **2.0 GiB**. On 64-bit native targets the computed limits are effectively no limit at all. These limits bound theoretical address-space overflow, not process memory exhaustion.

The ZKP `zk_proof` limit of 1 MiB does not protect the outer `ZkpPresentation`, its `results`, other CBOR structures, or JSON envelopes.

**Exploit scenario:**

A malicious verifier or holder supplies a deeply/widely populated presentation or request of roughly 10–21 MiB, consisting largely of tiny array/map entries. The codec accepts it and grows multiple vectors and raw-item trees before protocol-level checks run. On a wasm32 picker/verifier this can drive allocation toward 2 GiB and trap or kill the process; on native it can consume whatever memory the host allows. The host-side 256-KiB JAR and 64-KiB direct-post-reply limits cover only two other inputs.

**Fix recommendation:**

Set small, explicit per-protocol input limits before decoding, and use a much lower general codec default. Enforce limits on decoded item/member counts as well as bytes where large legitimate mdocs are possible. Preserve the special 1-MiB proof limit, but also cap the complete presentation and request envelope. This is a **small policy/boundary change**, though choosing per-format limits requires reviewing legitimate maximum credential sizes.

**Confidence:** High for the allocation path and limits; actual remote reachability depends on the host's transport caps.

## LOW

### [LOW] Secret-seed commitment checks use ordinary early-exit equality

**Locations:**

- `crates/siros-zkp-catalogues/src/attestation.rs:401-411`
- `crates/siros-zkp-catalogues/src/pattern/witness.rs:288-302`
- `crates/siros-zkp-catalogues/src/pattern/receipt.rs:60-66`

**Exact code path:**

Both proof paths compare `SHA-256(secret_seed)` to `ssc` with `==`; the receipt helper does the same. Array/slice equality is not specified to be constant-time and may stop at the first differing byte.

**Exploit scenario:**

A host able to repeatedly drive proof planning receives a comparison-time signal that can depend on the length of the matching prefix before `SeedMismatch` is returned. This is unnecessary secret-dependent behavior in a delivered-secret check. The commitment is public and the full success/failure result is already exposed, so practical remote exploitation is limited; this is rated LOW rather than as a direct seed-recovery attack.

**Fix recommendation:**

Use `subtle::ConstantTimeEq` for all three comparisons, keeping the existing `SeedMismatch` behavior. This is a **small fix**.

**Confidence:** High for the non-constant-time operations; low for practical remote exploitation.

---

## Verified safe

The following paths were checked and found to enforce the expected security property:

1. **nym_auth issuer and device signatures.** Both attestation paths verify the real COSE `Sig_structure` under the leaf Document Signer key before constructing a usable witness: native `attestation.rs:234-265` and config `pattern/witness.rs:123-155`. The prover job separately verifies the device signature over `DeviceAuthentication` (`presenter/proving.rs:213-228`, `pattern/present.rs:136-148`). The presentation layer also verifies every host-returned signature against the exact `Sign` input and holder key (`siros-presentation/src/respond/sign.rs:120-128,150-170`).

2. **KB-JWT construction and holder-signature validation.** `siros-sdjwt/src/key_binding.rs:107-151` computes `sd_hash` over the exact compact presentation (including its trailing tildes), serializes `iat`, `aud`, and `nonce`, and rejects extra-claim collisions. `siros-presentation/src/respond/prepare.rs:48-52,202-222` uses the correct redirect/DC API audience and request nonce. A host cannot substitute a signature for another input or key because of the A5 check above.

3. **mdoc digest and DeviceAuthentication binding.** Every present `IssuerSignedItemBytes` digest is checked against the MSO (`siros-mdoc/src/mdoc.rs:234-252`). Responses carry only selected issued items and verbatim `issuerAuth` (`disclosure.rs:104-158`). Device signing input binds the SessionTranscript, doctype, device namespaces, and algorithm (`device.rs:87-119`), and the handover includes the request nonce, response endpoint, and encryption-key thumbprint (`siros-oid4vp/src/handover.rs:32-73`).

4. **Issuer trust-store path validation.** The trust crate does more than walk certificates: it checks validity and processed critical extensions (`siros-trust/src/path.rs:164-176`), CA/basicConstraints, `keyCertSign`, and path length (`path.rs:241-256`), issuer names and actual ECDSA signatures (`path.rs:257-275`, `certificate.rs:342-365`). Direct trust applies only to a byte-identical, currently valid store certificate after the same path checks (`path.rs:139-145`). Store entries, not request-supplied roots, determine anchors for query admission (`admitted.rs:68-76`). No self-signed request certificate becomes an issuer anchor merely because it appeared in `x5c`.

5. **Verifier request trust boundary.** OID4VP verifies request signatures with the key bound by each Client Identifier Prefix (`intake/signature.rs:44-132`), checks outer/inner client IDs (`intake/redirect.rs:88-105`), and verifies signed DC API `expected_origins` (`intake/request.rs:65-73`). X.509 chain validation is explicitly a host trust effect, not accidentally skipped in this crate: `KeyMaterial::X509Chain` is passed with the bound leaf after signature verification (`intake/trust.rs:24-39`, `signature.rs:137-149`).

6. **Response JWE key validation and encryption.** Encryption-key selection requires `alg = ECDH-ES`, an absent/`enc` use, and a valid P-256 point (`intake/request.rs:207-261`, `jose.rs:130-170`). JWE uses direct ECDH-ES, a fresh ephemeral key and 96-bit IV, the correct Concat KDF, and the encoded protected header as AES-GCM AAD (`response/jwe.rs:44-87`, `response/aead.rs:25-43,78-106`). Empty `apu`/`apv` is permitted by final OpenID4VP 1.0 §8.3; the request nonce is bound by the presentation and handover rather than required in the KDF.

7. **COSE response encryption.** The recipient algorithm, outer content algorithm, KDF context, empty PartyU/PartyV, recipient protected header, and `Encrypt` AAD structure are constructed consistently (`response/cose.rs:29-116`). AES-GCM key sizes and IV generation are shared with the JWE path.

8. **`request_uri` data minimization.** The core performs no network operation and only emits an HTTPS `RequestObject` effect (`intake/reference.rs:16-38`). GET carries no credential. POST contains only `wallet_metadata` and a fresh 128-bit `wallet_nonce`, and the returned signed request must echo that nonce (`reference.rs:61-97`, `redirect.rs:99-103`). Public-address, no-redirect, timeout, and other SSRF defenses are explicit host/F5 responsibilities (`docs/wallet-core-architecture.md:353-357`), so the core alone is not evidence of a complete SSRF implementation.

9. **Seed-to-commitment binding on every proof.** `OpenedSeed::open` requires `SHA-256(secret_seed) == ssc` (`attestation.rs:401-411`), and both `Answer::new` paths run it for each use before a `ProofJob` can exist (`presenter/answer.rs:53-71`, `pattern/answer.rs:42-60`). The prover job verifies the device signature again. `SecretSeed` and `OpenedSeed` have redacted `Debug` implementations and zeroizing storage. The receipt helper's fail-open behavior therefore does **not** permit a proof with a mismatched seed.

10. **Undisclosable attributes in the actual response.** Ordinary non-ZKP queries reject the nym_auth credential types entirely (`siros-presentation/src/matching.rs:339-342`). ZKP envelopes contain only the issuer certificate and proof time, with the pseudonym/assertion results separately emitted (`presenter/proving.rs:245-269`). No birth date, SSC, PSC, or seed is inserted into a proof presentation. The registration/`Debug` exception is the MEDIUM finding above.

11. **SD-JWT disclosure selection.** Disclosure processing rejects repeated digests, unreferenced disclosures, reserved names, and claim-name collisions (`siros-sdjwt/src/process.rs:54-68,78-85,108-152`). Selection follows each pointer's ancestors and descendants with deduplication (`select.rs:27-44,47-75`), and an empty pointer set emits no disclosures.

12. **Transaction-data/TS12 binding.** Entries retain the exact base64url string received (`entry.rs:17-27,88-97`). `Binding::kb_jwt_claims` hashes that exact string, uses one accepted algorithm, and places the hashes in the same signed KB-JWT as the presentation (`output.rs:83-104`). TS12 also binds `jti`, `response_mode`, and `amr`. The chosen offer and credential/entry binding are covered by the plan digest and rechecked during selection (`plan/digest.rs:62-80`, `respond/selection.rs:121-178`). Altering the entry changes the required hash rather than going undetected.

13. **Strict parser properties that are present.** CBOR rejects indefinite lengths, floats, reserved/simple values, invalid UTF-8, excessive nesting, truncation, and trailing bytes (`siros-codec/src/cbor.rs:205-217,263-331,372-381`). Lengths are checked before allocation and recursion is depth-limited. The HIGH finding is specifically semantic/canonical key handling, not an indefinite-length or trailing-byte bypass.

14. **DCQL selection.** Every requested claim must resolve, `values` restricts candidates without selecting additional claims, the first satisfiable claim set wins, and required credential sets are enforced (`siros-dcql/src/eval.rs:163-249`). mdoc pointers require exactly `[namespace, element]` (`path.rs:286-298`).

15. **Verifier-side ZKP trust and statement rebuilding.** The verifier uses its own `trust_anchors`, clock, query, session, and verifier ID, then validates the presented signer certificate and rebuilds the statement before invoking the backend (`siros-zkp-catalogues/src/verify.rs:269-322`). It does not accept a trust anchor from the presentation.

## Boundary observations, not counted as findings

- **Ordinary SD-JWT and mdoc issuer signatures are not verified by the wallet's ordinary presentation path.** `siros-sdjwt/src/lib.rs:11-13` explicitly leaves issuer-JWT signature verification to the caller, and `siros-mdoc` exposes verification as an opt-in helper. The relying party must still verify the issuer JWS/COSE signature; the nym_auth wallet path does perform it. I did not count this as a remote presentation exploit because the reviewed flow produces a presentation for a relying party rather than accepting one, and no signature-skipping branch was found. If untrusted wallet-state mutation is in scope, issuer verification belongs at credential ingestion and would be a structural hardening task.
- **Proof backends are a trust boundary.** The core constructs statements, pins system artifacts, and invokes `Prover`/`ProofVerifier`; the internal correctness of external Longfellow/Vega circuit implementations was not re-audited.
- **ECDSA low-S is not normalized or required by these paths.** Verification uses the RustCrypto implementations and exact algorithm/key matching. No low-S-based signature bypass was identified in the reviewed JOSE/COSE protocols; no finding is raised solely for accepting a mathematically valid high-S signature.
