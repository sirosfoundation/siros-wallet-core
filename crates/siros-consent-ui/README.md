# siros-consent-ui

Wallet-side consent UI projection over `siros-openid4vp`'s common `ConsentPlans` structure.

Both DC-API (`siros-credman`) and the Wallet UI (`siros-consent-ui`) consume the exact same
`ConsentPlans` / `ConsentPlan` / `ConsentSlot` / `CredentialOption` structure produced by
`siros-openid4vp`:

- Wraps a `ConsentPlan` with an authenticated `VerifierBlock` (from
  `siros_openid4vp::authenticate::Authenticated`) into `WalletConsent { verifier, ui_labels, slots }`.
- Supports DC-API / Credential Manager picker handoff (`WalletConsent::from_handoff`) sharing the
  exact `RecordId`s emitted by the matcher.
- Validates UI selections (`WalletConsent::select` and `WalletConsent::select_ids`) into a
  `WalletConsentSelection` ready for `siros_openid4vp::resolve::Prepared::prepare`.
- Serializes the exact PaSO-style JSON wire contract for Web/Kotlin/Swift UIs, encoding styled
  `RichText` spans with UTF-16 code-unit offsets, keeping `security_hint` plain, and preserving
  exact RFC 8259 numeric literals.

Excluded from every WASM matcher build in `xtask/builds.json`.
