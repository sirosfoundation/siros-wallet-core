# siros-consent-ui

A wallet app shows its own consent screen for a request by URI, and for a Credential Manager set
that needs the wallet's display. This crate builds that screen from the core's consent plans, the
authenticated Verifier and the wallet's labels. It writes the screen as JSON for the app's UI. The
End-User's choice goes back to the plan. `Prepared::prepare` takes its record ids.

## Usage

```toml
[dependencies]
siros-consent-ui = { git = "https://github.com/sirosfoundation/siros-wallet-core" }
```

The app builds the `VerifierBlock` once `Pending::authenticate` returns, before `Match::run`. A
`VerifierError::Rule` refuses the request through `Route::refusal`. Every wallet then gives the same
answer, whatever credentials it holds (OpenID4VP 1.0 §15.9). A `VerifierError::Resolve` is the
wallet's own fault.

The app then opens the plan that holds Credential Manager's ids and sends its JSON to the UI. It
confirms the ids that the UI returns. `fetched` gives the app's bytes of each https image that the
matcher fetched, by URL.

```rust
use siros_consent_ui::{VerifierBlock, VerifierError, WalletConsent};
use siros_i18n::Context;
use siros_openid4vp::authenticate::Authenticated;
use siros_openid4vp::consent::ConsentPlans;
use siros_openid4vp::refusal::{Refusal, Refused};
use siros_openid4vp::rows::{Env, HttpsUrl};

/// The Verifier's block, or the refusal that the app sends through `Route::refusal`.
fn verifier<'a>(
    authenticated: &'a Authenticated<'_>,
    env: &'a Env,
    context: &Context,
) -> Result<Result<VerifierBlock<'a>, Refused>, Box<dyn std::error::Error>> {
    match VerifierBlock::of(authenticated, env, context) {
        Ok(block) => Ok(Ok(block)),
        Err(VerifierError::Rule(rule)) => Ok(Err(Refused::one(Refusal::new(rule)))),
        Err(VerifierError::Resolve(fault)) => Err(fault.into()),
    }
}

/// The record ids that the End-User confirms on the screen of Credential Manager's plan.
fn screen<'p>(
    verifier: VerifierBlock<'p>,
    plans: &'p ConsentPlans<'p>,
    handed_off: &[&str],
    context: &Context,
    fetched: &dyn Fn(&HttpsUrl) -> Option<&'p [u8]>,
    ui: impl FnOnce(String) -> Vec<String>,
) -> Result<Vec<&'p str>, Box<dyn std::error::Error>> {
    let consent = WalletConsent::from_handoff(verifier, plans, handed_off, context)?;
    let chosen = ui(consent.to_json(fetched)?);
    let chosen: Vec<&str> = chosen.iter().map(String::as_str).collect();
    let ids = consent.plan().select_ids(&chosen)?;
    Ok(ids.into_iter().map(|id| id.as_str()).collect())
}
```

`WalletConsents` shows every plan. The app passes the ids that the UI returns to
`ConsentPlans::with_handoff`, then to that plan's `select_ids`.

## Features

| Feature | Default | Enables |
|---|---|---|
| `styled` | on | siros-i18n's `styled`: a text with a styled span goes as `{ "text", "spans" }`. Without it, every text goes as a string. |

## Wire schema

`WalletConsent::to_json` writes one screen:

```text
{ "verifier": Verifier, "ui_labels": Labels, "slots": [Slot] }
```

`WalletConsents::to_json` writes every plan, the Verifier and the labels once:

```text
{ "verifier": Verifier, "ui_labels": Labels, "plans": [{ "slots": [Slot] }] }
```

A field marked `?` is absent when the core holds no value for it. `[T]` is an array of T.

| Type | Fields |
|---|---|
| Verifier | `type`: `"origin"`, or the Client Identifier Prefix that authenticated the Verifier; `id`: the Origin or the Client Identifier; `name?`: Text, the trust framework's name; `client_name?`: Text, the Verifier metadata's `client_name`: the request's `client_metadata`, which the request alone asserts, or the metadata a `Framework` prefix bound (§5.9.3); `domain?`: the host that the client identifier, the trust framework or the platform authenticates; `icon?`: Image, the wallet's copy of the Verifier metadata's `logo_uri`; `items?`: `[Item]`, the trust framework's facts |
| Labels | label identifiers to Text, in identifier order. `security_hint` is always a string: PaSO View §2 has the wallet show it exactly as provided. |
| Slot | `required`, `multiple`: booleans; `selected`: the positions of the preselected options; `transaction?`: Transaction; `options`: `[Option]` |
| Transaction | `type`; `ui_labels`: Labels; `payment?`: `{ "counterparty": Header, "amount": Header }`; `items`: `[Item]` |
| Header | `id`: Path; `label`, `value`: Text; `value_type?`; `raw?`: Raw |
| Option | `id`: the record id that `select_ids` takes; `credential_id`; `format`; `type`: the credential's type; `card`: Card; `items`: `[Item]` |
| Card | `title`: Text; `subtitle?`, `description?`: Text; `icon`: Image; `background_color?`, `text_color?`: Colour; `background_image?`: Image |
| Item | `id`: Path; `label`: Text; `value?`: Text or Image; `value_type?`; `raw?`: Raw; `items?`: `[Item]` |
| Path | member names as strings and array positions as numbers (OpenID4VP 1.0 §7.1) |
| Raw | `null`, a boolean, a number as written (RFC 8259 §6), or a string |
| Colour | a string in the hexadecimal notation of CSS Color Module Level 4 (§5.2): `"#RRGGBB"` when the colour is opaque, `"#RRGGBBAA"` otherwise |
| Image | `kind`: `"embedded"`, `"pending"` or `"wallet"`, then the kind's fields below |
| Text | a string. Under `styled`, a text with a styled span is `{ "text", "spans": [{ "start", "end", "style" }] }`, `style` one of `bold`, `italic` and `underline`. |

The UI reads an image's kind from `kind` alone, and it draws each kind as follows:

- `embedded`: `data`, an RFC 2397 Data URL of the bytes the core verified; `media`; `width`,
  `height` in pixels. The UI shows these bytes, and it renders an SVG statically (PaSO View §3).
- `pending`: a remote image that phase 2 fetches and verifies. The UI draws a placeholder.
- `wallet`: `media`; `alt_text?`. The wallet stores the image. The app shows its stored copy of the
  icon at the same place of the model: `VerifierBlock::icon`, or a card's `icon` or
  `background_image`.

A span's offsets count UTF-16 code units, and `end` is exclusive. Each run of adjacent spans of a
style makes one span. The spans sort by `start`, then `end`, then style in the order above.

## MSRV and license

Rust 1.89, the workspace's `rust-version`. BSD-2-Clause.
