# Decide which issuers and verifiers to trust

This guide connects the engine's trust questions to your trust service. The engine asks about
each issuer before it accepts a credential, and about each verifier before it answers.

Before you start, you need:

- a trust service that answers whether an entity and its key are trusted, such as an AuthZEN
  policy decision point;
- the issuers' trust store, as siros-trust's JSON record, when your wallet matches a verifier's
  `trusted_authorities`.

## Steps

1. Give the config a `pdp` whose `evaluate` asks your trust service. Each request names:
   - `resource_type`: `credential-issuer` for an issuer, `credential-verifier` for a verifier;
   - `subject`: the issuer's identifier, or the verifier's client identifier;
   - `key_material`: the bytes of the key under evaluation;
   - `mdoc_iacas`: the IACA certificates of an mdoc issuer, each the standard base64 of one DER
     certificate.
2. Answer `{trusted: true}` for a trusted entity, and `{trusted: false}` for any other. Add
   `decision` and `context` when your trust service gives them.
3. Reject when your trust service fails. The engine then fails the issuance, or refuses the
   verifier's request.
4. Give `resolve` when verifiers that a DID identifies may reach your wallet. Answer the DID
   document in `metadata`. The engine asks `evaluate` about the verification method's DID URL,
   encoded as a JSON string in `key_material`. A granting decision must include the DID
   document in `context.trust_metadata`. The core checks the request signature against the
   authorized method in that document.

```ts
import type { EvaluationResponse, Resolution, TrustPdp } from "@sirosfoundation/siros-wallet-core";

declare const trustService: string; // your trust service's base URL

async function ask<T>(path: string, body: unknown): Promise<T> {
  const response = await fetch(`${trustService}${path}`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body),
  });
  if (!response.ok) throw new Error(`the trust service answered HTTP ${response.status}`);
  return (await response.json()) as T;
}

export const pdp: TrustPdp = {
  evaluate: (request) => ask<EvaluationResponse>("/evaluate", request),
  resolve: (request) => ask<Resolution>("/resolve", request),
};
```

## Match the verifiers' trusted authorities

A verifier's query may name the authorities it accepts, in `trusted_authorities`. The standard
flow matches them against each credential's issuer chain.

1. Pass the issuers' trust store to `registerCredential`. Follow
   [Register the credentials your wallet holds](register-credentials.md).
2. Pass the same record in the `wallet` answer's `issuer_trust_store`. It anchors the `x5c` chain
   of a PaSO metadata JWT.

## Check the verifiers' registrations

A verifier may ask for more than its registration allows. Set the policy `registrationPolicy`:

- `"notify"`, the default, records the finding and proceeds;
- `"enforce"` refuses the request with `access_denied` before the user is asked;
- `"off"` skips the check.

[The host's callbacks](../reference/callbacks.md#pdp) gives each trust question in full.
