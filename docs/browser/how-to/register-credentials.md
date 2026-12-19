# Register the credentials your wallet holds

This guide gives the presentation core the credentials your wallet holds. Your host's
`wallet` callback answers them at flow start and again after authentication.

Before you start, you need:

- the package, loaded with `await init()`;
- each credential as the issuer delivered it, with the metadata your wallet resolved;
- the issuers' trust store, as siros-trust's JSON record, when your wallet keeps one.

## Steps

1. Store each credential as a `StoredCredential`:
   - `id`: your wallet's identifier of the credential;
   - `format`: `dc+sd-jwt`, `vc+sd-jwt` or `mso_mdoc`;
   - `data`: the compact SD-JWT, or the base64url of the mdoc;
   - `key_id`: the identifier of the key that the credential binds;
   - the resolved metadata, each as JSON text: `type_metadata`, `extends`, `issuer_display`,
     `configuration` and `response`.
2. At each `wallet` ask, check status and key availability again.
3. Call `registerCredentials` once with the available records, trust store and current time.
4. Answer every form in `registered`. Leave out `{unusable}` and `null` results.

```ts
import { registerCredentials } from "@sirosfoundation/siros-wallet-core";
import type { RegisteredCredential, StoredCredential } from "@sirosfoundation/siros-wallet-core";

declare function heldCredentials(): Promise<StoredCredential[]>;
declare function available(credential: StoredCredential): Promise<boolean>; // status and key access
declare function issuerTrustStore(): Promise<string | undefined>;
declare function report(id: string, problem: string): void;

export async function registeredCredentials(): Promise<RegisteredCredential[]> {
  const trustStore = await issuerTrustStore();
  const held: StoredCredential[] = [];
  for (const credential of await heldCredentials()) {
    if (await available(credential)) held.push(credential);
  }
  const rows = registerCredentials(held, trustStore, Math.floor(Date.now() / 1000));
  const forms: RegisteredCredential[] = [];
  for (const [index, registration] of rows.entries()) {
    const credential = held[index];
    if (!credential || registration === null) continue;
    if ("unusable" in registration) {
      report(credential.id, registration.unusable);
      continue;
    }
    forms.push(...registration.registered);
    for (const refused of registration.refused ?? []) report(credential.id, `${refused.form}: ${refused.reason}`);
  }
  return forms;
}
```

`registerCredentials` throws a string for a malformed credential, such as one with a member that
`StoredCredential` does not declare.

[The engine and its configuration](../reference/engine.md#registercredentialcredential-truststore-now)
describes each answer and each registered form.
