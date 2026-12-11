# Register the credentials your wallet holds

This guide gives the standard presentation flow the credentials your wallet holds. Your host's
`wallet` callback answers them at the start of each presentation.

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
2. At each `wallet` ask, call `registerCredential` for each stored credential, with the trust
   store and the current time.
3. Answer every form in `registered`.
4. Leave out a credential whose answer is `{unusable}` or `null`.
5. Leave out each credential that your status check revokes.

```ts
import { registerCredential } from "@sirosfoundation/siros-wallet-core";
import type { RegisteredCredential, StoredCredential } from "@sirosfoundation/siros-wallet-core";

declare function heldCredentials(): Promise<StoredCredential[]>;
declare function revoked(credential: StoredCredential): Promise<boolean>; // your status check
declare function issuerTrustStore(): Promise<string | undefined>;
declare function report(id: string, problem: string): void;

export async function registeredCredentials(): Promise<RegisteredCredential[]> {
  const trustStore = await issuerTrustStore();
  const now = Math.floor(Date.now() / 1000);
  const forms: RegisteredCredential[] = [];
  for (const credential of await heldCredentials()) {
    if (await revoked(credential)) continue;
    const registration = registerCredential(credential, trustStore, now);
    if (registration === null) continue;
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

`registerCredential` throws a string for a malformed credential, such as one with a member that
`StoredCredential` does not declare.

[The engine and its configuration](../reference/engine.md#registercredentialcredential-truststore-now)
describes each answer and each registered form.
