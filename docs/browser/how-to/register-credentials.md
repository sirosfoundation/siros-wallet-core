# Register the credentials your wallet holds

After initializing the browser package, create one matcher for the unlocked account.
Use a stable local ID for each credential instance. Keep the credential and its
response, configuration, type metadata and issuer display in separate fields.
The core handles the presentation formats and metadata resolution.

```ts
import { createMatcher } from "@sirosfoundation/siros-wallet-core";
import type { LiveWallet, MatchDocuments, StoredCredential } from "@sirosfoundation/siros-wallet-core";

declare function currentWallet(): Promise<LiveWallet>;
declare const stored: StoredCredential[];
declare const documents: MatchDocuments;

const matcher = createMatcher();
matcher.register(stored, documents);

export async function search(query: string) {
  return matcher.match(query, await currentWallet());
}

export async function wallet() {
  return matcher.read(await currentWallet());
}
```

Use `matcher.update(record, documents)` for one replacement and `matcher.remove(id)`
on withdrawal. The optional document set carries original fetched text by VCT for
types and by HTTPS URL for TS12 display documents. Refresh affected registrations
when referenced documents change. Release the matcher with `matcher.free()` on
lock or account change.

In `currentWallet()`, recheck status and key access for every instance. For a usable
signing key, supply `{id, status: "signature", key_id, algorithm}`. Missing instances
have unknown status. Supply the wallet's wording and issuer trust store in `settings`.
For transaction requests, PaSO formats the payment during matching. Import `wording`
from `@sirosfoundation/siros-wallet-core/wording.js` and supply the same
`settings.wording = wording(navigator.languages)` for discovery and presentation.
Include payment metadata and live risk signals when applicable. Enable proofs only
for a wallet that can supply the seed and prover callbacks.

`search` returns the complete candidate list for each query, a separate `satisfiable`
flag and typed omissions. Use `matchDcApi(protocol, data, origin, current)` to include
transaction data and verifier metadata. Use the original request in `wallet.present`
for actual approval. The [wallet callback](../reference/callbacks.md) runs again
after authentication so the engine can recheck the selected instances.
