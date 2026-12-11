# Receive credentials from an issuer

This guide takes a Credential Offer, receives the credentials it offers, and stores them.

Before you start, you need an engine whose host gives `sign`, `signingKey`, `txCode` and
`openAuthorization`, and whose config gives `onNotification`. Follow
[Connect your wallet's screens and keys](connect-screens-and-keys.md).

## Steps

1. Create a WMP session that offers flows, and keep its identifier.
2. Collect each flow's completion from `onNotification`, by `flow_id`.
3. Start an `oid4vci` flow with the offer, as the issuer gave it: an
   `openid-credential-offer://` link, or the offer object.
4. For an authorization-code grant, add `redirect_uri`: the page address where the authorization
   server returns. The call then resolves once your `openAuthorization` has opened the login page.
   Follow [Resume a flow after a page reload](resume-after-reload.md) to complete it.
5. Read the completion's `credentials`. Store each one with the identifier of the key it binds:
   the `kid` that your `signingKey` answered for the entry's `credential_configuration_id`.
6. Read the completion's `failures`, and tell the user which credentials the issuer refused.

```ts
import type { WasmEngine } from "@sirosfoundation/siros-wallet-core";

declare const engine: WasmEngine;
declare const sessionId: string;
declare const completions: Map<string, unknown>; // filled by onNotification from wmp.flow.complete
declare function store(credential: IssuedCredential): Promise<void>;

interface IssuedCredential {
  credential_configuration_id: string;
  format: string; // the format of the configuration in the issuer metadata
  credential: string;
  notification_id?: string;
}

interface IssuanceResult {
  credentials: IssuedCredential[];
  failures?: { credential_configuration_id: string; error: string }[];
}

export async function receive(offer: string | object): Promise<IssuanceResult | null> {
  const flowId = crypto.randomUUID();
  await engine.request("wmp.flow.start", {
    wmp: { version: "0.1", session_id: sessionId },
    flow_id: flowId,
    flow_type: "oid4vci",
    params: offer,
  });
  const result = completions.get(flowId) as IssuanceResult | undefined;
  if (result === undefined) return null; // an authorization-code grant completes after the redirect
  for (const issued of result.credentials) await store(issued);
  return result;
}
```

A failed issuance rejects `engine.request` with the error object `{code, message, data}`. The code
is `-31006`, and `data.reason` names the cause.

## Choose the credentials of an offer

An offer can hold several credential configurations.

- To issue a subset, start with the object form, and name the subset in
  `selected_credential_configuration_ids`.
- To let the user choose, set the policy `issuanceSelection: "user_selects"`, and give the host's
  `credentialSelection` callback.

## Confirm the credentials to the issuer

The issuer may ask the wallet to confirm each credential. Its completion entry then holds a
`notification_id`.

1. Offer the `credential_notification` capability when you create the session.
2. Within 300 seconds of the completion, start a `credential_notification` flow:

```ts
import type { WasmEngine } from "@sirosfoundation/siros-wallet-core";

declare const engine: WasmEngine;
declare const sessionId: string;

export async function confirm(issuanceFlowId: string, notificationId: string, accepted: boolean) {
  await engine.request("wmp.flow.start", {
    wmp: { version: "0.1", session_id: sessionId },
    flow_id: crypto.randomUUID(),
    flow_type: "credential_notification",
    params: {
      issuance_flow_id: issuanceFlowId,
      notification_id: notificationId,
      event: accepted ? "credential_accepted" : "credential_failure",
    },
  });
}
```

[WMP methods, notifications and errors](../reference/methods.md#oid4vci-receive-credentials) lists
every start parameter and every member of the completion.
