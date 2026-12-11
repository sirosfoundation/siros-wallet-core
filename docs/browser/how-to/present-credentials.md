# Present credentials to a verifier

This guide answers a verifier's request with the credentials your wallet holds.

Before you start, you need an engine whose host gives the four standard-flow callbacks, and whose
config gives `onNotification`. Follow
[Connect your wallet's screens and keys](connect-screens-and-keys.md).

## Present from a link

A verifier shows an `openid4vp://` link, often as a QR code.

1. Start an `oid4vp` flow with the link as `params`.
2. Read the flow's completion from `onNotification`.
3. Tell the user the outcome: `presented`, `declined` or `refused`.

```ts
import type { WasmEngine } from "@sirosfoundation/siros-wallet-core";

declare const engine: WasmEngine;
declare const sessionId: string;
declare const completions: Map<string, unknown>; // filled by onNotification from wmp.flow.complete

interface PresentationResult {
  presented?: boolean;
  credential_ids?: string[];
  declined?: boolean;
  refused?: boolean;
  reason?: string;
  dc_api_response?: unknown;
}

export async function present(params: string | object): Promise<PresentationResult> {
  const flowId = crypto.randomUUID();
  await engine.request("wmp.flow.start", {
    wmp: { version: "0.1", session_id: sessionId },
    flow_id: flowId,
    flow_type: "oid4vp",
    params,
  });
  return completions.get(flowId) as PresentationResult;
}
```

When the verifier answers with a `redirect_uri`, the engine opens it through your
`openAuthorization`.

## Present through the Digital Credentials API

1. Start an `oid4vp` flow with an object: the request's data, and `origin`. Pass the caller's
   origin as the browser reported it.
2. Hand the completion's `dc_api_response` back to the Digital Credentials API.

```ts
declare function present(params: object): Promise<{ dc_api_response?: unknown }>;
declare function respond(data: unknown): void; // your channel back to the API's caller

export async function answerDigitalCredentialsRequest(data: object, origin: string) {
  const result = await present({ ...data, origin });
  respond(result.dc_api_response);
}
```

## Read the outcome

| Completion | Meaning |
| --- | --- |
| `presented: true` | The verifier received the credentials named in `credential_ids`. |
| `declined: true` | The user declined. The verifier received `access_denied`. |
| `refused: true` | The wallet refused the request. `reason` names why. `dismissed: true` marks a refusal that the user kept from the verifier. |

A failed flow rejects `engine.request` with `-31006`. `data.reason` names the cause.

## Find out which flow ran

A request outside the standard flow restarts on the legacy flow, before any reply. The progress
step `legacy_path` reports it, and its `payload.reason` names the rule. The legacy flow asks your
host's `match`, `consent` and `vp`.
[WMP methods, notifications and errors](../reference/methods.md#wmpflowprogress) lists each reason.
