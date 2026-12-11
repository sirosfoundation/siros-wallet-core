# Resume a flow after a page reload

An authorization-code grant sends the user to the authorization server's login page. The server
returns to your page in a new page load. This guide completes the issuance in that new page.

Before you start, you need:

- an engine whose host's `openAuthorization` navigates to the URL it receives;
- the address of the page that the authorization server returns to, as `redirect_uri`.

## 1. Give the engine storage that outlives the page

Give the config a `kv` over `sessionStorage`. The engine keeps the WMP session's record and the
grant's stash in it. Drop each entry once its time to live passes.

```ts
import type { FlowStash } from "@sirosfoundation/siros-wallet-core";

export const kv: FlowStash = {
  async get(key) {
    const stored = sessionStorage.getItem(`engine:${key}`);
    if (stored === null) return null;
    const { value, expires } = JSON.parse(stored) as { value: string; expires: number | null };
    if (expires !== null && expires < Date.now()) {
      sessionStorage.removeItem(`engine:${key}`);
      return null;
    }
    return value;
  },
  async put(key, value, ttlSecs) {
    const expires = ttlSecs === undefined ? null : Date.now() + ttlSecs * 1000;
    sessionStorage.setItem(`engine:${key}`, JSON.stringify({ value, expires }));
  },
  async del(key) {
    sessionStorage.removeItem(`engine:${key}`);
  },
};
```

## 2. Save the session before the page leaves

1. Create the session, and save its `wmp.session_id` and its `resumption_token`.
2. Choose the flow's `flow_id`, and save it.
3. Start the `oid4vci` flow with the offer and your `redirect_uri`.

```ts
import type { WasmEngine } from "@sirosfoundation/siros-wallet-core";

declare const engine: WasmEngine;
declare const offer: string;

const session = (await engine.request("wmp.session.create", {
  wmp: { version: "0.1" },
  capabilities_offered: { flows: { max_concurrent: 1 } },
})) as { wmp: { session_id: string }; resumption_token: string };
const flowId = crypto.randomUUID();
sessionStorage.setItem("pending-issuance", JSON.stringify({
  sessionId: session.wmp.session_id,
  resumptionToken: session.resumption_token,
  flowId,
}));
await engine.request("wmp.flow.start", {
  wmp: { version: "0.1", session_id: session.wmp.session_id },
  flow_id: flowId,
  flow_type: "oid4vci",
  params: { credential_offer: offer, redirect_uri: `${location.origin}/issued` },
});
```

## 3. Complete the grant after the reload

1. Build the engine over the same `kv`.
2. Call `wmp.session.resume` with the saved session, and save the new `resumption_token`.
3. If the resume rejects with `-31000` or `-31001`, create a new session.
4. Read `code`, `state` and `iss` from the page's address. Refuse an address with two `iss`
   values.
5. Call `wmp.flow.action` in the session of step 2 or 3, with the saved `flow_id`, the action
   `authorization_complete` and the response.
6. Read the issued credentials from the flow's `wmp.flow.complete`.

The answer's `state` names the waiting flow. In a new session, the engine moves the flow into
that session before it completes the grant.

```ts
import type { WasmEngine } from "@sirosfoundation/siros-wallet-core";

declare const engine: WasmEngine; // built over the same kv

const saved = JSON.parse(sessionStorage.getItem("pending-issuance") ?? "null") as
  | { sessionId: string; resumptionToken: string; flowId: string }
  | null;
if (saved === null) throw new Error("no issuance waits for this page");

let sessionId = saved.sessionId;
try {
  const resumed = (await engine.request("wmp.session.resume", {
    wmp: { version: "0.1" },
    session_id: saved.sessionId,
    resumption_token: saved.resumptionToken,
  })) as { resumed: boolean; resumption_token: string };
  sessionStorage.setItem("pending-issuance", JSON.stringify({ ...saved, resumptionToken: resumed.resumption_token }));
} catch (error) {
  const code = (error as { code?: number }).code;
  if (code !== -31000 && code !== -31001) throw error;
  const created = (await engine.request("wmp.session.create", {
    wmp: { version: "0.1" },
    capabilities_offered: { flows: { max_concurrent: 1 } },
  })) as { wmp: { session_id: string } };
  sessionId = created.wmp.session_id;
}

const response = new URLSearchParams(location.search);
const issuers = response.getAll("iss");
if (issuers.length > 1) throw new Error("the authorization response carries two iss values");
await engine.request("wmp.flow.action", {
  wmp: { version: "0.1", session_id: sessionId },
  flow_id: saved.flowId,
  action: "authorization_complete",
  params: {
    code: response.get("code") ?? "",
    state: response.get("state") ?? "",
    ...(issuers.length === 1 ? { iss: issuers[0] } : {}),
  },
});
sessionStorage.removeItem("pending-issuance");
```

The grant's stash lives for 600 seconds. A user who returns later starts the issuance again.

[WMP methods, notifications and errors](../reference/methods.md#errors) lists the errors of a
resume: `-31000` and `-31001`.
