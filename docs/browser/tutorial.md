# Tutorial: present your first credential

In this tutorial, you build a web page that runs the wallet engine. The page presents a test
credential to a small verifier on your computer. At the end, the verifier prints the two claims it
received.

You write three files:

- `server.mjs`, a Node.js server that serves your page and plays the verifier;
- `index.html`, the page;
- `wallet.js`, the wallet code. It grows at each step.

The engine's built-in demo host plays the wallet's user. It holds a test PID and accepts every
request. In your own wallet, your screens and keys take its place.

## Before you begin

You need:

- Node.js 18 or later;
- Chromium or Google Chrome. This tutorial was tested in headless Chromium;
- the package `@sirosfoundation/siros-wallet-core`, from npm or from your own build. To build it,
  follow [Build the packages from source](how-to/build-from-source.md).

## Step 1: Create the project

1. Create a directory, and install the package in it:

   ```sh
   mkdir wallet-tutorial
   cd wallet-tutorial
   npm init -y
   npm install @sirosfoundation/siros-wallet-core
   ```

   If you built the package yourself, install your build directory instead:

   ```sh
   npm install ../siros-wallet-core/target/npm-pkg
   ```

2. List the package's files:

   ```sh
   ls node_modules/@sirosfoundation/siros-wallet-core
   ```

You see the engine's JavaScript module and its WebAssembly binary, among other files:

```text
engine_adapter_wasm_bg.wasm
engine_adapter_wasm.d.ts
engine_adapter_wasm.js
```

## Step 2: Start the verifier

The verifier asks for the given name and the family name of a PID. Its request is unsigned. The
request names the verifier by the address that receives the answer. OpenID4VP 1.0 calls this the
`redirect_uri` client identifier prefix.

The verifier's address is `https://verifier.example`. Your computer has no certificate for that
name, so in Step 4 the page sends the verifier's requests to this server.

1. Create `server.mjs` with this content:

   ```js
   import { createServer } from "node:http";
   import { readFile } from "node:fs/promises";
   import { createHash, createPublicKey, randomBytes, verify } from "node:crypto";

   const PORT = 8765;
   const RESPONSE_URI = "https://verifier.example/response";
   const CLIENT_ID = `redirect_uri:${RESPONSE_URI}`;
   const ENGINE = "node_modules/@sirosfoundation/siros-wallet-core";
   const FILES = {
     "/": ["index.html", "text/html"],
     "/wallet.js": ["wallet.js", "text/javascript"],
     "/engine/engine_adapter_wasm.js": [`${ENGINE}/engine_adapter_wasm.js`, "text/javascript"],
     "/engine/engine_adapter_wasm_bg.wasm": [`${ENGINE}/engine_adapter_wasm_bg.wasm`, "application/wasm"],
   };
   const nonces = new Map();

   // A request for the given name and the family name of a PID.
   function requestLink() {
     const state = randomBytes(16).toString("base64url");
     const nonce = randomBytes(16).toString("base64url");
     nonces.set(state, nonce);
     const query = {
       credentials: [{
         id: "pid",
         format: "dc+sd-jwt",
         meta: { vct_values: ["urn:eudi:pid:1"] },
         claims: [{ path: ["given_name"] }, { path: ["family_name"] }],
       }],
     };
     return "openid4vp://?" + new URLSearchParams({
       client_id: CLIENT_ID,
       response_type: "vp_token",
       response_mode: "direct_post",
       response_uri: RESPONSE_URI,
       state,
       nonce,
       dcql_query: JSON.stringify(query),
     });
   }

   const decode = (part) => JSON.parse(Buffer.from(part, "base64url").toString());

   // Checks that the holder's key signed the presentation for this request.
   // Answers the disclosed claims.
   function verifyPresentation(presentation, nonce) {
     const parts = presentation.split("~");
     const [header, payload, signature] = parts.pop().split(".");
     const [issuerSigned, ...disclosures] = parts;
     const holderKey = createPublicKey({ key: decode(issuerSigned.split(".")[1]).cnf.jwk, format: "jwk" });
     const signed = verify("sha256", Buffer.from(`${header}.${payload}`),
       { key: holderKey, dsaEncoding: "ieee-p1363" }, Buffer.from(signature, "base64url"));
     const binding = decode(payload);
     const sdHash = createHash("sha256").update(parts.join("~") + "~").digest("base64url");
     if (!signed || binding.nonce !== nonce || binding.aud !== CLIENT_ID || binding.sd_hash !== sdHash) {
       throw new Error("the key binding does not verify");
     }
     return Object.fromEntries(disclosures.map((disclosure) => decode(disclosure).slice(1)));
   }

   async function receive(request) {
     let body = "";
     for await (const chunk of request) body += chunk;
     const form = new URLSearchParams(body);
     const [presentation] = JSON.parse(form.get("vp_token")).pid;
     return verifyPresentation(presentation, nonces.get(form.get("state")));
   }

   createServer(async (request, response) => {
     const path = new URL(request.url, "http://localhost").pathname;
     if (path === "/verifier/link") {
       response.end(requestLink());
     } else if (path === "/verifier/response" && request.method === "POST") {
       try {
         console.log("The verifier received:", await receive(request));
         response.setHeader("content-type", "application/json");
         response.end("{}");
       } catch (error) {
         console.log("The verifier refused the response:", error.message);
         response.statusCode = 400;
         response.end();
       }
     } else if (FILES[path]) {
       const [file, type] = FILES[path];
       response.setHeader("content-type", type);
       response.end(await readFile(file));
     } else {
       response.statusCode = 404;
       response.end();
     }
   }).listen(PORT, () => console.log(`Open http://localhost:${PORT}/`));
   ```

   The verifier checks the holder's signature, the nonce, the audience and the hash of the
   disclosures. A production verifier also checks the issuer's signature and trust.

2. Start the server, and leave it running:

   ```sh
   node server.mjs
   ```

The terminal shows:

```text
Open http://localhost:8765/
```

If port 8765 is in use, change `PORT`, and use your port in the steps that follow.

## Step 3: Load the engine

1. Create `index.html` with this content:

   ```html
   <!doctype html>
   <html lang="en">
   <head>
     <meta charset="utf-8">
     <title>Wallet tutorial</title>
     <script type="importmap">
       { "imports": { "@sirosfoundation/siros-wallet-core": "/engine/engine_adapter_wasm.js" } }
     </script>
     <script type="module" src="/wallet.js"></script>
   </head>
   <body>
     <pre id="log"></pre>
   </body>
   </html>
   ```

   The import map lets `wallet.js` import the package by its name, as a bundler would.

2. Create `wallet.js` with this content:

   ```js
   import init, { WasmEngine } from "@sirosfoundation/siros-wallet-core";

   const log = (line) => (document.querySelector("#log").textContent += line + "\n");

   await init();
   log("The engine is loaded.");
   ```

   `init` fetches the WebAssembly binary from beside the JavaScript module, and compiles it.

3. Open `http://localhost:8765/` in your browser.

The page shows:

```text
The engine is loaded.
```

## Step 4: Build the engine

The engine performs no effect itself. Your page gives it each one as a callback:

- `fetch` sends the engine's HTTP requests;
- `host` answers the questions for the user and the keys. Here, `"mini"` selects the built-in demo
  host;
- `wording` holds the texts of the consent screens, in MessageFormat 2;
- `pdp` decides which verifiers to trust. This one trusts every verifier;
- `onNotification` receives the progress and the result of each flow.

1. Add this code to the end of `wallet.js`:

   ```js
   // The texts of the consent screens. The demo host accepts the screens without showing them.
   const wording = `@locale en
   ---

   [openid4vp.wallet]
   deny = Cancel
   share = Share
   none = None
   credential = Credential
   request_title = Share your data
   yes = Yes
   no = No
   claim = claim
   null = None
   text = {$value}
   bytes = {$length} bytes
   label = {$label}
   `;

   // Sends the engine's HTTP requests. The verifier's requests go to the local server.
   async function engineFetch(request) {
     const url = request.url.replace("https://verifier.example/", `${location.origin}/verifier/`);
     const headers = new Headers();
     for (let i = 0; i + 1 < request.headers.length; i += 2) {
       headers.append(request.headers[i], request.headers[i + 1]);
     }
     const response = await fetch(url, {
       method: request.method,
       headers,
       body: request.body.length > 0 ? new Uint8Array(request.body) : undefined,
     });
     const flat = [];
     response.headers.forEach((value, name) => flat.push(name, value));
     const body = Array.from(new Uint8Array(await response.arrayBuffer()));
     return { status: response.status, headers: flat, body };
   }

   const engine = new WasmEngine({
     fetch: engineFetch,
     host: "mini",
     wording: { locales: ["en"], sources: [wording] },
     pdp: { evaluate: async () => ({ trusted: true }) },
     onNotification: (text) => {
       const message = JSON.parse(text);
       if (message.method === "wmp.flow.progress") log(`Step: ${message.params.step}`);
       if (message.method === "wmp.flow.complete") log(`Result: ${JSON.stringify(message.params.result)}`);
     },
   });
   log("The engine is ready.");
   ```

2. Reload the page.

The page shows:

```text
The engine is loaded.
The engine is ready.
```

## Step 5: Open a session

Your page talks to the engine in the Wallet Messaging Protocol (WMP). Each call names a method and
its parameters. A session comes first, and each flow runs in a session.

1. Add this code to the end of `wallet.js`:

   ```js
   const session = await engine.request("wmp.session.create", {
     wmp: { version: "0.1" },
     capabilities_offered: { flows: { max_concurrent: 1 } },
   });
   log(`Session: ${session.wmp.session_id}`);
   ```

2. Reload the page.

The page adds a line with the session's identifier:

```text
Session: ses-1147dbcced6be9ec9fe981aef270e812
```

Your identifier differs.

## Step 6: Present the credential

A verifier usually shows its request link as a QR code. Here, your page fetches the link from the
server.

1. Add this code to the end of `wallet.js`:

   ```js
   const link = await (await fetch("/verifier/link")).text();
   try {
     await engine.request("wmp.flow.start", {
       wmp: { version: "0.1", session_id: session.wmp.session_id },
       flow_id: crypto.randomUUID(),
       flow_type: "oid4vp",
       params: link,
     });
   } catch (error) {
     log(`The flow failed: ${JSON.stringify(error)}`);
   }
   ```

2. Reload the page.

The page shows each step of the flow, then its result:

```text
Step: parsing_request
Step: request_parsed
Step: evaluating_verifier_trust
Step: trust_evaluated
Step: credential_selection
Step: submitting_response
Result: {"answer_error":null,"credential_ids":["mini-pid"],"dc_api_response":null,"presented":true,"redirect_uri":null,"response_code":null}
```

The terminal of the server shows the claims that the verifier received:

```text
The verifier received: { given_name: 'Alice', family_name: 'Smith' }
```

## What you did

- You loaded the engine into a page, and built it over your callbacks.
- You opened a WMP session, and started a presentation flow from a verifier's link.
- The engine read the request, asked your trust decision, and built the consent screens. It sent
  the presentation once the demo host consented.

## Next steps

- Replace the demo host with your screens and keys:
  [Connect your wallet's screens and keys](how-to/connect-screens-and-keys.md).
- Give the engine the credentials your wallet holds:
  [Register the credentials your wallet holds](how-to/register-credentials.md).
- Replace the permissive trust decision:
  [Decide which issuers and verifiers to trust](how-to/decide-trust.md).
- Learn what happened inside the engine:
  [How the browser engine works](explanation.md).
