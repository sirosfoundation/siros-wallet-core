# Upgrade from 0.18

This guide moves a page written for a published release, from 0.2.19 to 0.18.3, to this version.
Each section names a change, and the edit your page needs.

Before you start, list the members of your engine config and of your host. The constructor
refuses some configs that the published releases ran.

## 1. Fix the config that the constructor refuses

The constructor throws for each of these configs. Fix each one that your page has:

1. A present member of another type than its declaration, such as a callback that is no
   function. Remove the member, or give it the declared type.
2. A `kv` that gives some of `get`, `put` and `del`. Give all three, or none.
3. A `policy` with an unknown member or value. The published releases ignored `policy`. Use the
   members and values of [Policies](../reference/policies.md).
4. A host that gives some of `wallet`, `coreConsent`, `authentication` and `act`. Give all four,
   or none.
5. A host that gives one of `seed` and `prove`, or both without the four above. Give both beside
   the four, or neither.

## 2. Mark the user's declines

A rejection with an object whose `declined` member is `true` is the user's decline. The published
releases read every rejection as a failure.

- When the user refuses or cancels, reject with `{ declined: true }`.
- In `signingKey`, a decline sends the key proof without a key. Any other rejection fails the
  issuance.

## 3. Update the `kv`

1. Accept the third argument of `put`, `ttlSecs`: the entry's time to live in seconds, or
   `undefined`. Drop the entry once it passes.
2. Make the store hold the WMP session records too. Their keys start with `wmp:session:`.
3. Let each failure throw or reject. A failed `kv` callback fails the flow or the session
   method. The published releases ignored the failure.

## 4. Update `fetch`

1. Read the request's `redirects` as `"none"`, or `"max:N"` for at most N hops. The published
   releases wrote `"None"` or `"Max(N)"`.
2. Answer a `headers` array of name and value pairs. An odd number of items fails the request.

## 5. Update `now`

1. Answer a finite number of seconds. A `now` that throws, or answers anything else, fails the
   request with `-32603`. The published releases read such an answer as 0.
2. Expect the flows to read `now` too. The published releases dated the flows by `Date.now`.

## 6. Update the flow identifiers and the error codes

1. Read the `txCode` ask's `flow_id` as the started flow. The published releases sent
   `"oid4vci-token"`.
2. Handle the new rejections of `wmp.flow.start`:
   - `-31000` for a start that names a session the engine does not hold. The published releases
     answered `-31005`.
   - `-31001` for a start on an expired session. The published releases ran the flow.

## 7. Migrate presentation callbacks together

Replace `match`, `consent` and `vp` with `wallet`, `coreConsent`, `authentication` and `act`.
The engine handles matching and presentation. Your page returns the option IDs the user
chose on the core's screens. Drop the old selection handle. See
[Connect the consent screens](connect-screens-and-keys.md#3-connect-the-consent-screens).

An issuance-only host can omit all four callbacks. A presentation on such a host fails locally
with `-31006` and `data.reason` equal to `request_wallet unavailable`. For `zkp_req`, also
supply `seed` and `prove`.

## 8. Update your TypeScript

1. Type the config as `WasmEngineConfig`. The published typings declared `any`.
2. Cast each result of `engine.request`, which answers `Promise<unknown>`.
3. Include the `ESNext.Disposable` library, or set `skipLibCheck`. The typings use
   `Symbol.dispose`.

## 9. Register credentials for presentation

`registerCredential` is new to the npm package. It answers `{registered, refused?}` or
`{unusable}`, and it refuses a member that `StoredCredential` does not declare. Follow
[Register the credentials your wallet holds](register-credentials.md).

## 10. Drop `'unsafe-eval'` from your Content Security Policy

The constructor evaluates no code. Remove `'unsafe-eval'` from `script-src`, and keep
`'wasm-unsafe-eval'`. Follow [Run under a strict Content Security Policy](run-under-strict-csp.md).

The [CHANGELOG](https://github.com/sirosfoundation/siros-wallet-core/blob/main/CHANGELOG.md)
lists every change.
