# WMP methods, notifications and errors

The page calls the engine with `engine.request(method, params)`. Each method is a method of the
Wallet Messaging Protocol (WMP). `params` is the object that the method's message carries. Every
`params` holds `wmp.version`, which is `"0.1"`. A method of a flow also names its session in
`wmp.session_id`.

## Methods

| Method | Effect | Result |
| --- | --- | --- |
| `wmp.session.create` | Creates a session, and writes its record to `kv`. | `wmp.session_id`, `capabilities`, `resumption_token` |
| `wmp.session.resume` | Restores a session from `kv` after a reload, and rotates its token. | `resumed`, the new `resumption_token` |
| `wmp.session.close` | Closes the session, and deletes its record. | `null` |
| `wmp.session.authenticate` | Rejects with `-32601`. | |
| `wmp.flow.start` | Runs a flow of the `flow_type` `oid4vci`, `oid4vp` or `credential_notification`. | `flow_id`, `flow_type` |
| `wmp.flow.action` | Resumes an `oid4vci` flow with its authorization response. | `flow_id`, `action`, `status` |
| `wmp.flow.cancel` | Ends a flow. | `flow_id`, `status` |
| `wmp.flow.progress`, `wmp.flow.complete`, `wmp.flow.error` | Notifications from the page. A completion or an error ends the flow's registration. | `null` |

## `wmp.session.create`

| Parameter | Value |
| --- | --- |
| `capabilities_offered.flows` | An object, such as `{max_concurrent: 1}`. Every flow needs it. |
| `capabilities_offered.credential_notification` | An object, such as `{}`. A `credential_notification` flow needs it. |
| `ttl` | The session's lifetime in seconds: 3,600 by default, 86,400 at most. |
| `security.mode` | `tls`, the default and the only mode. |

The engine grants each offered capability that it supports, with its own parameters:

- `flows`: `{max_concurrent: 16}`;
- `credential_notification`: the events `credential_accepted` and `credential_failure`, and the
  `context_ttl_seconds` 300.

The result's `wmp.session_id` and `resumption_token` resume the session after a reload.

## `wmp.session.resume`

| Parameter | Value |
| --- | --- |
| `session_id` | The session to restore. |
| `resumption_token` | The session's latest resumption token. |

The engine reads the session's record from `kv`, and checks its owner, its expiry and the token.
The result holds the next `resumption_token`.

## `wmp.flow.start`

| Parameter | Value |
| --- | --- |
| `flow_id` | The page's identifier of the flow, unique in the session. A start with a `flow_id` already used in the session, live or ended, rejects with `-31006`. |
| `flow_type` | `oid4vci`, `oid4vp` or `credential_notification`. |
| `params` | The flow's start, by `flow_type`: see below. |

The call resolves when the flow ends. An authorization-code grant resolves it once the page has
opened the authorization URL. A failed flow rejects it with `-31006`.

### `oid4vci`: receive credentials

`params` holds the Credential Offer in one of three forms:

- an `openid-credential-offer:` URI, as a string;
- an object with `credential_offer`, that URI, or with `credential_offer_uri`;
- the offer object itself.

The object forms also carry the wallet's choices:

| Member | Value |
| --- | --- |
| `redirect_uri` | Required for an authorization-code grant: where the authorization server returns. |
| `client_id` | The wallet's client identifier. Defaults to `redirect_uri`. |
| `client_key_kid` | The `kid` of the wallet's registered client key. The client assertion's `sign` ask names it. |
| `client_key_alg` | The algorithm of the wallet's registered client key. |
| `selected_credential_configuration_ids` | The configurations to issue. |
| `issuance_selection_policy` | Overrides the policy `issuanceSelection` for this flow. |
| `proof_types` | The key proof types, most preferred first: `jwt` and `attestation`. `jwt` comes first by default. |
| `key_algorithms` | The key algorithms, most preferred first: `ES256` and `ES384`. |

A renewal starts from a previous issuance's completion: `refresh_token`, `dpop_jwk`,
`credential_issuer` and `selected_credential_configuration_id`.

### `oid4vp`: present credentials

`params` holds the Authorization Request in one of three forms:

- an `openid4vp:` link, as a string;
- the link's query members, as an object;
- a Digital Credentials API request, as an object with `origin`: the request's data, and the
  caller's origin.

### `credential_notification`: notify the issuer

| Member | Value |
| --- | --- |
| `issuance_flow_id` | The `flow_id` of the issuance. |
| `notification_id` | The `notification_id` of the issuance's completion. |
| `event` | `credential_accepted` or `credential_failure`. |
| `event_description` | Optional. Printable ASCII. |

The engine keeps an issuance's notification context for 300 seconds after its completion. Each
`notification_id` serves once.

## `wmp.flow.action`

| Parameter | Value |
| --- | --- |
| `flow_id` | The `oid4vci` flow that opened the authorization URL. |
| `action` | `authorization_complete`. |
| `params` | The authorization response: `code`, `state`, and `iss` when the response carries it. |

The engine checks `state`, and `iss` under RFC 9207. It requires `iss` when the authorization
server advertises it, or under the policy `requireAuthorizationResponseIssuer`. The flow's
`wmp.flow.complete` carries the issued credentials.

The action may come from another session of an engine over the same `kv`. When `state` names a
flow that waits for this answer, the engine moves that flow into the action's session. Each
`state` moves its flow once. The moved flow's `flow_id` is then used in the action's session. The
engine moves no flow into a session that already used its `flow_id`. That action gets the answer
of an unknown `state`.

## `wmp.flow.cancel`

| Parameter | Value |
| --- | --- |
| `flow_id` | The flow to end. |
| `reason` | Optional. |

## Notifications

The engine sends each `wmp.flow.progress` and `wmp.flow.complete` to `onNotification`, as the
JSON-RPC text of a message. Without `onNotification`, it drops them. A failed flow rejects its
`wmp.flow.start` or `wmp.flow.action` call with the error object.

### `wmp.flow.progress`

`params` holds the `flow_id`, the `step` and an optional `payload`. A presentation reports these
steps, among others:

| Step | Payload | Meaning |
| --- | --- | --- |
| `parsing_request`, `request_parsed` | | The engine reads the request. |
| `evaluating_verifier_trust`, `trust_evaluated` | | The engine asks `pdp.evaluate` about the verifier. |
| `credential_selection` | `count` | The user chose the credentials. |
| `submitting_response` | | The response leaves for the verifier. |
| `redirect_opened` | `redirect_uri` | `openAuthorization` opened the `redirect_uri` that the verifier answered. |
| `redirect_unopened` | `redirect_uri`, `reason` | `openAuthorization` failed to open it. |
| `response_returned` | `channel`: `dc_api` | The response is in the completion's `dc_api_response`. |
| `no_matching_credential` | `reason` | No held credential answers the query. |
| `legacy_path` | `reason` | The flow restarts on the legacy flow, before any reply and any question to the user. |

The `reason` of `legacy_path`:

| Reason | The request |
| --- | --- |
| `U18` | carries its parameters in the link, outside the `redirect_uri` prefix. |
| `U19` | carries a Request Object by value, outside the `redirect_uri` prefix. |
| `U10` | carries an unsigned Request Object, outside the `redirect_uri` prefix. |
| `A2` | names a client identifier prefix that the standard flow does not serve, such as `verifier_attestation` or `openid_federation`. |
| `A7` | is signed under ES384, ES512 or EdDSA. |
| `A12` | names no `response_uri`. |
| `C5` | asks for a response mode that the standard flow does not serve, such as `fragment` or `query`. |
| `C7` | offers no encryption key that the encrypted response mode accepts. |
| `O8` | holds a payment entry of transaction data that the standard flow refuses. |
| `TS12` | holds a TS12 entry of transaction data that the standard flow refuses. |
| `parameters` | starts with an object that holds no `request_uri` and no `client_id`. |
| an ask's name | met a host that answers no such ask before the consent. |

### `wmp.flow.complete`

`params` holds the `flow_id` and the flow's `result`. The notification arrives before the flow's
`engine.request` call resolves.

An `oid4vci` result:

| Member | Value |
| --- | --- |
| `credentials` | Each issued credential: its `credential_configuration_id`, the `format` of that configuration in the issuer metadata, `credential`, `deferred`, `credential_response_encrypted`, and its `notification_id` when the issuer gave one. |
| `credential_issuer` | The issuer's identifier. |
| `failures` | Each configuration that failed: its `credential_configuration_id` and `error`. |
| `refresh_token`, `dpop_jwk` | What a renewal starts from, when the issuer gave a refresh token. |

The flow fails with `-31006` when no configuration issues.
It fails with `-31006` before the token request when an offered configuration has no `format`.

An `oid4vp` result holds one of three outcomes:

| Outcome | Members |
| --- | --- |
| Presented | `presented: true`, the `credential_ids`, and the `redirect_uri`, `response_code` or `dc_api_response` of the delivery. |
| Declined | `declined: true`. |
| Refused | `refused: true` and its `reason`. `dismissed: true` marks a refusal that the user dismissed. |

The engine opens `redirect_uri` through `openAuthorization`. The page hands `dc_api_response`
back to the Digital Credentials API.

## Errors

A rejected call answers the JSON-RPC error object `{code, message, data?}`. `data.reason` names
the cause.

| Code | Meaning |
| --- | --- |
| `-32601` | An unknown method, `wmp.session.authenticate`, or a `wmp.flow.action` on an `oid4vp` flow. |
| `-32602` | Parameters of the wrong shape, a malformed WMP version, a security mode other than `tls`, or a negative `ttl`. |
| `-32603` | `now` failed, or a `kv` callback failed for a session method or a flow's registration. Also a `kv` failure while the engine looks for an authorization answer's flow. |
| `-31000` | A resume of an unknown session, or with a wrong resumption token. Also a flow start that names a session the engine does not hold. |
| `-31001` | A resume of an expired session or token. Also a flow start on an expired session. |
| `-31005` | An unknown `flow_type`, a flow start that names no session, or a start whose session did not negotiate the capability. |
| `-31006` | A flow that failed. Also an action or a cancel on an unknown flow. Also a flow start with a `flow_id` already used in the session: `data` is `{reason: "flow_id_in_use", retryable: false}`. |
| `-31013` | A WMP version that the engine does not support. `data.supported_versions` lists `0.1`. |
