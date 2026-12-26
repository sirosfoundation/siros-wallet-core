# Headless presentations

The holder and CLI use the same Rust wallet registration, selection, authentication
and signing operations. Each flow gets a fresh `Approvals` instance. The shared
OpenID4VP engine prepares the disclosure, rechecks the wallet after authentication
and verifies the WSCD signature before sending the response.

## Deployment

- Use `ENGINE_PDP_URL` for verifier trust and `HOLDER_PDP_URL` for disclosure
  decisions. An absent disclosure policy refuses the presentation.
- The image built with `Dockerfile.headless` supplies English formatting and
  wording. To replace them, set `HOLDER_LOCALE` and `HOLDER_WORDING_PATH` to
  your locale and ordered MessageFormat 2 files. A local run from the workspace
  root can use the same resources as the image.
- Keep the administrative listener private. It defaults to `127.0.0.1:8781`.
  Configure `HOLDER_ADMIN_AUTH_KEY` with at least 32 bytes encoded as unpadded
  base64url. An absent or invalid key disables the administrative operations
  while the public WMP listener can still start. The included softkey custody
  targets development and staging.
- Supply an HS256 bearer token for each administrative request. Its `aud` must
  match `HOLDER_ADMIN_AUDIENCE` (default `siros-headless-holder-admin`), its
  `exp` must fall within the next five minutes and its `scope` must cover the
  operation. Use `write` for import, `present` for presentation, `read` for
  status and events, `sign` for key operations and `join` for relay enrollment.
  The relay must resolve to public addresses under the configured HTTPS origin.

```sh
export HOLDER_LOCALE=en
export HOLDER_WORDING_PATH=crates/siros-testkit/locales/cldr/en.mf2:deploy/headless/wallet.mf2
```

## Starting a presentation

`POST /store/credentials` takes `format`, `credential`, `credential_type` and
`binding_kid`. Supply the resolved `response`, `configuration`, `type_metadata`
and `issuer_display` as JSON text and `extends` as a list of types, nearest
first. The seal covers these optional fields. The registrar reads the actual
credential and resolves metadata from the most specific source first. A TS12
presentation requires an SCA attestation with metadata for the requested
transaction type.

`POST /present` accepts a complete authorization link in `request_uri`, or
the decoded parameters below. The verifier's `client_id` must accompany a
reference to a signed Request Object (RFC 9101 §5.2).

```json
{
  "client_id": "x509_san_dns:client.example.org",
  "request_uri": "https://client.example.org/request/1"
}
```

Read `GET /flows/{flow_id}/events` for the terminal `wmp.flow.complete`
result, including any refusal. A successful start acknowledges the flow.

## Policy and authentication

The holder opts into the local `DisclosurePolicy` callback. The AuthZEN
`disclose` subject and resource identify the same flow and verifier, including
the verified client identifier, scheme and trust context. The resource also
carries the request scope as `purpose` (empty when absent), the original
`transaction_data` entries, selected claim paths encoded as JSON strings
and per-credential disclosures with their transaction details. Credential
values stay local. The holder requires
one plan and one option in each required slot. It omits optional slots and
declines ambiguous choices before calling policy. A permit and the selected keys in
software custody support ordinary presentations.

Strong authentication requires fresh evidence from the configured policy
service. For example, when the operator sets
`HOLDER_AMR_FACTORS=possession:key_in_remote_wscd,knowledge:pin_6_or_more_digits`,
the service must attest to those two actual factors in order. This holder
extension to the policy reply uses the engine's `AuthenticationResult` wire.
Replace the example timestamp with the Unix second of authentication during
this evaluation.

```json
{
  "decision": true,
  "authentication": {
    "completed_at": 1785000000,
    "factors": [
      {"category": "possession", "holder": "remote_wscd"},
      {"category": "knowledge", "method": "pin", "length": 6}
    ]
  }
}
```

A boolean-only policy service can approve ordinary presentations. It cannot
authorize TS12 signing by setting an environment variable alone.
