# Policies

The config member `policy` sets the deployment policies. Its type is `EnginePolicy`. An absent
member keeps its default. The constructor throws for an unknown member, a member of the wrong
type, or an unknown value, and the message names the accepted values.

| Member | Value | Effect |
| --- | --- | --- |
| `metadataType` | `"prefer-signed"` (default) | Asks for signed issuer metadata first. Falls back to unsigned metadata on HTTP 406. |
| | `"require-signed"` | Accepts signed issuer metadata alone. |
| | `"prefer-unsigned"` | Asks for unsigned issuer metadata first. Falls back to signed metadata on HTTP 406. |
| | `"require-unsigned"` | Accepts unsigned issuer metadata alone. |
| | `"any"` | Accepts either form. |
| `requireAuthorizationResponseIssuer` | `false` (default) | Requires `iss` in an authorization response when the authorization server advertises it (RFC 9207). |
| | `true` | Requires `iss` in every authorization response. |
| `opportunisticRequestEncryption` | `true` (default) | Encrypts each Credential Request when the issuer publishes `credential_request_encryption`. |
| | `false` | Encrypts a Credential Request when the issuer requires it, or when the request offers a response key. |
| `consentCheck` | `"warn"` (default; `""` names it too) | Records a `match` answer that does not fit the DCQL query, and proceeds. |
| | `"enforce"` | Refuses such an answer with `access_denied`, before anything is signed. |
| | `"off"` | Skips the check. |
| `registrationPolicy` | `"notify"` (default) | Records a verifier's request beyond its registration, and proceeds. |
| | `"enforce"` | Refuses such a request with `access_denied`, before the user is asked. |
| | `"off"` | Skips the check. |
| `issuanceSelection` | `"issue_all"` (default) | Issues every configuration of an offer. |
| | `"user_selects"` | Asks `credentialSelection` for the configurations of an offer of several. |

The start parameter `issuance_selection_policy` overrides `issuanceSelection` for one flow.

Each member mirrors a setting of the Go engine:

| Member | Go engine setting |
| --- | --- |
| `metadataType` | `http_client.metadata_type` |
| `requireAuthorizationResponseIssuer` | `security.require_authorization_response_issuer` |
| `opportunisticRequestEncryption` | the negation of `features.disable_opportunistic_request_encryption` |
| `consentCheck` | `presentation.dcql_consent_check` |
| `registrationPolicy` | the backend proxy's registration policy |
| `issuanceSelection` | `server.engine_issuance_selection_policy` |
