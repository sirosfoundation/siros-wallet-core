//! The OpenID4VP types: the authorization request, the client metadata, the
//! transaction data, and the response modes.

use serde::{Deserialize, Serialize};

// ─── Authorization Request (OpenID4VP §5) ─────────────────────────────────

/// The client_id scheme — the wire contract lives in engine-ports.
pub use engine_ports::ClientIdScheme;

/// The response mode, from the request's `response_mode`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ResponseMode {
    /// `direct_post` — a plain form POST to the response URI.
    DirectPost,
    /// `direct_post.jwt` — a JWE-encrypted JWT POST.
    DirectPostJwt,
    /// `fragment` — a redirect with the response in the fragment.
    Fragment,
    /// `query` — a redirect with the response in the query.
    Query,
    /// `dc_api` — the W3C Digital Credentials API: the response returns
    /// through the browser to the verifier's page, no HTTP POST from
    /// the wallet (OpenID4VP 1.0 §8.4).
    DcApi,
    /// `dc_api.jwt` — the Digital Credentials API with the JWE-encrypted
    /// response.
    DcApiJwt,
}

impl ResponseMode {
    /// Parses from the request's `response_mode`; the default is `direct_post`.
    pub fn parse(mode: &str) -> Self {
        match mode {
            "direct_post.jwt" => Self::DirectPostJwt,
            "fragment" => Self::Fragment,
            "query" => Self::Query,
            "dc_api" => Self::DcApi,
            "dc_api.jwt" => Self::DcApiJwt,
            _ => Self::DirectPost,
        }
    }

    /// The wire name.
    pub fn as_str(&self) -> &str {
        match self {
            Self::DirectPost => "direct_post",
            Self::DirectPostJwt => "direct_post.jwt",
            Self::Fragment => "fragment",
            Self::Query => "query",
            Self::DcApi => "dc_api",
            Self::DcApiJwt => "dc_api.jwt",
        }
    }

    /// Whether the response returns through the Digital Credentials API
    /// — the wallet never POSTs it; the host hands it to the browser.
    pub fn is_dc_api(&self) -> bool {
        matches!(self, Self::DcApi | Self::DcApiJwt)
    }
}

/// One parsed `verifier_info` attestation (OpenID4VP 1.0 §5.1): the
/// verifier's own statement about itself, by its `format`.
///
/// The parse keeps the element the trust evaluation reads — the
/// `registration_cert` (ETSI TS 119 472-2 RO-13..16) — in a form that
/// can only hold a readable certificate; every other format is carried
/// verbatim, interpreted by no one here.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum VerifierInfoAttestation {
    /// The `registration_cert` element (ETSI TS 119 472-2 RO-13..16):
    /// the RP registration certificate (the WRPRC, ETSI TS 119 475),
    /// whose `data` member is the base64url encoding of the serialized
    /// certificate (RO-16) — a compact JWS of `typ` `rc-wrp+jwt` —
    /// decoded here. The trust evaluation forwards it as
    /// `context.wrprc`; the PDP verifies it against the registrar's
    /// anchors and binds it to the access certificate that signed the
    /// request. Constructible only when `data` decodes to a compact
    /// JWS: a malformed element refuses the request.
    RegistrationCert {
        /// The registration certificate's compact JWS.
        jws: String,
    },
    /// Any other `format`, with its `data` verbatim.
    Other {
        /// The attestation's `format` (§5.1).
        format: String,
        /// The attestation's `data`: an object or a string (§5.1).
        data: serde_json::Value,
    },
}

/// The parsed authorization request.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthorizationRequest {
    /// The client_id, with the scheme prefix.
    pub client_id: String,
    /// The inferred client_id scheme.
    pub client_id_scheme: ClientIdScheme,
    /// The request URI, when the request is by reference.
    #[serde(default)]
    pub request_uri: String,
    /// The response URI (where the VP response goes).
    #[serde(default)]
    pub response_uri: String,
    /// The redirect URI (the fallback when response_uri is absent).
    #[serde(default)]
    pub redirect_uri: String,
    /// The response mode.
    pub response_mode: ResponseMode,
    /// The nonce (anti-replay).
    #[serde(default)]
    pub nonce: String,
    /// The state (returned to the verifier).
    #[serde(default)]
    pub state: String,
    /// The DCQL query, as raw JSON.
    #[serde(default)]
    pub dcql_query: Option<serde_json::Value>,
    /// The transaction_data entries (base64url-encoded JSON strings).
    #[serde(default)]
    pub transaction_data_raw: Vec<String>,
    /// The client_metadata, as raw JSON.
    #[serde(default)]
    pub client_metadata: Option<serde_json::Value>,
    /// The client_metadata_uri, when the metadata is by reference.
    #[serde(default)]
    pub client_metadata_uri: String,
    /// The verifier's JWK, for direct_post.jwt encryption.
    #[serde(default)]
    pub verifier_jwk: Option<serde_json::Value>,
    /// The request's `expected_origins` (OpenID4VP 1.0 §5.1): the
    /// verifier page's origins the Digital Credentials API request is
    /// bound to — the dc_api KB-JWT's `aud` and the mdoc DCAPIHandover
    /// origin. Empty for the redirect response modes.
    #[serde(default)]
    pub expected_origins: Vec<String>,
    /// The actual origin the transport named (the Digital Credentials
    /// API's caller): the parser validates it against the expected
    /// origins and the presentation binds to it. Empty for the
    /// redirect response modes.
    #[serde(default)]
    pub dc_api_origin: String,
    /// The scope, when the request uses scope instead of dcql_query.
    #[serde(default)]
    pub scope: String,
    /// The raw signed request object (RFC 9101), when the request is
    /// JWT-secured: the trust evaluation verifies the DID-schemed
    /// request against the resolved keys (gap A2) and reads the JAR
    /// header's `trust_chain` (OID4VP §5.9.3.6) from it.
    #[serde(default)]
    pub request_jwt: Option<String>,
    /// The request JWT's `x5c` chain, as the header carried it (RFC 7515
    /// §4.1.6: base64-encoded DER): the trust evaluation's key material
    /// for the x.509 schemes.
    #[serde(default)]
    pub x5c: Option<Vec<String>>,
    /// The verifier attestation JWT (§5.9.3.4), when the request's
    /// `jwt` header parameter carried one: the trust evaluation's
    /// context forwards the whole JWT — the PDP verifies its signature,
    /// issuer chain, expiry and redirect_uris claims, not just the
    /// subject and key it asserts.
    #[serde(default)]
    pub attestation_jwt: Option<String>,
    /// The parsed `verifier_info` attestations (OpenID4VP 1.0 §5.1),
    /// when the request object's payload carried the member — or, for
    /// the multisigned Digital Credentials API form, the qualifying
    /// signature's protected header did (A.3.2.2). `None` when the
    /// request carries no `verifier_info`; a present member is a
    /// non-empty array (issue #193).
    #[serde(default)]
    pub verifier_info: Option<Vec<VerifierInfoAttestation>>,
}

impl AuthorizationRequest {
    /// The registration certificate's compact JWS (ETSI TS 119 472-2
    /// RO-13..16, issue #193), when the request's `verifier_info`
    /// carries a `registration_cert` element: the WRPRC (ETSI TS
    /// 119 475) the trust evaluation forwards as `context.wrprc`.
    #[must_use]
    pub fn registration_cert_jws(&self) -> Option<&str> {
        self.verifier_info
            .as_ref()?
            .iter()
            .find_map(|attestation| match attestation {
                VerifierInfoAttestation::RegistrationCert { jws } => Some(jws.as_str()),
                VerifierInfoAttestation::Other { .. } => None,
            })
    }

    /// The intended use the request names: the `intendedUseIdentifier`
    /// of the `registrar_dataset` element (ETSI TS 119 472-2 §6.3.2.2,
    /// RO-06..12), verbatim. The trust evaluation forwards it as
    /// `context.intended_use_id`; the PDP matches it against the
    /// WRPRC's `intended_use_id` (ETSI TS 119 475 Table 9) and rejects
    /// a malformed value, so it is passed on unchecked.
    #[must_use]
    pub fn intended_use_id(&self) -> Option<&serde_json::Value> {
        self.verifier_info
            .as_ref()?
            .iter()
            .find_map(|attestation| match attestation {
                VerifierInfoAttestation::Other { format, data }
                    if format == "registrar_dataset" =>
                {
                    data.get("intendedUseIdentifier")
                }
                _ => None,
            })
    }
}

/// Why an authorization request was refused.
#[derive(Debug, thiserror::Error)]
pub enum RequestError {
    /// The request is not a JSON object or a recognized URI.
    #[error("oid4vp: request is not a recognized form")]
    NotRecognized,
    /// The `client_id` scheme prefix doesn't match the `client_id`.
    #[error("oid4vp: client_id_scheme {scheme:?} does not match the client_id prefix")]
    SchemeMismatch {
        /// The scheme the request claimed.
        scheme: String,
    },
    /// The outer and inner `client_id` are not equal.
    #[error("oid4vp: client_id mismatch")]
    ClientIdMismatch,
    /// The `nonce` is missing.
    #[error("oid4vp: nonce is required but absent")]
    NonceRequired,
    /// The response mode doesn't belong to the channel.
    #[error("oid4vp: response_mode {mode:?} not valid for this channel")]
    InvalidResponseMode {
        /// The mode the request named.
        mode: String,
    },
    /// The transaction_data is malformed or unsupported.
    ///
    /// The typed rule's own message carries the engine's `oid4vp:`
    /// prefix, so the template adds none.
    #[error("{0}")]
    TransactionData(#[from] TransactionDataError),
    /// The request object fetch failed.
    #[error("oid4vp: request object fetch failed: {0}")]
    Fetch(String),
    /// The client_id's scheme prefix is not a recognized scheme.
    #[error("oid4vp: the client_id scheme is not recognized")]
    UnknownClientIdScheme,
    /// The `x509_hash` client_id's hash does not match the request
    /// object's `x5c` leaf certificate (OpenID4VP 1.0 §5.2.3).
    #[error(
        "oid4vp: x509_hash: the client_id hash does not match the request object's certificate"
    )]
    ClientIdHashMismatch,
    /// The `x509_san_dns` client_id does not match any DNS name in the
    /// request object's `x5c` leaf certificate's SAN (OpenID4VP 1.0 §5).
    #[error("oid4vp: x509_san_dns: the client_id does not match the certificate's SAN DNS names")]
    ClientIdSanDnsMismatch,
    /// The `x509_san_uri` client_id does not match any URI in the
    /// request object's `x5c` leaf certificate's SAN (OpenID4VP 1.0 §5.1).
    #[error("oid4vp: x509_san_uri: the client_id does not match the certificate's SAN URIs")]
    ClientIdSanUriMismatch,
    /// The scheme requires a signed request object carrying the
    /// certificate chain (§5: x509_san_dns; §5.2.3: x509_hash), and the
    /// request carried none.
    #[error(
        "oid4vp: the {scheme} client_id scheme requires a signed request object carrying the certificate chain"
    )]
    SchemeRequiresRequestObject {
        /// The scheme that demanded the signed form.
        scheme: String,
    },
    /// The `verifier_attestation` scheme's request JWT carries no
    /// `jwt` header parameter (OpenID4VP 1.0 §5.9.3.4).
    #[error(
        "oid4vp: verifier_attestation: the request JWT carries no attestation in its jwt header parameter"
    )]
    VerifierAttestationRequired,
    /// The attestation JWT is malformed: missing `iss`/`sub`/`cnf.jwk`
    /// or not a three-part compact JWT (§5.9.3.4, RFC 7800).
    #[error("oid4vp: verifier_attestation: {0}")]
    AttestationMalformed(String),
    /// The request JWT's signature does not verify under the
    /// attestation's `cnf.jwk` (§5.9.3.4).
    #[error(
        "oid4vp: verifier_attestation: the request JWT signature does not verify under the attestation cnf key"
    )]
    AttestationSignature,
    /// The attestation's `sub` is not the client_id without the scheme
    /// prefix (§5.9.3.4).
    #[error(
        "oid4vp: verifier_attestation: attestation sub {subject:?} does not match client_id {client_id:?}"
    )]
    AttestationSubjectMismatch {
        /// The attestation's subject.
        subject: String,
        /// The client_id the request named.
        client_id: String,
    },
    /// The `direct_post`/`direct_post.jwt` response mode requires a
    /// `response_uri` (OpenID4VP §5: the redirect_uri belongs to the
    /// `query`/`fragment` channel).
    #[error("oid4vp: response_mode {mode:?} requires a response_uri")]
    DirectPostWithoutResponseUri {
        /// The mode the request named.
        mode: String,
    },
    /// The signed request object's JOSE header does not name the
    /// OAuth request-object type (RFC 9101 §5.2: `typ` MUST be
    /// `oauth-authz-req+jwt`).
    #[error("oid4vp: the request object's typ is not oauth-authz-req+jwt")]
    RequestObjectTyp,
    /// The signed request object's signature does not verify.
    #[error("oid4vp: the request object's signature does not verify")]
    RequestObjectSignature,
    /// A `dc_api`/`dc_api.jwt` request named a `response_uri` or
    /// `redirect_uri` (OpenID4VP 1.0 §8.4: the response returns through
    /// the browser, never a wallet-side POST).
    #[error("oid4vp: response_mode {mode:?} forbids a response_uri")]
    UnexpectedResponseUri {
        /// The mode the request named.
        mode: String,
    },
    /// The Digital Credentials API request's actual origin is not one
    /// the request's expected_origins named (OpenID4VP 1.0 §8.4).
    #[error("oid4vp: the origin is not in expected_origins")]
    OriginMismatch,
    /// The `verifier_info` parameter breaks a rule of OpenID4VP 1.0
    /// §5.1 or ETSI TS 119 472-2 RO-13..16 (issue #193): not a
    /// non-empty array of objects with a string `format` and a `data`
    /// object or string, `credential_ids` that name no Credential Query
    /// of the request's DCQL query, or a `registration_cert` element
    /// whose `data` is not the base64url encoding of a readable
    /// registration certificate.
    #[error("oid4vp: verifier_info: {0}")]
    VerifierInfo(String),
    /// The Verifier Attestation breaks a rule of OpenID4VP 1.0 §12 or
    /// §5.9.3 that its claims as received show.
    #[error("{0}")]
    Attestation(#[from] super::attestation::AttestationRefusal),
    /// A signed request under the `redirect_uri` prefix, which the flow
    /// reads a bare `http(s)` client_id as. OpenID4VP 1.0 §5.9.3:
    /// "Requests using the redirect_uri Client Identifier Prefix cannot be
    /// signed".
    #[error("oid4vp: a request of the redirect_uri prefix cannot be signed")]
    SignedRedirectUri,
    /// A request that declares the `redirect_uri` prefix names a response
    /// endpoint other than its client_id. OpenID4VP 1.0 §5.9.3: the
    /// Client Identifier "is the Verifier's Redirect URI (or Response URI
    /// when Response Mode direct_post is used)".
    #[error("oid4vp: the redirect_uri client_id {client_id:?} is not its endpoint {endpoint:?}")]
    RedirectUriEndpoint {
        /// The client_id the request named.
        client_id: String,
        /// The response endpoint the request named.
        endpoint: String,
    },
}

// ─── Transaction Data (OpenID4VP §5.1) ────────────────────────────────────

/// One parsed transaction data entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransactionData {
    /// The type (e.g. `owf_payment_initiation`).
    #[serde(rename = "type")]
    pub transaction_type: String,
    /// The credential_ids this entry applies to.
    #[serde(default)]
    pub credential_ids: Vec<String>,
    /// The payload, as raw JSON.
    #[serde(default)]
    pub payload: Option<serde_json::Value>,
}

/// Why transaction data was refused.
#[derive(Debug, thiserror::Error)]
pub enum TransactionDataError {
    /// JSON null is a type error, not an absent value.
    #[error("oid4vp: transaction_data must be an array, not null")]
    Null,
    /// Not an array of base64url strings.
    #[error("oid4vp: transaction_data[{index}] is not valid base64url")]
    InvalidEncoding {
        /// The entry's index.
        index: usize,
    },
    /// The decoded JSON is not an object with a type.
    #[error("oid4vp: transaction_data[{index}] is not a JSON object with a type")]
    InvalidJson {
        /// The entry's index.
        index: usize,
    },
    /// The type is not in the allow-list.
    #[error("oid4vp: transaction_data[{index}] has unsupported type {ty:?}")]
    UnsupportedType {
        /// The entry's index.
        index: usize,
        /// The unsupported type.
        ty: String,
    },
}

/// The allow-listed transaction data types (the Go engine has one; the spec
/// allows type authors to define their own, but the engine checks against
/// what it knows).
///
/// The four types of EC TS12 v1.0.1 §4.3 — the SCA rulebooks whose payloads,
/// KB-JWT claims and type metadata this wallet's own stack implements
/// (`siros-transaction-data`, `Ts12Type`) — ride beside the OWF's payment
/// initiation. The engine's gate checks the TYPE only (the P0.6 nuance:
/// type support is the client's judgement); the rulebooks themselves live
/// behind the host port.
pub const KNOWN_TRANSACTION_DATA_TYPES: &[&str] = &[
    "owf_payment_initiation",
    "urn:eudi:sca:payment:1",
    "urn:eudi:sca:login_risk_transaction:1",
    "urn:eudi:sca:account_access:1",
    "urn:eudi:sca:emandate:1",
];

// ─── Response submission ──────────────────────────────────────────────────

/// Why the response submission refused.
#[derive(Debug, thiserror::Error)]
pub enum ResponseError {
    /// No response URI or redirect URI in the request.
    #[error("oid4vp: no response endpoint in request")]
    NoEndpoint,
    /// The response endpoint is not an http/https URL: the request names
    /// where the wallet POSTs the presentation, and anything else
    /// (a file:, an internal scheme, a malformed URL) is refused before
    /// the transport — the Go engine's endpoint sanitization.
    #[error("oid4vp: the response endpoint {0:?} is not an http/https URL")]
    InvalidEndpoint(String),
    /// The response mode is unsupported.
    #[error("oid4vp: unsupported response_mode: {0}")]
    UnsupportedMode(String),
    /// The transport failed.
    #[error("oid4vp: response submission failed: {0}")]
    Fetch(String),
    /// The JARM (direct_post.jwt) response could not be built or
    /// encrypted. Per P0.6, this refusal is NOT sent to the verifier —
    /// the verifier times out; the flow error goes to the host.
    #[error("oid4vp: {0}")]
    Jarm(#[from] super::jarm::JarmError),
}
