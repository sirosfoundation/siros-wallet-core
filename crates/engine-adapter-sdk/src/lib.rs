//! The UniFFI bindings of the WMP engine core for Kotlin and Swift.
//!
//! This is the **SDK adapter**: it takes the `engine-ports` trait
//! definitions (the engine core's only interface with the world) and adds
//! the UniFFI derives that let Kotlin and Swift implement them as async
//! callback interfaces. The P0.4 smoke proved the shape: async port traits
//! over UniFFI work on the JVM (`suspend fun`) and in Swift
//! (`async throws`).
//!
//! The port types are defined in `engine-ports`; the UniFFI-compatible
//! wrappers are defined here, with conversions between them. The engine
//! core sees only `engine-ports`; the SDK sees only the UniFFI types; the
//! adapter maps between them.

#![deny(missing_docs)]
#![deny(unsafe_code)]
// The uniffi proc macros expand into code that is not ours to lint; the
// adapter's own code holds to the workspace rules.
#![cfg_attr(
    not(test),
    deny(
        clippy::panic,
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::unreachable,
        clippy::todo,
        clippy::unimplemented,
        clippy::indexing_slicing,
        clippy::disallowed_methods
    )
)]
#![allow(clippy::result_unit_err)]

uniffi::setup_scaffolding!();

pub mod authzen;
pub mod circuits;
pub mod client;
pub mod engine;
pub mod interaction;
pub mod local;
pub mod matcher;
// The MLS crypto surface (the wmp-mls spec): the wallet's in-process
// provider, feature-gated (`mls` — the OpenMLS 0.8 line).
#[cfg(feature = "mls")]
pub mod mls;
#[cfg(feature = "picker")]
pub mod picker;
pub mod ports;
pub mod proving;
pub mod receipt;
pub mod registration;
pub mod review;

// ─── UniFFI-compatible types (mirror the engine-ports types) ─────────────

/// What an HTTP request is for. Mirrors `engine_ports::FetchPurpose`.
#[derive(uniffi::Enum, Clone, Debug, PartialEq)]
pub enum FetchPurpose {
    /// An issuer's metadata.
    IssuerMetadata,
    /// An authorization server's metadata.
    AsMetadata,
    /// A credential offer by reference.
    Offer,
    /// A nonce.
    Nonce,
    /// A token endpoint.
    Token,
    /// A credential endpoint.
    Credential,
    /// A deferred credential.
    Deferred,
    /// A notification endpoint.
    Notification,
    /// A request object.
    RequestObject,
    /// Client metadata.
    ClientMetadata,
    /// A direct_post submission.
    DirectPost,
    /// A JWKS.
    Jwks,
    /// A logo.
    Logo,
    /// The PDP.
    Pdp,
    /// An AS's JWKS.
    AsJwks,
    /// A signed credential status list.
    StatusList,
}

impl From<FetchPurpose> for engine_ports::FetchPurpose {
    fn from(p: FetchPurpose) -> Self {
        match p {
            FetchPurpose::IssuerMetadata => Self::IssuerMetadata,
            FetchPurpose::AsMetadata => Self::AsMetadata,
            FetchPurpose::Offer => Self::Offer,
            FetchPurpose::Nonce => Self::Nonce,
            FetchPurpose::Token => Self::Token,
            FetchPurpose::Credential => Self::Credential,
            FetchPurpose::Deferred => Self::Deferred,
            FetchPurpose::Notification => Self::Notification,
            FetchPurpose::RequestObject => Self::RequestObject,
            FetchPurpose::ClientMetadata => Self::ClientMetadata,
            FetchPurpose::DirectPost => Self::DirectPost,
            FetchPurpose::Jwks => Self::Jwks,
            FetchPurpose::Logo => Self::Logo,
            FetchPurpose::Pdp => Self::Pdp,
            FetchPurpose::AsJwks => Self::AsJwks,
            FetchPurpose::StatusList => Self::StatusList,
        }
    }
}

/// The redirect policy. Mirrors `engine_ports::RedirectPolicy`.
#[derive(uniffi::Enum, Clone, Debug, PartialEq)]
pub enum RedirectPolicy {
    /// No redirects.
    None,
    /// At most this many hops.
    Max(u32),
}

/// One HTTP request. Mirrors `engine_ports::HttpRequest`.
#[derive(uniffi::Record, Clone, Debug)]
pub struct HttpRequest {
    /// The request's method.
    pub method: String,
    /// The request's URL.
    pub url: String,
    /// The request's headers.
    pub headers: Vec<HeaderPair>,
    /// The request's body.
    pub body: Vec<u8>,
    /// Why the engine is fetching.
    pub purpose: FetchPurpose,
    /// The response size limit.
    pub max_response_bytes: u64,
    /// The redirect policy.
    pub redirects: RedirectPolicy,
    /// Whether plain http is allowed.
    pub allow_plaintext: bool,
    /// The timeout, in milliseconds.
    pub timeout_ms: u64,
}

/// One header pair (UniFFI cannot pass tuples directly).
#[derive(uniffi::Record, Clone, Debug)]
pub struct HeaderPair {
    /// The header's name.
    pub name: String,
    /// The header's value.
    pub value: String,
}

impl From<&HttpRequest> for engine_ports::HttpRequest {
    fn from(r: &HttpRequest) -> Self {
        Self {
            method: r.method.clone(),
            url: r.url.clone(),
            headers: r
                .headers
                .iter()
                .map(|h| (h.name.clone(), h.value.clone()))
                .collect(),
            body: r.body.clone(),
            purpose: r.purpose.clone().into(),
            max_response_bytes: r.max_response_bytes as usize,
            redirects: match r.redirects {
                RedirectPolicy::None => engine_ports::RedirectPolicy::None,
                RedirectPolicy::Max(hops) => engine_ports::RedirectPolicy::Max(hops as usize),
            },
            allow_plaintext: r.allow_plaintext,
            timeout_ms: r.timeout_ms,
        }
    }
}

/// The world's answer. Mirrors `engine_ports::HttpResponse`.
#[derive(uniffi::Record, Clone, Debug)]
pub struct HttpResponse {
    /// The response's status.
    pub status: u16,
    /// The response's body.
    pub body: Vec<u8>,
    /// The response's header fields, in the order received, each name as the server sent it.
    /// The engine reads `Content-Type` of a Request Object (RFC 9101 §5.2.3) and of each
    /// resource. Its absence fails a request by reference.
    #[uniffi(default = [])]
    pub headers: Vec<HeaderPair>,
}

impl From<engine_ports::HttpResponse> for HttpResponse {
    fn from(r: engine_ports::HttpResponse) -> Self {
        Self {
            status: r.status,
            body: r.body,
            headers: r
                .headers
                .into_iter()
                .map(|(name, value)| HeaderPair { name, value })
                .collect(),
        }
    }
}

/// What a sign ask's `to_sign` is. Mirrors `engine_ports::SignPurpose`, which gives each
/// variant's byte structure and its source.
#[derive(uniffi::Enum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignPurpose {
    /// The OpenID4VCI key proof (OpenID4VCI 1.0 Appendix F.1): a JWS Signing Input whose `typ`
    /// is `openid4vci-proof+jwt`, under the key the credential binds to.
    KeyProof,
    /// The RFC 7523 client assertion: a JWS Signing Input whose `typ` is `JWT`, under the
    /// wallet's client key.
    ClientAssertion,
    /// The RFC 9449 DPoP proof: a JWS Signing Input whose `typ` is `dpop+jwt`.
    DpopProof,
    /// The SD-JWT Key Binding JWT (RFC 9901 §4.3): a JWS Signing Input whose `typ` is `kb+jwt`,
    /// under the credential's `cnf.jwk`.
    SdJwtKeyBinding,
    /// The mdoc device signature (ISO/IEC 18013-5 §9.1.3.6): the COSE `Sig_structure` over
    /// DeviceAuthenticationBytes, under the mdoc's `deviceKey`.
    MdocDeviceAuthentication,
    /// The `zkp_req` statement (nym_auth rulebook, "Binding"): the `MdocDeviceAuthentication`
    /// structure under ES256 with an empty `DeviceNameSpaces`, under the mdoc's `deviceKey`.
    ZkpStatement,
}

impl From<SignPurpose> for engine_ports::SignPurpose {
    fn from(p: SignPurpose) -> Self {
        match p {
            SignPurpose::KeyProof => Self::KeyProof,
            SignPurpose::ClientAssertion => Self::ClientAssertion,
            SignPurpose::DpopProof => Self::DpopProof,
            SignPurpose::SdJwtKeyBinding => Self::SdJwtKeyBinding,
            SignPurpose::MdocDeviceAuthentication => Self::MdocDeviceAuthentication,
            SignPurpose::ZkpStatement => Self::ZkpStatement,
        }
    }
}

/// The sign request. Mirrors `engine_ports::SignParams`. A key store signs only the purposes it
/// expects, and checks that `to_sign` has the purpose's structure. A host may ignore `purpose`.
#[derive(uniffi::Record, Clone, Debug)]
pub struct SignParams {
    /// The flow the request belongs to.
    pub flow_id: String,
    /// What `to_sign` is.
    pub purpose: SignPurpose,
    /// The bytes to sign, as `purpose` defines them.
    pub to_sign: Vec<u8>,
    /// The key the host signs with.
    pub key_id: Option<String>,
    /// The signing algorithm.
    pub algorithm: String,
    /// The credential configuration this ask belongs to (go-wallet-backend#558's
    /// twin): absent on the asks that are not one configuration's.
    pub credential_configuration_id: Option<String>,
}

impl From<SignParams> for engine_ports::SignParams {
    fn from(p: SignParams) -> Self {
        Self {
            flow_id: p.flow_id,
            purpose: p.purpose.into(),
            to_sign: p.to_sign,
            key_id: p.key_id,
            algorithm: p.algorithm,
            credential_configuration_id: p.credential_configuration_id,
        }
    }
}

/// The signature. Mirrors `engine_ports::SignResult`.
#[derive(uniffi::Record, Clone, Debug)]
pub struct SignResult {
    /// The signature bytes.
    pub signature: Vec<u8>,
}

impl From<engine_ports::SignResult> for SignResult {
    fn from(r: engine_ports::SignResult) -> Self {
        Self {
            signature: r.signature,
        }
    }
}

/// The client_id scheme of the verifier. Mirrors
/// `engine_ports::ClientIdScheme`.
#[derive(uniffi::Enum, Clone, Debug)]
pub enum ClientIdScheme {
    /// An x.509 certificate's SAN DNS entry (`x509_san_dns:`).
    X509SanDns,
    /// An x.509 certificate's SAN URI entry (`x509_san_uri:`).
    X509SanUri,
    /// The base64url SHA-256 over the verifier's certificate
    /// (`x509_hash:`, OpenID4VP 1.0 §5.2.3) — the chain rides the
    /// request object's `x5c`.
    X509Hash,
    /// A DID-based request (`did:`).
    DecentralizedIdentifier,
    /// A verifier attestation (`verifier_attestation:`).
    VerifierAttestation,
    /// The redirect URI itself (unsigned requests only).
    RedirectUri,
    /// An unrecognized prefix.
    Unknown,
}

impl From<engine_ports::ClientIdScheme> for ClientIdScheme {
    fn from(s: engine_ports::ClientIdScheme) -> Self {
        match s {
            engine_ports::ClientIdScheme::X509SanDns => Self::X509SanDns,
            engine_ports::ClientIdScheme::X509SanUri => Self::X509SanUri,
            engine_ports::ClientIdScheme::X509Hash => Self::X509Hash,
            engine_ports::ClientIdScheme::DecentralizedIdentifier => Self::DecentralizedIdentifier,
            engine_ports::ClientIdScheme::VerifierAttestation => Self::VerifierAttestation,
            engine_ports::ClientIdScheme::RedirectUri => Self::RedirectUri,
            engine_ports::ClientIdScheme::Unknown(_) => Self::Unknown,
        }
    }
}

/// The verifier info the consent UI shows. Mirrors
/// `engine_ports::VerifierInfo`.
#[derive(uniffi::Record, Clone, Debug)]
pub struct VerifierInfo {
    /// The display name (the metadata's client_name, else the client_id).
    pub name: String,
    /// The client_id, with its scheme prefix.
    pub client_id: String,
    /// The inferred client_id scheme.
    pub client_id_scheme: ClientIdScheme,
    /// The domain extracted from the client_id, when there is one.
    pub domain: String,
    /// The logo URI, when the metadata published one.
    pub logo_uri: String,
    /// Whether the PDP trusts the verifier.
    pub trusted: bool,
    /// The trust framework that made the decision, when there is one.
    pub framework: String,
    /// Why the decision was made (the PDP's reason).
    pub reason: String,
    /// The PDP's response context as raw JSON text — go-trust's
    /// `verifier_ids` (the wallet's pseudonym sources read them to scope
    /// a nym_auth pseudonym) and the registry's `display_name` ride it
    /// verbatim. Absent when the PDP answered with no context.
    pub trust_context: Option<String>,
    /// What the engine decided about the Verifier's registration certificate (issue #194).
    /// Absent when the request stays within its registration, or when the policy is off.
    #[uniffi(default = None)]
    pub registration: Option<RegistrationFinding>,
}

/// The engine's finding on a Verifier's registration certificate. Mirrors
/// `engine_ports::RegistrationFinding`.
#[derive(uniffi::Record, Clone, Debug)]
pub struct RegistrationFinding {
    /// The finding's code.
    pub code: RegistrationFindingCode,
    /// The PDP's over-request report as JSON text, for [`RegistrationFindingCode::OverRequest`]:
    /// go-trust's `reason.over_request_warnings`.
    pub over_request: Option<String>,
    /// The PDP's intended-use report as JSON text, for
    /// [`RegistrationFindingCode::IntendedUseMismatch`]: go-trust's
    /// `reason.intended_use_warnings`.
    pub intended_use: Option<String>,
}

/// Why the engine recorded a registration finding. Mirrors
/// `engine_ports::RegistrationFindingCode`.
#[derive(uniffi::Enum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegistrationFindingCode {
    /// The request carried no registration certificate (ETSI TS 119 472-2 RO-13).
    Unregistered,
    /// The request goes beyond the registration: the PDP reported over-requested claims.
    OverRequest,
    /// The request carried a registration certificate that nobody evaluated.
    NotEvaluated,
    /// The intended use the request names is not the one its registration certificate
    /// describes (ETSI TS 119 475 Table 9 `intended_use_id`).
    IntendedUseMismatch,
}

impl From<engine_ports::RegistrationFinding> for RegistrationFinding {
    fn from(f: engine_ports::RegistrationFinding) -> Self {
        Self {
            code: match f.code {
                engine_ports::RegistrationFindingCode::Unregistered => {
                    RegistrationFindingCode::Unregistered
                }
                engine_ports::RegistrationFindingCode::OverRequest => {
                    RegistrationFindingCode::OverRequest
                }
                engine_ports::RegistrationFindingCode::NotEvaluated => {
                    RegistrationFindingCode::NotEvaluated
                }
                engine_ports::RegistrationFindingCode::IntendedUseMismatch => {
                    RegistrationFindingCode::IntendedUseMismatch
                }
            },
            over_request: f.over_request.map(|report| report.to_string()),
            intended_use: f.intended_use.map(|report| report.to_string()),
        }
    }
}

impl From<engine_ports::VerifierInfo> for VerifierInfo {
    fn from(v: engine_ports::VerifierInfo) -> Self {
        Self {
            name: v.name,
            client_id: v.client_id,
            client_id_scheme: v.client_id_scheme.into(),
            domain: v.domain,
            logo_uri: v.logo_uri,
            trusted: v.trusted,
            framework: v.framework,
            reason: v.reason,
            trust_context: v.trust_context.map(|context| context.to_string()),
            registration: v.registration.map(Into::into),
        }
    }
}

impl From<VerifierInfo> for engine_ports::VerifierInfo {
    fn from(v: VerifierInfo) -> Self {
        Self {
            name: v.name,
            client_id: v.client_id,
            client_id_scheme: match v.client_id_scheme {
                ClientIdScheme::X509SanDns => engine_ports::ClientIdScheme::X509SanDns,
                ClientIdScheme::X509SanUri => engine_ports::ClientIdScheme::X509SanUri,
                ClientIdScheme::X509Hash => engine_ports::ClientIdScheme::X509Hash,
                ClientIdScheme::DecentralizedIdentifier => {
                    engine_ports::ClientIdScheme::DecentralizedIdentifier
                }
                ClientIdScheme::VerifierAttestation => {
                    engine_ports::ClientIdScheme::VerifierAttestation
                }
                ClientIdScheme::RedirectUri => engine_ports::ClientIdScheme::RedirectUri,
                ClientIdScheme::Unknown => engine_ports::ClientIdScheme::Unknown(String::new()),
            },
            domain: v.domain,
            logo_uri: v.logo_uri,
            trusted: v.trusted,
            framework: v.framework,
            reason: v.reason,
            trust_context: v
                .trust_context
                .and_then(|text| serde_json::from_str(&text).ok()),
            registration: None,
        }
    }
}

/// One credential the host selected to present. Mirrors
/// `engine_ports::VpSelection`.
#[derive(uniffi::Record, Clone, Debug)]
pub struct VpSelection {
    /// The DCQL query's credential id this selection answers.
    pub credential_query_id: String,
    /// The wallet credential to present.
    pub credential_id: String,
    /// The claim names the presentation discloses.
    pub disclosed_claims: Vec<String>,
}

impl From<VpSelection> for engine_ports::VpSelection {
    fn from(s: VpSelection) -> Self {
        Self {
            credential_query_id: s.credential_query_id,
            credential_id: s.credential_id,
            disclosed_claims: s.disclosed_claims,
        }
    }
}

impl From<engine_ports::VpSelection> for VpSelection {
    fn from(s: engine_ports::VpSelection) -> Self {
        Self {
            credential_query_id: s.credential_query_id,
            credential_id: s.credential_id,
            disclosed_claims: s.disclosed_claims,
        }
    }
}

/// The presentation match request. Mirrors `engine_ports::MatchParams`.
#[derive(uniffi::Record, Clone, Debug)]
pub struct MatchParams {
    /// The flow.
    pub flow_id: String,
    /// The DCQL query as raw JSON text, when the request carried one.
    pub dcql_query: Option<String>,
    /// The scope, when the request used scope instead of a query.
    pub scope: String,
    /// The verifier as the consent UI shows it.
    pub verifier: VerifierInfo,
    /// The transaction data entries, raw, for the UI's summary.
    pub transaction_data: Vec<String>,
    /// The request's client metadata as raw JSON text — the verifier's
    /// `vp_formats_supported` (the zkp_req circuit lists the wallet's
    /// planner reads) and the consent's `client_name`/`logo_uri` ride it.
    /// Absent when the request carried none.
    pub client_metadata: Option<String>,
}

impl From<engine_ports::MatchParams> for MatchParams {
    fn from(m: engine_ports::MatchParams) -> Self {
        Self {
            flow_id: m.flow_id,
            dcql_query: m.dcql_query.map(|query| query.to_string()),
            scope: m.scope,
            verifier: m.verifier.into(),
            transaction_data: m.transaction_data,
            client_metadata: m.client_metadata.map(|metadata| metadata.to_string()),
        }
    }
}

/// The match answer. Mirrors `engine_ports::MatchResult`.
#[derive(uniffi::Record, Clone, Debug)]
pub struct MatchResult {
    /// The selected credentials; empty means nothing matched.
    pub selections: Vec<VpSelection>,
}

impl From<engine_ports::MatchResult> for MatchResult {
    fn from(r: engine_ports::MatchResult) -> Self {
        Self {
            selections: r.selections.into_iter().map(Into::into).collect(),
        }
    }
}

/// The presentation construction request. Mirrors
/// `engine_ports::VpParams`.
#[derive(uniffi::Record, Clone, Debug)]
pub struct VpParams {
    /// The flow.
    pub flow_id: String,
    /// The audience (the client_id, or the redirect_uri fallback).
    pub audience: String,
    /// The request's nonce.
    pub nonce: String,
    /// The selected credentials to present.
    pub selections: Vec<VpSelection>,
    /// The response endpoint (the mdoc session transcript input).
    pub response_uri: String,
    /// The verifier encryption key's JWK thumbprint, for
    /// direct_post.jwt's OpenID4VPHandover — empty otherwise.
    pub verifier_jwk_thumbprint: String,
    /// The verifier's session id (the ZK/PPID verifier_context) —
    /// empty for non-ZK presentations.
    pub verifier_session_id: String,
    /// The transaction data entries, raw — the KB-JWT hashes.
    pub transaction_data: Vec<String>,
    /// The DCQL query as raw JSON text, when the request carried one —
    /// the presenter's transaction-data binding validates the entries'
    /// credential_ids against it (wmp-openid4x §3.2.5).
    pub dcql_query: Option<String>,
    /// The request as the engine verified it — the wallet's ZK policy
    /// gate and the JARM audience read it. Absent for a request the
    /// engine did not verify. Mirrors `engine_ports::VpVerifiedRequest`.
    pub verified_request: Option<VpVerifiedRequest>,
    /// The verifier's response encryption parameters (the JWK for
    /// direct_post.jwt's JARM). Absent for a plain response mode.
    /// Mirrors `engine_ports::VpResponseEncryption`.
    pub response_encryption: Option<VpResponseEncryption>,
    /// The Digital Credentials API channel's origin (OpenID4VP 1.0 §8.4): the KB-JWT's `aud`
    /// and the mdoc `OpenID4VPDCAPIHandover`'s origin (B.2.6.2). Empty for the redirect response
    /// modes.
    #[uniffi(default = "")]
    pub origin: String,
}

/// The request as the engine VERIFIED it — the embedded mirror of
/// `engine_ports::VpVerifiedRequest`: the wallet's ZK policy gate reads
/// `signed` AND `signature_verification == "verified"`, and the JARM
/// audience is the certificate-authenticated `client_id`.
#[derive(uniffi::Record, Clone, Debug)]
pub struct VpVerifiedRequest {
    /// The client_id the request object's certificate authenticated.
    pub client_id: String,
    /// The client_id scheme, as the engine inferred it.
    pub client_id_scheme: String,
    /// The response mode's wire name.
    pub response_mode: String,
    /// The response URI the engine validated.
    pub response_uri: String,
    /// Whether the request object's signature was verified.
    pub signed: bool,
    /// `verified` or `none` — the engine verifies synchronously at
    /// parse and never defers.
    pub signature_verification: String,
    /// The raw request JWT, when the request object was signed.
    pub request_jwt: Option<String>,
}

/// The verifier's response encryption parameters — the embedded mirror
/// of `engine_ports::VpResponseEncryption`.
#[derive(uniffi::Record, Clone, Debug)]
pub struct VpResponseEncryption {
    /// The verifier's JWK (the response-encryption key), as raw JSON
    /// text — the uniffi surface carries strings, the wallet parses.
    pub jwk: String,
    /// The JARM key wrapping algorithm (RSA-OAEP, ECDH-ES, …).
    pub alg: String,
    /// The content encryption algorithm (A128GCM, A256GCM, …).
    pub enc: String,
}

impl From<engine_ports::VpParams> for VpParams {
    fn from(p: engine_ports::VpParams) -> Self {
        Self {
            flow_id: p.flow_id,
            audience: p.audience,
            nonce: p.nonce,
            selections: p.selections.into_iter().map(Into::into).collect(),
            response_uri: p.response_uri,
            verifier_jwk_thumbprint: p.verifier_jwk_thumbprint,
            verifier_session_id: p.verifier_session_id,
            transaction_data: p.transaction_data,
            dcql_query: p.dcql_query.map(|query| query.to_string()),
            verified_request: p.verified_request.map(Into::into),
            response_encryption: p.response_encryption.map(Into::into),
            origin: p.origin,
        }
    }
}

impl From<engine_ports::VpVerifiedRequest> for VpVerifiedRequest {
    fn from(v: engine_ports::VpVerifiedRequest) -> Self {
        Self {
            client_id: v.client_id,
            client_id_scheme: v.client_id_scheme,
            response_mode: v.response_mode,
            response_uri: v.response_uri,
            signed: v.signed,
            signature_verification: v.signature_verification,
            request_jwt: v.request_jwt,
        }
    }
}

impl From<engine_ports::VpResponseEncryption> for VpResponseEncryption {
    fn from(e: engine_ports::VpResponseEncryption) -> Self {
        Self {
            jwk: e.jwk.to_string(),
            alg: e.alg,
            enc: e.enc,
        }
    }
}

/// The presentation answer. Mirrors `engine_ports::VpResult`.
#[derive(uniffi::Record, Clone, Debug)]
pub struct VpResult {
    /// The VP token: newline-separated per selection, or a pre-formed
    /// JSON object.
    pub vp_token: String,
    /// The sign refusal, when the host answered with a refusal instead
    /// of a token (the Go `sign_response.error_code`, #472): the
    /// engine answers the verifier `access_denied` at once.
    pub refusal: Option<SignRefusal>,
}

/// A sign-stage refusal with its allowlisted code (the Go
/// `SignError.Code` — only the code crosses, never the wallet's
/// free-form reason).
#[derive(uniffi::Record, Clone, Debug)]
pub struct SignRefusal {
    /// The refusal's code: `SIGN_REFUSED` (the user declined at the
    /// sign step) or `UNSUPPORTED_TRANSACTION_DATA` (the client
    /// refuses a transaction type only it can judge).
    pub code: String,
}

impl From<VpResult> for engine_ports::VpResult {
    fn from(r: VpResult) -> Self {
        Self {
            vp_token: r.vp_token,
            refusal: r
                .refusal
                .map(|refusal| engine_ports::SignRefusal { code: refusal.code }),
        }
    }
}

impl From<engine_ports::VpResult> for VpResult {
    fn from(r: engine_ports::VpResult) -> Self {
        Self {
            vp_token: r.vp_token,
            refusal: r.refusal.map(|refusal| SignRefusal { code: refusal.code }),
        }
    }
}

/// The client-held DPoP proof request. Mirrors
/// `engine_ports::DpopProofParams`.
#[derive(uniffi::Record, Clone, Debug)]
pub struct DpopProofParams {
    /// The flow.
    pub flow_id: String,
    /// The device key to sign with, named when the flow knows it.
    pub key_id: Option<String>,
    /// The HTTP method the proof is bound to.
    pub htm: String,
    /// The HTTP URI the proof is bound to.
    pub htu: String,
    /// The access token, when a resource request is being proofed.
    pub access_token: String,
    /// The server-provided DPoP nonce, when one was demanded.
    pub nonce: String,
    /// The JWS algorithms the proof may use (RFC 9449 §5.1), most
    /// preferred first — the intersection of the authorization server's
    /// `dpop_signing_alg_values_supported` and the wallet's preference.
    /// Empty: unconstrained (an AS that publishes no list); a host whose
    /// device key matches none of them refuses (#404).
    pub algorithms: Vec<String>,
}

impl From<engine_ports::DpopProofParams> for DpopProofParams {
    fn from(p: engine_ports::DpopProofParams) -> Self {
        Self {
            flow_id: p.flow_id,
            key_id: p.key_id,
            htm: p.htm,
            htu: p.htu,
            access_token: p.access_token,
            nonce: p.nonce,
            algorithms: p.algorithms,
        }
    }
}

/// The DPoP proof answer. Mirrors `engine_ports::DpopProofResult`.
#[derive(uniffi::Record, Clone, Debug)]
pub struct DpopProofResult {
    /// The proof JWT (`dpop+jwt`).
    pub proof: String,
}

impl From<DpopProofResult> for engine_ports::DpopProofResult {
    fn from(r: DpopProofResult) -> Self {
        Self { proof: r.proof }
    }
}

/// The consent request. Mirrors `engine_ports::ConsentParams`.
#[derive(uniffi::Record, Clone, Debug)]
pub struct ConsentParams {
    /// The flow.
    pub flow_id: String,
    /// The verified verifier this disclosure is for.
    pub verifier: VerifierInfo,
    /// What the verifier asks for.
    pub purpose: String,
    /// The claims the verifier requests.
    pub requested_claims: Vec<String>,
    /// The transaction data entries.
    pub transaction_data: Vec<String>,
}

impl From<ConsentParams> for engine_ports::ConsentParams {
    fn from(p: ConsentParams) -> Self {
        Self {
            flow_id: p.flow_id,
            verifier: p.verifier.into(),
            purpose: p.purpose,
            requested_claims: p.requested_claims,
            transaction_data: p.transaction_data,
        }
    }
}

/// The consent answer. Mirrors `engine_ports::ConsentResult`.
#[derive(uniffi::Record, Clone, Debug)]
pub struct ConsentResult {
    /// Whether the user consented.
    pub consented: bool,
}

impl From<engine_ports::ConsentResult> for ConsentResult {
    fn from(r: engine_ports::ConsentResult) -> Self {
        Self {
            consented: r.consented,
        }
    }
}

// ─── The SDK's error type ────────────────────────────────────────────────

/// The error the SDK's foreign implementations answer with.
#[derive(uniffi::Error, Clone, Debug)]
pub enum SdkError {
    /// The network refused.
    NetworkRefused,
    /// The transport failed.
    Transport(String),
    /// The host declined.
    Declined,
    /// The host cannot answer.
    Cannot(String),
    /// The operation is not implemented by this PDP/host. Maps to
    /// `PdpError::NotImplemented` (the only answer that uses the ARF
    /// entitlement grace) rather than to a transport/evaluator error,
    /// which would fail the flow closed.
    NotImplemented,
    /// An internal error.
    Internal,
}

impl std::fmt::Display for SdkError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let text = match self {
            Self::NetworkRefused => "network refused",
            Self::Transport(detail) => return write!(f, "transport: {detail}"),
            Self::Declined => "declined",
            Self::Cannot(detail) => return write!(f, "cannot: {detail}"),
            Self::NotImplemented => "not implemented",
            Self::Internal => "internal",
        };
        write!(f, "engine-adapter-sdk: {text}")
    }
}

/// An exception an app's callback raised outside `SdkException` is the app's internal failure.
/// The signing-key ask reads `SdkException.Cannot` as a refusal, so this conversion answers
/// `Internal`. UniFFI's callback trampoline hands every other exception to this conversion;
/// without it the engine panics.
impl From<uniffi::UnexpectedUniFFICallbackError> for SdkError {
    fn from(_unexpected: uniffi::UnexpectedUniFFICallbackError) -> Self {
        Self::Internal
    }
}

impl From<engine_ports::HttpError> for SdkError {
    fn from(err: engine_ports::HttpError) -> Self {
        match err {
            engine_ports::HttpError::Refused => Self::NetworkRefused,
            engine_ports::HttpError::Transport(detail) => Self::Transport(detail),
        }
    }
}

impl From<engine_ports::HostError> for SdkError {
    fn from(err: engine_ports::HostError) -> Self {
        match err {
            engine_ports::HostError::Declined => Self::Declined,
            engine_ports::HostError::Cannot(detail) => Self::Cannot(detail),
            unsupported @ engine_ports::HostError::Unsupported => {
                Self::Cannot(unsupported.to_string())
            }
        }
    }
}

// ─── The port traits, with UniFFI derives ────────────────────────────────

/// The engine's HTTP port: the host performs each request with its
/// platform stack. The Kotlin/Swift implementation of this trait is the
/// adapter's `engine_ports::HttpClient`.
#[uniffi::export(callback_interface)]
#[async_trait::async_trait]
pub trait HttpClient: Send + Sync {
    /// Performs one request and answers the world's reply.
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, SdkError>;
}

/// The wallet host: the sub-flows the engine asks the wallet's user for.
/// The Kotlin/Swift implementation is the adapter's
/// `engine_ports::Host`.
#[uniffi::export(callback_interface)]
#[async_trait::async_trait]
pub trait Host: Send + Sync {
    /// Asks the host to sign the given input.
    async fn request_sign(&self, params: SignParams) -> Result<SignResult, SdkError>;

    /// Asks the host to match the wallet's credentials against the DCQL
    /// query and select what to present. An empty answer means nothing
    /// matched: the flow ends there.
    async fn request_match(&self, params: MatchParams) -> Result<MatchResult, SdkError>;

    /// Asks the host to construct and sign the VP token for the
    /// selected credentials — the wallet's presentation formats and
    /// key custody live in the host.
    async fn request_vp(&self, params: VpParams) -> Result<VpResult, SdkError>;

    /// Asks the host for a client-held DPoP proof; the engine falls
    /// back to its own key when the host cannot answer.
    async fn request_dpop_proof(
        &self,
        params: DpopProofParams,
    ) -> Result<DpopProofResult, SdkError>;

    /// Asks the host's user for consent.
    async fn request_consent(&self, params: ConsentParams) -> Result<ConsentResult, SdkError>;

    /// Asks the host's user for the transaction code.
    async fn request_tx_code(&self, flow_id: String) -> Result<String, SdkError>;

    /// Opens `url` in the host's browser. For an issuance flow, `url` is the
    /// authorization-code grant's authorization URL. For a presentation flow,
    /// it is the `redirect_uri` that the Verifier answered. `flow_id` names the
    /// flow.
    async fn open_authorization(&self, flow_id: String, url: String) -> Result<(), SdkError>;

    /// Asks the host for the public JWK of a named signing key, so the
    /// engine can identify the key in the proof headers it builds. Keys
    /// always live in the app; the engine only ever sees the public
    /// JWK. An app that throws `SdkException.Cannot` or `SdkException.Declined`,
    /// or answers an empty `jwk`, offers no key, and the proofs carry no key
    /// identification. Any other exception or a `jwk` that is no JSON fails the
    /// issuance.
    async fn request_signing_key(
        &self,
        params: SigningKeyParams,
    ) -> Result<SigningKeyResult, SdkError>;

    /// Asks the host for a client attestation (a Wallet Instance
    /// Attestation and its proof of possession), when the AS demands
    /// one. A refusal continues without client attestation.
    async fn request_attestation(
        &self,
        params: AttestationParams,
    ) -> Result<AttestationResult, SdkError>;

    /// Asks the host's user to pick one of the offered credential
    /// configurations, when the offer names more than one. A refusal
    /// fails the flow closed (exactly one configuration is
    /// auto-selected and never asked).
    async fn request_credential_selection(
        &self,
        params: CredentialSelectionParams,
    ) -> Result<CredentialSelectionResult, SdkError>;

    /// Asks the host to generate the response-encryption key pair for
    /// one credential request's offer (issue #59): answer with the
    /// PUBLIC JWK, hold the private half for
    /// [`Host::request_decrypt_credential_response`]. The default
    /// refusal keeps pre-#59 hosts working (the legacy engine-held
    /// ephemeral key).
    async fn request_response_encryption_key(
        &self,
        _params: ResponseEncryptionKeyParams,
    ) -> Result<ResponseEncryptionKeyResult, SdkError> {
        Err(SdkError::Cannot(
            "response-encryption keys are engine-held on this host".to_owned(),
        ))
    }

    /// Asks the host to open a JWE-encrypted credential response with
    /// the private half of the key its
    /// [`Host::request_response_encryption_key`] answer generated
    /// (issue #59). The default refusal keeps pre-#59 hosts working
    /// (the legacy engine-held decrypt).
    async fn request_decrypt_credential_response(
        &self,
        _params: DecryptCredentialResponseParams,
    ) -> Result<DecryptCredentialResponseResult, SdkError> {
        Err(SdkError::Cannot(
            "credential responses are engine-decrypted on this host".to_owned(),
        ))
    }

    /// Reports progress on a flow. The engine calls it on no flow: each flow's progress reaches
    /// the app as a `wmp.flow.progress` notification, which `WmpEngine::take_notifications` and
    /// `WmpEngine::read_notification` answer.
    fn progress(&self, flow_id: String, step: String, detail: Option<String>);
}

/// The four callbacks required for OpenID4VP, given to
/// [`create_engine_with_presentation`](crate::engine::create_engine_with_presentation).
/// A host that gives this interface answers all four asks.
#[uniffi::export(callback_interface)]
#[async_trait::async_trait]
pub trait PresentationHost: Send + Sync {
    /// Recheck live eligibility and return a fresh reading from the unlocked account's matcher.
    async fn request_wallet(&self, flow_id: String) -> Result<matcher::WalletReading, SdkError>;

    /// Present the exact disclosures and transactions. Return the user's plan and option
    /// indices or decline. The adapter binds those indices to this review only.
    async fn review(&self, screen: review::ReviewScreen) -> Result<review::ReviewChoice, SdkError>;

    /// Authenticate at the required strength. A cancelled or failed prompt returns
    /// [`SdkError::Declined`].
    async fn authenticate(
        &self,
        requirement: interaction::AuthenticationRequirement,
    ) -> Result<interaction::AuthenticationEvidence, SdkError>;

    /// Show the recipient and ask the user whether to release a held error.
    async fn on_held_error(
        &self,
        error: interaction::HeldError,
    ) -> Result<interaction::ErrorAction, SdkError>;
}

/// A wallet with a prover passes this host to `create_engine_with_proofs`.
/// The adapter checks the proof job and handles the wire encoding.
#[uniffi::export(callback_interface)]
#[async_trait::async_trait]
pub trait ProofHost: Send + Sync {
    /// Load the 16-byte seed for this instance from protected storage after user approval.
    async fn seed(&self, credential_id: String) -> Result<Vec<u8>, SdkError>;

    /// Prove on the wallet's worker. Keep the witness private and return a typed refusal
    /// on cancellation or when the required system cannot be loaded.
    async fn prove(&self, job: proving::ProofJob) -> Result<proving::ProofAnswer, SdkError>;
}

/// The local issuer's protected storage, hardware attestations and holder contributions.
#[uniffi::export(callback_interface)]
#[async_trait::async_trait]
pub trait IssuanceHost: Send + Sync {
    /// Stage the issuance before completion. An error stops completion.
    async fn receive_issuance(&self, receipt: receipt::IssuanceReceipt) -> Result<(), SdkError>;

    /// Return the provider's compact Key Attestation JWT (OpenID4VCI Appendix F.3).
    async fn request_key_attestation(
        &self,
        request: receipt::KeyAttestationRequest,
    ) -> Result<String, SdkError>;

    /// Return the holder's 32-byte PSC commitment. The secret stays in the wallet.
    async fn request_holder_commitment(
        &self,
        subject: receipt::IssuanceSubject,
    ) -> Result<Vec<u8>, SdkError>;

    /// Answer in request order. Leave an entry absent to omit it (Credential Auxiliary Data §6).
    async fn request_auxiliary_data(
        &self,
        subject: receipt::IssuanceSubject,
        entries: Vec<receipt::AuxiliaryEntry>,
    ) -> Result<Vec<Option<receipt::AuxiliaryValue>>, SdkError>;
}

// ─── The smoke test target ───────────────────────────────────────────────

/// Drives one flow through both ports, end to end. This is the P0.4
/// smoke's target — the engine core's calling shape.
#[uniffi::export(async_runtime = "tokio")]
pub async fn run_pre_authorized_flow(
    http: Box<dyn HttpClient>,
    host: Box<dyn Host>,
    issuer_url: String,
) -> Result<String, SdkError> {
    let metadata = http
        .send(HttpRequest {
            method: "GET".to_owned(),
            url: format!("{issuer_url}/.well-known/openid-credential-issuer"),
            headers: Vec::new(),
            body: Vec::new(),
            purpose: FetchPurpose::IssuerMetadata,
            max_response_bytes: 1_048_576,
            redirects: RedirectPolicy::None,
            allow_plaintext: false,
            timeout_ms: 10_000,
        })
        .await?;
    if metadata.status != 200 {
        return Err(SdkError::Transport(format!(
            "metadata answered {}",
            metadata.status
        )));
    }
    let tx_code = host.request_tx_code("flow-1".to_owned()).await?;
    if tx_code.is_empty() {
        return Err(SdkError::Declined);
    }
    let token = http
        .send(HttpRequest {
            method: "POST".to_owned(),
            url: format!("{issuer_url}/token"),
            headers: vec![HeaderPair {
                name: "content-type".to_owned(),
                value: "application/x-www-form-urlencoded".to_owned(),
            }],
            body: format!("tx_code={tx_code}").into_bytes(),
            purpose: FetchPurpose::Token,
            max_response_bytes: 262_144,
            redirects: RedirectPolicy::None,
            allow_plaintext: false,
            timeout_ms: 10_000,
        })
        .await?;
    if token.status != 200 {
        return Err(SdkError::Transport(format!(
            "token answered {}",
            token.status
        )));
    }
    Ok(String::from_utf8_lossy(&token.body).to_string())
}

/// A smoke that needs no host.
#[uniffi::export(async_runtime = "tokio")]
pub async fn ping() -> String {
    tokio::time::sleep(std::time::Duration::from_millis(1)).await;
    "pong".to_owned()
}

// ─── The key, attestation and selection asks ─────────────────────────────

/// The signing-key request. Mirrors `engine_ports::SigningKeyParams`.
#[derive(uniffi::Record, Clone, Debug)]
pub struct SigningKeyParams {
    /// The flow the ask belongs to.
    pub flow_id: String,
    /// The credential configuration this key is for (go-wallet-backend#558's
    /// twin): the client pairs each key with the completion entry carrying
    /// the same id. Absent when the ask is not one configuration's.
    pub credential_configuration_id: Option<String>,
    /// The key the engine will sign with, named when the flow knows it.
    pub key_id: Option<String>,
    /// Whether the host must answer with a FRESH key (the OID4VCI batch
    /// rule: each credential in a batch binds to its own key —
    /// SDJWT-10.1). Default false.
    pub fresh: bool,
    /// The JWS algorithm the key signs with: `ES256` (P-256) or `ES384` (P-384). A host
    /// without a key of this algorithm refuses; it never answers a key of another.
    pub algorithm: String,
}

impl From<SigningKeyParams> for engine_ports::SigningKeyParams {
    fn from(p: SigningKeyParams) -> Self {
        Self {
            flow_id: p.flow_id,
            credential_configuration_id: p.credential_configuration_id,
            key_id: p.key_id,
            fresh: p.fresh,
            algorithm: p.algorithm,
        }
    }
}

/// The public JWK answer. Mirrors `engine_ports::SigningKeyResult`.
#[derive(uniffi::Record, Clone, Debug)]
pub struct SigningKeyResult {
    /// The public JWK as JSON text, public members only. The empty string is no key.
    pub jwk: String,
}

/// The answer as the engine reads it. An empty `jwk` is no key, as on `main`: the released Kotlin
/// and Swift SDKs answer it when the wallet holds no key. It reads as `null`, engine-ports' absent
/// `jwk`. Any other `jwk` that is no JSON fails the conversion.
impl TryFrom<SigningKeyResult> for engine_ports::SigningKeyResult {
    type Error = serde_json::Error;

    fn try_from(r: SigningKeyResult) -> Result<Self, Self::Error> {
        if r.jwk.is_empty() {
            return Ok(Self::default());
        }
        Ok(Self {
            jwk: serde_json::from_str(&r.jwk)?,
        })
    }
}

/// The response-encryption key ask (issue #59): the host generates a
/// fresh P-256 pair for one credential request's encryption offer and
/// answers with the PUBLIC JWK only — the private half stays on the
/// host (the Go wallet-frontend's client-held key). Mirrors
/// `engine_ports::ResponseEncryptionKeyParams`/`Result`.
#[derive(uniffi::Record, Clone, Debug)]
pub struct ResponseEncryptionKeyParams {
    /// The flow the ask belongs to.
    pub flow_id: String,
    /// The credential configuration this key encrypts the response of
    /// (the #558 pairing): the client pairs the key — and the
    /// credential it decrypts — with the completion entry of the same
    /// id.
    pub credential_configuration_id: String,
    /// The negotiated key-agreement algorithm (the engine resolved it
    /// against the issuer's credential_response_encryption).
    pub alg: String,
    /// The negotiated content-encryption method.
    pub enc: String,
    /// Whether the client may decline the key (WMP OpenID4x §3.1.5.1,
    /// spec #32): true when the issuer requires encryption, or when
    /// the configuration's `auxiliary_data_supported.to_wallet` lists
    /// a Secret Values type (Credential Auxiliary Data §7.1); false
    /// otherwise.
    pub required: bool,
}

/// The response-encryption key answer: the public JWK of the pair the
/// host generated and holds.
#[derive(uniffi::Record, Clone, Debug)]
pub struct ResponseEncryptionKeyResult {
    /// The public JWK as JSON text, public members only.
    pub public_jwk: String,
}

/// The credential-response decrypt ask (issue #59): the host opens the
/// JWE with the private half of the key it generated. Mirrors
/// `engine_ports::DecryptCredentialResponseParams`/`Result`.
#[derive(uniffi::Record, Clone, Debug)]
pub struct DecryptCredentialResponseParams {
    /// The flow the ask belongs to.
    pub flow_id: String,
    /// The credential configuration this response is for (#558's
    /// pairing).
    pub credential_configuration_id: String,
    /// True when the JWE answers a Deferred Credential Request
    /// (OID4VCI 1.0 §9) — the Go engine's shape.
    pub deferred: bool,
    /// The compact JWE the issuer answered.
    pub jwe: String,
}

/// The decrypt answer: the plaintext credential response, as JSON
/// text.
#[derive(uniffi::Record, Clone)]
pub struct DecryptCredentialResponseResult {
    /// The decrypted credential response as JSON text.
    pub response: String,
}

/// Writes [`engine_ports::Redacted`] for the response, which may deliver a seed
/// (privatedata-spec 5A.2).
impl std::fmt::Debug for DecryptCredentialResponseResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DecryptCredentialResponseResult")
            .field("response", &engine_ports::Redacted)
            .finish()
    }
}

/// The client-attestation request. Mirrors
/// `engine_ports::AttestationParams`.
#[derive(uniffi::Record, Clone, Debug)]
pub struct AttestationParams {
    /// The flow the ask belongs to.
    pub flow_id: String,
    /// The PoP audience: the authorization server.
    pub audience: String,
    /// The client_id the WIA names as `sub`.
    pub client_id: String,
    /// The server-provided challenge, when the AS demanded one.
    pub challenge: String,
    /// The JWS algorithms the PoP may use: the intersection of the
    /// authorization server's
    /// `client_attestation_pop_signing_alg_values_supported`
    /// (draft-ietf-oauth-attestation-based-client-auth §5.1) and the
    /// wallet's preference, most preferred first. Empty: unconstrained
    /// (#404).
    pub algorithms: Vec<String>,
}

impl From<AttestationParams> for engine_ports::AttestationParams {
    fn from(p: AttestationParams) -> Self {
        Self {
            flow_id: p.flow_id,
            audience: p.audience,
            client_id: p.client_id,
            challenge: p.challenge,
            algorithms: p.algorithms,
        }
    }
}

/// The client-attestation answer. Mirrors
/// `engine_ports::AttestationResult`.
#[derive(uniffi::Record, Clone, Debug, Default)]
pub struct AttestationResult {
    /// The Wallet Instance Attestation JWT, when the host provided one.
    pub wia: String,
    /// The PoP JWT binding the WIA to the audience, when provided.
    pub pop: String,
}

impl From<AttestationResult> for engine_ports::AttestationResult {
    fn from(r: AttestationResult) -> Self {
        Self {
            wia: r.wia,
            pop: r.pop,
        }
    }
}

/// One credential configuration the host may select. Mirrors
/// `engine_ports::AvailableCredential`.
#[derive(uniffi::Record, Clone, Debug)]
pub struct AvailableCredential {
    /// The configuration's id.
    pub id: String,
    /// The first display entry, as JSON text, for the selection UI.
    pub display: Option<String>,
    /// The configuration's credential format identifier.
    pub format: String,
    /// The `vct`, when the configuration carries one.
    pub vct: String,
    /// The mdoc document type, when supplied for local review.
    pub doc_type: Option<String>,
}

impl From<engine_ports::AvailableCredential> for AvailableCredential {
    fn from(a: engine_ports::AvailableCredential) -> Self {
        Self {
            id: a.id,
            display: a.display.map(|display| display.to_string()),
            format: a.format,
            vct: a.vct,
            doc_type: a.doc_type,
        }
    }
}

/// The configuration as the engine reads it: a `display` that is no JSON fails the conversion.
impl TryFrom<AvailableCredential> for engine_ports::AvailableCredential {
    type Error = serde_json::Error;

    fn try_from(a: AvailableCredential) -> Result<Self, Self::Error> {
        Ok(Self {
            id: a.id,
            display: a
                .display
                .map(|text| serde_json::from_str(&text))
                .transpose()?,
            format: a.format,
            vct: a.vct,
            doc_type: a.doc_type,
        })
    }
}

/// Prompt for a transaction code (OpenID4VCI 1.0 §4.1.1).
#[derive(uniffi::Record, Clone, Debug)]
pub struct TxCodePrompt {
    /// Issuer guidance for retrieving the code.
    pub description: Option<String>,
    /// Expected length, when specified.
    pub length: Option<u32>,
    /// `numeric` (the default) or `text`.
    pub input_mode: String,
}

impl From<engine_ports::TxCodePrompt> for TxCodePrompt {
    fn from(p: engine_ports::TxCodePrompt) -> Self {
        Self {
            description: p.description,
            length: p.length,
            input_mode: p.input_mode,
        }
    }
}

impl From<TxCodePrompt> for engine_ports::TxCodePrompt {
    fn from(p: TxCodePrompt) -> Self {
        Self {
            description: p.description,
            length: p.length,
            input_mode: p.input_mode,
        }
    }
}

/// The credential configuration selection ask. Mirrors
/// `engine_ports::CredentialSelectionParams`.
#[derive(uniffi::Record, Clone, Debug)]
pub struct CredentialSelectionParams {
    /// The flow the selection belongs to.
    pub flow_id: String,
    /// The issuer evaluated for this local offer. Empty on the remote path.
    pub credential_issuer: String,
    /// Prompt details when the local offer requires a transaction code.
    pub tx_code: Option<TxCodePrompt>,
    /// The configurations on offer, in the offer's order.
    pub available: Vec<AvailableCredential>,
}

/// The ask as the engine reads it: a configuration whose `display` is no JSON fails the
/// conversion.
impl TryFrom<CredentialSelectionParams> for engine_ports::CredentialSelectionParams {
    type Error = serde_json::Error;

    fn try_from(p: CredentialSelectionParams) -> Result<Self, Self::Error> {
        Ok(Self {
            flow_id: p.flow_id,
            credential_issuer: p.credential_issuer,
            tx_code: p.tx_code.map(Into::into),
            available: p
                .available
                .into_iter()
                .map(engine_ports::AvailableCredential::try_from)
                .collect::<Result<_, _>>()?,
        })
    }
}

/// The selection answer: the SET of configurations the user chose
/// (#28). Mirrors `engine_ports::CredentialSelectionResult`.
#[derive(uniffi::Record, Clone, Debug)]
pub struct CredentialSelectionResult {
    /// The chosen configuration's id (the pre-#28 single-member answer;
    /// a one-element set).
    pub credential_configuration_id: Option<String>,
    /// The chosen configurations' ids: a subset of the offer (one,
    /// several, or all), in any order — the engine applies the offer's.
    pub credential_configuration_ids: Vec<String>,
}

impl From<CredentialSelectionResult> for engine_ports::CredentialSelectionResult {
    fn from(r: CredentialSelectionResult) -> Self {
        Self {
            credential_configuration_id: r.credential_configuration_id,
            credential_configuration_ids: r.credential_configuration_ids,
        }
    }
}

// ─── The trust port (the PDP) ────────────────────────────────────────────

/// The trust evaluation request. Mirrors
/// `engine_ports::EvaluationRequest`.
#[derive(uniffi::Record, Clone, Debug)]
pub struct EvaluationRequest {
    /// The subject whose trust is being evaluated.
    pub subject: String,
    /// The key material, as the engine extracted it.
    pub key_material: Vec<u8>,
    /// The resource type being resolved, when there is one.
    pub resource_type: Option<String>,
    /// The evaluation's context, as JSON text (the client_id scheme,
    /// the response/redirect URIs, the trust chain, the attestation).
    pub context: String,
    /// The IACA certificates of an mdoc issuer, each the standard base64 of one DER X.509
    /// certificate. The issuance's evaluation of the IACAs fills them and leaves `key_material`
    /// empty; every other evaluation leaves them empty.
    #[uniffi(default = [])]
    pub mdoc_iacas: Vec<String>,
}

impl From<engine_ports::EvaluationRequest> for EvaluationRequest {
    fn from(r: engine_ports::EvaluationRequest) -> Self {
        let (key_material, mdoc_iacas) = r.evidence.into_slots();
        Self {
            subject: r.subject,
            key_material,
            resource_type: r.resource_type,
            context: r.context.to_string(),
            mdoc_iacas,
        }
    }
}

/// The trust evaluation's verdict. Mirrors
/// `engine_ports::EvaluationResponse`.
#[derive(uniffi::Record, Clone, Debug)]
pub struct EvaluationResponse {
    /// Whether the subject is trusted.
    pub trusted: bool,
    /// The decision text, when there is one.
    pub decision: Option<String>,
    /// The PDP's response context, verbatim JSON text when it carried one
    /// (go-trust's `EvaluationResponseContext` - `display_name`, …). The
    /// recognised member today is `display_name` (a registry's own
    /// human-facing name for the subject), consumed by the wallet's consent
    /// surfaces; uninterpreted elsewhere.
    pub context: Option<String>,
}

/// The verdict as the engine reads it: a `context` that is no JSON fails the conversion.
impl TryFrom<EvaluationResponse> for engine_ports::EvaluationResponse {
    type Error = serde_json::Error;

    fn try_from(r: EvaluationResponse) -> Result<Self, Self::Error> {
        Ok(Self {
            trusted: r.trusted,
            decision: r.decision,
            context: r
                .context
                .map(|text| serde_json::from_str(&text))
                .transpose()?,
        })
    }
}

/// The metadata resolution request. Mirrors
/// `engine_ports::ResolveRequest`.
#[derive(uniffi::Record, Clone, Debug)]
pub struct ResolveRequest {
    /// The URL subject to resolve.
    pub uri: String,
    /// The resource type (`credential_issuer`,
    /// `oauth-authorization-server`, `did_document`).
    pub resource_type: String,
}

impl From<ResolveRequest> for engine_ports::ResolveRequest {
    fn from(r: ResolveRequest) -> Self {
        Self {
            uri: r.uri,
            resource_type: r.resource_type,
        }
    }
}

/// The metadata resolution's answer. Mirrors
/// `engine_ports::ResolveResponse`.
#[derive(uniffi::Record, Clone, Debug)]
pub struct ResolveResponse {
    /// The resolved document, raw.
    pub metadata: Vec<u8>,
    /// Trust information, when the PDP carries it.
    pub trust_info: Option<Vec<u8>>,
}

impl From<ResolveResponse> for engine_ports::ResolveResponse {
    fn from(r: ResolveResponse) -> Self {
        Self {
            metadata: r.metadata,
            trust_info: r.trust_info,
        }
    }
}

/// One offered credential the entitlement evaluator matches against
/// the registration. Mirrors `engine_ports::EntitlementOffer`.
#[derive(uniffi::Record, Clone, Debug)]
pub struct EntitlementOffer {
    /// The OpenID4VCI credential format identifier.
    pub format: String,
    /// The `vct` or `doctype`.
    pub credential_type: String,
}

impl From<EntitlementOffer> for engine_ports::EntitlementOffer {
    fn from(o: EntitlementOffer) -> Self {
        Self {
            format: o.format,
            credential_type: o.credential_type,
        }
    }
}

impl From<engine_ports::EntitlementOffer> for EntitlementOffer {
    fn from(o: engine_ports::EntitlementOffer) -> Self {
        Self {
            format: o.format,
            credential_type: o.credential_type,
        }
    }
}

/// The issuer entitlement evaluation's request. Mirrors
/// `engine_ports::EntitlementRequest`.
#[derive(uniffi::Record, Clone, Debug)]
pub struct EntitlementRequest {
    /// The issuer's identifier.
    pub issuer: String,
    /// The raw issuer metadata document.
    pub metadata: Vec<u8>,
    /// The metadata's signing key material.
    pub key_material: Vec<u8>,
    /// The configurations the flow is about to request.
    pub offers: Vec<EntitlementOffer>,
}

impl From<EntitlementRequest> for engine_ports::EntitlementRequest {
    fn from(r: EntitlementRequest) -> Self {
        Self {
            issuer: r.issuer,
            metadata: r.metadata,
            key_material: r.key_material,
            offers: r.offers.into_iter().map(Into::into).collect(),
        }
    }
}

/// The entitlement mode. Mirrors `engine_ports::EntitlementMode`.
#[derive(uniffi::Enum, Clone, Debug, PartialEq)]
pub enum EntitlementMode {
    /// Records findings and still allows issuance.
    Warn,
    /// Turns the findings into a refusal.
    Fail,
    /// Skips the evaluation.
    Off,
}

impl From<EntitlementMode> for engine_ports::EntitlementMode {
    fn from(m: EntitlementMode) -> Self {
        match m {
            EntitlementMode::Warn => Self::Warn,
            EntitlementMode::Fail => Self::Fail,
            EntitlementMode::Off => Self::Off,
        }
    }
}

impl From<engine_ports::EntitlementMode> for EntitlementMode {
    fn from(m: engine_ports::EntitlementMode) -> Self {
        match m {
            engine_ports::EntitlementMode::Warn => Self::Warn,
            engine_ports::EntitlementMode::Fail => Self::Fail,
            engine_ports::EntitlementMode::Off => Self::Off,
        }
    }
}

/// One entitlement finding. Mirrors `engine_ports::EntitlementFinding`.
#[derive(uniffi::Record, Clone, Debug)]
pub struct EntitlementFinding {
    /// The finding's code.
    pub code: EntitlementCode,
    /// The code's message.
    pub message: String,
    /// The offered type, when the finding is about one.
    pub credential_type: Option<String>,
}

impl From<EntitlementFinding> for engine_ports::EntitlementFinding {
    fn from(f: EntitlementFinding) -> Self {
        Self {
            code: f.code.into(),
            message: f.message,
            credential_type: f.credential_type,
        }
    }
}

impl From<engine_ports::EntitlementFinding> for EntitlementFinding {
    fn from(f: engine_ports::EntitlementFinding) -> Self {
        Self {
            code: f.code.into(),
            message: f.message,
            credential_type: f.credential_type,
        }
    }
}

/// The entitlement finding's code. Mirrors
/// `engine_ports::EntitlementCode`.
#[derive(uniffi::Enum, Clone, Debug, PartialEq)]
pub enum EntitlementCode {
    /// The issuer metadata was signed by no certificate chain.
    NoAccessCertificate,
    /// The chain's leaf does not meet the WRPAC profile.
    NotWrpac,
    /// The issuer metadata carries no registration certificate.
    NoRegistrationCertificate,
    /// The registration certificate is not readable.
    RegistrationMalformed,
    /// The registration certificate is not current.
    RegistrationExpired,
    /// The registration certificate's validity is not conformant.
    RegistrationOverlong,
    /// The registration certificate describes another provider.
    BindingMismatch,
    /// The registered entitlements name no provider role.
    NotProvider,
    /// The provider is not registered for an offered credential.
    TypeNotRegistered,
    /// The registration certificate's signature was not verified.
    RegistrationUnverified,
    /// The signer is no trusted Registrar.
    RegistrarNotTrusted,
    /// Nothing established the signing chain's trust.
    AccessCertificateNotTrusted,
}

impl From<EntitlementCode> for engine_ports::EntitlementCode {
    fn from(c: EntitlementCode) -> Self {
        match c {
            EntitlementCode::NoAccessCertificate => Self::NoAccessCertificate,
            EntitlementCode::NotWrpac => Self::NotWrpac,
            EntitlementCode::NoRegistrationCertificate => Self::NoRegistrationCertificate,
            EntitlementCode::RegistrationMalformed => Self::RegistrationMalformed,
            EntitlementCode::RegistrationExpired => Self::RegistrationExpired,
            EntitlementCode::RegistrationOverlong => Self::RegistrationOverlong,
            EntitlementCode::BindingMismatch => Self::BindingMismatch,
            EntitlementCode::NotProvider => Self::NotProvider,
            EntitlementCode::TypeNotRegistered => Self::TypeNotRegistered,
            EntitlementCode::RegistrationUnverified => Self::RegistrationUnverified,
            EntitlementCode::RegistrarNotTrusted => Self::RegistrarNotTrusted,
            EntitlementCode::AccessCertificateNotTrusted => Self::AccessCertificateNotTrusted,
        }
    }
}

impl From<engine_ports::EntitlementCode> for EntitlementCode {
    fn from(c: engine_ports::EntitlementCode) -> Self {
        match c {
            engine_ports::EntitlementCode::NoAccessCertificate => Self::NoAccessCertificate,
            engine_ports::EntitlementCode::NotWrpac => Self::NotWrpac,
            engine_ports::EntitlementCode::NoRegistrationCertificate => {
                Self::NoRegistrationCertificate
            }
            engine_ports::EntitlementCode::RegistrationMalformed => Self::RegistrationMalformed,
            engine_ports::EntitlementCode::RegistrationExpired => Self::RegistrationExpired,
            engine_ports::EntitlementCode::RegistrationOverlong => Self::RegistrationOverlong,
            engine_ports::EntitlementCode::BindingMismatch => Self::BindingMismatch,
            engine_ports::EntitlementCode::NotProvider => Self::NotProvider,
            engine_ports::EntitlementCode::TypeNotRegistered => Self::TypeNotRegistered,
            engine_ports::EntitlementCode::RegistrationUnverified => Self::RegistrationUnverified,
            engine_ports::EntitlementCode::RegistrarNotTrusted => Self::RegistrarNotTrusted,
            engine_ports::EntitlementCode::AccessCertificateNotTrusted => {
                Self::AccessCertificateNotTrusted
            }
        }
    }
}

/// The entitlement evaluation's decision. Mirrors
/// `engine_ports::EntitlementDecision`.
#[derive(uniffi::Record, Clone, Debug)]
pub struct EntitlementDecision {
    /// Whether issuance may proceed.
    pub allowed: bool,
    /// Which mode produced the decision.
    pub mode: EntitlementMode,
    /// Whether anything was evaluated.
    pub evaluated: bool,
    /// The findings.
    pub findings: Vec<EntitlementFinding>,
    /// True when more findings arose than the answer carries.
    pub findings_truncated: bool,
}

impl From<EntitlementDecision> for engine_ports::EntitlementDecision {
    fn from(d: EntitlementDecision) -> Self {
        Self {
            allowed: d.allowed,
            mode: d.mode.into(),
            evaluated: d.evaluated,
            findings: d.findings.into_iter().map(Into::into).collect(),
            findings_truncated: d.findings_truncated,
        }
    }
}

impl From<engine_ports::EntitlementDecision> for EntitlementDecision {
    fn from(d: engine_ports::EntitlementDecision) -> Self {
        Self {
            allowed: d.allowed,
            mode: d.mode.into(),
            evaluated: d.evaluated,
            findings: d.findings.into_iter().map(Into::into).collect(),
            findings_truncated: d.findings_truncated,
        }
    }
}

/// The engine's trust port: the policy decision point the engine
/// evaluates issuer, verifier and entitlement trust through. The
/// Kotlin/Swift implementation is the adapter's `engine_ports::Pdp` —
/// the app's trust stack (the backend's `/v1/evaluate` over the app's
/// HTTP, or a local evaluator).
#[uniffi::export(callback_interface)]
#[async_trait::async_trait]
pub trait Pdp: Send + Sync {
    /// Evaluates the trust of a subject with the key material the
    /// engine extracted.
    async fn evaluate(&self, request: EvaluationRequest) -> Result<EvaluationResponse, SdkError>;

    /// Resolves a URL to a metadata document (the `/v1/resolve`
    /// shape), including the DID documents of `did:`-schemed verifiers.
    async fn resolve(&self, request: ResolveRequest) -> Result<ResolveResponse, SdkError>;

    /// Evaluates the issuer's entitlement (ARF 6.6.2.3).
    async fn evaluate_entitlement(
        &self,
        request: EntitlementRequest,
    ) -> Result<EntitlementDecision, SdkError>;
}
