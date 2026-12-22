//! The port traits: the only way the engine core touches the world.
//!
//! Everything environmental is a port trait implemented by an adapter:
//! the server adapter (tokio, rustls, MongoDB), the SDK adapter (platform
//! HTTP, platform clock), or the WASM adapter (browser `fetch`,
//! wasm-bindgen). The core depends only on these traits — never on Tokio,
//! never on a socket, never on the wall clock.
//!
//! The traits are `async` (the P0.4 smoke proved async port traits work
//! over UniFFI for Kotlin and Swift). The `wasm32` target does not have
//! threads; the WASM adapter provides a sans-I/O execution model over the
//! same traits (see `docs/architecture-review.md`, finding 3).

#![deny(missing_docs)]
#![deny(unsafe_code)]
// Nothing panics outside the tests. scripts/check_panic_sites.py refuses an
// allow of these lints there and finds the panics they cannot see.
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

use serde::{Deserialize, Serialize};

mod evidence;
mod presentation;
mod receipt;

pub use evidence::{CertificateList, EvaluationEvidence};
pub use receipt::{
    IssuanceReceipt, IssuedBatch, IssuedInstance, ProofKey, ProtectedMetadata, ProtectedRenewal,
};

pub use presentation::{
    Act, ActParams, ActResult, AttackDetectionReport, AuthenticationFactor, AuthenticationParams,
    AuthenticationResult, AuthenticationStrength, CoreConsentParams, CoreConsentResult,
    CredentialRegistration, HeldAuthority, InherenceIsolation, InherenceModality, KeyHolder,
    KnowledgeMethod, PasoState, ProofParams, ProofResult, Recipient, RefusedForm,
    RegisteredCredential, RegisteredDocument, ReviewMap, SeedParams, SeedResult, SignalMeasurement,
    SignalReading, StoredCredential, WalletParams, WalletResult, Wording,
};

// ─── HttpRequest / HttpResponse ──────────────────────────────────────────

/// What an HTTP request is for. The engine core declares the purpose, and
/// the adapter enforces the network policy that purpose implies: the
/// address policy (no private, loopback, link-local or cloud-metadata
/// addresses), the size limit, the redirect policy.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum FetchPurpose {
    /// An issuer's metadata.
    IssuerMetadata,
    /// An authorization server's metadata.
    AsMetadata,
    /// A credential offer by reference.
    Offer,
    /// A nonce endpoint.
    Nonce,
    /// A token endpoint.
    Token,
    /// A credential endpoint.
    Credential,
    /// A deferred credential.
    Deferred,
    /// A notification endpoint.
    Notification,
    /// A request object (RFC 9101).
    RequestObject,
    /// Client metadata.
    ClientMetadata,
    /// A direct_post submission.
    DirectPost,
    /// A JWKS.
    Jwks,
    /// A logo (for display).
    Logo,
    /// The PDP.
    Pdp,
    /// An AS's JWKS (for token validation, not the engine's fetches).
    AsJwks,
    /// A signed credential status list.
    StatusList,
}

/// The redirect policy the engine declares.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum RedirectPolicy {
    /// No redirects: the first response is the answer (RFC 9101 §10.4.1
    /// request objects, and direct_post submissions, where a 307 resends
    /// the body to another URI).
    None,
    /// At most this many hops, http(s) only, no userinfo.
    Max(usize),
}

/// One HTTP request the engine makes. The adapter owns TLS, roots, proxies,
/// the address policy, and the execution; the core states WHY it is
/// fetching and what limits apply.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HttpRequest {
    /// The request's method.
    pub method: String,
    /// The request's URL.
    pub url: String,
    /// The request's headers.
    pub headers: Vec<(String, String)>,
    /// The request's body, when there is one.
    pub body: Vec<u8>,
    /// Why the engine is fetching — the purpose the adapter's network
    /// policy keys on.
    pub purpose: FetchPurpose,
    /// The response size limit the engine declares.
    pub max_response_bytes: usize,
    /// The redirect policy the engine declares.
    pub redirects: RedirectPolicy,
    /// Whether plain http is allowed for this request (from config; off in
    /// production).
    pub allow_plaintext: bool,
    /// The request's timeout.
    pub timeout_ms: u64,
}

/// The world's answer.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HttpResponse {
    /// The response's status.
    pub status: u16,
    /// The response's headers.
    pub headers: Vec<(String, String)>,
    /// The response's body.
    pub body: Vec<u8>,
}

/// Why an HTTP request refused.
#[derive(Debug, thiserror::Error)]
pub enum HttpError {
    /// The adapter refused the request: the address is private, loopback,
    /// link-local or a cloud metadata endpoint; or the URL's scheme is not
    /// allowed; or the size or redirect limit was exceeded.
    #[error("engine: request refused by the adapter's network policy")]
    Refused,
    /// The transport failed (connection refused, timeout, TLS error).
    #[error("engine: transport failed: {0}")]
    Transport(String),
}

// ─── HttpClient ──────────────────────────────────────────────────────────

/// Performs one HTTP request. The adapter owns TLS, roots, proxies,
/// redirects and the address policy; the core states why it is fetching and
/// what limits apply.
///
/// On the server: the adapter performs the request with rustls (in the TEE,
/// inside the trusted binary, so the untrusted host never sees plaintext).
/// In the SDK: the host performs the request with the platform stack, so
/// system roots, proxies and VPNs behave natively. In WASM: the browser's
/// `fetch`, through the backend's CORS proxy for the issuers and verifiers
/// the browser cannot reach directly.
#[async_trait::async_trait]
pub trait HttpClient: Send + Sync {
    /// Performs one request and answers the world's reply.
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, HttpError>;
}

// ─── Clock ───────────────────────────────────────────────────────────────

/// The clock the engine reads: the current time and the sleeps it waits
/// for. The core never calls `SystemTime::now` — the adapter supplies the
/// time (the OS clock on the server, the platform clock in the SDK, the
/// attested clock in a TEE, a fixed value in tests).
#[async_trait::async_trait]
pub trait Clock: Send + Sync {
    /// The current time, unix seconds.
    fn now_unix(&self) -> i64;

    /// Sleeps for the given duration.
    async fn sleep(&self, duration_ms: u64);
}

// ─── Rng ────────────────────────────────────────────────────────────────

/// The randomness the engine uses: ephemeral keys, nonces, request ids.
/// The core never samples ambient randomness — the adapter supplies it
/// (the OS's secure RNG in production, a counter in tests).
pub trait Rng: Send + Sync {
    /// Fills the buffer with random bytes, returning false when it cannot.
    fn fill(&self, buf: &mut [u8]) -> bool;
}

// ─── Host ───────────────────────────────────────────────────────────────

/// The wallet host, seen from the engine: the sub-flows the engine asks
/// the wallet's user for. In the SDK this is the native UI (Kotlin or
/// Swift through UniFFI); on the server it is the remote WMP peer (the
/// wallet client); in WASM it is the browser's consent dialog.
///
/// Every method is `async` because the answer is a person's: the engine
/// awaits the UI, not the other way round.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SignParams {
    /// The flow the sign request belongs to.
    pub flow_id: String,
    /// What `to_sign` is. The engine names one purpose per kind of signed artifact. A key store
    /// signs only the purposes it expects, and checks that `to_sign` has the purpose's
    /// structure. A host may ignore the member.
    pub purpose: SignPurpose,
    /// The bytes the host signs, as `purpose` defines them. The engine builds them, and the host
    /// signs them unchanged.
    pub to_sign: Vec<u8>,
    /// The credential configuration this ask belongs to (the OID4VCI
    /// proof's go-wallet-backend#558 twin): the client pairs each ask —
    /// and the key it names — with the completion entry carrying the
    /// same id. Absent on the asks that are not one configuration's
    /// (the DPoP proof, the OID4VP presentation).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_configuration_id: Option<String>,
    /// The key the host signs with, named by its identifier when the
    /// engine knows it.
    pub key_id: Option<String>,
    /// The signing algorithm the engine expects.
    pub algorithm: String,
}

/// What a sign ask's `to_sign` is: one variant per kind of artifact the engine asks the host to
/// sign. Each variant names its byte structure and the specification that defines it.
///
/// A JWS variant's bytes are a JWS Signing Input (RFC 7515 §5.1):
/// `BASE64URL(UTF8(header)) || '.' || BASE64URL(payload)`. Its header's `alg` is the ask's
/// `algorithm`. A COSE variant's bytes are a `Sig_structure` (RFC 9052 §4.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignPurpose {
    /// The OpenID4VCI key proof of the `jwt` proof type (OpenID4VCI 1.0 Appendix F.1): a JWS
    /// Signing Input whose header's `typ` is `openid4vci-proof+jwt`. The engine asks it for each
    /// credential of an issuance, under the key the credential binds to.
    KeyProof,
    /// The client assertion of RFC 7523 §2.2: a JWS Signing Input whose header's `typ` is `JWT`.
    /// The engine asks it for each token request to an authorization server that names
    /// `private_key_jwt`, under the wallet's client key.
    ClientAssertion,
    /// The DPoP proof of RFC 9449 §4.2: a JWS Signing Input whose header's `typ` is `dpop+jwt`.
    /// Its header's `jwk` is the public key that signs.
    DpopProof,
    /// The Key Binding JWT of an SD-JWT presentation (RFC 9901 §4.3): a JWS Signing Input whose
    /// header's `typ` is `kb+jwt`. The engine asks it for each SD-JWT VC it presents, under the
    /// key of the credential's `cnf.jwk`.
    SdJwtKeyBinding,
    /// The mdoc device signature of ISO/IEC 18013-5 §9.1.3.6: the `Sig_structure`
    /// `["Signature1", protected, h'', DeviceAuthenticationBytes]`. `protected` holds the
    /// algorithm's COSE identifier under label 1. `DeviceAuthenticationBytes` is
    /// `#6.24(bstr .cbor ["DeviceAuthentication", SessionTranscript, DocType,
    /// DeviceNameSpacesBytes])` (§9.1.3.4). The engine asks it for each mdoc it presents, under
    /// the mdoc's `deviceKey`.
    MdocDeviceAuthentication,
    /// The `zkp_req` statement that a zero-knowledge proof binds (nym_auth rulebook, "Binding"):
    /// the `Sig_structure` of [`SignPurpose::MdocDeviceAuthentication`] under ES256, with the
    /// query's doctype and an empty `DeviceNameSpaces`. The signature stays a witness of the
    /// proof. The engine asks it for each `zkp_req` presentation, under the mdoc's `deviceKey`.
    ZkpStatement,
}

/// The signature the host returned.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignResult {
    /// The signature bytes.
    pub signature: Vec<u8>,
}

/// The signing-key ask: the public JWK of the key the engine is about
/// to ask the host to sign with, so the engine can identify the key in
/// the proof headers it builds (the OID4VCI JWT proof's `jwk` and its
/// RFC 7638 thumbprint `kid` — the SDK's
/// `jose.calculateJwkThumbprint(jwk, "sha256")` convention).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SigningKeyParams {
    /// The flow the ask belongs to.
    pub flow_id: String,
    /// The credential configuration this key is for (go-wallet-backend#558's
    /// twin): a multi-configuration flow asks one key per configuration, and
    /// the client pairs each key — and each credential it binds — with the
    /// completion entry carrying the same id. Absent when the ask is not one
    /// configuration's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_configuration_id: Option<String>,
    /// The key the engine will sign with, named when the flow knows
    /// it — a renewal's reissuance kid; the device key when unnamed.
    #[serde(default)]
    pub key_id: Option<String>,
    /// Whether the host must answer with a FRESH key (generated for
    /// this ask, never returned before): the OID4VCI batch rule —
    /// each credential in a batch binds to its own key so verifiers
    /// cannot link them (SDJWT-10.1, the suite's
    /// VCIEnsureProofKeysAreDistinct). Default false — the named (or
    /// default) key, the historic shape; a host that does not
    /// implement freshness keeps answering its named key.
    #[serde(default)]
    pub fresh: bool,
    /// The JWS algorithm the key signs with (RFC 7518, Section 3.1): `ES256` for a P-256 key,
    /// `ES384` for a P-384 key. The engine chose it from what the issuer accepts; a host that
    /// holds or can generate no key of this algorithm refuses the ask, and never answers a key
    /// of another.
    pub algorithm: String,
}

/// The public JWK answer. Keys always live in the app; the engine
/// only ever sees the public JWK.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SigningKeyResult {
    /// The public JWK, public members only, as the app holds it.
    #[serde(default)]
    pub jwk: serde_json::Value,
}

/// The key-attestation ask: the Key Attestation an `attestation` key proof is (OpenID4VCI 1.0
/// Appendix F.3, Appendix D.1). The host draws `count` fresh keys in its WSCD and obtains their
/// attestation from its wallet provider. The engine sends the attestation as the proof, and
/// checks it first.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct KeyAttestationParams {
    /// The flow the ask belongs to.
    pub flow_id: String,
    /// The credential configuration whose credentials bind to the attested keys.
    pub credential_configuration_id: String,
    /// The Credential Issuer the attestation goes to.
    pub credential_issuer: String,
    /// The issuer's `c_nonce`: the attestation carries it as its `nonce` (Appendix F.3).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,
    /// How many keys the attestation attests: one credential binds to each (the batch size,
    /// Appendix E.1).
    pub count: usize,
    /// The JWS algorithm of the attested keys.
    pub algorithm: String,
    /// The issuer's `key_attestations_required` for the `attestation` proof type, verbatim:
    /// the `key_storage` and `user_authentication` levels it accepts (Appendix D.2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_attestations_required: Option<serde_json::Value>,
    /// The `to_issuer` Credential Auxiliary Data entries the attestation carries as its
    /// `auxiliary_data` claim (Credential Auxiliary Data §6.3). Empty when there are none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub auxiliary_data: Vec<serde_json::Value>,
}

/// The key-attestation answer: the Key Attestation, a compact JWT of type
/// `key-attestation+jwt` (OpenID4VCI 1.0 Appendix D.1).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KeyAttestationResult {
    /// The Key Attestation.
    pub key_attestation: String,
}

/// The holder-commitment ask of the SIROS `org.siros.holder_commitments` extension: the
/// configuration advertises the `psc` commitment, and every `jwt` key proof carries it as the
/// `org.siros.psc` claim (go-wallet-backend `oid4vci.go:3732-3866`). The host derives the
/// commitment for the credential type and the issuer from its per-issuer secret, which never
/// leaves it.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HolderCommitmentParams {
    /// The flow the ask belongs to.
    pub flow_id: String,
    /// The configuration whose proofs carry the commitment.
    pub credential_configuration_id: String,
    /// The commitments asked: `psc`.
    pub holder_commitments: Vec<String>,
    /// The configuration's `vct`, else its `doctype`.
    pub credential_type: String,
    /// The Credential Issuer.
    pub credential_issuer: String,
}

/// The holder commitment: `psc`, base64url without padding of 32 bytes.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HolderCommitmentResult {
    /// The `psc` commitment.
    pub psc: String,
}

/// The auxiliary-data ask: the values of the `to_issuer` Credential Auxiliary Data entries the
/// wallet sends (Credential Auxiliary Data §6): a `commitment` entry's commitment, a
/// `claim_value` entry's value, or another type's members. The host computes each from what it
/// holds; a secret behind a commitment never leaves it. The engine creates no value, and sends
/// the issuer only the entries the host answers.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AuxiliaryDataParams {
    /// The flow the ask belongs to.
    pub flow_id: String,
    /// The configuration whose request carries the entries.
    pub credential_configuration_id: String,
    /// The Credential Issuer.
    pub credential_issuer: String,
    /// The configuration's `vct`, else its `doctype`.
    pub credential_type: String,
    /// Every advertised `to_issuer` entry, verbatim, whatever its type. The host answers those it
    /// recognises (Credential Auxiliary Data §3).
    pub entries: Vec<serde_json::Value>,
}

/// The values the host gives, each for one asked entry. An optional entry the host leaves out
/// is not sent; a `required` one must have its value.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AuxiliaryDataResult {
    /// The values.
    pub values: Vec<AuxiliaryDataValue>,
}

/// One entry's value.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AuxiliaryDataValue {
    /// The asked entry, verbatim.
    pub entry: serde_json::Value,
    /// Its value: a `commitment` entry's base64url commitment, or a `claim_value` entry's
    /// value. For an entry of another type, an object of the members its type defines for the
    /// Wallet's entry: the engine adds them to the entry, which must lack each of them.
    pub value: serde_json::Value,
}

/// The response-encryption key ask (issue #59): the host generates a
/// fresh P-256 pair for one credential request's encryption offer —
/// the Go wallet-frontend's client-held key — and answers with the
/// PUBLIC JWK only. The private half never crosses the Host boundary;
/// the response the issuer encrypts to it is opened by the decrypt ask
/// ([DecryptCredentialResponseParams]) on the same host.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ResponseEncryptionKeyParams {
    /// The flow the ask belongs to.
    pub flow_id: String,
    /// The credential configuration this key encrypts the response of
    /// (go-wallet-backend#558's pairing convention): the client pairs
    /// the key — and the credential it decrypts — with the completion
    /// entry carrying the same id.
    pub credential_configuration_id: String,
    /// The negotiated key-agreement algorithm (OpenID4VCI §7.3, the
    /// `alg` the engine resolved against the issuer's
    /// `credential_response_encryption`): `ECDH-ES` and its AES key
    /// wrap composites. The host generates the pair FOR THIS ALG —
    /// the decrypt ask's JWE must use it.
    pub alg: String,
    /// The negotiated content-encryption method (the `enc` of the same
    /// negotiation): `A128GCM`/`A192GCM`/`A256GCM` (and the CBC-HS
    /// family).
    pub enc: String,
    /// Whether the client may decline the key (WMP OpenID4x §3.1.5.1,
    /// spec #32): `true` when the issuer requires encryption, or when
    /// the configuration's `auxiliary_data_supported.to_wallet` lists
    /// a type whose entries carry a Secret Value (Credential Auxiliary
    /// Data §7.1); `false` otherwise, and the client MAY answer with
    /// no key.
    #[serde(default)]
    pub required: bool,
}

/// The response-encryption key answer: the public JWK the credential
/// request's `credential_response_encryption` carries (kty EC, crv
/// P-256, x, y — public members only).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResponseEncryptionKeyResult {
    /// The public JWK of the pair the host generated and holds.
    #[serde(default)]
    pub public_jwk: serde_json::Value,
}

/// The credential-response decrypt ask (issue #59): the host opens the
/// JWE with the private half of the key its
/// [ResponseEncryptionKeyParams] answer generated — the Go engine's
/// `decrypt_credential_response` (go-wallet-backend#558's shape). The
/// engine relays the JWE; the plaintext response exists only on the
/// host.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DecryptCredentialResponseParams {
    /// The flow the ask belongs to.
    pub flow_id: String,
    /// The credential configuration this response is for
    /// (go-wallet-backend#558): the client pairs the decrypted response
    /// with the completion entry carrying the same id.
    pub credential_configuration_id: String,
    /// True when the JWE answers a Deferred Credential Request
    /// (OID4VCI 1.0 §9) — the Go engine's shape (always sent, false
    /// included, so the answer shape does not depend on the grant).
    pub deferred: bool,
    /// The compact JWE the issuer answered (five dot-separated
    /// base64url parts).
    pub jwe: String,
}

/// The decrypt answer: the plaintext credential response, as JSON —
/// the host parsed nothing, it decrypted and returned the bytes as
/// JSON (the engine parses the response shape itself). Its `Debug`
/// writes [`Redacted`] for the response, which may deliver a seed
/// (privatedata-spec 5A.2).
#[derive(Clone, Serialize, Deserialize)]
pub struct DecryptCredentialResponseResult {
    /// The decrypted credential response.
    #[serde(default)]
    pub response: serde_json::Value,
}

impl std::fmt::Debug for DecryptCredentialResponseResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DecryptCredentialResponseResult")
            .field("response", &Redacted)
            .finish()
    }
}

/// What a `Debug` text writes in place of a secret: a seed, an opening, or a message that
/// may carry one (privatedata-spec 5A.2: a Secret Value is never logged).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Redacted;

impl std::fmt::Debug for Redacted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("<redacted>")
    }
}

/// The client_id scheme, inferred from the `client_id` prefix — a
/// wire contract (it crosses the Host boundary in the verifier info).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ClientIdScheme {
    /// `x509_san_dns:` — an x.509 certificate's SAN DNS entry.
    X509SanDns,
    /// `x509_san_uri:` — an x.509 certificate's SAN URI entry.
    X509SanUri,
    /// `x509_hash:` — the base64url SHA-256 over the verifier's
    /// DER-encoded certificate (OpenID4VP 1.0 §5.2.3): the chain rides
    /// the request object's `x5c`, and the leaf's hash must equal the
    /// client_id's value.
    X509Hash,
    /// `did:` — a DID-based request (verified first, per the spec).
    DecentralizedIdentifier,
    /// `verifier_attestation:` — a verifier attestation.
    VerifierAttestation,
    /// `redirect_uri:` — the redirect URI itself (unsigned requests only).
    RedirectUri,
    /// An unrecognized prefix.
    Unknown(String),
}

impl ClientIdScheme {
    /// Infers the scheme from the `client_id` string's prefix.
    pub fn infer(client_id: &str) -> Self {
        if client_id.starts_with("x509_san_dns:") {
            Self::X509SanDns
        } else if client_id.starts_with("x509_san_uri:") {
            Self::X509SanUri
        } else if client_id.starts_with("x509_hash:") {
            Self::X509Hash
        } else if client_id.starts_with("did:") {
            Self::DecentralizedIdentifier
        } else if client_id.starts_with("decentralized_identifier:") {
            // OpenID4VP 1.0's name for the scheme the drafts called
            // "did": the same scheme (the Go engine's
            // ClientIDSchemeDecentralizedIdentifier alias).
            Self::DecentralizedIdentifier
        } else if client_id.starts_with("verifier_attestation:") {
            Self::VerifierAttestation
        } else if client_id.starts_with("http://") || client_id.starts_with("https://") {
            Self::RedirectUri
        } else {
            Self::Unknown(client_id.to_owned())
        }
    }

    /// The prefix this scheme implies; the client_id must start with it.
    pub fn prefix(&self) -> &str {
        match self {
            Self::X509SanDns => "x509_san_dns:",
            Self::X509SanUri => "x509_san_uri:",
            Self::X509Hash => "x509_hash:",
            Self::DecentralizedIdentifier => "did:",
            Self::VerifierAttestation => "verifier_attestation:",
            Self::RedirectUri => "",
            Self::Unknown(_) => "",
        }
    }

    /// The scheme's claim name — the `client_id_scheme` the request
    /// names and the trust evaluation's context carries (the Go
    /// engine's `ClientIDScheme*` constants).
    #[must_use]
    pub fn name(&self) -> &'static str {
        match self {
            Self::X509SanDns => "x509_san_dns",
            Self::X509SanUri => "x509_san_uri",
            Self::X509Hash => "x509_hash",
            Self::DecentralizedIdentifier => "decentralized_identifier",
            Self::VerifierAttestation => "verifier_attestation",
            Self::RedirectUri => "redirect_uri",
            Self::Unknown(_) => "unknown",
        }
    }
}

/// The verifier info the host's consent UI shows (OpenID4VP §5.2's
/// client metadata, plus the trust decision the PDP made) — a wire
/// contract.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct VerifierInfo {
    /// The display name (the client metadata's client_name, else the
    /// client_id).
    pub name: String,
    /// The client_id, with its scheme prefix.
    pub client_id: String,
    /// The inferred client_id scheme.
    pub client_id_scheme: ClientIdScheme,
    /// The domain extracted from the client_id, when there is one.
    pub domain: String,
    /// The logo URI, when the metadata published one.
    #[serde(default)]
    pub logo_uri: String,
    /// Whether the PDP trusts the verifier.
    pub trusted: bool,
    /// The trust framework that made the decision, when there is one.
    #[serde(default)]
    pub framework: String,
    /// Why the decision was made (the PDP's reason).
    #[serde(default)]
    pub reason: String,
    /// The PDP's response context, verbatim (go-trust's
    /// `EvaluationResponseContext`): the trust `verifier_ids` (the
    /// wallet's verifier-id sources read them — a `nym_auth`
    /// pseudonym is scoped by the resolved verifier id), the
    /// registry `display_name`, and any other member the policy
    /// sends. Absent when the PDP answered with no context — found
    /// on-device: without this relay the wallet refused every
    /// zkp_req sign ask at step=verifier-id because the engine's
    /// own evaluation was the ONLY place the context existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust_context: Option<serde_json::Value>,
    /// The registration finding (issue #194): what the engine decided
    /// about the verifier's registration certificate — absent when the
    /// request stays within its registration, or when the policy is
    /// off. Typed so the SDK consent screens render it without parsing
    /// the PDP's context.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registration: Option<RegistrationFinding>,
}

/// One credential the host selected to present, as the match answer
/// reports it (the Go engine's `ConsentSelection`): which DCQL query it
/// answers, which credential satisfies it, and the claims the user
/// agreed to disclose.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct VpSelection {
    /// The DCQL query's credential id this selection answers
    /// (OpenID4VP §8.1: the vp_token object is keyed by it).
    #[serde(default)]
    pub credential_query_id: String,
    /// The wallet credential to present.
    pub credential_id: String,
    /// The claim names the presentation discloses.
    #[serde(default)]
    pub disclosed_claims: Vec<String>,
}

/// The presentation match: the engine asks the host to match the
/// wallet's credentials against the DCQL query (or the scope) and
/// select what to present. The local matching is the host's — it has
/// the wallet state and the credential formats; the engine never
/// enumerates the wallet's credentials.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MatchParams {
    /// The flow the match belongs to.
    pub flow_id: String,
    /// The DCQL query, raw, when the request carried one.
    #[serde(default)]
    pub dcql_query: Option<serde_json::Value>,
    /// The scope, when the request used scope instead of a query.
    #[serde(default)]
    pub scope: String,
    /// The verifier as the consent UI shows it.
    pub verifier: VerifierInfo,
    /// The transaction data entries, raw (the base64url strings), for
    /// the UI's transaction summary.
    #[serde(default)]
    pub transaction_data: Vec<String>,
    /// The request's client metadata, raw — the verifier's OWN
    /// `vp_formats_supported` lives here (the zkp_req circuit lists
    /// `system_id_values`/`proof_system_values` the wallet's planner
    /// reads to build the plan's `system_filter`), beside the
    /// `client_name`/`logo_uri` the consent shows. Found on-device: the
    /// engine dropped it, the wallet's planner answered with no
    /// metadata, the plan carried no circuit filter, and the presenter
    /// refused every zkp_req ask at step=CIRCUIT.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_metadata: Option<serde_json::Value>,
}

/// The match answer: the selected credentials, one per DCQL query
/// answered. An empty answer means nothing matched — the flow ends
/// there, exactly as the Go engine's `credentials_matched` with an
/// empty set.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MatchResult {
    /// The selected credentials.
    #[serde(default)]
    pub selections: Vec<VpSelection>,
}

/// The OpenID4VP request as the engine VERIFIED it (the wallet's
/// `verified_request` on a sign ask — go-wallet-backend#471's shape): the
/// client_id the certificate authenticated, the scheme, the response
/// mode. The wallet's ZK policy gate reads `signed` + `response_mode` to
/// decide whether the request's identity is proven before a proof is
/// generated, and the JARM `aud` comes from `client_id`, never the sign
/// ask's `audience`. Absent for a request the engine did not verify.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VpVerifiedRequest {
    /// The client_id the request object's certificate authenticated (the
    /// first VERIFIED signature's, for a multi-signed object).
    #[serde(default)]
    pub client_id: String,
    /// The client_id scheme (x509_san_dns, x509_san_uri, x509_hash,
    /// redirect_uri, did, …) as the engine inferred it.
    #[serde(default)]
    pub client_id_scheme: String,
    /// The response mode (direct_post, direct_post.jwt, …).
    #[serde(default)]
    pub response_mode: String,
    /// The response URI the engine validated (the JARM POST endpoint).
    #[serde(default)]
    pub response_uri: String,
    /// Whether the request object's signature was verified (an x5c chain
    /// whose leaf's key verified the request's RFC 9052 Sig_structure).
    #[serde(default)]
    pub signed: bool,
    /// `verified`, `deferred` or `none` — the wallet's ZK policy gate
    /// (go-wallet-backend#471's shape) reads this alongside `signed`:
    /// `deferred` is never treated as verified. The engine verifies the
    /// request object synchronously at parse (an unverified signature
    /// refuses the request outright), so it sends `verified` when there
    /// was a signed request object and `none` when there was not — it
    /// never defers. Found on-device: the member was absent from the
    /// first cut of this struct and every zkp_req sign ask refused at
    /// step=unsigned-request because the gate reads the null as not
    /// verified, whatever `signed` said.
    #[serde(default)]
    pub signature_verification: String,
    /// The raw request JWT (the signed request object, when present).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_jwt: Option<String>,
}

/// The verifier's response encryption parameters (the wallet's
/// `response_encryption` on a sign ask): the JWK for direct_post.jwt's
/// JARM, the wrapping algorithm and the content encryption algorithm.
/// Absent for a plain (unencrypted) response mode.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VpResponseEncryption {
    /// The verifier's JWK (the `jwks` the request's metadata carried).
    pub jwk: serde_json::Value,
    /// The JARM key wrapping algorithm (RSA-OAEP, ECDH-ES, …).
    #[serde(default)]
    pub alg: String,
    /// The content encryption algorithm (A128GCM, A256GCM, …).
    #[serde(default)]
    pub enc: String,
}

/// The presentation the engine asks the host to construct and sign:
/// the VP token for the selected credentials. The wallet's
/// presentation formats (mdoc, SD-JWT, ZK) and its key custody live in
/// the host; the engine never sees a private key (the Go engine's
/// `SignActionSignPresentation`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VpParams {
    /// The flow the presentation belongs to.
    pub flow_id: String,
    /// The audience: the client_id (the redirect_uri fallback when the
    /// request carried none).
    pub audience: String,
    /// The request's nonce.
    pub nonce: String,
    /// The selected credentials to present.
    pub selections: Vec<VpSelection>,
    /// The response endpoint — the mdoc session transcript input.
    pub response_uri: String,
    /// The base64url SHA-256 JWK thumbprint of the verifier's
    /// encryption key, for direct_post.jwt's OpenID4VPHandover
    /// transcript. Empty for the other response modes.
    #[serde(default)]
    pub verifier_jwk_thumbprint: String,
    /// The verifier-assigned session id (the `sessionId` query
    /// parameter) — the ZK/PPID pseudonym's verifier_context binds to
    /// it. Empty for non-ZK presentations.
    #[serde(default)]
    pub verifier_session_id: String,
    /// The transaction data entries, raw — the host hashes each into
    /// the KB-JWT (TS12).
    #[serde(default)]
    pub transaction_data: Vec<String>,
    /// The DCQL query, raw — the presenter's transaction-data binding
    /// validates the entries against the query they name
    /// (wmp-openid4x §3.2.5's `credential_ids`: the DCQL credential
    /// query ids the entry is bound to). Absent when the request
    /// carried none, and then [`VpParams::transaction_data`] is empty
    /// too — an entry the request's own query does not carry is
    /// refused before the ask.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dcql_query: Option<serde_json::Value>,
    /// The Digital Credentials API channel's origin (OpenID4VP 1.0
    /// §8.4): the request's `expected_origins` first entry — the
    /// KB-JWT's `aud` and the mdoc DCAPIHandover origin (B.2.6.2).
    /// Empty for the redirect response modes.
    #[serde(default)]
    pub origin: String,
    /// The request as the engine verified it — the wallet's ZK policy
    /// gate and JARM `aud` need the CERTIFICATE-authenticated client_id,
    /// the scheme, the response mode, and whether the signature was
    /// verified. Absent for a request the engine did not verify (the
    /// wallet's ZK policy refuses — found on-device: every zkp_req
    /// presentation on the WMP transport died at unsigned-request).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified_request: Option<VpVerifiedRequest>,
    /// The response encryption parameters (the verifier's JWK for
    /// direct_post.jwt). Absent for a plain response mode — the wallet
    /// then builds an unencrypted VP.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_encryption: Option<VpResponseEncryption>,
}

/// The presentation answer.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct VpResult {
    /// The VP token: one token per selection, newline-separated — the
    /// engine restructures the multi-selection answer into the DCQL
    /// object — or a pre-formed JSON object, which passes through.
    #[serde(default)]
    pub vp_token: String,
    /// The sign refusal, when the host answered the ask with a refusal
    /// instead of a token: the Go engine's `sign_response.error_code`
    /// (the #472 contract). `Err(HostError::Declined)` stays the
    /// short form for "the user declined"; this carries the allowlisted
    /// code when the host knows more (`SIGN_REFUSED`, an unsupported
    /// transaction type). The engine answers the verifier
    /// `access_denied` at once — never a partial vp_token — and the
    /// client gets the decline error with the verifier's redirect, if
    /// any (OpenID4x 3.2.6).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refusal: Option<SignRefusal>,
}

/// A sign-stage refusal, with its allowlisted code (the Go engine's
/// `SignError.Code` — only the code crosses the ask, never the wallet's
/// free-form reason: the verifier must not learn why the wallet refused).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignRefusal {
    /// The refusal's code: `SIGN_REFUSED` (the user declined at the sign
    /// step) or `UNSUPPORTED_TRANSACTION_DATA` (the client refuses a
    /// transaction type only it can judge — the verifier is told
    /// `invalid_transaction_data` rather than left waiting).
    pub code: String,
}

impl SignRefusal {
    /// The user's sign refusal (the Go `ErrCodeSignRefused`).
    #[must_use]
    pub fn sign_refused() -> Self {
        Self {
            code: "SIGN_REFUSED".to_owned(),
        }
    }

    /// The unsupported-transaction-data refusal (the Go
    /// `ErrCodeUnsupportedTransactionData`): the client refuses a
    /// transaction type only it can judge.
    #[must_use]
    pub fn unsupported_transaction_data() -> Self {
        Self {
            code: "UNSUPPORTED_TRANSACTION_DATA".to_owned(),
        }
    }
}

/// The client-held DPoP proof the engine asks the host for (RFC 9449
/// §4.2, the Go engine's `SignActionSignClientAuth` — the target
/// design, go-wallet-backend#317: the device's key signs whole proofs
/// on demand). The engine falls back to its own ephemeral key when
/// the host cannot answer.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DpopProofParams {
    /// The flow the proof belongs to.
    pub flow_id: String,
    /// The device key to sign with, named when the flow knows it — a
    /// renewal must reuse the key its refresh_token was bound to at
    /// issuance (RFC 9449 / ARF 3.0 §6.6.6.2.2).
    #[serde(default)]
    pub key_id: Option<String>,
    /// The HTTP method the proof is bound to.
    pub htm: String,
    /// The HTTP URI the proof is bound to.
    pub htu: String,
    /// The access-token hash input, when a resource request is being
    /// proofed (the `ath`).
    #[serde(default)]
    pub access_token: String,
    /// The server-provided DPoP nonce, when one was demanded.
    #[serde(default)]
    pub nonce: String,
    /// The JWS algorithms the proof may use (RFC 9449 §5.1): the
    /// intersection of the authorization server's
    /// `dpop_signing_alg_values_supported` and the wallet's preference,
    /// most preferred first. **Empty: unconstrained** — a host that
    /// predates the field, or an AS that publishes no list; the host
    /// signs with whatever its device key is, as before. A host whose
    /// device key matches none of them refuses (an empty proof), and
    /// the engine falls back to its own key on the negotiated curve.
    #[serde(default)]
    pub algorithms: Vec<String>,
}

/// The DPoP proof answer.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DpopProofResult {
    /// The proof JWT (`dpop+jwt`), signed by the device-held key with
    /// its public JWK in the header.
    #[serde(default)]
    pub proof: String,
}

/// The consent the engine asks the host's user for.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConsentParams {
    /// The flow the consent request belongs to.
    pub flow_id: String,
    /// The verifier whose trust evaluation succeeded, including its immutable
    /// client id, scheme and PDP trust context. Consent is per verifier, not
    /// merely per flow (OpenID4VP 1.0 §5.2).
    pub verifier: VerifierInfo,
    /// What the verifier is asking for, in displayable form.
    pub purpose: String,
    /// The claims the verifier requests.
    pub requested_claims: Vec<String>,
    /// The transaction data entries, when the request carries them.
    pub transaction_data: Vec<String>,
}

/// The consent answer.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConsentResult {
    /// Whether the user consented.
    pub consented: bool,
}

/// The client attestation the engine asks the host for: a Wallet Instance
/// Attestation and the matching proof of possession
/// (draft-ietf-oauth-attestation-based-client-auth §3.1).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttestationParams {
    /// The flow the request belongs to.
    pub flow_id: String,
    /// The PoP audience: the authorization server the request is sent to.
    pub audience: String,
    /// The client_id the WIA names as `sub` and the PoP as `iss`.
    pub client_id: String,
    /// The server-provided challenge for the PoP, when the AS demanded
    /// one (`use_attestation_challenge`).
    #[serde(default)]
    pub challenge: String,
    /// The JWS algorithms the PoP may use: the intersection of the
    /// authorization server's
    /// `client_attestation_pop_signing_alg_values_supported`
    /// (draft-ietf-oauth-attestation-based-client-auth §5.1) and the
    /// wallet's preference, most preferred first. **Empty: unconstrained**
    /// — a host that predates the field, or an AS that publishes no list.
    #[serde(default)]
    pub algorithms: Vec<String>,
}

/// The attestation answer: the WIA and the client-signed PoP.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AttestationResult {
    /// The Wallet Instance Attestation JWT (`oauth-client-attestation+jwt`).
    #[serde(default)]
    pub wia: String,
    /// The PoP JWT binding the WIA to the audience
    /// (`oauth-client-attestation-pop+jwt`), signed with the instance
    /// key the WIA's `cnf` names.
    #[serde(default)]
    pub pop: String,
}

/// Why a sub-flow refused.
#[derive(Debug, thiserror::Error)]
pub enum HostError {
    /// The host's user declined.
    #[error("engine: declined by the user")]
    Declined,
    /// The host cannot answer (no UI, no key, no credential).
    #[error("engine: host cannot answer: {0}")]
    Cannot(String),
    /// The host lacks this callback. A required presentation callback returning this error
    /// ends the flow locally.
    #[error("engine: the host does not answer this ask")]
    Unsupported,
}

/// Authenticated inputs for a local policy decision (headless design §5.2).
/// These stay in-process, separate from the interactive consent screen and WMP.
pub struct DisclosureContext<'a> {
    /// The full Client Identifier or platform Origin (OpenID4VP §5.9.3).
    pub client_id: &'a str,
    /// The authenticated prefix, or `origin` for an unsigned DC API request.
    pub client_id_scheme: &'a str,
    /// The successful verifier evaluation's AuthZEN context (§5.5).
    pub trust_context: Option<serde_json::Map<String, serde_json::Value>>,
    /// The request's scope, empty when absent.
    pub purpose: &'a str,
    /// The original `transaction_data` strings, in request order (OpenID4VP §8.4).
    pub transaction_data: Vec<&'a str>,
}

/// An unattended wallet's local authorization policy (headless design §4.3).
#[async_trait::async_trait]
pub trait DisclosurePolicy: Send + Sync {
    /// Authorize an unambiguous selection from these plans for this verifier.
    /// A refusal ends the review. The engine rechecks the approved ids in phase 2.
    async fn review_disclosure(
        &self,
        params: CoreConsentParams,
        context: DisclosureContext<'_>,
    ) -> Result<CoreConsentResult, HostError>;
}

/// The sub-flow requests the engine makes of the wallet's host.
#[async_trait::async_trait]
pub trait Host: Send + Sync {
    /// Whether this host can stage a local issuance in protected storage.
    /// Check this before starting or resuming a local issuance.
    fn receives_issuance(&self) -> bool {
        false
    }

    /// Stage the issuance before completion when [`Self::receives_issuance`] is true.
    async fn receive_issuance(&self, _receipt: IssuanceReceipt) -> Result<(), HostError> {
        Err(HostError::Unsupported)
    }

    /// Asks the host to sign the given input with the named key.
    async fn request_sign(&self, params: SignParams) -> Result<SignResult, HostError>;

    /// Asks the host for the public JWK of the named signing key, so
    /// the engine can identify the key in the proof headers it builds
    /// (the OID4VCI JWT proof's `jwk` and its RFC 7638 thumbprint
    /// `kid`). Keys always live in the app; the engine only ever sees
    /// the public JWK. [`HostError::Unsupported`], the default, says the
    /// host exposes no signing key. [`HostError::Declined`] says the holder
    /// offers none. Either way the proof header carries no key
    /// identification. Every other error fails the issuance.
    async fn request_signing_key(
        &self,
        _params: SigningKeyParams,
    ) -> Result<SigningKeyResult, HostError> {
        Err(HostError::Unsupported)
    }

    /// Optional matching callback for hosts exposing a separate match operation.
    async fn request_match(&self, _params: MatchParams) -> Result<MatchResult, HostError> {
        Err(HostError::Unsupported)
    }

    /// Optional consent callback for hosts exposing a separate consent operation.
    async fn request_consent(&self, _params: ConsentParams) -> Result<ConsentResult, HostError> {
        Err(HostError::Unsupported)
    }

    /// Asks the host's user for the transaction code.
    async fn request_tx_code(&self, flow_id: &str) -> Result<String, HostError>;

    /// Opens `url` in the host's browser. For an issuance flow, `url` is the
    /// authorization-code grant's authorization URL (the grant's user agent
    /// step). For a presentation flow, it is the `redirect_uri` that the
    /// Verifier answered (OpenID4VP 1.0 §8.2). `flow_id` names the flow.
    async fn open_authorization(&self, flow_id: &str, url: &str) -> Result<(), HostError>;

    /// A standalone host operation to construct and sign
    /// the VP token for the selected credentials. The shared presentation core
    /// constructs the token itself and uses [`Host::request_sign`] for signing.
    ///
    /// The answer's `vp_token` is one token per selection,
    /// newline-separated (the engine restructures the multi-selection
    /// answer into the DCQL object, OpenID4VP §8.1), or a pre-formed
    /// JSON object, which passes through unchanged.
    ///
    /// The default implementation refuses with [`HostError::Cannot`].
    async fn request_vp(&self, _params: VpParams) -> Result<VpResult, HostError> {
        Err(HostError::Cannot(
            "presentation signing not supported by this host".to_owned(),
        ))
    }

    /// Asks the host for a client-held DPoP proof (RFC 9449 §4.2, the
    /// Go engine's `SignActionSignClientAuth` — the target design,
    /// go-wallet-backend#317: the device's key signs whole proofs on
    /// demand). The engine falls back to its own ephemeral key when
    /// the host cannot answer — the legacy mode — so the default
    /// refusal keeps every flow working.
    async fn request_dpop_proof(
        &self,
        _params: DpopProofParams,
    ) -> Result<DpopProofResult, HostError> {
        Err(HostError::Cannot(
            "client-held DPoP not supported by this host".to_owned(),
        ))
    }

    /// Asks the host for a client attestation: the Wallet Instance
    /// Attestation and the matching PoP, for the PAR/token request's
    /// `OAuth-Client-Attestation` headers.
    ///
    /// **The WIA comes from the existing wallet provider** (go-wallet-
    /// backend's `/wallet-provider/wia/challenge` + `/wia/generate`):
    /// the host's implementation fetches the challenge, signs the WIA-PoP
    /// with the device's instance key, obtains the WIA from the wallet
    /// provider, and signs the per-flow PoP for the audience. The
    /// instance key never reaches the engine — the core builds no JWT
    /// here, it only forwards what the host signed.
    ///
    /// A host that cannot answer refuses, and the flow proceeds without
    /// client attestation (an issuer that requires it rejects on its
    /// own) — the Go engine's exact rule. The default implementation
    /// refuses, so older hosts and adapters keep working.
    async fn request_attestation(
        &self,
        _params: AttestationParams,
    ) -> Result<AttestationResult, HostError> {
        Err(HostError::Cannot(
            "client attestation not supported by this host".to_owned(),
        ))
    }

    /// Asks the host for a Key Attestation of fresh keys, for an `attestation` key proof
    /// (OpenID4VCI 1.0 Appendix F.3): the WSCD draws the keys, and the wallet provider attests
    /// them. The default answers [`HostError::Unsupported`]: a flow whose `proof_types` names
    /// `attestation` then fails on such a host.
    async fn request_key_attestation(
        &self,
        _params: KeyAttestationParams,
    ) -> Result<KeyAttestationResult, HostError> {
        Err(HostError::Unsupported)
    }

    /// Asks the host for the holder commitment its `jwt` key proofs carry, when the
    /// configuration advertises `org.siros.holder_commitments` with `psc`. The default answers
    /// [`HostError::Unsupported`], and such a configuration fails on that host.
    async fn request_holder_commitment(
        &self,
        _params: HolderCommitmentParams,
    ) -> Result<HolderCommitmentResult, HostError> {
        Err(HostError::Unsupported)
    }

    /// Asks the host for the values of the `to_issuer` auxiliary-data entries the wallet sends
    /// (Credential Auxiliary Data §6). The default answers [`HostError::Unsupported`]: the wallet
    /// then sends no optional entry, and a configuration with a `required` one fails.
    async fn request_auxiliary_data(
        &self,
        _params: AuxiliaryDataParams,
    ) -> Result<AuxiliaryDataResult, HostError> {
        Err(HostError::Unsupported)
    }

    /// Asks the host's user to pick the SUBSET of the offered credential
    /// configurations the wallet issues, when the deployment's policy
    /// makes the choice the user's (the Go `awaiting_selection` +
    /// `select_credential` action path, #28: the `user_selects` mode):
    /// the user decides what the wallet issues, answered as a SET.
    ///
    /// The default implementation refuses — an older host keeps every
    /// single-configuration flow working (exactly one configuration is
    /// auto-selected and never asked) and, under the issue_all default,
    /// every multi-configuration flow too (the set is every offered
    /// configuration, never asked).
    async fn request_credential_selection(
        &self,
        _params: CredentialSelectionParams,
    ) -> Result<CredentialSelectionResult, HostError> {
        Err(HostError::Cannot(
            "credential selection not supported by this host".to_owned(),
        ))
    }

    /// Asks the host to generate the response-encryption key pair for
    /// one credential request's encryption offer (issue #59, the Go
    /// wallet-frontend's client-held key): the HOST generates a fresh
    /// P-256 pair, returns the PUBLIC JWK for the request's
    /// `credential_response_encryption`, and holds the private half for
    /// the decrypt ask ([Host::request_decrypt_credential_response]). The
    /// engine never sees the private key — a response the issuer
    /// encrypts to it is opened by the wallet alone, so a `to_wallet`
    /// secret (the ssc seed, Credential Auxiliary Data §7.1) reaches the
    /// wallet and only the wallet.
    ///
    /// The default implementation refuses — the legacy engine-held
    /// ephemeral key keeps working for the hosts that predate #59.
    async fn request_response_encryption_key(
        &self,
        _params: ResponseEncryptionKeyParams,
    ) -> Result<ResponseEncryptionKeyResult, HostError> {
        Err(HostError::Cannot(
            "response-encryption keys are engine-held on this host".to_owned(),
        ))
    }

    /// Asks the host to open a JWE-encrypted credential response with
    /// the private half of the key [Host::request_response_encryption_key]
    /// returned (issue #59, the Go engine's `decrypt_credential_response`
    /// ask — go-wallet-backend#558's shape: the configuration this
    /// response is for, `deferred` true when it answers a Deferred
    /// Credential Request). The host decrypts and returns the plaintext
    /// response JSON; the engine parses it and never holds either key.
    ///
    /// The default implementation refuses — the legacy engine-held
    /// decrypt keeps working for the hosts that predate #59.
    async fn request_decrypt_credential_response(
        &self,
        _params: DecryptCredentialResponseParams,
    ) -> Result<DecryptCredentialResponseResult, HostError> {
        Err(HostError::Cannot(
            "credential responses are engine-decrypted on this host".to_owned(),
        ))
    }

    /// Supplies the registered credentials, wallet wording and profile state for
    /// presentation (design §10.4). The default [`HostError::Unsupported`] stops the
    /// flow before it contacts the verifier.
    async fn request_wallet(&self, _params: WalletParams) -> Result<WalletResult, HostError> {
        Err(HostError::Unsupported)
    }

    /// Optional local snapshot for scoping status checks after verifier authentication.
    /// Include registrations pending a status check, with all other eligibility rules
    /// unchanged. This read must not contact issuers. Only the resulting candidate IDs
    /// can leave this matching step. Review always uses [`Self::request_wallet`].
    async fn status_candidates(
        &self,
        _params: WalletParams,
    ) -> Result<Option<WalletResult>, HostError> {
        Ok(None)
    }

    /// Refresh pending status for the local IDs in viable presentation plans.
    /// Keep unavailable or unverified registrations out of [`Self::request_wallet`].
    async fn refresh_status(&self, _credential_ids: Vec<String>) -> Result<(), HostError> {
        Err(HostError::Unsupported)
    }

    /// Opt in to unattended review with the verified policy context.
    /// Interactive wallets receive only [`Self::request_core_consent`].
    fn disclosure_policy(&self) -> Option<&dyn DisclosurePolicy> {
        None
    }

    /// Asks the End-User to consent to the core's entries: the host shows the screens and
    /// answers the chosen record ids, or [`HostError::Declined`]. The default answers
    /// [`HostError::Unsupported`].
    async fn request_core_consent(
        &self,
        _params: CoreConsentParams,
    ) -> Result<CoreConsentResult, HostError> {
        Err(HostError::Unsupported)
    }

    /// Asks the End-User to authenticate at least as strongly as the response needs; a failed
    /// or cancelled authentication is [`HostError::Declined`]. The default answers
    /// [`HostError::Unsupported`].
    async fn request_authentication(
        &self,
        _params: AuthenticationParams,
    ) -> Result<AuthenticationResult, HostError> {
        Err(HostError::Unsupported)
    }

    /// Asks the End-User to return a held reply to the verifier or dismiss it
    /// (OpenID4VP 1.0 §15.4.1, §15.9.2). The presentation core treats the default
    /// [`HostError::Unsupported`] as dismissal and withholds the reply.
    async fn request_act(&self, _params: ActParams) -> Result<ActResult, HostError> {
        Err(HostError::Unsupported)
    }

    /// Whether the host implements both [`Host::request_seed`] and [`Host::request_proof`]
    /// (design §10.4). The engine registers the `zkp_req` format only when this returns
    /// `true`. With the default `false`, a request containing a `zkp_req` query that
    /// passes the initial request checks ends locally with a missing prover error.
    fn proves(&self) -> bool {
        false
    }

    /// Explicit circuit identifiers for the configured prover. Hosts that omit
    /// this list support the original systems only.
    fn proof_systems(&self) -> Option<&[String]> {
        None
    }

    /// Asks the host for the `secret_seed` of a credential it holds under the `zkp_req`
    /// format. A cancelled keystore prompt is [`HostError::Declined`]. The default answers
    /// [`HostError::Unsupported`].
    async fn request_seed(&self, _params: SeedParams) -> Result<SeedResult, HostError> {
        Err(HostError::Unsupported)
    }

    /// Asks the host's prover for a `zkp_req` proof of the job on the wire. The host answers
    /// at once or later. The default answers [`HostError::Unsupported`].
    async fn request_proof(&self, _params: ProofParams) -> Result<ProofResult, HostError> {
        Err(HostError::Unsupported)
    }

    /// Reports progress on a flow (a notification, not a request). The engine's flows call it on
    /// no flow: `FlowContext::progress` sends each step as a `wmp.flow.progress` notification
    /// through the peer.
    fn progress(&self, flow_id: &str, step: &str, detail: Option<String>);

    /// The host that asks the client of the named session, whose empty
    /// name names no session. wmp-core §6.2 scopes a flow id to its
    /// session, so a flow's asks reach the client of the flow's session.
    /// A host that reaches one client answers `None`, and the flows ask
    /// it directly.
    fn for_session(&self, _session: &str) -> Option<std::sync::Arc<dyn Host>> {
        None
    }
}

// ─── Pdp ────────────────────────────────────────────────────────────────

/// The trust evaluation the engine asks the PDP for. Two implementations:
/// `BackendProxy` (talks to the existing `/v1/evaluate` and `/v1/resolve`,
/// what the spike uses) and `AuthzenDirect` (talks to the tenant's PDP
/// directly — when go-trust gains go-tokenauth support).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvaluationRequest {
    /// The subject whose trust is being evaluated (the issuer or verifier's
    /// identifier).
    pub subject: String,
    /// One key set or a resolution by subject alone.
    #[serde(flatten)]
    pub evidence: EvaluationEvidence,
    /// The subject's role for the evaluator: `credential-issuer` on
    /// the issuance side (the subject is the credential's issuer),
    /// `credential-verifier` on the presentation side (the subject is
    /// the presentation's verifier). The backend's proxy maps it to
    /// the AuthZEN action name (one of its default rules' allowed
    /// set); a plain PDP ignores it.
    pub resource_type: Option<String>,
    /// The evaluation's context (the Go engine's
    /// `buildVerifierEvalContext`, carried by
    /// `EvaluateVerifierWithContext`): what the PDP decides on beside
    /// the key material — the `client_id_scheme`, the `response_uri`
    /// and `redirect_uri`, the `trust_chain` from the request object's
    /// JAR header (OID4VP §5.9.3.6), and the verifier attestation's
    /// `attestation_issuer`/`attestation_subject`/`attestation_jwt`
    /// (§5.9.3.4, whose whole JWT the PDP verifies). An empty object
    /// when there is nothing to carry (the issuer evaluation).
    #[serde(default)]
    pub context: serde_json::Value,
}

/// The PDP's verdict.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvaluationResponse {
    /// Whether the subject is trusted.
    pub trusted: bool,
    /// The PDP's decision text, when there is one.
    pub decision: Option<String>,
    /// The PDP's response `context` object, verbatim as JSON, when it
    /// carried one (go-trust's `EvaluationResponseContext`: trust_metadata,
    /// verifier_ids, …). Absent otherwise - NOT a default, so a PDP that
    /// never sends one needs no change. The recognised member today is
    /// `display_name` (a registry's own human-facing name for the
    /// subject - see sirosfoundation/go-trust#N and trust.rs's consumer):
    /// it overrides the verifier's display name. Uninterpreted
    /// everywhere else - the SDK reads what it needs.
    #[serde(default)]
    pub context: Option<serde_json::Value>,
}

/// The resolve request (the `/v1/resolve` shape).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResolveRequest {
    /// The URL subject to resolve.
    pub uri: String,
    /// The resource type: `credential_issuer` (default) or
    /// `oauth-authorization-server`.
    pub resource_type: String,
}

/// The resolve response.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResolveResponse {
    /// The resolved metadata document.
    pub metadata: Vec<u8>,
    /// Trust information, when the PDP carries it.
    pub trust_info: Option<Vec<u8>>,
}

/// Why the PDP refused.
#[derive(Debug, thiserror::Error)]
pub enum PdpError {
    /// The PDP is unreachable; the engine fails closed.
    #[error("engine: PDP unreachable")]
    Unreachable,
    /// The PDP answered an error.
    #[error("engine: PDP error: {0}")]
    Error(String),
    /// The adapter does not implement this PDP operation.
    #[error("engine: PDP operation not implemented")]
    NotImplemented,
}

/// The trust port: evaluates issuer and verifier trust, and resolves
/// metadata by URL. The engine calls this through the `Pdp` port, never
/// the backend's proxy directly.
#[async_trait::async_trait]
pub trait Pdp: Send + Sync {
    /// Evaluates the trust of a subject (issuer or verifier) with the key
    /// material from its signed metadata.
    async fn evaluate(&self, request: EvaluationRequest) -> Result<EvaluationResponse, PdpError>;

    /// Resolves a URL to a metadata document (the `/v1/resolve` shape).
    async fn resolve(&self, request: ResolveRequest) -> Result<ResolveResponse, PdpError>;

    /// Evaluates the issuer's entitlement (ARF 6.6.2.3): is the provider
    /// registered to issue what it offers. A question distinct from
    /// trust, with its own wire shapes.
    ///
    /// The default implementation is [`PdpError::NotImplemented`], which
    /// the caller treats as "not evaluated" — the findings never arise,
    /// the flow proceeds — so a minimal PDP keeps every flow working and
    /// the backend's implementation answers the check.
    async fn evaluate_entitlement(
        &self,
        _request: EntitlementRequest,
    ) -> Result<EntitlementDecision, PdpError> {
        Err(PdpError::NotImplemented)
    }
}

// ─── The presentation consent policy ────────────────────────────────────
//
// How the engine treats a match answer that does not fit the DCQL query
// it was sent (#525, the Go `presentation.dcql_consent_check`): the
// modes off, warn and enforce. The mode is deployment policy — the
// adapter parses its configured value and sets it on
// [`crate::Ports`](engine_core::Ports).

/// How a match answer that does not fit the DCQL query it was sent is
/// treated: `warn` (the default) records the violation and proceeds,
/// `enforce` refuses the presentation before anything is signed, `off`
/// compares nothing.
///
/// The default is warn — a consent check that cannot run must never
/// read as "checked and fine" (the Go `DCQLConsentCheckMode.Effective()`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConsentCheckMode {
    /// Records the violation (telemetry) and proceeds.
    #[default]
    Warn,
    /// Refuses the presentation before anything is signed: the
    /// verifier is answered `access_denied`, as a decline is.
    Enforce,
    /// Compares nothing.
    Off,
}

impl ConsentCheckMode {
    /// Each mode with its configured name: the Go engine's `presentation.dcql_consent_check`
    /// values.
    pub const NAMES: [(&'static str, Self); 3] = [
        ("off", Self::Off),
        ("warn", Self::Warn),
        ("enforce", Self::Enforce),
    ];

    /// The mode a configured name names in [`Self::NAMES`]. The empty value, the Go config's
    /// unset `presentation.dcql_consent_check`, is warn (`Effective()`). `None` for any other
    /// name, which the Go engine refuses at startup.
    #[must_use]
    pub fn parse(configured: &str) -> Option<Self> {
        if configured.is_empty() {
            return Some(Self::Warn);
        }
        Self::NAMES
            .iter()
            .find(|(name, _)| *name == configured)
            .map(|(_, mode)| *mode)
    }

    /// The mode's configured name.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Warn => "warn",
            Self::Enforce => "enforce",
            Self::Off => "off",
        }
    }
}

// ─── The verifier registration policy (issue #194) ────────────────────────
//
// What the engine does when a verifier's request goes beyond its
// registration certificate (the WRPRC) — or carries none: `notify`
// (the default) records a typed finding for the host, `enforce`
// refuses before the user is asked, `off` compares nothing. The mode
// is deployment policy, parsed like
// [`ConsentCheckMode`](crate::ConsentCheckMode); the backend may
// supply a tenant value that can only tighten (the stricter of the
// two wins). No WMP message, user setting or verifier input changes it.

/// How a verifier request's relation to its registration certificate
/// is treated (issue #194): `notify` (the default) records a typed
/// [`RegistrationFinding`] on the verifier info and the
/// `trust_evaluated` progress, `enforce` refuses the presentation
/// before the user is asked (the verifier is answered `access_denied`,
/// as a decline is), `off` compares nothing.
///
/// The default is notify — an unregistered or over-requesting verifier
/// must never pass silently; an unrecognised configured value becomes
/// notify, never off, so a typo cannot silently disable the policy.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum RegistrationPolicyMode {
    /// Records the finding and proceeds.
    #[default]
    Notify,
    /// Refuses the presentation before anything is matched or asked:
    /// the verifier is answered `access_denied`.
    Enforce,
    /// Compares nothing.
    Off,
}

impl RegistrationPolicyMode {
    /// Each mode with its configured name: the backend proxy's registration policy values.
    pub const NAMES: [(&'static str, Self); 3] = [
        ("off", Self::Off),
        ("notify", Self::Notify),
        ("enforce", Self::Enforce),
    ];

    /// Parses a backend-supplied tenant mode name in [`Self::NAMES`], defaulting to notify — an
    /// empty or unrecognised value is notify, never off, so a typo cannot silently disable the
    /// policy. The stricter of the deployment's mode and this one wins.
    #[must_use]
    pub fn parse(configured: &str) -> Self {
        Self::NAMES
            .iter()
            .find(|(name, _)| *name == configured)
            .map_or(Self::Notify, |(_, mode)| *mode)
    }

    /// The mode's configured name.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Notify => "notify",
            Self::Enforce => "enforce",
            Self::Off => "off",
        }
    }
}

/// Why the engine recorded a registration finding (issue #194): the
/// finding's code — a caller acts on the code, never on a sentence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RegistrationFindingCode {
    /// The request carried no registration certificate (ETSI TS
    /// 119 472-2 RO-13): the verifier is unregistered.
    Unregistered,
    /// The request goes beyond the registration: the PDP reported
    /// over-requested claims — a whole credential requested without
    /// claims among them.
    OverRequest,
    /// The request carried a registration certificate, but the PDP's
    /// answer carries no `wrprc` block: nobody evaluated it.
    NotEvaluated,
    /// The intended use the request's registrar dataset names is not
    /// the one its registration certificate describes (ETSI TS 119 475
    /// Table 9 `intended_use_id`), or the certificate names none: the
    /// PDP reported the mismatch.
    IntendedUseMismatch,
}

impl RegistrationFindingCode {
    /// The code's wire name.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unregistered => "unregistered",
            Self::OverRequest => "over_request",
            Self::NotEvaluated => "not_evaluated",
            Self::IntendedUseMismatch => "intended_use_mismatch",
        }
    }
}

/// One registration finding on a verifier's request (issue #194): what
/// went beyond, or is missing from, the verifier's registration
/// certificate. Typed so the SDK consent screens render it without
/// parsing the PDP's context.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistrationFinding {
    /// The finding's code.
    pub code: RegistrationFindingCode,
    /// The PDP's over-request report, when the code is
    /// [`RegistrationFindingCode::OverRequest`]: go-trust's
    /// `reason.over_request_warnings` verbatim — the `over_requested`,
    /// `allowed` and `requested` lists.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub over_request: Option<serde_json::Value>,
    /// The PDP's intended-use report, when the code is
    /// [`RegistrationFindingCode::IntendedUseMismatch`]: go-trust's
    /// `reason.intended_use_warnings` verbatim — the `requested`
    /// intended use and the `wrprc`'s own (empty when it names none).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub intended_use: Option<serde_json::Value>,
}

// ─── The credential configuration selection ─────────────────────────────

/// One credential configuration the wallet may select, as the
/// `awaiting_selection` progress carries it: the configuration's id
/// and the display members the selection UI shows (the Go
/// `AvailableCredential`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AvailableCredential {
    /// The credential configuration's id.
    pub id: String,
    /// The configuration's first `display` entry, raw, for the
    /// selection UI to render (the core passes it through; it is
    /// issuer-controlled display content).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display: Option<serde_json::Value>,
    /// The configuration's credential format identifier.
    #[serde(default)]
    pub format: String,
    /// The `vct` (SD-JWT VC), when the configuration carries one.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub vct: String,
    /// The issuer's mdoc `doctype` (OpenID4VCI 1.0 Appendix A.2) for local review.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub doc_type: Option<String>,
}

/// Public prompt details only. The transaction code itself stays in the separate
/// host answer (OpenID4VCI 1.0 §4.1.1).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TxCodePrompt {
    /// Issuer guidance for retrieving the code.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Expected length, when specified.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub length: Option<u32>,
    /// `numeric` (the default) or `text`.
    pub input_mode: String,
}

/// The local wallet reviews the offer before a grant. For a remote flow
/// the user picks configurations according to the deployment policy
/// (the Go `awaiting_selection` + `select_credential`
/// action path).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CredentialSelectionParams {
    /// The flow the selection belongs to.
    pub flow_id: String,
    /// The issuer evaluated for this local offer. Empty on the remote path.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub credential_issuer: String,
    /// A local pre-authorized offer that needs a transaction code.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tx_code: Option<TxCodePrompt>,
    /// The configurations on offer, in the offer's order.
    pub available: Vec<AvailableCredential>,
}

/// The selection answer: the SET of configurations the user chose
/// (#28 / go-wallet-backend#549, Platform-Epics#63). The plural member
/// carries the subset — one, several, or all offered configurations; the
/// legacy single member stays accepted as a one-element set for pre-#28
/// hosts, and the plural member wins when both arrive.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CredentialSelectionResult {
    /// The chosen configuration's id (the pre-#28 single-member answer;
    /// a one-element set).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_configuration_id: Option<String>,
    /// The chosen configurations' ids: a subset of the offer (one, several,
    /// or all), in any order — the engine applies the offer's.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub credential_configuration_ids: Vec<String>,
}

impl CredentialSelectionResult {
    /// The answer's id list: the plural member when it carries anything,
    /// else the legacy single member as the one-element set.
    #[must_use]
    pub fn ids(&self) -> Vec<String> {
        if !self.credential_configuration_ids.is_empty() {
            return self.credential_configuration_ids.clone();
        }
        self.credential_configuration_id
            .as_ref()
            .map(|id| vec![id.clone()])
            .unwrap_or_default()
    }
}

// ─── TokenProvider ──────────────────────────────────────────────────────

// ─── The issuer entitlement (ARF 6.6.2.3) ─────────────────────────────────
//
// The wallet-side registration check: is the provider entitled to issue
// what it offers. A question distinct from trust (a trusted issuer can
// still be unregistered), so it rides its own PDP operation with its own
// wire shapes.

/// What a failed entitlement check does (the mode, ARF 6.6.2.3): `warn`
/// records findings and allows issuance (the default — the ARF obligation
/// applies 24 months after the amending Regulation), `fail` refuses, `off`
/// skips evaluation. The mode lives with the evaluator: the PDP
/// implementation applies its own configured mode to the answer it returns.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum EntitlementMode {
    /// Records failures and still allows issuance (the default).
    #[default]
    Warn,
    /// Turns the same failures into a refusal to request issuance.
    Fail,
    /// Skips evaluation entirely.
    Off,
}

impl EntitlementMode {
    /// Parses a configured mode name, defaulting to warn — an
    /// unrecognised value becomes warn rather than off, so a typo cannot
    /// silently disable the check.
    #[must_use]
    pub fn parse(configured: &str) -> Self {
        match configured {
            "off" => Self::Off,
            "fail" => Self::Fail,
            _ => Self::Warn,
        }
    }

    /// The mode's wire name.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Warn => "warn",
            Self::Fail => "fail",
            Self::Off => "off",
        }
    }
}

/// Why an entitlement evaluation failed (the finding's code — a caller acts
/// on the code, never on a sentence).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntitlementCode {
    /// The issuer metadata was signed by no certificate chain.
    NoAccessCertificate,
    /// The chain's leaf does not meet the WRPAC profile.
    NotWrpac,
    /// The issuer metadata carries no registration certificate.
    NoRegistrationCertificate,
    /// The registration certificate is not a readable `rc-wrp+jwt`.
    RegistrationMalformed,
    /// The registration certificate is not current.
    RegistrationExpired,
    /// The registration certificate's validity is not conformant
    /// (GEN-5.2.4-08's cap).
    RegistrationOverlong,
    /// The registration certificate describes another provider.
    BindingMismatch,
    /// The registered entitlements name no provider role.
    NotProvider,
    /// The provider is not registered for an offered credential.
    TypeNotRegistered,
    /// The registration certificate's signature was not verified (or
    /// nobody checked): its claims are not used.
    RegistrationUnverified,
    /// The signature is valid but the signer is no trusted Registrar.
    RegistrarNotTrusted,
    /// Nothing established that the chain that signed the metadata is
    /// trusted.
    AccessCertificateNotTrusted,
}

impl EntitlementCode {
    /// The code's wire name.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NoAccessCertificate => "no_access_certificate",
            Self::NotWrpac => "access_certificate_not_wrpac",
            Self::NoRegistrationCertificate => "no_registration_certificate",
            Self::RegistrationMalformed => "registration_certificate_malformed",
            Self::RegistrationExpired => "registration_certificate_expired",
            Self::RegistrationOverlong => "registration_certificate_validity_too_long",
            Self::BindingMismatch => "registration_certificate_not_bound",
            Self::NotProvider => "not_an_attestation_provider",
            Self::TypeNotRegistered => "attestation_type_not_registered",
            Self::RegistrationUnverified => "registration_certificate_unverified",
            Self::RegistrarNotTrusted => "registrar_not_trusted",
            Self::AccessCertificateNotTrusted => "access_certificate_not_trusted",
        }
    }
}

/// One thing that did not check out. The message is the code's own —
/// never issuer text; `credential_type` is the offered type when the
/// finding is about one (issuer-controlled: bounded).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntitlementFinding {
    /// The finding's code.
    pub code: EntitlementCode,
    /// The code's message.
    pub message: String,
    /// The offered type, bounded, when the finding is about one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_type: Option<String>,
}

/// The bounded entitlement decision (the #526 relay shape): the verdict
/// and the findings, never the registration certificate's own content
/// (`entitlements`, `subject` — issuer-controlled and display-only).
///
/// The bounds are part of the type (AGENTS.md's "Types"): a
/// [`BoundedEntitlementDecision`] cannot carry more than 16 findings, a
/// message beyond 256 bytes, or a credential type beyond 128 bytes —
/// whatever the evaluator returned.
pub const MAX_ENTITLEMENT_FINDINGS: usize = 16;
/// The bound on a finding message, in bytes.
pub const MAX_FINDING_MESSAGE_BYTES: usize = 256;
/// The bound on a finding's credential type, in bytes.
pub const MAX_FINDING_TYPE_BYTES: usize = 128;

/// The entitlement evaluation's input: the evidence the evaluator (the
/// PDP implementation) needs — the issuer's identifier, the raw issuer
/// metadata document (the evaluator reads the `issuer_info` registration
/// certificate from it, ETSI TS 119 472-3: the core does not model that
/// member), the signing key material, and the configurations the wallet
/// is about to request.
///
/// The shape mirrors the Go evaluator's input (`pkg/issuertrust`'s
/// `Evaluate`: `Metadata` the raw document, `SignerX5C` the resolver's
/// signing chain) — with the chain in the form [`Pdp::evaluate`]
/// already receives, so one evaluator handles both questions.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EntitlementRequest {
    /// The issuer's identifier (the metadata's `credential_issuer`).
    pub issuer: String,
    /// The raw issuer metadata document, as resolved (the signed form:
    /// the verified payload), carrying the members the core does not
    /// model (`issuer_info` among them).
    pub metadata: Vec<u8>,
    /// The metadata's signing key material, as [`Pdp::evaluate`] received
    /// it: the signed metadata JWT, or the inline `jwks`. The WRPAC — the
    /// access certificate the entitlement check reads — is the chain that
    /// signed this document.
    pub key_material: Vec<u8>,
    /// The configurations the flow is about to request (the offer's
    /// configuration ids): the evaluator matches these against the
    /// registration's entitlements.
    pub offers: Vec<EntitlementOffer>,
}

/// One offered credential the evaluator matches against the
/// registration: the format identifier and the type (`vct` for
/// SD-JWT, `doctype` for mdoc).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntitlementOffer {
    /// The OpenID4VCI credential format identifier, e.g. `dc+sd-jwt`.
    pub format: String,
    /// The `vct` or `doctype`. May be empty, in which case the evaluator
    /// matches the format alone.
    pub credential_type: String,
}

/// The entitlement evaluator's decision, as the flow and the wire carry
/// it — already bounded.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BoundedEntitlementDecision {
    /// Whether issuance may proceed. In warn mode it stays true even with
    /// findings, so a wallet can still surface them.
    pub allowed: bool,
    /// Which mode produced the decision, so "passed" reads apart from
    /// "would have failed but we are in warn mode".
    pub mode: EntitlementMode,
    /// False when there was nothing to evaluate against — no registration
    /// certificate, or mode off. Deliberately distinct from `allowed`:
    /// "not checked" must never read as "checked and fine".
    pub evaluated: bool,
    /// The findings, at most [`MAX_ENTITLEMENT_FINDINGS`].
    pub findings: Vec<EntitlementFinding>,
    /// True when more findings arose than the bound carries.
    pub findings_truncated: bool,
}

/// The unbounded decision the evaluator returns, before the relay bounds
/// it: the registration certificate's own content (`entitlements`,
/// `subject`) rides here — display-only, stripped by
/// [`EntitlementDecision::bounded`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EntitlementDecision {
    /// The verdict and the mode, as [`BoundedEntitlementDecision`].
    pub allowed: bool,
    /// The mode that produced the decision.
    pub mode: EntitlementMode,
    /// Whether anything was evaluated.
    pub evaluated: bool,
    /// The findings (unbounded in the evaluator's own answer).
    #[serde(default)]
    pub findings: Vec<EntitlementFinding>,
    /// True when the findings were truncated upstream.
    #[serde(default)]
    pub findings_truncated: bool,
}

/// The no-evaluation decision: `Evaluated=false`, `Allowed=true`, mode
/// off — nothing was checked, nothing refused. The answer a minimal PDP
/// gives (its operation is not implemented), so the flow proceeds the
/// way the ARF's grace period intends.
#[must_use]
pub fn entitlement_not_evaluated() -> EntitlementDecision {
    EntitlementDecision {
        allowed: true,
        mode: EntitlementMode::Off,
        evaluated: false,
        findings: Vec::new(),
        findings_truncated: false,
    }
}

impl EntitlementDecision {
    /// The bounded relay form (#526): the verdict and the findings, the
    /// issuer-controlled display content (`entitlements`, `subject`)
    /// stripped, the findings capped at [`MAX_ENTITLEMENT_FINDINGS`] with
    /// `findings_truncated` set, the messages and types cut on rune
    /// boundaries. Nothing of the registration certificate's own content
    /// is relayed.
    #[must_use]
    pub fn bounded(&self) -> BoundedEntitlementDecision {
        let mut findings = Vec::new();
        let mut truncated = self.findings_truncated;
        for finding in &self.findings {
            if findings.len() >= MAX_ENTITLEMENT_FINDINGS {
                truncated = true;
                break;
            }
            findings.push(EntitlementFinding {
                code: finding.code,
                message: bound_text(&finding.message, MAX_FINDING_MESSAGE_BYTES),
                credential_type: finding
                    .credential_type
                    .as_deref()
                    .map(|text| bound_text(text, MAX_FINDING_TYPE_BYTES)),
            });
        }
        BoundedEntitlementDecision {
            allowed: self.allowed,
            mode: self.mode,
            evaluated: self.evaluated,
            findings,
            findings_truncated: truncated,
        }
    }
}

/// Cuts `text` to at most `max` bytes on a char boundary, dropping
/// control and non-printable characters.
#[must_use]
fn bound_text(text: &str, max: usize) -> String {
    let mut out = String::with_capacity(text.len().min(max));
    for ch in text.chars() {
        if !ch.is_control() && !ch.is_whitespace() || ch == ' ' {
            if out.len() + ch.len_utf8() > max {
                break;
            }
            out.push(ch);
        }
    }
    out
}

/// Supplies the bearer token the engine's `BackendProxy` PDP implementation
/// presents to the backend's proxy.
#[async_trait::async_trait]
pub trait TokenProvider: Send + Sync {
    /// The bearer token, or None when the adapter has no session token.
    async fn bearer(&self) -> Result<String, PdpError>;
}

// ─── KeyValue ───────────────────────────────────────────────────────────

/// Optional persistence: metadata caches, DPoP nonces, attestation
/// challenges, flow state for resume. The default implementation is
/// in-memory; the server adapter's is the shared store.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyValueEntry {
    /// The entry's value.
    pub value: Vec<u8>,
    /// The entry's TTL, in seconds; None means no expiry.
    pub ttl_secs: Option<u64>,
}

/// Why the persistence port failed: the store's reason. It names no entry's value.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("the key-value store failed: {0}")]
pub struct KeyValueError(pub String);

/// The optional persistence port. A store that fails answers [`KeyValueError`], which the caller
/// raises; a read that finds nothing answers `Ok(None)`.
#[async_trait::async_trait]
pub trait KeyValue: Send + Sync {
    /// Reads the entry with the given key: `None` when the store holds none.
    ///
    /// # Errors
    ///
    /// [`KeyValueError`]: the store failed to answer.
    async fn get(&self, key: &str) -> Result<Option<KeyValueEntry>, KeyValueError>;

    /// Writes the entry with the given key.
    ///
    /// # Errors
    ///
    /// [`KeyValueError`]: the store failed to write it.
    async fn put(&self, key: &str, entry: KeyValueEntry) -> Result<(), KeyValueError>;

    /// Removes the entry with the given key.
    ///
    /// # Errors
    ///
    /// [`KeyValueError`]: the store failed to remove it.
    async fn delete(&self, key: &str) -> Result<(), KeyValueError>;
}

// ─── Telemetry ──────────────────────────────────────────────────────────

/// A redacted, allow-listed telemetry event. The core passes only the
/// fields the contract names; no tokens, nonces, openings, request bodies
/// or credential data.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TelemetryEvent {
    /// The event's name (a stable, allow-listed identifier).
    pub name: String,
    /// The flow the event belongs to, when there is one.
    pub flow_id: Option<String>,
    /// The event's fields (redacted, allow-listed).
    pub fields: Vec<(String, String)>,
}

/// The telemetry port: logs and metrics. The core passes only redacted,
/// allow-listed fields.
pub trait Telemetry: Send + Sync {
    /// Records one event.
    fn event(&self, event: TelemetryEvent);
}
