//! The OpenID4VCI types: the credential offer, the issuer metadata, and
//! the AS metadata — the documents the S1 resolvers parse and validate.

use serde::{Deserialize, Serialize};

use super::signed_metadata::{MetadataSigner, SignedMetadataRefusal};

// ─── Credential Offer (OpenID4VCI §4.1) ────────────────────────────────────

/// A parsed credential offer.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CredentialOffer {
    /// The issuer's identifier — the URL the wallet resolves metadata from.
    pub credential_issuer: String,
    /// The configuration ids the issuer offers.
    pub credential_configuration_ids: Vec<String>,
    /// The grants the issuer supports (pre-authorized_code, authorization_code, etc).
    #[serde(default)]
    pub grants: serde_json::Value,
}

/// Why an offer was refused.
#[derive(Debug, thiserror::Error)]
pub enum OfferError {
    /// The offer is not a JSON object.
    #[error("oid4vci: offer is not a JSON object")]
    NotAnObject,
    /// The `credential_issuer` is missing or empty.
    #[error("oid4vci: offer has no credential_issuer")]
    NoIssuer,
    /// The `credential_configuration_ids` is missing or empty.
    #[error("oid4vci: offer has no credential_configuration_ids")]
    NoConfigurationIds,
    /// The offer-by-reference fetch failed (size limit, transport, non-200).
    #[error("oid4vci: offer fetch failed: {0}")]
    Fetch(String),
    /// The `openid-credential-offer:` URI is malformed.
    #[error("oid4vci: malformed offer URI: {0}")]
    MalformedUri(String),
    /// A strictly decoded offer document carries a member the offer
    /// schema does not define (pkg/strictjson's unknown-member
    /// rejection, go-wallet-backend 2a6fd510: the strict decode guards
    /// a document against its own author, so it stays where a third
    /// party writes the document and two parties read it — the
    /// credential offer; the superseded SIROS secret shapes
    /// (`secret_seed`, `holder_commitments`, `psc`) are ordinary
    /// unknown members now).
    #[error("oid4vci: offer document carries an unknown member")]
    UnknownMember,
}

// ─── Issuer Metadata (OpenID4VCI §11.2) ───────────────────────────────────

/// The `metadata_type` policy: how the engine negotiates signed vs unsigned. Deployment
/// policy: the Go engine's `http_client.metadata_type`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum MetadataType {
    /// Try signed first; fall back to unsigned on HTTP 406 (default).
    #[default]
    PreferSigned,
    /// Only signed: an unsigned document, a 406 or a verification failure is terminal.
    RequireSigned,
    /// Try unsigned first; fall back to signed on HTTP 406.
    PreferUnsigned,
    /// Only unsigned: a signed document or a 406 is terminal.
    RequireUnsigned,
    /// Either form; no preference.
    Any,
}

impl MetadataType {
    /// Each policy with the name a deployment gives it: the Go engine's
    /// `http_client.metadata_type` values. The serde form writes the same names.
    pub const NAMES: [(&'static str, Self); 5] = [
        ("prefer-signed", Self::PreferSigned),
        ("require-signed", Self::RequireSigned),
        ("prefer-unsigned", Self::PreferUnsigned),
        ("require-unsigned", Self::RequireUnsigned),
        ("any", Self::Any),
    ];

    /// The policy a deployment names.
    ///
    /// # Errors
    ///
    /// [`crate::setting::UnknownSetting`] for another name, which names the accepted ones.
    pub fn parse(name: &str) -> Result<Self, crate::setting::UnknownSetting> {
        crate::setting::UnknownSetting::lookup("metadata_type", &Self::NAMES, name)
    }

    /// Whether the policy admits a document served signed (`true`) or unsigned (`false`).
    /// `require-signed` refuses an unsigned document, and `require-unsigned` a signed one
    /// (OpenID4VCI 1.0 §12.2.2; the Go engine's `http_client.metadata_type`).
    #[must_use]
    pub fn admits(&self, signed: bool) -> bool {
        match self {
            Self::RequireSigned => signed,
            Self::RequireUnsigned => !signed,
            Self::PreferSigned | Self::PreferUnsigned | Self::Any => true,
        }
    }

    /// The `Accept` header for the first attempt: the signed form's media types, which
    /// `signed_metadata::MEDIA_TYPES` lists, and `application/json`, in the policy's order
    /// (OpenID4VCI 1.0 §12.2.2). A `require-*` policy asks for its form alone.
    pub fn accept_header(&self) -> &str {
        match self {
            Self::PreferSigned => {
                "application/openidvci-issuer-metadata+jwt, application/jwt, \
                 application/openid-credential-issuer+jwt, application/json"
            }
            Self::RequireSigned => {
                "application/openidvci-issuer-metadata+jwt, application/jwt, \
                 application/openid-credential-issuer+jwt"
            }
            Self::PreferUnsigned => {
                "application/json, application/openidvci-issuer-metadata+jwt, application/jwt, \
                 application/openid-credential-issuer+jwt"
            }
            Self::RequireUnsigned => "application/json",
            Self::Any => {
                "application/json, application/openidvci-issuer-metadata+jwt, application/jwt, \
                 application/openid-credential-issuer+jwt, */*"
            }
        }
    }

    /// Whether to fall back to the other form on HTTP 406.
    pub fn falls_back_on_406(&self) -> bool {
        matches!(self, Self::PreferSigned | Self::PreferUnsigned | Self::Any)
    }
}

/// Batch credential issuance configuration (OID4VCI §E.1), as the
/// issuer advertises it: the `batch_size` member.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BatchCredentialIssuance {
    /// How many credentials one credential request returns.
    #[serde(default)]
    pub batch_size: i64,
}

/// The parsed issuer metadata document.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IssuerMetadata {
    /// The issuer's identifier. Must equal the identifier as received.
    pub credential_issuer: String,
    /// The credential endpoint (the metadata's member, not a
    /// constructed path).
    #[serde(default)]
    pub credential_endpoint: String,
    /// The token endpoint, when the issuer metadata carries one (an
    /// issuer that is its own AS).
    #[serde(default)]
    pub token_endpoint: String,
    /// The notification endpoint (OID4VCI §10).
    #[serde(default)]
    pub notification_endpoint: String,
    /// The authorization servers the issuer uses.
    #[serde(default)]
    pub authorization_servers: Vec<String>,
    /// The issuer-level `credential_response_encryption` configuration
    /// (OpenID4VCI 1.0 **Final §12.2.4**: beside
    /// `credential_configurations_supported`, NOT inside a configuration
    /// entry — the per-credential placement is the draft-era shape, which
    /// [#53] reads as a per-configuration *override* when a configuration
    /// carries its own member). Raw JSON: the reader
    /// (`encryption_config_for`) parses it, so an unparsable member softens
    /// to "no config" rather than failing metadata resolution for issuers
    /// that publish something else under the name.
    ///
    /// [#53]: https://github.com/sirosfoundation/siros-wallet-core/issues/53
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_response_encryption: Option<serde_json::Value>,
    /// The issuer-level `credential_request_encryption` configuration
    /// (OpenID4VCI 1.0 **Final §11.3**): the issuer's `jwks` key set, the
    /// `enc_values_supported` list, and `encryption_required`. When
    /// published, the Credential Request is sent as a JWE encrypted to the
    /// issuer's advertised key (the `kid` in the JWE header names it, the
    /// `enc` from the supported list) — the request-body encryption
    /// Spherity's issuer demands alongside a response-encryption offer
    /// ("to prevent the response-encryption key from being substituted
    /// by an attacker", their `invalid_encryption_parameters` refusal).
    /// Raw JSON: the reader (`request_encryption_config_for`) parses it,
    /// so an unparsable member softens to "no config".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_request_encryption: Option<serde_json::Value>,
    /// The credential configurations, keyed by id — the 1.0 wire name
    /// `credential_configurations_supported`, the 1.1 draft's
    /// `credential_configurations`.
    #[serde(default, alias = "credential_configurations_supported")]
    pub credential_configurations: serde_json::Value,
    /// The nonce endpoint (OpenID4VCI §7), when the issuer advertises one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nonce_endpoint: Option<String>,
    /// The deferred credential endpoint (OID4VCI 1.0 §9), when the
    /// issuer advertises one — the polling target for a deferred
    /// issuance, preferred over the constructed fallback path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deferred_credential_endpoint: Option<String>,
    /// Batch credential issuance (OID4VCI §E.1): `batch_size`, the
    /// number of credentials one request returns. The engine asks the
    /// host for `batch_size` proofs (one per credential for the `jwt`
    /// proof type; a single `attestation` proof covers the whole
    /// batch) and sends `proofs: {jwt: [n proofs]}` — the suite's
    /// batch-credential-issuance module requires exactly this (found
    /// driving it: "The wallet only sent one proof in the credential
    /// request, so batch issuance behavior cannot be evaluated").
    /// Absent or ≤1 means 1 — no batch.
    #[serde(
        default,
        alias = "batch_credential_issuance",
        skip_serializing_if = "Option::is_none"
    )]
    pub batch_credential_issuance: Option<BatchCredentialIssuance>,
    /// The members the issuer's trust decision reads its keys from, as published.
    /// [`super::issuer_keys::IssuerKeys::gather`] parses them.
    #[serde(flatten)]
    pub key_sources: KeySources,
    /// The key the metadata's signature verified under, for a document served as a JWT or one
    /// that carries a `signed_metadata` member. `None` for metadata without a signature.
    #[serde(skip)]
    pub signer: Option<MetadataSigner>,
    /// The document as resolved, as JSON text. It carries every member as published, including
    /// the members this type does not model (`issuer_info`, ETSI TS 119 472-3). The ports that
    /// evaluate them (the entitlement PDP) receive the document.
    /// - A served JWT gives its verified payload.
    /// - A `signed_metadata` member gives the plain members under the member's verified ones.
    /// - A document without a signature gives the body as fetched.
    #[serde(default, skip_serializing)]
    pub raw: Vec<u8>,
}

/// The top-level members of the issuer metadata that name the issuer's keys, each as published.
/// None of them is an OpenID4VCI 1.0 §12.2.4 parameter. go-wallet-backend's engine reads all three
/// (`internal/engine/oid4vci.go:226-233`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct KeySources {
    /// The URL of the issuer's IACA certificates for its mdoc configurations.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mdoc_iacas_uri: Option<serde_json::Value>,
    /// The issuer's JWK Set, by value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jwks: Option<serde_json::Value>,
    /// The URL of the issuer's JWK Set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jwks_uri: Option<serde_json::Value>,
}

/// Why the issuer metadata resolution refused.
#[derive(Debug, thiserror::Error)]
pub enum IssuerMetadataError {
    /// The document is not a JSON object.
    #[error("oid4vci: metadata is not a JSON object")]
    NotAnObject,
    /// The `credential_issuer` does not equal the identifier as received.
    #[error("oid4vci: credential_issuer mismatch: expected {expected:?}, got {actual:?}")]
    IdentityMismatch {
        /// What the wallet expected.
        expected: String,
        /// What the document said.
        actual: String,
    },
    /// The `metadata_type` policy refuses the form the issuer served: `signed` tells whether the
    /// document carries a signature that verified.
    #[error("oid4vci: the metadata_type policy {policy:?} refuses metadata served {}", if *signed { "signed" } else { "unsigned" })]
    FormRefused {
        /// The deployment's policy.
        policy: MetadataType,
        /// Whether the document carries a signature that verified.
        signed: bool,
    },
    /// A document served as a JWT, or its `signed_metadata` member, failed verification. The
    /// refusal is terminal under every `metadata_type` policy: the engine never falls back to
    /// the plain values.
    #[error("oid4vci: signed metadata verification failed: {0}")]
    SignedVerificationFailed(#[from] SignedMetadataRefusal),
    /// The transport failed.
    #[error("oid4vci: metadata fetch failed: {0}")]
    Fetch(String),
    /// Both the literal and the fallback URL answered non-404 errors.
    #[error("oid4vci: metadata answered {0}")]
    Status(u16),
    /// An offered credential configuration has no `format`, which OpenID4VCI 1.0 §12.2.4 makes
    /// REQUIRED. The member names the configuration's id.
    #[error("oid4vci: the credential configuration {0:?} has no format")]
    NoFormat(String),
}

// ─── The offered configurations (OpenID4VCI 1.0 §4.1.1, §12.2.4) ─────────

/// One credential configuration that the offer names, as the issuer metadata defines it. It
/// borrows the metadata's configuration. [`Self::parse`] makes one, and its `format` is a
/// non-empty string.
#[derive(Debug, Clone, Copy)]
pub struct OfferedConfiguration<'a> {
    id: &'a str,
    format: &'a str,
    configuration: &'a serde_json::Value,
}

impl<'a> OfferedConfiguration<'a> {
    /// Reads the configuration `id` that the issuer metadata publishes as `configuration`.
    ///
    /// # Errors
    ///
    /// [`IssuerMetadataError::NoFormat`] for a configuration without a non-empty string `format`
    /// (OpenID4VCI 1.0 §12.2.4).
    pub fn parse(
        id: &'a str,
        configuration: &'a serde_json::Value,
    ) -> Result<Self, IssuerMetadataError> {
        let format = configuration
            .get("format")
            .and_then(serde_json::Value::as_str)
            .filter(|format| !format.is_empty())
            .ok_or_else(|| IssuerMetadataError::NoFormat(id.to_owned()))?;
        Ok(Self {
            id,
            format,
            configuration,
        })
    }

    /// The configuration's id in `credential_configurations_supported`.
    #[must_use]
    pub fn id(&self) -> &'a str {
        self.id
    }

    /// The configuration's Credential Format Identifier (OpenID4VCI 1.0 §12.2.4, Appendix A).
    #[must_use]
    pub fn format(&self) -> &'a str {
        self.format
    }

    /// The configuration as the issuer metadata publishes it.
    #[must_use]
    pub fn configuration(&self) -> &'a serde_json::Value {
        self.configuration
    }
}

/// The configurations an offer names that the issuer metadata defines, in the offer's order.
/// [`Self::resolve`] makes them.
#[derive(Debug, Clone)]
pub struct OfferedConfigurations<'a>(Vec<OfferedConfiguration<'a>>);

impl<'a> OfferedConfigurations<'a> {
    /// Resolves the offer's `offered` ids against `metadata`. An id that the metadata does not
    /// define stays out: the issuer never published that configuration, so nothing offers it.
    ///
    /// # Errors
    ///
    /// [`IssuerMetadataError::NoFormat`] for the first defined configuration without a `format`.
    pub fn resolve(
        metadata: &'a IssuerMetadata,
        offered: &'a [String],
    ) -> Result<Self, IssuerMetadataError> {
        offered
            .iter()
            .filter_map(|id| {
                metadata
                    .credential_configurations
                    .get(id.as_str())
                    .map(|configuration| OfferedConfiguration::parse(id, configuration))
            })
            .collect::<Result<Vec<_>, _>>()
            .map(Self)
    }

    /// The configurations, in the offer's order.
    pub fn iter(&self) -> std::slice::Iter<'_, OfferedConfiguration<'a>> {
        self.0.iter()
    }

    /// The configuration `id`, when the offer names it and the metadata defines it.
    #[must_use]
    pub fn get(&self, id: &str) -> Option<&OfferedConfiguration<'a>> {
        self.0.iter().find(|configuration| configuration.id == id)
    }
}

// ─── Credential Format Profiles (OpenID4VCI 1.0 Appendix A) ───────────────

/// A Credential Format Profile, named by its Credential Format Identifier
/// in a credential configuration's `format`, or in a DCQL Credential
/// Query's `format` (OpenID4VP 1.0 §6.1, whose Appendix B defines each
/// profile but `jwt_vc_json-ld`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialFormat {
    /// `jwt_vc_json`: a W3C VC signed as a JWT, without JSON-LD
    /// (Appendix A.1.1).
    JwtVcJson,
    /// `ldp_vc`: a W3C VC secured with Data Integrity, using JSON-LD
    /// (Appendix A.1.2).
    LdpVc,
    /// `jwt_vc_json-ld`: a W3C VC signed as a JWT, using JSON-LD
    /// (Appendix A.1.3).
    JwtVcJsonLd,
    /// `mso_mdoc`: an ISO/IEC 18013-5 mdoc (Appendix A.2).
    MsoMdoc,
    /// `dc+sd-jwt`: an IETF SD-JWT VC (Appendix A.3).
    DcSdJwt,
}

impl CredentialFormat {
    /// The profile the Credential Format Identifier `identifier` names;
    /// `None` for an identifier Appendix A does not define.
    #[must_use]
    pub fn from_identifier(identifier: &str) -> Option<Self> {
        match identifier {
            "jwt_vc_json" => Some(Self::JwtVcJson),
            "ldp_vc" => Some(Self::LdpVc),
            "jwt_vc_json-ld" => Some(Self::JwtVcJsonLd),
            "mso_mdoc" => Some(Self::MsoMdoc),
            "dc+sd-jwt" => Some(Self::DcSdJwt),
            _ => None,
        }
    }
}

// ─── AS Metadata (RFC 8414 / OIDC Discovery) ──────────────────────────────

/// The parsed AS metadata document.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AsMetadata {
    /// The AS's identifier. Must equal the issuer URL as received.
    pub issuer: String,
    /// The token endpoint.
    #[serde(default)]
    pub token_endpoint: String,
    /// The authorization endpoint.
    #[serde(default)]
    pub authorization_endpoint: String,
    /// The pushed authorization request endpoint.
    #[serde(default, alias = "pushed_authorization_request_endpoint")]
    pub par_endpoint: String,
    /// Whether the AS requires PAR (RFC 9126
    /// `require_pushed_authorization_requests`): no non-PAR /authorize
    /// path exists, so a PAR failure has no fallback.
    #[serde(default, alias = "require_pushed_authorization_requests")]
    pub require_par: bool,
    /// The token endpoint's client authentication methods
    /// (`token_endpoint_auth_methods_supported`). `private_key_jwt`
    /// (RFC 7523) is the one the engine answers: the client assertion
    /// is built and signed through the Host's sign port.
    #[serde(default, alias = "token_endpoint_auth_methods_supported")]
    pub token_endpoint_auth_methods: Vec<String>,
    /// The client-attestation challenge endpoint
    /// (`challenge_endpoint`, draft-ietf-oauth-attestation-based-client-
    /// auth): where a fresh PoP challenge comes from after a
    /// `use_attestation_challenge` rejection.
    #[serde(default)]
    pub challenge_endpoint: String,
    /// The supported code challenge methods. `None` when the document did
    /// not declare the member at all — the OID4VCI default assumes S256
    /// support; an explicit (even empty) list is the declaration.
    #[serde(default)]
    pub code_challenge_methods: Option<Vec<String>>,
    /// The supported grant types.
    #[serde(default)]
    pub grant_types: Vec<String>,
    /// The JWS algorithms the AS accepts for DPoP proofs
    /// (`dpop_signing_alg_values_supported`, RFC 9449, Section 5.1), as published. `None`
    /// when the document does not declare the member.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dpop_signing_alg_values_supported: Option<serde_json::Value>,
    /// The JWS algorithms the AS accepts for the client-attestation PoP
    /// (`client_attestation_pop_signing_alg_values_supported`,
    /// draft-ietf-oauth-attestation-based-client-auth, Section 5.1), as
    /// published. `None` when the document does not declare the member.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_attestation_pop_signing_alg_values_supported: Option<serde_json::Value>,
    /// Whether the AS requires the RFC 9207 `iss` parameter on the
    /// authorization response (`authorization_response_iss_parameter_supported`).
    /// `Some(true)`: a response without a matching `iss` is refused before
    /// the token exchange (the FAPI2 security-profile rule). `Some(false)`
    /// and `None` (not declared): a supplied `iss` is still compared when
    /// present, never required — the OID4VCI default.
    #[serde(default, alias = "authorization_response_iss_parameter_supported")]
    pub authorization_response_iss_supported: Option<bool>,
}

impl AsMetadata {
    /// Whether the AS supports PKCE S256: assumed when the document did
    /// not declare `code_challenge_methods_supported` (the OID4VCI
    /// default); an explicit list must name S256.
    pub fn supports_pkce_s256(&self) -> bool {
        match &self.code_challenge_methods {
            None => true,
            Some(methods) => methods.iter().any(|m| m == "S256"),
        }
    }
}

/// Why the AS metadata resolution refused.
#[derive(Debug, thiserror::Error)]
pub enum AsMetadataError {
    /// No candidate URL answered 200.
    #[error("oid4vci: no AS metadata found for {0}")]
    NotFound(String),
    /// The `issuer` does not equal the identifier.
    #[error("oid4vci: AS issuer mismatch: expected {expected:?}, got {actual:?}")]
    IdentityMismatch {
        /// What the wallet expected.
        expected: String,
        /// What the document said.
        actual: String,
    },
    /// The served document has no token endpoint.
    #[error("oid4vci: AS metadata has no token_endpoint")]
    NoTokenEndpoint,
    /// The transport failed.
    #[error("oid4vci: AS metadata fetch failed: {0}")]
    Fetch(String),
    /// A non-404 status from a candidate (terminal, no fallback).
    #[error("oid4vci: AS metadata answered {0}")]
    Status(u16),
}
