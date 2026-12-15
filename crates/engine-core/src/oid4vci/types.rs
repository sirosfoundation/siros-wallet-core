//! The OpenID4VCI types: the credential offer, the issuer metadata, and
//! the AS metadata — the documents the S1 resolvers parse and validate.

use serde::{Deserialize, Serialize};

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

/// The `metadata_type` policy: how the engine negotiates signed vs unsigned.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum MetadataType {
    /// Try signed first; fall back to unsigned on HTTP 406 (default).
    PreferSigned,
    /// Only signed; a 406 or verification failure is terminal.
    RequireSigned,
    /// Try unsigned first; fall back to signed on HTTP 406.
    PreferUnsigned,
    /// Only unsigned; a 406 is terminal.
    RequireUnsigned,
    /// Either form; no preference.
    Any,
}

impl MetadataType {
    /// Parses the config string. Unknown values answer `PreferSigned`.
    pub fn from_config(config: &str) -> Self {
        match config {
            "require-signed" => Self::RequireSigned,
            "prefer-unsigned" => Self::PreferUnsigned,
            "require-unsigned" => Self::RequireUnsigned,
            "any" => Self::Any,
            _ => Self::PreferSigned,
        }
    }

    /// The `Accept` header for the first attempt.
    pub fn accept_header(&self) -> &str {
        match self {
            Self::PreferSigned => "application/openid-credential-issuer+jwt, application/json",
            Self::RequireSigned => "application/openid-credential-issuer+jwt",
            Self::PreferUnsigned => "application/json, application/openid-credential-issuer+jwt",
            Self::RequireUnsigned => "application/json",
            Self::Any => "application/json, application/openid-credential-issuer+jwt, */*",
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
    /// The signed metadata JWT, when the document was served as a JWT.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signed_metadata: Option<String>,
    /// The signed envelope's signer key material (go-wallet-backend #540's
    /// class): when the document was served as `application/jwt`, the JWS
    /// header's `x5c` chain (RFC 7515 §4.1.6) or its `jwk` — the material
    /// a chain-deciding PDP reads. A JWT-served document's payload has no
    /// `signed_metadata` member of its own and may carry no `jwks` either,
    /// so without this the trust evaluation would send the PDP empty key
    /// material and a chain-deciding PDP could never answer for the
    /// issuer. Extracted at parse time; used by the trust evaluation only
    /// when the payload's own members carry nothing (the body wins).
    #[serde(default, skip_serializing)]
    pub envelope_key_material: Option<Vec<u8>>,
    /// Whether the document was served in the signed form.
    #[serde(default, skip_serializing)]
    pub is_signed: bool,
    /// The document as resolved — the JSON text (the signed form: the
    /// verified payload) — carrying every member as published, including
    /// the members this type does not model (`issuer_info`, ETSI TS
    /// 119 472-3): the ports that evaluate them (the entitlement PDP)
    /// receive the document, not the model.
    #[serde(default, skip_serializing)]
    pub raw: Vec<u8>,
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
    /// A signed document failed verification (terminal; never a fallback).
    #[error("oid4vci: signed metadata verification failed")]
    SignedVerificationFailed,
    /// The transport failed.
    #[error("oid4vci: metadata fetch failed: {0}")]
    Fetch(String),
    /// Both the literal and the fallback URL answered non-404 errors.
    #[error("oid4vci: metadata answered {0}")]
    Status(u16),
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

#[cfg(test)]
mod tests {
    //! The AS metadata's wire guarantees - one per drive-found gap.

    use super::*;

    /// RFC 9126's `require_pushed_authorization_requests` (the flag's ONLY
    /// spelling on the wire) parses into `require_par` - drive-found
    /// (2026-11-07, the GDC issuance): without the alias the flag never parsed,
    /// a PAR-requiring AS served as "PAR optional", the engine's PAR push
    /// failure silently fell back to the plain /authorize URL, and the AS
    /// answered a browser-side validation_error the wallet could not read.
    #[test]
    fn require_pushed_authorization_requests_parses_into_require_par() {
        let metadata: AsMetadata = serde_json::from_str(
            r#"{
                "issuer": "https://as.example",
                "token_endpoint": "https://as.example/token",
                "pushed_authorization_request_endpoint": "https://as.example/par",
                "require_pushed_authorization_requests": true
            }"#,
        )
        .expect("the AS metadata parses");
        assert!(metadata.require_par, "the RFC 9126 spelling sets the flag");
        assert_eq!(
            metadata.par_endpoint, "https://as.example/par",
            "the RFC 9126 endpoint spelling parses too"
        );
    }

    /// An AS that does not require PAR: the flag defaults to false (the plain
    /// /authorize path stays a legal fallback), and a PAR endpoint alone
    /// advertises without requiring.
    #[test]
    fn require_par_defaults_false_and_a_bare_par_endpoint_advertises_without_requiring() {
        let bare: AsMetadata = serde_json::from_str(
            r#"{"issuer": "https://as.example", "token_endpoint": "https://as.example/token"}"#,
        )
        .expect("the minimal AS metadata parses");
        assert!(!bare.require_par);
        assert!(bare.par_endpoint.is_empty());

        let advertised: AsMetadata = serde_json::from_str(
            r#"{
                "issuer": "https://as.example",
                "token_endpoint": "https://as.example/token",
                "pushed_authorization_request_endpoint": "https://as.example/par"
            }"#,
        )
        .expect("the advertising AS parses");
        assert!(
            !advertised.require_par,
            "an advertised PAR endpoint does not require PAR (RFC 9126 §5)"
        );
    }
}
