//! The issuer's keys for its trust decision: its key material, and the IACA certificates of an
//! mdoc issuance (the PDP port's second slot). The engine reads each source the metadata names and
//! fetches the ones it names by URL, through the HTTP port. A source that fails refuses the
//! flow: the PDP is never asked on less than the issuer publishes.

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use engine_ports::{
    EvaluationRequest, FetchPurpose, HttpClient, HttpError, HttpRequest, RedirectPolicy,
};
use serde_json::Value;
use x509_cert::der::Decode;

use super::issuer::MAX_METADATA_BYTES;
use super::signed_metadata::MetadataSigner;
use super::signed_metadata::ISSUER_ACTION;
use super::types::{CredentialFormat, IssuerMetadata};

/// A member of the issuer metadata that names the issuer's keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeySource {
    /// `jwks`, the issuer's or a configuration's.
    Jwks,
    /// `jwks_uri`, the issuer's or a configuration's.
    JwksUri,
    /// `mdoc_iacas_uri`, the issuer's.
    MdocIacasUri,
}

impl std::fmt::Display for KeySource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Jwks => "jwks",
            Self::JwksUri => "jwks_uri",
            Self::MdocIacasUri => "mdoc_iacas_uri",
        })
    }
}

/// How a key source's value breaks its form.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Malformation {
    /// A URL member that is no string.
    NotAString,
    /// A fetched body that is no JSON text.
    NotJson,
    /// A value that is no JWK Set: an object whose `keys` member is an array of JWKs, each an
    /// object with a string `kty` (RFC 7517 §4.1, §5).
    NotAJwkSet,
    /// A JWK Set whose `keys` array is empty: it names no key to evaluate.
    NoKey,
    /// An IACA document that is no object whose `iacas` member is an array of objects, each with
    /// a string `certificate`.
    NotAnIacaList,
    /// An IACA document whose `iacas` array is empty: it names no IACA to evaluate.
    NoIaca,
    /// An IACA `certificate` that is no base64 of a DER X.509 certificate (RFC 5280 §4.1).
    NotACertificate,
}

impl std::fmt::Display for Malformation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::NotAString => "no string",
            Self::NotJson => "no JSON text",
            Self::NotAJwkSet => "no JWK Set",
            Self::NoKey => "a JWK Set without a key",
            Self::NotAnIacaList => "no IACA list",
            Self::NoIaca => "an IACA list without a certificate",
            Self::NotACertificate => "an IACA that is no base64 DER certificate",
        })
    }
}

/// Why the engine refuses the issuer's keys before its trust decision. Each refusal is
/// terminal: the engine never falls back to a later source or to no key.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum KeySourceRefusal {
    /// The member's value, or the document fetched for it, breaks its form.
    #[error("oid4vci: the issuer's {member} is malformed: {malformation}")]
    Malformed {
        /// The member.
        member: KeySource,
        /// How it breaks its form.
        malformation: Malformation,
    },
    /// The fetch failed: the transport, or the adapter's network policy.
    #[error("oid4vci: the issuer's {member} fetch failed: {detail}")]
    Fetch {
        /// The member that names the URL.
        member: KeySource,
        /// The port's error.
        detail: String,
    },
    /// The fetch answered a status other than 200.
    #[error("oid4vci: the issuer's {member} answered HTTP {status}")]
    Status {
        /// The member that names the URL.
        member: KeySource,
        /// The status.
        status: u16,
    },
    /// The fetched body exceeds the engine's limit.
    #[error("oid4vci: the issuer's {member} answered more than {limit} bytes")]
    Oversized {
        /// The member that names the URL.
        member: KeySource,
        /// The limit.
        limit: usize,
    },
}

/// A JWK Set (RFC 7517 §5) that names at least one key. Only [`JwkSet::parse`] makes one.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct JwkSet(Value);

impl JwkSet {
    /// The JWK Set `value` holds: an object whose `keys` member is a non-empty array of objects,
    /// each with a string `kty`. RFC 7517 §5: "keys ... REQUIRED"; §4.1: "kty ... MUST be
    /// present".
    pub(crate) fn parse(member: KeySource, value: &Value) -> Result<Self, KeySourceRefusal> {
        let malformed = |malformation| KeySourceRefusal::Malformed {
            member,
            malformation,
        };
        let keys = value
            .get("keys")
            .and_then(Value::as_array)
            .ok_or(malformed(Malformation::NotAJwkSet))?;
        if !keys
            .iter()
            .all(|key| key.get("kty").is_some_and(Value::is_string))
        {
            return Err(malformed(Malformation::NotAJwkSet));
        }
        if keys.is_empty() {
            return Err(malformed(Malformation::NoKey));
        }
        Ok(Self(value.clone()))
    }

    /// The JWK Set at the URL `uri`, fetched under the issuer metadata's limit.
    pub(crate) async fn fetch(
        http: &dyn HttpClient,
        uri: &Value,
        allow_plaintext: bool,
    ) -> Result<Self, KeySourceRefusal> {
        let fetched = fetch_json(
            http,
            KeySource::JwksUri,
            uri,
            FetchPurpose::Jwks,
            allow_plaintext,
        )
        .await?;
        Self::parse(KeySource::JwksUri, &fetched)
    }

    /// The keys of the set.
    pub(crate) fn keys(&self) -> &[Value] {
        self.0
            .get("keys")
            .and_then(Value::as_array)
            .map_or(&[], Vec::as_slice)
    }
}

/// The issuer's key sets, each judged for what it vouches for. Only [`IssuerKeys::gather`] makes
/// one.
#[derive(Debug, Clone)]
pub struct IssuerKeys {
    /// The key a signed metadata verified under. It vouches for the metadata: OpenID4VCI 1.0
    /// §12.2.3, "the Wallet MUST establish trust in the signer of the metadata".
    signer: Option<MetadataSigner>,
    /// The issuer's JWK Set, by value or fetched. It vouches for credentials of the formats a JWK
    /// signs: the offer's configurations that are no `mso_mdoc`.
    jwk_set: Option<JwkSet>,
    /// The IACA certificates, each the standard base64 of its DER, at least one. They anchor the
    /// Document Signer certificates of the offer's `mso_mdoc` configurations. They stand in for
    /// an offer without one when neither the signer nor the JWK Set applies.
    iacas: Option<Vec<String>>,
}

/// The formats an offer holds, as its configurations in the metadata name them.
#[derive(Debug, Clone, Copy)]
struct OfferedFormats {
    /// A configuration whose `format` is `mso_mdoc` (OpenID4VCI 1.0 Appendix A.2).
    mdoc: bool,
    /// A configuration of another format.
    other: bool,
}

impl OfferedFormats {
    /// The formats of the configurations `offered`. An id the metadata does not hold offers
    /// nothing.
    fn of(metadata: &IssuerMetadata, offered: &[String]) -> Self {
        let mdoc = |configuration: &Value| {
            configuration
                .get("format")
                .and_then(Value::as_str)
                .and_then(CredentialFormat::from_identifier)
                == Some(CredentialFormat::MsoMdoc)
        };
        let configurations: Vec<&Value> = offered
            .iter()
            .filter_map(|id| metadata.credential_configurations.get(id))
            .collect();
        Self {
            mdoc: configurations
                .iter()
                .any(|configuration| mdoc(configuration)),
            other: configurations
                .iter()
                .any(|configuration| !mdoc(configuration)),
        }
    }
}

impl IssuerKeys {
    /// Gathers the issuer's key sets from `metadata` for an offer of the configurations
    /// `offered`. Each set is judged for what it vouches for:
    /// - The signer of a signed metadata, always.
    /// - The IACA certificates, when an offered configuration is `mso_mdoc` and the metadata
    ///   names `mdoc_iacas_uri`. The document is go-wallet-backend's
    ///   `{"iacas": [{"certificate": ...}]}`, and each certificate must parse as DER X.509.
    /// - The JWK Set, when an offered configuration is of another format.
    ///
    /// A set applies when the offer holds its format and the issuer publishes it. When neither
    /// the signer nor a set applies, each set of a format the offer lacks stands in. The PDP
    /// then judges no less than go-wallet-backend's engine:
    /// - The JWK Set stands in for an mdoc offer without IACAs. Go reaches it there
    ///   (`internal/engine/oid4vci.go:1969-1994`).
    /// - The IACAs stand in for an offer of other formats without a JWK Set. Go judges them
    ///   there (`oid4vci.go:1941-1952`).
    ///
    /// go-wallet-backend's engine judges one set, the first of the IACAs, the signer and the JWK
    /// Set (`oid4vci.go:1936-1998`). Its IACAs thus replace the signer, and the PDP judges no key
    /// that verified the metadata.
    ///
    /// The JWK Set is the first source present, in the order of go-wallet-backend's engine, then
    /// of `main`:
    /// 1. the issuer's `jwks` (`oid4vci.go:1969-1979`);
    /// 2. the issuer's `jwks_uri`, fetched (`oid4vci.go:1981-1994`);
    /// 3. a configuration's `jwks`, else its `jwks_uri`, fetched (`main`
    ///    `crates/engine-core/src/oid4vci/trust.rs:118-127`), in the order of the configuration
    ///    ids.
    ///
    /// A source that is present and fails refuses: the engine never falls back to the next one.
    /// A fetch declares the issuer metadata's limit, 10 MB, which go-wallet-backend's JWKS fetch
    /// applies too (`pkg/trust/jwtutil.go:442-443`).
    pub async fn gather(
        http: &dyn HttpClient,
        metadata: &IssuerMetadata,
        offered: &[String],
        allow_plaintext: bool,
    ) -> Result<Self, KeySourceRefusal> {
        let formats = OfferedFormats::of(metadata, offered);
        let signer = metadata.signer.clone();
        let mut iacas = if formats.mdoc {
            published_iacas(http, metadata, allow_plaintext).await?
        } else {
            None
        };
        let mut jwk_set = if formats.other {
            published_jwk_set(http, metadata, allow_plaintext).await?
        } else {
            None
        };
        // Neither the signer nor a set applies: each set of a format the offer lacks stands in.
        if signer.is_none() && iacas.is_none() && jwk_set.is_none() {
            if !formats.mdoc {
                iacas = published_iacas(http, metadata, allow_plaintext).await?;
            }
            if !formats.other {
                jwk_set = published_jwk_set(http, metadata, allow_plaintext).await?;
            }
        }
        Ok(Self {
            signer,
            jwk_set,
            iacas,
        })
    }

    /// The PDP evaluations of the issuer's trust decision, one per judged key set, in this
    /// order: the signer, the JWK Set, the IACAs. Each names the issuer and the action
    /// `credential-issuer`.
    /// - The signer's carries its key material, and the `trust_chain` a federation signer's
    ///   header carried.
    /// - The JWK Set's carries the set as its key material.
    /// - The IACAs' carries them in `mdoc_iacas`, with no key material.
    ///
    /// Without a judged set, one evaluation carries no key: the PDP decides on the identifier
    /// alone, as some trust frameworks do.
    #[must_use]
    pub fn evaluations(&self, issuer: &str) -> Vec<EvaluationRequest> {
        let request =
            |key_material: Vec<u8>, mdoc_iacas: Vec<String>, context: Value| EvaluationRequest {
                subject: issuer.to_owned(),
                key_material,
                mdoc_iacas,
                resource_type: Some(ISSUER_ACTION.to_owned()),
                context,
            };
        let empty = || Value::Object(serde_json::Map::new());
        let mut evaluations = Vec::new();
        if let Some(signer) = &self.signer {
            evaluations.push(request(signer.key_material(), Vec::new(), signer.context()));
        }
        if let Some(JwkSet(set)) = &self.jwk_set {
            evaluations.push(request(set.to_string().into_bytes(), Vec::new(), empty()));
        }
        if let Some(iacas) = &self.iacas {
            evaluations.push(request(Vec::new(), iacas.clone(), empty()));
        }
        if evaluations.is_empty() {
            evaluations.push(request(Vec::new(), Vec::new(), empty()));
        }
        evaluations
    }

    /// The key material the entitlement evaluation reads: the signer's, else the JWK Set, as
    /// JSON. Empty without either.
    #[must_use]
    pub fn key_material(&self) -> Vec<u8> {
        match (&self.signer, &self.jwk_set) {
            (Some(signer), _) => signer.key_material(),
            (None, Some(JwkSet(set))) => set.to_string().into_bytes(),
            (None, None) => Vec::new(),
        }
    }
}

/// The IACA certificates at the URL `metadata`'s `mdoc_iacas_uri` names, fetched under the issuer
/// metadata's limit. `None` when the metadata names no such URL.
async fn published_iacas(
    http: &dyn HttpClient,
    metadata: &IssuerMetadata,
    allow_plaintext: bool,
) -> Result<Option<Vec<String>>, KeySourceRefusal> {
    let Some(uri) = &metadata.key_sources.mdoc_iacas_uri else {
        return Ok(None);
    };
    let document = fetch_json(
        http,
        KeySource::MdocIacasUri,
        uri,
        FetchPurpose::IssuerMetadata,
        allow_plaintext,
    )
    .await?;
    iacas_of(&document).map(Some)
}

/// The IACA certificates of a `mdoc_iacas_uri` document, each as the standard base64 of its DER.
///
/// No published specification defines `mdoc_iacas_uri` or its document: OpenID4VCI 1.0 §12.2.4
/// lists no such parameter. The document is the one go-wallet-backend's engine reads
/// (`internal/engine/oid4vci.go:2018-2022`): `{"iacas": [{"certificate": <base64 DER>}, ...]}`.
/// - Each `certificate` is a string, which Go skips when empty and this reader refuses.
/// - Each decodes as standard base64 (RFC 4648 §4), the form of an `x5c` entry (RFC 7515
///   §4.1.6), else as unpadded base64url, as go-wallet-backend's `DecodeX5CCert` reads an entry
///   (`pkg/trust/jwtutil.go:481-495`).
/// - Its DER parses as an X.509 certificate (RFC 5280 §4.1).
/// - The list holds at least one certificate.
fn iacas_of(document: &Value) -> Result<Vec<String>, KeySourceRefusal> {
    let malformed = |malformation| KeySourceRefusal::Malformed {
        member: KeySource::MdocIacasUri,
        malformation,
    };
    let entries = document
        .get("iacas")
        .and_then(Value::as_array)
        .ok_or(malformed(Malformation::NotAnIacaList))?;
    let iacas = entries
        .iter()
        .map(|entry| {
            let text = entry
                .get("certificate")
                .and_then(Value::as_str)
                .ok_or(malformed(Malformation::NotAnIacaList))?;
            let der = STANDARD
                .decode(text)
                .or_else(|_| URL_SAFE_NO_PAD.decode(text))
                .map_err(|_| malformed(Malformation::NotACertificate))?;
            x509_cert::Certificate::from_der(&der)
                .map_err(|_| malformed(Malformation::NotACertificate))?;
            Ok(STANDARD.encode(der))
        })
        .collect::<Result<Vec<String>, KeySourceRefusal>>()?;
    if iacas.is_empty() {
        return Err(malformed(Malformation::NoIaca));
    }
    Ok(iacas)
}

/// The JWK Set of `metadata`, in [`IssuerKeys::gather`]'s order. `None` when no source is present.
async fn published_jwk_set(
    http: &dyn HttpClient,
    metadata: &IssuerMetadata,
    allow_plaintext: bool,
) -> Result<Option<JwkSet>, KeySourceRefusal> {
    let sources = &metadata.key_sources;
    let configurations = metadata
        .credential_configurations
        .as_object()
        .into_iter()
        .flat_map(|configurations| configurations.values())
        .map(|configuration| (configuration.get("jwks"), configuration.get("jwks_uri")));
    for (jwks, jwks_uri) in
        std::iter::once((sources.jwks.as_ref(), sources.jwks_uri.as_ref())).chain(configurations)
    {
        if let Some(jwks) = jwks {
            return JwkSet::parse(KeySource::Jwks, jwks).map(Some);
        }
        if let Some(uri) = jwks_uri {
            return JwkSet::fetch(http, uri, allow_plaintext).await.map(Some);
        }
    }
    Ok(None)
}

/// The JSON document at the URL `uri` that `member` names, fetched with the issuer metadata's
/// limit. A URL that is no string, a failed fetch, a status other than 200, a body over the
/// limit and a body that is no JSON text each refuse.
async fn fetch_json(
    http: &dyn HttpClient,
    member: KeySource,
    uri: &Value,
    purpose: FetchPurpose,
    allow_plaintext: bool,
) -> Result<Value, KeySourceRefusal> {
    let url = uri.as_str().ok_or(KeySourceRefusal::Malformed {
        member,
        malformation: Malformation::NotAString,
    })?;
    let response = http
        .send(HttpRequest {
            method: "GET".to_owned(),
            url: url.to_owned(),
            headers: vec![("accept".to_owned(), "application/json".to_owned())],
            body: Vec::new(),
            purpose,
            max_response_bytes: MAX_METADATA_BYTES,
            redirects: RedirectPolicy::Max(5),
            allow_plaintext,
            timeout_ms: 15_000,
        })
        .await
        .map_err(|err| KeySourceRefusal::Fetch {
            member,
            detail: match err {
                HttpError::Refused => "refused by the adapter's policy".to_owned(),
                HttpError::Transport(detail) => detail,
            },
        })?;
    if response.status != 200 {
        return Err(KeySourceRefusal::Status {
            member,
            status: response.status,
        });
    }
    if response.body.len() > MAX_METADATA_BYTES {
        return Err(KeySourceRefusal::Oversized {
            member,
            limit: MAX_METADATA_BYTES,
        });
    }
    serde_json::from_slice(&response.body).map_err(|_| KeySourceRefusal::Malformed {
        member,
        malformation: Malformation::NotJson,
    })
}
