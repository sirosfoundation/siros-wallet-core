//! The issuer's keys for its trust decision: its key material, and the IACA certificates of an
//! mdoc issuance (the PDP port's second slot). The engine reads each source the metadata names and
//! fetches the ones it names by URL, through the HTTP port. A source that fails refuses the
//! flow: the PDP is never asked on less than the issuer publishes.

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use engine_ports::{FetchPurpose, HttpClient, HttpError, HttpRequest, RedirectPolicy};
use serde_json::Value;
use x509_cert::der::Decode;

use super::issuer::MAX_METADATA_BYTES;
use super::signed_metadata::MetadataSigner;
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
struct JwkSet(Value);

impl JwkSet {
    /// The JWK Set `value` holds: an object whose `keys` member is a non-empty array of objects,
    /// each with a string `kty`. RFC 7517 §5: "keys ... REQUIRED"; §4.1: "kty ... MUST be
    /// present".
    fn parse(member: KeySource, value: &Value) -> Result<Self, KeySourceRefusal> {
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
}

/// The key material of the issuer's trust decision.
#[derive(Debug, Clone)]
enum KeyMaterial {
    /// The key a signed metadata verified under. OpenID4VCI 1.0 §12.2.3: "the Wallet MUST
    /// establish trust in the signer of the metadata".
    Signer(MetadataSigner),
    /// The issuer's JWK Set, by value or fetched.
    JwkSet(JwkSet),
    /// No key: the PDP decides on the identifier alone, as some trust frameworks do.
    None,
}

/// The issuer's keys, as its trust decision and its entitlement evaluation receive them.
#[derive(Debug, Clone)]
pub struct IssuerKeys {
    material: KeyMaterial,
    /// The IACA certificates, each the standard base64 of its DER. Empty unless the offer holds
    /// an `mso_mdoc` configuration and the metadata names `mdoc_iacas_uri`.
    iacas: Vec<String>,
}

impl IssuerKeys {
    /// Gathers the issuer's keys from `metadata` for an offer of the configurations `offered`.
    ///
    /// The IACA certificates come from the issuer's `mdoc_iacas_uri`, fetched when an offered
    /// configuration's format is `mso_mdoc` (OpenID4VCI 1.0 Appendix A.2). The document is
    /// go-wallet-backend's `{"iacas": [{"certificate": ...}]}`, and each certificate must parse as
    /// DER X.509. They fill the second slot beside the key material, which they never replace.
    /// go-wallet-backend's engine sends them in place of the key material
    /// (`internal/engine/oid4vci.go:1937-1952`), so its PDP judges no key that verified the
    /// metadata.
    ///
    /// A metadata that verified under a signature gives that key alone as the key material.
    /// Otherwise the first source present gives it, in the order of go-wallet-backend's engine
    /// (`oid4vci.go:1936-1998`), then of `main`:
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
        let iacas = match &metadata.key_sources.mdoc_iacas_uri {
            Some(uri) if offers_mdoc(metadata, offered) => {
                let document = fetch_json(
                    http,
                    KeySource::MdocIacasUri,
                    uri,
                    FetchPurpose::IssuerMetadata,
                    allow_plaintext,
                )
                .await?;
                iacas_of(&document)?
            }
            _ => Vec::new(),
        };
        let material = key_material(http, metadata, allow_plaintext).await?;
        Ok(Self { material, iacas })
    }

    /// The key material the PDP receives, as JSON: the signer's `x5c` chain or JWK, or the JWK
    /// Set. Empty without a key.
    #[must_use]
    pub fn key_material(&self) -> Vec<u8> {
        match &self.material {
            KeyMaterial::Signer(signer) => signer.key_material(),
            KeyMaterial::JwkSet(JwkSet(set)) => set.to_string().into_bytes(),
            KeyMaterial::None => Vec::new(),
        }
    }

    /// The context of the trust decision: a federation signer's `trust_chain`, else an empty
    /// object.
    #[must_use]
    pub fn context(&self) -> Value {
        match &self.material {
            KeyMaterial::Signer(signer) => signer.context(),
            KeyMaterial::JwkSet(_) | KeyMaterial::None => Value::Object(serde_json::Map::new()),
        }
    }

    /// The IACA certificates the PDP receives in its second slot, each the standard base64 of
    /// one DER certificate.
    #[must_use]
    pub fn mdoc_iacas(&self) -> &[String] {
        &self.iacas
    }
}

/// Whether an offered configuration's `format` is `mso_mdoc`. An id the metadata does not hold
/// offers nothing.
fn offers_mdoc(metadata: &IssuerMetadata, offered: &[String]) -> bool {
    offered.iter().any(|id| {
        metadata
            .credential_configurations
            .get(id)
            .and_then(|configuration| configuration.get("format"))
            .and_then(Value::as_str)
            .and_then(CredentialFormat::from_identifier)
            == Some(CredentialFormat::MsoMdoc)
    })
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

/// The key material of `metadata`, in [`IssuerKeys::gather`]'s order.
async fn key_material(
    http: &dyn HttpClient,
    metadata: &IssuerMetadata,
    allow_plaintext: bool,
) -> Result<KeyMaterial, KeySourceRefusal> {
    if let Some(signer) = &metadata.signer {
        return Ok(KeyMaterial::Signer(signer.clone()));
    }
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
            return Ok(KeyMaterial::JwkSet(JwkSet::parse(KeySource::Jwks, jwks)?));
        }
        if let Some(uri) = jwks_uri {
            let fetched = fetch_json(
                http,
                KeySource::JwksUri,
                uri,
                FetchPurpose::Jwks,
                allow_plaintext,
            )
            .await?;
            return Ok(KeyMaterial::JwkSet(JwkSet::parse(
                KeySource::JwksUri,
                &fetched,
            )?));
        }
    }
    Ok(KeyMaterial::None)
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
