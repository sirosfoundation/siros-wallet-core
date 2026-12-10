//! The issuer's keys for its trust decision. The engine reads each source the metadata names and
//! fetches the ones it names by URL, through the HTTP port. A source that fails refuses the
//! flow: the PDP is never asked on less than the issuer publishes.

use engine_ports::{FetchPurpose, HttpClient, HttpError, HttpRequest, RedirectPolicy};
use serde_json::Value;

use super::issuer::MAX_METADATA_BYTES;
use super::signed_metadata::MetadataSigner;
use super::types::IssuerMetadata;

/// A member of the issuer metadata that names the issuer's keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeySource {
    /// `jwks`, the issuer's or a configuration's.
    Jwks,
    /// `jwks_uri`, the issuer's or a configuration's.
    JwksUri,
}

impl std::fmt::Display for KeySource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Jwks => "jwks",
            Self::JwksUri => "jwks_uri",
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
}

impl std::fmt::Display for Malformation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::NotAString => "no string",
            Self::NotJson => "no JSON text",
            Self::NotAJwkSet => "no JWK Set",
            Self::NoKey => "a JWK Set without a key",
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
}

impl IssuerKeys {
    /// Gathers the issuer's keys from `metadata`. A metadata that verified under a signature
    /// gives that key alone. Otherwise the first source present gives the key material, in the
    /// order of go-wallet-backend's engine (`internal/engine/oid4vci.go:1936-1998`), then of
    /// `main`:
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
        allow_plaintext: bool,
    ) -> Result<Self, KeySourceRefusal> {
        if let Some(signer) = &metadata.signer {
            return Ok(Self {
                material: KeyMaterial::Signer(signer.clone()),
            });
        }
        let sources = &metadata.key_sources;
        let configurations = metadata
            .credential_configurations
            .as_object()
            .into_iter()
            .flat_map(|configurations| configurations.values())
            .map(|configuration| (configuration.get("jwks"), configuration.get("jwks_uri")));
        for (jwks, jwks_uri) in std::iter::once((sources.jwks.as_ref(), sources.jwks_uri.as_ref()))
            .chain(configurations)
        {
            if let Some(jwks) = jwks {
                return Ok(Self {
                    material: KeyMaterial::JwkSet(JwkSet::parse(KeySource::Jwks, jwks)?),
                });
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
                return Ok(Self {
                    material: KeyMaterial::JwkSet(JwkSet::parse(KeySource::JwksUri, &fetched)?),
                });
            }
        }
        Ok(Self {
            material: KeyMaterial::None,
        })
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
