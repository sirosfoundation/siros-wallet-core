//! Verifier trust: the client metadata (fetched or inline, raw preserved),
//! the verifier info, the PDP evaluate call with the fail-closed rule, and
//! the §5 validations (the response_uri origin, the outer/inner client_id
//! match) — the OID4VP mirror of S3's issuer trust evaluation.

use engine_ports::{
    EvaluationRequest, FetchPurpose, HttpClient, HttpRequest, Pdp, PdpError, RedirectPolicy,
    ResolveRequest,
};

use super::attestation::{Attestation, AttestationRefusal};
use super::types::{AuthorizationRequest, ClientIdScheme};

/// The maximum size of a client metadata document: 1 MiB. The Go engine
/// reads this stream unbounded (a Go bug class the sans-network core
/// closes); every fetch the core makes declares a bound.
const MAX_CLIENT_METADATA_BYTES: usize = 1 << 20;

/// The client metadata (OpenID4VP §5.2), with the raw document preserved
/// so the host UI can show exactly what the verifier published.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ClientMetadata {
    /// `client_name` — the verifier's display name.
    #[serde(default)]
    pub client_name: String,
    /// `logo_uri` — the verifier's logo.
    #[serde(default)]
    pub logo_uri: String,
    /// The `jwks` object, when the metadata carries one (the JARM
    /// encryption key source for direct_post.jwt).
    #[serde(default)]
    pub jwks: Option<serde_json::Value>,
    /// The whole raw document, exactly as fetched or as received inline.
    pub raw: serde_json::Value,
}

impl ClientMetadata {
    /// Parses the client metadata from its raw JSON document.
    pub fn parse(raw: serde_json::Value) -> Option<Self> {
        if !raw.is_object() {
            return None;
        }
        let client_name = raw
            .get("client_name")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_owned();
        let logo_uri = raw
            .get("logo_uri")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_owned();
        let jwks = raw.get("jwks").cloned();
        Some(Self {
            client_name,
            logo_uri,
            jwks,
            raw,
        })
    }
}

/// The verifier info — the wire contract lives in engine-ports.
pub use engine_ports::VerifierInfo;

/// Why the verifier trust evaluation refused.
#[derive(Debug, thiserror::Error)]
pub enum TrustError {
    /// The client metadata fetch failed (the flow continues without the
    /// metadata — the Go behaviour — but the name falls back to the
    /// client_id).
    #[error("oid4vp: client metadata fetch failed: {0}")]
    MetadataFetch(String),
    /// The outer and inner client_id disagree (RFC 9101 §5.2).
    #[error("oid4vp: client_id mismatch: the URL has {url:?} but the request object has {request_object:?}")]
    ClientIdMismatch {
        /// The client_id the request URI carried.
        url: String,
        /// The client_id the request object carried.
        request_object: String,
    },
    /// The response_uri origin does not match the request_uri origin
    /// (OpenID4VP §5, x509_san_dns with direct_post only).
    #[error(
        "oid4vp: response_uri origin {response:?} does not match request_uri origin {request:?}"
    )]
    OriginMismatch {
        /// The response_uri's origin.
        response: String,
        /// The request_uri's origin.
        request: String,
    },
    /// The PDP is unreachable; the engine fails closed.
    #[error("oid4vp: PDP unreachable")]
    PdpUnreachable,
    /// The PDP answered an error; the engine fails closed.
    #[error("oid4vp: PDP error: {0}")]
    PdpError(String),
    /// The DID-schemed verifier's request could not be verified against
    /// the resolved DID document (gap A2): the client_id names no DID,
    /// the request is not JWT-secured, the document carries no
    /// verification method, or no resolved key verifies the request's
    /// signature — the Go engine's `DID resolution failed` /
    /// `DID request JWT verification failed`.
    #[error("oid4vp: DID request verification failed: {0}")]
    DidVerification(String),
    /// The PDP answers no DID resolution, so no key of the DID verifies the
    /// request. OpenID4VP 1.0 §5.9.3: "The request MUST be signed with a
    /// private key associated with the DID."
    #[error("oid4vp: the PDP resolves no DID document for {did}")]
    DidResolutionUnavailable {
        /// The DID the client_id names.
        did: String,
    },
    /// The request is signed, and the rule of its client_id's prefix yields
    /// no key to verify it under. RFC 9101 §6.2: "The authorization server
    /// MUST validate the signature of the JWS-signed Request Object."
    #[error("oid4vp: the signed request of {client_id} names no key its prefix verifies")]
    SignedRequestWithoutKey {
        /// The client_id the request named.
        client_id: String,
    },
    /// The Verifier Attestation breaks a rule of OpenID4VP 1.0 §12 or
    /// §5.9.3: its validity, its issuer's trust, or its signature.
    #[error("{0}")]
    Attestation(#[from] AttestationRefusal),
    /// The DID-schemed request's `kid`, or the key it names, breaks a rule
    /// of OpenID4VP 1.0 §5.9.3 or W3C DID Core.
    #[error("{0}")]
    Did(#[from] DidRefusal),
    /// The PDP answered untrusted; the flow refuses.
    #[error("oid4vp: untrusted verifier {verifier}: {reason}")]
    Untrusted {
        /// The verifier that was refused.
        verifier: String,
        /// The PDP's reason.
        reason: String,
    },
}

/// Why a DID-schemed request's `kid` or the key it names breaks a rule of
/// OpenID4VP 1.0 §5.9.3 or W3C DID Core 1.0.
#[derive(Debug, thiserror::Error)]
pub enum DidRefusal {
    /// The protected header's `kid` is absent, or no DID URL of the DID:
    /// the DID, `#`, and a fragment (DID Core §3.2). §5.9.3: "a particular
    /// public key used to sign the request in question MUST be identified
    /// by the kid in the JOSE Header."
    #[error("oid4vp: the kid {kid:?} is no DID URL of {did}")]
    Kid {
        /// The `kid`, when the header holds a string one.
        kid: Option<String>,
        /// The DID the client_id names.
        did: String,
    },
    /// The resolved document is no JSON object with a `verificationMethod`
    /// array (DID Core §5.2).
    #[error("oid4vp: the DID document of {did} holds no verificationMethod array")]
    Document {
        /// The DID.
        did: String,
    },
    /// No single verification method has the `kid` as its `id`. §5.9.3:
    /// "A public key to verify the signature MUST be obtained from the
    /// verificationMethod property of a DID Document", and the `kid`
    /// identifies "a particular public key".
    #[error("oid4vp: the DID document holds no single verification method {kid}")]
    Method {
        /// The `kid`.
        kid: String,
    },
    /// Neither `authentication` nor `assertionMethod` references the
    /// `kid`'s method. DID Core §5.3: "Verification methods that are not
    /// associated with a particular verification relationship cannot be
    /// used for that verification relationship."
    #[error("oid4vp: neither authentication nor assertionMethod references {kid}")]
    Unauthorized {
        /// The `kid`.
        kid: String,
    },
    /// The `kid`'s method holds no `publicKeyJwk` (DID Core §5.2.1), the
    /// key form a JWS verifies under.
    #[error("oid4vp: the verification method {kid} holds no publicKeyJwk")]
    Jwk {
        /// The `kid`.
        kid: String,
    },
    /// The request does not verify under the key the `kid` names (§5.9.3).
    #[error("oid4vp: the request does not verify under the key of {kid}")]
    Signature {
        /// The `kid`.
        kid: String,
    },
}

/// A PDP failure fails closed: it is never equivalent to "no PDP
/// configured".
impl From<PdpError> for TrustError {
    fn from(failure: PdpError) -> Self {
        match failure {
            PdpError::Unreachable => Self::PdpUnreachable,
            PdpError::Error(detail) => Self::PdpError(detail),
            PdpError::NotImplemented => Self::PdpError("PDP not implemented".to_owned()),
        }
    }
}

/// Fetches the client metadata from a `client_metadata_uri`, bounded, with
/// the raw document preserved.
///
/// A failed fetch is a warning in the Go engine (the flow continues with
/// the client_id as the display name), not a refusal; the caller decides
/// whether to treat it as fatal.
pub async fn fetch_client_metadata(
    http: &dyn HttpClient,
    uri: &str,
) -> Result<ClientMetadata, TrustError> {
    let response = http
        .send(HttpRequest {
            method: "GET".to_owned(),
            url: uri.to_owned(),
            headers: vec![("accept".to_owned(), "application/json".to_owned())],
            body: Vec::new(),
            purpose: FetchPurpose::ClientMetadata,
            max_response_bytes: MAX_CLIENT_METADATA_BYTES,
            redirects: RedirectPolicy::Max(5),
            allow_plaintext: false,
            timeout_ms: 10_000,
        })
        .await
        .map_err(|err| TrustError::MetadataFetch(err.to_string()))?;

    if response.status != 200 {
        return Err(TrustError::MetadataFetch(format!(
            "client_metadata_uri answered {}",
            response.status
        )));
    }

    let raw: serde_json::Value = serde_json::from_slice(&response.body)
        .map_err(|err| TrustError::MetadataFetch(err.to_string()))?;

    ClientMetadata::parse(raw)
        .ok_or_else(|| TrustError::MetadataFetch("not a JSON object".to_owned()))
}

/// Resolves the client metadata: the inline `client_metadata` when the
/// request carries one, else the `client_metadata_uri` fetch. A failed
/// fetch continues without metadata (the P0.6-verified behaviour), so the
/// error is `None`, not a refusal.
pub async fn resolve_client_metadata(
    http: &dyn HttpClient,
    auth_req: &AuthorizationRequest,
) -> Option<ClientMetadata> {
    if let Some(inline) = auth_req.client_metadata.clone() {
        if let Some(parsed) = ClientMetadata::parse(inline) {
            return Some(parsed);
        }
    }
    if !auth_req.client_metadata_uri.is_empty() {
        if let Ok(fetched) = fetch_client_metadata(http, &auth_req.client_metadata_uri).await {
            return Some(fetched);
        }
    }
    None
}

/// Builds the verifier info from the authorization request and the client
/// metadata (when either form was available).
pub fn build_verifier_info(
    auth_req: &AuthorizationRequest,
    client_metadata: Option<&ClientMetadata>,
) -> VerifierInfo {
    let mut info = VerifierInfo {
        name: auth_req.client_id.clone(),
        client_id: auth_req.client_id.clone(),
        client_id_scheme: auth_req.client_id_scheme.clone(),
        domain: extract_domain(&auth_req.client_id),
        logo_uri: String::new(),
        trusted: false,
        framework: String::new(),
        reason: String::new(),
        trust_context: None,
        registration: None,
    };
    if let Some(metadata) = client_metadata {
        if !metadata.client_name.is_empty() {
            info.name = metadata.client_name.clone();
        }
        info.logo_uri = metadata.logo_uri.clone();
    }
    info
}

/// Evaluates the verifier's trust through the PDP port — the OID4VP
/// mirror of the issuer trust evaluation, with the same fail-closed rule.
///
/// The key material is the scheme's (the Go engine's
/// `extractVerifierKeyMaterial`): the DID-schemed request's matched
/// resolved key (gap A2), the x.509 schemes' `x5c` chain as the JAR
/// header carried it, the attestation's `cnf.jwk` (§5.9.3.4). The
/// attestation's `cnf.jwk` counts once the attestation is valid at
/// `now_unix`, the PDP trusts its issuer, and it verifies under the
/// issuer's key (§5.9.3, §12). A signed
/// request of another scheme gives its verified `x5c` chain. An unsigned
/// one gives the client metadata's `jwks`, and the PDP decides what an
/// empty key material means (some trust frameworks evaluate on the
/// identifier alone). The evaluation's context (gap C1) carries what the
/// PDP decides on beside it.
///
/// The PDP receives only a key the request's signature verified under
/// (RFC 9101 §6.2). A signed request whose prefix yields no such key is
/// refused.
///
/// The P0.6-verified behaviour: "Fail closed: a PDP error is never
/// equivalent to 'no PDP configured' and must never fall back to asking
/// the client."
pub async fn evaluate_verifier_trust(
    pdp: &dyn Pdp,
    auth_req: &AuthorizationRequest,
    client_metadata: Option<&ClientMetadata>,
    verifier: &mut VerifierInfo,
    now_unix: i64,
) -> Result<(), TrustError> {
    let key_material = match auth_req.client_id_scheme {
        // Gap A2: the engine resolves the DID document behind the port
        // and verifies the request JWT against the resolved keys; the
        // matched key is what the PDP evaluates.
        ClientIdScheme::DecentralizedIdentifier => did_key_material(pdp, auth_req).await?,
        // The parser verified the request under the attestation's cnf
        // key. The issuer's trust is its own question (§5.9.3: "If the
        // Wallet cannot establish trust, it MUST refuse the request").
        ClientIdScheme::VerifierAttestation => {
            let jwt = auth_req
                .attestation_jwt
                .as_deref()
                .ok_or(AttestationRefusal::Absent)?;
            let attestation = Attestation::read(jwt)?;
            attestation.valid_at(now_unix)?;
            let decision = pdp.evaluate(attestation.question()).await?;
            attestation.bind(&decision)?.to_string().into_bytes()
        }
        // The other schemes: the parser has verified the signatures;
        // the key material is the scheme's own.
        _ => scheme_key_material(auth_req, client_metadata)?,
    };

    let response = pdp
        .evaluate(EvaluationRequest {
            // The did:mls group form (wmp-mls.md §9): the client_id names
            // the consignment session's MLS group — the AUDIENCE the
            // wallet's KB binds to, not the verifier. The PDP evaluates
            // the VERIFIER (the JAR's signer), whose identity is the
            // x509_hash of the request's leaf certificate (§5.2.3) — the
            // same form the x509_hash scheme's own client_id carries. The
            // engine derives it here so the PDP's whitelist check matches
            // the verifier, not the group.
            subject: did_mls_verifier_subject(auth_req)
                .unwrap_or_else(|| auth_req.client_id.clone()),
            key_material,
            mdoc_iacas: Vec::new(),
            // The subject's role for the evaluator: the verifier side
            // of the presentation. The backend's proxy maps this to
            // the AuthZEN action name (credential-verifier — one of
            // the default rules' allowed set); a plain PDP ignores
            // it. (The richer mdoc actions — mdoc-reader-auth,
            // mdoc-issuer-auth — are the SDK-side flows' calls, not
            // this engine's single verifier evaluation.)
            resource_type: Some("credential-verifier".to_owned()),
            // Gap C1: the evaluation's context (the Go
            // `buildVerifierEvalContext`).
            context: build_eval_context(auth_req),
        })
        .await?;

    verifier.trusted = response.trusted;
    verifier.reason = response.decision.clone().unwrap_or_default();
    // The PDP's context, verbatim: the wallet's own policy machinery
    // reads it (the verifier-id sources scope a nym_auth pseudonym by
    // `context.verifier_ids`), so the engine relays rather than
    // interprets — the display_name pick below is the ONE member the
    // engine itself consumes.
    verifier.trust_context = response.context.clone();

    // A registry's own human-facing name for the subject (go-trust's
    // response `context.display_name`, when a registry carries one - most
    // do not, which is why the member is optional): it overrides the
    // verifier's display name, the label a consent UI renders. Rides
    // VerifierInfo.name to the wallet's match ask - the SDK's label chain
    // (client_name → domain → client_id) prefers whatever arrives here
    // when the metadata carried no client_name.
    if let Some(display_name) = response
        .context
        .as_ref()
        .and_then(|c| c.get("display_name"))
        .and_then(|v| v.as_str())
        .filter(|n| !n.is_empty())
    {
        verifier.name = display_name.to_owned();
    }

    if !response.trusted {
        let reason = if verifier.reason.is_empty() {
            "verifier not trusted".to_owned()
        } else {
            verifier.reason.clone()
        };
        return Err(TrustError::Untrusted {
            verifier: auth_req.client_id.clone(),
            reason,
        });
    }

    Ok(())
}

// ─── The key material (the Go extractVerifierKeyMaterial) ─────────────────

/// The DID the client_id names: the `did:` form itself, or the value
/// after the `decentralized_identifier:` alias (the Go
/// `didFromClientID`); `None` when the client_id names no DID.
fn did_of(client_id: &str) -> Option<String> {
    let rest = client_id
        .strip_prefix("decentralized_identifier:")
        .unwrap_or(client_id);
    rest.starts_with("did:").then(|| rest.to_owned())
}

/// The DID-schemed verifier's key material (gap A2, the recorded
/// architecture): the engine resolves the DID document behind the
/// Pdp `resolve` port — the raw document, exactly as the port answers
/// it — and verifies the request JWT under the key its `kid` names
/// (OpenID4VP 1.0 §5.9.3). That key is what the PDP evaluates.
///
/// A PDP that answers `NotImplemented` resolves no document, so no key of
/// the DID verifies the request: the request is refused (OpenID4VP 1.0
/// §5.9.3, `decentralized_identifier`). A PDP that answers an error
/// failed mid-resolution and fails closed, exactly as the Go engine's
/// `ResolveDID` error does.
async fn did_key_material(
    pdp: &dyn Pdp,
    auth_req: &AuthorizationRequest,
) -> Result<Vec<u8>, TrustError> {
    // The DID the client_id names (the Go check: a did: scheme whose
    // client_id is not a DID is a refusal).
    let Some(did) = did_of(&auth_req.client_id) else {
        return Err(TrustError::DidVerification(format!(
            "client_id_scheme={} but the client_id names no DID",
            auth_req.client_id_scheme.name()
        )));
    };
    // The request MUST be JWT-secured (the Go rule).
    let Some(jwt) = auth_req.request_jwt.as_deref() else {
        return Err(TrustError::DidVerification(
            "a did-schemed request must be JWT-secured".to_owned(),
        ));
    };
    // The self-resolving did:mls method (wmp-mls §9.1/§9.3 as amended by
    // spec PR #60, wmp-openid4x §7.9 option 3 — the did:key model): the
    // resolver CONSTRUCTS the DID document locally from the identifier —
    // deterministic, identical for every resolver, fetched from nothing
    // and no one; no port call, no network, no dependence on the
    // KeyPackage publication path. The derived document is minimal:
    // `{"@context": "https://www.w3.org/ns/did/v1", "id":
    // "did:mls:<group_id>", "verificationMethod": [], "authentication":
    // []}` — empty BY DESIGN. The honest difference from did:key: its
    // identifiers carry key bytes (self-certifying); did:mls carries the
    // group NAME (the RFC 9420 GroupId, opaque) — self-resolving in the
    // no-fetch sense, not self-certifying. The empty verification set is
    // what routes the request's signature check to the x5c chain the
    // JAR header carried (verified before any scheme processing):
    // no DID key ever vouches for the verifier, the JWT-against-document
    // verification is vacuous — nothing to verify against — and the
    // trust evaluation reads that chain. A did:mls request without the
    // chain is refused there: no key verifies it.
    if did.strip_prefix("did:mls:").is_some() {
        return scheme_key_material(auth_req, None);
    }
    // OpenID4VP 1.0 §5.9.3: "a particular public key used to sign the
    // request in question MUST be identified by the kid in the JOSE
    // Header."
    let kid = did_kid(jwt, &did)?;
    match pdp
        .resolve(ResolveRequest {
            uri: did.clone(),
            // NO resource_type - the wallet FRONTEND's own resolve shape
            // (wallet-common AuthZENClient: subject_id + subject_type
            // "key", nothing else): the backend proxy defaults an absent
            // resource_type to "resolution" for key subjects, its SPOCP
            // rules allow that for did: subjects, and go-trust answers
            // resolution-only with the DID document under
            // context.trust_metadata. A bespoke "did_document" type was
            // denied 403 at the proxy (found on-device 2026-11-16: every
            // DID-schemed presentation failed closed, while the
            // frontend's identical-resolution worked).
            resource_type: String::new(),
        })
        .await
    {
        // The raw document (the recorded decision: the port returns
        // the document, the engine verifies): the request JWT verifies
        // under the key of the kid's verification method.
        Ok(response) => Ok(kid_key(jwt, &did, &kid, &response.metadata)?
            .to_string()
            .into_bytes()),
        // No document, no key of the DID: OpenID4VP 1.0 §5.9.3 requires
        // the signature under one.
        Err(PdpError::NotImplemented) => Err(TrustError::DidResolutionUnavailable { did }),
        // The resolution was configured and failed: fail closed, as
        // the evaluate step does.
        Err(failure) => Err(failure.into()),
    }
}

/// The verification relationships under which a method signs a Request
/// Object: authentication (DID Core §5.3.1) and assertion (§5.3.2).
const RELATIONSHIPS: [&str; 2] = ["authentication", "assertionMethod"];

/// The request's `kid`, when it is a DID URL of `did`: the DID, `#`, and a
/// non-empty fragment (DID Core §3.2).
fn did_kid(jwt: &str, did: &str) -> Result<String, DidRefusal> {
    let kid = jwt_header(jwt).and_then(|header| {
        header
            .get("kid")
            .and_then(|kid| kid.as_str().map(str::to_owned))
    });
    let names_did = kid.as_deref().is_some_and(|kid| {
        kid.strip_prefix(did)
            .and_then(|rest| rest.strip_prefix('#'))
            .is_some_and(|fragment| !fragment.is_empty())
    });
    match kid {
        Some(kid) if names_did => Ok(kid),
        kid => Err(DidRefusal::Kid {
            kid,
            did: did.to_owned(),
        }),
    }
}

/// Whether a verification method's `id`, or a relationship's reference,
/// names `kid`: written in full, or relative as `#` and the fragment,
/// which resolves against the DID (DID Core §3.2.2).
fn names(reference: &str, kid: &str) -> bool {
    reference == kid
        || reference
            .strip_prefix('#')
            .zip(kid.split_once('#'))
            .is_some_and(|(fragment, (_, kid_fragment))| fragment == kid_fragment)
}

/// The key of the verification method the request's `kid` names, once
/// the request verifies under it. The method is the one whose `id` is the
/// `kid`, and `authentication` or `assertionMethod` references it (DID
/// Core §5.3). No other key of the document is tried (§5.9.3).
fn kid_key(
    jwt: &str,
    did: &str,
    kid: &str,
    document: &[u8],
) -> Result<serde_json::Value, DidRefusal> {
    let unusable = || DidRefusal::Document {
        did: did.to_owned(),
    };
    let document: serde_json::Value = serde_json::from_slice(document).map_err(|_| unusable())?;
    let methods = document
        .get("verificationMethod")
        .and_then(|value| value.as_array())
        .ok_or_else(unusable)?;
    let mut named = methods.iter().filter(|method| {
        method
            .get("id")
            .and_then(|id| id.as_str())
            .is_some_and(|id| names(id, kid))
    });
    let (Some(method), None) = (named.next(), named.next()) else {
        return Err(DidRefusal::Method {
            kid: kid.to_owned(),
        });
    };
    let authorized = RELATIONSHIPS.iter().any(|relationship| {
        document
            .get(relationship)
            .and_then(|value| value.as_array())
            .is_some_and(|references| {
                references
                    .iter()
                    .any(|reference| reference.as_str().is_some_and(|text| names(text, kid)))
            })
    });
    if !authorized {
        return Err(DidRefusal::Unauthorized {
            kid: kid.to_owned(),
        });
    }
    let jwk: jose_rs::jwk::Jwk = method
        .get("publicKeyJwk")
        .and_then(|jwk| serde_json::from_value(jwk.clone()).ok())
        .ok_or_else(|| DidRefusal::Jwk {
            kid: kid.to_owned(),
        })?;
    jose_rs::jws::compact::verify_with_jwk(&jwk, jwt).map_err(|_| DidRefusal::Signature {
        kid: kid.to_owned(),
    })?;
    serde_json::to_value(&jwk).map_err(|_| DidRefusal::Jwk {
        kid: kid.to_owned(),
    })
}

/// The key material of the x.509 schemes, did:mls and the schemes without
/// a key of their own. The x.509 schemes give the `x5c` chain as the JAR
/// header carried it: the PDP evaluates the chain. Another scheme's
/// signed request gives its `x5c` chain, whose leaf the parser verified
/// the signature under. Its unsigned request gives the client metadata's
/// `jwks`, empty when there is none: the PDP decides what an empty key
/// material means.
///
/// A signed request without a chain names no key that its prefix
/// verifies, and is refused (RFC 9101 §6.2).
fn scheme_key_material(
    auth_req: &AuthorizationRequest,
    client_metadata: Option<&ClientMetadata>,
) -> Result<Vec<u8>, TrustError> {
    match auth_req.client_id_scheme {
        // The x.509 schemes: the chain is the material (§5.2.3's hash
        // binding and §5's SAN binding are the parser's; the chain's
        // trust is the PDP's).
        ClientIdScheme::X509SanDns | ClientIdScheme::X509SanUri | ClientIdScheme::X509Hash => {
            if let Some(chain) = &auth_req.x5c {
                return Ok(serde_json::to_vec(chain).unwrap_or_default());
            }
            Ok(Vec::new())
        }
        _ => {
            if let Some(chain) = &auth_req.x5c {
                return Ok(serde_json::to_vec(chain).unwrap_or_default());
            }
            if auth_req.request_jwt.is_some() {
                return Err(TrustError::SignedRequestWithoutKey {
                    client_id: auth_req.client_id.clone(),
                });
            }
            Ok(metadata_jwks(client_metadata))
        }
    }
}

/// The client metadata's `jwks`, as bytes — the key material when
/// nothing scheme-specific applies.
fn metadata_jwks(client_metadata: Option<&ClientMetadata>) -> Vec<u8> {
    client_metadata
        .and_then(|metadata| metadata.jwks.as_ref())
        .map(|jwks| jwks.to_string().into_bytes())
        .unwrap_or_default()
}

/// The decoded JOSE header of a JWT.
fn jwt_header(jwt: &str) -> Option<serde_json::Value> {
    let segment = jwt.split('.').next()?;
    let bytes = decode_base64url(segment)?;
    serde_json::from_slice(&bytes).ok()
}

/// The decoded JSON payload of a JWT.
fn jwt_payload(jwt: &str) -> Option<serde_json::Value> {
    let segment = jwt.split('.').nth(1)?;
    let bytes = decode_base64url(segment)?;
    serde_json::from_slice(&bytes).ok()
}

/// Minimal base64url decoding, padding tolerated.
fn decode_base64url(encoded: &str) -> Option<Vec<u8>> {
    fn value(b: u8) -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'-' => Some(62),
            b'_' => Some(63),
            _ => None,
        }
    }
    let bytes: Vec<u8> = encoded.bytes().filter(|byte| *byte != b'=').collect();
    let mut out = Vec::with_capacity(bytes.len() * 3 / 4);
    for chunk in bytes.chunks(4) {
        let b0 = value(*chunk.first()?)?;
        let b1 = value(*chunk.get(1)?)?;
        out.push((b0 << 2) | (b1 >> 4));
        if let Some(byte) = chunk.get(2) {
            let b2 = value(*byte)?;
            out.push((b1 << 4) | (b2 >> 2));
            if let Some(byte) = chunk.get(3) {
                let b3 = value(*byte)?;
                out.push((b2 << 6) | b3);
            }
        }
    }
    Some(out)
}

// ─── The evaluation's context (gap C1) ────────────────────────────────────

/// The trust evaluation's context (the Go
/// `buildVerifierEvalContext`, carried by `EvaluateVerifierWithContext`):
/// what the PDP decides on beside the key material — the
/// `client_id_scheme` (the claim's name), the `response_uri` and
/// `redirect_uri` the request named, the `trust_chain` from the request
/// object's JAR header (OID4VP §5.9.3.6 — a pre-supplied OIDF trust
/// chain the PDP validates instead of resolving it from scratch), the
/// verifier attestation's `attestation_issuer`, `attestation_subject`
/// and `attestation_jwt` (§5.9.3.4: the PDP verifies the whole
/// attestation JWT — its signature, issuer chain, expiry and
/// redirect_uris claims — not just the subject and key it asserts), the
/// verifier's registration certificate `wrprc` and the DCQL `query`
/// (issue #193: the go-trust client-suppliable context keys, from
/// which the evaluator checks the registration and detects
/// over-request).
pub fn build_eval_context(auth_req: &AuthorizationRequest) -> serde_json::Value {
    let mut context = serde_json::json!({
        "client_id_scheme": auth_req.client_id_scheme.name(),
    });
    let Some(object) = context.as_object_mut() else {
        return context;
    };
    if !auth_req.response_uri.is_empty() {
        object.insert(
            "response_uri".to_owned(),
            serde_json::Value::String(auth_req.response_uri.clone()),
        );
    }
    if !auth_req.redirect_uri.is_empty() {
        object.insert(
            "redirect_uri".to_owned(),
            serde_json::Value::String(auth_req.redirect_uri.clone()),
        );
    }
    // The trust chain from the JAR header (§5.9.3.6).
    if let Some(trust_chain) = auth_req
        .request_jwt
        .as_deref()
        .and_then(jwt_header)
        .and_then(|header| header.get("trust_chain").cloned())
    {
        object.insert("trust_chain".to_owned(), trust_chain);
    }
    // The attestation context (§5.9.3.4).
    if let Some(attestation) = auth_req.attestation_jwt.as_deref().and_then(jwt_payload) {
        if let Some(issuer) = attestation.get("iss").and_then(|v| v.as_str()) {
            object.insert(
                "attestation_issuer".to_owned(),
                serde_json::Value::String(issuer.to_owned()),
            );
        }
        if let Some(subject) = attestation.get("sub").and_then(|v| v.as_str()) {
            object.insert(
                "attestation_subject".to_owned(),
                serde_json::Value::String(subject.to_owned()),
            );
        }
        if let Some(attestation_jwt) = auth_req.attestation_jwt.clone() {
            object.insert(
                "attestation_jwt".to_owned(),
                serde_json::Value::String(attestation_jwt),
            );
        }
    }
    // The verifier's registration certificate (issue #193, ETSI TS
    // 119 472-2 RO-13..16): the WRPRC the request's `verifier_info`
    // carried, decoded to its compact JWS — the go-trust context key
    // `wrprc`, which the evaluator checks against the registrar's
    // anchors and binds to the access certificate that signed the
    // request, and whose parsed entitlements answer in
    // `trust_metadata.wrprc`. The certificate's own verification is
    // the PDP's, never the engine's.
    if let Some(jws) = auth_req.registration_cert_jws() {
        object.insert(
            "wrprc".to_owned(),
            serde_json::Value::String(jws.to_owned()),
        );
    }
    // The intended use the registrar dataset names: the go-trust
    // context key `intended_use_id`, which the evaluator matches
    // against the WRPRC's own `intended_use_id`. A mismatch comes back
    // as `reason.intended_use_warnings` for the registration policy.
    if let Some(intended_use) = auth_req.intended_use_id() {
        object.insert("intended_use_id".to_owned(), intended_use.clone());
    }
    // The DCQL query (issue #193): the go-trust context key `query`,
    // from which the evaluator reads the requested claims for its
    // over-request detection (the whole-credential shape included).
    if let Some(query) = &auth_req.dcql_query {
        object.insert("query".to_owned(), query.clone());
    }
    context
}

/// Extracts the domain from a client_id: the host part of a redirect_uri
/// client_id, the DNS name of an x509_san_dns scheme, the URI authority
/// of an x509_san_uri, else the client_id itself.
pub fn extract_domain(client_id: &str) -> String {
    for prefix in ["x509_san_dns:", "x509_san_uri:"] {
        if let Some(rest) = client_id.strip_prefix(prefix) {
            // The DNS name, or the URI's authority.
            if prefix == "x509_san_dns:" {
                return rest.to_owned();
            }
            if let Some(after) = rest
                .strip_prefix("https://")
                .or_else(|| rest.strip_prefix("http://"))
            {
                return after
                    .split(['/', '?', '#'])
                    .next()
                    .unwrap_or_default()
                    .to_owned();
            }
            return rest.to_owned();
        }
    }
    if let Some(after) = client_id
        .strip_prefix("https://")
        .or_else(|| client_id.strip_prefix("http://"))
    {
        return after
            .split(['/', '?', '#'])
            .next()
            .unwrap_or_default()
            .to_owned();
    }
    client_id.to_owned()
}

// ─── The §5 validations ────────────────────────────────────────────────────

/// Validates that the outer and inner `client_id` agree, when the flow
/// start's request URI carries one (RFC 9101 §5.2) — the request object
/// was fetched from that URI, so its client_id must match the URI's.
pub fn validate_client_id_match(
    auth_req: &AuthorizationRequest,
    outer_request_uri: &str,
) -> Result<(), TrustError> {
    if outer_request_uri.is_empty() {
        return Ok(());
    }
    let Some(url_client_id) = query_param(outer_request_uri, "client_id") else {
        return Ok(());
    };
    if !url_client_id.is_empty() && url_client_id != auth_req.client_id {
        return Err(TrustError::ClientIdMismatch {
            url: url_client_id,
            request_object: auth_req.client_id.clone(),
        });
    }
    Ok(())
}

/// Validates that the `response_uri` origin matches the request URI's
/// origin — **only for `x509_san_dns` with `direct_post`/
/// `direct_post.jwt`**, per OpenID4VP §5 (the P0.6-verified rule: the
/// other schemes are explicitly out of this check's scope).
///
/// The request URI may itself be one of the custom schemes carrying a
/// `request_uri` query parameter; the check resolves to that. A request
/// URI that is not a proper URL (a raw query string) skips the check, as
/// the Go engine does.
pub fn validate_response_uri_origin(
    auth_req: &AuthorizationRequest,
    outer_request_uri: &str,
) -> Result<(), TrustError> {
    if auth_req.client_id_scheme != ClientIdScheme::X509SanDns {
        return Ok(());
    }
    if auth_req.response_uri.is_empty() || outer_request_uri.is_empty() {
        return Ok(());
    }

    // Resolve the custom schemes to their request_uri query parameter.
    let request_url = resolve_request_uri(outer_request_uri);

    let (req_scheme, req_host) = match scheme_and_host(&request_url) {
        Some(parts) => parts,
        None => return Ok(()), // Not a proper URL (a raw query string).
    };

    let Some((resp_scheme, resp_host)) = scheme_and_host(&auth_req.response_uri) else {
        return Ok(());
    };

    // The origin comparison: scheme://host, case-insensitive (the host
    // carries its port when there is one).
    if !req_scheme.eq_ignore_ascii_case(&resp_scheme) || !req_host.eq_ignore_ascii_case(&resp_host)
    {
        return Err(TrustError::OriginMismatch {
            response: format!("{resp_scheme}://{resp_host}"),
            request: format!("{req_scheme}://{req_host}"),
        });
    }

    Ok(())
}

/// Resolves a flow-start request URI to the URL the origin check applies
/// to: the `request_uri` query parameter when the URI uses a custom
/// scheme, else the URI itself.
fn resolve_request_uri(outer: &str) -> String {
    const CUSTOM_SCHEMES: &[&str] = &["openid4vp://", "haip://", "haip-vp://", "mdoc-openid4vp://"];
    if CUSTOM_SCHEMES
        .iter()
        .any(|scheme| outer.starts_with(scheme))
    {
        if let Some(uri) = query_param(outer, "request_uri") {
            if !uri.is_empty() {
                return uri;
            }
        }
    }
    outer.to_owned()
}

/// A URL's scheme and host (the authority), when parseable: the string
/// must have a scheme and a host.
fn scheme_and_host(url: &str) -> Option<(String, String)> {
    let (scheme, rest) = url.split_once("://")?;
    if scheme.is_empty() {
        return None;
    }
    let host = rest
        .split(['/', '?', '#'])
        .next()
        .unwrap_or_default()
        .rsplit('@')
        .next()
        .unwrap_or_default();
    if host.is_empty() {
        return None;
    }
    Some((scheme.to_owned(), host.to_owned()))
}

/// Extracts a query parameter's value from a URI string, with minimal
/// percent-decoding.
pub fn query_param(url: &str, name: &str) -> Option<String> {
    let query = url.split_once('?')?.1;
    let query = query.split('#').next().unwrap_or(query);
    for pair in query.split('&') {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        if key == name {
            return Some(percent_decode(value));
        }
    }
    None
}

/// Minimal percent-decoding for query values.
fn percent_decode(value: &str) -> String {
    let mut out = Vec::with_capacity(value.len());
    let mut chars = value.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '%' {
            let mut buf = [0u8; 4];
            out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
            continue;
        }
        // A percent escape: two hex digits, else the '%' emits as is.
        let mut hex = String::with_capacity(2);
        for _ in 0..2 {
            if let Some(h) = chars.next() {
                hex.push(h);
            }
        }
        match u8::from_str_radix(&hex, 16) {
            Ok(byte) if hex.len() == 2 => out.push(byte),
            _ => {
                out.push(b'%');
                out.extend(hex.as_bytes());
            }
        }
    }
    String::from_utf8(out).unwrap_or_default()
}

/// The typed `-31006` data for an untrusted verifier: go-wmp's
/// `NewUntrustedVerifierData` shape — the class reason and the retryable
/// flag — plus the refused verifier and the PDP's detail, which the
/// string form carried and the consent UI shows.
pub fn untrusted_verifier_data(verifier: &str, detail: &str) -> serde_json::Value {
    serde_json::json!({
        "reason": "untrusted_verifier",
        "verifier": verifier,
        "detail": detail,
        "retryable": false,
    })
}

/// The x509_hash identity of a did:mls request's VERIFIER (the JAR's
/// signer), for the PDP evaluation's subject: the client_id names the
/// MLS group (the audience), and the PDP's whitelist matches the
/// signer's certificate hash, not the group id (wmp-mls §9: the
/// verifier's authenticity is established by the request object's
/// signature against its certificate chain and never through the DID —
/// "the policy evaluation over the verified chain"). `None` when the
/// request is not a did:mls form, or the x5c leaf is unreadable (the
/// caller falls back to the raw client_id, preserving the fail-closed
/// rule: an unreadable leaf means the PDP cannot identify the verifier
/// and denies).
///
/// The form: the DID [`did_of`] reads — the bare `did:mls:` spelling
/// or the one behind the `decentralized_identifier:` prefix (OpenID4VP
/// 1.0 §5.9.3 spells the client_id_scheme's name in full; the two are
/// the same scheme). The subject step takes the same read the key
/// material step takes, so one request names one verifier both ways.
///
/// The hash: OpenID4VP 1.0 §5.2.3 — the base64url-unpadded SHA-256 over
/// the leaf DER, the same computation the x509_hash scheme's own
/// validation runs (request.rs).
fn did_mls_verifier_subject(auth_req: &AuthorizationRequest) -> Option<String> {
    let did = did_of(&auth_req.client_id)?;
    if !did.starts_with("did:mls:") {
        return None;
    }
    // The x5c entries are base64-encoded DER (RFC 7515 §4.1.6, the
    // standard alphabet): the leaf is the first entry.
    let cert = auth_req.x5c.as_ref()?.first()?.as_str();
    let der = super::request::decode_base64(cert)?;
    let digest = kryptering::digest::digest(kryptering::HashAlgorithm::Sha256, &der).ok()?;
    Some(format!(
        "x509_hash:{}",
        wmp_core::token::base64url_unpadded(&digest)
    ))
}
